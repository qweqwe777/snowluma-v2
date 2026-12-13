/* sso_recv_probe.c —— 方案 A：只读抓 [vtable+0xc8] 的真实投递实现（2026-12-13）
 *
 * 目标：wrapper.node RVA 0x4EA352 是投递 thunk：
 *   mov rax,[rcx] ; mov rax,[rax+0xc8] ; jmp rax
 * 所有 SSO 命令（Register/UnRegister/SsoHeartBeat/SsoSyncMsgNotify/...
 * 共 24 个桩）最后都走这里，rcx=handler 对象、rdx=&cmd(std::string)、
 * r8/r9/栈上[rsp+0x28]=投递参数。
 *
 * 硬件断点（Dr0 + VEH）：一个字节都不改，与官方 hook 共存。
 * 命中时只读：
 *   handler = rcx
 *   vtable  = [rcx]
 *   impl    = [vtable+0xc8]      ← 要追的「真实投递实现」
 *   cmd     = 解 rdx 的 MSVC std::string
 * 记录不同 (vtable,impl) 组合 + 样本 cmd，抓到 60 次后自动卸断点（避免高频开销）。
 *
 * 产物：D:\SnowLuma-v2\test\sso-recv.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

#define THUNK_RVA   0x4EA352ULL   /* wrapper.node .text RVA */

static PVOID  g_target = NULL;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static volatile LONG  g_hits = 0;
static volatile LONG  g_stop_arm = 0;   /* 1 = 停止给新线程挂断点 */
static volatile LONG  g_disarmed = 0;
static volatile ULONG_PTR g_wbase = 0;  /* wrapper 基址 */
#define MAX_LOG 60

/* 已见过的 vtable → 只记一次 impl/样本 */
#define MAXVT 32
static volatile ULONG_PTR g_vt[MAXVT];
static volatile LONG g_nvt = 0;

static void L(const char* s) {
    if (g_log == INVALID_HANDLE_VALUE) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-recv.log",
            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void Lf(const char* fmt, ...) {
    char b[1024];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap);
    va_end(ap);
    b[sizeof(b) - 1] = 0;
    size_t n = strlen(b);
    if (n < sizeof(b) - 2) { b[n] = '\r'; b[n + 1] = '\n'; b[n + 2] = 0; }
    L(b);
}
static int RP(const void* addr, void* out, size_t n) {
    SIZE_T got = 0;
    if (!addr) return 0;
    return ReadProcessMemory(GetCurrentProcess(), addr, out, n, &got) && got == n;
}

/* MSVC std::string：长串时 [0]=cap*2|1、[0x10]=ptr、[0x18]=len；短串内联 */
static int read_std_string(ULONG_PTR p, char* out, int cap) {
    if (!p) return 0;
    unsigned char b0 = 0;
    if (!RP((void*)p, &b0, 1)) return 0;
    int len, off;
    if (b0 & 1) {
        unsigned long long l = 0;
        ULONG_PTR ptr = 0;
        if (!RP((void*)(p + 0x10), &ptr, sizeof(ptr))) return 0;
        if (!RP((void*)(p + 0x18), &l, sizeof(l))) return 0;
        len = (int)l; off = 0;
        if (len < 0 || len > 200 || !ptr) return 0;
        if (len >= cap) len = cap - 1;
        if (!RP((void*)ptr, out, (size_t)len)) return 0;
    } else {
        len = (int)(b0 >> 1);
        if (len > 15) return 0;
        if (len >= cap) len = cap - 1;
        if (!RP((void*)(p + 1), out, (size_t)len)) return 0;
    }
    out[len] = 0;
    return 1;
}

static void hexdump(const char* tag, ULONG_PTR addr, int n, int maxn) {
    if (!addr || n <= 0) return;
    if (n > maxn) n = maxn;
    unsigned char buf[128];
    if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
    if (!RP((void*)addr, buf, (size_t)n)) { Lf("%s @%llx <不可读>", tag, (unsigned long long)addr); return; }
    char line[512]; int off = 0;
    for (int i = 0; i < n && off < (int)sizeof(line) - 4; i++)
        off += _snprintf(line + off, sizeof(line) - off, "%02x", buf[i]);
    line[off] = 0;
    Lf("%s @%llx(%d)：%s", tag, (unsigned long long)addr, n, line);
}

/* ---- 断点安装/卸载 ---- */
static void arm_thread(HANDLE th, int on) {
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(th, &c)) return;
    if (on && g_target) {
        c.Dr0 = (DWORD64)(ULONG_PTR)g_target;
        c.Dr7 |= 0x1;                 /* L0 */
        c.Dr7 &= ~(0x3ULL << 16);     /* RW0=exec */
        c.Dr7 &= ~(0xFULL << 16);     /* LEN0 */
        c.Dr6 = 0;
    } else {
        c.Dr0 = 0; c.Dr1 = 0; c.Dr2 = 0; c.Dr3 = 0; c.Dr7 = 0; c.Dr6 = 0;
    }
    SetThreadContext(th, &c);
}

static void each_thread(void (*fn)(HANDLE, int), int on) {
    static DWORD seen[2048];
    static int nseen = 0;
    static CRITICAL_SECTION cs;
    static int inited = 0;
    if (!inited) { InitializeCriticalSection(&cs); inited = 1; }
    if (on == 0) { EnterCriticalSection(&cs); nseen = 0; LeaveCriticalSection(&cs); }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te; te.dwSize = sizeof(te);
    DWORD me = GetCurrentProcessId(), self = GetCurrentThreadId();
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != me || te.th32ThreadID == self) continue;
            if (on) {
                int s = 0;
                EnterCriticalSection(&cs);
                for (int i = 0; i < nseen; i++) if (seen[i] == te.th32ThreadID) { s = 1; break; }
                LeaveCriticalSection(&cs);
                if (s) continue;
            }
            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                   THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!th) continue;
            SuspendThread(th);
            fn(th, on);
            ResumeThread(th);
            CloseHandle(th);
            if (on) {
                EnterCriticalSection(&cs);
                if (nseen < (int)(sizeof(seen)/sizeof(seen[0]))) seen[nseen++] = te.th32ThreadID;
                LeaveCriticalSection(&cs);
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

/* ---- VEH ---- */
static LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* c = ep->ContextRecord;
    if ((PVOID)(ULONG_PTR)c->Rip != g_target) return EXCEPTION_CONTINUE_SEARCH;

    LONG n = InterlockedIncrement(&g_hits);
    if (n > MAX_LOG) {
        c->EFlags |= 0x10000;
        if (n == MAX_LOG + 1) { g_stop_arm = 1; L("[cap] 已抓满，开始卸断点"); }
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    ULONG_PTR handler = (ULONG_PTR)c->Rcx;
    ULONG_PTR vtable = 0, impl = 0;
    int vok = RP((void*)handler, &vtable, sizeof(vtable)) && vtable;
    if (vok) { if (!RP((void*)(vtable + 0xc8), &impl, sizeof(impl))) impl = 0; }

    char cmd[200] = { 0 };
    int cok = read_std_string((ULONG_PTR)c->Rdx, cmd, sizeof(cmd));

    ULONG_PTR a5 = 0; RP((void*)(ULONG_PTR)(c->Rsp + 0x28), &a5, sizeof(a5));
    ULONG_PTR ret = 0; RP((void*)(ULONG_PTR)c->Rsp, &ret, sizeof(ret));

    /* 是否新 vtable？ */
    int fresh = 0;
    for (int i = 0; i < g_nvt; i++) if (g_vt[i] == vtable) { fresh = 0; break; }
    if (!fresh) {
        LONG k = g_nvt;
        if (k < MAXVT) { g_vt[k] = vtable; g_nvt = k + 1; fresh = 1; }
    }

    Lf("[hit #%ld] tid=%lu cmd=%s", n, (unsigned long)GetCurrentThreadId(), cok ? cmd : "<空>");
    Lf("    handler=%llx vtable=%llx impl(+0xc8)=%llx r8=%llx r9=%llx a5=%llx ret=%llx wbase=%llx",
       (unsigned long long)handler, (unsigned long long)vtable, (unsigned long long)impl,
       (unsigned long long)c->R8, (unsigned long long)c->R9, (unsigned long long)a5,
       (unsigned long long)ret, (unsigned long long)g_wbase);

    if (fresh) {
        Lf("    ★ 新 vtable=%llx → impl=%llx (impl-wbase=0x%llx)  cmd样本=%s",
           (unsigned long long)vtable, (unsigned long long)impl,
           (unsigned long long)(impl - g_wbase), cok ? cmd : "<空>");
        hexdump("    handler[0..0x60]", handler, 0x60, 0x60);
        hexdump("    vtable[0..0x120]", vtable, 0x120, 0x120);   /* 含 +0xc8 槽 */
        hexdump("    a5 obj", a5, 0x40, 0x40);
        if (a5) { ULONG_PTR p10 = 0; if (RP((void*)(a5 + 0x10), &p10, sizeof(p10))) hexdump("    [a5+0x10] payload", p10, 0x40, 0x40); }
    }

    c->EFlags |= 0x10000;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static DWORD WINAPI watcher(LPVOID p) {
    (void)p;
    while (1) {
        if (!g_disarmed && g_stop_arm) { each_thread(arm_thread, 0); g_disarmed = 1; L("[done] 断点已全部卸下"); }
        if (!g_stop_arm) each_thread(arm_thread, 1);
        Sleep(1500);
    }
    return 0;
}

static DWORD WINAPI worker(LPVOID p) {
    (void)p;
    HMODULE w = NULL;
    for (int i = 0; i < 40 && !w; i++) { w = GetModuleHandleW(L"wrapper.node"); if (!w) Sleep(250); }
    if (!w) { L("[fatal] wrapper.node 不在本进程"); return 0; }
    g_wbase = (ULONG_PTR)w;
    g_target = (PVOID)((unsigned char*)w + THUNK_RVA);

    Lf("=== sso_recv_probe 启动 pid=%lu wrapper=%p thunk=%p(RVA 0x%llx) ===",
       (unsigned long)GetCurrentProcessId(), (void*)w, g_target, (unsigned long long)THUNK_RVA);

    AddVectoredExceptionHandler(1, veh);
    each_thread(arm_thread, 1);
    CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hi, DWORD reason, LPVOID r) {
    (void)hi; (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hi);
        CreateThread(NULL, 0, worker, NULL, 0, NULL);
    }
    return TRUE;
}
