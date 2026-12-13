/* sso_recv_probe2.c —— 方案 A：过滤出 SSO 命令投递，抓 [vtable+0xc8] 实现（2026-12-13）
 *
 * 0x4EA352 这个 +0xc8 thunk 是通用虚调用助手（别的接口也用）。
 * 只有 SSO 命令桩会满足：rdx = &std::string 且内容以 "trpc." / "Oidb" 开头。
 * 这里只对这类命中做详细记录，其余仅计数，避免被无关 0xc8 调用淹没。
 *
 * 命中即记录：handler=rcx、vtable=[rcx]、impl=[vtable+0xc8]、cmd、r8/r9/a5/ret，
 * 并 dump handler/受参对象，供静态反汇编对齐字段。
 * 抓到 6 个不同 vtable 或 200 次 SSO 命中后自动卸断点。
 *
 * 产物：D:\SnowLuma-v2\test\sso-recv2.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define THUNK_RVA   0x4EA352ULL

static PVOID  g_target = NULL;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static volatile LONG  g_all = 0;      /* 所有命中 */
static volatile LONG  g_sso = 0;      /* SSO 命令命中 */
static volatile LONG  g_stop_arm = 0;
static volatile LONG  g_disarmed = 0;
static volatile ULONG_PTR g_wbase = 0;
#define MAX_SSO_LOG 200
#define MAXVT 24

static volatile ULONG_PTR g_vt[MAXVT];
static volatile LONG g_nvt = 0;

static void L(const char* s) {
    if (g_log == INVALID_HANDLE_VALUE) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-recv2.log",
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
static int read_std_string(ULONG_PTR p, char* out, int cap) {
    if (!p) return 0;
    unsigned char b0 = 0;
    if (!RP((void*)p, &b0, 1)) return 0;
    int len, off = 0; ULONG_PTR src = p + 1;
    if (b0 & 1) {
        unsigned long long l = 0; ULONG_PTR ptr = 0;
        if (!RP((void*)(p + 0x10), &ptr, sizeof(ptr))) return 0;
        if (!RP((void*)(p + 0x18), &l, sizeof(l))) return 0;
        len = (int)l; src = ptr;
        if (len <= 0 || len > 200 || !ptr) return 0;
    } else {
        len = (int)(b0 >> 1);
        if (len <= 0 || len > 15) return 0;
    }
    if (len >= cap) len = cap - 1;
    if (!RP((void*)src, out, (size_t)len)) return 0;
    out[len] = 0;
    return 1;
}
static void hexdump(const char* tag, ULONG_PTR addr, int n) {
    if (!addr || n <= 0) return;
    unsigned char buf[256];
    if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
    if (!RP((void*)addr, buf, (size_t)n)) { Lf("%s @%llx <不可读>", tag, (unsigned long long)addr); return; }
    char line[640]; int off = 0;
    for (int i = 0; i < n && off < (int)sizeof(line) - 4; i++)
        off += _snprintf(line + off, sizeof(line) - off, "%02x", buf[i]);
    line[off] = 0;
    Lf("%s @%llx(%d)：%s", tag, (unsigned long long)addr, n, line);
}

static void arm_thread(HANDLE th, int on) {
    CONTEXT c; memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(th, &c)) return;
    if (on && g_target) {
        c.Dr0 = (DWORD64)(ULONG_PTR)g_target;
        c.Dr7 |= 0x1; c.Dr7 &= ~(0x3ULL << 16); c.Dr7 &= ~(0xFULL << 16); c.Dr6 = 0;
    } else { c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = 0; c.Dr7 = 0; c.Dr6 = 0; }
    SetThreadContext(th, &c);
}
static void each_thread(void (*fn)(HANDLE, int), int on) {
    static DWORD seen[2048]; static int nseen = 0; static CRITICAL_SECTION cs; static int inited = 0;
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
                int s = 0; EnterCriticalSection(&cs);
                for (int i = 0; i < nseen; i++) if (seen[i] == te.th32ThreadID) { s = 1; break; }
                LeaveCriticalSection(&cs); if (s) continue;
            }
            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!th) continue;
            SuspendThread(th); fn(th, on); ResumeThread(th); CloseHandle(th);
            if (on) { EnterCriticalSection(&cs); if (nseen < (int)(sizeof(seen)/sizeof(seen[0]))) seen[nseen++] = te.th32ThreadID; LeaveCriticalSection(&cs); }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* c = ep->ContextRecord;
    if ((PVOID)(ULONG_PTR)c->Rip != g_target) return EXCEPTION_CONTINUE_SEARCH;

    InterlockedIncrement(&g_all);

    char cmd[200] = { 0 };
    int cok = read_std_string((ULONG_PTR)c->Rdx, cmd, sizeof(cmd));

    /* 只认 SSO 命令串 */
    int is_sso = cok && (strncmp(cmd, "trpc.", 5) == 0 || strncmp(cmd, "Oidb", 4) == 0);
    if (!is_sso) { c->EFlags |= 0x10000; return EXCEPTION_CONTINUE_EXECUTION; }

    LONG n = InterlockedIncrement(&g_sso);
    if (n > MAX_SSO_LOG) { c->EFlags |= 0x10000; return EXCEPTION_CONTINUE_EXECUTION; }

    ULONG_PTR handler = (ULONG_PTR)c->Rcx, vtable = 0, impl = 0;
    int vok = RP((void*)handler, &vtable, sizeof(vtable)) && vtable;
    if (vok) { if (!RP((void*)(vtable + 0xc8), &impl, sizeof(impl))) impl = 0; }
    ULONG_PTR a5 = 0; RP((void*)(ULONG_PTR)(c->Rsp + 0x28), &a5, sizeof(a5));
    ULONG_PTR ret = 0; RP((void*)(ULONG_PTR)c->Rsp, &ret, sizeof(ret));

    int fresh = 1;
    for (int i = 0; i < g_nvt; i++) if (g_vt[i] == vtable) { fresh = 0; break; }
    if (fresh) { LONG k = g_nvt; if (k < MAXVT) { g_vt[k] = vtable; g_nvt = k + 1; } }

    Lf("[sso #%ld] cmd=%s handler=%llx vtable=%llx impl=%llx ret=%llx",
       n, cmd, (unsigned long long)handler, (unsigned long long)vtable,
       (unsigned long long)impl, (unsigned long long)ret);
    Lf("    r8=%llx r9=%llx a5=%llx implRVA=0x%llx vtRVA=0x%llx retRVA=0x%llx",
       (unsigned long long)c->R8, (unsigned long long)c->R9, (unsigned long long)a5,
       (unsigned long long)(impl - g_wbase), (unsigned long long)(vtable - g_wbase),
       (unsigned long long)(ret - g_wbase));

    /* 前若干条不同 (vtable,cmd) 才详细 dump，避免刷屏 */
    static char seen_cmd[64][80]; static int nsc = 0; static CRITICAL_SECTION cs2; static int i2 = 0;
    if (!i2) { InitializeCriticalSection(&cs2); i2 = 1; }
    int dup = 0;
    EnterCriticalSection(&cs2);
    for (int i = 0; i < nsc; i++) if (strcmp(seen_cmd[i], cmd) == 0 && i < 64) { dup = 1; break; }
    if (!dup && nsc < 64) { strncpy(seen_cmd[nsc], cmd, 79); seen_cmd[nsc][79] = 0; nsc++; }
    LeaveCriticalSection(&cs2);

    if (!dup) {
        Lf("  ★ 新 cmd=%s → vtable=%llx impl(RVA)=0x%llx ret(RVA)=0x%llx",
           cmd, (unsigned long long)vtable, (unsigned long long)(impl - g_wbase),
           (unsigned long long)(ret - g_wbase));
        hexdump("  handler[0..0x80]", handler, 0x80);
        hexdump("  vtable[0..0x120]", vtable, 0x120);
        hexdump("  r8 obj", (ULONG_PTR)c->R8, 0x40);
        hexdump("  r9 obj", (ULONG_PTR)c->R9, 0x40);
        hexdump("  a5 obj", a5, 0x40);
    }

    if (g_nvt >= 6 || n >= MAX_SSO_LOG) { g_stop_arm = 1; }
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
    Lf("=== sso_recv_probe2 pid=%lu wrapper=%p thunk=%p ===",
       (unsigned long)GetCurrentProcessId(), (void*)w, g_target);
    AddVectoredExceptionHandler(1, veh);
    each_thread(arm_thread, 1);
    CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    return 0;
}
BOOL WINAPI DllMain(HINSTANCE hi, DWORD reason, LPVOID r) {
    (void)hi; (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(hi); CreateThread(NULL, 0, worker, NULL, 0, NULL); }
    return TRUE;
}
