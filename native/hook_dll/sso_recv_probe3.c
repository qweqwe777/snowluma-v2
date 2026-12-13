/* sso_recv_probe3.c —— 修正 std::string 布局后只读抓 SSO 投递（2026-12-13）
 *
 * 本构建的 __qq::std::string 布局（由 assign 0x1807ab4d0 反汇编确认）：
 *   短串(len<0x17)：[0]=len*2（偶数），内容在 +1
 *   长串(len>=0x17)：[0]&1=1，[+0x08]=len，[+0x10]=ptr
 * 之前 probe2 用 [+0x18] 取 len → 长串全被误判为空。此版修正。
 *
 * 目标 thunk：wrapper RVA 0x4EA352（mov rax,[rcx]; mov rax,[rax+0xc8]; jmp rax）
 * 只对 rdx 解析出 "trpc."/"Oidb" 命令的命中做详细记录。
 * 产物：D:\SnowLuma-v2\test\sso-recv3.log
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
static volatile LONG  g_all = 0, g_sso = 0, g_stop_arm = 0, g_disarmed = 0;
static volatile ULONG_PTR g_wbase = 0;
#define MAX_SSO_LOG 200
#define MAXVT 24
static volatile ULONG_PTR g_vt[MAXVT];
static volatile LONG g_nvt = 0;

static void L(const char* s) {
    if (g_log == INVALID_HANDLE_VALUE)
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-recv3.log", FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void Lf(const char* fmt, ...) {
    char b[1024]; va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0; size_t n = strlen(b);
    if (n < sizeof(b) - 2) { b[n] = '\r'; b[n + 1] = '\n'; b[n + 2] = 0; }
    L(b);
}
static int RP(const void* addr, void* out, size_t n) {
    SIZE_T got = 0; if (!addr) return 0;
    return ReadProcessMemory(GetCurrentProcess(), addr, out, n, &got) && got == n;
}
/* 修正版：短串 [0]=len*2, 内容+1；长串 [+0x08]=len, [+0x10]=ptr */
static int read_std_string(ULONG_PTR p, char* out, int cap) {
    if (!p) return 0;
    unsigned char b0 = 0;
    if (!RP((void*)p, &b0, 1)) return 0;
    int len; ULONG_PTR src;
    if (b0 & 1) {
        unsigned long long l = 0; ULONG_PTR ptr = 0;
        if (!RP((void*)(p + 0x08), &l, sizeof(l))) return 0;
        if (!RP((void*)(p + 0x10), &ptr, sizeof(ptr))) return 0;
        len = (int)l; src = ptr;
        if (len <= 0 || len > 220 || !ptr) return 0;
    } else {
        len = (int)(b0 >> 1); src = p + 1;
        if (len <= 0 || len > 15) return 0;
    }
    if (len >= cap) len = cap - 1;
    if (!RP((void*)src, out, (size_t)len)) return 0;
    out[len] = 0;
    return 1;
}
static void hexdump(const char* tag, ULONG_PTR addr, int n) {
    if (!addr || n <= 0) return;
    unsigned char buf[256]; if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
    if (!RP((void*)addr, buf, (size_t)n)) { Lf("%s @%llx <不可读>", tag, (unsigned long long)addr); return; }
    char line[640]; int off = 0;
    for (int i = 0; i < n && off < (int)sizeof(line) - 4; i++)
        off += _snprintf(line + off, sizeof(line) - off, "%02x", buf[i]);
    line[off] = 0;
    Lf("%s @%llx(%d)：%s", tag, (unsigned long long)addr, n, line);
}
static void arm_thread(HANDLE th, int on) {
    CONTEXT c; memset(&c, 0, sizeof(c)); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(th, &c)) return;
    if (on && g_target) {
        c.Dr0 = (DWORD64)(ULONG_PTR)g_target; c.Dr7 |= 0x1;
        c.Dr7 &= ~(0x3ULL << 16); c.Dr7 &= ~(0xFULL << 16); c.Dr6 = 0;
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

    char cmd[220] = { 0 };
    int cok = read_std_string((ULONG_PTR)c->Rdx, cmd, sizeof(cmd));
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

    Lf("[sso #%ld] cmd=%s", n, cmd);
    Lf("    handler=%llx vtable=%llx impl=%llx ret=%llx implRVA=0x%llx vtRVA=0x%llx retRVA=0x%llx",
       (unsigned long long)handler, (unsigned long long)vtable, (unsigned long long)impl,
       (unsigned long long)ret, (unsigned long long)(impl - g_wbase),
       (unsigned long long)(vtable - g_wbase), (unsigned long long)(ret - g_wbase));
    Lf("    r8=%llx r9=%llx a5=%llx", (unsigned long long)c->R8, (unsigned long long)c->R9, (unsigned long long)a5);

    static char seen_cmd[80][220]; static int nsc = 0; static CRITICAL_SECTION cs2; static int i2 = 0;
    if (!i2) { InitializeCriticalSection(&cs2); i2 = 1; }
    int dup = 0;
    EnterCriticalSection(&cs2);
    for (int i = 0; i < nsc; i++) if (strcmp(seen_cmd[i], cmd) == 0) { dup = 1; break; }
    if (!dup && nsc < 80) { strncpy(seen_cmd[nsc], cmd, 219); seen_cmd[nsc][219] = 0; nsc++; }
    LeaveCriticalSection(&cs2);
    if (!dup) {
        Lf("  ★ 新 cmd=%s → vtable(RVA)=0x%llx impl(RVA)=0x%llx",
           cmd, (unsigned long long)(vtable - g_wbase), (unsigned long long)(impl - g_wbase));
        hexdump("  handler[0..0x80]", handler, 0x80);
        hexdump("  vtable[0..0x120]", vtable, 0x120);
        hexdump("  r8 obj", (ULONG_PTR)c->R8, 0x40);
        hexdump("  r9 obj", (ULONG_PTR)c->R9, 0x40);
        hexdump("  a5 obj", a5, 0x40);
    }
    if (g_nvt >= 6 || n >= MAX_SSO_LOG) g_stop_arm = 1;
    c->EFlags |= 0x10000;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI watcher(LPVOID p) {
    (void)p;
    while (1) {
        if (!g_disarmed && g_stop_arm) { each_thread(arm_thread, 0); g_disarmed = 1; L("[done] 断点已卸下"); }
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
    g_wbase = (ULONG_PTR)w; g_target = (PVOID)((unsigned char*)w + THUNK_RVA);
    Lf("=== sso_recv_probe3 pid=%lu wrapper=%p thunk=%p ===", (unsigned long)GetCurrentProcessId(), (void*)w, g_target);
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
