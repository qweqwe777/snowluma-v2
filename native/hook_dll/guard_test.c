/* guard_test.c —— 地面验证崩溃护栏：故意触发访问违例，看是否被捕获
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"

static void logf2(const char* s) {
    guard_log(s);
}

static DWORD WINAPI run(LPVOID p) {
    (void)p;
    crash_guard_install();
    logf2("=== guard test start ===");

    /* ① 正常调用（应正常返回） */
    if (crash_guard_enter()) {
        volatile int x = 42; x = x + 1;
        crash_guard_leave();
        logf2("case1 normal call: OK");
    }

    /* ② 空指针写（应被捕获并恢复） */
    if (crash_guard_enter()) {
        volatile int* pz = (int*)0;
        *pz = 1;                       /* 会崩 → 护栏捕获 */
        crash_guard_leave();
        logf2("case2 null write: NOT CAUGHT (BAD)");
    } else {
        logf2("case2 null write: caught & recovered (GOOD)");
    }

    /* ③ 空指针读 */
    if (crash_guard_enter()) {
        volatile int v = *(volatile int*)0x10;
        (void)v;
        crash_guard_leave();
        logf2("case3 null read: NOT CAUGHT (BAD)");
    } else {
        logf2("case3 null read: caught & recovered (GOOD)");
    }

    /* ④ 恢复后还能继续正常执行（关键） */
    if (crash_guard_enter()) {
        volatile int y = 7; y = y * 3;
        crash_guard_leave();
        logf2("case4 after recovery: still alive (GOOD)");
    }

    logf2("=== guard test end (process survived) ===");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, run, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
