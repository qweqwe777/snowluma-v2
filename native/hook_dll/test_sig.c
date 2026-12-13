/* test_sig.c —— 验证特征码定位（纯扫描，不 hook） */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"
#include "sl2_sig.h"

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    char b[240];
    if (!w) { guard_log("[sig] no wrapper"); return 0; }

    const char* names[] = { "SendSSORequestInternal", "reply_sender", "write_pipe_frame",
                            "forward_main", "get_session" };
    for (int i = 0; i < 5; i++) {
        void* fn = sl2_sig_find(w, names[i]);
        if (fn) {
            _snprintf(b, sizeof(b), "[sig] %s -> rva 0x%llx", names[i],
                      (unsigned long long)((unsigned char*)fn - (unsigned char*)w));
        } else {
            _snprintf(b, sizeof(b), "[sig] %s -> NOT FOUND", names[i]);
        }
        guard_log(b);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
