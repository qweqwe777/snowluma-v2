/* test_ctx.c —— 验证 sl2_parse_wrapper_pe（离线逻辑，运行时跑一次） */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"
#include "sl2_ctx.h"

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    char b[400];
    _snprintf(b, sizeof(b), "[ctx] wrapper=%p", w);
    guard_log(b);
    if (!w) return 0;

    sl2_ctx_t c;
    int ok = sl2_parse_wrapper_pe(w, &c);
    _snprintf(b, sizeof(b), "[ctx] parse=%d base=%p size=0x%llx pref=0x%llx",
              ok, c.slot[SL2_CTX_BASE],
              (unsigned long long)(uintptr_t)c.slot[SL2_CTX_SIZE],
              (unsigned long long)(uintptr_t)c.slot[SL2_CTX_PREFBASE]);
    guard_log(b);
    _snprintf(b, sizeof(b), "[ctx] text=%p sz=0x%llx  rdata=%p sz=0x%llx",
              c.slot[SL2_CTX_TEXT], (unsigned long long)(uintptr_t)c.slot[SL2_CTX_TEXTSZ],
              c.slot[SL2_CTX_RDATA], (unsigned long long)(uintptr_t)c.slot[SL2_CTX_RDATASZ]);
    guard_log(b);
    _snprintf(b, sizeof(b), "[ctx] exp=%p sz=0x%llx  imp=%p sz=0x%llx",
              c.slot[SL2_CTX_EXPORTS], (unsigned long long)(uintptr_t)c.slot[SL2_CTX_EXPORTSSZ],
              c.slot[SL2_CTX_IMPORTS], (unsigned long long)(uintptr_t)c.slot[SL2_CTX_IMPORTSSZ]);
    guard_log(b);
    /* 相对基址的 RVA，便于和 PE 文件对照 */
    if (ok) {
        unsigned char* base = (unsigned char*)w;
        _snprintf(b, sizeof(b), "[ctx] RVA: text=0x%llx rdata=0x%llx exp=0x%llx imp=0x%llx",
                  (unsigned long long)((unsigned char*)c.slot[SL2_CTX_TEXT] - base),
                  (unsigned long long)((unsigned char*)c.slot[SL2_CTX_RDATA] - base),
                  (unsigned long long)((unsigned char*)c.slot[SL2_CTX_EXPORTS] - base),
                  (unsigned long long)((unsigned char*)c.slot[SL2_CTX_IMPORTS] - base));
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
