/* test_locate.c —— 实证 v2 的定位能力（fallback 的核心）
 * 在真实进程里：解析 wrapper PE → 用 "SendSSORequestInternal" 定位
 * 期望结果：0x765d70（官方真发包函数，已由 .pdata 确认）
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"
#include "sl2_locate.h"

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    char b[300];
    if (!w) { guard_log("[locate] no wrapper"); return 0; }

    static sl2_pe_t pe;
    if (!sl2_parse_pe((unsigned char*)w, &pe)) { guard_log("[locate] pe parse failed"); return 0; }
    _snprintf(b, sizeof(b), "[locate] pe ok: text=0x%x rdata=0x%x", pe.textRva, pe.rdataRva);
    guard_log(b);

    const char* anchors[] = {
        "SendSSORequestInternal",
        "SendSSORequest cmd={} req_size={}",
        ".?AVMSFService@nt@@",
        "OnLoginSuccess uin: "
    };
    for (int i = 0; i < 4; i++) {
        uint32_t rva = sl2_locate_fn_rva(&pe, anchors[i]);
        if (rva) {
            _snprintf(b, sizeof(b), "[locate] '%s' -> rva 0x%x (expect ~0x765d70 for #1)",
                      anchors[i], rva);
        } else {
            _snprintf(b, sizeof(b), "[locate] '%s' -> NOT FOUND", anchors[i]);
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
