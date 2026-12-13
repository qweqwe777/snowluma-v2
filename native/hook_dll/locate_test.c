/* locate_test.c —— 验证版本无关定位：按 "SendSSORequest" 找发包函数 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "sl2_locate.h"

static void logl(const char* s) {
    HANDLE f = CreateFileA("D://SnowLuma-v2//test//locate.log", FILE_APPEND_DATA,
        FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(f, s, (DWORD)strlen(s), &w, NULL);
    CloseHandle(f);
}

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    char b[256];
    if (!w) { logl("[locate] no wrapper\r\n"); return 0; }
    sl2_pe_t pe;
    int ok = sl2_parse_pe((unsigned char*)w, &pe);
    _snprintf(b, sizeof(b), "[locate] pe=%d text=0x%zx rdata=0x%zx pdata=0x%zx\r\n",
              ok, pe.textRva, pe.rdataRva, pe.pdataRva);
    logl(b);
    if (!ok) return 0;

    const char* markers[] = { "SendSSORequest", "SendSSORequest cmd={} req_size={}" };
    for (int i = 0; i < 2; i++) {
        uint32_t strRva = sl2_find_string(&pe, markers[i]);
        uint32_t fnRva = sl2_locate_fn_rva(&pe, markers[i]);
        _snprintf(b, sizeof(b), "[locate] '%s' strRva=0x%x fnRva=0x%x\r\n",
                  markers[i], strRva, fnRva);
        logl(b);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
