/* obs27 —— 最简：hook 官方 reply 发送器，只记参数，不读任何内存 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log;
static void L(const char* s) {
    if (!g_log) g_log = CreateFileA("D://SnowLuma-v2//test//obs27.log", FILE_APPEND_DATA,
        FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log && g_log != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL); }
}
typedef void (*fn4_t)(void*, unsigned, void*, void*);
static fn4_t g_orig;
static volatile LONG g_n;

static void my(void* a1, unsigned seq, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 30) {
        char b[200];
        _snprintf(b, sizeof(b), "[27] #%ld seq=%u a1=%p a3=%p a4=%p\r\n", n, seq, a1, a3, a4);
        L(b);
    }
    g_orig(a1, seq, a3, a4);
}

static void* find_official(void) {
    static const unsigned char needle[] = {'q','q','_','h','o','o','k','.','d','l','l',0};
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* addr = 0;
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE)) && mbi.RegionSize < 0x8000000) {
            unsigned char* s = (unsigned char*)mbi.BaseAddress, *e = s + mbi.RegionSize;
            for (unsigned char* p = s; p + sizeof(needle) <= e; p++) {
                if (memcmp(p, needle, sizeof(needle)) == 0) {
                    unsigned char* base = p - 0x73ca2;
                    MEMORY_BASIC_INFORMATION m2;
                    if (VirtualQuery(base, &m2, sizeof(m2)) && m2.State == MEM_COMMIT && base[0]=='M' && base[1]=='Z')
                        return base;
                }
            }
        }
        addr = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
    }
    return NULL;
}

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    void* base = find_official();
    char b[160];
    _snprintf(b, sizeof(b), "[obs27] official=%p\r\n", base);
    L(b);
    if (!base) return 0;
    if (MH_Initialize() != MH_OK) { L("[obs27] mh init fail\r\n"); return 0; }
    void* t = (void*)((unsigned char*)base + 0x116e0);
    if (MH_CreateHook(t, (void*)&my, (void**)&g_orig) != MH_OK) { L("[obs27] create fail\r\n"); return 0; }
    if (MH_EnableHook(t) != MH_OK) { L("[obs27] enable fail\r\n"); return 0; }
    L("[obs27] hooked 0x116e0 (params only)\r\n");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
