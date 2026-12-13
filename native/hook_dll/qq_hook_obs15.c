/* qq_hook_obs15.c —— 定位回包回调：hook 回调虚表 4 个方法（只记调用，不读内容）
 * 虚表 0x41b5898 = [0x1f4f0, 0x5f820, 0xd9fcb0, 0x1fe0]
 * 期望：QQ 发请求后收到响应时，其中一个方法被调用 → 那就是回包入口。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs15.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

typedef long long (*fn2_t)(long long, long long);
static fn2_t o_1f4f0, o_5f820, o_d9fcb0, o_1fe0;
static volatile LONG n1, n2, n3, n4;

#define TRAMP(idx, target_rva) \
    static long long __fastcall h_##idx(long long a1, long long a2) { \
        char b[128]; \
        _snprintf(b, sizeof(b), "[15] %s called ts=%lu a1=%p a2=%p\r\n", #target_rva, GetTickCount(), (void*)a1, (void*)a2); \
        L(b); \
        return ((fn2_t)o_##idx)(a1, a2); \
    }

TRAMP(1f4f0, 0x1f4f0)
TRAMP(5f820, 0x5f820)
TRAMP(d9fcb0, 0xd9fcb0)
TRAMP(1fe0, 0x1fe0)

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    struct { unsigned long rva; void* det; void** orig; } T[] = {
        { 0x1f4f0, (void*)&h_1f4f0, (void**)&o_1f4f0 },
        { 0x5f820, (void*)&h_5f820, (void**)&o_5f820 },
        { 0xd9fcb0, (void*)&h_d9fcb0, (void**)&o_d9fcb0 },
        { 0x1fe0, (void*)&h_1fe0, (void**)&o_1fe0 },
    };
    char b[160];
    for (int i = 0; i < 4; i++) {
        void* t = (void*)((unsigned char*)w + T[i].rva);
        if (MH_CreateHook(t, T[i].det, T[i].orig) == MH_OK && MH_EnableHook(t) == MH_OK) {
            _snprintf(b, sizeof(b), "[obs15] hooked 0x%lx\r\n", T[i].rva);
            L(b);
        } else {
            _snprintf(b, sizeof(b), "[obs15] failed 0x%lx\r\n", T[i].rva);
            L(b);
        }
    }
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
