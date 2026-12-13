/* qq_hook_obs12.c —— 定性 0x765d70：发请求 还是 收响应（带毫秒时间戳）
 * 与 obs11（0x7788b0，确定是发送）交叉比对：0x7788b0 先 = 0x765d70 是收包处理
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs12.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

typedef void (*fn_t)(long long, void*, void*, unsigned char, void*);
static fn_t g_orig = NULL;
static volatile LONG g_n = 0;

static void __fastcall my_765d70(long long a1, void* a2, void* a3, unsigned char a4, void* a5) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 40) {
        char buf[300];
        char* cmd = NULL;
        if (a2) cmd = *(char**)((unsigned char*)a2 + 0x10);
        _snprintf(buf, sizeof(buf), "[%lu] call#%ld 0x765d70 a2=%p cmd=%s\r\n",
                  GetTickCount(), n, a2, (cmd && (uintptr_t)cmd > 0x10000) ? cmd : "?");
        L(buf);
    }
    g_orig(a1, a2, a3, a4, a5);
}

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    void* target = (void*)((unsigned char*)w + 0x765d70);
    if (MH_CreateHook(target, (void*)&my_765d70, (void**)&g_orig) != MH_OK) return;
    if (MH_EnableHook(target) != MH_OK) return;
    L("[obs12] hooked 0x765d70\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
