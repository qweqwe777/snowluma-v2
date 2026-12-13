/* qq_hook_obs10.c —— 篡改生效验证：把天气 SSO 命令末位改掉，看 QQ 是否 404
 * 靶子：trpc.qqweather.trpc_trpc_proxy.trpc_trpc_proxy.SsoGetWidgetWeather（高频）
 * 手法：等长改末字符（r -> X），写前用 VirtualProtect 确认/放开写权限。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs10.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

typedef void (*fn_t)(long long, void*, void*, void*);
static fn_t g_orig = NULL;
static volatile LONG g_hits = 0, g_patched = 0;

static int make_writable(void* p, size_t len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    DWORD old;
    if (mbi.Protect & (PAGE_READONLY | PAGE_EXECUTE_READ)) {
        return VirtualProtect(p, len, PAGE_READWRITE, &old) ? 1 : 0;
    }
    return 1;   /* 已可写 */
}

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    InterlockedIncrement(&g_hits);
    char buf[400];
    if (a2) {
        char* cmd = *(char**)((unsigned char*)a2 + 0x10);
        if (cmd) {
            if (strstr(cmd, "SsoGetWidgetWeather")) {
                LONG n = InterlockedIncrement(&g_patched);
                if (n <= 3) {
                    _snprintf(buf, sizeof(buf), "[obs10] PATCH #%ld before=%s\r\n", n, cmd);
                    L(buf);
                    size_t len = strlen(cmd);
                    if (len > 3 && make_writable(cmd, len + 1)) {
                        cmd[len - 1] = 'X';   /* Weather -> WeatheX */
                        _snprintf(buf, sizeof(buf), "[obs10] PATCH after =%s\r\n", cmd);
                        L(buf);
                    } else {
                        L("[obs10] cmd not writable, skip\r\n");
                    }
                }
            } else if (g_hits <= 6) {
                _snprintf(buf, sizeof(buf), "[obs10] hit=%s\r\n", cmd);
                L(buf);
            }
        }
    }
    g_orig(a1, a2, a3, a4);
}

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    void* target = (void*)((unsigned char*)w + 0x7788b0);
    if (MH_CreateHook(target, (void*)&my_7788b0, (void**)&g_orig) != MH_OK) return;
    if (MH_EnableHook(target) != MH_OK) return;
    char buf[128];
    _snprintf(buf, sizeof(buf), "[obs10] hooked base=%p\r\n", (void*)w);
    L(buf);
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
