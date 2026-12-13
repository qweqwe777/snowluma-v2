/* qq_hook_obs9.c —— 篡改实验：验证能否改掉 0x7788b0 的请求 cmd（同进程注入，无需重登）
 *
 * 背景：obs8 确认 cmd 内联在 a2+0x10 对象首址（≤31 字符）。
 * 实验：把 "OidbSvcTrpcTcp.0x9154_1" 等长改成 "OidbSvcTrpcTcp.0x9154_9"（不存在的命令）。
 *   若篡改生效 → QQ 侧该请求失败（日志报错），我们拿到「可篡改」的铁证；
 *   若无效 → 说明有校验或副本，回到「换请求对象」路线。
 * 安全性：只改我们自己观测到的请求，不改登录/心跳；失败最多是那一类请求报错。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs9.log",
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

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    InterlockedIncrement(&g_hits);
    char buf[256];
    if (a2) {
        void* req = *(void**)((unsigned char*)a2 + 0x10);
        if (req) {
            char* cmd = (char*)req;
            /* 只处理已知命令，等长替换（保持长度一致，零风险） */
            if (_strnicmp(cmd, "OidbSvcTrpcTcp.0x9154_1", 24) == 0) {
                LONG n = InterlockedIncrement(&g_patched);
                if (n <= 5) {
                    _snprintf(buf, sizeof(buf), "[obs9] PATCH #%ld cmd=%s -> 0x9154_9\r\n", n, cmd);
                    L(buf);
                    memcpy(cmd + 20, "9", 1);   /* 0x9154_1 -> 0x9154_9（末位，等长） */
                }
            } else {
                if (g_hits <= 10) {
                    _snprintf(buf, sizeof(buf), "[obs9] hit cmd=%s (no patch)\r\n", cmd);
                    L(buf);
                }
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
    _snprintf(buf, sizeof(buf), "[obs9] hooked wrapper+0x7788b0 base=%p\r\n", (void*)w);
    L(buf);
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
