/* qq_hook_send.c —— 借壳发送框架（v2.4.5）
 *
 * 原理：hook 0x7788b0 拿到 QQ 自己构造的完整请求（a2 描述符 + 请求对象），
 *      把 cmd 换成 v2 想要的命令、body 换成 v2 数据，然后调原函数。
 *      → 借用 QQ 的会话/序列号/上下文，不需要自己构造结构。
 *
 * 安全阀：只在「白名单命令」（默认天气，QQ 定时刷新）上搭车，
 *        每条 QQ 请求最多搭 1 条 v2 请求，避免打乱 QQ 自身节奏。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\send.log",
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
static volatile LONG g_hits = 0, g_sent = 0;

/* v2 待发请求（由管道驱动；当前先硬编码一条验证用） */
static volatile LONG g_pending = 0;
static char g_pendingCmd[64] = "trpc.msg.register_proxy.RegisterProxy.SsoGroupMsgReadedReport";

static int make_writable(void* p, size_t len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    DWORD old;
    if (mbi.Protect & (PAGE_READONLY | PAGE_EXECUTE_READ))
        return VirtualProtect(p, len, PAGE_READWRITE, &old) ? 1 : 0;
    return 1;
}

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_hits);
    char buf[512];

    /* 只在「天气」这类 QQ 定时请求上搭车（白名单） */
    if (a2 && n <= 200) {
        void* req = *(void**)((unsigned char*)a2 + 0x10);
        if (req) {
            char* cmd = (char*)req;
            int isWeather = (strstr(cmd, "SsoGetWidgetWeather") != NULL);

            /* ① 观测：记录每条 QQ 请求的命令（前 30 条） */
            if (n <= 30) {
                _snprintf(buf, sizeof(buf), "[send] hit#%ld cmd=%s weather=%d pending=%ld\r\n",
                          n, cmd, isWeather, g_pending);
                L(buf);
            }

            /* ② 搭车：有 pending 且是天气请求 → 改 cmd 发 v2 的命令
             *    注意：这会打断 QQ 自己的天气刷新（测试号可接受） */
            if (isWeather && g_pending && InterlockedExchange(&g_pending, 0) == 1) {
                size_t oldLen = strlen(cmd);
                size_t newLen = strlen(g_pendingCmd);
                if (newLen <= 31 && make_writable(cmd, oldLen + 1)) {
                    /* 短命令可原位覆盖（内联区 ≤31 字符） */
                    memcpy(cmd, g_pendingCmd, newLen + 1);
                    _snprintf(buf, sizeof(buf), "[send] HIJACK #%ld %s -> %s (len %zu->%zu)\r\n",
                              ++g_sent, "weather", g_pendingCmd, oldLen, newLen);
                    L(buf);
                } else {
                    _snprintf(buf, sizeof(buf), "[send] hijack skipped (cmd too long: %zu > 31)\r\n", newLen);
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
    L("[send] hooked 0x7788b0, ready\r\n");
    /* 演示：等 3 秒后置一条 pending（借下一次天气请求搭车） */
    Sleep(3000);
    g_pending = 1;
    L("[send] pending=1 armed (will hijack next weather request)\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
__declspec(dllexport) void __cdecl snowluma_send_pending_v1(const char* cmd) {
    if (cmd && strlen(cmd) <= 31) { strncpy(g_pendingCmd, cmd, 63); g_pendingCmd[63] = 0; }
    g_pending = 1;
}
