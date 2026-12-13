/* qq_hook_obs7.c —— 终极观测：挂 ctx 全部 14 个 wrapper 代码槽
 * 记录每次调用的：哪个槽（RVA）、调用者返回地址归属（snowluma 区 = 官方主动调；wrapper 区 = QQ 自己调）、
 * 参数 a2 前 64 字节。单 MinHook 实例管理多目标，避免多副本覆盖。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"
#include "pipe_protocol.h"

static void init_hook(void);

static HANDLE g_logF = NULL;
static volatile LONG g_initDone = 0;

static void log_open(void) {
    if (!g_logF) {
        g_logF = CreateFileA("D:\\SnowLuma-v2\\test\\obs7.log",
                             FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
}

static void log_line(const char* s) {
    log_open();
    if (g_logF == INVALID_HANDLE_VALUE || !g_logF) return;
    DWORD w;
    WriteFile(g_logF, s, (DWORD)strlen(s), &w, NULL);
}

static void log_hex(const char* tag, const void* p, size_t len) {
    log_open();
    if (g_logF == INVALID_HANDLE_VALUE || !g_logF || !p) return;
    char line[512];
    int pos = _snprintf(line, sizeof(line), "%s ptr=%p: ", tag, p);
    const unsigned char* b = (const unsigned char*)p;
    for (size_t i = 0; i < len && pos < (int)sizeof(line) - 4; i++)
        pos += _snprintf(line + pos, sizeof(line) - pos, "%02x", b[i]);
    pos += _snprintf(line + pos, sizeof(line) - pos, "\r\n");
    DWORD w;
    WriteFile(g_logF, line, pos, &w, NULL);
}

/* 每个槽的 trampoline 原函数 */
static void* g_orig[16];
static unsigned long g_slotRva[16];
static int g_nTargets = 0;
static HMODULE g_wrapper = NULL;
static void* g_snowBase = NULL;
static void* g_snowEnd = NULL;

/* 统一 trampoline 生成宏：记录 slot 序号 + returnAddress 归属 + a2 内容 */
#define MAKE_TRAMP(N) \
    static void __fastcall tramp_##N(long long a1, void* a2, void* a3, void* a4, void* a5) { \
        char line[128]; \
        void* ra = __builtin_return_address(0); \
        const char* who = "QQ"; \
        if (g_snowBase && (char*)ra >= (char*)g_snowBase && (char*)ra < (char*)g_snowEnd) who = "OFFICIAL"; \
        int n = _snprintf(line, sizeof(line), "[slot%d rva=%lx] caller=%s ra=%p a1=%p\r\n", \
                          N, g_slotRva[N], who, ra, (void*)a1); \
        log_open(); \
        if (g_logF && g_logF != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(g_logF, line, n, &w, NULL); } \
        if (a2) log_hex("  a2", a2, 64); \
        if (a3) log_hex("  a3", a3, 32); \
        ((void (*)(long long, void*, void*, void*, void*))g_orig[N])(a1, a2, a3, a4, a5); \
    }

MAKE_TRAMP(0)
MAKE_TRAMP(1)
MAKE_TRAMP(2)
MAKE_TRAMP(3)
MAKE_TRAMP(4)
MAKE_TRAMP(5)
MAKE_TRAMP(6)
MAKE_TRAMP(7)
MAKE_TRAMP(8)
MAKE_TRAMP(9)
MAKE_TRAMP(10)
MAKE_TRAMP(11)
MAKE_TRAMP(12)
MAKE_TRAMP(13)

static const unsigned long kTargets[] = {
    0x765d70, 0x7611b2, 0x761094, 0x77536a, 0x77527c,
    0x7788b0, 0x778b16, 0x77c148, 0x7635bc, 0x776fde,
    0x75d013, 0x75cfe8, 0x75e5fa, 0x710ae8
};

static void* kTramps[16] = {
    tramp_0, tramp_1, tramp_2, tramp_3, tramp_4, tramp_5, tramp_6, tramp_7,
    tramp_8, tramp_9, tramp_10, tramp_11, tramp_12, tramp_13
};

static DWORD WINAPI hook_thread(LPVOID p) {
    (void)p;
    init_hook();
    return 0;
}

static void init_hook(void) {
    if (InterlockedCompareExchange(&g_initDone, 1, 0) != 0) return;

    g_wrapper = GetModuleHandleW(L"wrapper.node");
    if (!g_wrapper) return;

    /* 官方 DLL 范围（同进程内可能有多份 v2 观测副本，用 qq_hook.dll 串找自己的进程内实例——
     * 直接搜全部 r-- 区，取第一个命中） */
    log_open();
    char buf[160];
    int n = _snprintf(buf, sizeof(buf), "[obs7] init on wrapper base=%p\r\n", (void*)g_wrapper);
    if (g_logF && g_logF != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(g_logF, buf, n, &w, NULL); }

    if (MH_Initialize() != MH_OK) {
        log_line("[obs7] MH_Initialize failed\r\n");
        return;
    }

    for (int i = 0; i < (int)(sizeof(kTargets) / sizeof(kTargets[0])); i++) {
        void* target = (void*)((unsigned char*)g_wrapper + kTargets[i]);
        void* orig = NULL;
        MH_STATUS st = MH_CreateHook(target, kTramps[i], &orig);
        if (st == MH_OK) {
            g_orig[i] = orig;
            g_slotRva[i] = kTargets[i];
            if (MH_EnableHook(target) == MH_OK) {
                n = _snprintf(buf, sizeof(buf), "[obs7] hooked wrapper+0x%lx ok\r\n", kTargets[i]);
                if (g_logF && g_logF != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(g_logF, buf, n, &w, NULL); }
            }
        } else {
            n = _snprintf(buf, sizeof(buf), "[obs7] hook wrapper+0x%lx failed st=%d\r\n", kTargets[i], (int)st);
            if (g_logF && g_logF != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(g_logF, buf, n, &w, NULL); }
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        CreateThread(NULL, 0, hook_thread, NULL, 0, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_logF && g_logF != INVALID_HANDLE_VALUE) CloseHandle(g_logF);
    }
    return TRUE;
}

__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
