/* qq_hook_obs21.c —— 抓响应：hook wrapper+0x2334（FUN_180325ae8 写入的 replyState 回调）
 * 依据：FUN_180325ae8 把 p2+0x10 设为 &UNK_180002334 —— 响应到达时 wrapper 调它。
 * 目标：确认调用时机 + 参数结构（哪一个是响应 body）。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs21.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static int is_readable(const void* p, size_t len) {
    if (!p) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)))
        return 0;
    return (mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress)) >= len;
}
static void hexdump(const char* tag, const void* p, size_t len) {
    if (!is_readable(p, len)) return;
    char b[600]; int pos = 0;
    pos += _snprintf(b + pos, sizeof(b) - pos, "%s %p: ", tag, p);
    const unsigned char* u = (const unsigned char*)p;
    for (size_t i = 0; i < len && i < 48; i++)
        pos += _snprintf(b + pos, sizeof(b) - pos, "%02x", u[i]);
    pos += _snprintf(b + pos, sizeof(b) - pos, "\r\n");
    L(b);
}

/* UNK_180002334 的签名未知，按 6 参数（FUN_180325ae8 调用形态）兼容 */
typedef long long (*fn6_t)(void*, void*, void*, void*, void*, void*);
static fn6_t g_orig = NULL;
static volatile LONG g_n = 0;

static long long __fastcall my_2334(void* a1, void* a2, void* a3, void* a4, void* a5, void* a6) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 30) {
        char b[320];
        _snprintf(b, sizeof(b), "[obs21] #%ld ts=%lu a1=%p a2=%p a3=%p a4=%p a5=%p a6=%p\r\n",
                  n, GetTickCount(), a1, a2, a3, a4, a5, a6);
        L(b);
        /* 常见的「body+len」形态：试几个参数做 hexdump */
        hexdump("  a1", a1, 32);
        hexdump("  a3", a3, 32);
        hexdump("  a5", a5, 32);
    }
    return g_orig(a1, a2, a3, a4, a5, a6);
}

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    void* t = (void*)((unsigned char*)w + 0x2334);
    if (MH_CreateHook(t, (void*)&my_2334, (void**)&g_orig) != MH_OK) { L("[obs21] create fail\r\n"); return; }
    if (MH_EnableHook(t) != MH_OK) { L("[obs21] enable fail\r\n"); return; }
    L("[obs21] hooked wrapper+0x2334\r\n");
}

static DWORD WINAPI th(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
