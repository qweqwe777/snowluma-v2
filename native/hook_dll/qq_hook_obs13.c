/* qq_hook_obs13.c —— 确认请求结构：dump a2 全文 + a2[9] 指向的 body（a2[8] 长度）
 * 目标：拿到完整可复制的请求模板（cmd 内联 + body protobuf）
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs13.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void hexdump(const char* tag, const void* p, size_t len) {
    if (!p || !len) return;
    char buf[700]; int pos = 0;
    pos += _snprintf(buf + pos, sizeof(buf) - pos, "%s ptr=%p len=%zu\r\n", tag, p, len);
    L(buf);
    const unsigned char* b = (const unsigned char*)p;
    for (size_t i = 0; i < len && i < 256; i += 32) {
        pos = 0;
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "  +%03zx ", i);
        for (size_t j = 0; j < 32 && i + j < len; j++)
            pos += _snprintf(buf + pos, sizeof(buf) - pos, "%02x ", b[i + j]);
        pos += _snprintf(buf + pos, sizeof(buf) - pos, " |");
        for (size_t j = 0; j < 32 && i + j < len; j++) {
            unsigned char c = b[i + j];
            pos += _snprintf(buf + pos, sizeof(buf) - pos, "%c", (c >= 0x20 && c < 0x7f) ? c : '.');
        }
        pos += _snprintf(buf + pos, sizeof(buf) - pos, "|\r\n");
        L(buf);
    }
}

typedef void (*fn_t)(long long, void*, void*, void*);
static fn_t g_orig = NULL;
static volatile LONG g_n = 0;

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 12 && a2) {
        char t[80];
        _snprintf(t, sizeof(t), "=== call#%ld ts=%lu ===", n, GetTickCount());
        L(t);
        hexdump("[a2]", a2, 0x60);
        uint64_t* q = (uint64_t*)a2;
        uint64_t bodyLen = q[8], bodyPtr = q[9];
        if (bodyPtr > 0x10000 && bodyLen < 0x10000) {
            hexdump("[body]", (void*)bodyPtr, (size_t)bodyLen);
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
    L("[obs13] hooked\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
