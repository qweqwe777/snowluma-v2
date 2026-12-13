/* qq_hook_obs8.c —— 专盯发包函数 0x7788b0，dump 请求结构完整布局
 * 目的：确定 a2 各字段语义（+0x00 标志 / +0x08 长度 / +0x20 cmd 串 / +0x10 指针目标）
 * 只读观测，不改行为。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;

static void log_open(void) {
    if (!g_log) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs8.log",
                            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void hexdump(const char* tag, const void* p, size_t len) {
    if (!p) return;
    char buf[600]; int pos = 0;
    pos += _snprintf(buf + pos, sizeof(buf) - pos, "%s ptr=%p\r\n", tag, p);
    L(buf);
    const unsigned char* b = (const unsigned char*)p;
    for (size_t i = 0; i < len; i += 32) {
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
    if (n <= 20) {
        char tag[80];
        _snprintf(tag, sizeof(tag), "=== call#%ld ===", n);
        L(tag);
        hexdump("[a2 struct]", a2, 0x80);
        if (a2) {
            void* p10 = *(void**)((unsigned char*)a2 + 0x10);
            if (p10) hexdump("[a2+0x10 target]", p10, 0x80);
            void* p20 = *(void**)((unsigned char*)a2 + 0x18);
            if (p20 && p20 != p10) hexdump("[a2+0x18 target]", p20, 0x40);
        }
        hexdump("[a3 struct]", a3, 0x40);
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
    _snprintf(buf, sizeof(buf), "[obs8] hooked wrapper+0x7788b0 base=%p\r\n", (void*)w);
    L(buf);
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
