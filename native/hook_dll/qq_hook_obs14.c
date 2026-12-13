/* qq_hook_obs14.c —— 安全版观测：dump 前全部 VirtualQuery 验证，绝不裸读
 * 依据：obs11 因把 a3[0] 当虚表指针裸读导致 QQ 崩溃（教训：读任意指针前必须验证）。
 * 目标结构（obs11 实证）：a2[0..2]=cmd 内联 / [8]=bodyLen / [9]=bodyPtr
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs14.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

/* 全内存可读校验：p 起 len 字节必须在已提交可读区 */
static int is_readable(const void* p, size_t len) {
    if (!p) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)))
        return 0;
    /* 不跨区边界（简化：要求整个范围在同一 mbi 区内） */
    size_t avail = mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress);
    return avail >= len;
}

static void hexdump(const char* tag, const void* p, size_t len) {
    if (!is_readable(p, len)) {
        char b[128];
        _snprintf(b, sizeof(b), "%s ptr=%p len=%zu NOT-READABLE (skipped)\r\n", tag, p, len);
        L(b);
        return;
    }
    char buf[700]; int pos = 0;
    pos += _snprintf(buf + pos, sizeof(buf) - pos, "%s ptr=%p len=%zu\r\n", tag, p, len);
    L(buf);
    const unsigned char* b = (const unsigned char*)p;
    for (size_t i = 0; i < len && i < 192; i += 32) {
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
    if (n <= 15 && is_readable(a2, 0x60)) {
        char t[96];
        _snprintf(t, sizeof(t), "=== call#%ld ts=%lu ===", n, GetTickCount());
        L(t);
        hexdump("[a2]", a2, 0x60);
        uint64_t* q = (uint64_t*)a2;
        if (q[9] > 0x10000 && q[8] > 0 && q[8] < 0x20000)
            hexdump("[body]", (void*)q[9], (size_t)q[8]);
        if (is_readable(a3, 0x40)) hexdump("[a3]", a3, 0x40);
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
    L("[obs14] hooked (safe-read)\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
