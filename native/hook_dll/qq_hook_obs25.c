/* qq_hook_obs25.c —— hook 官方 DLL 的 reply 发送器 FUN_1800116e0，抓响应数据
 * 签名：FUN_1800116e0(pipeCtx, seq, statusStr*, bodyRef*)
 *   statusStr: {byte flag; 内联串 / +0x10 长串指针; +8 长度}
 *   bodyRef:   {begin, end}
 * 目的：确认响应 body 的真实长度/内容 → 给 v2 的 op4 用
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs25.log",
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
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY)))
        return 0;
    return (mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress)) >= len;
}

typedef void (*fn_t)(void*, unsigned, void*, void*);
static fn_t g_orig = NULL;
static volatile LONG g_n = 0;

static void my_116e0(void* pipeCtx, unsigned seq, void* statusStr, void* bodyRef) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 40) {
        char b[700]; int pos = 0;
        pos += _snprintf(b + pos, sizeof(b) - pos, "[25] reply#%ld ts=%lu seq=%u status=%p body=%p\r\n",
                         n, GetTickCount(), seq, statusStr, bodyRef);
        L(b);
        /* status 串 */
        if (is_readable(statusStr, 0x18)) {
            unsigned char* s = (unsigned char*)statusStr;
            const char* str = (s[0] & 1) ? *(const char**)(s + 0x10) : (const char*)(s + 1);
            size_t len = (s[0] & 1) ? *(size_t*)(s + 8) : (s[0] >> 1);
            if (str && len < 200) {
                pos = _snprintf(b, sizeof(b), "   msg(");
                for (size_t i = 0; i < len && i < 80; i++) {
                    unsigned char c = (unsigned char)str[i];
                    b[pos++] = (c >= 0x20 && c < 0x7f) ? c : '.';
                }
                _snprintf(b + pos, sizeof(b) - pos, ")\r\n");
                L(b);
            }
        }
        /* body */
        if (is_readable(bodyRef, 16)) {
            unsigned char* begin = *(unsigned char**)bodyRef;
            unsigned char* end = *((unsigned char**)bodyRef + 1);
            long len = (long)(end - begin);
            _snprintf(b, sizeof(b), "   body len=%ld ptr=%p\r\n", len, begin);
            L(b);
            if (len > 0 && len < 2000 && is_readable(begin, (size_t)len)) {
                pos = _snprintf(b, sizeof(b), "   body hex: ");
                for (long i = 0; i < len && i < 64; i++)
                    pos += _snprintf(b + pos, sizeof(b) - pos, "%02x", begin[i]);
                pos += _snprintf(b + pos, sizeof(b) - pos, "\r\n");
                L(b);
            }
        }
    }
    g_orig(pipeCtx, seq, statusStr, bodyRef);
}

static void* find_official(void) {
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* addr = 0;
    static const unsigned char needle[] = { 'q','q','_','h','o','o','k','.','d','l','l',0 };
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE |
            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) && mbi.RegionSize < 0x8000000) {
            unsigned char* s = (unsigned char*)mbi.BaseAddress;
            unsigned char* e = s + mbi.RegionSize;
            for (unsigned char* p = s; p + sizeof(needle) <= e; p++) {
                if (memcmp(p, needle, sizeof(needle)) == 0) {
                    unsigned char* base = p - 0x73ca2;
                    if (is_readable(base, 2) && base[0] == 'M' && base[1] == 'Z') return base;
                }
            }
        }
        addr = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
    }
    return NULL;
}

static void init(void) {
    void* base = find_official();
    char b[160];
    _snprintf(b, sizeof(b), "[obs25] official=%p\r\n", base);
    L(b);
    if (!base) return;
    if (MH_Initialize() != MH_OK) return;
    void* t = (void*)((unsigned char*)base + 0x116e0);
    if (MH_CreateHook(t, (void*)&my_116e0, (void**)&g_orig) != MH_OK) { L("[obs25] create fail\r\n"); return; }
    if (MH_EnableHook(t) != MH_OK) { L("[obs25] enable fail\r\n"); return; }
    L("[obs25] hooked FUN_1800116e0 (reply sender)\r\n");
}

static DWORD WINAPI th(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
