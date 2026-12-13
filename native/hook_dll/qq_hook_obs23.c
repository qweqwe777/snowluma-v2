/* qq_hook_obs23.c —— 定性 0x36fb910 / 0x36fbc60（批量 hook 命中的两个）
 * 记录：调用来源 ra（判断谁调）、参数、时间戳。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs23.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static const char* where(void* p, char* buf, size_t n) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    uintptr_t v = (uintptr_t)p, base = (uintptr_t)w;
    if (w && v >= base && v < base + 0x8000000ULL) {
        _snprintf(buf, n, "wrapper+0x%llx", (unsigned long long)(v - base));
        return buf;
    }
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) && mbi.Type == MEM_IMAGE) {
        char nm[MAX_PATH] = {0};
        GetModuleFileNameA((HMODULE)mbi.AllocationBase, nm, MAX_PATH);
        char* f = strrchr(nm, '\\');
        _snprintf(buf, n, "%s+0x%llx", f ? f + 1 : nm, (unsigned long long)(v - (uintptr_t)mbi.AllocationBase));
        return buf;
    }
    _snprintf(buf, n, "other/%p", p);
    return buf;
}

typedef void (*fn_t)(void*, void*, void*, void*);
typedef uint64_t (*fn_t4)(void*, void*, void*, void*);
static fn_t g_o1, g_o2;
static volatile LONG n1, n2;

static void hook1(void* a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&n1);
    if (n <= 40) {
        char b[300], t[96];
        _snprintf(b, sizeof(b), "[23] 0x36fb910 #%ld ts=%lu a1=%p a2=%p a3=%p a4=%p\r\n",
                  n, GetTickCount(), a1, a2, a3, a4);
        L(b);
    }
    g_o1(a1, a2, a3, a4);
}

static void hook2(void* a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&n2);
    if (n <= 40) {
        char b[300];
        _snprintf(b, sizeof(b), "[23] 0x36fbc60 #%ld ts=%lu a1=%p a2=%p a3=%p a4=%p\r\n",
                  n, GetTickCount(), a1, a2, a3, a4);
        L(b);
    }
    g_o2(a1, a2, a3, a4);
}

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    void* t1 = (void*)((unsigned char*)w + 0x36fb910);
    void* t2 = (void*)((unsigned char*)w + 0x36fbc60);
    int ok1 = (MH_CreateHook(t1, (void*)&hook1, (void**)&g_o1) == MH_OK && MH_EnableHook(t1) == MH_OK);
    int ok2 = (MH_CreateHook(t2, (void*)&hook2, (void**)&g_o2) == MH_OK && MH_EnableHook(t2) == MH_OK);
    char b[160];
    _snprintf(b, sizeof(b), "[obs23] hook1=%d hook2=%d (0x36fb910/0x36fbc60)\r\n", ok1, ok2);
    L(b);
}

static DWORD WINAPI th(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
