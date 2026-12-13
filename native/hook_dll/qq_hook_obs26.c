/* qq_hook_obs26.c —— 拿响应：hook dispatcher 的 LAB_180001aa0（0x1aa0），dump 参数
 * 结论依据：v2 已把 dispatch[5] 构造的 replyState 传给 0x7788b0，
 *           响应到达时 dispatcher 的 0x1aa0 被调用，数据在参数里。
 * 一句话：hook 一个地址，看参数。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"
#include "crash_guard.h"
#include <psapi.h>

static int readable(const void* p, size_t len) {
    if (!p) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY)))
        return 0;
    return (mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress)) >= len;
}

typedef void (*fn6_t)(void*, void*, void*, void*, void*, void*);
static fn6_t g_orig = NULL;
static volatile LONG g_n = 0;

static void report(const char* tag, void* p, size_t maxLen) {
    if (!readable(p, 16)) return;
    char b[600]; int pos = 0;
    pos += _snprintf(b + pos, sizeof(b) - pos, "  %s @%p: ", tag, p);
    const unsigned char* u = (const unsigned char*)p;
    for (size_t i = 0; i < maxLen && i < 40; i++)
        pos += _snprintf(b + pos, sizeof(b) - pos, "%02x", u[i]);
    pos += _snprintf(b + pos, sizeof(b) - pos, "  |");
    for (size_t i = 0; i < maxLen && i < 40; i++) {
        unsigned char c = u[i];
        pos += _snprintf(b + pos, sizeof(b) - pos, "%c", (c >= 0x20 && c < 0x7f) ? c : '.');
    }
    pos += _snprintf(b + pos, sizeof(b) - pos, "|\r\n");
    guard_log(b);
}

static void __fastcall my_1aa0(void* a1, void* a2, void* a3, void* a4, void* a5, void* a6) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 20) {
        char b[300];
        _snprintf(b, sizeof(b), "[26] 1aa0 #%ld ts=%lu a1=%p a2=%p a3=%p a4=%p a5=%p a6=%p\r\n",
                  n, GetTickCount(), a1, a2, a3, a4, a5, a6);
        guard_log(b);
        report("a1", a1, 32);
        report("a2", a2, 32);
        report("a3", a3, 32);
        report("a4", a4, 32);
    }
    g_orig(a1, a2, a3, a4, a5, a6);
}

/* dispatcher 是 slr*.tmp（LoadLibrary 加载的临时文件），按模块名找 */
static void* find_dispatcher(void) {
    HMODULE mods[1024];
    DWORD need = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need)) return NULL;
    int n = need / sizeof(HMODULE);
    for (int i = 0; i < n; i++) {
        wchar_t path[MAX_PATH] = {0};
        GetModuleFileNameW(mods[i], path, MAX_PATH);
        if (wcsstr(path, L"slr") != NULL || wcsstr(path, L"dispatch") != NULL)
            return mods[i];
    }
    return NULL;
}

static void init(void) {
    crash_guard_install();
    void* d = find_dispatcher();
    char b[200];
    _snprintf(b, sizeof(b), "[obs26] dispatcher=%p\r\n", d);
    guard_log(b);
    if (!d) return;
    if (MH_Initialize() != MH_OK) return;
    void* t = (void*)((unsigned char*)d + 0x1aa0);
    if (MH_CreateHook(t, (void*)&my_1aa0, (void**)&g_orig) != MH_OK) { guard_log("[obs26] create fail"); return; }
    if (MH_EnableHook(t) != MH_OK) { guard_log("[obs26] enable fail"); return; }
    guard_log("[obs26] hooked dispatcher+0x1aa0");
}

static DWORD WINAPI th(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
