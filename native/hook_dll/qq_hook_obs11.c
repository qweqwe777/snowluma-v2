/* qq_hook_obs11.c —— 追回包路径：深挖 0x7788b0 的 a3（回调结构）与 a2 全指针
 * 假设：a3 = {vtable, refcount, callback...}，回包经 callback 回来。
 * 手法：dump a3 全 0x100 + 追每个指针 2 层 + 记录指针归属（wrapper/官方/堆）。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs11.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
}
static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

static const char* where(void* p) {
    static char buf[128];
    if (!p) return "NULL";
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    uintptr_t v = (uintptr_t)p, base = (uintptr_t)w;
    if (v >= base && v < base + 0x8000000ULL) {
        _snprintf(buf, sizeof(buf), "wrapper+0x%llx", (unsigned long long)(v - base));
        return buf;
    }
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi))) {
        if (mbi.Type == MEM_IMAGE) {
            char name[MAX_PATH] = {0};
            GetModuleFileNameA((HMODULE)mbi.AllocationBase, name, MAX_PATH);
            char* f = strrchr(name, '\\');
            _snprintf(buf, sizeof(buf), "%s+0x%llx", f ? f + 1 : name,
                      (unsigned long long)(v - (uintptr_t)mbi.AllocationBase));
            return buf;
        }
        if (mbi.Type == MEM_PRIVATE) return "heap";
        return "other";
    }
    return "?";
}

typedef void (*fn_t)(long long, void*, void*, void*);
static fn_t g_orig = NULL;
static volatile LONG g_n = 0;

static void dump_ptrs(const char* tag, void* base, int count) {
    if (!base) return;
    char buf[256];
    for (int i = 0; i < count; i++) {
        void* v = ((void**)base)[i];
        _snprintf(buf, sizeof(buf), "  %s[%d] = %p  -> %s\r\n", tag, i, v, where(v));
        L(buf);
    }
}

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_n);
    if (n <= 8) {
        char buf[256];
        _snprintf(buf, sizeof(buf), "=== call#%ld a1=%p a2=%p a3=%p a4=%p ===\r\n", n, (void*)a1, a2, a3, a4);
        L(buf);
        /* a2 的所有指针 */
        if (a2) {
            dump_ptrs("a2", a2, 12);
            void* req = *(void**)((unsigned char*)a2 + 0x10);
            if (req) {
                _snprintf(buf, sizeof(buf), "  [req@a2+0x10] %p -> %s, cmd=%s\r\n", req, where(req), (char*)req);
                L(buf);
                dump_ptrs("req", req, 10);
            }
        }
        /* a3 深挖：这是回调/引用计数结构 */
        if (a3) {
            dump_ptrs("a3", a3, 16);
            void* vt = *(void**)a3;
            if (vt) {
                _snprintf(buf, sizeof(buf), "  [a3 vtable] %p -> %s\r\n", vt, where(vt));
                L(buf);
                dump_ptrs("a3.vt", vt, 8);   /* 虚表里的方法地址 */
            }
        }
        if (a4) {
            _snprintf(buf, sizeof(buf), "  a4 = %p -> %s\r\n", a4, where(a4));
            L(buf);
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
    L("[obs11] hooked 0x7788b0\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
