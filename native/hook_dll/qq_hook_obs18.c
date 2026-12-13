/* qq_hook_obs18.c —— 判定 0x7788b0 是否同步写回响应
 * onEnter 存快照，onLeave 对比：a2 字段 / a2[9] body 是否变化 → 变化即响应写回。
 * 若成立：v2 无需逆向回调机制，hook onLeave 直接拿回包。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\obs18.log",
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

typedef void (*fn_t)(long long, void*, void*, void*);
static fn_t g_orig = NULL;
static volatile LONG g_n = 0;

typedef struct { unsigned char a2[0x60]; unsigned char body[192]; size_t bodyLen; void* bodyPtr; } snap_t;

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_n);
    snap_t s; memset(&s, 0, sizeof(s));

    if (a2 && is_readable(a2, 0x60) && n <= 25) {
        memcpy(s.a2, a2, 0x60);
        uint64_t* q = (uint64_t*)a2;
        s.bodyLen = (size_t)(q[8] < 0x200 ? q[8] : 0);
        s.bodyPtr = (void*)q[9];
        if (s.bodyLen && is_readable(s.bodyPtr, s.bodyLen))
            memcpy(s.body, s.bodyPtr, s.bodyLen < sizeof(s.body) ? s.bodyLen : sizeof(s.body));
    }

    g_orig(a1, a2, a3, a4);

    /* onLeave 对比 */
    if (a2 && is_readable(a2, 0x60) && n <= 25) {
        char buf[400];
        int changed = memcmp(s.a2, a2, 0x60) != 0;
        _snprintf(buf, sizeof(buf), "[obs18] call#%ld a2changed=%d", n, changed);
        L(buf);
        if (changed) {
            /* 找出哪些 qword 变了 */
            for (int i = 0; i < 12; i++) {
                uint64_t oldv = ((uint64_t*)s.a2)[i], newv = ((uint64_t*)a2)[i];
                if (oldv != newv) {
                    _snprintf(buf, sizeof(buf), "  q[%d]: 0x%llx -> 0x%llx\r\n", i,
                              (unsigned long long)oldv, (unsigned long long)newv);
                    L(buf);
                }
            }
        }
        if (s.bodyLen && is_readable(s.bodyPtr, s.bodyLen)) {
            int bchg = memcmp(s.body, s.bodyPtr, s.bodyLen < sizeof(s.body) ? s.bodyLen : sizeof(s.body)) != 0;
            _snprintf(buf, sizeof(buf), "  body(%zu bytes) changed=%d\r\n", s.bodyLen, bchg);
            L(buf);
            if (bchg) {
                unsigned char* b = (unsigned char*)s.bodyPtr;
                int pos = _snprintf(buf, sizeof(buf), "  new body: ");
                for (size_t i = 0; i < 32 && i < s.bodyLen; i++)
                    pos += _snprintf(buf + pos, sizeof(buf) - pos, "%02x", b[i]);
                pos += _snprintf(buf + pos, sizeof(buf) - pos, "\r\n");
                L(buf);
            }
        }
    }
}

static void init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    if (MH_Initialize() != MH_OK) return;
    void* target = (void*)((unsigned char*)w + 0x7788b0);
    if (MH_CreateHook(target, (void*)&my_7788b0, (void**)&g_orig) != MH_OK) return;
    if (MH_EnableHook(target) != MH_OK) return;
    L("[obs18] hooked (sync-writeback probe)\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
