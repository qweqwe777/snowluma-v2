/* sl2_patch.c —— SnowLuma 查表补丁
 *
 * 目标：QQ 升级后 SnowLuma 的 FUN_180013a60（按名查表）返回 NULL 时，
 *       v2 用自己的 sl2_locate（字符串→.rdata→.text引用→.pdata）补上地址。
 * 原理：官方查表失败是"优雅返回 NULL"（17 个 return NULL，无 exit/abort），
 *       所以 hook 它、NULL 时接管即可，不改 SnowLuma 二进制。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"
#include "sl2_locate.h"
#include "sl2_sig.h"
#include "MinHook.h"

static int v2_readable(const void* p, size_t n) {
    MEMORY_BASIC_INFORMATION m;
    if (!p) return 0;
    if (!VirtualQuery(p, &m, sizeof(m))) return 0;
    if (m.State != MEM_COMMIT) return 0;
    if (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
    return ((const unsigned char*)p + n) <= ((const unsigned char*)m.BaseAddress + m.RegionSize);
}

typedef void* (*lookup_t)(void* ctx, void* nameDesc);
static lookup_t g_orig = NULL;
static HMODULE g_wrapper = NULL;

/* v2 的定位：把名字交给 sl2_locate（它内部做 .rdata 找串 → .text 找引用 → .pdata 定函数） */
static void* v2_locate(const char* name, size_t len) {
    if (!name || len == 0 || len > 128) return NULL;
    char buf[160];
    if (len >= sizeof(buf)) return NULL;
    memcpy(buf, name, len);
    buf[len] = 0;

    /* ① 特征码优先：完全版本无关（QQ 升级变 RVA，不变机器码） */
    {
        void* fn = sl2_sig_find(g_wrapper, buf);
        if (fn) {
            char lb[200];
            _snprintf(lb, sizeof(lb), "[patch] sig located %.40s -> %p (rva 0x%llx)",
                      buf, fn, (unsigned long long)((unsigned char*)fn - (unsigned char*)g_wrapper));
            guard_log(lb);
            return fn;
        }
    }

    /* ② 字符串兜底 */
    static sl2_pe_t pe;
    static int peReady = 0;
    if (!peReady) { peReady = sl2_parse_pe((unsigned char*)g_wrapper, &pe); }
    if (!peReady) return NULL;
    uint32_t rva = sl2_locate_fn_rva(&pe, buf);
    if (rva) {
        void* fn = (unsigned char*)g_wrapper + rva;
        char lb[200];
        _snprintf(lb, sizeof(lb), "[patch] v2 located %.40s -> rva 0x%x (%p)", buf, rva, fn);
        guard_log(lb);
        return fn;
    }
    return NULL;
}

static void* __fastcall v2_lookup(void* ctx, void* nameDesc) {
    void* r = NULL;
    if (crash_guard_enter()) { r = g_orig(ctx, nameDesc); crash_guard_leave(); }
    if (r) return r;
    if (!v2_readable(nameDesc, 16)) return NULL;
    const char* name = *(const char**)nameDesc;
    size_t len = *(size_t*)((char*)nameDesc + 8);
    return v2_locate(name, len);
}

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    g_wrapper = GetModuleHandleW(L"wrapper.node");

    /* 官方 DLL base 从外部扫描器文件读 */
    unsigned char* official = NULL;
    HANDLE f = CreateFileA("D://SnowLuma-v2//test//official-base.txt", GENERIC_READ,
        FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char b[64] = {0}; DWORD got = 0;
        ReadFile(f, b, sizeof(b) - 1, &got, NULL); CloseHandle(f);
        unsigned long long v = 0;
        if (got > 0 && sscanf(b, "%llx", &v) == 1 && v > 0x10000)
            official = (unsigned char*)(uintptr_t)v;
    }
    if (!official) { guard_log("[patch] no official base"); return 0; }

    void* tgt = official + 0x13a60;
    const unsigned char* pb = (const unsigned char*)tgt;
    if (!v2_readable(tgt, 8)) { guard_log("[patch] target unreadable"); return 0; }
    char lb[200];
    _snprintf(lb, sizeof(lb), "[patch] lookup@%p prologue=%02x %02x %02x %02x %02x %02x",
              tgt, pb[0], pb[1], pb[2], pb[3], pb[4], pb[5]);
    guard_log(lb);

    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        _snprintf(lb, sizeof(lb), "[patch] MH init st=%d", (int)st); guard_log(lb); return 0;
    }
    if (MH_CreateHook(tgt, (void*)&v2_lookup, (void**)&g_orig) != MH_OK) {
        guard_log("[patch] CreateHook failed"); return 0;
    }
    if (MH_EnableHook(tgt) != MH_OK) { guard_log("[patch] EnableHook failed"); return 0; }
    guard_log("[patch] lookup hook installed (v2 fallback active)");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
