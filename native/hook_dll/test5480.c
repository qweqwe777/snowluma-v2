/* test5480.c —— 只读验证 FUN_180005480 能否拿到会话对象（不注入新进程、不发请求）
 * 安全：① 只读调用 ② 全程 crash_guard 包裹 ③ 不碰任何管道/不写内存
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"

static void* find_official_base(void) {
    static const unsigned char needle[] = { 'q','q','_','h','o','o','k','.','d','l','l',0 };
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* addr = (unsigned char*)0x7FF000000000ULL;
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && mbi.RegionSize <= 0x8000000 &&
            (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE))) {
            unsigned char* s = (unsigned char*)mbi.BaseAddress, *e = s + mbi.RegionSize;
            for (unsigned char* p = s; p + sizeof(needle) <= e; p++) {
                if (memcmp(p, needle, sizeof(needle)) == 0) {
                    unsigned char* base = p - 0x73ca2;
                    MEMORY_BASIC_INFORMATION m2;
                    if (VirtualQuery(base, &m2, sizeof(m2)) && m2.State == MEM_COMMIT && base[0]=='M' && base[1]=='Z')
                        return base;
                }
            }
        }
        SIZE_T step = mbi.RegionSize ? mbi.RegionSize : 0x1000;
        addr = (unsigned char*)mbi.BaseAddress + step;
    }
    return NULL;
}

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    unsigned char* official = (unsigned char*)find_official_base();
    char b[200];
    _snprintf(b, sizeof(b), "[5480] official=%p", official);
    guard_log(b);
    if (!official) return 0;

    /* 优先读文件（外部扫描结果），否则自己扫 */
    unsigned char* use = official;

    typedef void (*fn5480_t)(void**, void*, char*);
    fn5480_t f = (fn5480_t)(use + 0x5480);
    void* session = NULL;
    char flag = 0;

    if (!crash_guard_enter()) { guard_log("[5480] guard tripped BEFORE call"); return 0; }
    f(&session, (void*)(use + 0x75088), &flag);
    crash_guard_leave();

    _snprintf(b, sizeof(b), "[5480] RESULT session=%p flag=%d", session, (int)flag);
    guard_log(b);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
