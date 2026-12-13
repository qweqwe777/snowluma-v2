/* dump_strs.c —— 调官方解密函数，dump 5 个加密字符串的明文
 * 依据：FUN_180039b56 里 5 个字符串与解密函数的配对
 *   0x43fb7 -> 0x16740   0x43fda -> 0x16f60   0x44004 -> 0x17a40
 *   0x44027 -> 0x17ed0   0x4403b -> 0x18290
 * std::string 先由 0x11f50 构造（decomp 里 FUN_180016740 开头就调它）。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "crash_guard.h"

static unsigned char* g_base = NULL;

static unsigned char* find_base(void) {
    if (g_base) return g_base;
    /* 先读外部扫描器写的文件 */
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\official-base.txt", GENERIC_READ,
        FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char buf[64] = {0}; DWORD got = 0;
        ReadFile(f, buf, sizeof(buf) - 1, &got, NULL); CloseHandle(f);
        unsigned long long v = 0;
        if (got > 0 && sscanf(buf, "%llx", &v) == 1 && v > 0x10000) {
            unsigned char* b = (unsigned char*)(uintptr_t)v;
            MEMORY_BASIC_INFORMATION m;
            if (VirtualQuery(b, &m, sizeof(m)) && m.State == MEM_COMMIT && b[0] == 'M' && b[1] == 'Z') {
                g_base = b; return b;
            }
        }
    }
    return NULL;
}

/* std::string 布局：{ char* ptr; size_t len; size_t cap; }（MSVC 16 字节 + SSO 缓冲） */
typedef struct { char* ptr; size_t len; size_t cap; char sso[16]; } msstring_t;

static void dump_one(const char* tag, unsigned int rvaStr, unsigned int rvaFn) {
    unsigned char* base = find_base();
    if (!base) { guard_log("dump: no base"); return; }

    typedef void (*fn_ctor_t)(void*, size_t, void*, int);
    typedef void (*fn_dec_t)(void*, void*, void*);

    msstring_t out;
    memset(&out, 0, sizeof(out));
    ((fn_ctor_t)(base + 0x11f50))(&out, 0x16, NULL, 0);
    ((fn_dec_t)(base + rvaFn))(base + rvaStr, &out, NULL);

    char lb[400];
    /* 解密函数直接写 SSO 缓冲，不更新 len —— 两种都打出来 */
    const unsigned char* data = (unsigned char*)out.ptr;
    size_t dlen = out.cap ? out.cap : 22;
    if (!data) data = (const unsigned char*)out.sso;
    char hexbuf[80]; int hp = 0;
    for (size_t i = 0; i < dlen && i < 26 && hp < 70; i++)
        hp += _snprintf(hexbuf + hp, sizeof(hexbuf) - hp, "%02x", data[i]);
    char asc[40]; int ap = 0;
    for (size_t i = 0; i < dlen && i < 24; i++) {
        unsigned char c = data[i];
        asc[ap++] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    asc[ap] = 0;
    _snprintf(lb, sizeof(lb), "[dump] %s len=%zu cap=%zu | %s | %s", tag, out.len, out.cap, hexbuf, asc);
    guard_log(lb);
}

static DWORD WINAPI th(LPVOID p) {
    (void)p;
    crash_guard_install();
    guard_log("dump_strs: start");
    dump_one("A", 0x43fb7, 0x16740);
    dump_one("B", 0x43fda, 0x16f60);
    dump_one("C", 0x44004, 0x17a40);
    dump_one("D", 0x44027, 0x17ed0);
    dump_one("E", 0x4403b, 0x18290);
    guard_log("dump_strs: done");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {
    (void)p;
    if (r == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, th, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
