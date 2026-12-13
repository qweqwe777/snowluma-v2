/* qq_hook_send2.c —— v2 发包原型：复制 a2 副本改 cmd 再调原函数（不动 QQ 原始请求）
 *
 * 目标验证：v2 能不能用自己的请求副本发出 SSO 请求（服务端回错误即证明发出去了）。
 * 手法：hook 0x7788b0 → 等一条官方调用（cmd 在 a2+0x10 指针对象里）
 *      → 复制 a2（0x60）+ 改副本 cmd 对象里的命令（等长）→ 用副本调 g_orig
 *      → QQ 原始请求不受影响（照常调用）
 * 安全：只在形态 A（cmd 在 +0x10 指针）且命令已知时动作，最多做 3 次。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

static HANDLE g_log = NULL;
static void log_open(void) {
    if (!g_log) g_log = CreateFileA("D:\\SnowLuma-v2\\test\\send2.log",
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
static volatile LONG g_n = 0, g_probe = 0;

static void __fastcall my_7788b0(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_n);
    char buf[400];

    if (a2 && is_readable(a2, 0x60) && n <= 60) {
        void* cmdObj = *(void**)((unsigned char*)a2 + 0x10);
        if (cmdObj && is_readable(cmdObj, 0x40)) {
            char* cmd = (char*)cmdObj;
            /* 形态 A：命令在 +0x10 指针对象首部 */
            if (n <= 40) {
                _snprintf(buf, sizeof(buf), "[send2] hit#%ld cmdObj=%p cmd=%.60s\r\n", n, cmdObj, cmd);
                L(buf);
            }
            /* 副本调用实验：只做 3 次，挑带 Oidb 前缀的短命令 */
            if (g_probe < 3 && strncmp(cmd, "OidbSvc", 7) == 0) {
                LONG k = InterlockedIncrement(&g_probe);
                if (k <= 3) {
                    unsigned char copy[0x60];
                    memcpy(copy, a2, 0x60);
                    /* 复制 cmd 对象 0x40 字节，改末位字符（等长），让副本指向新对象 */
                    unsigned char* cmdCopy = (unsigned char*)malloc(0x40);
                    if (cmdCopy) {
                        memcpy(cmdCopy, cmdObj, 0x40);
                        size_t cl = strlen((char*)cmdCopy);
                        if (cl > 2 && cl < 0x3F) {
                            char oldc = (char)cmdCopy[cl - 1];
                            cmdCopy[cl - 1] = (oldc == '9') ? '8' : '9';   /* 改末位造无效命令 */
                            *(void**)(copy + 0x10) = cmdCopy;
                            _snprintf(buf, sizeof(buf),
                                      "[send2] PROBE#%ld copy-call: %s -> %s (orig unaffected)\r\n",
                                      k, cmd, (char*)cmdCopy);
                            L(buf);
                            g_orig(a1, copy, a3, a4);   /* 用副本调用 */
                            _snprintf(buf, sizeof(buf), "[send2] PROBE#%ld copy-call returned OK\r\n", k);
                            L(buf);
                        }
                        free(cmdCopy);
                    }
                }
            }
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
    L("[send2] hooked 0x7788b0 (copy-probe mode)\r\n");
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
