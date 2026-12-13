/* sso_probe_9938.c —— M1 探针：在 QQ 9.9.38 上按「机器码特征」定位 SSO 发送点并只读观测
 *
 * 为什么不用写死 RVA：QQ 每升一次版本 RVA 就变（9.9.37 是 0x765d70，9.9.38 变成 0x7816b0）。
 *   机器码不变，所以扫特征码。这里的 44 字节前缀在 9.9.38 的 wrapper.node 里**已验证唯一**
 *   （2026-12-13 实测：命中 1 处，文件偏移 0x780ab0 / RVA 0x7816b0）。
 *
 * 行为：只 hook、只记日志、原样放行 —— 不发请求、不改参数，观察期用它证明「能接上 SSO」。
 * 产物：D:\SnowLuma-v2\test\sso-9938.log
 *
 * 构建：
 *   gcc -shared -O2 -I D:\toolchains\minhook\minhook-master\include ^
 *       -o sso_probe_9938.dll sso_probe_9938.c D:\toolchains\minhook\minhook-master\src\*.c -static-libgcc
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

/* 9.9.38 上唯一的 44 字节函数头（SendSSORequestInternal） */
static const unsigned char SIG_9938[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    0x48, 0x81, 0xec, 0xf8, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x70, 0x01, 0x00, 0x00, 0xfe, 0xff,
    0xff, 0xff, 0x48, 0x83, 0x79, 0x60, 0x00, 0x4c
};

static HANDLE g_log = NULL;
static void L(const char* s) {
    if (!g_log || g_log == INVALID_HANDLE_VALUE) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-9938.log",
            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void Lf(const char* fmt, ...) {
    char b[1024];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 3, fmt, ap);
    va_end(ap);
    strcat(b, "\r\n");
    L(b);
}

/* 在模块的**可执行节**里扫特征，返回首个命中地址 */
static void* scan_module(HMODULE h, const unsigned char* sig, size_t n) {
    unsigned char* base = (unsigned char*)h;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        unsigned char* p = base + sec[i].VirtualAddress;
        size_t sz = sec[i].Misc.VirtualSize;
        if (sz < n) continue;
        for (size_t k = 0; k + n <= sz; k++) {
            if (p[k] != sig[0]) continue;
            if (memcmp(p + k, sig, n) == 0) {
                Lf("[scan] 命中节 %.8s  RVA=0x%llx", (const char*)sec[i].Name,
                   (unsigned long long)((unsigned char*)(p + k) - base));
                return p + k;
            }
        }
    }
    return NULL;
}

typedef void (*sso_t)(long long, void*, void*, void*);
static sso_t g_orig = NULL;
static volatile LONG g_hits = 0;

/* 只读观测：a2 里 +0x10 是 QQ 自己构造的请求对象，前 31 字节是内联命令串（见 qq_hook_send.c 实证）
 * 注意：gcc 没有 MSVC 的 __try/__except，读指针改用 ReadProcessMemory ——
 *       它在本进程里同样是「非法地址返回失败而不炸」，跨编译器可用。 */
static void __fastcall on_sso(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_hits);
    if (n <= 40) {
        char cmd[64] = { 0 };
        void* req = NULL;
        SIZE_T got = 0;
        if (a2 && ReadProcessMemory(GetCurrentProcess(), (char*)a2 + 0x10, &req, sizeof(req), &got) && req) {
            char tmp[64] = { 0 };
            if (ReadProcessMemory(GetCurrentProcess(), req, tmp, sizeof(tmp) - 1, &got) && got > 0) {
                for (SIZE_T i = 0; i < got && i < 63; i++) {
                    char c = tmp[i];
                    if (!c) break;
                    cmd[i] = (c >= 32 && c < 127) ? c : '.';
                }
            } else {
                strcpy(cmd, "<unreadable>");
            }
        }
        Lf("[sso] #%ld a1=%p a2=%p a3=%p a4=%p cmd=%s", n, (void*)a1, a2, a3, a4, cmd);
    }
    g_orig(a1, a2, a3, a4);
}

static void init(void) {
    Lf("=== sso_probe_9938 启动 pid=%lu ===", GetCurrentProcessId());
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[fatal] wrapper.node 不在本进程（注入目标错了吗？）"); return; }
    Lf("[init] wrapper.node 基址 %p", (void*)w);

    void* target = scan_module(w, SIG_9938, sizeof(SIG_9938));
    if (!target) { L("[fatal] 特征码未命中 —— 这版 wrapper 与 9.9.38 不符"); return; }

    if (MH_Initialize() != MH_OK) { L("[fatal] MinHook 初始化失败"); return; }
    if (MH_CreateHook(target, (void*)&on_sso, (void**)&g_orig) != MH_OK) { L("[fatal] CreateHook 失败"); return; }
    if (MH_EnableHook(target) != MH_OK) { L("[fatal] EnableHook 失败"); return; }
    Lf("[ready] 已挂 SendSSORequestInternal @ %p（只观测，不改行为）", target);
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, t, NULL, 0, NULL);
    }
    return TRUE;
}
