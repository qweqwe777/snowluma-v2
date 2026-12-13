/* sso_obs_m2a.c —— M2a：只读观测增强版（2026-12-13）
 *
 * M1 已经证明「能挂上 SSO 发送点并读到 cmd」。M2a 要回答的是：
 *   **拿到的请求体（body）长什么样、能不能按 §10.10 的结构解析出来。**
 * 这一步**绝不发请求、绝不改参数**，只是把每次调用的形状记下来。
 *
 * 记录策略（避免日志爆掉）：
 *   · 每个 cmd 第一次出现 → 记完整细节（其中包含 a3 自身 32 字节 + a3 指向处 32 字节）
 *   · 同一个 cmd 第 2、3 次 → 记细节
 *   · 之后只累加计数；每 200 次调用落一行汇总
 *
 * 产物：D:\SnowLuma-v2\test\sso-m2a.log
 * 构建：见文件末尾注释
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "MinHook.h"

/* 9.9.38 SendSSORequestInternal 的 44 字节函数头（config/hook-sigs.json 同源） */
static const unsigned char SIG[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    0x48, 0x81, 0xec, 0xf8, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x70, 0x01, 0x00, 0x00, 0xfe, 0xff,
    0xff, 0xff, 0x48, 0x83, 0x79, 0x60, 0x00, 0x4c
};

static HANDLE g_log = INVALID_HANDLE_VALUE;
static void L(const char* s) {
    if (g_log == INVALID_HANDLE_VALUE) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-m2a.log",
            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void Lf(const char* fmt, ...) {
    char b[2048];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap);
    va_end(ap);
    b[sizeof(b) - 1] = 0;
    size_t n = strlen(b);
    if (n < sizeof(b) - 2) { b[n] = '\r'; b[n + 1] = '\n'; b[n + 2] = 0; }
    L(b);
}

/* ── 读远端（本进程）内存，失败不炸 ── */
static int RP(const void* addr, void* out, size_t n) {
    SIZE_T got = 0;
    if (!addr) return 0;
    return ReadProcessMemory(GetCurrentProcess(), addr, out, n, &got) && got == n;
}
static void hexdump(const char* label, const void* addr, size_t n) {
    unsigned char tmp[64];
    if (n > sizeof(tmp)) n = sizeof(tmp);
    if (!RP(addr, tmp, n)) { Lf("  %s: <不可读 %p>", label, addr); return; }
    char line[256]; int off = 0;
    off += _snprintf(line + off, sizeof(line) - off, "  %s @%p:", label, addr);
    for (size_t i = 0; i < n; i++) off += _snprintf(line + off, sizeof(line) - off, " %02x", tmp[i]);
    L(line);
    /* 顺带把可打印 ASCII 也列出来，省得再手工转 */
    off = 0;
    off += _snprintf(line + off, sizeof(line) - off, "        ascii:");
    for (size_t i = 0; i < n; i++) {
        unsigned char c = tmp[i];
        line[off++] = (c >= 32 && c < 127) ? (char)c : '.';
        if (off > (int)sizeof(line) - 3) break;
    }
    line[off] = 0;
    L(line);
}

/* ── cmd 计数表 ── */
#define MAXCMD 48
static struct { char cmd[64]; int hits; } g_tab[MAXCMD];
static int g_ncmd = 0;
static volatile LONG g_total = 0;
static CRITICAL_SECTION g_cs;

static int bump_cmd(const char* cmd) {
    int i;
    for (i = 0; i < g_ncmd; i++) if (strcmp(g_tab[i].cmd, cmd) == 0) return ++g_tab[i].hits;
    if (g_ncmd < MAXCMD) { strncpy(g_tab[g_ncmd].cmd, cmd, 63); g_tab[g_ncmd].cmd[63] = 0; g_tab[g_ncmd].hits = 1; return -g_ncmd++; }
    return 999;
}

typedef void (*sso_t)(long long, void*, void*, void*);
static sso_t g_orig = NULL;

static void __fastcall on_sso(long long a1, void* a2, void* a3, void* a4) {
    LONG n = InterlockedIncrement(&g_total);
    char cmd[64] = { 0 };
    void* req = NULL;
    if (RP((char*)a2 + 0x10, &req, sizeof(req)) && RP(req, cmd, 63)) {
        for (int i = 0; i < 63; i++) if (cmd[i] && (cmd[i] < 32 || cmd[i] > 126)) cmd[i] = '.';
    }

    EnterCriticalSection(&g_cs);
    int hits = cmd[0] ? bump_cmd(cmd) : 0;
    /* ★ 2026-12-13 修：原先把「同 cmd 前 3 次」当唯一记录条件，
     *   一旦 cmd 读空就一条都不记（n%200 又没到）→ 日志看起来像探针没工作。
     *   现在：前 30 次无条件记；之后每个 cmd 前 3 次记；再之后每 200 次汇总。 */
    int detail = (n <= 30) || (hits > 0 && hits <= 3);
    if (detail) {
        Lf("[call #%ld] cmd=%s (该 cmd 第 %d 次)", n, cmd[0] ? cmd : "<空>", hits > 0 ? hits : 0);
        Lf("  a1=%p a2=%p a3=%p a4=%p", (void*)a1, a2, a3, a4);
        hexdump("a2", a2, 32);          /* cmdObj：+0x10 是 cmd 指针（已实证） */
        hexdump("a3", a3, 32);          /* bodyRef 本体 */
        void* p = NULL;
        if (RP(a3, &p, sizeof(p)) && p) hexdump("*(a3)", p, 48);   /* body 实际数据（若 a3 是二级指针） */
    } else if (n % 200 == 0) {
        Lf("[summary] 第 %ld 次调用；已见 %d 个 cmd", n, g_ncmd);
        for (int i = 0; i < g_ncmd; i++) Lf("    %-52s %d", g_tab[i].cmd, g_tab[i].hits);
    }
    LeaveCriticalSection(&g_cs);

    g_orig(a1, a2, a3, a4);
}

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
                Lf("[scan] 命中节 %.8s RVA=0x%llx", (const char*)sec[i].Name,
                   (unsigned long long)((unsigned char*)(p + k) - base));
                return p + k;
            }
        }
    }
    return NULL;
}

static void init(void) {
    InitializeCriticalSection(&g_cs);
    Lf("=== sso_obs_m2a 启动 pid=%lu ===", GetCurrentProcessId());
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[fatal] wrapper.node 不在本进程"); return; }
    void* target = scan_module(w, SIG, sizeof(SIG));
    if (!target) {
        /* ★ 2026-12-13 实测教训：如果进程里已经有一支探针（或官方 hook），
         *   函数头会被改写成 jmp，特征码必然扫不到 —— 这不是「版本不对」。
         *   已知 9.9.38 的 RVA 是 0x7816b0（config/hook-sigs.json），直接回退。 */
        target = (void*)((unsigned char*)w + 0x7816B0);
        L("[warn] 特征未命中（函数头可能已被其它 hook 改写）→ 回退到已知 RVA 0x7816b0");
    }
    if (!target) { L("[fatal] 完全无法定位"); return; }
    if (MH_Initialize() != MH_OK) { L("[fatal] MinHook init 失败"); return; }
    if (MH_CreateHook(target, (void*)&on_sso, (void**)&g_orig) != MH_OK) { L("[fatal] CreateHook 失败"); return; }
    if (MH_EnableHook(target) != MH_OK) { L("[fatal] EnableHook 失败"); return; }
    Lf("[ready] 已挂 %p（只观测：不改 cmd / 不改 body / 不额外发请求）", target);
}

static DWORD WINAPI t(LPVOID p) { (void)p; init(); return 0; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, t, NULL, 0, NULL); }
    return TRUE;
}
