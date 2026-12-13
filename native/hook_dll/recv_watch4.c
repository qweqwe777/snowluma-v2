/* recv_watch4.c —— 在收包相关对象里扫描 cmd 字符串（2026-12-13 晚）
 * 已知：a2+0=uin, a2+16=task 对象, a5=body, a6=len, a7+0x20=seq。
 * 对 task/listnode/a8 嵌套对象做 16KB 分块 ASCII 扫描找 "trpc."/"Oidb"，
 * 命中则记录 对象内偏移 + 前后文。产物：D:\SnowLuma-v2\test\recv-watch4.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include "MinHook.h"

static void L(const char* fmt, ...) {
    char b[1200];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-watch4.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(f, b, (DWORD)strlen(b), &w, NULL);
    WriteFile(f, "\r\n", 2, &w, NULL);
    CloseHandle(f);
}
static int readable(const void* p, size_t n) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!p || !VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY))) return 0;
    return (mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress)) >= n;
}
static void scan_cmd(const char* tag, uint64_t base, size_t span) {
    if (!base) return;
    for (size_t off = 0; off < span; off += 256) {
        size_t n = span - off; if (n > 256) n = 256;
        const uint8_t* p = (const uint8_t*)(base + off);
        if (!readable(p, n)) continue;
        for (size_t i = 0; i + 6 < n; i++) {
            if ((memcmp(p + i, "trpc.", 5) == 0) || (memcmp(p + i, "Oidb", 4) == 0)) {
                char s[160]; size_t k = 0;
                while (k < 150 && i + k < n && p[i + k] >= 32 && p[i + k] < 127) { s[k] = (char)p[i + k]; k++; }
                s[k] = 0;
                if (k >= 8) {
                    L("  ★ %s+0x%zX: %s", tag, off + i, s);
                    /* 命中点前 16 字节（看长度前缀） */
                    if (i >= 16) {
                        char hx[80]; size_t o = 0;
                        for (int j = 16; j > 0; j--) o += _snprintf(hx + o, sizeof(hx) - o, "%02x ", p[i - j]);
                        hx[o] = 0;
                        L("    前16字节: %s", hx);
                    }
                }
                i += k;
            }
        }
    }
}

typedef uint64_t (*recv_fn_t)(uint64_t, uint64_t, uint64_t, uint64_t,
                              uint64_t, uint64_t, uint64_t, uint64_t);
static recv_fn_t g_orig = NULL;
static volatile LONG g_hits = 0;

static uint64_t my_recv(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                        uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    LONG n = InterlockedIncrement(&g_hits);
    if (n <= 8) {
        L("[recv#%ld] len=%llu seq=%llx", n, (unsigned long long)a6,
          a7 && readable((void*)a7, 0x28) ? (unsigned long long)*(uint32_t*)(a7 + 0x20) : 0);
        if (a2 && readable((void*)a2, 0x20)) {
            uint64_t task = *(uint64_t*)(a2 + 0x10);
            uint64_t node = *(uint64_t*)(a2 + 8);
            scan_cmd("task(a2+16)", task, 16384);
            scan_cmd("node(a2+8)", node, 4096);
        }
        if (a8 && readable((void*)a8, 0x28)) {
            scan_cmd("a8+16", *(uint64_t*)(a8 + 0x10), 4096);
            scan_cmd("a8+24", *(uint64_t*)(a8 + 0x18), 4096);
        }
        if (a7 && readable((void*)a7, 0x30))
            scan_cmd("a7+28", *(uint64_t*)(a7 + 0x28), 4096);
        scan_cmd("a1(this)", a1, 4096);
    }
    return g_orig(a1, a2, a3, a4, a5, a6, a7, a8);
}

static uintptr_t locate_recv(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return 0;
    unsigned char* base = (unsigned char*)w;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    unsigned char* text = NULL; size_t tsz = 0; uint32_t trva = 0;
    unsigned char* rdata = NULL; size_t rsz = 0; uint32_t rrva = 0;
    uint32_t* pd = NULL; size_t npd = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        char nm[9] = {0}; memcpy(nm, sec[i].Name, 8);
        if (!strcmp(nm, ".text")) { text = base + sec[i].VirtualAddress; tsz = sec[i].Misc.VirtualSize; trva = sec[i].VirtualAddress; }
        if (!strcmp(nm, ".rdata")) { rdata = base + sec[i].VirtualAddress; rsz = sec[i].Misc.VirtualSize; rrva = sec[i].VirtualAddress; }
        if (!strcmp(nm, ".pdata")) { pd = (uint32_t*)(base + sec[i].VirtualAddress); npd = sec[i].Misc.VirtualSize / 12; }
    }
    if (!text || !rdata || !pd) return 0;
    const char* marker = "MSF recv seq:";
    size_t ml = strlen(marker);
    uint32_t strRva = 0;
    for (size_t i = 0; i + ml < rsz; i++)
        if (memcmp(rdata + i, marker, ml) == 0) { strRva = rrva + (uint32_t)i; break; }
    if (!strRva) return 0;
    for (size_t i = 0; i + 7 <= tsz; i++) {
        if (text[i] == 0x48 && text[i + 1] == 0x8D && (text[i + 2] & 0xC7) == 0x05) {
            int32_t disp = *(int32_t*)(text + i + 3);
            uint32_t tgt = trva + (uint32_t)i + 7 + disp;
            if (tgt == strRva) {
                uint32_t site = trva + (uint32_t)i;
                size_t lo = 0, hi = npd;
                while (lo < hi) {
                    size_t mid = (lo + hi) / 2;
                    uint32_t b = pd[mid * 3], e = pd[mid * 3 + 1];
                    if (site < b) hi = mid;
                    else if (site >= e) lo = mid + 1;
                    else return (uintptr_t)(base + b);
                }
            }
        }
    }
    return 0;
}

static DWORD WINAPI worker(LPVOID p) {
    (void)p;
    L("=== recv_watch4 pid=%lu ===", (unsigned long)GetCurrentProcessId());
    uintptr_t fn = locate_recv();
    if (!fn) { L("[fatal] locate failed"); return 0; }
    if (MH_Initialize() != MH_OK) { L("[fatal] MH_Initialize"); return 0; }
    if (MH_CreateHook((LPVOID)fn, (LPVOID)my_recv, (LPVOID*)&g_orig) != MH_OK) { L("[fatal] MH_CreateHook"); return 0; }
    if (MH_EnableHook((LPVOID)fn) != MH_OK) { L("[fatal] MH_EnableHook"); return 0; }
    L("[hook] installed target=%p", (void*)fn);
    return 0;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, worker, NULL, 0, NULL); }
    return TRUE;
}