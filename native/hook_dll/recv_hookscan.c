/* recv_hookscan.c —— 只读扫描 wrapper.node .text 里的 inline hook（2026-12-13 晚）
 *
 * 目的：官方 SnowLuma 靠 hook wrapper 收服务器推送（稳态采集每秒入库，但 SSO 发送稀疏）。
 * 扫 .text 中所有 E9 rel32 / FF25 rip 跳转，目标落在 snowluma/qq_hook/slr 模块范围内的，
 * 就是被 hook 的函数（用 .pdata 验证是否函数起始）。只读，不装任何 hook，不改一个字节。
 * 产物：D:\SnowLuma-v2\test\recv-hookscan.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

static void L(const char* fmt, ...) {
    char b[512];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-hookscan.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(f, b, (DWORD)strlen(b), &w, NULL);
    WriteFile(f, "\r\n", 2, &w, NULL);
    CloseHandle(f);
}

typedef struct { unsigned char* base; size_t size; char name[64]; } mod_t;
static mod_t g_mods[128];
static int g_nmod = 0;

static void collect_mods(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (g_nmod >= 128) break;
            mod_t* m = &g_mods[g_nmod++];
            m->base = me.modBaseAddr; m->size = me.modBaseSize;
            WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1, m->name, sizeof(m->name), NULL, NULL);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

static mod_t* find_mod(unsigned char* p) {
    for (int i = 0; i < g_nmod; i++)
        if (p >= g_mods[i].base && p < g_mods[i].base + g_mods[i].size) return &g_mods[i];
    return NULL;
}

static int interesting(mod_t* m) {
    return strstr(m->name, "snowluma") || strstr(m->name, "qq_hook") ||
           strstr(m->name, "slr") || strstr(m->name, "sso_");
}

static int readable(const void* p, size_t n) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!p || !VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                         PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY))) return 0;
    return (mbi.RegionSize - ((uintptr_t)p - (uintptr_t)mbi.BaseAddress)) >= n;
}

/* .pdata 二分：rva 是否恰为某函数起始 */
static int is_func_start(uint32_t* pd, size_t n, uint32_t rva) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        uint32_t b = pd[mid * 3];
        if (b < rva) lo = mid + 1;
        else if (b > rva) hi = mid;
        else return 1;
    }
    return 0;
}

static DWORD WINAPI worker(LPVOID p) {
    (void)p;
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[fatal] no wrapper.node"); return 0; }
    unsigned char* base = (unsigned char*)w;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    unsigned char* text = NULL; size_t tsz = 0; uint32_t trva = 0;
    uint32_t* pd = NULL; size_t npd = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        char nm[9] = {0}; memcpy(nm, sec[i].Name, 8);
        if (strcmp(nm, ".text") == 0) { text = base + sec[i].VirtualAddress; tsz = sec[i].Misc.VirtualSize; trva = sec[i].VirtualAddress; }
        if (strcmp(nm, ".pdata") == 0) { pd = (uint32_t*)(base + sec[i].VirtualAddress); npd = sec[i].Misc.VirtualSize / 12; }
    }
    if (!text) { L("[fatal] no .text"); return 0; }
    collect_mods();
    L("=== recv_hookscan pid=%lu wrapper=%p text=0x%X sz=0x%zX ===",
      (unsigned long)GetCurrentProcessId(), (void*)w, trva, tsz);
    for (int i = 0; i < g_nmod; i++)
        if (interesting(&g_mods[i]))
            L("  mod %s base=%p size=0x%zX", g_mods[i].name, (void*)g_mods[i].base, g_mods[i].size);

    int nE9 = 0, nFF25 = 0;
    for (size_t i = 0; i + 6 <= tsz; i++) {
        if (text[i] == 0xE9) {
            int32_t disp = *(int32_t*)(text + i + 1);
            unsigned char* tgt = text + i + 5 + disp;
            mod_t* m = find_mod(tgt);
            if (m && interesting(m)) {
                uint32_t site = trva + (uint32_t)i;
                L("E9  @wrapper+0x%X -> %s+0x%zX func_start=%d",
                  site, m->name, (size_t)(tgt - m->base), is_func_start(pd, npd, site));
                nE9++;
            }
        } else if (text[i] == 0xFF && text[i + 1] == 0x25) {
            int32_t disp = *(int32_t*)(text + i + 2);
            unsigned char* slot = text + i + 6 + disp;
            if (readable(slot, 8)) {
                unsigned char* tgt = *(unsigned char**)slot;
                mod_t* m = find_mod(tgt);
                if (m && interesting(m)) {
                    uint32_t site = trva + (uint32_t)i;
                    L("FF25 @wrapper+0x%X -> %s+0x%zX func_start=%d",
                      site, m->name, (size_t)(tgt - m->base), is_func_start(pd, npd, site));
                    nFF25++;
                }
            }
        }
    }
    L("=== done: E9=%d FF25=%d ===", nE9, nFF25);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, worker, NULL, 0, NULL);
    }
    return TRUE;
}