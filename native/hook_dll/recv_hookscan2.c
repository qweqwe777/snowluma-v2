/* recv_hookscan2.c —— 只读扫描 wrapper.node inline hook（修正版，2026-12-13 晚）
 * v1 的 Toolhelp 快照在本进程里没枚举到模块（原因待查），改用 PEB→Ldr 直接遍历。
 * 判据放宽：函数起始处的 E9/FF25，目标落在 wrapper 之外即记录（含手动映射页的 detour），
 * 按目标内存区域属性归因（MEM_IMAGE→模块名；MEM_PRIVATE→private 页）。
 * 只读，不装 hook。产物：D:\SnowLuma-v2\test\recv-hookscan2.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

static void L(const char* fmt, ...) {
    char b[512];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-hookscan2.log",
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

typedef struct { unsigned char* base; size_t size; char name[64]; } mod_t;
static mod_t g_mods[256];
static int g_nmod = 0;

typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR;

static void peb_mods(void) {
    unsigned char* teb = (unsigned char*)NtCurrentTeb();
    if (!readable(teb + 0x60, 8)) return;
    unsigned char* peb = *(unsigned char**)(teb + 0x60);
    if (!readable(peb + 0x18, 8)) return;
    unsigned char* ldr = *(unsigned char**)(peb + 0x18);
    if (!readable(ldr + 0x20, 16)) return;
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x20);
    int guard = 0;
    for (LIST_ENTRY* e = head->Flink; e != head && guard < 512; e = e->Flink, guard++) {
        if (!readable(e, 16)) break;
        unsigned char* ent = (unsigned char*)e - 0x10;
        if (!readable(ent + 0x30, 0x38)) continue;
        unsigned char* dllBase = *(unsigned char**)(ent + 0x30);
        ULONG size = *(ULONG*)(ent + 0x40);
        USTR* nm = (USTR*)(ent + 0x58);
        if (g_nmod >= 256) break;
        mod_t* m = &g_mods[g_nmod++];
        m->base = dllBase; m->size = size; m->name[0] = 0;
        if (nm->Buffer && nm->Length && nm->Length < 512 && readable(nm->Buffer, nm->Length))
            WideCharToMultiByte(CP_UTF8, 0, nm->Buffer, nm->Length / 2, m->name, sizeof(m->name) - 1, NULL, NULL);
    }
}

static mod_t* find_mod(unsigned char* p) {
    for (int i = 0; i < g_nmod; i++)
        if (p >= g_mods[i].base && p < g_mods[i].base + g_mods[i].size) return &g_mods[i];
    return NULL;
}

static void describe_tgt(unsigned char* tgt, char* out, size_t outsz) {
    mod_t* m = find_mod(tgt);
    if (m) { _snprintf(out, outsz, "%s+0x%zX", m->name, (size_t)(tgt - m->base)); return; }
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(tgt, &mbi, sizeof(mbi))) {
        const char* kind = (mbi.Type == MEM_IMAGE) ? "image" : (mbi.Type == MEM_PRIVATE) ? "private" : "mapped";
        _snprintf(out, outsz, "%s@%p(+0x%zX)", kind, (void*)mbi.AllocationBase,
                  (size_t)(tgt - (unsigned char*)mbi.AllocationBase));
    } else _snprintf(out, outsz, "unreadable@%p", (void*)tgt);
}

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
    peb_mods();
    L("=== recv_hookscan2 pid=%lu wrapper=%p mods=%d pdata_funcs=%zu ===",
      (unsigned long)GetCurrentProcessId(), (void*)w, g_nmod, npd);
    for (int i = 0; i < g_nmod; i++) {
        const char* n = g_mods[i].name;
        if (strstr(n, "snowluma") || strstr(n, "qq_hook") || strstr(n, "slr") ||
            strstr(n, "sso_") || strstr(n, "recv_hook") || strstr(n, "wrapper"))
            L("  mod %s base=%p size=0x%zX", n, (void*)g_mods[i].base, g_mods[i].size);
    }
    unsigned char* wend = base + nt->OptionalHeader.SizeOfImage;
    int nHit = 0;
    for (size_t i = 0; i + 6 <= tsz; i++) {
        uint32_t site = trva + (uint32_t)i;
        unsigned char* tgt = NULL;
        const char* kind = NULL;
        if (text[i] == 0xE9) {
            int32_t disp = *(int32_t*)(text + i + 1);
            tgt = text + i + 5 + disp;
            kind = "E9";
        } else if (text[i] == 0xFF && text[i + 1] == 0x25) {
            int32_t disp = *(int32_t*)(text + i + 2);
            unsigned char* slot = text + i + 6 + disp;
            if (!readable(slot, 8)) continue;
            tgt = *(unsigned char**)slot;
            kind = "FF25";
        } else continue;
        if (tgt >= base && tgt < wend) continue;   /* wrapper 内部跳转，正常代码 */
        if (!is_func_start(pd, npd, site)) continue;
        char desc[160];
        describe_tgt(tgt, desc, sizeof(desc));
        L("%s @wrapper+0x%X -> %s", kind, site, desc);
        if (++nHit >= 300) { L("... (截断，命中过多)"); break; }
    }
    L("=== done: hits=%d ===", nHit);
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