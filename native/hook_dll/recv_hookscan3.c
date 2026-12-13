/* recv_hookscan3.c —— 找回调注册槽（2026-12-13 晚）
 * hookscan2 证明官方不在 wrapper 函数起始处打 inline hook。改查数据流：
 * A) wrapper .data/.rdata 中指向 official/slr 模块的 8 字节指针 = 注册进去的回调槽
 * B) E9/FF25 全量（不过滤 pdata），目标在 wrapper 外即记录（含 mid-function hook / MinHook relay）
 * C) slr 模块全镜像中指向 wrapper 的指针 = dispatcher 持有的 wrapper 函数表
 * 只读。产物：D:\SnowLuma-v2\test\recv-hookscan3.log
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
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-hookscan3.log",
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
        if (g_nmod >= 256) break;
        mod_t* m = &g_mods[g_nmod++];
        m->base = *(unsigned char**)(ent + 0x30);
        m->size = *(ULONG*)(ent + 0x40);
        m->name[0] = 0;
        USTR* nm = (USTR*)(ent + 0x58);
        if (nm->Buffer && nm->Length && nm->Length < 512 && readable(nm->Buffer, nm->Length))
            WideCharToMultiByte(CP_UTF8, 0, nm->Buffer, nm->Length / 2, m->name, sizeof(m->name) - 1, NULL, NULL);
    }
}

static mod_t* find_mod(unsigned char* p) {
    for (int i = 0; i < g_nmod; i++)
        if (p >= g_mods[i].base && p < g_mods[i].base + g_mods[i].size) return &g_mods[i];
    return NULL;
}
static mod_t* by_name(const char* frag) {
    for (int i = 0; i < g_nmod; i++)
        if (strstr(g_mods[i].name, frag)) return &g_mods[i];
    return NULL;
}

static DWORD WINAPI worker(LPVOID p) {
    (void)p;
    peb_mods();
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[fatal] no wrapper"); return 0; }
    unsigned char* base = (unsigned char*)w;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    unsigned char* wend = base + nt->OptionalHeader.SizeOfImage;
    mod_t* off = by_name("snowluma-win32-x64");
    mod_t* slr = by_name("slr");
    L("=== hookscan3 pid=%lu wrapper=%p official=%p slr=%p mods=%d ===",
      (unsigned long)GetCurrentProcessId(), (void*)w,
      off ? (void*)off->base : NULL, slr ? (void*)slr->base : NULL, g_nmod);

    /* ---- A) wrapper 数据段里的回调槽 ---- */
    int nA = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        char nm[9] = {0}; memcpy(nm, sec[i].Name, 8);
        if (strcmp(nm, ".data") && strcmp(nm, ".rdata")) continue;
        unsigned char* s = base + sec[i].VirtualAddress;
        size_t sz = sec[i].Misc.VirtualSize;
        for (size_t j = 0; j + 8 <= sz; j += 8) {
            unsigned char* v = *(unsigned char**)(s + j);
            int hit = 0;
            if (off && v >= off->base && v < off->base + off->size) hit = 1;
            if (slr && v >= slr->base && v < slr->base + slr->size) hit = 1;
            if (hit) {
                mod_t* m = find_mod(v);
                L("A) slot wrapper+0x%X (%s) -> %s+0x%zX",
                  sec[i].VirtualAddress + (uint32_t)j, nm, m->name, (size_t)(v - m->base));
                if (++nA >= 200) break;
            }
        }
        if (nA >= 200) break;
    }
    L("A done: %d slot(s)", nA);

    /* ---- B) E9/FF25 全量（不过滤 pdata）---- */
    unsigned char* text = NULL; size_t tsz = 0; uint32_t trva = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        char nm[9] = {0}; memcpy(nm, sec[i].Name, 8);
        if (!strcmp(nm, ".text")) { text = base + sec[i].VirtualAddress; tsz = sec[i].Misc.VirtualSize; trva = sec[i].VirtualAddress; }
    }
    int nB = 0;
    if (text) for (size_t i = 0; i + 6 <= tsz; i++) {
        unsigned char* tgt = NULL; const char* kind = NULL;
        if (text[i] == 0xE9) { tgt = text + i + 5 + *(int32_t*)(text + i + 1); kind = "E9"; }
        else if (text[i] == 0xFF && text[i + 1] == 0x25) {
            unsigned char* slot = text + i + 6 + *(int32_t*)(text + i + 2);
            if (!readable(slot, 8)) continue;
            tgt = *(unsigned char**)slot; kind = "FF25";
        } else continue;
        if (tgt >= base && tgt < wend) continue;
        mod_t* m = find_mod(tgt);
        MEMORY_BASIC_INFORMATION mbi;
        const char* kind2 = m ? m->name : (VirtualQuery(tgt, &mbi, sizeof(mbi)) ?
            (mbi.Type == MEM_PRIVATE ? "private" : mbi.Type == MEM_IMAGE ? "image?" : "mapped") : "?");
        L("B) %s @wrapper+0x%X -> %s+0x%zX", kind, trva + (uint32_t)i, kind2,
          m ? (size_t)(tgt - m->base) : (size_t)0);
        if (++nB >= 150) { L("B ... 截断"); break; }
    }
    L("B done: %d", nB);

    /* ---- C) slr 全镜像里指向 wrapper 的指针 ---- */
    int nC = 0;
    if (slr) {
        for (size_t j = 0; j + 8 <= slr->size; j += 8) {
            unsigned char* p = slr->base + j;
            if (!readable(p, 8)) continue;
            unsigned char* v = *(unsigned char**)p;
            if (v >= base && v < wend) {
                L("C) slr+0x%zX -> wrapper+0x%X", j, (uint32_t)(v - base));
                if (++nC >= 200) break;
            }
        }
    }
    L("=== done A=%d B=%d C=%d ===", nA, nB, nC);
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