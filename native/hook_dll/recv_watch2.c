/* recv_watch2.c —— 收包参数深层解码（2026-12-13 晚）
 * recv_watch 已确认：a5=body ptr, a6=bodyLen, a1=this。
 * 本轮：a2/a4/a7/a8 结构体展开一层（每个 qword 指针再 dump + std::string 尝试），
 * 定位 cmd 字符串与 seq/error_code。只读观测，前 25 次命中。
 * 产物：D:\SnowLuma-v2\test\recv-watch2.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include "MinHook.h"

static void L(const char* fmt, ...) {
    char b[1024];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-watch2.log",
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

static void hexs(char* out, size_t outsz, const void* p, size_t n) {
    size_t o = 0;
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < n && o + 3 < outsz; i++) o += _snprintf(out + o, outsz - o, "%02x ", b[i]);
    out[o] = 0;
}

static void try_str(const char* tag, uint64_t v) {
    if (!v || !readable((void*)v, 0x18)) return;
    uint8_t b0 = *(uint8_t*)v;
    if (b0 & 1) {
        uint64_t len = *(uint64_t*)(v + 8);
        const char* p = *(const char**)(v + 0x10);
        if (len > 3 && len < 200 && readable(p, (size_t)len)) {
            char s[220]; memcpy(s, p, (size_t)len); s[len] = 0;
            if (s[0] >= 32 && s[0] < 127) L("    %s STR(len=%llu): %.180s", tag, (unsigned long long)len, s);
        }
    } else if ((b0 >> 1) > 3 && (b0 >> 1) <= 0x16) {
        char s[32]; uint32_t len = b0 >> 1;
        memcpy(s, (void*)(v + 1), len); s[len] = 0;
        if (s[0] >= 32 && s[0] < 127) L("    %s INLINE(len=%u): %.30s", tag, len, s);
    }
}

static void deep(const char* tag, uint64_t v) {
    if (!v) { L("  %s=0", tag); return; }
    if (!readable((void*)v, 8)) { L("  %s=%llx (val/unreadable)", tag, (unsigned long long)v); return; }
    char hx[220]; hexs(hx, sizeof(hx), (void*)v, 48);
    L("  %s=%llx [%s]", tag, (unsigned long long)v, hx);
    try_str(tag, v);
    for (int k = 0; k < 4; k++) {
        uint64_t q = *(uint64_t*)(v + k * 8);
        char t2[24]; _snprintf(t2, sizeof(t2), "%s+%d", tag, k * 8);
        if (q > 0x10000 && readable((void*)q, 8)) {
            char h2[160]; hexs(h2, sizeof(h2), (void*)q, 32);
            L("    %s -> %llx [%s]", t2, (unsigned long long)q, h2);
            try_str(t2, q);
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
    if (n <= 25) {
        L("[recv#%ld] a3=%llx a5(body?)=%llx a6(len?)=%llu a8=%llx",
          n, (unsigned long long)a3, (unsigned long long)a5, (unsigned long long)a6, (unsigned long long)a8);
        deep("a2", a2);
        deep("a4", a4);
        deep("a7", a7);
        if (n <= 5) deep("a8", a8);
        if (a5 && a6 && a6 < 0x100000 && readable((void*)a5, 16)) {
            char hb[120]; hexs(hb, sizeof(hb), (void*)a5, 24);
            L("  body[%llu]: %s", (unsigned long long)a6, hb);
        }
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
    L("=== recv_watch2 pid=%lu ===", (unsigned long)GetCurrentProcessId());
    uintptr_t fn = locate_recv();
    if (!fn) { L("[fatal] locate failed"); return 0; }
    L("[hook] target=%p", (void*)fn);
    if (MH_Initialize() != MH_OK) { L("[fatal] MH_Initialize"); return 0; }
    if (MH_CreateHook((LPVOID)fn, (LPVOID)my_recv, (LPVOID*)&g_orig) != MH_OK) { L("[fatal] MH_CreateHook"); return 0; }
    if (MH_EnableHook((LPVOID)fn) != MH_OK) { L("[fatal] MH_EnableHook"); return 0; }
    L("[hook] installed");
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