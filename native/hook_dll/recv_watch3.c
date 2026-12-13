/* recv_watch3.c —— 找 cmd：dump body 前 160 字节（帧头）+ a7/a4 深层（2026-12-13 晚）
 * 已知：a2+0=uin str, a5=body, a6=bodyLen, a2+0x18=帧总长(≈body+120)。
 * 产物：D:\SnowLuma-v2\test\recv-watch3.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include "MinHook.h"

static void L(const char* fmt, ...) {
    char b[1400];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-watch3.log",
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
static void hexascii(const char* tag, const void* p, size_t n) {
    if (!readable(p, n)) { L("  %s: unreadable", tag); return; }
    const uint8_t* b = (const uint8_t*)p;
    char hx[700], as[200];
    size_t o = 0, a = 0;
    for (size_t i = 0; i < n; i++) {
        if (o + 3 < sizeof(hx)) o += _snprintf(hx + o, sizeof(hx) - o, "%02x ", b[i]);
        if (a + 1 < sizeof(as)) as[a++] = (b[i] >= 32 && b[i] < 127) ? (char)b[i] : '.';
    }
    hx[o] = 0; as[a] = 0;
    L("  %s hex: %s", tag, hx);
    L("  %s asc: %s", tag, as);
}

typedef uint64_t (*recv_fn_t)(uint64_t, uint64_t, uint64_t, uint64_t,
                              uint64_t, uint64_t, uint64_t, uint64_t);
static recv_fn_t g_orig = NULL;
static volatile LONG g_hits = 0;

static uint64_t my_recv(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                        uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    LONG n = InterlockedIncrement(&g_hits);
    if (n <= 12) {
        L("[recv#%ld] body=%llx len=%llu", n, (unsigned long long)a5, (unsigned long long)a6);
        if (a5 && readable((void*)(a5 - 160), 160)) hexascii("hdr(a5-160)", (void*)(a5 - 160), 160);
        if (a7 && readable((void*)a7, 0x40)) {
            L("  a7+0x20=%llx a7+0x28=%llx a7+0x30=%llx a7+0x38=%llx",
              (unsigned long long)*(uint64_t*)(a7 + 0x20), (unsigned long long)*(uint64_t*)(a7 + 0x28),
              (unsigned long long)*(uint64_t*)(a7 + 0x30), (unsigned long long)*(uint64_t*)(a7 + 0x38));
            uint64_t p28 = *(uint64_t*)(a7 + 0x28);
            if (p28 && readable((void*)p28, 64)) hexascii("a7+28->", (void*)p28, 64);
        }
        if (a4 && readable((void*)a4, 0x40)) {
            uint64_t p28 = *(uint64_t*)(a4 + 0x28);
            L("  a4+0x28=%llx", (unsigned long long)p28);
            if (p28 && readable((void*)p28, 64)) hexascii("a4+28->", (void*)p28, 64);
        }
        if (a2 && readable((void*)a2, 0x20)) {
            uint64_t p10 = *(uint64_t*)(a2 + 0x10);
            if (p10 && readable((void*)p10, 128)) hexascii("a2+16->", (void*)p10, 128);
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
    L("=== recv_watch3 pid=%lu ===", (unsigned long)GetCurrentProcessId());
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