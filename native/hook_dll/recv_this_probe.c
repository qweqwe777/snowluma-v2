/* recv_this_probe.c —— 从 MSF recv 的 this(a1) 找 SSO 发送对象（2026-12-13 晚）
 * 已知本进程 SSO sender=0x211f1880000（三实例互证），send target=wrapper+0x7816B0。
 * 首包时：dump a1 前 0x400；读 sender vtable V；在 a1 及其一级子对象里找
 *   (a) qword==sender  (b) qword P 且 [P]==V；并扫 .rdata 找含 sendTarget 的 vtable。
 * 产物：D:\SnowLuma-v2\test\recv-this-probe.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include "MinHook.h"

static void L(const char* fmt, ...) {
    char b[1400]; va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap); va_end(ap); b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\recv-this-probe.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(f, b, (DWORD)strlen(b), &w, NULL); WriteFile(f, "\r\n", 2, &w, NULL);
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

#define KNOWN_SENDER 0x211f1880000ULL

typedef uint64_t (*recv_fn_t)(uint64_t, uint64_t, uint64_t, uint64_t,
                              uint64_t, uint64_t, uint64_t, uint64_t);
static recv_fn_t g_orig = NULL;
static volatile LONG g_done = 0;

static void find_in(const char* tag, uint64_t obj, size_t span, uint64_t sender, uint64_t V) {
    if (!obj || !readable((void*)obj, span)) return;
    for (size_t off = 0; off + 8 <= span; off += 8) {
        uint64_t q = *(uint64_t*)(obj + off);
        if (q == sender) L("  ★★ %s+0x%zX == SENDER (%llx)", tag, off, (unsigned long long)q);
        if (q && q != sender && readable((void*)q, 8)) {
            uint64_t v = *(uint64_t*)q;
            if (v == V) L("  ★ %s+0x%zX -> %llx  vtable==V (%llx)", tag, off, (unsigned long long)q, (unsigned long long)v);
        }
    }
}

static uint64_t my_recv(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                        uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    if (InterlockedIncrement(&g_done) == 1) {
        L("=== recv_this_probe pid=%lu ===", (unsigned long)GetCurrentProcessId());
        L("a1(MSF this)=%llx  a2=%llx a7=%llx", (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a7);
        uint64_t sender = KNOWN_SENDER;
        uint64_t V = 0;
        if (readable((void*)sender, 0x40)) {
            V = *(uint64_t*)sender;
            L("KNOWN_SENDER=%llx vtable V=%llx", (unsigned long long)sender, (unsigned long long)V);
            char hx[200]; size_t o = 0;
            for (int j = 0; j < 8; j++) o += _snprintf(hx + o, sizeof(hx) - o, "%llx ", (unsigned long long)*(uint64_t*)(sender + j * 8));
            L("sender[0..0x40]: %s", hx);
        } else L("KNOWN_SENDER 不可读（进程已变？）");

        /* send target 与 .rdata vtable 扫描 */
        HMODULE w = GetModuleHandleW(L"wrapper.node");
        if (w) {
            uint64_t sendTarget = (uint64_t)((unsigned char*)w + 0x7816B0);
            L("wrapper=%p sendTarget=%llx", (void*)w, (unsigned long long)sendTarget);
            unsigned char* base = (unsigned char*)w;
            IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
            IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
            IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
            for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                char nm[9] = {0}; memcpy(nm, sec[i].Name, 8);
                if (strcmp(nm, ".rdata")) continue;
                unsigned char* rd = base + sec[i].VirtualAddress;
                size_t rsz = sec[i].Misc.VirtualSize;
                int found = 0;
                for (size_t k = 0; k + 8 <= rsz; k += 8) {
                    uint64_t q = *(uint64_t*)(rd + k);
                    if (q == sendTarget) {
                        uint64_t slotAddr = (uint64_t)(rd + k);
                        L("  .rdata vtable slot @%llx (rva 0x%zX) == sendTarget", (unsigned long long)slotAddr, (size_t)(rd + k - base));
                        /* 向前找 vtable 头（连续 wrapper .rdata/.text 指针的起点）：回退最多 0x80 */
                        for (int back = 0; back <= 0x80; back += 8) {
                            uint64_t va = slotAddr - back;
                            if (readable((void*)va, 8) && *(uint64_t*)va == V) {
                                L("    → vtable 头 @%llx (slot-0x%X) == V！sender 类 vtable 确认", (unsigned long long)va, back);
                                found = 1; break;
                            }
                        }
                        if (!found) L("    （附近未直接找到 V，slot 前 8 项 dump 见下）");
                        char hx[200]; size_t o = 0;
                        for (int j = -4; j < 4; j++) o += _snprintf(hx + o, sizeof(hx) - o, "%llx ", (unsigned long long)*(uint64_t*)(slotAddr + j * 8));
                        L("    slot[-4..+4]: %s", hx);
                        if (++found >= 3) break;
                    }
                }
            }
        }

        /* 在 a1 及一级子对象里找 sender / V */
        if (a1 && readable((void*)a1, 0x400)) {
            char hx[400]; size_t o = 0;
            for (int j = 0; j < 16; j++) o += _snprintf(hx + o, sizeof(hx) - o, "%llx ", (unsigned long long)*(uint64_t*)(a1 + j * 8));
            L("a1[0..0x80]: %s", hx);
            find_in("a1", a1, 0x400, sender, V);
            for (size_t off = 0; off + 8 <= 0x400; off += 8) {
                uint64_t sub = *(uint64_t*)(a1 + off);
                if (sub && readable((void*)sub, 0x200)) {
                    char tag[40]; _snprintf(tag, sizeof(tag), "a1+0x%zX->%llx", off, (unsigned long long)sub);
                    find_in(tag, sub, 0x200, sender, V);
                }
            }
        }
        L("=== probe done ===");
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
    const char* marker = "MSF recv seq:"; size_t ml = strlen(marker);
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
                    if (site < b) hi = mid; else if (site >= e) lo = mid + 1;
                    else return (uintptr_t)(base + b);
                }
            }
        }
    }
    return 0;
}
static DWORD WINAPI worker(LPVOID p) {
    (void)p;
    uintptr_t fn = locate_recv();
    if (!fn) { L("[fatal] locate failed"); return 0; }
    MH_Initialize();
    if (MH_CreateHook((LPVOID)fn, (LPVOID)my_recv, (LPVOID*)&g_orig) != MH_OK) { L("[fatal] CreateHook"); return 0; }
    if (MH_EnableHook((LPVOID)fn) != MH_OK) { L("[fatal] EnableHook"); return 0; }
    L("[hook] installed target=%p", (void*)fn);
    return 0;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, worker, NULL, 0, NULL); }
    return TRUE;
}