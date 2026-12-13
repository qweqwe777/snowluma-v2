/* find_official_base.c —— 在外部（注入器侧）扫目标进程，找到官方 DLL base 并写文件
 * 动机：在 QQ 进程内扫内存会拖死本体（VirtualQuery 全空间遍历 >25s → CPU 爆 → 崩）。
 * 这里用 VirtualQueryEx + ReadProcessMemory 在外部扫，稳定且快。
 *
 * 编译：gcc -shared -O2 -o find_official_base.dll find_official_base.c -static-libgcc
 * 调用：rundll32 或 node 的 addon 调 processId 版
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static const unsigned char NEEDLE[] = { 'q','q','_','h','o','o','k','.','d','l','l',0 };
#define NEEDLE_LEN 12
#define STRING_OFFSET 0x73ca2
#define OUT_FILE "D:\\SnowLuma-v2\\test\\official-base.txt"

/* 扫目标进程，返回 base；失败返回 NULL */
__declspec(dllexport) unsigned long long sl2_find_official_base(unsigned long pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return 0;

    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* addr = (unsigned char*)0x7FF000000000ULL;   /* 高位区起扫 */
    unsigned long long found = 0;
    unsigned char buf[0x10000];

    while (VirtualQueryEx(h, addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && mbi.RegionSize <= 0x8000000 &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
            unsigned char* p = (unsigned char*)mbi.BaseAddress;
            unsigned char* end = p + mbi.RegionSize;
            while (p < end) {
                SIZE_T chunk = (SIZE_T)(end - p);
                if (chunk > sizeof(buf)) chunk = sizeof(buf);
                SIZE_T got = 0;
                if (ReadProcessMemory(h, p, buf, chunk, &got) && got >= NEEDLE_LEN) {
                    for (SIZE_T i = 0; i + NEEDLE_LEN <= got; i++) {
                        if (buf[i] == 'q' && memcmp(buf + i, NEEDLE, NEEDLE_LEN) == 0) {
                            unsigned long long cand = (unsigned long long)(uintptr_t)(p + i) - STRING_OFFSET;
                            unsigned char mz[2] = {0};
                            SIZE_T g2 = 0;
                            if (ReadProcessMemory(h, (LPCVOID)(uintptr_t)cand, mz, 2, &g2) && g2 == 2 &&
                                mz[0] == 'M' && mz[1] == 'Z') {
                                found = cand;
                                break;
                            }
                        }
                    }
                }
                if (found) break;
                p += chunk;
            }
        }
        if (found) break;
        {
            SIZE_T step = mbi.RegionSize ? mbi.RegionSize : 0x1000;
            addr = (unsigned char*)mbi.BaseAddress + step;
        }
    }
    CloseHandle(h);
    return found;
}

/* 把结果写文件（DLL 读这个文件） */
__declspec(dllexport) int sl2_write_official_base(unsigned long pid) {
    unsigned long long base = sl2_find_official_base(pid);
    if (!base) return 0;
    HANDLE f = CreateFileA(OUT_FILE, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    char buf[32];
    int n = _snprintf(buf, sizeof(buf), "%llx\n", base);
    DWORD w = 0;
    WriteFile(f, buf, (DWORD)n, &w, NULL);
    CloseHandle(f);
    return 1;
}

/* 供 rundll32 调用：rundll32 find_official_base.dll,sl2_rundll <pid> */
__declspec(dllexport) void sl2_rundll(HWND hwnd, HINSTANCE hi, LPSTR args, int show) {
    (void)hwnd; (void)hi; (void)show;
    unsigned long pid = (unsigned long)atoi(args ? args : "0");
    if (pid) sl2_write_official_base(pid);
}
