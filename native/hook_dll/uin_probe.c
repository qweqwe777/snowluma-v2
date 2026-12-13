/* uin_probe.c —— 真实 QQ 进程内验证 uin 检测路径（独立于管道）
 * 期望：检出 1278326288（测试号）
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef void (*get_singleton_t)(void** out);

static DWORD WINAPI run(LPVOID p) {
    (void)p;
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    char buf[256];
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\uin-probe.log",
                           FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD n;

    if (!w) {
        const char* m = "[uin] wrapper.node not loaded\r\n";
        WriteFile(f, m, (DWORD)strlen(m), &n, NULL);
        CloseHandle(f); return 0;
    }

    void* outs[2] = { 0, 0 };
    ((get_singleton_t)((unsigned char*)w + 0x761094))(outs);
    void* s = outs[0];
    _snprintf(buf, sizeof(buf), "[uin] singleton=%p\r\n", s);
    WriteFile(f, buf, (DWORD)strlen(buf), &n, NULL);

    uint64_t uin = 0;
    if (s) {
        void* o58 = *(void**)((unsigned char*)s + 0x58);
        if (o58) {
            uint64_t v = *(uint64_t*)((unsigned char*)o58 + 0xd8);
            _snprintf(buf, sizeof(buf), "[uin] path1 s+0x58=%p +0xd8=%llu\r\n",
                      o58, (unsigned long long)v);
            WriteFile(f, buf, (DWORD)strlen(buf), &n, NULL);
            if (v > 10000 && v < 0xFFFFFFFFULL) uin = v;
        }
        void* o60 = *(void**)((unsigned char*)s + 0x60);
        if (o60) {
            uint64_t v = *(uint64_t*)((unsigned char*)o60 + 0x160);
            _snprintf(buf, sizeof(buf), "[uin] path2 s+0x60=%p +0x160=%llu\r\n",
                      o60, (unsigned long long)v);
            WriteFile(f, buf, (DWORD)strlen(buf), &n, NULL);
            if (!uin && v > 10000 && v < 0xFFFFFFFFULL) uin = v;
        }
    }
    _snprintf(buf, sizeof(buf), "[uin] RESULT=%llu %s\r\n", (unsigned long long)uin,
              uin == 1278326288ULL ? "== EXPECTED" : "MISMATCH");
    WriteFile(f, buf, (DWORD)strlen(buf), &n, NULL);
    CloseHandle(f);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); CreateThread(NULL, 0, run, NULL, 0, NULL); }
    return TRUE;
}
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
