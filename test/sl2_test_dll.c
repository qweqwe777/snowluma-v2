/* 测试 DLL v2：TLS 回调只做纯内存标记（不能碰 CRT！），DllMain 再落文件 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static volatile LONG g_run = 1;
static volatile LONG g_tlsHits = 0;

static void mark(const char* tag) {
    char path[MAX_PATH];
    sprintf(path, "D:\\SnowLuma-v2\\test\\sl2test-%lu.%s", GetCurrentProcessId(), tag);
    FILE* f = fopen(path, "w");
    if (f) { fprintf(f, "%s tick=%lu tlsHits=%ld\n", tag, GetTickCount(), g_tlsHits); fclose(f); }
}

static void NTAPI my_tls_cb(PVOID h, DWORD reason, PVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) InterlockedIncrement(&g_tlsHits);
}
__attribute__((section(".CRT$XLB"))) void (NTAPI* const g_my_tls_cb)(PVOID, DWORD, PVOID) = my_tls_cb;

static DWORD WINAPI heartbeat(LPVOID p) {
    (void)p;
    char path[MAX_PATH];
    sprintf(path, "D:\\SnowLuma-v2\\test\\sl2test-%lu.heartbeat", GetCurrentProcessId());
    while (g_run) {
        FILE* f = fopen(path, "a");
        if (f) { fprintf(f, "beat %lu\n", GetTickCount()); fclose(f); }
        Sleep(500);
    }
    return 0;
}

__declspec(dllexport) void sl2_test_stop(void) { InterlockedExchange(&g_run, 0); }

static void raw_mark(const char* tag) {
    char path[MAX_PATH];
    sprintf(path, "D:\\SnowLuma-v2\\test\\sl2test-%lu.%s", GetCurrentProcessId(), tag);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    char line[96];
    int n = sprintf(line, "%s\n", tag);
    DWORD wr = 0;
    WriteFile(h, line, (DWORD)n, &wr, NULL);
    CloseHandle(h);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        raw_mark("raw");                 /* 不依赖 CRT，最先落盘 */
        DisableThreadLibraryCalls(h);
        mark("attach");                  /* 依赖 CRT：fopen */
        CreateThread(NULL, 0, heartbeat, NULL, 0, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_run, 0);
    }
    return TRUE;
}
