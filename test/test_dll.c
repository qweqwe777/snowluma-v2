/* test_dll.c —— 注入验证 DLL：DllMain 起线程写标记文件（不能在 DllMain 直接做文件 IO 安全操作） */
#include <windows.h>

static DWORD WINAPI MarkerThread(LPVOID param) {
    (void)param;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\injected.ok", GENERIC_WRITE,
                           0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD pid = GetCurrentProcessId();
        char buf[64];
        int n = wsprintfA(buf, "injected pid=%lu\r\n", pid);
        DWORD w;
        WriteFile(f, buf, n, &w, NULL);
        CloseHandle(f);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, MarkerThread, NULL, 0, NULL);
    }
    return TRUE;
}
