/* qq_hook_probe.c —— v2.4.4 里程碑探针：拿 QQ 服务单例 + 验证虚表
 *
 * 依据（docs/SNOWLUMA-REWRITE.md §10.5）：
 *   wrapper+0x761094 = 单例获取器（惰性构造 0x350 对象，存 wrapper+0x6a104a8）
 *   单例主虚表 = wrapper+0x412fd88（33 项，[17]=0x7635bc = SSO 请求方法）
 * 本探针只读：拿单例、读虚表指针、验证归属，不调任何业务方法。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static HANDLE g_log = NULL;

static void log_open(void) {
    if (!g_log) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\probe.log",
                            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
}

static void L(const char* s) {
    log_open();
    if (!g_log || g_log == INVALID_HANDLE_VALUE) return;
    DWORD w;
    WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}

/* 0x761094 的原型：void*** out → 写回 {singleon_ptr, refcount_obj} */
typedef void (*get_singleton_t)(void** out);

static DWORD WINAPI probe_thread(LPVOID p) {
    (void)p;
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[probe] wrapper.node not loaded\r\n"); return 0; }

    char buf[256];
    _snprintf(buf, sizeof(buf), "[probe] wrapper base=%p\r\n", (void*)w);
    L(buf);

    get_singleton_t fn = (get_singleton_t)((unsigned char*)w + 0x761094);
    void* out[4] = { 0, 0, 0, 0 };

    fn(out);

    void* singleton = out[0];
    void* refobj = out[1];
    _snprintf(buf, sizeof(buf), "[probe] singleton=%p refobj=%p\r\n", singleton, refobj);
    L(buf);

    if (!singleton) { L("[probe] singleton NULL\r\n"); return 0; }

    /* 验证：单例首字段 = 虚表指针，应落在 wrapper 内且 == wrapper+0x412fd88 */
    void** vtable = *(void***)singleton;
    uintptr_t vOff = (uintptr_t)vtable - (uintptr_t)w;
    _snprintf(buf, sizeof(buf), "[probe] vtable=%p (wrapper+0x%llx) %s\r\n",
              vtable, (unsigned long long)vOff,
              (vOff == 0x412fd88ULL) ? "== EXPECTED 0x412fd88" : "MISMATCH");
    L(buf);

    /* dump 虚表前 20 项（人工核对方法布局） */
    if (vOff < 0x8000000ULL) {
        for (int i = 0; i < 20; i++) {
            void* m = ((void**)vtable)[i];
            uintptr_t mo = (uintptr_t)m - (uintptr_t)w;
            _snprintf(buf, sizeof(buf), "[probe]   vtable[%02d] = %p (wrapper+0x%llx)\r\n",
                      i, m, (unsigned long long)mo);
            L(buf);
        }
    }

    /* dump 单例前 0x40 字节 */
    L("[probe] singleton head:\r\n");
    {
        unsigned char* b = (unsigned char*)singleton;
        for (int i = 0; i < 0x40; i += 16) {
            int pos = _snprintf(buf, sizeof(buf), "  +%02x: ", i);
            for (int j = 0; j < 16; j++)
                pos += _snprintf(buf + pos, sizeof(buf) - pos, "%02x ", b[i + j]);
            pos += _snprintf(buf + pos, sizeof(buf) - pos, "\r\n");
            L(buf);
        }
    }

    L("[probe] DONE\r\n");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, probe_thread, NULL, 0, NULL);
    }
    return TRUE;
}

__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) { return 0; }
