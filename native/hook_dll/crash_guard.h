/* crash_guard.h —— 崩溃护栏（2026-11-16 主人批评「QQ 老是崩」后加）
 *
 * 原理：任何对 QQ 内部结构的调用都可能因参数非法抛访问违例，直接崩进程。
 *   setjmp/longjmp + VEH：把危险调用包在保护块里，异常时跳回并记录，不崩进程。
 *
 * 用法：
 *   GUARDED(call_result, fn(args...), "描述");
 *   或手动：
 *   if (crash_guard_enter()) { fn(args); crash_guard_leave(); }
 *   else { 记录了异常 = 调用失败 }
 */
#ifndef CRASH_GUARD_H
#define CRASH_GUARD_H

#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static __thread jmp_buf g_guard_jmp;
static __thread volatile LONG g_guard_armed = 0;

static void guard_log(const char* msg) {
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\crash-guard.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    char buf[512];
    int n = _snprintf(buf, sizeof(buf), "[%lu] %s\r\n", GetTickCount(), msg);
    DWORD w;
    WriteFile(f, buf, n > 0 ? n : 0, &w, NULL);
    CloseHandle(f);
}

static LONG CALLBACK crash_guard_veh(EXCEPTION_POINTERS* ep) {
    if (!g_guard_armed) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    /* 只拦截内存访问类异常（参数非法的主要形态）；其他异常放过避免掩盖真问题 */
    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
        code == EXCEPTION_INT_DIVIDE_BY_ZERO || code == EXCEPTION_PRIV_INSTRUCTION ||
        code == EXCEPTION_IN_PAGE_ERROR) {
        g_guard_armed = 0;
        char b[256];
        _snprintf(b, sizeof(b), "GUARD: caught 0x%lx at %p, recovering via longjmp",
                  code, ep->ExceptionRecord->ExceptionAddress);
        guard_log(b);
        /* 记录崩溃现场的调用栈（RIP/RSP + 栈上几个返回地址），用于定位"谁调了这个地址" */
        {
            CONTEXT* ctx = ep->ContextRecord;
            char sb[400];
            _snprintf(sb, sizeof(sb), "  RIP=%p RSP=%p RBP=%p RAX=%p RCX=%p RDX=%p",
                      (void*)ctx->Rip, (void*)ctx->Rsp, (void*)ctx->Rbp,
                      (void*)ctx->Rax, (void*)ctx->Rcx, (void*)ctx->Rdx);
            guard_log(sb);
            unsigned long long* sp = (unsigned long long*)ctx->Rsp;
            MEMORY_BASIC_INFORMATION m2;
            if (sp && VirtualQuery(sp, &m2, sizeof(m2)) && m2.State == MEM_COMMIT) {
                _snprintf(sb, sizeof(sb), "  stack[0..5]=%p %p %p %p %p %p",
                          (void*)sp[0], (void*)sp[1], (void*)sp[2], (void*)sp[3], (void*)sp[4], (void*)sp[5]);
                guard_log(sb);
            }
            /* 归一化到模块偏移，直接看是谁 */
            HMODULE w = GetModuleHandleW(L"wrapper.node");
            unsigned long long wb = (unsigned long long)(uintptr_t)w;
            if (w && ctx->Rip >= wb && ctx->Rip < wb + 0x8000000ULL) {
                _snprintf(sb, sizeof(sb), "  RIP is wrapper+0x%llx", (unsigned long long)(ctx->Rip - wb));
                guard_log(sb);
            }
        }
        longjmp(g_guard_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int crash_guard_install(void) {
    static LONG installed = 0;
    if (InterlockedCompareExchange(&installed, 1, 0) == 0) {
        AddVectoredExceptionHandler(1, crash_guard_veh);
        guard_log("crash guard installed");
    }
    return 1;
}

/* 进入保护块：返回 1 = 正常进入（调用方要 leave）；0 = 刚从异常恢复（调用方跳过） */
#define crash_guard_enter() (setjmp(g_guard_jmp) == 0 ? (g_guard_armed = 1) : 0)
#define crash_guard_leave() (g_guard_armed = 0)

#endif
