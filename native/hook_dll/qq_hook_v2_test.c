/* qq_hook_v2 —— SnowLuma 重写版 hook DLL（v2.4.3）
 *
 * v2.4.3 范围（今晚交付）：
 *   1. DllMain + 主线程骨架（对齐官方 FUN_1800010a0 的线程模型）
 *   2. 双命名管道服务器：\\.\pipe\mojo.<pid>.control / .recv
 *      （对齐官方 mojo 命名，JS 侧 QqHookClient 无需改就能连）
 *   3. QPS1 帧协议完整实现（收帧/发帧，与 index.mjs FrameReader 字节级兼容）
 *   4. op 分发框架 + echo 能力：op:2 请求原样回包（error=0），供 JS 侧联调
 *
 * v2.4.4 计划：
 *   - hook SSO 收发（定位 wrapper.node 内部函数，RtlLookupFunctionEntry + .pdata 路线）
 *   - 手动映射器（替换注入器的 LoadLibrary 路线）
 *   - unloadModuleManualAsync 完整实现
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pipe_protocol.h"

static void init_hook(void);   /* 观测 hook 初始化（v2.4.4） */
static uint64_t g_uin;
static uint64_t detect_uin(void);
static int v2_forward_sso(const char* cmd, const uint8_t* body, size_t bodyLen);

#define PIPE_BUF_CTRL  0x200000u   /* control 2MB（对齐官方第一档） */
#define PIPE_BUF_RECV  0x200000u

static HANDLE g_ctrlThread = NULL;
static HANDLE g_recvThread = NULL;
static volatile LONG g_running = 0;
static DWORD g_qqPid = 0;

/* ---------------- 帧构造：发一帧到命名管道 ---------------- */
static BOOL pipe_write_frame(HANDLE hPipe, uint16_t op, uint32_t requestId,
                             int32_t status, uint32_t flags, uint64_t value0,
                             const char* cmd, const char* msg,
                             const uint8_t* body, uint32_t bodyLen) {
    size_t cmdLen = cmd ? strlen(cmd) : 0;
    size_t msgLen = msg ? strlen(msg) : 0;
    if (cmdLen > QPS1_MAX_CMD || msgLen > QPS1_MAX_MSG || bodyLen > QPS1_MAX_BODY) return FALSE;

    qps1_header_t h;
    h.magic = QPS1_MAGIC; h.version = QPS1_VERSION; h.op = op;
    h.requestId = requestId; h.status = status; h.flags = flags;
    h.cmdLen = (uint32_t)cmdLen; h.msgLen = (uint32_t)msgLen; h.bodyLen = bodyLen;
    h.value0 = value0;

    DWORD w = 0;
    if (!WriteFile(hPipe, &h, QPS1_HEADER_SIZE, &w, NULL) || w != QPS1_HEADER_SIZE) return FALSE;
    if (cmdLen && !WriteFile(hPipe, cmd, (DWORD)cmdLen, &w, NULL)) return FALSE;
    if (msgLen && !WriteFile(hPipe, msg, (DWORD)msgLen, &w, NULL)) return FALSE;
    if (bodyLen && !WriteFile(hPipe, body, bodyLen, &w, NULL)) return FALSE;
    FlushFileBuffers(hPipe);
    return TRUE;
}

/* ---------------- control 通道：读帧 → op 分发 ---------------- */
static DWORD WINAPI control_thread(LPVOID param) {
    (void)param;
    init_hook();   /* v2.4.4：观测 hook（在线程里装，避开 loader lock） */
    char pipeName[128];
    sprintf(pipeName, "\\\\.\\pipe\\mojo.%lu.control.v2t", g_qqPid);

    while (InterlockedCompareExchange(&g_running, 0, 0)) {
        HANDLE h = CreateNamedPipeA(pipeName,
            PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, PIPE_BUF_CTRL, PIPE_BUF_CTRL, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }

        /* 等客户端（JS 层）连入 */
        if (ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
            /* 帧循环 */
            qps1_header_t hdr;
            uint8_t* payload = NULL;
            for (;;) {
                DWORD r = 0;
                if (!ReadFile(h, &hdr, QPS1_HEADER_SIZE, &r, NULL) || r != QPS1_HEADER_SIZE) break;
                if (hdr.magic != QPS1_MAGIC || hdr.version != QPS1_VERSION) break;

                uint32_t total = hdr.cmdLen + hdr.msgLen + hdr.bodyLen;
                if (total > QPS1_MAX_CMD + QPS1_MAX_MSG + QPS1_MAX_BODY) break;
                payload = (uint8_t*)malloc(total ? total : 1);
                if (total && (!ReadFile(h, payload, total, &r, NULL) || r != total)) { free(payload); payload = NULL; break; }

                if (hdr.op == QPS1_OP_REQUEST) {
                    /* v2.4.4：完整请求生命周期 = ack(3) → 处理 → reply(4) / error(5)
                     * 帧载荷里 cmd 不带 \0，必须用 hdr.cmdLen 截取。 */
                    const char* reqCmd = (const char*)payload;
                    const char* reqMsg = (const char*)payload + hdr.cmdLen;
                    const uint8_t* reqBody = payload + hdr.cmdLen + hdr.msgLen;

                    /* ① ack：先告诉 JS 已收到 */
                    pipe_write_frame(h, QPS1_OP_ACK, hdr.requestId, 0, 0, 0, NULL, NULL, NULL, 0);

                    /* ② 处理：v2.4.5 = 真实 SSO 转发；失败退回 echo 保证链路可测 */
                    char cmdBuf[64];
                    size_t cN = hdr.cmdLen < sizeof(cmdBuf) - 1 ? hdr.cmdLen : sizeof(cmdBuf) - 1;
                    memcpy(cmdBuf, reqCmd, cN); cmdBuf[cN] = 0;

                    int forwarded = 0;
                    if (hdr.cmdLen > 0 && hdr.cmdLen < 200) {
                        /* 不是 QPS1 内部命令（runtime/hello 等）才转发 */
                        if (!(hdr.cmdLen >= 7 && memcmp(cmdBuf, "runtime", 7) == 0)) {
                            forwarded = v2_forward_sso(cmdBuf, reqBody, hdr.bodyLen);
                        }
                    }

                    if (hdr.flags & QPS1_FLAG_WANT_REPLY) {
                        if (forwarded) {
                            /* TODO v2.4.6：异步响应到达后由回调 op4 推给 JS；
                             * 当前先回 ack 语义的 reply 占位，避免 JS 卡超时 */
                            pipe_write_frame(h, QPS1_OP_REPLY, hdr.requestId, 0, 0, 0,
                                             cmdBuf, "forwarded-async", reqBody, hdr.bodyLen);
                        } else {
                            pipe_write_frame(h, QPS1_OP_REPLY, hdr.requestId, 0, 0, 0,
                                             cmdBuf, "echo by snowluma-v2 hook dll",
                                             reqBody, hdr.bodyLen);
                        }
                    }
                } else if (hdr.op == QPS1_OP_HELLO) {
                    pipe_write_frame(h, QPS1_OP_HELLO, hdr.requestId, 0, 0, 0, "hello", NULL, NULL, 0);
                }
                /* 未知 op：对齐官方 "unsupported pipe op" 语义，回 op5 error */
                else {
                    pipe_write_frame(h, QPS1_OP_ERROR, hdr.requestId, -1, 0, 0,
                                     hdr.cmdLen ? (const char*)payload : "unknown-op",
                                     "unsupported pipe op", NULL, 0);
                }
                free(payload);
                payload = NULL;
            }
            free(payload);
        }
        FlushFileBuffers(h);
        DisconnectNamedPipe(h);
        CloseHandle(h);
    }
    return 0;
}

/* ---------------- recv 通道：等 JS 连入 → 发 hello ---------------- */
static DWORD WINAPI recv_thread(LPVOID param) {
    (void)param;
    char pipeName[128];
    sprintf(pipeName, "\\\\.\\pipe\\mojo.%lu.recv.v2t", g_qqPid);

    while (InterlockedCompareExchange(&g_running, 0, 0)) {
        HANDLE h = CreateNamedPipeA(pipeName,
            PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, PIPE_BUF_RECV, 0x10000, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }

        if (ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
            /* JS 侧连入即发 hello（对齐官方 reason=hello_received 的就绪语义） */
            pipe_write_frame(h, QPS1_OP_HELLO, 0, 0, 0, 0, "hello", "snowluma-v2 ready", NULL, 0);

            /* 登录态：用实测的 uin 路径检测；未登录先推 flags=0 占位 */
            g_uin = detect_uin();
            if (g_uin) {
                pipe_write_frame(h, QPS1_OP_LOGIN, 0, 1, QPS1_FLAG_LOGGED_IN, g_uin,
                                 NULL, "logged-in", NULL, 0);
            } else {
                pipe_write_frame(h, QPS1_OP_LOGIN, 0, 0, 0, 0, NULL, "not-logged-in", NULL, 0);
            }

            /* v2.4.5：事件推送循环（SSO 收包/登录态变化/断连），期间定期复检 uin */
            int recheck = 0;
            while (InterlockedCompareExchange(&g_running, 0, 0)) {
                Sleep(200);
                if (++recheck % 50 == 0) {   /* 每 10 秒复检一次登录态 */
                    uint64_t u = detect_uin();
                    if (u && u != g_uin) {
                        g_uin = u;
                        pipe_write_frame(h, QPS1_OP_LOGIN, 0, 1, QPS1_FLAG_LOGGED_IN, g_uin,
                                         NULL, "logged-in", NULL, 0);
                    }
                }
            }
        }
        FlushFileBuffers(h);
        DisconnectNamedPipe(h);
        CloseHandle(h);
    }
    return 0;
}

/* ---------------- 登录检测（v2.4.4）----------------
 * 路径（2026-11-16 实测，两条都验证过）：
 *   单例 = wrapper+0x761094(&buf)  → buf[0]
 *   uin  = *(uint64*)(*(void**)(singleton + 0x58) + 0xd8)
 *   备选：singleton + 0x60 → +0x160
 */
static uint64_t g_uin = 0;

static uint64_t detect_uin(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return 0;
    void* buf[2] = { 0, 0 };
    ((void (*)(void**))((unsigned char*)w + 0x761094))(buf);
    void* singleton = buf[0];
    if (!singleton) return 0;

    void* obj = *(void**)((unsigned char*)singleton + 0x58);
    if (obj) {
        uint64_t uin = *(uint64_t*)((unsigned char*)obj + 0xd8);
        if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
    }
    obj = *(void**)((unsigned char*)singleton + 0x60);
    if (obj) {
        uint64_t uin = *(uint64_t*)((unsigned char*)obj + 0x160);
        if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
    }
    return 0;
}

/* ---------------- SSO 转发（v2.4.5）----------------
 * 依据：SNOWLUMA-REWRITE.md §10.9-10.11
 *   fn(单例, cmdObj, bodyRef, replyState)，fn = wrapper+0x7788b0
 *   cmdObj = libstdc++ std::string 布局：短命令(<23)内联，长命令用 ctx[0x78] 分配
 *   a1 = 单例 + 0x10（第二基类子对象，obs8 实证 0x1EE5C8ECB50 = singleton+0x10）
 */
static HMODULE g_ssoWrapper = NULL;
static void* g_ssoSingleton = NULL;

static int v2_forward_sso(const char* cmd, const uint8_t* body, size_t bodyLen) {
    if (!g_ssoWrapper) g_ssoWrapper = GetModuleHandleW(L"wrapper.node");
    if (!g_ssoWrapper || !cmd) return 0;

    if (!g_ssoSingleton) {
        void* buf[2] = { 0, 0 };
        ((void (*)(void**))((unsigned char*)g_ssoWrapper + 0x761094))(buf);
        g_ssoSingleton = buf[0];
    }
    if (!g_ssoSingleton) return 0;

    size_t cmdLen = strlen(cmd);
    unsigned char c[32];
    memset(c, 0, sizeof(c));
    if (cmdLen < 0x17) {
        *(uint64_t*)c = (uint64_t)(cmdLen * 2);
        memcpy(c + 16, cmd, cmdLen);
    } else {
        void* p = ((void* (*)(size_t))((unsigned char*)g_ssoWrapper + 0xbdb3fc))(cmdLen + 1);
        if (!p) return 0;
        memcpy(p, cmd, cmdLen);
        ((char*)p)[cmdLen] = 0;
        *(uint64_t*)c = (uint64_t)((cmdLen + 1) * 2 + 1);
        *(uint64_t*)(c + 8) = (uint64_t)cmdLen;
        *(void**)(c + 24) = p;
    }
    void* bodyRef[2];
    bodyRef[0] = (void*)body;
    bodyRef[1] = (void*)((const char*)body + bodyLen);

    void* self = (void*)((char*)g_ssoSingleton + 0x10);
    ((void (*)(void*, void*, void*, void*))((unsigned char*)g_ssoWrapper + 0x7788b0))(
        self, c, bodyRef, NULL);
    return 1;
}

/* ---------------- wrapper 观测 hook（v2.4.4）----------------
 * 目标：验证 ctx 槽 RVA 定位 + 还原 SSO 函数参数语义（先观测后理解）。
 * ctx+0x70 = wrapper+0x710ae8（官方 DLL 持有的收发相关函数）。
 * 挂上后只 dump 参数指针内容，不改行为；QQ 收包时参数里应有 cmd 字符串/protobuf。
 */
#include "MinHook.h"

typedef void (*fn_710ae8_t)(long long, void*, void*, unsigned char, void*);
static fn_710ae8_t orig_710ae8 = NULL;
static volatile LONG g_dumpCount = 0;

static void dump_mem_to_file(const char* tag, void* p, size_t len) {
    if (!p) return;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\hook-params.log",
                           FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    char head[160];
    int n = _snprintf(head, sizeof(head), "[%s] ptr=%p\r\n", tag, p);
    DWORD w;
    WriteFile(f, head, n, &w, NULL);
    unsigned char* b = (unsigned char*)p;
    for (size_t i = 0; i < len; i += 32) {
        char line[120]; int pos = 0;
        pos += _snprintf(line + pos, sizeof(line) - pos, "  +%03zx ", i);
        for (size_t j = 0; j < 32 && i + j < len; j++)
            pos += _snprintf(line + pos, sizeof(line) - pos, "%02x ", b[i + j]);
        pos += _snprintf(line + pos, sizeof(line) - pos, " ");
        for (size_t j = 0; j < 32 && i + j < len; j++) {
            unsigned char c = b[i + j];
            pos += _snprintf(line + pos, sizeof(line) - pos, "%c", (c >= 0x20 && c < 0x7f) ? c : '.');
        }
        pos += _snprintf(line + pos, sizeof(line) - pos, "\r\n");
        WriteFile(f, line, pos, &w, NULL);
    }
    CloseHandle(f);
}

static void __fastcall my_710ae8(long long a1, void* a2, void* a3, unsigned char a4, void* a5) {
    LONG n = InterlockedIncrement(&g_dumpCount);
    if (n <= 50) {   /* obs5: 上限 50 */
        DWORD tid = GetCurrentThreadId();
        char tag[64];
        _snprintf(tag, sizeof(tag), "[obs5]call#%ld tid=%lu", n, tid);
        dump_mem_to_file(tag, (void*)a1, 48);
        dump_mem_to_file(tag, a2, 48);
        /* v2: 顺 a2 指针追一层——+0x10 是 cmd C 串（实测），+0x20/+0x28 是 body 候选 */
        if (a2) {
            void* p10 = *(void**)((unsigned char*)a2 + 0x10);
            void* p20 = *(void**)((unsigned char*)a2 + 0x20);
            void* p28 = *(void**)((unsigned char*)a2 + 0x28);
            dump_mem_to_file("a2->[0x10]=cmd", p10, 80);
            dump_mem_to_file("a2->[0x20]=body?", p20, 96);
            dump_mem_to_file("a2->[0x28]=body?", p28, 48);
        }
        dump_mem_to_file(tag, a3, 32);
        if (a3) {
            void* q0 = *(void**)a3;
            dump_mem_to_file("a3->[0x00]", q0, 96);
        }
    }
    orig_710ae8(a1, a2, a3, a4, a5);
}

static void init_hook(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    void* target = (void*)((unsigned char*)w + 0x710ae8);

    if (MH_Initialize() != MH_OK) return;
    if (MH_CreateHook(target, (void*)&my_710ae8, (void**)&orig_710ae8) != MH_OK) return;
    if (MH_EnableHook(target) != MH_OK) return;

    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\hook-params.log",
                           FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char msg[128];
        int n = _snprintf(msg, sizeof(msg), "[init] hook installed on wrapper+0x710ae8 (base=%p)\r\n", w);
        DWORD wr;
        WriteFile(f, msg, n, &wr, NULL);
        CloseHandle(f);
    }
}

/* ---------------- 入口 ---------------- */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        g_qqPid = GetCurrentProcessId();
        InterlockedExchange(&g_running, 1);
        g_ctrlThread = CreateThread(NULL, 0, control_thread, NULL, 0, NULL);
        g_recvThread = CreateThread(NULL, 0, recv_thread, NULL, 0, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_running, 0);
        if (g_ctrlThread) { WaitForSingleObject(g_ctrlThread, 3000); CloseHandle(g_ctrlThread); }
        if (g_recvThread) { WaitForSingleObject(g_recvThread, 3000); CloseHandle(g_recvThread); }
    }
    return TRUE;
}

/* 官方同名导出：JS 侧 prepare-unload 语义 */
__declspec(dllexport) DWORD __cdecl snowluma_prepare_unload_v1(void) {
    InterlockedExchange(&g_running, 0);
    return 0;
}
