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
#include "crash_guard.h"
#include "sl2_locate.h"
#include "sl2_ctx.h"
#include "MinHook.h"

static void init_hook(void);   /* 观测 hook 初始化（v2.4.4） */
static uint64_t g_uin;
static uint64_t detect_uin(void);
static int v2_readable(const void* p, size_t n);
static unsigned char* find_official_base(void);
static int v2_forward_sso(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t seq);
static int v2_forward_async(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t requestId);
static void pending_push(uint32_t requestId, const char* cmd);
static void install_response_hook(void);
static void install_write_frame_hook(void);
static int manual_hook(void* target, void* detour, void** origOut, int patchLen);
extern HANDLE g_ctrlPipeForReply;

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
    sprintf(pipeName, "\\\\.\\pipe\\mojo.%lu.control.v2z", g_qqPid);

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
                            pending_push(hdr.requestId, cmdBuf);
                            g_ctrlPipeForReply = h;
                            install_response_hook();

                            forwarded = v2_forward_async(cmdBuf, reqBody, hdr.bodyLen, hdr.requestId);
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
    sprintf(pipeName, "\\\\.\\pipe\\mojo.%lu.recv.v2z", g_qqPid);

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
    const unsigned char* fnp = (const unsigned char*)w + 0x761094;
    if (!v2_readable(fnp, 4) || fnp[0] != 0x55) return 0;   /* 预期 push rbp 序言 */
    ((void (*)(void**))fnp)(buf);
    void* singleton = buf[0];
    if (!singleton) return 0;

    /* 所有指针读取前校验，避免裸读崩进程（03:44 崩溃教训） */
    if (!v2_readable((unsigned char*)singleton + 0x58, 16)) return 0;
    void* obj = *(void**)((unsigned char*)singleton + 0x58);
    if (obj && v2_readable((unsigned char*)obj + 0xd8, 8)) {
        uint64_t uin = *(uint64_t*)((unsigned char*)obj + 0xd8);
        if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
    }
    obj = *(void**)((unsigned char*)singleton + 0x60);
    if (obj && v2_readable((unsigned char*)obj + 0x160, 8)) {
        uint64_t uin = *(uint64_t*)((unsigned char*)obj + 0x160);
        if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
    }
    return 0;
}


/* 找官方 DLL 基址（手动映射，扫 "qq_hook.dll" 串） */
static unsigned char* g_officialBase = NULL;
static DWORD g_scanT0 = 0;
static unsigned char* find_official_base(void) {
    if (g_officialBase) return g_officialBase;

    /* 优先：从注入器写好的文件读 base（避免在 QQ 进程里扫内存拖死本体） */
    {
        HANDLE f = CreateFileA("D:////SnowLuma-v2////test////official-base.txt", GENERIC_READ,
            FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            char buf[64] = {0};
            DWORD got = 0;
            ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
            CloseHandle(f);
            unsigned long long v = 0;
            if (got > 0 && sscanf(buf, "%llx", &v) == 1 && v > 0x10000) {
                unsigned char* base = (unsigned char*)(uintptr_t)v;
                MEMORY_BASIC_INFORMATION m2;
                if (VirtualQuery(base, &m2, sizeof(m2)) && m2.State == MEM_COMMIT &&
                    base[0] == 'M' && base[1] == 'Z') {
                    g_officialBase = base;
                    guard_log("find_official: base from file (fast path)");
                    return base;
                }
            }
        }
    }

    g_scanT0 = GetTickCount();
    static const unsigned char needle[] = { 'q','q','_','h','o','o','k','.','d','l','l',0 };
    MEMORY_BASIC_INFORMATION mbi;
    /* 手动映射的 DLL 落在 0x7FF0_0000_0000 以上的高位区；
     * 从 0 开始 VirtualQuery 会遍历海量低地址小区域（实测 >25s 未完），改为高位起扫。 */
    unsigned char* addr = (unsigned char*)0x7FF000000000ULL;
    DWORD t0 = GetTickCount();
    int scanned = 0, skipped = 0;
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        scanned++;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE)) && mbi.RegionSize < 0x8000000) {
            unsigned char* s = (unsigned char*)mbi.BaseAddress, *e = s + mbi.RegionSize;
            for (unsigned char* p = s; p + sizeof(needle) <= e; p++) {
                if (memcmp(p, needle, sizeof(needle)) == 0) {
                    unsigned char* base = p - 0x73ca2;
                    MEMORY_BASIC_INFORMATION m2;
                    if (VirtualQuery(base, &m2, sizeof(m2)) && m2.State == MEM_COMMIT && base[0] == 'M' && base[1] == 'Z') {
                        g_officialBase = base;
                        char b[160];
                        _snprintf(b, sizeof(b), "find_official: FOUND base=%p scanned=%d ms=%lu",
                                  base, scanned, GetTickCount() - t0);
                        guard_log(b);
                        return base;
                    }
                }
            }
        }
        else skipped++;
        addr = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
    }
    {
        char b[160];
        _snprintf(b, sizeof(b), "find_official: scanned=%d skipped=%d ms=%lu -> NOT FOUND",
                  scanned, skipped, GetTickCount() - t0);
        guard_log(b);
    }
    return NULL;
}

/* ---------------- dispatch 表定位（2026-11-16 04:00 实证）----------------
 * 官方 DLL 的 DAT_180075fe0（RVA 0x75fe0）指向 dispatch 表（6 slot）。
 * 官方 DLL 是手动映射，不在模块列表 → 扫内存找 "qq_hook.dll" 串定位 base。
 * 表实测：slot[1..6] → slr*.tmp（dispatcher 模块）。
 */
static void** g_dispatch = NULL;

static void** find_official_dispatch(void) {
    if (g_dispatch) return g_dispatch;
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char* addr = 0;
    static const unsigned char needle[] = { 'q','q','_','h','o','o','k','.','d','l','l',0 };
    while (VirtualQuery(addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE |
            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) && mbi.RegionSize < 0x8000000) {
            unsigned char* start = (unsigned char*)mbi.BaseAddress;
            unsigned char* end = start + mbi.RegionSize;
            for (unsigned char* p = start; p + sizeof(needle) <= end; p++) {
                if (memcmp(p, needle, sizeof(needle)) == 0) {
                    /* 命中 "qq_hook.dll" 串 → base = p - 0x73ca2 */
                    unsigned char* base = p - 0x73ca2;
                    /* 验证 base 是 MZ 头 */
                    if (IsBadReadPtr(base, 2)) { addr = (unsigned char*)(end); continue; }
                    if (base[0] == 'M' && base[1] == 'Z') {
                        void** tbl = NULL;
                        if (crash_guard_enter()) {
                            tbl = *(void***)(base + 0x75fe0);
                            crash_guard_leave();
                        }
                        if (tbl && !IsBadReadPtr(tbl, 0x40)) {
                            g_dispatch = tbl;
                            return tbl;
                        }
                    }
                }
            }
        }
        {
            SIZE_T step = mbi.RegionSize ? mbi.RegionSize : 0x1000;
            addr = (unsigned char*)mbi.BaseAddress + step;
        }
    }
    {
        char b[128];
        _snprintf(b, sizeof(b), "find_official_base: NOT FOUND ms=%lu", GetTickCount() - g_scanT0);
        guard_log(b);
    }
    return NULL;
}

/* ---------------- SSO 转发（v2.4.5）----------------
 * 依据：SNOWLUMA-REWRITE.md §10.9-10.11
 *   fn(单例, cmdObj, bodyRef, replyState)，fn = wrapper+0x7788b0
 *   cmdObj = libstdc++ std::string 布局：短命令(<23)内联，长命令用 ctx[0x78] 分配
 *   a1 = 单例 + 0x10（第二基类子对象，obs8 实证 0x1EE5C8ECB50 = singleton+0x10）
 */
static HMODULE g_ssoWrapper = NULL;
static void* g_ssoSingleton = NULL;



/* ---------------- 官方写管道帧钩子（0x104b0）----------------
 * 官方所有发给 JS 的 QPS1 帧都经过这里（含 op4 响应）。
 * 序言：41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC imm8 = 16 字节
 */
typedef void (*wf_t)(void*, void*);
static wf_t g_wfOrig = NULL;
static volatile LONG g_wfCount = 0;

static void __fastcall v2_on_write_frame(void* pipeCtx, void* dataDesc) {
    LONG n = InterlockedIncrement(&g_wfCount);
    if (n <= 60 && v2_readable(dataDesc, 16)) {
        const uint8_t* begin = *(const uint8_t**)dataDesc;
        const uint8_t* end = *((const uint8_t**)dataDesc + 1);
        ptrdiff_t total = end - begin;
        if (total >= 40 && total < 0x100000 && v2_readable(begin, 40)) {
            uint16_t op = *(const uint16_t*)(begin + 6);
            uint32_t rid = *(const uint32_t*)(begin + 8);
            uint32_t bodyLen = *(const uint32_t*)(begin + 28);
            char lb[160];
            _snprintf(lb, sizeof(lb), "WRITE-FRAME #%ld op=%u rid=%u bodyLen=%u total=%ld",
                      n, op, rid, bodyLen, (long)total);
            guard_log(lb);
            /* op=4 = reply：把它转给 v2 的管道 */
            if (op == 4 && bodyLen > 0 && bodyLen < 0x100000 && (size_t)(40 + bodyLen) <= (size_t)total) {
                const uint8_t* bodyPtr = begin + 40;   /* 简化：cmd/msg 长度通常为 0 时 body 在 40 */
                if (v2_readable(bodyPtr, bodyLen) && g_ctrlPipeForReply != INVALID_HANDLE_VALUE) {
                    _snprintf(lb, sizeof(lb), "WRITE-FRAME op4 body forwarded len=%u", bodyLen);
                    guard_log(lb);
                    pipe_write_frame(g_ctrlPipeForReply, QPS1_OP_REPLY, rid, 0, 0, 0,
                                     "", "official-reply", bodyPtr, bodyLen);
                }
            }
        }
    }
    g_wfOrig(pipeCtx, dataDesc);
}

static void install_write_frame_hook(void) {
    if (g_wfOrig) return;
    unsigned char* official = find_official_base();
    if (!official) return;
    void* tgt = (void*)(official + 0x104b0);
    const unsigned char* p = (const unsigned char*)tgt;
    const unsigned char expect[13] = { 0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x56,0x57,0x55,0x53,0x48 };
    if (!v2_readable(tgt, 16) || memcmp(p, expect, 13) != 0) {
        guard_log("wf hook: prologue mismatch, ABORT");
        return;
    }
    if (!manual_hook(tgt, (void*)&v2_on_write_frame, (void**)&g_wfOrig, 16)) {
        guard_log("wf hook: manual_hook failed");
        return;
    }
    guard_log("wf hook: installed on official+0x104b0");
}

/* ---------------- 手写 inline hook（v2.4.6，替代 MinHook）----------------
 * 起因：进程内多个 MinHook 副本冲突（MH_Initialize 返回非 OK/非 ALREADY）。
 * 做法：复制原指令到 trampoline，目标处写 5 字节 jmp。patchLen 必须覆盖完整指令。
 */
static int manual_hook(void* target, void* detour, void** origOut, int patchLen) {
    unsigned char* tramp = (unsigned char*)VirtualAlloc(NULL, patchLen + 16,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return 0;
    memcpy(tramp, target, patchLen);
    tramp[patchLen] = 0xE9;                                  /* jmp back */
    *(int32_t*)(tramp + patchLen + 1) =
        (int32_t)((unsigned char*)target + patchLen - (tramp + patchLen + 5));

    DWORD old;
    if (!VirtualProtect(target, patchLen, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return 0;
    }
    ((unsigned char*)target)[0] = 0xE9;
    *(int32_t*)((unsigned char*)target + 1) =
        (int32_t)((unsigned char*)detour - ((unsigned char*)target + 5));
    VirtualProtect(target, patchLen, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, patchLen);
    *origOut = tramp;
    return 1;
}

/* ---------------- 响应回调（v2.4.6）：直接实现，不靠实验 ----------------
 * 依据 FUN_180325ae8 反编译：它把 replyState+0x10 设为 &UNK_180002334（wrapper+0x2334），
 * 响应到达时 wrapper 调该回调。v2 hook 它，取 pending 队列首项回 op4。
 * pending 队列解决「响应没有 requestId」的关联问题：FIFO 匹配。
 */
#define V2_MAX_PENDING 16
typedef struct {
    uint32_t requestId;
    char cmd[128];
    volatile LONG used;
} v2_pending_t;

static v2_pending_t g_pending[V2_MAX_PENDING];
static volatile LONG g_pendingHead = 0, g_pendingTail = 0;
HANDLE g_ctrlPipeForReply = INVALID_HANDLE_VALUE;   /* 控制管道句柄（推 op4 用） */

static void pending_push(uint32_t requestId, const char* cmd) {
    LONG idx = InterlockedIncrement(&g_pendingTail) - 1;
    v2_pending_t* p = &g_pending[idx % V2_MAX_PENDING];
    p->requestId = requestId;
    strncpy(p->cmd, cmd ? cmd : "", sizeof(p->cmd) - 1);
    p->cmd[sizeof(p->cmd) - 1] = 0;
    p->used = 1;
}

static v2_pending_t* pending_pop(void) {
    for (int i = 0; i < V2_MAX_PENDING; i++) {
        if (g_pending[i].used) { g_pending[i].used = 0; return &g_pending[i]; }
    }
    return NULL;
}

/* 响应回调 hook 目标（官方 FUN_1800116e0，4 参数） */

static int v2_readable(const void* p, size_t n) {
    if (!p) return 0;
    MEMORY_BASIC_INFORMATION m;
    if (!VirtualQuery(p, &m, sizeof(m))) return 0;
    if (m.State != MEM_COMMIT) return 0;
    if (!(m.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_WRITECOPY))) return 0;
    return (m.RegionSize - ((uintptr_t)p - (uintptr_t)m.BaseAddress)) >= n;
}

/* wrapper+0x2334 = 响应回调（obs21 实测被调，a1 = {ptr,len}），6 参数兼容签名 */
typedef void (*resp6_t)(void*, void*, void*, void*, void*, void*);
static resp6_t g_respOrig = NULL;

static void __fastcall v2_on_response(void* a1, void* a2, void* a3, void* a4, void* a5, void* a6) {
    if (v2_readable(a1, 16)) {
        const uint8_t* begin = *(const uint8_t**)a1;
        const uint8_t* end = *((const uint8_t**)a1 + 8);
        long len = (long)(end - begin);
        if (len > 0 && len < 0x100000 && v2_readable(begin, (size_t)len)) {
            v2_pending_t* p = pending_pop();
            uint32_t rid = p ? p->requestId : 0;
            const char* cmd = p ? p->cmd : "";
            char lb[128];
            _snprintf(lb, sizeof(lb), "RESPONSE caught: len=%ld rid=%u cmd=%.40s", len, rid, cmd);
            guard_log(lb);
            if (g_ctrlPipeForReply != INVALID_HANDLE_VALUE) {
                pipe_write_frame(g_ctrlPipeForReply, QPS1_OP_REPLY, rid, 0, 0, 0,
                                 cmd, "sso-reply", begin, (size_t)len);
            }
        }
    }
    g_respOrig(a1, a2, a3, a4, a5, a6);
}

static void install_response_hook(void) {
    if (g_respOrig) return;
    /* hook 官方 DLL 的 reply 发送器 0x116e0（标准函数，序言 55 56 57 53 48 81 EC a8）
     * 不再碰 wrapper+0x2334 —— 那是 14 字节内联 thunk（含条件跳转），MinHook 重定位不可靠，
     * 是 04:20 前每次崩溃的真凶。 */
    unsigned char* official = find_official_base();
    if (!official) { guard_log("resp hook: no official base"); return; }
    void* tgt = (void*)(official + 0x116e0);
    const unsigned char* p = (const unsigned char*)tgt;
    const unsigned char expect[7] = { 0x55, 0x56, 0x57, 0x53, 0x48, 0x81, 0xEC };
    if (!v2_readable(tgt, 11) || memcmp(p, expect, 7) != 0) {
        guard_log("resp hook: 0x116e0 prologue mismatch, ABORT");
        return;
    }
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        char eb[64]; _snprintf(eb, sizeof(eb), "resp hook: MH init st=%d", (int)st);
        guard_log(eb); return;
    }
    if (MH_CreateHook(tgt, (void*)&v2_on_response, (void**)&g_respOrig) != MH_OK) {
        guard_log("resp hook: CreateHook failed"); return;
    }
    if (MH_EnableHook(tgt) != MH_OK) { guard_log("resp hook: EnableHook failed"); return; }
    guard_log("resp hook: installed on official+0x116e0 (MinHook)");
}


/* 版本无关定位（2026-11-16 主线核心）：按字符串引用定位函数，不依赖硬编码 RVA */
static uint32_t g_rvaSendSso = 0;

static uint32_t locate_send_sso(HMODULE w) {
    if (g_rvaSendSso) return g_rvaSendSso;
    sl2_pe_t pe;
    if (!sl2_parse_pe((unsigned char*)w, &pe)) return 0;
    uint32_t rva = sl2_locate_fn_rva(&pe, "SendSSORequest cmd={} req_size={}");
    if (rva) g_rvaSendSso = rva;
    return rva;
}

static int v2_forward_sso(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t seq) {
    {
        char eb[160];
        _snprintf(eb, sizeof(eb), "forward ENTER cmd=%.40s bodyLen=%zu", cmd ? cmd : "?", bodyLen);
        guard_log(eb);
    }
    /* 直接调官方 DLL 的 FUN_180005bf0（照抄官方调用参数，2026-11-16 04:20）
     * 官方签名：fn(ctx, cmdPtr, type, &{cmdPtr,cmdLen}, bodyBegin, bodyLen, 0,
     *              &DAT_180043e00, 0,0,0, NULL, &errOut)
     */
    unsigned char* official = (unsigned char*)find_official_base();
    if (!official) {
        guard_log("forward: find_official_base FAILED (scan miss)");
        return 0;
    }
    {
        char lb[96];
        _snprintf(lb, sizeof(lb), "forward: official base=%p", official);
        guard_log(lb);
    }

    typedef char (*fn13_t)(void*, void*, unsigned long long, void*, void*, long long,
                           unsigned char, void*, void*, void*, void*, void*, void*);
    fn13_t fn = (fn13_t)(official + 0x5bf0);
    void* ctx = (void*)(official + 0x75088);

    struct { const char* ptr; size_t len; } cmdDesc;
    cmdDesc.ptr = cmd;
    cmdDesc.len = strlen(cmd);
    char errOut[32];
    memset(errOut, 0, sizeof(errOut));

    /* 关键（04:26 修正）：p2 必须是 FUN_180005480 解析出的「会话对象」，不是 cmd 字符串 */
    int ok = 0;
    void* session = NULL;
    char flag = 0;
    typedef void (*fn5480_t)(void**, void*, char*);
    if (!crash_guard_enter()) { guard_log("forward: guard tripped (5480)"); return 0; }
    ((fn5480_t)(official + 0x5480))(&session, ctx, &flag);
    crash_guard_leave();
    {
        char lb[160];
        _snprintf(lb, sizeof(lb), "session=%p flag=%d", session, (int)flag);
        guard_log(lb);
    }
    if (!session || !flag) {
        guard_log("forward: session unavailable (5480 returned null)");
        return 0;
    }

    if (crash_guard_enter()) {
        /* p12 = 官方 reply 发送器（反编译 11970 行：长命令分支官方就传它）
         * 传 NULL 则官方不回调，响应永远拿不到 —— 04:21 定案 */
        /* 照抄官方 13 参数（反编译 11967-11970，逐个数）：
         *   p7  = 1
         *   p10 = puVar15 = {pipeCtx, seq} —— "响应回给谁" 的上下文
         *   p11 = FUN_1800116e0 （reply 发送器）
         *   p12 = FUN_180011650 （第二回调）
         *   p13 = errOut
         */
        /* replyCtx 必须长期有效：官方回调是异步的，函数返回后仍会读它。
         * 用静态槽位（16 个轮转），绝不放栈上 —— 04:38 白号实测：栈版第二次调用必崩。 */
        typedef struct { void* pipeCtx; uint32_t seq; } v2_replyctx_t;
        static v2_replyctx_t g_replyCtx[16];
        static volatile LONG g_replySlot = 0;
        LONG slot = InterlockedIncrement(&g_replySlot) & 15;
        /* pipeCtx 必须是真实对象：官方 FUN_180022e54(0x40) 分配 64 字节并初始化
         * （[+0x34]=1 引用计数，其余 0）。传 NULL → 官方解引用崩。04:41 定案。 */
        if (!g_replyCtx[slot].pipeCtx) {
            void* pc = calloc(1, 0x40);
            if (pc) *(uint32_t*)((char*)pc + 0x34) = 1;
            g_replyCtx[slot].pipeCtx = pc;
        }
        g_replyCtx[slot].seq = (uint32_t)seq;
        void* replyCtx = &g_replyCtx[slot];
        /* ★ 05:54 修正：改调「真发包函数」0x765d70（官方锚点 "SendSSORequestInternal"
         * 指向它，1338 字节），签名 = (ctx, p2, {ptr,len}, flag)，第 1 参数是 ctx。
         * 0x7788b0（351 字节）只是它的包装层，参数转手后变形 → 响应永远不回。 */
        /* ★ 05:14：改用 v2 自建的「最小 ctx」（PE 解析得来），不依赖官方 ctx/session。
         * 依据：0x765d70 只检查 ctx[0xc]（.pdata 大小），其余靠 PE 段表。
         * p1=ctx  p2=cmd  p3=bodyRef{ptr,end}  p4=flag
         */
        typedef void (*fnsend_t)(void*, void*, void*, void*);
        HMODULE wmod = GetModuleHandleW(L"wrapper.node");
        if (!wmod) { guard_log("forward: no wrapper"); crash_guard_leave(); return 0; }
        static sl2_ctx_t g_minCtx;
        if (!g_minCtx.slot[SL2_CTX_BASE]) {
            if (!sl2_parse_wrapper_pe(wmod, &g_minCtx)) {
                guard_log("forward: PE parse failed");
                crash_guard_leave(); return 0;
            }
            g_minCtx.slot[SL2_CTX_CAPFLAG] = (void*)1;
            char pb[160];
            _snprintf(pb, sizeof(pb), "minCtx: text=%p rdata=%p pdata=%p sz=0x%llx",
                      g_minCtx.slot[SL2_CTX_TEXT], g_minCtx.slot[SL2_CTX_RDATA],
                      g_minCtx.slot[SL2_CTX_IMPORTS],
                      (unsigned long long)(uintptr_t)g_minCtx.slot[SL2_CTX_IMPORTSSZ]);
            guard_log(pb);
        }
        /* bodyRef 必须是 32 字节：FUN_180325ae8 会读 [+0x10] 和 [+0x18]
         * （05:30 实测：16 字节的 {ptr,end} 越界读栈垃圾 → 跳数据区崩） */
        struct { const void* ptr; const void* end; void* cb1; void* cb2; } bodyRef;
        bodyRef.ptr = body;
        bodyRef.end = (const uint8_t*)body + bodyLen;
        bodyRef.cb1 = NULL;
        bodyRef.cb2 = NULL;
        ((fnsend_t)((unsigned char*)wmod + 0x765d70))(
            &g_minCtx,                              /* p1 = 最小 ctx */
            (void*)cmd,                              /* p2 = cmd */
            &bodyRef,                                /* p3 = bodyRef{ptr,end} */
            NULL);                                   /* p4 = flag */
        crash_guard_leave();
        {
            char lb[140];
            _snprintf(lb, sizeof(lb), "forward via 0x765d70 OK: cmd=%.40s", cmd);
            guard_log(lb);
        }
        (void)errOut; (void)replyCtx; (void)session; (void)cmdDesc; (void)fn; (void)ctx;
        ok = 1;
        guard_log("forward via 0x765d70: done");
    } else {
        guard_log("forward: guard tripped (5bf0)");
    }
    return ok;
}

/* ---------------- 异步转发（v2.4.5）----------------
 * 教训（2026-11-16 03:05）：0x7788b0 会阻塞等待响应，绝不能在 control 线程里同步调，
 * 否则管道整个卡死。改为独立线程 + 深拷贝参数。
 */
typedef struct {
    char cmd[208];
    uint8_t* body;
    size_t bodyLen;
    uint32_t requestId;
} forward_job_t;

static DWORD WINAPI forward_thread(LPVOID param) {
    forward_job_t* job = (forward_job_t*)param;
    if (job) {
        v2_forward_sso(job->cmd, job->body, job->bodyLen, job->requestId);
        if (job->body) free(job->body);
        free(job);
    }
    return 0;
}

static int v2_forward_async(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t requestId) {
    forward_job_t* job = (forward_job_t*)malloc(sizeof(forward_job_t));
    if (!job) return 0;
    memset(job, 0, sizeof(*job));
    strncpy(job->cmd, cmd, sizeof(job->cmd) - 1);
    job->requestId = requestId;
    if (bodyLen && body) {
        job->body = (uint8_t*)malloc(bodyLen);
        if (!job->body) { free(job); return 0; }
        memcpy(job->body, body, bodyLen);
        job->bodyLen = bodyLen;
    }
    HANDLE t = CreateThread(NULL, 0, forward_thread, job, 0, NULL);
    if (!t) { if (job->body) free(job->body); free(job); return 0; }
    CloseHandle(t);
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
        crash_guard_install();   /* 第一件事：装崩溃护栏 */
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
