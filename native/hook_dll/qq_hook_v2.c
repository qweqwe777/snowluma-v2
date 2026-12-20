/* qq_hook_v2 —— SnowLuma v2 hook DLL（生产版本 v2.6.1）
 *
 * 在 QQ 主进程内提供：
 *   1. 双命名管道服务器：\\.\pipe\mojo.<pid>.control / .recv（对齐官方 mojo 命名）
 *   2. QPS1 帧协议（与 index.mjs FrameReader 字节级兼容，见 pipe_protocol.h）
 *   3. op 分发：op2 请求 → ack(3) → 真实 SSO 转发 → op4 回包 / op5 错误
 *   4. SSO 收发 hook：
 *      - recv：MSF recv 函数入口，入站包推 op6（flags=0x8 RECV_PATH）
 *      - send：SSO 发包目标 MinHook，抓 this + 推发包观测 op6（flags=0x2 OBS_SEND）
 *   5. this 捕获：MSF+0x130/+0x138 双路径互校，回退结构签名扫描；发包入参刷新
 *      v2.6.0 起不再用 Dr0 硬件断点 + VEH 抓 this（ROADMAP 2.5 防御性修复，注释见 sso_init 上方）
 *   6. 版本自检（vercheck_log）：运行期 hook RVA 写 crash-guard.log；
 *      发包入口未命中特征时拒绝盲挂（宁可不挂，也不把 QQ 打崩）
 *   7. v2.6.1：first-chance 异常记录环（exc_log_veh，只读只记，见 DllMain 上方）
 *   8. 注入健康校验（health_mark）：recv+send 均就绪才置
 *      Local\SnowLumaV2Health_<pid>，供注入器判定 PASS/FAIL/UNKNOWN
 *
 * 已知短板：uin 仍读 D:\SnowLuma-v2\test\uin.txt（9.9.38 的单例 getter 已不可用）。
 * 卸载：导出 snowluma_prepare_unload_v1（RVA 0x52F0）置 g_running=0，
 *       配合注入器的 DETACH + VirtualFreeEx（见 docs/SnowLuma-v2-说明.md §5.4）。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include "pipe_protocol.h"
#include "crash_guard.h"
#include "sl2_locate.h"
#include "sl2_ctx.h"
#include "MinHook.h"

static void init_hook(void);   /* 观测 hook 初始化（v2.4.4） */
static uint64_t g_uin;
static volatile ULONG_PTR g_ssoThis;   /* 发包 this：sendhook detour / MSF 拓扑发现（v2.5.3+）；v2.6.0 起不再用 Dr0+VEH 抓 */
static uint64_t detect_uin(void);
static void send_hook_init(void);        /* v2.5.3：发包目标 MinHook（确定性抓 this + 观测） */
static void vercheck_log(void);          /* v2.5.8：版本自检留痕 */
static void health_mark(void);           /* v2.5.9：注入后健康事件，供注入器判定 */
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

/* 测试时可改前缀，避免和官方 DLL 抢同一个管道名 */
#define V2_STR2(x) #x
#define V2_STR(x) V2_STR2(x)
#ifndef PIPE_PREFIX
#define PIPE_PREFIX mojo
#endif

static HANDLE g_ctrlThread = NULL;
static HANDLE g_recvThread = NULL;
static volatile LONG g_running = 0;
static volatile LONG g_recvConnected = 0;   /* v2.5.1：recv 是否有客户端（观测推流开关） */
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
    /* 不要 FlushFileBuffers：命名管道服务端在 control 线程阻塞 ReadFile 时，
     * flush 会一直等到客户端读空（实测把 op4 卡了 30 秒）。字节流本身不丢。 */
    return TRUE;
}

/* ---------------- 待发帧队列（关键） ----------------
 * 为什么必须有它：control 管道是同步句柄，Windows 会把同一句柄上的 I/O 串行化。
 * control 线程阻塞在 ReadFile 时，从别的线程（SSO 回包回调）直接 WriteFile 会一直挂住，
 * 实测把 op4 卡了 30 秒直到客户端超时。所以回包只入队，由 control 线程统一写出。
 */
typedef struct v2_frame_s {
    struct v2_frame_s* next;
    uint16_t op;
    int32_t  status;
    uint32_t rid;
    uint64_t value0;      /* op6 的 seq（控制帧不用） */
    uint32_t flags;       /* v2.5.1：op6 观测帧带 QPS1_FLAG_OBS_SEND */
    char     cmd[208];
    char     msg[72];
    uint32_t bodyLen;
    uint8_t* body;
} v2_frame_t;

static CRITICAL_SECTION g_qcs;
static int g_qinit = 0;
static v2_frame_t* g_qhead = NULL;
static v2_frame_t* g_qtail = NULL;

static void q_push(uint16_t op, uint32_t rid, int32_t status,
                   const char* cmd, const char* msg,
                   const uint8_t* body, uint32_t bodyLen) {
    if (!g_qinit) { InitializeCriticalSection(&g_qcs); g_qinit = 1; }
    v2_frame_t* f = (v2_frame_t*)calloc(1, sizeof(v2_frame_t));
    if (!f) return;
    f->op = op; f->rid = rid; f->status = status;
    if (cmd) { strncpy(f->cmd, cmd, sizeof(f->cmd) - 1); }
    if (msg) { strncpy(f->msg, msg, sizeof(f->msg) - 1); }
    if (bodyLen && body && bodyLen <= 4u * 1024 * 1024) {
        f->body = (uint8_t*)malloc(bodyLen);
        if (f->body) { memcpy(f->body, body, bodyLen); f->bodyLen = bodyLen; }
    }
    EnterCriticalSection(&g_qcs);
    if (g_qtail) g_qtail->next = f; else g_qhead = f;
    g_qtail = f;
    LeaveCriticalSection(&g_qcs);
}

static void q_drain(HANDLE h) {
    if (!g_qinit) return;
    for (;;) {
        EnterCriticalSection(&g_qcs);
        v2_frame_t* f = g_qhead;
        if (f) { g_qhead = f->next; if (!g_qhead) g_qtail = NULL; }
        LeaveCriticalSection(&g_qcs);
        if (!f) break;
        pipe_write_frame(h, f->op, f->rid, f->status, 0, 0, f->cmd, f->msg, f->body, f->bodyLen);
        if (f->body) free(f->body);
        free(f);
    }
}

/* recv 通道专用队列：SSO 回包以 op6（收到一个包）推给 JS 的 recv 管道。
 * 与 control 队列分开，因为 recv 是 PIPE_ACCESS_OUTBOUND、由 recv_thread 独占写。 */
static v2_frame_t* g_rqhead = NULL;
static v2_frame_t* g_rqtail = NULL;

static volatile LONG g_rqLen = 0;   /* recv 队列深度上限：客户端连而不读时防内存膨胀 */
static void rq_push(uint16_t op, uint64_t value0, int32_t status,
                    const char* cmd, const char* msg,
                    const uint8_t* body, uint32_t bodyLen, uint32_t flags) {
    if (!g_qinit) { InitializeCriticalSection(&g_qcs); g_qinit = 1; }
    if (InterlockedIncrement(&g_rqLen) > 4096) { InterlockedDecrement(&g_rqLen); return; }
    v2_frame_t* f = (v2_frame_t*)calloc(1, sizeof(v2_frame_t));
    if (!f) { InterlockedDecrement(&g_rqLen); return; }
    f->op = op; f->rid = 0; f->status = status; f->value0 = value0; f->flags = flags;
    if (cmd) strncpy(f->cmd, cmd, sizeof(f->cmd) - 1);
    if (msg) strncpy(f->msg, msg, sizeof(f->msg) - 1);
    if (bodyLen && body && bodyLen <= 4u * 1024 * 1024) {
        f->body = (uint8_t*)malloc(bodyLen);
        if (f->body) { memcpy(f->body, body, bodyLen); f->bodyLen = bodyLen; }
    }
    EnterCriticalSection(&g_qcs);
    if (g_rqtail) g_rqtail->next = f; else g_rqhead = f;
    g_rqtail = f;
    LeaveCriticalSection(&g_qcs);
}

static void rq_drain(HANDLE h) {
    if (!g_qinit) return;
    for (;;) {
        EnterCriticalSection(&g_qcs);
        v2_frame_t* f = g_rqhead;
        if (f) { g_rqhead = f->next; if (!g_rqhead) g_rqtail = NULL; }
        LeaveCriticalSection(&g_qcs);
        if (!f) break;
        pipe_write_frame(h, f->op, f->rid, f->status, f->flags, f->value0, f->cmd, f->msg, f->body, f->bodyLen);
        InterlockedDecrement(&g_rqLen);
        if (f->body) free(f->body);
        free(f);
    }
}

/* ---------------- v2.5.2：SSO 收包路径推流（op6 + QPS1_FLAG_RECV_PATH）----------------
 * 目标 = wrapper「MSF recv」函数（9.9.38 实测 RVA 0x1CA6BF8；版本无关定位：
 * 字符串锚点 "MSF recv seq:" → .text lea 引用 → .pdata 函数起始）。
 * 签名（反汇编定案）：fn(this, &taskPtr, error_code, ...)
 *   task=[rdx]：+0x00 uin str(libc++)、+0x18 seq u64、+0x20 cmd str、+0x38 → {begin,end} body。
 * 官方采集 = 在 this+0x178/0x160 监听者列表里注册 vtable 回调；本 hook 只在函数入口
 * 观测并推 op6，永远透传原函数，不触碰官方注册。
 */
static uint64_t (*g_msfRecvOrig)(uint64_t, uint64_t, uint64_t, uint64_t,
                                 uint64_t, uint64_t, uint64_t, uint64_t) = NULL;
static volatile LONG g_recvPushCnt = 0;
static uint64_t g_recvUinCache = 0;

/* v2.5.7：从 MSF recv 的 this 确定性拿到 SSO sender（用于发包）。
 * 9.9.38 实测两条拓扑：MSF+0x130→子对象+0x58 与 MSF+0x138→子对象+0x70 都指向同一个 sender。
 */
static uint64_t g_wrapBase = 0, g_wrapEnd = 0;
static void wrap_range(void) {
    if (g_wrapBase) return;
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((unsigned char*)w + ((IMAGE_DOS_HEADER*)w)->e_lfanew);
    g_wrapBase = (uint64_t)w;
    g_wrapEnd = g_wrapBase + nt->OptionalHeader.SizeOfImage;
}
static int in_wrap(uint64_t p) { return p >= g_wrapBase && p < g_wrapEnd; }
static int sender_p(const uint64_t* p) {
    if (!p || !v2_readable((void*)p, 0x40)) return 0;
    uint64_t q0 = p[0];
    if (!q0 || !v2_readable((void*)q0, 8)) return 0;
    int code = 0;
    for (int j = 1; j <= 4; j++) if (in_wrap(p[j])) code++;
    /* v2.5.7：9.9.38 生产实测 sender[0] 是 wrapper 内的 vtable（老版本是堆上 vtable 副本），
     * 所以不再拒绝 wrapper 指针，改判「对象本身在堆 + [1..4] 至少两个代码指针」。 */
    if (in_wrap((uint64_t)p)) return 0;
    return code >= 2;
}
static void discover_sso_this(uint64_t msf) {
    if (g_ssoThis || !msf) return;
    if (!v2_readable((void*)msf, 0x200)) return;
    wrap_range();
    if (!g_wrapBase) return;
    char b[96];

    /* 首选：9.9.38 已证实的两条独立拓扑都指向同一个 sender，互相校验后采用 */
    uint64_t a = 0, bb = 0;
    if (v2_readable((void*)msf, 0x140)) {
        uint64_t s1 = *(uint64_t*)(msf + 0x130);
        uint64_t s2 = *(uint64_t*)(msf + 0x138);
        if (s1 && v2_readable((void*)s1, 0x60)) a = *(uint64_t*)(s1 + 0x58);
        if (s2 && v2_readable((void*)s2, 0x78)) bb = *(uint64_t*)(s2 + 0x70);
    }
    if (a && a == bb && sender_p((const uint64_t*)a)) {
        g_ssoThis = (ULONG_PTR)a;
        _snprintf(b, sizeof(b), "recvhook: this=%llx via MSF+0x130->+0x58 & +0x138->+0x70",
                  (unsigned long long)a);
        guard_log(b); return;
    }
    /* 回退：原来的签名扫描（放宽后的判据） */
    for (size_t off = 0; off + 8 <= 0x200; off += 8) {
        uint64_t cand = *(uint64_t*)(msf + off);
        if (sender_p((const uint64_t*)cand)) {
            g_ssoThis = (ULONG_PTR)cand;
            _snprintf(b, sizeof(b), "recvhook: this=%llx via MSF+0x%zX", (unsigned long long)cand, off);
            guard_log(b); return;
        }
    }
    for (size_t off = 0; off + 8 <= 0x200; off += 8) {
        uint64_t sub = *(uint64_t*)(msf + off);
        if (!sub || !v2_readable((void*)sub, 0x100)) continue;
        for (size_t soff = 0; soff + 8 <= 0x100; soff += 8) {
            uint64_t cand = *(uint64_t*)(sub + soff);
            if (sender_p((const uint64_t*)cand)) {
                g_ssoThis = (ULONG_PTR)cand;
                _snprintf(b, sizeof(b), "recvhook: this=%llx via MSF+0x%zX->+0x%zX",
                          (unsigned long long)cand, off, soff);
                guard_log(b); return;
            }
        }
    }
}

static uint64_t my_msf_recv(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                            uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    discover_sso_this(a1);   /* v2.5.4：首包即确定性捕获 this */
    if (InterlockedCompareExchange(&g_recvConnected, 0, 0) && a2 && v2_readable((void*)a2, 8)) {
        uint64_t task = *(uint64_t*)a2;
        if (task && v2_readable((void*)task, 0x40)) {
            uint64_t seq = *(uint64_t*)(task + 0x18);
            char cmd[256];
            uint32_t clen = 0;
            const char* csrc = NULL;
            uint8_t b0 = *(uint8_t*)(task + 0x20);
            if (b0 & 1) {
                uint64_t l = *(uint64_t*)(task + 0x28);
                const char* p = *(const char**)(task + 0x30);
                if (l > 0 && l < sizeof(cmd) && v2_readable(p, (size_t)l)) { clen = (uint32_t)l; csrc = p; }
            } else {
                uint32_t l = (uint32_t)(b0 >> 1);
                if (l > 0 && l <= 0x16) { clen = l; csrc = (const char*)(task + 0x21); }
            }
            uint64_t bref = *(uint64_t*)(task + 0x38);
            const uint8_t* bb = NULL;
            uint32_t blen = 0;
            if (bref && v2_readable((void*)bref, 16)) {
                uint64_t b = *(uint64_t*)bref, e = *(uint64_t*)(bref + 8);
                if (b && e >= b && e - b <= 0x400000 && v2_readable((void*)b, (size_t)(e - b))) {
                    bb = (const uint8_t*)b; blen = (uint32_t)(e - b);
                }
            }
            if (clen && bb) {
                memcpy(cmd, csrc, clen); cmd[clen] = 0;
                if (!g_recvUinCache) g_recvUinCache = g_uin ? g_uin : detect_uin();
                char ub[32] = { 0 };
                if (g_recvUinCache) _snprintf(ub, sizeof(ub), "%llu", (unsigned long long)g_recvUinCache);
                rq_push(QPS1_OP_PACKET, seq, (int32_t)a3, cmd, ub, bb, blen, QPS1_FLAG_RECV_PATH);
                InterlockedIncrement(&g_recvPushCnt);
            }
        }
    }
    return g_msfRecvOrig(a1, a2, a3, a4, a5, a6, a7, a8);
}

static uintptr_t locate_msf_recv(void) {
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
        char nm[9] = { 0 }; memcpy(nm, sec[i].Name, 8);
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

static void* g_msfRecvFn = NULL;   /* v2.5.8：收包函数实际地址（VERCHECK 用） */
static void recv_hook_init(void) {
    char b[128];
    uintptr_t fn = locate_msf_recv();
    if (!fn) { guard_log("recvhook: locate failed（该版本收包锚点变了，先跑 locate_targets.py）"); return; }
    g_msfRecvFn = (void*)fn;
    MH_STATUS st = MH_CreateHook((LPVOID)fn, (LPVOID)my_msf_recv, (LPVOID*)&g_msfRecvOrig);
    if (st != MH_OK) { _snprintf(b, sizeof(b), "recvhook: MH_CreateHook=%d", (int)st); guard_log(b); return; }
    st = MH_EnableHook((LPVOID)fn);
    _snprintf(b, sizeof(b), "recvhook: installed target=%llx enable=%d", (unsigned long long)fn, (int)st);
    guard_log(b);
    vercheck_log();   /* v2.5.8：两个目标都定位完，留一条可对账的版本自检记录 */
}

/* ---------------- control 通道：读帧 → op 分发 ---------------- */
static DWORD WINAPI control_thread(LPVOID param) {
    (void)param;
    init_hook();   /* v2.4.4：观测 hook（在线程里装，避开 loader lock） */
    recv_hook_init();   /* v2.5.2：收包路径 op6 推流（MinHook 已由 init_hook 初始化） */
    send_hook_init();   /* v2.5.3：发包目标 hook（抓 this + 发包观测，替代 Dr0 抽奖） */
    char pipeName[128];
    sprintf(pipeName, "\\\\.\\pipe\\" V2_STR(PIPE_PREFIX) ".%lu.control", g_qqPid);

    while (InterlockedCompareExchange(&g_running, 0, 0)) {
        HANDLE h = CreateNamedPipeA(pipeName,
            PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, PIPE_BUF_CTRL, PIPE_BUF_CTRL, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }

        /* 等客户端（JS 层）连入 */
        if (ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
            /* v2.5.6：控制通道连入即主动发 hello + 登录态（官方语义）。
             * JS 的 waitForHello 只等服务器推 hello，不会自己先发；不发就 60 秒握手超时。 */
            pipe_write_frame(h, QPS1_OP_HELLO, 0, 0, 0, (uint64_t)g_qqPid,
                             "hello", pipeName, NULL, 0);
            {
                uint64_t u = g_uin ? g_uin : detect_uin();
                if (u) {
                    g_uin = u;
                    /* msg 必须留空：JS 用 frame.msg || value0 当 uin，msg 填文案会被判成非法账号 */
                    pipe_write_frame(h, QPS1_OP_LOGIN, 0, 1, QPS1_FLAG_LOGGED_IN, u,
                                     NULL, NULL, NULL, 0);
                } else {
                    pipe_write_frame(h, QPS1_OP_LOGIN, 0, 0, 0, 0, NULL, NULL, NULL, 0);
                }
            }
            /* 帧循环 */
            qps1_header_t hdr;
            uint8_t* payload = NULL;
            for (;;) {
                /* 先把待发的 op4 写出去（同一线程写，避免同步句柄串行化卡死） */
                q_drain(h);
                DWORD avail = 0;
                if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) break;   /* 客户端断开 */
                if (avail < QPS1_HEADER_SIZE) { Sleep(5); continue; }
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
                            g_ctrlPipeForReply = h;
                            forwarded = v2_forward_async(cmdBuf, reqBody, hdr.bodyLen, hdr.requestId);
                        }
                    }

                    if (hdr.flags & QPS1_FLAG_WANT_REPLY) {
                        if (!forwarded) {
                            /* 没转出去就退回 echo，保证 JS 侧立刻拿到失败结果 */
                            pipe_write_frame(h, QPS1_OP_REPLY, hdr.requestId, 0, 0, 0,
                                             cmdBuf, "echo by snowluma-v2 hook dll",
                                             reqBody, hdr.bodyLen);
                        }
                        /* forwarded：真正的回包由 sso_reply_cb 推 op4 */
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
    sprintf(pipeName, "\\\\.\\pipe\\" V2_STR(PIPE_PREFIX) ".%lu.recv", g_qqPid);

    while (InterlockedCompareExchange(&g_running, 0, 0)) {
        /* v2.5.1：DUPLEX 才能用 PeekNamedPipe 检测客户端断开（OUTBOUND 检测不了，
         * 单实例会被残留连接永久占死）。JS 侧只读连接，DUPLEX 向下兼容。 */
        HANDLE h = CreateNamedPipeA(pipeName,
            PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, PIPE_BUF_RECV, 0x10000, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }

        if (ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
            InterlockedExchange(&g_recvConnected, 1);
            /* JS 侧连入即发 hello（对齐官方 reason=hello_received 的就绪语义） */
            pipe_write_frame(h, QPS1_OP_HELLO, 0, 0, 0, (uint64_t)g_qqPid,
                             "hello", pipeName, NULL, 0);

            /* 登录态：用实测的 uin 路径检测；未登录先推 flags=0 占位 */
            g_uin = detect_uin();
            {
                char ub[64];
                _snprintf(ub, sizeof(ub), "recv: uin=%llu this=%llx",
                          (unsigned long long)g_uin, (unsigned long long)g_ssoThis);
                guard_log(ub);
            }
            if (g_uin) {
                pipe_write_frame(h, QPS1_OP_LOGIN, 0, 1, QPS1_FLAG_LOGGED_IN, g_uin,
                                 NULL, NULL, NULL, 0);
            } else {
                pipe_write_frame(h, QPS1_OP_LOGIN, 0, 0, 0, 0, NULL, NULL, NULL, 0);
            }

            /* v2.4.5：事件推送循环（SSO 收包/登录态变化/断连），期间定期复检 uin */
            int recheck = 0;
            while (InterlockedCompareExchange(&g_running, 0, 0)) {
                rq_drain(h);                 /* 把 SSO 回包（op6）推给 JS */
                DWORD avail = 0;
                if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) break;   /* v2.5.1：客户端断开 → 重建实例 */
                Sleep(50);
                if (++recheck % 200 == 0) {   /* 每 10 秒复检一次登录态 */
                    uint64_t u = detect_uin();
                    if (u && u != g_uin) {
                        g_uin = u;
                        pipe_write_frame(h, QPS1_OP_LOGIN, 0, 1, QPS1_FLAG_LOGGED_IN, g_uin,
                                         NULL, NULL, NULL, 0);
                    }
                }
            }
        }
        InterlockedExchange(&g_recvConnected, 0);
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
/* g_ssoThis 的声明在文件头（recv_thread 也要用） */

/* 9.9.38 上 0x761094 已经不是单例 getter（调用即崩，2026-12-13 实测）。
 * 这里退化成：先读部署期写的 uin.txt（单账号足够稳），再试 this 上的旧偏移。
 * 后续要彻底解决，需要在 9.9.38 上重新定位「登录信息」getter（见 M4）。 */
static uint64_t read_uin_file(void) {
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\uin.txt", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    char b[64] = { 0 };
    DWORD got = 0;
    ReadFile(f, b, sizeof(b) - 1, &got, NULL);
    CloseHandle(f);
    if (!got) return 0;
    unsigned long long v = 0;
    if (sscanf(b, "%llu", &v) == 1 && v > 10000ULL && v < 0xFFFFFFFFULL) return v;
    return 0;
}

static uint64_t detect_uin(void) {
    uint64_t u = read_uin_file();
    if (u) return u;

    ULONG_PTR base = g_ssoThis;
    if (!base) return 0;

    void* obj = NULL;
    if (v2_readable((void*)(base + 0x58), 8)) {
        memcpy(&obj, (void*)(base + 0x58), 8);
        if (obj && v2_readable((unsigned char*)obj + 0xd8, 8)) {
            uint64_t uin = 0;
            memcpy(&uin, (unsigned char*)obj + 0xd8, 8);
            if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
        }
    }
    if (v2_readable((void*)(base + 0x60), 8)) {
        memcpy(&obj, (void*)(base + 0x60), 8);
        if (obj && v2_readable((unsigned char*)obj + 0x160, 8)) {
            uint64_t uin = 0;
            memcpy(&uin, (unsigned char*)obj + 0x160, 8);
            if (uin > 10000ULL && uin < 0xFFFFFFFFULL) return uin;
        }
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

/* ================= v2.5：自研 SSO 收发（2026-12-13，M2b 定案） =================
 * 全部结论来自 §12.4.5 的真机验证：
 *   SendSSORequestInternal = wrapper + 0x7816b0（44 字节特征）
 *   fn(this, &cmd_desc, &body_ref, flag=1, &replyState)
 *   cmd_desc = {f0=(len+1)*2+1, len, buf[16]}；cmd ≤ 0x16 时内联（首字节 = len*2）
 *   body_ref = {begin, end}
 *   replyState(0x28) = {ctx, 0, ctrl, invoke}；ctx(0x58) 用 slr*.tmp+0x1590 造：
 *       slot6(a, b, c, &state) → ctx={refcount,a,b,c,链表}，state={ctx,0,slr+0x1ae0,slr+0x1c70}
 *   回包：b(a, msg=0, r8, r9)，r9 → {begin,end}，end-begin 就是 body 全长
 *   this 只能从真实发送里抓：wrapper+0x761094 在 9.9.38 上一调即崩（已实测）
 */
static const unsigned char SSO_SIG[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    0x48, 0x81, 0xec, 0xf8, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x70, 0x01, 0x00, 0x00, 0xfe, 0xff,
    0xff, 0xff, 0x48, 0x83, 0x79, 0x60, 0x00, 0x4c
};
#define SSO_KNOWN_RVA 0x7816B0ULL

static void* g_ssoTarget = NULL;
static void* g_slot6 = NULL;

typedef struct {
    uint32_t rid;
    char cmd[208];
    unsigned char state[0x28];
} sso_req_t;
static sso_req_t g_ssoReqs[32];
static volatile LONG g_ssoSlot = 0;

static ULONG_PTR sso_reply_cb(ULONG_PTR a, unsigned msg, ULONG_PTR r8, ULONG_PTR r9,
                              ULONG_PTR s5, ULONG_PTR s6) {
    (void)r8; (void)s5; (void)s6;
    sso_req_t* r = (sso_req_t*)a;
    char lb[160];
    _snprintf(lb, sizeof(lb), "sso reply: rid=%u msg=%u r9=%llx", r ? r->rid : 0, msg,
              (unsigned long long)r9);
    guard_log(lb);
    if (r && msg == 0 && r9) {
        const uint8_t* b = NULL;
        const uint8_t* e = NULL;
        memcpy(&b, (void*)r9, 8);
        memcpy(&e, (void*)(r9 + 8), 8);
        long len = (long)(e - b);
        if (b && len >= 0 && len < 0x100000) {
            q_push(QPS1_OP_REPLY, r->rid, 0, r->cmd, "sso-reply", b, (uint32_t)len);
            /* v2.5.5：op6 统一由「收包路径」推（真实 SSO seq，与官方语义一致）；
             * 这里不再重复推 op6，避免同一包出现两个 seq 导致 JS 侧重复入库。 */
            _snprintf(lb, sizeof(lb), "sso reply: queued op4 rid=%u len=%ld (op6 via recv path)", r->rid, len);
            guard_log(lb);
        }
    }
    return 0;
}

/* ---- 自带 ctx + 接口对（不依赖 slr*.tmp）----
 * ctx(0x58) 布局沿用 §12.4.5 实测：{refcount, 0, a, b, c, prev, next, ...}
 * 接口对语义照抄 wrapper 自己的实现（wrapper+0x2334 / +0x2366）：
 *   ctrl(dest, msg, src, size)：msg<2 把 {ctrl,invoke} 写进 dest；msg>=4 类型查询；2/3 拆解
 *   invoke(state, msg, x, y, z, w)：state[0]=ctx；msg=0 有回包，参数里有一个 {begin,end}
 */
typedef struct {
    unsigned long long rc;
    unsigned long long zero;
    void* a;
    void* b;
    void* c;
    void* prev;
    void* next;
    unsigned long long pad[4];   /* 0x38..0x57，凑满 0x58 */
} v2_ctx58_t;

static v2_ctx58_t g_ownCtx[16];
static volatile LONG g_ownSlot = 0;

/* 独立日志：crash_guard 的 guard_log 用 FILE_SHARE_READ，多线程并发追加会失败，
 * 自带 ctx 的调试需要一条能看清「wrapper 到底调了没」的通道。 */
static void ssolog(const char* fmt, ...) {
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap);
    va_end(ap);
    b[sizeof(b) - 1] = 0;
    HANDLE f = CreateFileA("D:\\SnowLuma-v2\\test\\sso-own.log",
                           FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(f, b, (DWORD)strlen(b), &w, NULL);
    WriteFile(f, "\r\n", 2, &w, NULL);
    CloseHandle(f);
}

static ULONG_PTR v2_own_invoke(ULONG_PTR state, unsigned msg, ULONG_PTR x,
                               ULONG_PTR y, ULONG_PTR z, ULONG_PTR w);
static int v2_as_body(ULONG_PTR p, const uint8_t** outB, long* outLen);

/* ctx 里的真回调（slr 的 ctx+0x18 就是这个角色）。签名与 v14 实测一致：
 * (a, msg, r8, r9, 栈参5, 栈参6)，msg=0 时有回包。 */
static ULONG_PTR v2_own_handler(ULONG_PTR a, unsigned msg, ULONG_PTR r8, ULONG_PTR r9,
                                ULONG_PTR s5, ULONG_PTR s6) {
    sso_req_t* r = (sso_req_t*)a;
    ssolog("handler: rid=%u msg=%u r8=%llx r9=%llx s5=%llx s6=%llx",
           r ? r->rid : 0, msg,
           (unsigned long long)r8, (unsigned long long)r9,
           (unsigned long long)s5, (unsigned long long)s6);
    const ULONG_PTR cand[4] = { r8, r9, s5, s6 };
    for (int i = 0; i < 4; i++) {
        const uint8_t* b = NULL;
        long n = 0;
        if (v2_as_body(cand[i], &b, &n)) {
            ssolog("handler: arg%d 是 body，len=%ld rid=%u", i + 1, n, r ? r->rid : 0);
            if (r) {
                q_push(QPS1_OP_REPLY, r->rid, 0, r->cmd, "sso-reply", b, (uint32_t)n);
                ssolog("handler: queued op4 seq=%u cmd=%s len=%ld (op6 via recv path)", r->rid, r->cmd, n);
            }
            break;
        }
    }
    return 0;
}

/* 语义照抄 slr+0x1ae0（不是 wrapper 自己那对 thunk）：
 *   入参：rcx = 放函数对的位置（对象+0x10），edx = msg，r8 = 源 state，r9 = 16，
 *         第 5 参 = 对象基址（wrapper 的 0x180329820 会传）
 *   msg=0/1：把源 state 的 ctx 复制到对象 [0]/[8]，把 {ctrl,invoke} 写到 rcx；msg=0 时清空源
 */
static ULONG_PTR v2_own_ctrl(ULONG_PTR dest16, unsigned msg, ULONG_PTR src,
                             unsigned long long size, ULONG_PTR base, ULONG_PTR out6) {
    ssolog("ctrl: tid=%lu dest=%llx msg=%u src=%llx size=%llu base=%llx out6=%llx",
           (unsigned long)GetCurrentThreadId(), (unsigned long long)dest16, msg,
           (unsigned long long)src, size, (unsigned long long)base,
           (unsigned long long)out6);
    (void)size;
    if (msg < 2) {
        if (!base) base = dest16 ? (dest16 - 0x10) : 0;
        if (src && base && v2_readable((void*)src, 16)) {
            ULONG_PTR ctx = 0, z = 0;
            memcpy(&ctx, (void*)src, 8);
            memcpy(&z, (void*)(src + 8), 8);
            ((ULONG_PTR*)base)[0] = ctx;
            ((ULONG_PTR*)base)[1] = z;
            if (msg == 0) memset((void*)src, 0, 16);   /* 与 slr 一致：清空源 */
        }
        if (dest16) {
            ((ULONG_PTR*)dest16)[0] = (ULONG_PTR)&v2_own_ctrl;
            ((ULONG_PTR*)dest16)[1] = (ULONG_PTR)&v2_own_invoke;
        }
        return (ULONG_PTR)&v2_own_ctrl;
    }
    if (msg >= 4) {
        if (out6) *(ULONG_PTR*)out6 = 1;
        return 0;
    }
    return 0;   /* msg 2/3：拆解，无事可做 */
}

/* 把 p 当成 {begin,end} 试解析 */
static int v2_as_body(ULONG_PTR p, const uint8_t** outB, long* outLen) {
    if (!p || !v2_readable((void*)p, 16)) return 0;
    const uint8_t* b = NULL;
    const uint8_t* e = NULL;
    memcpy(&b, (void*)p, 8);
    memcpy(&e, (void*)(p + 8), 8);
    long n = (long)((const char*)e - (const char*)b);
    if (!b || n <= 0 || n > 0x100000 || !v2_readable(b, 16)) return 0;
    *outB = b; *outLen = n;
    return 1;
}

static ULONG_PTR v2_own_invoke(ULONG_PTR state, unsigned msg, ULONG_PTR x,
                               ULONG_PTR y, ULONG_PTR z, ULONG_PTR w) {
    void* ctxp = NULL;
    if (v2_readable((void*)state, 8)) memcpy(&ctxp, (void*)state, 8);
    v2_ctx58_t* c = (v2_ctx58_t*)ctxp;
    ssolog("invoke: tid=%lu state=%llx ctx=%p msg=%u x=%llx y=%llx z=%llx w=%llx",
           (unsigned long)GetCurrentThreadId(), (unsigned long long)state, ctxp, msg,
           (unsigned long long)x, (unsigned long long)y,
           (unsigned long long)z, (unsigned long long)w);
    if (c && v2_readable(c, 0x20) && c->b) {
        typedef ULONG_PTR (*h_t)(ULONG_PTR, unsigned, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
        return ((h_t)c->b)((ULONG_PTR)c->a, msg, x, y, z, w);
    }
    return 0;
}

/* 造 state：默认用自带 ctx（不依赖 slr*.tmp）；COMPAT_USE_SLOT6 时才用官方 slot6 */
static int v2_make_state(unsigned char* state, sso_req_t* r) {
    memset(state, 0, 0x28);
#ifdef COMPAT_USE_SLOT6
    const int useOwn = (g_slot6 == NULL);
#else
    const int useOwn = 1;
#endif
    if (useOwn) {
        v2_ctx58_t* c = &g_ownCtx[InterlockedIncrement(&g_ownSlot) & 15];
        memset(c, 0, sizeof(*c));
        c->rc = 1;
        c->a = r;
        c->b = (void*)&v2_own_handler;   /* 回包时 wrapper 可能直接调它 */
        ((ULONG_PTR*)state)[0] = (ULONG_PTR)c;
        ((ULONG_PTR*)state)[2] = (ULONG_PTR)&v2_own_ctrl;
        ((ULONG_PTR*)state)[3] = (ULONG_PTR)&v2_own_invoke;
        ssolog("make_state: 自带 ctx=%p req=%p rid=%u", (void*)c, (void*)r, r->rid);
        return 1;
    }
    typedef char (*slot6_t)(void*, void*, void*, void*);
    char ok = ((slot6_t)g_slot6)((void*)r, (void*)&v2_own_handler, (void*)0, state);
    if (!ok) guard_log("sso: slot6 造 ctx 失败");
#ifdef HYBRID_OWN_PAIR
    if (ok) {
        /* 真 ctx + 自己的接口对：判断 wrapper 到底调的是 ctx+0x18 还是那对函数 */
        ((ULONG_PTR*)state)[2] = (ULONG_PTR)&v2_own_ctrl;
        ((ULONG_PTR*)state)[3] = (ULONG_PTR)&v2_own_invoke;
        ssolog("make_state: 混合模式（slot6 ctx + 自带 pair）req=%p rid=%u", (void*)r, r->rid);
    }
#endif
    return ok ? 1 : 0;
}

static void* sso_scan(HMODULE h, const unsigned char* sig, size_t n) {
    unsigned char* base = (unsigned char*)h;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        unsigned char* p = base + sec[i].VirtualAddress;
        size_t sz = sec[i].Misc.VirtualSize;
        if (sz < n) continue;
        for (size_t k = 0; k + n <= sz; k++) {
            if (p[k] != sig[0]) continue;
            if (memcmp(p + k, sig, n) == 0) return p + k;
        }
    }
    return NULL;
}

/* ---- v2.5.1：SSO 发包观测推流（op6 + QPS1_FLAG_OBS_SEND）----
 * Dr0 命中 SendSSORequestInternal 入口：rcx=this, rdx=&cmd_desc, r8=&body_ref。
 * VEH 跑在被中断线程上——绝不能 malloc（被中断点若正持堆锁会死锁），
 * 只读解析后拷入静态环形槽，由 obs_push_thread 统一 rq_push。
 * cmd_desc 布局与 v2_sso_send 一致：短 cmd(<=0x16) [0]=len*2、内容在 +1；
 * 长 cmd [0]&1=1、[+8]=len、[+0x10]=ptr。body_ref={begin,end}。
 */
#define OBS_SLOTS     16
#define OBS_BODY_CAP  65536
typedef struct {
    volatile LONG state;        /* 0=空闲 3=写入中 1=就绪 */
    uint32_t seq;
    uint32_t bodyLen;
    char     cmd[256];
    uint8_t  body[OBS_BODY_CAP];
} obs_slot_t;
static obs_slot_t g_obs[OBS_SLOTS];
static volatile LONG g_obsSeq = 0, g_obsDrop = 0;

static void obs_capture(CONTEXT* c) {
    uint32_t clen = 0;
    const uint8_t* csrc = NULL;
    const uint8_t* bb = NULL;
    long blen = 0;
    if (!c->Rdx || !c->R8) return;
    if (v2_readable((void*)c->Rdx, 0x20)) {
        uint8_t b0 = *(uint8_t*)c->Rdx;
        if (b0 & 1) {
            uint64_t l = *(uint64_t*)(c->Rdx + 8);
            const char* p = *(const char**)(c->Rdx + 0x10);
            if (l > 0 && l < 256 && v2_readable(p, (size_t)l)) {
                clen = (uint32_t)l; csrc = (const uint8_t*)p;
            }
        } else {
            uint32_t l = (uint32_t)(b0 >> 1);
            if (l > 0 && l <= 0x16) { clen = l; csrc = (const uint8_t*)(c->Rdx + 1); }
        }
    }
    if (clen < 4) return;
    {
        int isTrpc = (clen >= 5 && memcmp(csrc, "trpc.", 5) == 0);
        int isOidb = (memcmp(csrc, "Oidb", 4) == 0);
        if (!isTrpc && !isOidb) return;
    }
    if (v2_readable((void*)c->R8, 16)) {
        const uint8_t* be = NULL;
        memcpy(&bb, (void*)c->R8, 8);
        memcpy(&be, (void*)(c->R8 + 8), 8);
        if (bb && be >= bb) blen = (long)(be - bb);
        else bb = NULL;
    }
    if (blen > OBS_BODY_CAP) return;   /* 超大宁可不推，不推截断包 */
    if (blen > 0 && !v2_readable(bb, (size_t)blen)) return;
    obs_slot_t* s = NULL;
    for (int i = 0; i < OBS_SLOTS; i++) {
        if (InterlockedCompareExchange(&g_obs[i].state, 3, 0) == 0) { s = &g_obs[i]; break; }
    }
    if (!s) { InterlockedIncrement(&g_obsDrop); return; }
    memcpy(s->cmd, csrc, clen); s->cmd[clen] = 0;
    s->bodyLen = (uint32_t)blen;
    if (blen) memcpy(s->body, bb, (size_t)blen);
    s->seq = (uint32_t)InterlockedIncrement(&g_obsSeq);
    s->state = 1;   /* 最后发布 */
}

static DWORD WINAPI obs_push_thread(LPVOID p) {
    (void)p;
    uint64_t cachedUin = 0;
    while (InterlockedCompareExchange(&g_running, 0, 0)) {
        if (InterlockedCompareExchange(&g_recvConnected, 0, 0)) {
            obs_slot_t* ready[OBS_SLOTS];
            int n = 0;
            for (int i = 0; i < OBS_SLOTS; i++)
                if (g_obs[i].state == 1) ready[n++] = &g_obs[i];
            /* 按 seq 升序推，保持观测流顺序 */
            for (int i = 1; i < n; i++)
                for (int j = i; j > 0 && ready[j]->seq < ready[j - 1]->seq; j--) {
                    obs_slot_t* t = ready[j]; ready[j] = ready[j - 1]; ready[j - 1] = t;
                }
            if (n && !cachedUin) cachedUin = g_uin ? g_uin : detect_uin();
            for (int i = 0; i < n; i++) {
                obs_slot_t* s = ready[i];
                char ub[32] = { 0 };
                if (cachedUin) _snprintf(ub, sizeof(ub), "%llu", (unsigned long long)cachedUin);
                rq_push(QPS1_OP_PACKET, (uint64_t)s->seq, 0, s->cmd, ub,
                        s->body, s->bodyLen, QPS1_FLAG_OBS_SEND);
                s->state = 0;
            }
        } else {
            /* 无 recv 客户端：观测帧直接丢弃，不积队列 */
            for (int i = 0; i < OBS_SLOTS; i++)
                if (g_obs[i].state == 1) g_obs[i].state = 0;
        }
        Sleep(20);
    }
    return 0;
}

/* ---- v2.5.3：发包目标 MinHook（确定性抓 this + 发包观测）----
 * Dr0+VEH 只能抓「武装时存活且随后发送」的线程；QQ 的 SSO 发送多在毫秒级
 * 短命线程上，watcher 1.5s 周期赶不上 → this 抓不到、obs 超时。
 * 直接在 SendSSORequestInternal 入口挂 MinHook：任何线程任何发送都进 detour，
 * rcx=this 直接捕获，rdx=&cmd_desc / r8=&body_ref 复用 obs_capture 做观测。
 * 签名（v2_sso_send 实证）：void fn(this, desc, &bref, 1ULL, state)。永远透传。
 */
typedef void (*send5_fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static send5_fn g_sendOrig = NULL;

static void my_send_target(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    if (a1 && v2_readable((void*)a1, 0x40) && (ULONG_PTR)a1 != g_ssoThis) {
        /* 以真实发送函数入参为准，兼顾 MSF 对象重建（重连后 this 会变） */
        g_ssoThis = (ULONG_PTR)a1;
        char b[96];
        _snprintf(b, sizeof(b), "sendhook: this=%llx", (unsigned long long)a1);
        guard_log(b);
    }
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.Rdx = a2;   /* &cmd_desc */
    c.R8  = a3;   /* &body_ref {begin,end} */
    obs_capture(&c);
    g_sendOrig(a1, a2, a3, a4, a5);
}

static void send_hook_init(void) {
    char b[128];
    int i;
    for (i = 0; i < 200 && !g_ssoTarget; i++) Sleep(10);   /* 等 sso_init 定位目标（主线程） */
    if (!g_ssoTarget) { guard_log("sendhook: no target"); return; }
    MH_STATUS st = MH_CreateHook((LPVOID)g_ssoTarget, (LPVOID)my_send_target, (LPVOID*)&g_sendOrig);
    if (st != MH_OK) { _snprintf(b, sizeof(b), "sendhook: MH_CreateHook=%d", (int)st); guard_log(b); return; }
    st = MH_EnableHook((LPVOID)g_ssoTarget);
    _snprintf(b, sizeof(b), "sendhook: installed target=%p enable=%d", g_ssoTarget, (int)st);
    guard_log(b);
    health_mark();   /* v2.5.9：两个 hook 都装上了才置事件，注入器据此判定成功 */
}

/* ---- v2.6.0：移除 Dr0 + sso_veh（ROADMAP 2.5 防御性修复）----
 * 2.5 调查结论：12-14/12-15 三次 QQ 崩溃的转储里，栈上是 3272 层嵌套异常分发
 * （每层 0xA00 字节，CONTEXT.rip=0x2e8942707、Dr0=wrapper+0x7816b0、Dr7=0x401、EFlags 带 RF），
 * 8.38MB 栈耗尽；ntdll!RtlDispatchException 的「已处理」路径（0x180052639，bl=1 后再调
 * 0x180079a54 第二遍）说明链上有 handler 对这条 AV 回了 EXCEPTION_CONTINUE_EXECUTION。
 * 我们自己的代码里唯一会回 CONTINUE_EXECUTION 的就是 sso_veh（Dr0 硬件断点 #DB → 置 RF）。
 * 而它从 v2.5.3 起已经多余：this 由 MinHook detour（my_send_target 的 a1）与 MSF 拓扑发现
 * （discover_sso_this，生产日志 10 次命中）两条路拿；生产日志 sendhook 一次没触发过
 * 「sendhook: this=」（说明 recv 拓扑总先到），但 my_send_target 仍会先兜底置 g_ssoThis。
 * Dr0 武装是「给每个线程装硬件断点」，每次 SSO 发送都触发 #DB → VEH → 回 CONTINUE_EXECUTION
 * 重新执行同一地址，这条路径既把我们的 VEH 塞进 QQ 所有线程的异常链，也是全进程唯一
 * 由我们制造的「异常→继续执行」循环源。移除后：不再写任何线程的 Dr0/Dr7，不再注册 VEH。
 */

static void* sso_resolve_target(HMODULE w) {
    void* t = sso_scan(w, SSO_SIG, sizeof(SSO_SIG));
    if (t) return t;
    /* 回退到已知 RVA 前必须校验入口字节，否则换版本可能把别的函数盲挂成发包入口（会崩 QQ） */
    unsigned char* cand = (unsigned char*)w + SSO_KNOWN_RVA;
    if (memcmp(cand, SSO_SIG, 12) == 0) {
        guard_log("sso: 特征未命中，回退已知 RVA 0x7816b0（入口字节校验通过）");
        return cand;
    }
    guard_log("sso: 发包入口定位失败（特征未命中且 RVA 首字节不符）——本版本发包不可用，先跑 test\\locate_targets.py 更新特征");
    return NULL;
}

static void sso_init(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { guard_log("sso: wrapper.node 不在本进程，跳过"); return; }

    g_ssoTarget = sso_resolve_target(w);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                const wchar_t* p = me.szModule;
                if (p[0] == L's' && p[1] == L'l' && p[2] == L'r') {
                    g_slot6 = (void*)((unsigned char*)me.modBaseAddr + 0x1590);
                    break;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    if (!g_slot6) guard_log("sso: 没找到 slr*.tmp（回包会拿不到）");

    /* v2.6.0：不再注册 sso_veh、不再 sso_arm_all 写线程 Dr0、不再起 sso_watcher 线程 */
    CreateThread(NULL, 0, obs_push_thread, NULL, 0, NULL);   /* v2.5.1：观测推流 */

    char lb[128];
    _snprintf(lb, sizeof(lb), "sso: target=%p slot6=%p（v2.6.0 无 Dr0/VEH，this 由 sendhook/recv 拓扑抓）",
              g_ssoTarget, g_slot6);
    guard_log(lb);
}

/* v2.5.8：版本迁移自检留痕——把实际定位到的 RVA 写进日志，
 * 换版本后与 test\locate_targets.py 的离线结果直接对账（两项都 found 才算该版本可用）。 */
static void vercheck_log(void) {
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) return;
    unsigned char* wb = (unsigned char*)w;
    char vb[160];
    if (g_msfRecvFn && g_ssoTarget)
        _snprintf(vb, sizeof(vb), "VERCHECK recv_rva=0x%llX send_rva=0x%llX OK",
                  (unsigned long long)((unsigned char*)g_msfRecvFn - wb),
                  (unsigned long long)((unsigned char*)g_ssoTarget - wb));
    else
        _snprintf(vb, sizeof(vb), "VERCHECK recv=%s send=%s NOT-READY",
                  g_msfRecvFn ? "ok" : "missing", g_ssoTarget ? "ok" : "missing");
    guard_log(vb);
}

static void health_mark(void) {
    wchar_t name[80];
    _snwprintf(name, 80, L"Local\\SnowLumaV2Health_%lu", (unsigned long)g_qqPid);
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, name);
    if (!h) {
        guard_log("health: CreateEvent 失败，注入器会判为未知状态");
        return;
    }
    /* 只有收包 hook 与发包 hook 都真正装上，才把事件置为已信号 */
    if (g_msfRecvFn && g_msfRecvOrig && g_ssoTarget && g_sendOrig) {
        SetEvent(h);
        guard_log("health: 已置位（recv+send 均就绪）");
    } else {
        char b[128];
        _snprintf(b, sizeof(b), "health: 未置位 recv=%d send=%d",
                  (g_msfRecvFn && g_msfRecvOrig) ? 1 : 0, (g_ssoTarget && g_sendOrig) ? 1 : 0);
        guard_log(b);
    }
}

/* 真正发一条 SSO 请求；回包由 sso_reply_cb 推 op4 */
static void sso_fail(uint32_t rid, const char* cmd, const char* why) {
    q_push(QPS1_OP_REPLY, rid, -1, cmd, why, NULL, 0);
    guard_log(why);
}

static int v2_sso_send(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t rid) {
    if (!g_ssoTarget) { sso_fail(rid, cmd, "sso: 未初始化，拒绝发送"); return 0; }
    /* v2.5.7：JS 在握手后立刻发首批请求，此时首包可能还没到 → this 尚未捕获。
     * 有界等待（最多 2s）而不是直接失败，避免启动期 rkey/系统表情等请求整批报错。 */
    for (int i = 0; i < 40 && !g_ssoThis && InterlockedCompareExchange(&g_recvConnected, 0, 0); i++)
        Sleep(50);
    if (!g_ssoThis) { sso_fail(rid, cmd, "sso: 还没抓到 this（需要一条真实 SSO 流量）"); return 0; }
    size_t clen = cmd ? strlen(cmd) : 0;
    if (clen == 0 || clen >= 200) { sso_fail(rid, cmd ? cmd : "", "sso: 命令长度非法"); return 0; }

    sso_req_t* r = &g_ssoReqs[InterlockedIncrement(&g_ssoSlot) & 31];
    memset(r, 0, sizeof(*r));
    r->rid = rid;
    memcpy(r->cmd, cmd, clen);
    r->cmd[clen] = 0;

    unsigned char desc[0x20];
    memset(desc, 0, sizeof(desc));
    if (clen <= 0x16) {
        desc[0] = (unsigned char)(clen * 2);
        memcpy(desc + 1, r->cmd, clen);
    } else {
        *(void**)&desc[0x10] = r->cmd;
        *(uint64_t*)&desc[8] = (uint64_t)clen;
        *(uint64_t*)&desc[0] = (uint64_t)((clen + 1) * 2 + 1);
        desc[0x18] = 1;
    }

    struct { const uint8_t* begin; const uint8_t* end; } bref;
    bref.begin = body;
    bref.end = body + bodyLen;

    if (!v2_make_state(r->state, r)) { sso_fail(rid, r->cmd, "sso: 造 ctx 失败"); return 0; }

    typedef void (*fn5_t)(void*, void*, void*, unsigned long long, void*);
    ((fn5_t)g_ssoTarget)((void*)g_ssoThis, desc, &bref, 1ULL, r->state);

    char lb[160];
    _snprintf(lb, sizeof(lb), "sso: sent rid=%u cmd=%.40s bodyLen=%zu clen=%zu inline=%d",
              rid, r->cmd, bodyLen, clen, clen <= 0x16);
    guard_log(lb);
    return 1;
}

/* 旧实现保留为 legacy，方便对照；新链路走 v2_sso_send */
static int v2_forward_sso_legacy(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t seq) {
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

/* 新链路入口：直接走自己的 SSO 发送（回包由 ctx 回调推 op4） */
static int v2_forward_sso(const char* cmd, const uint8_t* body, size_t bodyLen, uint32_t seq) {
    return v2_sso_send(cmd, body, bodyLen, seq);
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
    /* v2.6.0：不再自武装 Dr0（sso_arm_thread 已删） */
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

/* ---------------- v2.6.1：first-chance 异常记录环（ROADMAP 2.5 取证） ----------------
 * 只观察不干预：VEH 只把前 40 次 first-chance 异常写进 test\first-chance.log
 * （之后每 256 次记一条累计），一律返回 EXCEPTION_CONTINUE_SEARCH；
 * 不注册 Dr0、不改 Context、不 longjmp、不 malloc。
 * 目的：下次启动窗口内再崩时，能看到第一现场（谁抛出 0xc0000005@0x316f12487、
 * 当时的栈顶返回地址、异常是否反复重入）。
 */
#define EXCLOG_MAX_DETAIL 40
#define EXCLOG_FILE "D:\\SnowLuma-v2\\test\\first-chance.log"
static volatile LONG g_excLogSeq = 0;

static void exc_log_line(const char* s) {
    HANDLE f = CreateFileA(EXCLOG_FILE, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w;
    WriteFile(f, s, (DWORD)strlen(s), &w, NULL);
    CloseHandle(f);
}

static LONG CALLBACK exc_log_veh(EXCEPTION_POINTERS* ep) {
    LONG seq = InterlockedIncrement(&g_excLogSeq);
    if (seq > EXCLOG_MAX_DETAIL && (seq & 255) != 0) return EXCEPTION_CONTINUE_SEARCH;
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    CONTEXT* c = ep->ContextRecord;
    char b[720];
    int n = 0;
    if (seq <= EXCLOG_MAX_DETAIL) {
        unsigned long long i0 = 0, i1 = 0;
        if (er->NumberParameters >= 1) i0 = (unsigned long long)er->ExceptionInformation[0];
        if (er->NumberParameters >= 2) i1 = (unsigned long long)er->ExceptionInformation[1];
        n = _snprintf(b, sizeof(b),
            "EXC #%ld tid=%lu code=0x%08lx erAddr=%p rip=%p info=[%llu,0x%llx] rsp=%p rbp=%p rax=%p rbx=%p rcx=%p rdx=%p r8=%p r9=%p\r\n",
            seq, (unsigned long)GetCurrentThreadId(), (unsigned long)er->ExceptionCode, er->ExceptionAddress,
            (void*)c->Rip, i0, i1, (void*)c->Rsp, (void*)c->Rbp, (void*)c->Rax, (void*)c->Rbx,
            (void*)c->Rcx, (void*)c->Rdx, (void*)c->R8, (void*)c->R9);
        if (n > 0) exc_log_line(b);
        /* 栈顶 8 个 qword（VirtualQuery 确认整段可读，避免二次 AV） */
        {
            uintptr_t sp = (uintptr_t)c->Rsp;
            MEMORY_BASIC_INFORMATION mbi;
            if (sp && VirtualQuery((void*)sp, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT &&
                !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
                uintptr_t off = sp - (uintptr_t)mbi.BaseAddress;
                if (off + 64 <= mbi.RegionSize) {
                    unsigned long long* q = (unsigned long long*)sp;
                    n = _snprintf(b, sizeof(b), "   stack: %p %p %p %p %p %p %p %p\r\n",
                        (void*)q[0], (void*)q[1], (void*)q[2], (void*)q[3],
                        (void*)q[4], (void*)q[5], (void*)q[6], (void*)q[7]);
                    if (n > 0) exc_log_line(b);
                }
            }
        }
    } else {
        n = _snprintf(b, sizeof(b), "EXC #%ld tid=%lu code=0x%08lx erAddr=%p (cumulative)\r\n",
            seq, (unsigned long)GetCurrentThreadId(), (unsigned long)er->ExceptionCode, er->ExceptionAddress);
        if (n > 0) exc_log_line(b);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void exc_log_install(void) {
    static LONG done = 0;
    if (InterlockedCompareExchange(&done, 1, 0) == 0) {
        AddVectoredExceptionHandler(1, exc_log_veh);
        exc_log_line("---- first-chance VEH ring installed (v2.6.1) ----\r\n");
    }
}

/* ---------------- 入口 ---------------- */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        crash_guard_install();   /* 第一件事：装崩溃护栏 */
        exc_log_install();       /* v2.6.1：first-chance 只读记录环 */
        g_qqPid = GetCurrentProcessId();
        InterlockedExchange(&g_running, 1);
        g_ctrlThread = CreateThread(NULL, 0, control_thread, NULL, 0, NULL);
        g_recvThread = CreateThread(NULL, 0, recv_thread, NULL, 0, NULL);
        sso_init();     /* v2.5：Dr0+VEH 抓 this，并定位 slot6 */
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
