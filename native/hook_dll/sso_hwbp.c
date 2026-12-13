/* sso_hwbp.c —— 用硬件断点（Dr0 + VEH）观测 QQ 的 SSO 发送调用（2026-12-13）
 *
 * 为什么换这条路：
 *   前面两版用 MinHook 在目标函数头上写 jmp，结果与官方 DLL 的 hook 冲突，
 *   两次都把 QQ 搞崩（M1 撑了 3 分钟，M2a 一次调用就崩）。
 *   硬件断点是 CPU 层面的：Dr0 记地址、Dr7 开 L0，**一个字节都不改**，
 *   所以官方 hook 收到的字节和原来一模一样，天然共存。
 *
 * 工作方式：
 *   1. 定位 SendSSORequestInternal（特征扫描，失败则回退已知 RVA 0x7816b0）
 *   2. AddVectoredExceptionHandler 捕获 EXCEPTION_SINGLE_STEP
 *   3. 给进程内每个线程设置 Dr0=目标地址、Dr7.L0=1（新线程由监听线程补挂）
 *   4. 命中时从 CONTEXT 读 RCX/RDX/R8/R9（Win64 前四个参数），
 *      解析 cmd（RDX+0x10）与 body（R8 指向的指针数组，首元素是 protobuf）
 *   5. 置 EFLAGS.RF 后继续执行 —— 不改变任何行为
 *
 * v5（2026-12-13）新增，为 M2b 的「发自己的请求 + 接回包」铺路：
 *   - a3 实测是 body_ref_t {const char* begin; const char* end;}，
 *     end-begin 就是 body 全长（v4 只盲读 24 字节，长度全靠猜）
 *   - 记录 a2 前两个 u64（f0 / len）：验证 f0 == (len+1)*2+1 的长命令公式
 *   - 记录返回地址（[rsp]）→ 回溯真实调用方（wrapper 内 RVA）
 *   - 记录栈上第 5/6 个参数（[rsp+0x28] / [rsp+0x30]）→ 找 replyState
 *
 * v6（2026-12-13）追回包：
 *   - 第 5 个参数 = 0x28 字节回包状态对象，+0x10/+0x18 是一对回调
 *   - SnowLuma 用 slr*.tmp（resident-dispatch）里的 +0x1ae0/+0x1c70 当这对回调
 *   - 用 Dr1/Dr2 挂这两个地址（仍是硬件断点，不改字节），把回包调用参数摊开
 *
 * 产物：D:\SnowLuma-v2\test\sso-hwbp.log
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

/* 9.9.38 SendSSORequestInternal 函数头（config/hook-sigs.json 同源） */
static const unsigned char SIG[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    0x48, 0x81, 0xec, 0xf8, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x70, 0x01, 0x00, 0x00, 0xfe, 0xff,
    0xff, 0xff, 0x48, 0x83, 0x79, 0x60, 0x00, 0x4c
};
#define KNOWN_RVA 0x7816B0ULL

static PVOID g_target = NULL;
static PVOID g_cb[2] = { NULL, NULL };   /* slr+0x1ae0 / slr+0x1c70：回包接口的那一对函数 */
static PVOID g_cb3 = NULL;               /* slr+0x1a90：我们自己请求的回包接收点（no-op） */
static PVOID g_slr = NULL;
static volatile ULONG_PTR g_this = 0;    /* 发送命中时抓到的 a1（单例） */
static HANDLE g_log = INVALID_HANDLE_VALUE;
static volatile LONG g_hits = 0;
static volatile LONG g_cbhits = 0;
static volatile LONG g_stop = 0;
#define MAX_LOG 300            /* 只记前 300 次，避免日志无限长 */
#define MAX_CBLOG 200

static void L(const char* s) {
    if (g_log == INVALID_HANDLE_VALUE) {
        g_log = CreateFileA("D:\\SnowLuma-v2\\test\\sso-hwbp.log",
            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (g_log == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(g_log, s, (DWORD)strlen(s), &w, NULL);
}
static void Lf(const char* fmt, ...) {
    char b[1024];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(b, sizeof(b) - 1, fmt, ap);
    va_end(ap);
    b[sizeof(b) - 1] = 0;
    size_t n = strlen(b);
    if (n < sizeof(b) - 2) { b[n] = '\r'; b[n + 1] = '\n'; b[n + 2] = 0; }
    L(b);
}
static int RP(const void* addr, void* out, size_t n) {
    SIZE_T got = 0;
    if (!addr) return 0;
    return ReadProcessMemory(GetCurrentProcess(), addr, out, n, &got) && got == n;
}

/* 现场抓一条真实请求（cmd + body），后面用我们自己的 state 原样重放。
 * 只收只读类命令：SsoGetGroupMsg > OidbSvcTrpcTcp.0xfe7_3 > SsoGetRoamMsg */
static char g_sv_cmd[96];
static int g_sv_clen = 0;
static unsigned char g_sv_body[512];
static int g_sv_blen = 0;
static volatile LONG g_sv_prio = 0;
static volatile ULONG_PTR g_sv_this = 0;   /* 与样本同一次调用里的 a1 */
static volatile ULONG_PTR g_sv_s6a = 0, g_sv_s6b = 0, g_sv_s6c = 0;
static volatile ULONG_PTR g_s6a = 0, g_s6b = 0, g_s6c = 0;
static volatile LONG g_s6_calls = 0;

static int save_prio(const char* cmd) {
    if (strstr(cmd, "SsoGetGroupMsg")) return 3;
    if (strstr(cmd, "0xfe7_3")) return 2;
    if (strstr(cmd, "SsoGetRoamMsg")) return 1;
    return 0;
}

static void try_save(const char* cmd, int clen, ULONG_PTR bb, int blen, ULONG_PTR a1) {
    if (!cmd[0] || clen <= 0 || clen >= (int)sizeof(g_sv_cmd)) return;
    if (blen <= 0 || blen > (int)sizeof(g_sv_body)) return;
    int prio = save_prio(cmd);
    if (prio <= g_sv_prio) return;
    if (!RP((void*)bb, g_sv_body, (size_t)blen)) return;
    memcpy(g_sv_cmd, cmd, (size_t)clen);
    g_sv_cmd[clen] = 0;
    g_sv_clen = clen;
    g_sv_blen = blen;
    g_sv_this = a1;
    g_sv_s6a = g_s6a;
    g_sv_s6b = g_s6b;
    g_sv_s6c = g_s6c;
    g_sv_prio = prio;
    Lf("[save] prio=%d cmd=%s clen=%d blen=%d a1=%llx s6=%llx/%llx/%llx", prio, g_sv_cmd, clen, blen,
       (unsigned long long)a1, (unsigned long long)g_sv_s6a,
       (unsigned long long)g_sv_s6b, (unsigned long long)g_sv_s6c);
}

/* ── 给一个线程装上执行断点 ── */
static void arm_thread(HANDLE th) {
    CONTEXT c;
    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(th, &c)) return;
    c.Dr0 = (DWORD64)(ULONG_PTR)g_target;
    c.Dr7 |= 0x1;              /* L0 = 1：本地断点 0 生效 */
    c.Dr7 &= ~(0x3ULL << 16);  /* RW0 = 00：执行断点 */
    c.Dr7 &= ~(0xFULL << 16);  /* LEN0 = 0000：1 字节（执行断点不看长度） */
    if (g_cb[0]) {
        c.Dr1 = (DWORD64)(ULONG_PTR)g_cb[0];
        c.Dr7 |= 0x4;                  /* L1 */
        c.Dr7 &= ~(0xFULL << 20);      /* RW1=00 / LEN1=0000 */
    }
    if (g_cb[1]) {
        c.Dr2 = (DWORD64)(ULONG_PTR)g_cb[1];
        c.Dr7 |= 0x10;                 /* L2 */
        c.Dr7 &= ~(0xFULL << 24);      /* RW2=00 / LEN2=0000 */
    }
    if (g_cb3) {
        c.Dr3 = (DWORD64)(ULONG_PTR)g_cb3;
        c.Dr7 |= 0x40;                 /* L3 */
        c.Dr7 &= ~(0xFULL << 28);      /* RW3=00 / LEN3=0000 */
    }
    c.Dr6 = 0;
    SetThreadContext(th, &c);
}

static void arm_all_threads(void) {
    /* ★ 只为「还没挂过的线程」做 Suspend/SetContext —— 每 1.5 秒把上百个线程
     *   挨个挂起一次虽然很短，但没必要（也可能踩到持锁线程）。用 TID 表去重。 */
    static DWORD done[1024];
    static int ndone = 0;
    static CRITICAL_SECTION cs;
    static int inited = 0;
    if (!inited) { InitializeCriticalSection(&cs); inited = 1; }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te; te.dwSize = sizeof(te);
    DWORD me = GetCurrentProcessId(), self = GetCurrentThreadId();
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != me || te.th32ThreadID == self) continue;
            int seen = 0;
            EnterCriticalSection(&cs);
            for (int i = 0; i < ndone; i++) if (done[i] == te.th32ThreadID) { seen = 1; break; }
            LeaveCriticalSection(&cs);
            if (seen) continue;

            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                   THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                   FALSE, te.th32ThreadID);
            if (!th) continue;
            SuspendThread(th);
            arm_thread(th);
            ResumeThread(th);
            CloseHandle(th);

            EnterCriticalSection(&cs);
            if (ndone < (int)(sizeof(done) / sizeof(done[0]))) done[ndone++] = te.th32ThreadID;
            LeaveCriticalSection(&cs);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

/* ── 在 a2 里找命令串：不同调用族的偏移不一样（2026-12-13 实测） ──
 * 已知 SsoReadedReport 在 +0x10；但大量 OidbSvc 调用在 +0x10 取不到东西。
 * 这里把常见偏移挨个试一遍，命中判据是「以 trpc. 或 Oidb 开头」——宁可多试几个槽，
 * 也不要再靠猜。返回命中的偏移，找不到返回 -1。 */
static int read_cstr(const void* p, char* out, int cap) {
    if (!p) return 0;
    char tmp[96];
    int n = cap < (int)sizeof(tmp) ? cap : (int)sizeof(tmp);
    if (!RP(p, tmp, n)) return 0;
    int i = 0;
    while (i < n && tmp[i]) {
        if (tmp[i] < 32 || tmp[i] > 126) return 0;   /* 含不可打印字符 → 不是命令串 */
        i++;
    }
    if (i < 4) return 0;
    tmp[i] = 0;
    if (strncmp(tmp, "trpc.", 5) != 0 && strncmp(tmp, "Oidb", 4) != 0) return 0;
    strncpy(out, tmp, cap - 1);
    out[cap - 1] = 0;
    return i;
}

static int find_cmd(unsigned long long a2, char* out, int cap) {
    /* ★ 2026-12-13 实测：同一个函数有两种调用族，cmd 的放法不同
     *   ① 内联：a2 本身指向 [1 字节前缀][命令串][00]（如 a2=2c "OidbSvcTrpcTcp.0xfe7_3"）
     *   ② 指针：a2+0x10 放 char*，指向命令串（SsoReadedReport / SsoGetGroupMsg 走这种）
     *   先扫内联（偏移 0~12），再扫指针槽。 */
    for (int off = 0; off <= 12; off++) {
        char head = 0;
        if (!RP((void*)(ULONG_PTR)(a2 + off), &head, 1)) continue;
        if (head != 't' && head != 'O') continue;
        if (read_cstr((void*)(ULONG_PTR)(a2 + off), out, cap)) return -off - 1;  /* 负数 = 内联偏移 */
    }
    static const int offs[] = { 0x10, 0x08, 0x18, 0x20, 0x28, 0x30, 0x38 };
    for (size_t i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
        void* p = NULL;
        if (!RP((void*)(ULONG_PTR)(a2 + offs[i]), &p, sizeof(p))) continue;
        if (read_cstr(p, out, cap)) return offs[i];
    }
    return -1;
}

/* 把地址翻译成「模块名+RVA」，用来认调用方 */
static void modrva(ULONG_PTR addr, char* out, size_t cap) {
    HMODULE h = NULL;
    if (!addr) { _snprintf(out, cap, "-"); return; }
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)addr, &h) && h) {
        char base[64] = { 0 };
        wchar_t full[MAX_PATH];
        GetModuleFileNameW(h, full, MAX_PATH);
        const wchar_t* nm = wcsrchr(full, L'\\');
        nm = nm ? nm + 1 : full;
        WideCharToMultiByte(CP_ACP, 0, nm, -1, base, sizeof(base) - 1, NULL, NULL);
        _snprintf(out, cap, "%s+0x%llx", base,
                  (unsigned long long)(addr - (ULONG_PTR)h));
    } else {
        _snprintf(out, cap, "0x%llx", (unsigned long long)addr);
    }
}

/* 把一段内存打成十六进制（最多 16 字节，够看出是不是 protobuf / 指针对） */
static void hexmem(ULONG_PTR addr, int n, char* out, size_t cap) {
    unsigned char tmp[16];
    if (n > (int)sizeof(tmp)) n = (int)sizeof(tmp);
    if (!RP((void*)addr, tmp, (size_t)n)) { _snprintf(out, cap, "<不可读>"); return; }
    int off = 0;
    for (int i = 0; i < n && off < (int)cap - 4; i++)
        off += _snprintf(out + off, cap - off, "%02x", tmp[i]);
    out[off] = 0;
}

/* ── 回包回调命中：把参数全摊开，看回包是以什么形态送进来的 ── */
static void log_cb(CONTEXT* c, int which) {
    LONG n = InterlockedIncrement(&g_cbhits);
    if (n == MAX_CBLOG + 1) {
        Lf("[cb-stop] 已记录 %d 次回调，后续只计数", MAX_CBLOG);
        return;
    }
    if (n > MAX_CBLOG) return;

    ULONG_PTR ret = 0, a5 = 0, a6 = 0, a7 = 0, a8 = 0;
    RP((void*)(ULONG_PTR)c->Rsp, &ret, sizeof(ret));
    RP((void*)(ULONG_PTR)(c->Rsp + 0x28), &a5, sizeof(a5));
    RP((void*)(ULONG_PTR)(c->Rsp + 0x30), &a6, sizeof(a6));
    RP((void*)(ULONG_PTR)(c->Rsp + 0x38), &a7, sizeof(a7));
    RP((void*)(ULONG_PTR)(c->Rsp + 0x40), &a8, sizeof(a8));

    char rt[80]; modrva(ret, rt, sizeof(rt));
    char h8[64], h9[64];
    hexmem((ULONG_PTR)c->R8, 16, h8, sizeof(h8));
    hexmem((ULONG_PTR)c->R9, 16, h9, sizeof(h9));

    Lf("[cb%d #%ld] tid=%lu rcx=%llx rdx=%llx r8=%llx r9=%llx ret=%s a5=%llx a6=%llx a7=%llx a8=%llx",
       which, n, (unsigned long)GetCurrentThreadId(),
       (unsigned long long)c->Rcx, (unsigned long long)c->Rdx,
       (unsigned long long)c->R8, (unsigned long long)c->R9, rt,
       (unsigned long long)a5, (unsigned long long)a6,
       (unsigned long long)a7, (unsigned long long)a8);
    Lf("    [r8]=%s  [r9]=%s", h8, h9);
}

/* ── VEH：捕获单步异常 ── */
static LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT* c = ep->ContextRecord;

    if (g_cb[0] && (PVOID)(ULONG_PTR)c->Rip == g_cb[0]) {
        log_cb(c, 1);
        c->EFlags |= 0x10000;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_cb[1] && (PVOID)(ULONG_PTR)c->Rip == g_cb[1]) {
        log_cb(c, 2);
        c->EFlags |= 0x10000;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_cb3 && (PVOID)(ULONG_PTR)c->Rip == g_cb3) {
        /* slot6：回包 ctx 的构造器，把它的入参记下来（后面自己调一次拿真 ctx） */
        g_s6a = (ULONG_PTR)c->Rcx;
        g_s6b = (ULONG_PTR)c->Rdx;
        g_s6c = (ULONG_PTR)c->R8;
        LONG k = InterlockedIncrement(&g_s6_calls);
        if (k <= 5) {
            Lf("[s6 #%ld] a=%llx b=%llx c=%llx state=%llx", k,
               (unsigned long long)g_s6a, (unsigned long long)g_s6b,
               (unsigned long long)g_s6c, (unsigned long long)c->R9);
        }
        c->EFlags |= 0x10000;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if ((PVOID)(ULONG_PTR)c->Rip != g_target) return EXCEPTION_CONTINUE_SEARCH;

    if (!g_this && c->Rcx) {
        g_this = (ULONG_PTR)c->Rcx;
        Lf("[this] a1=%llx（后面自发请求用它）", (unsigned long long)g_this);
    }

    LONG n = InterlockedIncrement(&g_hits);
    if (n <= MAX_LOG) {
        char cmd[96] = { 0 };
        int cmdOff = find_cmd((unsigned long long)c->Rdx, cmd, sizeof(cmd));

        /* a3 实测是 body_ref_t {const char* begin; const char* end;} —— end-begin 就是全长 */
        ULONG_PTR bb = 0, be = 0;
        int blen = -1;
        if (RP((void*)(ULONG_PTR)c->R8, &bb, sizeof(bb)) &&
            RP((void*)(ULONG_PTR)(c->R8 + 8), &be, sizeof(be))) {
            if (be > bb && (be - bb) <= (ULONG_PTR)(1u << 20)) blen = (int)(be - bb);
            else blen = -2;         /* 不像 begin/end 对，单独标出来 */
        }

        /* 顺手留一条真实请求做重放样本 */
        if (blen > 0 && cmd[0]) try_save(cmd, (int)strlen(cmd), bb, blen, (ULONG_PTR)c->Rcx);

        /* a2 前两个 u64：f0 与命令长度（验证长命令公式 f0 == (len+1)*2+1） */
        unsigned long long f0 = 0, clen = 0;
        RP((void*)(ULONG_PTR)c->Rdx, &f0, sizeof(f0));
        RP((void*)(ULONG_PTR)(c->Rdx + 8), &clen, sizeof(clen));

        /* 返回地址 + 栈上第 5/6 个参数（Win64：影子区 0x20 + 返回地址 8） */
        ULONG_PTR ret = 0, a5 = 0, a6 = 0;
        RP((void*)(ULONG_PTR)c->Rsp, &ret, sizeof(ret));
        RP((void*)(ULONG_PTR)(c->Rsp + 0x28), &a5, sizeof(a5));
        RP((void*)(ULONG_PTR)(c->Rsp + 0x30), &a6, sizeof(a6));

        char hex[192]; int off = 0;
        if (blen > 0) {
            unsigned char tmp[48];
            int k = blen < (int)sizeof(tmp) ? blen : (int)sizeof(tmp);
            if (RP((void*)bb, tmp, k))
                for (int i = 0; i < k; i++)
                    off += _snprintf(hex + off, sizeof(hex) - off, "%02x", tmp[i]);
            else
                off += _snprintf(hex + off, sizeof(hex) - off, "<不可读>");
        } else {
            off += _snprintf(hex + off, sizeof(hex) - off, "-");
        }
        hex[off] = 0;

        char rt[80];
        modrva(ret, rt, sizeof(rt));

        char offTxt[12];
        if (cmdOff > 0) _snprintf(offTxt, sizeof(offTxt), "ptr+0x%x", cmdOff);
        else if (cmdOff < 0 && cmd[0]) _snprintf(offTxt, sizeof(offTxt), "inline+%d", -cmdOff - 1);
        else strcpy(offTxt, "?");

        unsigned long long fexp = (clen + 1) * 2 + 1;
        ULONG_PTR st0 = 0, st1 = 0;
        RP((void*)(ULONG_PTR)(a5 + 0x10), &st0, sizeof(st0));
        RP((void*)(ULONG_PTR)(a5 + 0x18), &st1, sizeof(st1));
        char s0[80], s1[80];
        modrva(st0, s0, sizeof(s0));
        modrva(st1, s1, sizeof(s1));

        Lf("[hit #%ld] tid=%lu cmd=%s off=%s a4=%llx f0=%llu(exp %llu %s) clen=%llu ret=%s a1=%llx a5=%llx blen=%d",
           n, (unsigned long)GetCurrentThreadId(), cmd[0] ? cmd : "<空>", offTxt,
           (unsigned long long)c->R9, f0, fexp, f0 == fexp ? "OK" : "X", clen, rt,
           (unsigned long long)c->Rcx, (unsigned long long)a5, blen);
        Lf("    body=%s", hex);
        Lf("    state[+0x10]=%s  state[+0x18]=%s", s0, s1);
    } else if (n == MAX_LOG + 1) {
        Lf("[stop] 已记录 %d 次，后续只计数不再写日志（探针仍挂着，可随时重启 QQ 卸载）", MAX_LOG);
    }

    c->EFlags |= 0x10000;   /* RF：让这条指令正常执行一次，不再重复触发 */
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ── 新线程监听：硬件断点是 per-thread 的，新线程必须补挂 ── */
static DWORD WINAPI watcher(LPVOID p) {
    (void)p;
    while (!g_stop) {
        arm_all_threads();
        Sleep(1500);
    }
    return 0;
}

static void* scan_module(HMODULE h, const unsigned char* sig, size_t n) {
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
            if (memcmp(p + k, sig, n) == 0) {
                Lf("[scan] 命中节 %.8s RVA=0x%llx", (const char*)sec[i].Name,
                   (unsigned long long)((unsigned char*)(p + k) - base));
                return p + k;
            }
        }
    }
    return NULL;
}

/* slr*.tmp = SnowLuma 的 resident-dispatch 模块，回包接口的两个函数就在里面 */
static void find_slr(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            const wchar_t* p = me.szModule;
            if (p[0] == L's' && p[1] == L'l' && p[2] == L'r') {
                g_slr = (PVOID)me.modBaseAddr;
                g_cb[0] = (PVOID)((unsigned char*)me.modBaseAddr + 0x1ae0);
                g_cb[1] = (PVOID)((unsigned char*)me.modBaseAddr + 0x1c70);
                g_cb3 = (PVOID)((unsigned char*)me.modBaseAddr + 0x1590);
                char nm[72] = { 0 };
                WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, nm, sizeof(nm) - 1, NULL, NULL);
                Lf("[slr] %s base=%p cb1=+0x1ae0 cb2=+0x1c70 slot6=+0x1590", nm, (void*)me.modBaseAddr);
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    if (!g_cb[0]) L("[warn] 没找到 slr*.tmp → 只观测发送，不追回包回调");
}

/* ── 自发请求（v14）：让官方 slot6 给我们造一个「回调指向自己」的 ctx ──
 * §12.4.5 还原出的 ctx（0x58 字节，住在 slr 模块里）：
 *   +0x00 refcount   +0x08 0
 *   +0x10 a（对象指针，回调时原样传回）
 *   +0x18 b（回调）：回包走 0x1c70 → ctx[0x18](ctx[0x10], msg, r8, r9)
 *   +0x20 c（终结器，释放时调用；给 0 就不调）
 *   +0x28/+0x30 双向链表，slot6 自己维护
 * slot6 不校验 a/b/c，所以直接让它给我们造一个：a=&g_marker、b=ctx_handler、c=0。
 * 这样既不用借别人的 ctx，也不用自己复刻分配器。
 *
 * cmd_desc = {f0=(len+1)*2+1, len, buf[16]}；长度 ≤ 0x16 时内联（首字节 = len*2）
 * body_ref = {begin, end}
 */
typedef struct { const unsigned char* begin; const unsigned char* end; } body_ref_t;

static volatile LONG g_invoked = 0;
static unsigned long long g_marker = 0;

/* 回包回调：签名来自 0x1c70 —— ctx[0x18](ctx[0x10], msg, r8, r9)，后两个在栈上 */
static ULONG_PTR ctx_handler(ULONG_PTR a, unsigned msg, ULONG_PTR r8, ULONG_PTR r9,
                             ULONG_PTR s5, ULONG_PTR s6) {
    InterlockedIncrement(&g_invoked);
    char h8[80], h9[80], h5[80], h6[80];
    hexmem(r8, 16, h8, sizeof(h8));
    hexmem(r9, 16, h9, sizeof(h9));
    hexmem(s5, 16, h5, sizeof(h5));
    hexmem(s6, 16, h6, sizeof(h6));
    Lf("[recv] #%ld tid=%lu a=%llx msg=%u r8=%llx r9=%llx s5=%llx s6=%llx",
       g_invoked, (unsigned long)GetCurrentThreadId(), (unsigned long long)a, msg,
       (unsigned long long)r8, (unsigned long long)r9,
       (unsigned long long)s5, (unsigned long long)s6);
    Lf("    [r8]=%s [r9]=%s", h8, h9);
    Lf("    [s5]=%s [s6]=%s", h5, h6);

    /* msg=0 时 r9 指向 {begin, end} —— 回包 body 就在这里 */
    if (r9) {
        ULONG_PTR bb = 0, be = 0;
        if (RP((void*)r9, &bb, sizeof(bb)) && RP((void*)(r9 + 8), &be, sizeof(be))) {
            if (be > bb && (be - bb) < (ULONG_PTR)(1u << 20)) {
                int n = (int)(be - bb);
                unsigned char buf[96];
                int k = n < (int)sizeof(buf) ? n : (int)sizeof(buf);
                Lf("[recv] body %llx..%llx len=%d（dump 前 %d 字节）",
                   (unsigned long long)bb, (unsigned long long)be, n, k);
                if (RP((void*)bb, buf, (size_t)k)) {
                    char line[220];
                    int off = 0;
                    for (int i = 0; i < k && off < (int)sizeof(line) - 4; i++)
                        off += _snprintf(line + off, sizeof(line) - off, "%02x", buf[i]);
                    line[off] = 0;
                    Lf("    %s", line);
                }
            }
        }
    }
    return 0;
}

static char s_cmd[96];
static int s_clen = 0;
static unsigned char s_body[512];
static int s_blen = 0;

/* 用 slot6 造一个 ctx：a=&g_marker、b=ctx_handler、c=0；state 会得到 {ctx,0,slr+0x1ae0,slr+0x1c70} */
static int make_state(unsigned char* state) {
    if (!g_cb3) return 0;
    memset(state, 0, 0x28);
    typedef char (*slot6_t)(void*, void*, void*, void*);
    char ok = ((slot6_t)g_cb3)((void*)&g_marker, (void*)&ctx_handler, (void*)0, state);
    ULONG_PTR c0 = 0, p1 = 0, p2 = 0;
    memcpy(&c0, state, sizeof(c0));
    memcpy(&p1, state + 0x10, sizeof(p1));
    memcpy(&p2, state + 0x18, sizeof(p2));
    Lf("[ctx] 自造 slot6 → ok=%d ctx=%llx pair=%llx/%llx", ok,
       (unsigned long long)c0, (unsigned long long)p1, (unsigned long long)p2);
    return (ok && c0) ? 1 : 0;
}

static void do_replay(ULONG_PTR u, const char* tag, unsigned char* state) {
    static unsigned char desc[0x20];
    static body_ref_t b;
    memset(desc, 0, sizeof(desc));

    int clen = s_clen;
    int inl = (clen <= 0x16);
    if (inl) {
        desc[0] = (unsigned char)(clen * 2);
        memcpy(desc + 1, s_cmd, (size_t)clen);
        desc[1 + clen] = 0;
    } else {
        void* cp = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)clen + 1);
        if (!cp) { L("[send] 命令缓冲分配失败"); return; }
        memcpy(cp, s_cmd, (size_t)clen + 1);
        *(void**)&desc[0x10] = cp;
        *(unsigned long long*)&desc[8] = (unsigned long long)clen;
        *(unsigned long long*)&desc[0] = (unsigned long long)((clen + 1) * 2 + 1);
        desc[0x18] = 1;
    }

    b.begin = s_body;
    b.end = s_body + s_blen;

    Lf("[send%s] cmd=%s clen=%d blen=%d inline=%d this=%llx state=%p",
       tag, s_cmd, clen, s_blen, inl, (unsigned long long)u, state);

    typedef void (*sso_fn_t)(void*, void*, void*, unsigned long long, void*);
    ((sso_fn_t)g_target)((void*)u, desc, &b, 1ULL, state);
}

static DWORD WINAPI sender(LPVOID p) {
    (void)p;
    /* 等：真实发送 ≥10 条（会话已活）+ 抓到可重放样本（连同它的 a1） */
    for (int i = 0; i < 240; i++) {
        if (g_hits >= 10 && g_sv_prio > 0) break;
        Sleep(500);
    }
    if (!g_sv_prio || !g_sv_this) {
        Lf("[send] 条件不满足，放弃（saved=%ld this=%llx hits=%ld）",
           g_sv_prio, (unsigned long long)g_sv_this, g_hits);
        return 0;
    }
    Sleep(2000);

    /* 快照样本，A/B 两次用同一份 */
    s_clen = g_sv_clen;
    s_blen = g_sv_blen;
    memcpy(s_cmd, g_sv_cmd, sizeof(s_cmd));
    memcpy(s_body, g_sv_body, (size_t)s_blen);

    ULONG_PTR u = g_sv_this;
    ULONG_PTR t60 = 0;
    RP((void*)(ULONG_PTR)(u + 0x60), &t60, sizeof(t60));
    Lf("[send] 样本 a1=%llx [a1+0x60]=%llx cmd=%s blen=%d",
       (unsigned long long)u, (unsigned long long)t60, s_cmd, s_blen);

    /* 验证「不靠断点拿 this」：文档里的 wrapper+0x761094 单例获取 */
    ULONG_PTR single = 0;
    {
        HMODULE w = GetModuleHandleW(L"wrapper.node");
        if (w) {
            void* s = NULL;
            typedef void (*g_t)(void**);
            ((g_t)((unsigned char*)w + 0x761094))(&s);
            single = (ULONG_PTR)s;
        }
    }
    Lf("[single] wrapper+0x761094 -> %llx（this=%llx，差=0x%llx）",
       (unsigned long long)single, (unsigned long long)u,
       (unsigned long long)(single - u));

    /* 第一次：自己造 ctx（回调指向 ctx_handler） */
    static unsigned char st[0x28];
    if (!make_state(st)) { L("[send] 造 ctx 失败，放弃"); return 0; }

    do_replay(u, "", st);
    Sleep(25000);
    Lf("[send] 25 秒统计：recv 命中 %ld 次", g_invoked);

    /* 没回包就再发一次（重新造 ctx，不复用）；第二次改用单例试试 */
    if (g_invoked == 0) {
        static unsigned char st2[0x28];
        if (make_state(st2)) {
            ULONG_PTR u2 = (single && single != u) ? single : u;
            Lf("[send2] 换用 %s 再发一次", u2 == u ? "原 this" : "单例");
            do_replay(u2, "2", st2);
            Sleep(25000);
            Lf("[send2] 再等 25 秒：recv 命中 %ld 次", g_invoked);
        }
    }
    return 0;
}

static DWORD WINAPI boot(LPVOID p) {
    (void)p;
    Lf("=== sso_hwbp 启动 pid=%lu ===", GetCurrentProcessId());
    HMODULE w = GetModuleHandleW(L"wrapper.node");
    if (!w) { L("[fatal] wrapper.node 不在本进程"); return 0; }

    g_target = scan_module(w, SIG, sizeof(SIG));
    if (!g_target) {
        g_target = (void*)((unsigned char*)w + KNOWN_RVA);
        L("[warn] 特征未命中（可能被官方 hook 改写过）→ 回退已知 RVA 0x7816b0");
    }
    Lf("[target] %p（本次不改任何字节，只设硬件断点）", g_target);

    find_slr();

    if (!AddVectoredExceptionHandler(1, veh)) { L("[fatal] 注册 VEH 失败"); return 0; }
    L("[veh] 已注册");

    arm_all_threads();
    L("[arm] 现有线程已装 Dr0/Dr1/Dr2（之后新线程由 watcher 补）");
    CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    CreateThread(NULL, 0, sender, NULL, 0, NULL);
    L("[ready] 等待 SSO 调用……（抓到 this 后 8 秒自发一条 SsoGetGroupMsg）");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        CreateThread(NULL, 0, boot, NULL, 0, NULL);
    }
    return TRUE;
}
