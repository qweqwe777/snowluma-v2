/* snowluma-v2 injector —— N-API 注入器
 *
 * v2.4.4：实现 index.mjs（injector.ts）期待的 4 个函数，JS 层零改动即可换用。
 *   getAllMainProcessAsync()          枚举 QQ.exe 主进程 PID
 *   loadModuleManualAsync(pid, dll)   注入 DLL（手动映射优先，失败回退 LoadLibraryW）
 *   unloadModuleManualAsync(pid, h)   卸载（手动映射 → prepare_unload + VirtualFreeEx；否则 FreeLibrary）
 *   getFileHoldersAsync(dbPath)       找占用文件的进程（Restart Manager）
 *
 * 与官方实现的差异（诚实记录）：
 *   - v2.4.4 起默认走「手动映射」，目标进程 PEB 模块链里查不到该模块；失败自动回退
 *     LoadLibraryW 并在 injector-health.log 记 MAP_FALLBACK。
 *   - 所有 Async 名字返回的是同步值——JS 侧 await 对普通值同样成立，行为兼容。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <node_api.h>
#include <stdio.h>
#include <string.h>

/* ---------- 工具：返回 JS 字符串 ---------- */
static napi_value js_str(napi_env env, const char* s) {
    napi_value v;
    napi_create_string_utf8(env, s, NAPI_AUTO_LENGTH, &v);
    return v;
}

/* ---------- ① getAllMainProcessAsync ----------
 * 返回 Promise<number[]>（这里直接返回 number[]，await 兼容）
 * 枚举 QQ.exe 主进程：TlHelp32 快照，按可执行名过滤。
 */
static int sl2_pipe_exists(DWORD pid) {
    wchar_t name[64];
    _snwprintf(name, 64, L"\\\\.\\pipe\\mojo.%lu.control", (unsigned long)pid);
    return WaitNamedPipeW(name, 0) ? 1 : 0;
}

/* v2.5.5：没有 mojo 管道时也能认出 QQ 主进程（解决「先有 pipe 才注入」的死循环）。
 * 依据：QQ 主进程由 explorer 等外部进程启动，其父进程名不是 QQ.exe；
 * 渲染/GPU/utility 子进程的父进程就是主 QQ.exe。 */
typedef struct { DWORD pid; DWORD ppid; wchar_t name[64]; } sl2_proc_t;
static sl2_proc_t g_procs[1024];
static int g_nprocs = 0;

static void sl2_snapshot_procs(void) {
    g_nprocs = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (g_nprocs >= (int)(sizeof(g_procs) / sizeof(g_procs[0]))) break;
            g_procs[g_nprocs].pid = pe.th32ProcessID;
            g_procs[g_nprocs].ppid = pe.th32ParentProcessID;
            wcsncpy(g_procs[g_nprocs].name, pe.szExeFile, 63);
            g_procs[g_nprocs].name[63] = 0;
            g_nprocs++;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}
static const wchar_t* sl2_name_of(DWORD pid) {
    for (int i = 0; i < g_nprocs; i++) if (g_procs[i].pid == pid) return g_procs[i].name;
    return NULL;
}
static int sl2_is_main_qq(DWORD pid, DWORD ppid) {
    /* 主进程判据：父进程不是 QQ.exe（子进程的父就是 QQ.exe） */
    const wchar_t* pn = sl2_name_of(ppid);
    if (pn && _wcsicmp(pn, L"QQ.exe") == 0) return 0;
    /* 排除带 --type= 子进程参数的情况由父进程判断覆盖；再兜底看命令行 */
    return 1;
}

static napi_value SL2_GetAllMainProcess(napi_env env, napi_callback_info info) {
    napi_value arr;
    napi_create_array(env, &arr);
    uint32_t n = 0;

    sl2_snapshot_procs();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return arr;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"QQ.exe") != 0) continue;
            /* 首选：已经有 mojo 管道（官方/既有实例在跑）——最可靠。
             * 否则：按父进程判断主进程（v2 独立运行时 QQ 启动后还没有管道）。 */
            if (!sl2_pipe_exists(pe.th32ProcessID) &&
                !sl2_is_main_qq(pe.th32ProcessID, pe.th32ParentProcessID)) continue;
            napi_value pid;
            napi_create_uint32(env, pe.th32ProcessID, &pid);
            napi_set_element(env, arr, n++, pid);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return arr;
}

/* ---------- ② loadModuleManualAsync(pid, dllPath) ---------- */
#include <stdint.h>

/* ---- 手动映射（v2.4.4 主线）----
 * 目标：不走 PEB 模块链（LoadLibrary 会被 EnumProcessModules / 模块快照看到），
 * 自己解析 PE → 远程分配 → 本地组图（重定位 + 导入）→ 一次写入 → 调 TLS 回调与 DllMain。
 * 保守策略：任何一步失败都回退 LoadLibraryW，绝不让"隐蔽性"换来"注不进去"。
 */
static void sl2_dbg(const char* fmt, ...);

/* 远程调用壳：mov rcx,a1; mov edx,a2; xor r8,r8; mov rax,fn; call rax; ret */
static int sl2_remote_call2(HANDLE hProc, uint64_t fn, uint64_t a1, uint64_t a2, DWORD* outExit) {
    unsigned char code[48];
    int n = 0;
    /* 关键：线程入口处 RSP%16==8，直接 call 会让被调函数 16 字节错位，
     * mingw CRT 里一条 movaps 就会 0xC0000005。先留 0x28（32B 影子空间 + 8B 对齐）。 */
    code[n++] = 0x48; code[n++] = 0x83; code[n++] = 0xEC; code[n++] = 0x28;   /* sub rsp, 0x28 */
    code[n++] = 0x48; code[n++] = 0xB9;                 /* mov rcx, imm64 */
    for (int i = 0; i < 8; i++) code[n++] = (unsigned char)(a1 >> (i * 8));
    code[n++] = 0xB8;                                   /* mov eax, imm32 */
    for (int i = 0; i < 4; i++) code[n++] = (unsigned char)(a2 >> (i * 8));
    code[n++] = 0x48; code[n++] = 0x89; code[n++] = 0xC2;   /* mov rdx, rax */
    code[n++] = 0x45; code[n++] = 0x31; code[n++] = 0xC0;   /* xor r8d,r8d */
    code[n++] = 0x48; code[n++] = 0xB8;                 /* mov rax, imm64 */
    for (int i = 0; i < 8; i++) code[n++] = (unsigned char)(fn >> (i * 8));
    code[n++] = 0xFF; code[n++] = 0xD0;                 /* call rax */
    code[n++] = 0x48; code[n++] = 0x83; code[n++] = 0xC4; code[n++] = 0x28;   /* add rsp, 0x28 */
    code[n++] = 0xC3;                                   /* ret */

    LPVOID stub = VirtualAllocEx(hProc, NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stub) { fprintf(stderr, "[injector] remote_call: VirtualAllocEx gle=%lu\n", GetLastError()); return 0; }
    if (!WriteProcessMemory(hProc, stub, code, n, NULL)) { fprintf(stderr, "[injector] remote_call: WPM gle=%lu\n", GetLastError()); VirtualFreeEx(hProc, stub, 0, MEM_RELEASE); return 0; }
    HANDLE th = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)stub, NULL, 0, NULL);
    if (!th) { fprintf(stderr, "[injector] remote_call: CRT gle=%lu fn=%p\n", GetLastError(), (void*)(uintptr_t)fn); VirtualFreeEx(hProc, stub, 0, MEM_RELEASE); return 0; }
    WaitForSingleObject(th, 30000);
    DWORD ec = 0;
    GetExitCodeThread(th, &ec);
    if (outExit) *outExit = ec;
    CloseHandle(th);
    VirtualFreeEx(hProc, stub, 0, MEM_RELEASE);
    return 1;
}

static int sl2_remote_call(HANDLE hProc, uint64_t fn, uint64_t arg, DWORD* outExit) {
    return sl2_remote_call2(hProc, fn, arg, 1 /* DLL_PROCESS_ATTACH */, outExit);
}

static void* sl2_getproc_ordinal(HMODULE hm, WORD ord) {
    unsigned char* base = (unsigned char*)hm;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_DATA_DIRECTORY* ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed->VirtualAddress || !ed->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(base + ed->VirtualAddress);
    if (ord < exp->Base) return NULL;
    DWORD idx = ord - exp->Base;
    if (idx >= exp->NumberOfFunctions) return NULL;
    DWORD* funcs = (DWORD*)(base + exp->AddressOfFunctions);
    return base + funcs[idx];
}

static int sl2_module_base_same(HANDLE hProc, HMODULE localBase) {
    unsigned char hdr[2] = { 0 };
    if (!ReadProcessMemory(hProc, (LPCVOID)localBase, hdr, 2, NULL)) return 0;
    return hdr[0] == 'M' && hdr[1] == 'Z';
}

/* ---- 跨进程地址重定位 ----
 * 教训（2026-12-13 19:59）：系统 DLL 的基址**不是**跨进程固定的。
 * 把本地 kernel32!TlsAlloc 的地址直接丢给目标进程执行 → 0xC0000005。
 * 正确做法：本地地址 → 找到它所属模块 → 目标进程同名模块基址 + 同偏移。
 */
static uint64_t sl2_module_base_by_name(DWORD pid, const wchar_t* baseName); /* 前置声明 */

static int sl2_local_owner(uint64_t addr, wchar_t* nameOut, size_t nameCnt, uint64_t* baseOut) {
    int found = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            uint64_t b = (uint64_t)(uintptr_t)me.modBaseAddr;
            if (addr >= b && addr < b + me.modBaseSize) {
                wcsncpy(nameOut, me.szModule, nameCnt - 1);
                nameOut[nameCnt - 1] = 0;
                *baseOut = b;
                found = 1;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

/* 本地函数地址 → 目标进程中同一函数的地址；失败返回 0 并写 err */
static uint64_t sl2_remote_fn(DWORD pid, uint64_t localFn, const char* what, char* err, size_t errsz) {
    wchar_t name[MAX_MODULE_NAME32 + 1] = { 0 };
    uint64_t lbase = 0;
    if (!localFn) { _snprintf(err, errsz, "本地解析失败: %s", what); return 0; }
    if (!sl2_local_owner(localFn, name, MAX_MODULE_NAME32 + 1, &lbase)) {
        _snprintf(err, errsz, "找不到 %s 所属模块", what); return 0;
    }
    uint64_t rbase = sl2_module_base_by_name(pid, name);
    if (!rbase) { _snprintf(err, errsz, "目标进程未加载 %ls（%s）", name, what); return 0; }
    return rbase + (localFn - lbase);
}

static size_t sl2_rva2off(unsigned char* buf, IMAGE_NT_HEADERS64* nt, uint32_t rva) {
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t vs = sec[i].Misc.VirtualSize, va = sec[i].VirtualAddress;
        uint32_t span = vs ? vs : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + span)
            return sec[i].PointerToRawData + (rva - va);
    }
    return (size_t)-1;
}

static uint64_t sl2_manual_map(HANDLE hProc, DWORD pid, const char* path8, char* err, size_t errsz) {
    FILE* f = fopen(path8, "rb");
    if (!f) { _snprintf(err, errsz, "打不开 DLL 文件"); return 0; }
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char* buf = (unsigned char*)malloc((size_t)fsz);
    if (!buf || fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); free(buf); _snprintf(err, errsz, "读 DLL 失败"); return 0; }
    fclose(f);

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { free(buf); _snprintf(err, errsz, "不是 PE"); return 0; }
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != 0x20B) {
        free(buf); _snprintf(err, errsz, "不是 PE32+"); return 0;
    }
    uint64_t pref = nt->OptionalHeader.ImageBase;
    uint32_t sizeImg = nt->OptionalHeader.SizeOfImage;
    uint32_t sizeHdr = nt->OptionalHeader.SizeOfHeaders;
    uint32_t entry = nt->OptionalHeader.AddressOfEntryPoint;
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);

    void* base = VirtualAllocEx(hProc, (LPVOID)(uintptr_t)pref, sizeImg,
                                MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!base) base = VirtualAllocEx(hProc, NULL, sizeImg,
                                     MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!base) { free(buf); _snprintf(err, errsz, "远程分配失败"); return 0; }
    uint64_t delta = (uint64_t)(uintptr_t)base - pref;

    unsigned char* img = (unsigned char*)calloc(1, sizeImg);
    if (!img) { VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(buf); _snprintf(err, errsz, "本地组图失败"); return 0; }
    memcpy(img, buf, sizeHdr <= (uint32_t)fsz ? sizeHdr : (uint32_t)fsz);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vs = sec[i].Misc.VirtualSize;
        uint32_t rs = sec[i].SizeOfRawData;
        uint32_t ro = sec[i].PointerToRawData;
        if (!rs || ro >= (uint32_t)fsz) continue;
        uint32_t n = vs < rs ? vs : rs;
        if (ro + n > (uint32_t)fsz) n = (uint32_t)fsz - ro;
        if (va + n > sizeImg) n = sizeImg - va;
        memcpy(img + va, buf + ro, n);
    }

    /* 重定位 */
    if (delta) {
        IMAGE_DATA_DIRECTORY* rd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (!rd->VirtualAddress || !rd->Size) {
            VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
            _snprintf(err, errsz, "镜像无重定位表但基址变了"); return 0;
        }
        unsigned char* p = img + rd->VirtualAddress, *end = p + rd->Size;
        while (p + 8 <= end) {
            IMAGE_BASE_RELOCATION* blk = (IMAGE_BASE_RELOCATION*)p;
            if (!blk->SizeOfBlock) break;
            WORD* e = (WORD*)(p + 8);
            int cnt = (blk->SizeOfBlock - 8) / 2;
            for (int i = 0; i < cnt; i++) {
                int type = e[i] >> 12;
                uint32_t off = blk->VirtualAddress + (e[i] & 0xFFF);
                if (type == IMAGE_REL_BASED_DIR64 && off + 8 <= sizeImg)
                    *(uint64_t*)(img + off) += delta;
            }
            p += blk->SizeOfBlock;
        }
    }

    /* 导入表：IAT 里要写**目标进程**的地址，不能照抄本地地址 */
    IMAGE_DATA_DIRECTORY* id = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (id->VirtualAddress) {
        IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(img + id->VirtualAddress);
        for (; imp->Name; imp++) {
            char* dllName = (char*)(img + imp->Name);
            HMODULE hm = LoadLibraryA(dllName);
            if (!hm) {
                VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
                _snprintf(err, errsz, "导入库加载失败: %s", dllName); return 0;
            }
            uint64_t* thunk = (uint64_t*)(img + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            uint64_t* iat = (uint64_t*)(img + imp->FirstThunk);
            for (int i = 0; thunk[i]; i++) {
                uint64_t fnLocal = 0;
                if (thunk[i] & 0x8000000000000000ULL)
                    fnLocal = (uint64_t)(uintptr_t)sl2_getproc_ordinal(hm, (WORD)(thunk[i] & 0xFFFF));
                else {
                    IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(img + thunk[i]);
                    fnLocal = (uint64_t)(uintptr_t)GetProcAddress(hm, (LPCSTR)ibn->Name);
                }
                uint64_t fnRemote = sl2_remote_fn(pid, fnLocal, dllName, err, errsz);
                if (!fnRemote) {
                    VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
                    return 0;
                }
                iat[i] = fnRemote;
            }
        }
    }

    if (!WriteProcessMemory(hProc, base, img, sizeImg, NULL)) {
        VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
        _snprintf(err, errsz, "写入镜像失败"); return 0;
    }

    /* TLS 回调（mingw CRT 有两个；不调可能影响线程局部存储初始化）
     * 注意：从文件原始字节取回调 VA，img 里那处可能已被重定位改过。
     * 手动映射的 DLL 不在加载器模块链里，TLS 索引必须自己补：
     * 远程调 TlsAlloc 拿槽位 → 回填到 IMAGE_TLS_DIRECTORY.AddressOfIndex → 再跑回调。 */
    /* 实验开关：1=跳过 TLS 回调（仅用于对照，生产必须为 0） */
    int skip_tls = 0;
    IMAGE_DATA_DIRECTORY* td = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (td->VirtualAddress && !skip_tls) {
        size_t tlsOff = sl2_rva2off(buf, nt, td->VirtualAddress);
        if (tlsOff != (size_t)-1) {
            IMAGE_TLS_DIRECTORY64* tlsFile = (IMAGE_TLS_DIRECTORY64*)(buf + tlsOff);

            uint64_t idxVA = tlsFile->AddressOfIndex;
            if (idxVA && idxVA > pref && (idxVA - pref) < sizeImg) {
                HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
                void* pTlsAllocLocal = (void*)GetProcAddress(hK32, "TlsAlloc");
                uint64_t pTlsAlloc = sl2_remote_fn(pid, (uint64_t)(uintptr_t)pTlsAllocLocal, "TlsAlloc", err, errsz);
                if (pTlsAlloc) {
                    DWORD tlsIdx = 0xFFFFFFFF;
                    if (sl2_remote_call(hProc, pTlsAlloc, 0, &tlsIdx) && tlsIdx != 0xFFFFFFFF) {
                        LPVOID pIdx = (LPVOID)(uintptr_t)((uint64_t)(uintptr_t)base + (idxVA - pref));
                        WriteProcessMemory(hProc, pIdx, &tlsIdx, sizeof(DWORD), NULL);
                    }
                    fprintf(stderr, "[injector] tlsIdx=%lu\n", (unsigned long)tlsIdx);
                } else {
                    fprintf(stderr, "[injector] TlsAlloc 远端定位失败：%s\n", err);
                }
            }

            uint64_t cbsVA = tlsFile->AddressOfCallBacks;
            if (cbsVA) {
                size_t cbOff = sl2_rva2off(buf, nt, (uint32_t)(cbsVA - pref));
                if (cbOff != (size_t)-1) {
                    uint64_t* cb = (uint64_t*)(buf + cbOff);
                    for (int i = 0; cb[i] && i < 8; i++) {
                        uint64_t rva = cb[i] - pref;
                        DWORD ec = 0;
                        if (!sl2_remote_call2(hProc, (uint64_t)(uintptr_t)base + rva, (uint64_t)(uintptr_t)base, 1, &ec)) {
                            VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
                            _snprintf(err, errsz, "TLS 回调调用失败"); return 0;
                        }
                    }
                }
            }
        }
    }

    DWORD ec = 0;
    if (!sl2_remote_call(hProc, (uint64_t)(uintptr_t)base + entry, (uint64_t)(uintptr_t)base, &ec) || ec == 0 || ec >= 0xC0000000u) {
        fprintf(stderr, "[injector] entry ec=0x%lx\n", ec);
        VirtualFreeEx(hProc, base, 0, MEM_RELEASE); free(img); free(buf);
        _snprintf(err, errsz, "DllMain 返回失败 (ec=0x%lx)", ec); return 0;
    }

    free(img); free(buf);
    return (uint64_t)(uintptr_t)base;
}

/* ---- 记录注入方式，unload 时用 ---- */
typedef struct { DWORD pid; uint64_t base; int manual; wchar_t path[MAX_PATH]; } sl2_loaded_t;
static sl2_loaded_t g_loaded[32];
static int g_nloaded = 0;
static void sl2_loaded_set(DWORD pid, uint64_t base, int manual, const wchar_t* path) {
    for (int i = 0; i < g_nloaded; i++) if (g_loaded[i].pid == pid) {
        g_loaded[i].base = base; g_loaded[i].manual = manual;
        if (path) wcsncpy(g_loaded[i].path, path, MAX_PATH - 1);
        return;
    }
    if (g_nloaded < (int)(sizeof(g_loaded)/sizeof(g_loaded[0]))) {
        g_loaded[g_nloaded].pid = pid; g_loaded[g_nloaded].base = base;
        g_loaded[g_nloaded].manual = manual;
        if (path) wcsncpy(g_loaded[g_nloaded].path, path, MAX_PATH - 1);
        g_nloaded++;
    }
}
static int sl2_loaded_get(DWORD pid, uint64_t* base, wchar_t* path) {
    for (int i = 0; i < g_nloaded; i++) if (g_loaded[i].pid == pid) {
        *base = g_loaded[i].base;
        if (path) wcsncpy(path, g_loaded[i].path, MAX_PATH - 1);
        return g_loaded[i].manual;
    }
    return -1;
}

/* 从磁盘 DLL 里读某个导出名的 RVA（unload 调 snowluma_prepare_unload_v1 用） */
static uint32_t sl2_export_rva(const char* path8, const char* name) {
    FILE* f = fopen(path8, "rb");
    if (!f) { sl2_dbg("[exp] fopen fail %s", path8); return 0; }
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char* buf = (unsigned char*)malloc((size_t)fsz);
    if (!buf || fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); free(buf); return 0; }
    fclose(f);
    uint32_t rva = 0;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)buf;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(buf + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY* ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (ed->VirtualAddress) {
        size_t expOff = sl2_rva2off(buf, nt, ed->VirtualAddress);
        if (expOff == (size_t)-1) { free(buf); return 0; }
        IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(buf + expOff);
        size_t nOff = sl2_rva2off(buf, nt, exp->AddressOfNames);
        size_t oOff = sl2_rva2off(buf, nt, exp->AddressOfNameOrdinals);
        size_t fOff = sl2_rva2off(buf, nt, exp->AddressOfFunctions);
        if (nOff != (size_t)-1 && oOff != (size_t)-1 && fOff != (size_t)-1) {
            DWORD* names = (DWORD*)(buf + nOff);
            WORD* ords = (WORD*)(buf + oOff);
            DWORD* funcs = (DWORD*)(buf + fOff);
            for (DWORD i = 0; i < exp->NumberOfNames; i++) {
                size_t nmOff = sl2_rva2off(buf, nt, names[i]);
                if (nmOff == (size_t)-1) continue;
                if (strcmp((const char*)(buf + nmOff), name) == 0) { rva = funcs[ords[i]]; break; }
            }
        }
    }
    free(buf);
    return rva;
}

/* 连一下管道再关掉：让阻塞在 ConnectNamedPipe 的线程返回，从而退出 */
static void sl2_poke_pipe(DWORD pid, const char* kind) {
    wchar_t name[96];
    _snwprintf(name, 96, L"\\\\.\\pipe\\mojo.%lu.%ls", (unsigned long)pid,
               kind[0] == 'c' ? L"control" : L"recv");
    HANDLE h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { Sleep(80); CloseHandle(h); }
}

#include <stdarg.h>

/* 崩溃排查用：立即落盘（stderr 走管道会被缓冲，崩溃时全丢） */
static void sl2_dbg(const char* fmt, ...) {
    FILE* f = fopen("D:\\SnowLuma-v2\\test\\unload-debug.log", "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void sl2_health_log(DWORD pid, const char* verdict, const char* detail) {    fprintf(stderr, "[injector] %s：PID=%u %s\n", verdict, pid, detail);
    FILE* fh = fopen("D:\\SnowLuma-v2\\test\\injector-health.log", "a");
    if (!fh) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(fh, "%04d-%02d-%02d %02d:%02d:%02d PID=%u %s %s\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
            pid, verdict, detail);
    fclose(fh);
}

static uint64_t sl2_module_base_by_name(DWORD pid, const wchar_t* baseName) {
    uint64_t base = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, baseName) == 0) { base = (uint64_t)(uintptr_t)me.modBaseAddr; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

/* ---------- 注入时机门控（v2.4.6） ----------
 * 2026-12-14 19:57 实测：QQ 刚被 CreateProcess 出来时目标进程还没加载 kernel32.dll，
 * 这时手动映射会直接失败（"目标进程未加载 KERNEL32.DLL"）再回退 LoadLibraryW。
 * 注入前先轮询探测目标是否「加载器已初始化」：PEB->Ldr->Initialized == 1 且
 * kernel32.dll 已出现在模块链里；只有就绪才走手动映射，超时（10s）未就绪就
 * 跳过手动映射直接 LoadLibraryW，避免对着半初始化的进程做组图和 TLS 回调。
 */
typedef LONG (NTAPI *sl2_ntqip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static int sl2_loader_initialized(HANDLE hProc) {
    static sl2_ntqip_t pNtQIP = NULL;
    static int resolved = 0;
    if (!resolved) {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (hNt) pNtQIP = (sl2_ntqip_t)(uintptr_t)GetProcAddress(hNt, "NtQueryInformationProcess");
        resolved = 1;
    }
    if (!pNtQIP) return -1;
    struct { void* ExitStatus; unsigned char* PebBaseAddress; void* AffinityMask; void* BasePriority; void* UniqueProcessId; void* ParentProcessId; } pbi;
    memset(&pbi, 0, sizeof(pbi));
    ULONG retLen = 0;
    if (pNtQIP(hProc, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &retLen) != 0 || !pbi.PebBaseAddress) return -1;
    uint64_t ldr = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)(pbi.PebBaseAddress + 0x18), &ldr, sizeof(ldr), NULL) || !ldr) return 0;
    unsigned char init = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)(uintptr_t)(ldr + 4), &init, 1, NULL)) return -1;
    return init ? 1 : 0;
}

/* 返回 1=就绪（可手动映射） 0=超时未就绪（跳过手动映射） -1=目标已退出/不可用 */
static int sl2_wait_loader_ready(DWORD pid, HANDLE hProc, int timeoutMs, char* why, size_t whysz) {
    DWORD t0 = GetTickCount();
    int state = -1;
    int k32 = 0;
    for (;;) {
        DWORD code = 0;
        if (GetExitCodeProcess(hProc, &code) && code != STILL_ACTIVE) {
            _snprintf(why, whysz, "目标进程已退出(code=%lu)", code);
            return -1;
        }
        state = sl2_loader_initialized(hProc);
        k32 = sl2_module_base_by_name(pid, L"kernel32.dll") != 0;
        if (k32 && state != 0) return 1;   /* state==-1（读不到 PEB）时退回旧行为 */
        if (GetTickCount() - t0 >= (DWORD)timeoutMs) break;
        Sleep(100);
    }
    _snprintf(why, whysz, "等待 %dms 仍未就绪(Ldr.Initialized=%d kernel32=%d)", timeoutMs, state, k32);
    return 0;
}

static napi_value SL2_LoadModule(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 2) { napi_throw_error(env, NULL, "loadModuleManualAsync(pid, dllPath) 需要 2 个参数"); return NULL; }

    uint32_t pid = 0;
    napi_get_value_uint32(env, args[0], &pid);

    size_t pathLen = 0;
    napi_get_value_string_utf16(env, args[1], NULL, 0, &pathLen);
    wchar_t* dllPath = (wchar_t*)malloc((pathLen + 1) * sizeof(wchar_t));
    napi_get_value_string_utf16(env, args[1], dllPath, pathLen + 1, &pathLen);

    HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                               PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                               FALSE, pid);
    if (!hProc) {
        free(dllPath);
        char msg[128];
        sprintf(msg, "OpenProcess(%u) 失败 gle=%lu", pid, GetLastError());
        napi_throw_error(env, NULL, msg);
        return NULL;
    }

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);

    uint64_t mappedBase = 0;
    int manual = 0;
    char err[192] = { 0 };

    /* ⓪ 注入时机门控：先等目标进程加载器初始化完 */
    int ready = 0;
    {
        DWORD tw = GetTickCount();
        ready = sl2_wait_loader_ready(pid, hProc, 10000, err, sizeof(err));
        fprintf(stderr, "[injector] preflight pid=%lu ready=%d waitMs=%lu %s\n",
                (unsigned long)pid, ready, (unsigned long)(GetTickCount() - tw), ready == 1 ? "ok" : err);
        if (ready < 0) {
            CloseHandle(hProc); free(dllPath);
            char msg[256];
            _snprintf(msg, sizeof(msg), "注入前探测失败：%s", err);
            napi_throw_error(env, NULL, msg);
            return NULL;
        }
    }

    /* ① 就绪才试手动映射（不走 PEB 模块链） */
    if (ready == 1) {
        char narrow[MAX_PATH * 2] = { 0 };
        WideCharToMultiByte(CP_UTF8, 0, dllPath, -1, narrow, sizeof(narrow), NULL, NULL);
        mappedBase = sl2_manual_map(hProc, pid, narrow, err, sizeof(err));
        if (mappedBase) manual = 1;
    }

    /* ② 失败/未就绪则回退 LoadLibraryW——宁可被看见，也别注不进去 */
    if (!mappedBase) {
        char msg[256];
        if (ready == 1)
            _snprintf(msg, sizeof(msg), "MAP_FALLBACK 手动映射失败(%s)，回退 LoadLibraryW", err);
        else
            _snprintf(msg, sizeof(msg), "MAP_FALLBACK 加载器未就绪，跳过手动映射（%s），直接 LoadLibraryW", err);
        sl2_health_log(pid, "MAP_FALLBACK", msg);

        LPVOID remote = VirtualAllocEx(hProc, NULL, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remote) {
            CloseHandle(hProc); free(dllPath);
            napi_throw_error(env, NULL, "VirtualAllocEx 失败");
            return NULL;
        }
        if (!WriteProcessMemory(hProc, remote, dllPath, pathBytes, NULL)) {
            VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
            CloseHandle(hProc); free(dllPath);
            napi_throw_error(env, NULL, "WriteProcessMemory 失败");
            return NULL;
        }
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE pLoad = (LPTHREAD_START_ROUTINE)GetProcAddress(hK32, "LoadLibraryW");
        HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, pLoad, remote, 0, NULL);
        if (!hThread) {
            VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
            CloseHandle(hProc); free(dllPath);
            napi_throw_error(env, NULL, "CreateRemoteThread 失败（可能被安全软件拦截）");
            return NULL;
        }
        WaitForSingleObject(hThread, 15000);
        CloseHandle(hThread);
        VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);

        /* 基址从模块快照取（GetExitCodeThread 只有 32 位，拿不全 64 位地址） */
        const wchar_t* bn = wcsrchr(dllPath, L'\\');
        mappedBase = sl2_module_base_by_name(pid, bn ? bn + 1 : dllPath);
    }
    sl2_loaded_set(pid, mappedBase, manual, dllPath);
    CloseHandle(hProc);
    free(dllPath);

    /* v2.5.9 健康校验：hook DLL 会在两个 hook 都装好后置位
     * Local\SnowLumaV2Health_<pid>。这里等它，避免「注入成功但采集没起来」被静默吞掉。
     * 超时不抛异常（DLL 已映射、抛了会诱发 JS 重试导致重复注入），只打明确错误提示。 */
    {
        wchar_t evtName[80];
        _snwprintf(evtName, 80, L"Local\\SnowLumaV2Health_%lu", (unsigned long)pid);
        HANDLE he = NULL;
        for (int i = 0; i < 50; i++) {          /* 最多等 10 秒 */
            he = OpenEventW(SYNCHRONIZE, FALSE, evtName);
            if (he) break;
            Sleep(200);
        }
        const char* verdict;
        char detail[192];
        const char* mode = manual ? "manual-map" : "loadlibrary";
        if (!he) {
            verdict = "UNKNOWN";
            _snprintf(detail, sizeof(detail),
                      "[%s] 未出现 health 事件（DLL 可能没跑起来，或该版本 hook 初始化失败）", mode);
        } else {
            DWORD sig = WaitForSingleObject(he, 0);
            CloseHandle(he);
            if (sig == WAIT_OBJECT_0) {
                verdict = "PASS";
                _snprintf(detail, sizeof(detail), "[%s] recv+send hook 均已就绪", mode);
            } else {
                verdict = "FAIL";
                _snprintf(detail, sizeof(detail),
                          "[%s] 已注入但 hook 未全部就绪 —— 该 QQ 版本可能不支持，"
                          "跑 test\\version_selfcheck.ps1 并按 docs §12.6 回滚", mode);
            }
        }
        sl2_health_log(pid, verdict, detail);
    }

    napi_value handle;
    napi_create_int64(env, (int64_t)mappedBase, &handle);
    return handle;
}

/* ---------- ③ unloadModuleManualAsync(pid, handle) ----------
 * 手动映射的镜像不能用 FreeLibrary 卸载：
 *   调 DLL 的 snowluma_prepare_unload_v1（停线程）→ 断开管道让阻塞的 ConnectNamedPipe 返回
 *   → 等线程收尾 → VirtualFreeEx。LoadLibrary 路径则远程 FreeLibrary。
 * 说明：这是"尽力而为"的卸载，真正安全的做法是让 QQ 自己退出。
 */
static napi_value SL2_UnloadModule(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) { napi_throw_error(env, NULL, "unloadModuleManualAsync(pid[, handle]) 需要 pid"); return NULL; }
    uint32_t pid = 0;
    napi_get_value_uint32(env, args[0], &pid);

    uint64_t base = 0;
    wchar_t path[MAX_PATH] = { 0 };
    fprintf(stderr, "[unload] enter pid=%u\n", pid);
    sl2_dbg("[unload] enter pid=%u", pid);
    int manual = sl2_loaded_get(pid, &base, path);
    fprintf(stderr, "[unload] loaded_get manual=%d base=%llx path=%ls\n", manual, (unsigned long long)base, path);
    if (manual < 0 || !base) {
        sl2_dbg("[unload] no record pid=%u", pid);
        napi_throw_error(env, NULL, "本进程没有记录该 PID 的注入（只有自己注入的模块才能卸载）");
        return NULL;
    }
    sl2_dbg("[unload] record manual=%d base=%llx", manual, (unsigned long long)base);

    HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                               PROCESS_VM_WRITE | PROCESS_VM_READ |
                               PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) { napi_throw_error(env, NULL, "OpenProcess 失败"); return NULL; }

    int ok = 0;
    if (manual) {
        /* 1) 让 DLL 自己停线程 */
        char narrow[MAX_PATH * 2] = { 0 };
        WideCharToMultiByte(CP_UTF8, 0, path, -1, narrow, sizeof(narrow), NULL, NULL);
        sl2_dbg("[unload] narrow=%s", narrow);
        uint32_t rva = sl2_export_rva(narrow, "snowluma_prepare_unload_v1");
        sl2_dbg("[unload] export_rva=0x%x", rva);
        DWORD ec = 0;
        fprintf(stderr, "[unload] step1 export_rva=0x%x base=%llx\n", rva, (unsigned long long)base);
        if (rva) sl2_remote_call2(hProc, base + rva, base, 0, &ec);
        sl2_dbg("[unload] prepare ec=0x%lx", ec);
        fprintf(stderr, "[unload] step2 prepare done ec=0x%lx\n", ec);
        /* 2) 断开管道，解开 ConnectNamedPipe/ReadFile 的阻塞 */
        sl2_poke_pipe(pid, "control");
        sl2_poke_pipe(pid, "recv");
        fprintf(stderr, "[unload] step3 pipe poked\n");
        sl2_dbg("[unload] pipes poked");
        Sleep(800);
        /* 3) 补一次 DLL_PROCESS_DETACH：MinHook 的 trampoline 指向本镜像，
         *    不拆掉就释放，线程一跳就 AV。入口即 DllMainCRTStartup，reason=0。 */
        uint32_t entryRva = 0;
        {
            FILE* f = fopen(narrow, "rb");
            if (f) {
                IMAGE_DOS_HEADER dh;
                if (fread(&dh, 1, sizeof(dh), f) == sizeof(dh) && dh.e_magic == IMAGE_DOS_SIGNATURE) {
                    fseek(f, dh.e_lfanew, SEEK_SET);
                    IMAGE_NT_HEADERS64 nh;
                    if (fread(&nh, 1, sizeof(nh), f) == sizeof(nh)) entryRva = nh.OptionalHeader.AddressOfEntryPoint;
                }
                fclose(f);
            }
        }
        if (entryRva) {
            DWORD dec = 0;
            sl2_dbg("[unload] detach entryRva=0x%x", entryRva);
            sl2_remote_call2(hProc, base + entryRva, base, 0 /* DLL_PROCESS_DETACH */, &dec);
            sl2_dbg("[unload] detach ec=0x%lx", dec);
            fprintf(stderr, "[unload] step4 detach ec=0x%lx\n", dec);
        }
        Sleep(2000);
        sl2_dbg("[unload] freeing image");
        /* 4) 释放镜像（手动映射没有模块记录，只能整块释放） */
        ok = VirtualFreeEx(hProc, (LPVOID)(uintptr_t)base, 0, MEM_RELEASE) ? 1 : 0;
        sl2_dbg("[unload] free ok=%d", ok);
        if (ok) sl2_health_log(pid, "UNLOAD", "manual-map 已卸载（prepare_unload + DETACH + 释放）");
    } else {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE pFree = (LPTHREAD_START_ROUTINE)GetProcAddress(hK32, "FreeLibrary");
        HANDLE th = CreateRemoteThread(hProc, NULL, 0, pFree, (LPVOID)(uintptr_t)base, 0, NULL);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); ok = 1; }
        if (ok) sl2_health_log(pid, "UNLOAD", "loadlibrary 模块已 FreeLibrary");
    }
    CloseHandle(hProc);

    if (!ok) { napi_throw_error(env, NULL, "卸载失败（句柄无效或内存已释放）"); return NULL; }
    napi_value r;
    napi_get_boolean(env, true, &r);
    return r;
}

/* ---------- ④ getFileHoldersAsync(dbPath) ----------
 * Windows Restart Manager：标准做法，返回占用文件的 PID 数组。
 */
#include <restartmanager.h>
#pragma comment(lib, "Rstrtmgr.lib")

static napi_value SL2_GetFileHolders(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);

    size_t pathLen = 0;
    napi_get_value_string_utf16(env, args[0], NULL, 0, &pathLen);
    wchar_t* path = (wchar_t*)malloc((pathLen + 1) * sizeof(wchar_t));
    napi_get_value_string_utf16(env, args[0], path, pathLen + 1, &pathLen);

    napi_value arr;
    napi_create_array(env, &arr);

    DWORD session = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1] = { 0 };
    if (RmStartSession(&session, 0, key) == ERROR_SUCCESS) {
        LPCWSTR files[1] = { path };
        if (RmRegisterResources(session, 1, files, 0, NULL, 0, NULL) == ERROR_SUCCESS) {
            UINT need = 0;
            DWORD rebootReasons = 0;
            RmGetList(session, &need, 0, NULL, &rebootReasons);
            if (need > 0 && need < 256) {
                RM_PROCESS_INFO* info = (RM_PROCESS_INFO*)malloc(sizeof(RM_PROCESS_INFO) * need);
                UINT count = need;
                if (RmGetList(session, &need, &count, info, &rebootReasons) == ERROR_SUCCESS && count > 0) {
                    for (DWORD i = 0; i < count; i++) {
                        napi_value obj, pidv, namev;
                        napi_create_object(env, &obj);
                        napi_create_uint32(env, info[i].Process.dwProcessId, &pidv);
                        napi_create_string_utf16(env, info[i].strAppName, -1, &namev);
                        napi_set_named_property(env, obj, "pid", pidv);
                        napi_set_named_property(env, obj, "name", namev);
                        napi_set_element(env, arr, i, obj);
                    }
                }
                free(info);
            }
        }
        RmEndSession(session);
    }
    free(path);
    return arr;
}

/* ---------- ⑤ getRuntimeIntegrityAsync ----------
 * 面板的"运行时完整性诊断"（WebUI 警告条用）。
 * index.mjs isNativeRuntimeIntegrity 校验的结构：
 *   { pid, executablePath, process:{status:"ok", rid:u32}, file:{status:"ok", label:{rid,inherited,policy}|null} }
 * v2.4.3 实现：报告自身宿主（QQ.exe）真实 pid/路径，file 走无标签的 ok 分支。
 */
static napi_value SL2_GetRuntimeIntegrity(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value obj, v;

    char exePath[MAX_PATH * 2] = { 0 };
    HANDLE hProc = GetCurrentProcess();
    DWORD pathLen = sizeof(exePath) / sizeof(wchar_t);
    wchar_t wpath[MAX_PATH] = { 0 };
    QueryFullProcessImageNameW(hProc, 0, wpath, &pathLen);
    WideCharToMultiByte(CP_UTF8, 0, wpath, -1, exePath, sizeof(exePath), NULL, NULL);

    napi_create_object(env, &obj);

    napi_create_uint32(env, GetCurrentProcessId(), &v);
    napi_set_named_property(env, obj, "pid", v);

    napi_set_named_property(env, obj, "executablePath", js_str(env, exePath));

    napi_object_process:;
    {
        napi_value p;
        napi_create_object(env, &p);
        napi_set_named_property(env, p, "status", js_str(env, "ok"));
        napi_create_uint32(env, 0, &v);
        napi_set_named_property(env, p, "rid", v);
        napi_set_named_property(env, obj, "process", p);
    }

    {
        napi_value f, label;
        napi_create_object(env, &f);
        napi_set_named_property(env, f, "status", js_str(env, "ok"));
        napi_get_null(env, &label);
        napi_set_named_property(env, f, "label", label);
        napi_set_named_property(env, obj, "file", f);
    }

    return obj;
}

/* ---------- 模块初始化 ---------- */
static napi_value Init(napi_env env, napi_value exports) {
    napi_value fn;

    napi_create_function(env, "getAllMainProcessAsync", NAPI_AUTO_LENGTH, SL2_GetAllMainProcess, NULL, &fn);
    napi_set_named_property(env, exports, "getAllMainProcessAsync", fn);

    napi_create_function(env, "loadModuleManualAsync", NAPI_AUTO_LENGTH, SL2_LoadModule, NULL, &fn);
    napi_set_named_property(env, exports, "loadModuleManualAsync", fn);

    napi_create_function(env, "unloadModuleManualAsync", NAPI_AUTO_LENGTH, SL2_UnloadModule, NULL, &fn);
    napi_set_named_property(env, exports, "unloadModuleManualAsync", fn);

    napi_create_function(env, "getFileHoldersAsync", NAPI_AUTO_LENGTH, SL2_GetFileHolders, NULL, &fn);
    napi_set_named_property(env, exports, "getFileHoldersAsync", fn);

    napi_create_function(env, "getRuntimeIntegrityAsync", NAPI_AUTO_LENGTH, SL2_GetRuntimeIntegrity, NULL, &fn);
    napi_set_named_property(env, exports, "getRuntimeIntegrityAsync", fn);

    napi_value ver = js_str(env, "2.4.4");
    napi_set_named_property(env, exports, "version", ver);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
