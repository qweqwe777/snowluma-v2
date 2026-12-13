# SnowLuma v2 说明（v2.4.4）

> 面向：要在本机继续维护/迁移这套采集桥的人（包括三个月后的自己）。
> 讲清楚「它是什么、怎么跑起来、协议长什么样、坏了怎么修、换 QQ 版本怎么办」。
> 验证数据与结论详见 `docs/v2-verify-result-2026-12-13.md`；本文件偏「使用与维护手册」。

---

## 0. 一句话定位

SnowLuma v2 是一个**替换闭源 SnowLuma 2.4.2 的自建采集桥**：把注入器（`.node`）注入 QQ 主进程，在进程内挂一个 hook DLL，用两条命名管道把「QQ 的 SSO 收发」桥接给外部 Node 程序（`index.mjs`），由后者落库、上报 OneBot。

- 平台：Windows x64，纯 mingw 构建，无 MSVC。
- 已验证版本：QQ `9.9.38-55173`（`D:\233-offload\qq937-full\Files\QQ.exe`）。
- 账号模型：**单账号**（UIN 由 `test\uin.txt` 提供）。
- 定位：自用工具链，不上分发、不做多租户。

**能力边界**

| 能做 | 不能做 / 未做 |
|---|---|
| 注入 QQ 主进程（手动映射，不进 PEB 模块链） | 不处理多开/多账号切换（`uin` 仍读文件） |
| 双向 SSO：JS 发请求走真实 SSO、收包推给 JS | 不做自动降级（v2 初始化失败就停采集，需人工回滚） |
| op6 推流：请求回包、服务器主动推送、发包观测 | 不改 QQ 自身协议，只做旁路 |
| 版本迁移：离线定位 RVA + 运行期对账 | 不保证跨大版本免改（见 §10） |

---

## 1. 总体架构

```
            ┌──────────────────────────────┐
            │  D:\SnowLuma\app\index.mjs   │  Node 采集/落库/OneBot 上报
            │  require('native/*.node')    │
            └───────────┬──────────────────┘
                        │ ① 枚举 QQ 主进程；② 调 loadModuleManualAsync 注入
                        │ ③ 连 \\.\pipe\mojo.<pid>.control / .recv（QPS1 帧）
                        ▼
            ┌──────────────────────────────┐
            │  QQ.exe（主进程，例 pid <pid>）│
            │   └ qq_hook_v2.dll（手动映射） │
            │       ├ control_thread        │  ← 请求/ack/reply
            │       ├ recv_thread           │  → hello/login/op6 推流
            │       ├ obs_push_thread       │  → 发包观测
            │       └ sso_watcher          │  Dr0/VEH 辅助抓 this
            └───────────┬──────────────────┘
                        │ MinHook 挂 wrapper.node 内部函数
                        ▼
              wrapper.node（Electron 原生模块，SSO 收发实现）
```

三条关键约定：

1. **管道名固定**：`\\.\pipe\mojo.<pid>.control` 与 `\\.\pipe\mojo.<pid>.recv`。DLL 里由 `PIPE_PREFIX` 宏控制，生产必须编译为 `mojo`。
2. **协议固定**：QPS1，40 字节小端帧头 + `cmd + msg + body` 载荷（§4）。
3. **就绪信号**：DLL 两个 hook 都装上才置 `Local\SnowLumaV2Health_<pid>`，注入器读它判 PASS。

---

## 2. 目录与文件职责

```
native/
  injector.c                注入器源码（N-API，导出 4 个函数 + version）
  hook_dll/
    qq_hook_v2.c            主线 DLL：管道、QPS1、SSO 收/发 hook、op6 推流、健康校验
    pipe_protocol.h         QPS1 帧结构与常量（唯一协议真源）
    crash_guard.h           崩溃护栏：SEH + crash-guard.log 留痕
    sl2_locate.h            版本无关定位：字符串 → lea xref → .pdata 找函数起点
    sl2_ctx.h               SSO 请求上下文模板
    qq_hook_obs*.c / qq_hook_v2_[a-z].c / sso_hwbp*.c / recv_*.c
                            历史探针与变体源码（研究过程留存，不参与生产构建）
test/
  locate_targets.py         离线定位 recv/send RVA（纯读 wrapper.node，3 秒）
  version_selfcheck.ps1     离线 RVA ↔ 运行期 hook 地址对账 + 读健康日志
  preflight_node.js         .node 预检：version / 导出 / 主进程 / 运行时完整性
  manual_map_smoke.js       手动映射冒烟：注入→管道→unload→进程存活
  local_mapload.c           本进程内映射复现器（排查映射逻辑用）
  sl2_test_dll.c            最小测试 DLL（TLS 探针 + 心跳线程 + 停止导出）
  v5_verify.js / v6_verify.js   历史全链路验证（会抢 recv 管道，生产禁用）
  switch-to-v2.ps1 / rollback-to-official.ps1   切换与回滚脚本
docs/
  交接文档-2026-12-13.md    环境背景、§8 切换、恢复 SOP
  v2-verify-result-2026-12-13.md  验证结果（§12 切换、§13 迁移工具、§14 大版本预案、§15 手动映射）
  SnowLuma-v2-说明.md        本文件
deploy/                     部署辅助脚本
build.cmd                   一键构建（产物：.node + hook DLL）
VERSION                     当前版本号（2.4.4）
```

**构建产物不入库**：`.node` / `.dll` / 日志 / dump / `test\uin.txt` 都由 `.gitignore` 排除。

---

## 3. 怎么跑起来

### 3.1 启动链

生产用守护链启动（不要直接双击 `node.exe`）：

```
start-hidden.vbs  (wscript，设置 CurrentDirectory = D:\SnowLuma\app)
   └─ launch.cmd  (cd 到 app；node index.mjs >> D:\SnowLuma\snowluma.log 2>&1；日志超 5MB 清空)
        └─ node.exe index.mjs
```

启动命令：

```powershell
Start-Process wscript.exe -ArgumentList '"D:\SnowLuma\start-hidden.vbs"'
```

### 3.2 一次完整启动发生了什么

1. `index.mjs` 枚举 `QQ.exe`，按「父进程不是 QQ」判定主进程。
2. 检查该 pid 是否已有 `mojo.<pid>.control` 管道：
   - **有** → `method="reconnect"`，只连管道，**不注入**（QQ 里已有旧 DLL）。
   - **没有** → 调 `loadModuleManualAsync(pid, snowluma-win32-x64.dll)` 注入。
3. 注入器手动映射 → 写镜像 → 模拟 TLS → 调 `DllMain`。
4. DLL 起 `control_thread` / `recv_thread`，装 recv+send hook，置 health 事件。
5. 注入器等 health 事件（最多 10s），把 PASS/FAIL/UNKNOWN 写 `test\injector-health.log`。
6. JS 连两条管道，DLL 连入即主动发 `HELLO` + `LOGIN`（JS 只等服务端 hello）。
7. JS 预热群/成员列表，开始收 `op6` 事件并落库。

### 3.3 停与重启（顺序很重要）

守护链会互相拉起，**必须先杀 `cmd.exe` 再杀 `node`**：

```powershell
$cmd = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
       Where-Object { $_.CommandLine -match 'launch\.cmd' } |
       Select-Object -ExpandProperty ProcessId
$cmd | ForEach-Object { Stop-Process -Id $_ -Force }

$node = Get-CimInstance Win32_Process -Filter "Name='node.exe'" |
        Where-Object { $_.CommandLine -match 'SnowLuma' } |
        Select-Object -ExpandProperty ProcessId
$node | ForEach-Object { Stop-Process -Id $_ -Force }
```

只重启采集、不动 QQ 时，QQ 里的 DLL 与管道仍在，JS 走 reconnect（已实测无二次注入）。

---

## 4. QPS1 协议

唯一真源是 `native/hook_dll/pipe_protocol.h`。所有多字节字段**小端**，帧头 40 字节：

| 偏移 | 类型 | 字段 | 说明 |
|---:|---|---|---|
| 0x00 | u32 | magic | 必须 `0x31504851`（=827344977）。**不是 `0x31535051`** |
| 0x04 | u16 | version | 固定 1 |
| 0x06 | u16 | op | 见下表 |
| 0x08 | u32 | requestId | JS 侧 rid，回包要原样带回 |
| 0x0C | i32 | status | 0=成功；负=错误码（SSO 回包时为 error_code） |
| 0x10 | u32 | flags | bit0 wantReply / bit1 OBS_SEND / bit2 loggedIn / bit3 RECV_PATH |
| 0x14 | u32 | cmdLen | ≤4096 |
| 0x18 | u32 | msgLen | ≤65536 |
| 0x1C | u32 | bodyLen | ≤16MB |
| 0x20 | u64 | value0 | 语义随 op：pid / uin / op6 的 seq |

载荷 = `cmd + msg + body` 依次拼接，**不带 `\0`**，必须按长度截取。

| op | 方向 | 语义 |
|---:|---|---|
| 1 HELLO | DLL→JS | 就绪；`msg`=管道名，`value0`=pid |
| 2 REQUEST | JS→DLL | 业务请求；`cmd`+`body`，常带 wantReply |
| 3 ACK | DLL→JS | 已收到请求（requestId 回带） |
| 4 REPLY | DLL→JS | 请求回包；`status`=错误码，`msg`=错误描述，`body`=回包体 |
| 5 ERROR | DLL→JS | 协议/运行时错误；`id=0 && cmd=runtime` 视为致命 |
| 6 PACKET | DLL→JS | SSO 包；`value0`=seq，`status`=error_code，`cmd`=服务名，`msg`=uin，`body`=包体 |
| 7 LOGIN | DLL→JS | 登录态；`flags&4` 表示已登录，`value0`=uin |

**op6 的三种帧**用 flags 区分，JS 侧据此分流：

| flags | 含义 | 来源 |
|---|---|---|
| `0x0` | 我方请求的回包 | `sso_reply_cb`（按 requestId 匹配） |
| `0x2` OBS_SEND | 观测到的发包（body=请求体） | 发包 hook |
| `0x8` RECV_PATH | MSF recv 观测到的入站包（回包+服务器推送） | recv hook |

### 4.1 三条踩过的协议坑（改代码前必读）

1. **magic 必须是 `0x31504851`**。早期用 `0x31535051`（"QPS1" 字面），自家测试脚本认，真实 JS 直接判 `bad frame header`，握手 60 秒超时。
2. **连入即主动发 HELLO+LOGIN**。JS 的 `waitForHello` 只等服务端主动推，不会自己先发；不发就必超时。
3. **LOGIN 帧 `msg` 必须为空**。JS 用 `frame.msg || frame.value0` 当 uin 再过 `isRealUin`；`msg` 填文案会被判成非法账号 → "Login readiness rejected"。

补充：`pipe_write_frame` **不要 `FlushFileBuffers`**。control 是同步句柄，服务端在 `ReadFile` 阻塞时 flush 会等客户端读空，实测把 op4 卡 30 秒。字节流本身不丢。

---

## 5. 注入器（`native/injector.c`）

### 5.1 导出接口（与官方 addon 对齐，JS 零改动）

| 导出 | 签名 | 行为 |
|---|---|---|
| `getAllMainProcessAsync` | `() -> number[]` | 枚举 QQ 主进程（父进程不是 `QQ.exe`） |
| `loadModuleManualAsync` | `(pid, dllPath) -> base` | **手动映射优先**，失败回退 `LoadLibraryW`；返回模块基址（int64） |
| `unloadModuleManualAsync` | `(pid, base) -> true` | 见 §5.4 |
| `getFileHoldersAsync` | `(dbPath) -> number[]` | Restart Manager 查占用文件的进程 |
| `getRuntimeIntegrityAsync` | `() -> object` | 运行时完整性/自身路径自检 |
| `version` | `"2.4.4"` | 版本字符串 |

`Async` 后缀但同步返回——JS 侧 `await` 对普通值同样成立。

### 5.2 手动映射流程（8 步）

1. 读文件 → 校验 `MZ` / `PE32+`（`0x20B`）。
2. `VirtualAllocEx`：优先按 `ImageBase` 落位，被占则任意地址（触发重定位）。
3. 本地 `calloc(SizeOfImage)` 组图：headers + 各 section（`min(VirtualSize, SizeOfRawData)`）。
4. 若基址变了：按 `.reloc` 处理 `IMAGE_REL_BASED_DIR64`（加 delta）。
5. 解析导入表：本地 `LoadLibraryA` + `GetProcAddress`/序数 → **换算成目标进程地址**后写 IAT（见坑②）。
6. 一次 `WriteProcessMemory` 整图写入。
7. 模拟 TLS：远程 `TlsAlloc` → 回填 `AddressOfIndex` → 逐个调 `AddressOfCallBacks`。
8. 远程调入口 `DllMainCRTStartup(base, DLL_PROCESS_ATTACH, 0)`，要求返回值非 0 且 `< 0xC0000000`。

远程调用统一走 `sl2_remote_call2(hProc, fn, a1, a2, &exit)`：在目标里分配 RWX 壳，`mov rcx,a1; mov edx,a2; xor r8,r8; mov rax,fn; call rax; ret`。

### 5.3 三个会让目标进程静默消失的坑

| # | 症状 | 根因 | 修法 |
|---|---|---|---|
| ① | 注入后目标进程立刻没了，`GetExitCodeThread=0xC0000005` | 线程入口 `RSP%16==8`，壳直接 `call` 使被调函数 16 字节错位，CRT 的 `movaps` 触发 AV | 调用前 `sub rsp,0x28`（32B 影子空间+8B 对齐），返回后 `add rsp,0x28` |
| ② | `TlsAlloc` 远程调用即以 `0xC0000005` 退出 | 系统 DLL 基址**不保证跨进程一致**，把本地函数地址丢给目标执行 | `sl2_remote_fn()`：本地地址→所属模块→目标同名模块基址+同偏移；导入表也写目标地址 |
| ③ | 点 unload 把宿主进程弄崩 | 导出表 `VirtualAddress` 被当成文件偏移（该 DLL 导出目录 RVA `0x123000`，文件仅 170KB）→ 越界读 | 所有 RVA 经 `sl2_rva2off()` 按节表换算 |

另有一个权限坑：`unload` 的 `OpenProcess` 曾漏掉 `PROCESS_VM_WRITE`，导致 DETACH 的 `WriteProcessMemory` 报 `gle=5`，DETACH 从未发出，随后释放正在运行的镜像 → 进程死。

### 5.4 unload 的真实语义

手动映射的镜像**不受加载器管理**，`FreeLibrary` 无效，只能：

```
prepare_unload_v1(base)        # 导出 RVA 0x52F0，置 g_running=0，停 control/recv 线程
  → 连一下 control/recv 管道    # 解开 ConnectNamedPipe / ReadFile 阻塞
  → DllMain(base, DETACH, 0)   # 让 MinHook 拆 trampoline
  → Sleep(2000)
  → VirtualFreeEx(base)        # 整块释放
```

LoadLibrary 路径则远程 `FreeLibrary(base)`。

**边界**：这是"尽力而为"。释放窗口里若仍有线程在被释放的代码上跑，进程会挂。生产上卸 QQ 里的 hook 没有实际意义——**重启 QQ 更干净**。`g_loaded` 只记录本进程注入过的 pid，进程重启即失效（防止误卸别人的模块）。

### 5.5 健康校验

DLL 在 recv+send 两个 hook 都装好后 `SetEvent(Local\SnowLumaV2Health_<pid>)`；注入器等最多 10s：

| 结论 | 含义 | 处置 |
|---|---|---|
| `PASS` | recv+send 均就绪 | 正常 |
| `FAIL` | 事件存在但未置位 | 该 QQ 版本 hook 没装上 → 查 `crash-guard.log`，按 §8 回滚 |
| `UNKNOWN` | 10s 内没出现事件 | DLL 可能没跑起来 / 入口崩了；文件日志 `test\injector-health.log` 是唯一可靠留痕（JS 会吞子进程 stdio） |
| `MAP_FALLBACK` | 手动映射失败已回退 | 看括号里的原因，通常是导入库在目标进程没加载 |

---

## 6. hook DLL（`native/hook_dll/qq_hook_v2.c`）

### 6.1 线程模型

| 线程 | 职责 | 生命周期 |
|---|---|---|
| `control_thread` | 建 control 管道；连入后发 HELLO/LOGIN；读 op2 → ACK → 转发 SSO；`q_drain` 把 op4 写回 | `g_running` 控制；客户端断开则重建实例 |
| `recv_thread` | 建 recv 管道；连入后发 HELLO/LOGIN；`rq_drain` 推 op6；每 10s 复检 uin | 同上，`PeekNamedPipe` 检测断开 |
| `obs_push_thread` | 从无锁环取发包观测，推 op6（flags=0x2） | 常驻；无 recv 客户端时不推 |
| `sso_watcher` | 监控 SSO 线程，辅助 Dr0/VEH 武装 | 常驻 |
| `forward_thread` | 每条 SSO 请求一个短命线程（避免阻塞 control） | 请求结束即退 |

**为什么要有待发队列**：control 是同步句柄，Windows 会把同一句柄 I/O 串行化。control 线程阻塞在 `ReadFile` 时，别的线程直接 `WriteFile` 会挂住（实测卡 30 秒）。所以回包只入队，由 control 线程统一写。

### 6.2 定位：不硬编码 RVA

离线工具 `test\locate_targets.py` 与运行期 `sl2_locate.h` 用同一套思路：

- **recv**：字符串锚点 `"MSF recv seq:"` → `.rdata` 找串 → `.text` 找 `lea reg,[rip+disp]` 引用 → `.pdata` 二分找函数起点（未命中则向前扫序言，避开 `ret`）。
- **send**：44 字节 prologue 特征（`55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC F8 01 00 00 ...`）在 `.text` 里扫。

9.9.38-55173 实测：

| 目标 | RVA | 校验方式 |
|---|---|---|
| MSF recv | `0x1CA6BF8` | 离线定位 + 运行期地址对账 |
| SSO send | `0x7816B0` | 44B 特征单点命中 + 入口字节校验 |

### 6.3 hook 点与推流

- **recv hook**：挂 MSF recv 函数入口，观测入站包 → op6（flags=0x8），`value0`=SSO seq，`status`=error_code。与自发请求回包按 seq 去重。
- **send hook**：挂 SSO 发包目标，用**真实入参**刷新 `this`，同时把请求体推 op6（flags=0x2）。这样 `this` 捕获从"抽奖等流量"变成"首个发包即确定"。
- **回包**：`sso_reply_cb` 按 requestId 匹配，推 op4。

### 6.4 this 捕获（v2.5.7 修复）

生产会话曾抓不到 `this`：原判据要求 sender `[0]` 是堆上 vtable，而 9.9.38 实测 `[0]` 就是 wrapper 内 vtable，候选被自己规则否掉。

现策略（按优先级）：

1. `MSF+0x130 → +0x58` 与 `MSF+0x138 → +0x70` 双路径互校；
2. 回退结构签名扫描（对象在堆 + `[1..4]` 至少两个 wrapper 代码指针）；
3. 发包 MinHook 用真实入参刷新 `this`；
4. `v2_sso_send` 在 `this` 未就绪时**有界等待最多 2s**（40×50ms），避免启动期整批请求报错。

实测注入后 +1.1s 首包即捕获。

### 6.5 版本自检与盲挂保护

- `vercheck_log()`：把**运行期实际** hook 地址减去 `wrapper.node` 基址，算出 RVA 写 `crash-guard.log`（`VERCHECK recv_rva=... send_rva=... OK`）。
- `test\version_selfcheck.ps1` 把离线 RVA 与运行期地址对账，三项全 MATCH 才 `VERCHECK=PASS`。
- **拒绝盲挂**：发包入口 12 字节不符合特征时，宁可不挂发包 hook，也不把 RVA 硬套上去（避免换版本后把 QQ 打崩）。

### 6.6 断线重连

recv 管道必须 `PIPE_ACCESS_DUPLEX`，否则 `PeekNamedPipe` 检测不到客户端断开，单实例会被残留连接永久占死（表现为 `mojov2.recv BUSY`）。断开后 `DisconnectNamedPipe` + 重建实例，JS 重连即可继续推流。

### 6.7 uin 的来源（已知短板）

9.9.38 上 `wrapper+0x761094` 已不是单例 getter（调用即崩）。当前退化为：

1. 读 `D:\SnowLuma-v2\test\uin.txt`；
2. 再试 `this` 上的旧偏移。

这是全链路**唯一还依赖固定地址/外部文件**的地方，换大版本时最先坏。彻底修需要重新定位 9.9.38 的登录信息 getter（未做）。

---

## 7. 构建

### 7.1 依赖

| 依赖 | 用途 | 本机路径 |
|---|---|---|
| w64devkit（gcc/objdump） | 编译器 | `D:\toolchains\w64devkit\w64devkit\bin` |
| MinHook | DLL 内 hook 引擎 | `D:\toolchains\minhook\minhook-master`（`include` + `build\libMinHook.a`） |
| Node-API 头 | 注入器 N-API | `D:\toolchains\nodehdr\node_modules\node-api-headers\include` |
| `node.lib` | 注入器链接 | `D:\toolchains\nodehdr\node.lib` |

### 7.2 一键构建

```powershell
cd D:\SnowLuma-v2
cmd /c build.cmd
```

等价的手工命令（注意 PowerShell 里带逗号的 `-Wl,--enable-auto-import` **必须加引号**）：

```powershell
$gcc = "D:\toolchains\w64devkit\w64devkit\bin\gcc.exe"

# 注入器（.node）
& $gcc -shared -O2 "-ID:/toolchains/nodehdr/node_modules/node-api-headers/include" `
  -o "D:/SnowLuma-v2/snowluma-v2-win32-x64.node" `
  "D:/SnowLuma-v2/native/injector.c" "D:/toolchains/nodehdr/node.lib" `
  "-lrstrtmgr" "-Wl,--enable-auto-import"

# hook DLL（必须 -DPIPE_PREFIX=mojo + MinHook）
& $gcc -shared -O2 "-ID:/SnowLuma-v2/native/hook_dll" "-ID:/toolchains/minhook/minhook-master/include" `
  "-DPIPE_PREFIX=mojo" `
  -o "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2.dll" `
  "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2.c" `
  "D:/toolchains/minhook/minhook-master/build/libMinHook.a" "-static-libgcc"
```

预期产物（v2.4.4 / DLL v2.5.9）：

| 文件 | 大小 |
|---|---:|
| `snowluma-v2-win32-x64.node` | 105,058 B |
| `native/hook_dll/qq_hook_v2.dll` | 170,764 B |

### 7.3 产物自检

```powershell
node D:\SnowLuma-v2\test\preflight_node.js
# 期望：VERSION: 2.4.4 / EXPORTS: ... / PREFLIGHT_OK
```

---

## 8. 部署与切换（SOP）

### 8.1 换文件

已映射的文件**不能直接覆盖**（会报占用）。一律先改名再写新文件：

```powershell
$ts = Get-Date -Format "yyyyMMdd-HHmm"
Move-Item D:\SnowLuma\app\native\snowluma-win32-x64.node `
          "D:\SnowLuma\app\native\snowluma-win32-x64.node.old-$ts"
Copy-Item D:\SnowLuma-v2\snowluma-v2-win32-x64.node `
          D:\SnowLuma\app\native\snowluma-win32-x64.node
```

DLL 同理：`snowluma-win32-x64.dll`。

### 8.2 切换顺序

```
1) 备份现有 .node / .dll（带时间戳）
2) 离线预判：python test\locate_targets.py "<新 wrapper.node>"   → recv=OK send=OK
3) 停采集（先 cmd 后 node）
4) 换 .dll（必要时换 .node）
5) 完全退出 QQ，再启动 QQ（不重启 QQ 不会触发新注入，只会 reconnect 旧 DLL）
6) 启采集：Start-Process wscript.exe '"D:\SnowLuma\start-hidden.vbs"'
7) 验收（§9），任一不过 → §8.3 回滚
```

### 8.3 回滚

```powershell
# 1) 停采集（先 cmd 后 node）
# 2) 把 .node / .dll 改回 .old-<时间戳>
# 3) 重启 QQ（清掉进程内已注入的镜像）
# 4) 启采集
```

官方原版备份在 `native\pre-v2switch-20261213-181940\` 与 `official-node-backup\`；一键脚本 `test\rollback-to-official.ps1`。

---

## 9. 运行期验收

### 9.1 四条硬指标

| 指标 | 位置 | 期望 |
|---|---|---|
| 注入健康 | `D:\SnowLuma-v2\test\injector-health.log` | 最新一行 `PASS [manual-map] recv+send hook 均已就绪` |
| 版本对账 | `pwsh test\version_selfcheck.ps1` | `VERCHECK=PASS` + `HEALTH=PASS` |
| 登录与预热 | `D:\SnowLuma\snowluma.log` | `login detected: PID=... UIN=...`；`member warmup completed: groups=49/49 members=43219 failed=0` |
| 采集增长 | `messages.db` | 90 秒内计数增长 |

### 9.2 常用命令

```powershell
# 日志尾部
Get-Content D:\SnowLuma\snowluma.log -Tail 20

# 只看关键事件
Select-String -Path D:\SnowLuma\snowluma.log -Pattern "login detected|member warmup|hook_pipe_terminal|already has SnowLuma pipe"

# 崩溃护栏
Get-Content D:\SnowLuma-v2\test\crash-guard.log -Tail 20

# DB 计数（只读，避免锁库）
python -c "import sqlite3;con=sqlite3.connect('file:D:/SnowLuma/app/data/173****179/messages.db?mode=ro',uri=True);print(con.execute('select count(*) from messages').fetchone()[0])"

# 模块是否可见（手动映射应为 0）
(Get-Process -Id <pid>).Modules | Where-Object { $_.ModuleName -match 'qq_hook|snowluma' } | Measure-Object
```

### 9.3 生产禁用

`test\v5_verify.js` / `v6_verify.js` 会**抢占 recv 管道**，生产期间禁止运行。需要全链路验证时，先停采集。

---

## 10. 换 QQ 大版本怎么办

### 10.1 四种变化，四档处置

| 档 | 变化 | 判定信号 | 处置 | 耗时 |
|---|---|---|---|---|
| A | 只换 RVA（函数搬家） | `locate_targets.py` 仍能定位 | 重跑定位 → 只换 `.dll` 灰度 | 10 分钟 |
| B | 结构挪位（MSF/ctx 偏移变） | 定位 OK 但 `this` 抓不到 / 回包 0 字节 | 用 `recv_this_probe` 类探针重新标定偏移 | 1–2 小时 |
| C | 架构换（wrapper 换实现） | 两个 RVA 都定位失败 | 重新逆向收/发入口，`sl2_locate.h` 加新锚点 | 半天起 |
| D | 协议契约变（SSO 帧/加密变） | hook 都装上但回包 error 或 body 乱码 | 需要重做 SSO 编解码假设 | 不确定，评估后再定 |

### 10.2 迁移前顺序

```
备份（新/旧 wrapper.node 各一份）
 → python test\locate_targets.py "<新 wrapper.node>"     # recv=OK send=OK ?
 → 停采集 → 只换 .dll（.node 通常不用动）
 → 重启 QQ + 启采集
 → 验收三条：injector-health=PASS、VERCHECK=PASS、DB 有增长
 → 任一不过：回滚 .dll（30 秒内可恢复）
```

### 10.3 30 分钟清单

```
[ ] 备份 wrapper.node（新版 + 旧版）
[ ] python test\locate_targets.py "<新 wrapper.node>"      → recv=OK send=OK ?
[ ] 停服务（先 cmd 后 node）→ 换 .dll → 重启 QQ → 启服务
[ ] pwsh test\version_selfcheck.ps1                         → VERCHECK=PASS + HEALTH=PASS ?
[ ] Get-Content test\injector-health.log -Tail 1            → PASS ?
[ ] snowluma.log 搜 "Login readiness rejected"              → 0 条 ?
[ ] messages.db 计数 90 秒前后对比                           → 有增长 ?
[ ] 任一不过 → 回滚
```

---

## 11. 故障排查表

| 症状 | 最可能原因 | 动作 |
|---|---|---|
| JS 报 `waitForHello timeout` | DLL 没发 hello / magic 不对 | 查 DLL 是否连入即发 HELLO；核对 magic=`0x31504851` |
| `bad frame header` | magic 用了 `0x31535051` | 改 `QPS1_MAGIC` 后重编 DLL |
| `Login readiness rejected` | LOGIN 帧 `msg` 填了文案 | `msg` 留空，uin 走 `value0` |
| health `UNKNOWN` | DLL 没跑起来 / 入口崩 | 看 `injector-health.log` 原因；`sl2_test_dll` 复现映射链路 |
| health `FAIL` | 该版本 hook 没装上 | 查 `crash-guard.log` 的 `VERCHECK` 与 `health:` 行；按 §8.3 回滚 |
| `MAP_FALLBACK 手动映射失败` | 导入库在目标进程未加载 / TLS 失败 | 看括号原因；临时接受 LoadLibrary 回退 |
| `sso: 还没抓到 this` | 无真实 SSO 流量 / 偏移变了 | 触发一条真实消息；B 档重新标定偏移 |
| op6 收不到推送 | recv 管道断开未重建 / 无客户端 | 确认 `PIPE_ACCESS_DUPLEX` + `PeekNamedPipe` 检测；JS 是否连上 recv |
| DB 不增长 | 群预热失败 / parser 未注册 | 搜 `member warmup`、`parser_unregistered` |
| 重启采集后没注入 | QQ 里已有管道 | 这是 `reconnect` 分支，属预期；要重测注入就重启 QQ |
| 换文件报"占用" | 文件已被映射 | 先 `Move-Item` 改名，再写新文件 |
| 停不掉采集 | 守护链互相拉起 | 先杀 `cmd.exe`(launch.cmd)，再杀 `node` |
| unload 后进程崩 | 释放窗口内有线程在跑 | 属已知边界；生产改用重启 QQ |

---

## 12. 安全与风险边界

1. **手动映射的取舍**：目标进程 PEB 模块链里查不到 DLL（`MODULE_IN_PEB=0`），但代价是镜像不受加载器管理——崩溃时 WER 看不到模块名，排障只能靠 `injector-health.log` / `crash-guard.log` / `unload-debug.log`。
2. **卸载不等于安全卸载**：见 §5.4，生产请重启 QQ。
3. **账号信息**：`test\uin.txt` 与验证文档里含真实 UIN；仓库已排除 `uin.txt`，文档若外发需先脱敏。
4. **日志含隐私**：`snowluma.log` 记录群名、昵称、消息摘要；`crash-guard.log` 含内存 dump 片段。不要把这两个文件外传。
5. **不碰 QQ 协议本身**：只旁路观测与转发，不改密文、不改服务器交互语义。

---

## 13. 未完成 / 下一步

| 项 | 现状 | 建议 |
|---|---|---|
| uin 从进程内取 | 仍读 `test\uin.txt` | 重新定位 9.9.38 登录信息 getter（最脆的一环） |
| 自动降级 | 无：v2 初始化失败即停采集 | 注入器 health FAIL 时自动改载官方 DLL（涉及同名管道争用，需单独设计） |
| unload 硬化 | 尽力而为 | 引入线程句柄跟踪 + `VirtualFreeEx` 前的静止确认 |
| 多账号 | 不支持 | `uin` 与 `this` 都需按会话隔离 |
| 观测面板 | 无 | 可把 `VERCHECK` + health 做成一次性自检脚本输出 |

---

## 14. 关键常量速查

| 名称 | 值 |
|---|---|
| magic | `0x31504851`（827344977） |
| 帧头 / 上限 | 40 B；cmd 4096 / msg 65536 / body 16MB |
| 管道 | `\\.\pipe\mojo.<pid>.control` / `.recv` |
| 健康事件 | `Local\SnowLumaV2Health_<pid>` |
| DLL 导出 | `snowluma_prepare_unload_v1`（RVA `0x52F0`） |
| DLL 入口 | RVA `0x1210`（`DllMainCRTStartup`） |
| 9.9.38 recv RVA | `0x1CA6BF8` |
| 9.9.38 send RVA | `0x7816B0` |
| 版本 | `VERSION`=`2.4.4`；DLL 内部 `v2.5.9` |
| 生产路径 | `D:\SnowLuma\app\native\snowluma-win32-x64.{node,dll}` |
| 日志 | `D:\SnowLuma\snowluma.log`、`test\{crash-guard,injector-health,unload-debug}.log` |
| 数据库 | `D:\SnowLuma\app\data\<uin>\messages.db` |

## 15. 控制台「关于」页的版本号与「检查更新」

**版本号显示源**（容易踩的坑）：关于页角标和「当前版本」不是读 `release.json`，而是读前端 bundle 里内联的 package 常量 —— `D:\SnowLuma\app\client\assets\router-*.js` 中的 `version:` 字段（全 client 目录只有这一处）。2026-12-13 之前该值是 `2.4.2`（闭源原版的版本），所以页面一直显示 v2.4.2，而 `package.json` / `release.json` / `index.mjs` 内嵌的元数据是 `2.4.3-v2`。

**已对齐 2.4.4**（2026-12-13 20:50）：

- `client/assets/router-_TYMdJui.js` → `version:`2.4.4``（1 处）
- `package.json`、`release.json`、`index.mjs` 内嵌 package → `2.4.4`
- `client/assets/settings-page-C7mrOgzU.js` 两处渲染加了 `D?.version??D` 兜底（无论导出的是字符串还是对象都能正确显示）
- 备份在 `D:\SnowLuma\app\backup-version-20261213-2050\`
- 生效方式：前端强刷（Ctrl+F5）即可；`release.json`/`index.mjs` 的元数据需重启采集才读到新值

**「检查更新」已接通自建源**（2026-12-13 21:00）：更新器原本写死查官方 `SnowLuma/SnowLuma`，且匿名请求访问私有仓库必然 404。处理如下：

- 仓库 `qweqwe777/snowluma-v2` 已转为 **public**（在线更新必须匿名可读）
- `index.mjs` 里 5 处 `SnowLuma/SnowLuma` 全部改为 `qweqwe777/snowluma-v2`（RELEASE_ROOT、API、下载地址、发布页解析）
- 已发布 Release **v2.4.4**，资产 `SnowLuma-v2.4.4-win-x64-lite.zip`（6.6MB / sha256 `e0826a03…3549`），包内根目录带 `release.json`（version 2.4.4、target win32-x64、entries 齐全，已剔除 native 里的旧备份）
- 更新来源保持默认 `auto`（先直连本仓库，镜像仅作前缀代理）；`APP_VERSION` 已是 2.4.4，检查结果为「当前已是最新版本」，红字消失
- 日后发版只需：打 tag `vX.Y.Z` + 挂同名 `SnowLuma-vX.Y.Z-win-x64-lite.zip`，manifest 里 version/target 对齐即可被在线更新识别

> 注：2026-12-13 21:10 已重写 git 历史并强推，全历史（含旧提交）中的 QQ 号/进程号均脱敏为 `173****179` / `<pid>`；远程克隆复核 0 命中，备份 bundle 在本地 `dist/`（不入库）。
