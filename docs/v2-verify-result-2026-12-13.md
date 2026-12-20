# SnowLuma v2 端到端验证结果（2026-12-13 晚）

> 整理时间：2026-12-13 17:09，**更新至 20:15（正式切换 + 版本迁移工具链 + v2.4.4 手动映射注入器上线）**
> 本文是《交接文档-2026-12-13.md》§8 的续做结果。第一轮打通「发包业务 + op6 回包推流」；
> 第二轮完成 §五 全部剩余工作：**recv 断线修复、op6 发包观测、真正的 SSO 收包路径接入 op6、this 确定性捕获**，
> 并**修正第一轮关于 `0x710ae8` 的错误结论**。最终三合一验证 `ALL_OK`。
> 不依赖聊天记录即可读懂；环境背景、踩坑清单、恢复 SOP 见原交接文档。

---

## 一、结论（先看这里）

| 环节 | 第一轮 | 现在（第二轮收尾） |
|---|---|---|
| 发包业务 op2→op3→op4 | ✅ 391B 真实回包 | ✅ 回归通过（rid=45057，status=0，391B） |
| op6 回包推流（flags=0） | ✅ 与 op4 逐字节一致 | ✅ 一致 |
| **op6 收包路径推流（flags bit3）** | ❌ 未接入 | ✅ **真实入站包：MsgPush / Heartbeat.Alive / SsoGetConfig…** |
| **op6 发包观测推流（flags bit1）** | ❌ 超时 | ✅ **自发请求的发包帧被观测到** |
| **recv 断线复用** | ❌ 连一次即占死 | ✅ **RECV_REUSE_OK，单实例可反复重连** |
| **this 捕获** | ⏳ 等自然流量 30s–2.5min | ✅ **确定性：收包首包即捕获，零等待** |
| LOGIN（op7） | ✅ flags=4 | ✅ uin=173****179 |
| 生产采集 | ✅ 持续增长 | ✅ 451,456 → **451,892** 条，未断 |
| QQ 进程 | PID 25376 存活 | ✅ 全程存活，**未重启，官方 native 文件未动** |

**核心目标达成**：v2 现在能把「SSO 真正收到的包」（服务器主动下推 + 请求回包）主动推给 JS，
不再局限于「v2 自己发出的请求的回包」。this 捕获也从「抽奖等流量」变成「收包首包确定性发现」。

**2026-12-13 20:15 追加**：v2.4.4 上线——注入器改为**手动映射**（目标进程 PEB 模块链里查不到 hook DLL），
`unloadModuleManualAsync` 真正实现。生产实测 `PASS [manual-map] recv+send hook 均已就绪`、
`MODULE_IN_PEB=0`、`groups=49/49 members=43219 failed=0`。细节见 §十五。

---

## 二、对第一轮结论的修正（重要）

1. **`wrapper+0x710ae8` 不是收包路径**。第一轮 §五.1 称官方采集走 0x710ae8、下一步在该 hook 里解析 cmd/body——**错误**。
   `hook-params.log` 证明该函数在 9.9.38 **从未被调用**（零 dump）。它只是早期探针挂的观测点。
   **真正的 SSO 收包分发函数 = `wrapper+0x1CA6BF8`**（字符串锚点 + 反汇编确证，见 §三）。
2. **第一轮 §五.2「不能靠自发请求捕获 this、只能等 QQ 本体流量」已被解决**。
   改为从收包函数的 MSF 对象图确定性发现 this（见 §四），新实例注入后**首包即捕获**，op2 不再有空窗期。
3. 9.9.33 的投递 thunk `0x4EA352` 字节特征在 9.9.38 零命中；probe3 当年抓的本就是发包侧数据（来自旧 QQ PID 11652）。这些是已验证死路，勿重试。

---

## 三、收包路径接入 op6（核心成果）

### 3.1 版本无关定位法

```
.rdata 找字符串 "MSF recv seq:"
  → .text 扫 48 8D (modrm & 0xC7 == 0x05) 的 lea，指向该串
  → .pdata（12B/项 begin,end）二分定位函数起始
```

实测：lea 指令在 `0x1CA6CA1`，函数体 `[0x1CA6BF8, 0x1CA7084)`。
函数体含 `"MSF recv seq:{} cmd:{} data_size:{}, error_code:{}"`、`"DidRecvResponseData"`，确证为 SSO 收包分发函数。
（`wrapper+0x77EEFC` 只是 SessionInit，非收包。）

### 3.2 参数布局（objdump 反汇编定案，原始依据 `test\recv_func_disasm.txt`）

签名 8 参透传 `uint64_t fn(u64×8)`，关键三参：

- `rcx` = this（MSFService，本进程 `0x211f136e9c0`）
- `rdx` = &taskPtr，**`task = *(uint64_t*)rdx`**：
  - `task+0x00` = uin（libc++ std::string）
  - `task+0x18` = **seq（u64）**
  - `task+0x20` = **cmd（libc++ std::string）**：byte0&1=1 → 长串 {len@+8, ptr@+0x10}；否则 inline len=byte0>>1、字符@+1
  - `task+0x38` = **bodySpan 指针**：`begin=*(span)`、`end=*(span+8)`、size=end-begin
- `r8d` = **error_code**（正常 0）
- `*(rdx)==0` 走 "recv data error" 分支（hook 里已 guard）

> 第一轮探针找 cmd 失败的原因：扫错了对象（扫 `a2+0x10`，正确是 `[a2]+0x20`）。反汇编一锤定音。

### 3.3 官方采集机制（不触碰）

收包函数遍历 `this+0x178` / `this+0x160` 两个监听者列表，调用 vtable 回调——**官方 DLL 就是把自己注册进这些列表来收包的**。
v2 只在函数入口 MinHook 观测、解析、`rq_push`，**永远透传原函数，不改动官方注册**。多实例链式 hook 已实证安全。

### 3.4 实现与证据

`my_msf_recv`（MinHook 8 参透传）→ `rq_push(OP_PACKET, seq, error_code, cmd, uin, body, len, QPS1_FLAG_RECV_PATH=0x8)`。
真实入站帧（v5_verify.js 输出）：

```
[recvpath] seq=2506226027 status=0 cmd=trpc.msg.olpush.OlPushService.MsgPush        bodyLen=390
[recvpath] seq=233644     status=0 cmd=Heartbeat.Alive                               bodyLen=4
[recvpath] seq=233645     status=0 cmd=...ConfigDistributionSvr.SsoGetNoLoginConfig  bodyLen=38
[recvpath] seq=233646     status=0 cmd=...ConfigDistributionSvr.SsoGetConfig         bodyLen=38
```

seq 语义实证：**服务器下推 = 随机 u32**（如 2506226027），**客户端请求 = 递增**（233644→233647）。cmd/uin/body 全部正确。

---

## 四、this 确定性捕获（解决等待期）

### 4.1 旧 Dr0+VEH 为什么不可靠

QQ 的 SSO 发送多在**毫秒级短命线程**上；`sso_watcher` 1.5s 周期武装 Dr0 赶不上这些线程 →
this 抓不到、发包观测两次超时（60s/300s）。**不是没有发送，是 Dr0 抓不住。**

### 4.2 新方法一（主）：MSF 对象图动态发现

收包函数的 `this`（MSFService）持有 SSO sender。实测 9.9.38：

```
MSF+0x130 → 子对象+0x58 == sender(0x211f1880000)
MSF+0x138 → 子对象+0x70 == sender(0x211f1880000)   （冗余路径）
```

**不硬编码偏移**：`discover_sso_this()` 扫 MSF 直接字段（0..0x200）及一级子对象（0..0x100），
用 sender 结构签名识别——`[0]`=堆指针（非 wrapper 内 vtable）、`[1..4]` 多为 wrapper 代码指针（≥3 个）。
收包首包即命中：

```
[5486484] recvhook: this=211f1880000 via MSF+0x130->+0x58
```

### 4.3 新方法二（冗余 + 观测）：发包目标 MinHook

在 `SendSSORequestInternal`（`wrapper+0x7816B0`，44 字节签名定位，版本无关）入口挂 MinHook：
detour 的 `rcx`=this 直接捕获（覆盖**所有线程**，替代 Dr0 抽奖），`rdx`=&cmd_desc / `r8`=&body_ref 复用 `obs_capture` 做发包观测。
签名实证 `void fn(this, desc, &bref, 1ULL, state)`，永远透传。

```
[5512109] sendhook: this captured = 211f1880000
```

三实例 Dr0 捕获 + MSF 对象图 + 发包 hook **互证同一值 `0x211f1880000`**。

---

## 五、recv 断线修复

`recv_thread` 改 `PIPE_ACCESS_DUPLEX` + `PeekNamedPipe` 断线检测 + `g_recvConnected` 标志，客户端断开即重建管道。
证据：`RECV_REUSE_OK`（连接→LOGIN→断开→重连→LOGIN）。**mojov4 起单实例管道可复用**，摆脱「一次验证消耗一个前缀」。

---

## 六、op6 发包观测推流

发包目标 MinHook detour 读 cmd_desc/body_ref → `obs_capture`（**静态环形槽 16×64KB，零分配**，
避免在被中断线程上 malloc 死锁）→ `obs_push_thread` 20ms 消费 → `rq_push(OP_PACKET,…,QPS1_FLAG_OBS_SEND=0x2)`。

**JS 侧按 flags 区分三种 op6**：

| flags | 含义 | body | value0 |
|---|---|---|---|
| `0` | v2 自发请求的回包 | 回包体 | rid（v2 请求号） |
| `0x2` bit1 | 观测到的 SSO 发包 | **请求体** | 内部观测序号 |
| `0x8` bit3 | 收包路径入站包 | 收包体 | **真实 SSO seq** |

自发请求的回包会同时出现 flags=0 与 flags=8 两帧（按 seq 去重）；flags=2 是对应的发包观测。

---

## 七、完整验证（mojov7，`test\v5_verify.js` → ALL_OK）

```
[phase1] RECV_REUSE_OK
[phase2] RECV_PUSH_OK（3 帧入站：MsgPush | Heartbeat.Alive | SsoGetNoLoginConfig）
[phase3] [ctrl] op4 rid=45057 status=0 bodyLen=391
         [result] 回包 op6: seq=45057 flags=0 body一致=true
         [result] 观测发包帧(op6 flags bit1, cmd 匹配)=true
ALL_OK
```

收尾核对：QQ 25376 存活（WS 433MB）；node 16500 存活；DB 451,892 条持续增长；mojov7 control/.recv 管道在。

---

## 八、当前进程状态（下次接手先核对）

> ⚠️ 本节记录的是**第二轮验证期**（QQ 25376 动态注入）的状态，已被 §十二 的正式切换覆盖。
> 现在生产环境是：QQ 主进程 **24356**，v2 通过生产 native 在启动时自动注入，**没有** mojov5/6/7 与探针链。

QQ PID 25376 里挂着多个动态注入 DLL（**重启 QQ 即消失；生产 native 文件未动**）。当前全功能实例 = **mojov7**。

- v2 系列：qq_hook_v2.dll(mojo, 建 pipe 失败) / v2ctl(mojov2) / v3ctl(mojov3) / v4ctl(mojov4) / v5ctl / v6ctl / **v7ctl(mojov7, 推荐)**
- 调研探针（只读/透传，hook 仍活跃）：recv_hookscan1-3、recv_watch1-4、recv_this_probe
- 官方 snowluma-win32-x64.dll + slr*.tmp

> 注意：收包函数 `0x1CA6BF8` 目前链式挂了 8 个 hook（watch1-4 + this_probe + mojov5/6/7），
> 发包目标挂了 3 个（mojov5/6/7）。**全部只读观测后透传，无副作用**，QQ 全程稳定。
> 这些探针完成使命后可在下次 QQ 重启时自然清除；本轮**不做卸载**（卸载有扰动风险，且用户要求不重启 QQ）。

---

## 九、剩余工作（用户决策项 / 后续）

1. ~~**正式切换（交接 §8.3）仍未做**~~ → **已于 2026-12-13 18:37 完成并验收通过，见 §十二**（替换生产 native `.node`+`.dll`，QQ 24356 存活、采集持续增长）。
2. **uin 检测仍走 `test\uin.txt`**（9.9.38 的 `0x761094` 不是单例 getter，调用即崩）；多账号需重新定位 getter。
3. ~~**版本迁移**：收包定位（字符串锚点）与发包定位（签名+RVA 回退）均版本无关；MSF→sender 用结构签名动态扫描，不依赖固定偏移。换 QQ 版本后建议重跑 v5_verify.js 回归。~~
   → **已于 2026-12-13 18:53 落地为可机器验证的迁移流程，见 §十三**（离线定位器 + 一条命令自检 + 运行期 VERCHECK 留痕 + 发包盲挂保护）。

---

## 十、复现命令

编译（PowerShell 直接跑，勿进 Git Bash 跑 build.cmd；换前缀只改 `-DPIPE_PREFIX` 和输出名）：

```powershell
& "D:\toolchains\w64devkit\w64devkit\bin\gcc.exe" -shared -O2 `
  -I "D:/SnowLuma-v2/native/hook_dll" `
  -I "D:/toolchains/minhook/minhook-master/include" `
  -DPIPE_PREFIX=mojov7 `
  -o "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2_v7ctl.dll" `
  "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2.c" `
  "D:/toolchains/minhook/minhook-master/build/libMinHook.a" -static-libgcc
```

注入 + 三合一验证（node 用 `D:\SnowLuma\app\node.exe`）：

```powershell
& "D:\SnowLuma\app\node.exe" "D:\SnowLuma-v2\test\inject_probe.js" 25376 "D:\SnowLuma-v2\native\hook_dll\qq_hook_v2_v7ctl.dll"
& "D:\SnowLuma\app\node.exe" "D:\SnowLuma-v2\test\v5_verify.js" 25376 mojov7
```

判定输出：`RECV_REUSE_OK` → `RECV_PUSH_OK` → `ALL_OK`。万一崩了按交接文档 §8.4 恢复 SOP 处理。

---

## 十一、本轮新增 / 修改文件

**源码（已改，备份在旁）**
- `native\hook_dll\qq_hook_v2.c` —— v2.5.4：recv DUPLEX 断线重建、收包 hook `my_msf_recv`+`locate_msf_recv`、
  this 动态发现 `discover_sso_this`、发包目标 hook `my_send_target`+`send_hook_init`、obs 环形推流。
  备份 `qq_hook_v2.c.bak-20261213-1715`
  **v2.5.7/2.5.8/2.5.9 追加**：sender 双拓扑互校 + 放宽判据、this 有界等待 2s、发包入口未命中时拒绝盲挂 RVA、`VERCHECK` 自检留痕、`health_mark` 健康事件。
- **`native\injector.c`** —— v2.5.9：注入后等 `Local\SnowLumaV2Health_<pid>` 事件判定健康，结果写 `test\injector-health.log`（PASS/FAIL/UNKNOWN），失败时给出回滚指引。
- `native\hook_dll\pipe_protocol.h` —— 新增 `QPS1_FLAG_OBS_SEND 0x2`、`QPS1_FLAG_RECV_PATH 0x8`。备份同名 .bak

**编译产物**：`qq_hook_v2_v5ctl.dll`(166,591B) / `v6ctl.dll` / **`v7ctl.dll`（当前推荐）**

**测试 / 调研**
- `test\v5_verify.js` —— 三合一验证脚本（recv 复用 + 收包推流 + 发包观测 + 回归）
- `native\hook_dll\recv_this_probe.c/.dll` + `test\recv-this-probe.log` —— MSF 对象图探针（发现 sender 偏移）
- `test\recv_func_disasm.txt` —— 收包函数反汇编全文（参数布局原始依据）
- `test\scan_wrapper_recv*.py` / `identify_funcs.py` —— 离线定位脚本
- `native\hook_dll\recv_watch1-4.c/.dll` + `test\recv-watch*.log` —— 收包观测探针链
- `test\op6_verify.js` / `ssopipe_test.js` / `recv_obs_verify.js` —— 第一轮脚本（保留）
- **`test\locate_targets.py`**（新，§十三）—— 离线定位 recv/send 两个 RVA，纯读 wrapper.node
- **`test\version_selfcheck.ps1`**（新，§十三）—— 离线定位 ↔ 运行期 hook 地址一键对账
- **`test\injector-health.log`**（新，§十四）—— 每次注入的健康结论（PASS/FAIL/UNKNOWN），`version_selfcheck` 会读最后一行

> 一句话：**§五 剩余工作全部走完——收包路径接进 op6 了，this 不用等了，recv 能复用了，发包也能观测了，三合一 ALL_OK。**

---

## 十二、正式切换（生产，2026-12-13 18:17–18:37 完成）

> §8.3 「正式切换」已获用户拍板并执行完毕。本节是执行记录；§八/§九 中"生产 native 未动""切换未做"的表述已被本节覆盖。

### 12.1 切换方案

不存在"官方 DLL 不建 pipe"这一步——真正需要的是**用 v2 自己顶掉官方 native**，让 SnowLuma 每次启动就把 v2 注入器 + v2 hook DLL 装进 QQ 主进程：

- `D:\SnowLuma\app\native\snowluma-win32-x64.node` ← v2 注入器（`native\injector.c` 编出，89,960B）
- `D:\SnowLuma\app\native\snowluma-win32-x64.dll` ← v2 生产 hook（`-DPIPE_PREFIX=mojo`，169,149B，管道名 `mojo.<pid>.control/.recv`）

JS 流程是 `getAllMainProcessAsync` 列主进程 → `loadModuleManualAsync(pid, snowluma-win32-x64.dll)` 注入，所以换掉这两个文件即完成切换，**无需命令行注入、无需人工介入**，重启 QQ / 重启 SnowLuma 都不需要再补一步。

注入器原逻辑"只注入已有 `mojo.<pid>.control` 管道的 QQ"，在干净启动的新 QQ 上会死循环（无管道→不注入→无管道）。已改为"有管道 **或** 父进程名不是 `QQ.exe`"判定主进程（渲染/GPU 子进程父为主 QQ，主 QQ 父为 explorer 类）。

### 12.2 部署时踩的三个坑（都已在生产版本里修掉）

| # | 现象 | 原因 | 处理 |
|---|---|---|---|
| 1 | `Copy-Item` 报 "being used by another process" | `.dll` 被 QQ 以该路径直接 `LoadLibrary` 映射、`.node` 被 node 映射 | 先 `Move-Item` 改名（Windows 允许重命名已映射文件）再写新文件；旧文件留 `*.old-18xx` |
| 2 | kill node 后又被拉起 | 守护链 `start-hidden.vbs → launch.cmd → node` | 先杀 `cmd.exe`（launch.cmd）再杀 node |
| 3 | JS 报 `bad frame header`、握手 60s 超时 | 协议层不兼容 | 见 12.3 |

### 12.3 协议层三处硬伤（切换的真正难点）

1. **magic 必须与官方一致**。JS 的 FrameReader 硬校验 `magic === 827344977`（`0x31504851`）、`version === 1`。v2 原来用 `0x31535051`（只有自家脚本认），JS 直接判坏帧。已改 `QPS1_MAGIC = 0x31504851u`；顺带把 `test\*.js` 里的旧常量全部同步（11 个脚本，`node --check` 通过）。
2. **hello 必须服务器主动推**。JS 的 `waitForHello` 只等服务端 hello（`hello.msg`→pipeName、`hello.value0`→pid），自己不会先发。原 `control_thread` 只在收到 op1 才回 hello → 60s 超时。已改为**连入即主动发 HELLO + LOGIN**。
3. **LOGIN 的 msg 不能放文案**。`applyLoginStateFrame` 用 `frame.msg || value0` 当 uin，还要过 `isRealUin`。原来 `msg="logged-in"` → uin 变字符串 `"logged-in"` → `Login readiness rejected: reason=invalid_account_identity`，采集不启动。已改为 **msg 留空、uin 走 value0**（3 处 LOGIN 帧全改）。

### 12.4 切换后又修的 this 捕获（发包前置条件）

生产会话里 `discover_sso_this` 一直抓不到 this（日志 `sso: 还没抓到 this`），发包全部失败。原因是判据写死了旧版本形态：要求 sender 的 `[0]` 是堆上 vtable 副本。9.9.38 实测 `[0]` 就是 wrapper 内的 vtable，于是候选被自己的规则否掉。

现判据（v2.5.7）：
- **首选**：`MSF+0x130 → 子对象+0x58` 与 `MSF+0x138 → 子对象+0x70` 必须指向同一个对象，双路径互相校验后采用；
- **回退**：签名扫描（对象本身在堆 + `[1..4]` 至少两个 wrapper 代码指针）；
- 发包 MinHook 里以真实入参刷新 this（兼顾 MSF 对象重连重建）；
- `v2_sso_send` 在 this 未就绪时**有界等待最多 2s**（不再让启动期首批请求整批报错）。

实测：注入后 **+1.1s 首包即捕获**，`recvhook: this=... via MSF+0x130->+0x58 & +0x138->+0x70`。

### 12.5 验收结果（当前生产）

| 项 | 结果 |
|---|---|
| QQ 主进程 | **PID 24356**（父进程非 QQ.exe），子进程 1704/3460/13056，全程存活 |
| 握手 | control + recv 双管道 `socket_connected` → `hello_received` |
| 登录 | `uin=173****179`，**无** `Login readiness rejected` |
| rkey / 系统表情预热 | `rkeys loaded count=2`；启动期 `outcome=failed` **0 条** |
| 群/成员预热 | `groups=49/49 members=43219 failed=0` |
| 采集 | `messages` **452,485 → 452,721**（18:37 起持续增长，2 分钟 +50 条） |
| 回包 | 发包业务正常（`sso: sent rid=1..n`，`SsoGetGroupMsg` 等拿到 391B 级真实回包） |
| 注入器健康校验 | `injector-health.log` 记录 **PASS**（recv+send 均就绪） |

部署文件（当前生产）：

```
D:\SnowLuma\app\native\snowluma-win32-x64.node   93,141B   v2.5.9 注入器（含健康校验）
D:\SnowLuma\app\native\snowluma-win32-x64.dll   170,764B   v2.5.9 hook（含 VERCHECK + health 事件）
```

> v2.5.9 追加：注入器健康校验。DLL 只有 recv+send 两个 hook 都装上才置位 `Local\SnowLumaV2Health_<pid>`，
> 注入器等 10 秒读结果并写 `test\injector-health.log`（PASS / FAIL / UNKNOWN）。实测一次新 QQ 注入：
> `2026-12-13 19:04:11 PID=26100 PASS recv+send hook 均已就绪`。

### 12.6 回滚（一条命令级别）

```powershell
# 1) 停服务（顺序不能反：先 cmd 后 node）
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | ? { $_.CommandLine -like '*SnowLuma*' } | Stop-Process -Force
Get-CimInstance Win32_Process -Filter "Name='cmd.exe'"  | ? { $_.CommandLine -like '*launch.cmd*' }    | Stop-Process -Force

# 2) 还原官方 native（备份目录里有原 .node + .dll）
Move-Item "D:\SnowLuma\app\native\snowluma-win32-x64.dll"  "D:\SnowLuma\app\native\snowluma-win32-x64.dll.v2bak"  -Force
Move-Item "D:\SnowLuma\app\native\snowluma-win32-x64.node" "D:\SnowLuma\app\native\snowluma-win32-x64.node.v2bak" -Force
Copy-Item "D:\SnowLuma-v2\native\pre-v2switch-20261213-181940\snowluma-win32-x64.node" "D:\SnowLuma\app\native\" -Force
Copy-Item "D:\SnowLuma-v2\native\pre-v2switch-20261213-181940\snowluma-win32-x64.dll"  "D:\SnowLuma\app\native\" -Force

# 3) 重启 QQ + 服务
Stop-Process -Name QQ -Force; Start-Process "D:\233-offload\qq937-full\Files\QQ.exe"
Start-Process explorer.exe '"D:\SnowLuma\start-hidden.vbs"'
```

`test\rollback-to-official.ps1` 只恢复 `.dll`，**`.node` 也要一起还原**，否则新注入器还会去注入官方 DLL。

### 12.7 已知遗留

1. 新起的 QQ 进程里仍找不到 `slr*.tmp` 模块（`sso: 没找到 slr*.tmp`），回包走 v2 自带 ctx（`v2_own_handler`），实测 391B 回包正常；若后续 QQ 版本改动需重跑 `v6_verify.js`。
2. `native\*.dll.old-18xx` 共 9 份中间版本（每份 ~169KB）只是备份，可随时删；`pre-v2switch-20261213-181940\` 与 `official-node-backup\` 必须留。
3. 生产期间**不要**跑 `v5_verify.js`/`v6_verify.js`——它们会抢占同一个 `recv` 管道、与 JS 抢数据。生产验收只看 `snowluma.log` + DB 增长 + `crash-guard.log`。

---

## 十三、版本迁移（自检工具链，已落地）

### 13.1 一句话

换 QQ 版本后**不用再人工找地址**：先跑离线定位器，两条 RVA 都能找出来 → 直接沿用同一个 DLL；找不到就是定位规则要更新，此时生产 DLL 会**拒绝盲挂**而不是把别的函数当发包入口崩掉。

### 13.2 三条定位链的版本相关性

| 目标 | 定位方式 | 是否依赖固定偏移 | 换版本失效时表现 |
|---|---|---|---|
| 收包函数（MSF recv） | `.rdata` 字符串 `"MSF recv seq:"` → `.text` 里唯一的 `lea reg,[rip+disp]` 引用 → `.pdata` 二分求函数起始 | **否** | `recvhook: locate failed`，不注入、不影响 QQ |
| 发包函数（SendSSORequestInternal） | 44 字节 prologue 特征 `55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC F8 01 …` | **否**（特征优先）；`0x7816B0` 只在特征未命中时作为候选，且**必须先通过入口字节校验** | 校验不过 → `发包入口定位失败`，只停发包，采集照常 |
| MSF → sender(this) | 首选 `MSF+0x130→+0x58` 与 `MSF+0x138→+0x70` 双路径互相校验；回退时全量扫 MSF 0x0–0x200 + 一级子对象，用「对象在堆 + [1..4] 至少两个 wrapper 代码指针」结构签名识别 | **快速路径有固定偏移，但有等价的结构化回退** | 两条都不中 → `this=0`，发包等待 2s 后报错，采集不受影响 |

`slr*.tmp + 0x1590`（官方回包 ctx）仍带固定偏移，但它只是"混合模式"的优化项：新进程里常找不到该模块，走自带 ctx 已验证可用（391B 回包正常），所以不构成迁移阻塞。

### 13.3 工具一：离线定位器（纯读文件，3 秒）

```powershell
python D:\SnowLuma-v2\test\locate_targets.py
# 可选：指定别的 wrapper.node
python D:\SnowLuma-v2\test\locate_targets.py "D:\...\resources\app\wrapper.node"
```

当前 9.9.38-55173 实测输出（可作为基线）：

```
image size   : 0x77D5000
build stamp  : 0x6B0D3F31
[recv] marker rva : 0x489C574
[recv] xref sites  : 0x1CA6CA1
[recv] function rva: 0x1CA6BF8  prologue=5541574156415541545657534881ec28
[send] sig hits    : 1 0x7816B0
结论：recv=OK send=OK
```

新版本跑出来只要 `recv=OK send=OK`，**同一个 DLL 直接能用**（注入代码里没有任何"只能用 9.9.38"的硬编码）。

### 13.4 工具二：一条命令自检（离线 ↔ 运行期对账）

```powershell
pwsh -NoProfile -File D:\SnowLuma-v2\test\version_selfcheck.ps1
```

它做三件事：离线算 RVA → 取 QQ 主进程里 `wrapper.node` 基址算出期望绝对地址 → 与 `crash-guard.log` 里真实装上的 `recvhook/sendhook target` 比对。当前结果：

```
项   离线RVA   期望绝对       实际           结论
recv 0x1CA6BF8 0x7FFE07A16BF8 0x7FFE07A16BF8 MATCH
send 0x7816B0  0x7FFE064F16B0 0x7FFE064F16B0 MATCH

VERCHECK=PASS：该版本可迁移（离线定位与运行期 hook 一致）。
```

### 13.5 运行期留痕（VERCHECK）

DLL 每次注入会在 `crash-guard.log` 开头写一行，便于任何时候回查"这次到底挂在哪"：

```
[8411046] recvhook: installed target=7ffe07a16bf8 enable=0
[8411046] VERCHECK recv_rva=0x1CA6BF8 send_rva=0x7816B0 OK
```

任一项定位失败会写 `VERCHECK recv=missing send=ok NOT-READY` 之类，一眼能看出是收包还是发包失配。

### 13.6 换版本 SOP（4 步，不停 QQ 也能先做前两步）

1. **先离线定位**（QQ 可以照常跑，纯读文件）：`python test\locate_targets.py "<新版本 wrapper.node 路径>"`。
2. 看结论：`recv=OK send=OK` → 继续；任一 `FAIL` → 先用 `test\recv_func_disasm.txt` 那套方法重新找锚点/特征，改 `qq_hook_v2.c` 里的 `marker` 或 `SSO_SIG`，重编。
3. **替换 + 重启**：按 §12.6 的顺序停服务 → 换 `.dll`（`.node` 不用换，注入器与版本无关）→ 重启 QQ → 启服务。
4. **验收**：`version_selfcheck.ps1` 出 `VERCHECK=PASS`；`crash-guard.log` 有 `VERCHECK ... OK`；`snowluma.log` 无 `Login readiness rejected`；DB 持续增长。

> 迁移期**不要**跑 `v5_verify.js`/`v6_verify.js`（会抢 recv 管道）；用上面的自检 + 生产日志判断。


---

---

## 十四、大版本升级预案

> 版本号本身与我们无关（代码里没有"只支持 9.9.38"的硬编码）。真正会坏的只有三件事：
> ① `wrapper.node` 还在不在、② 收包分发与发包入口的"锚"还在不在、③ 注入后的管道 + 帧协议有没有被官方改掉。

### 14.1 四档风险与判定信号

| 档 | 情况 | 判定信号（最先看到的地方） | 处置 | 预估耗时 |
|---|---|---|---|---|
| 1 | 只是 RVA/布局变了 | `locate_targets.py` 仍给 `recv=OK send=OK`，但 RVA 与基线不同 | 换同一个 DLL、重启，`version_selfcheck` 出 PASS | 5 分钟 |
| 2 | 函数改名/挪段、MSF 对象图变化 | `recv function rva: NOT FOUND`；或注入后 `VERCHECK recv=missing`、`this=0` | 用 `recv_func_disasm.txt` 那套方法重新找锚点/特征 → 改 `marker`/`SSO_SIG` 重编 | 半天 |
| 3 | 架构变化（SSO 挪进程 / 换 IPC / 不再 Electron+node） | 注入成功但没有任何 recv 帧；管道名对不上；JS 一直 `awaiting login` | 重新定注入点与管道契约，帧协议对齐 JS | 1–3 天 |
| 4 | 帧协议/握手契约变了 | JS 报 `bad frame header`、`waitForHello` 超时、`Login readiness rejected` | 先 diff 官方 DLL 的常量（magic/version/op/hello 语义）再改 | 不确定 |

档 4 是唯一"自检发现不了、只能靠现象定位"的：所有判据都要拿官方 DLL 的字符串/常量做对照。

### 14.2 升级前的正确顺序

1. **备份**新老两版 `wrapper.node`，保留 `native\pre-v2switch-20261213-181940\` 与 `official-node-backup\` 不动。
2. **离线预判**（QQ 可以照常跑）：`python test\locate_targets.py "<新版本 wrapper.node>"`。`recv=OK send=OK` 才继续。
3. **灰度**：只换 `.dll`（`.node` 注入器与版本无关，除非 JS 调用约定变了）。
4. **重启 QQ + 服务**，然后看三处证据：
   - `test\injector-health.log` 出现 `PASS`
   - `crash-guard.log` 出现 `VERCHECK recv_rva=… send_rva=… OK`
   - `snowluma.log` 无 `Login readiness rejected`、`outcome=failed` 为 0
5. 任一不过 → 按 §12.6 回滚（`.node` 和 `.dll` 一起还原）。

### 14.3 现在有的护栏 / 还缺什么

**已有：**
- 离线定位 + 一键对账（§十三）：不需要注入就能判断新版本能不能用。
- 运行期 `VERCHECK` 留痕：每次注入都写清挂在哪两个 RVA。
- 注入器健康校验（v2.5.9）：DLL 只有 recv+send 两个 hook 都装上才置位 `Local\SnowLumaV2Health_<pid>`，注入器等 10 秒读结果，并写 `test\injector-health.log`：
  - `PASS` = 两个 hook 都就绪；
  - `FAIL` = 注入了但 hook 没全就绪（版本不支持，提示回滚）；
  - `UNKNOWN` = health 事件都没出现（DLL 没跑起来）。
  这样"注入成功但采集没起来"不会再静默。
- 发包盲挂保护：特征未命中且 RVA 入口字节不符时**拒绝挂**，只停发包、不崩 QQ。

**还缺：**
- **没有自动降级**。v2 顶掉了官方 DLL，一旦初始化失败采集就停，需要人按 §12.6 回滚。要做成自动回退，得让注入器在健康校验失败时改加载官方 DLL，但两条实现会争同名管道，属于要单独设计的事。
- **uin 仍读 `test\uin.txt`**（§九.2 未做）。这是全链路里唯一还依赖固定地址的地方，比 RVA 更脆；大版本换账号模块时最先坏。

### 14.4 升级当天 30 分钟清单

```
[ ] 备份 wrapper.node（新版 + 旧版）
[ ] python test\locate_targets.py "<新 wrapper.node>"     → recv=OK send=OK ?
[ ] 停服务（先 cmd 后 node）→ 换 .dll → 重启 QQ → 启服务
[ ] pwsh test\version_selfcheck.ps1                        → VERCHECK=PASS + HEALTH=PASS ?
[ ] Get-Content test\injector-health.log -Tail 1           → PASS ?
[ ] snowluma.log 搜 "Login readiness rejected"            → 0 条 ?
[ ] messages.db 计数 90 秒前后对比                          → 有增长 ?
[ ] 任一不过 → 按 §12.6 回滚
```


---

## 十五、v2.4.4：手动映射注入器 + unload 实现

### 15.1 做了什么

`injector.c` 从 2.4.3 的“只有 LoadLibraryW 一条路”升级为：

- `loadModuleManualAsync` **默认手动映射**：自己解析 PE32+ → 远程 `VirtualAllocEx` 优先按 ImageBase 落位 → 本地组图（section 拷贝 + `.reloc` 的 `IMAGE_REL_BASED_DIR64`）→ 解析导入表 → 一次 `WriteProcessMemory` → 模拟 TLS → 调入口。
- 手动映射失败**自动回退 LoadLibraryW**，并在 `test\injector-health.log` 记一行 `MAP_FALLBACK 手动映射失败(<原因>)`。宁可被看见，也不能注不进去。
- `unloadModuleManualAsync` 真正实现（2.4.3 是直接抛异常）：
  手动映射路径 = 调导出 `snowluma_prepare_unload_v1`（置 `g_running=0`）→ 连一下 `mojo.<pid>.control/.recv` 解开 `ConnectNamedPipe`/`ReadFile` 阻塞 → 补一次 `DLL_PROCESS_DETACH`（让 MinHook 拆 trampoline）→ 等 2s → `VirtualFreeEx` 整块释放；
  LoadLibrary 路径 = 远程 `FreeLibrary(base)`。
- 版本号全链改 2.4.4：`VERSION`、`README.md` 标题与版本表、`injector.c` 头注释 / `version` 导出 / `Init()` 字符串。

**效果**：注入后目标进程 `Get-Process ... .Modules` 里查不到 `qq_hook_v2_prod.dll`（实测 `MODULE_IN_PEB=0`），PEB 模块链干净。

### 15.2 三个把注入搞崩的坑（都实测踩到了）

这三个是这轮真正的收获，任何一个没修都会表现成“注进去 → 目标进程静默消失”。

**① 远程调用壳的栈对齐（`0xC0000005`）**

壳代码原本是 `mov rcx,arg; mov edx,1; xor r8d,r8d; mov rax,fn; call rax; ret`。线程入口处 `RSP % 16 == 8`，直接 `call` 会让被调函数以 `RSP % 16 == 0` 进入，违反 x64 ABI —— mingw CRT 里一条 `movaps` 就 AV。

修法：调用前 `sub rsp, 0x28`（32B 影子空间 + 8B 对齐），返回后 `add rsp, 0x28`。修完 `TlsAlloc`、TLS 回调、`DllMain` 全部一次过。

**② 系统 DLL 基址并非跨进程一致**

一开始按“kernel32 在每个进程同一基址”直接把本地 `kernel32!TlsAlloc` 地址丢给目标执行 → 目标线程以 `0xC0000005` 退出。

修法：`sl2_remote_fn()` 做本地地址 → 所属模块（本地 Toolhelp 快照）→ 目标进程同名模块基址（目标 Toolhelp 快照）+ 同偏移。导入表也改成写**目标进程的地址**，不再照抄本地 `GetProcAddress` 结果。这样即使 ASLR 让两边基址不同也成立。

**③ 导出表 RVA 不能当文件偏移**

`unload` 要从磁盘 DLL 读 `snowluma_prepare_unload_v1` 的 RVA，原实现直接 `buf + VirtualAddress`。这个 DLL 的导出目录 RVA 是 `0x123000`，而文件只有 170,764B —— 越界读，直接崩在宿主进程里（表现为“点 unload 就把自己弄死”）。修法：所有 RVA 经 `sl2_rva2off()` 按节表换算成文件偏移。

**附带修的**：`unload` 的 `OpenProcess` 少要 `PROCESS_VM_WRITE`，导致 DETACH 的 `WriteProcessMemory` 报 `gle=5`，DETACH 从来没发出去，随后整块释放正在跑的镜像 → 目标进程死。补上 `VM_WRITE|VM_READ` 后闭环。

### 15.3 TLS 处理（这是手动映射和 LoadLibrary 的真正差别）

加载器会给模块分配 TLS 索引并写进 `IMAGE_TLS_DIRECTORY.AddressOfIndex`，再按 `AddressOfCallBacks` 逐个回调。手动映射没有这一步，必须自己补：

1. 远程调目标进程的 `TlsAlloc` 拿槽位（经 ② 的重定位）；
2. `WriteProcessMemory` 把槽位号写回镜像的 `AddressOfIndex` 位置；
3. 再按顺序调回调（本 DLL 3 个：`__dyn_tls_init` 等）；
4. 最后调入口 `DllMainCRTStartup(base, DLL_PROCESS_ATTACH, 0)`，要求返回非 0 且**不是** `>= 0xC0000000` 的异常码。

实测 `tlsIdx=39`，3 个回调全过，`DllMain` 正常置位 health 事件。

### 15.4 验证过程

| 步骤 | 靶子 | 结果 |
|---|---|---|
| 本地映射复现器（`test\local_mapload.c`） | 自身进程 | `entry returned 1`，证明组图/重定位/导入逻辑本身正确 |
| 最小测试 DLL（`test\sl2_test_dll.c`，带 TLS 探针与心跳线程） | notepad | 注入→`attach` 落盘、`tlsHits=1`、心跳 22 次→`unload`→进程存活、心跳停止 |
| 真实 `qq_hook_v2_prod.dll` | notepad | 注入成功、`prepare_unload` RVA=`0x52F0`、`DETACH ec=0x1`、释放后进程存活（health=UNKNOWN 属预期：notepad 里找不到 QQ 版式） |
| **生产 QQ** | `QQ.exe` pid <pid> | `PASS [manual-map] recv+send hook 均已就绪`，`MODULE_IN_PEB=0`，登录 `uin=173****179`，双管道 hello，`groups=49/49 members=43219 failed=0`，DB 25s 增 14 条 |
| 只重启采集（不动 QQ） | 同上 | 走 `method="reconnect"`（日志 `already has SnowLuma pipe; will reconnect`），**没有二次注入**，health 日志无新增，采集立即恢复 |

### 15.5 生产部署与回滚

- 新 `.node` 105,058B（2.4.4）；`.dll` 仍是 v2.5.9 170,764B，**这轮没动 DLL**。
- 备份：`D:\SnowLuma\app\native\snowluma-win32-x64.node.old-20261213-2015`（93,141B，2.5.9 注入器）。
- 换文件仍必须先 `Move-Item` 改名再写新文件（已映射的文件不能直接覆盖）。
- 重启顺序：先杀 `cmd.exe`（`launch.cmd`）→ 再杀 `node`；QQ 需整体退出再启动，才会触发全新注入（QQ 里已有管道时 JS 走 reconnect，不会调 `loadModuleManualAsync`）。
- 回滚：`Move-Item` 回 `*.node.old-20261213-2015` → 重启采集 → 若 QQ 里已是手动映射镜像，重启 QQ 一次即可清干净（手动映射的镜像 `FreeLibrary` 无效，`unloadModuleManualAsync` 是唯一正确路径）。

### 15.6 仍然存在的边界

- **卸载是“尽力而为”**：`prepare_unload` + DETACH + 释放的窗口里，若还有线程在被释放的代码上跑，进程会挂。生产上卸载 QQ 里的 hook 没有实际意义（直接重启 QQ 更干净），所以 `unload` 只用于测试与灰度试注入。
- **只有自己注入的模块能卸**：`g_loaded` 表按 pid 记录 base/方式，进程重启后记录即失效（这是有意的，避免误卸别人的模块）。
- **手动映射的镜像不受系统异常处理登记**：崩溃时 WER 看不到模块名，排障只能靠 `injector-health.log` 与 `unload-debug.log`。


## 2026-12-14 21:16 维护窗口（P0-1 / P0-2）

**P0-1 在线升级演练：通过**

- 发布 `v2.4.5`：资产 `SnowLuma-v2.4.5-win-x64-lite.zip`，6,910,352 B，匿名 API `digest=sha256:aa22ea57…52b3c` 与本地一致；HTTP 取首四字节 `50 4B 03 04`（重试 3 次中 2 次成功，1 次 `Recv failure`，属 GitHub 链路抖动）
- 停机：21:16:40 → 21:17:09，共 29 秒
- 应用结果：日志 `[Update] 已更新至 v2.4.5`；`release.json`/`package.json` = 2.4.5；前端 `router-_TYMdJui.js` 内 `version:`2.4.5``
- 运行验收：`login detected PID=7364`、warmup `groups=49/49 members=43217 failed=0`、`messages.db` 连续增长、采集只有一组进程（24636 + 子 25824）
- 回滚备份：`D:\SnowLuma\backup\{native,config,root}-20261214-2113`

**P0-2 生产 unload 演练：阻塞，未执行**

- 阻塞链：①`Get-Process -Module` 对 QQ 返回 0 项、`Get-CimInstance Win32_Module` 不可用，模块表读不到；②注入器未把 DLL 基址落盘；③应用重启后内存中的 base 丢失 → `unloadModuleManualAsync(pid, base)` 无参可传
- 靶子复验（notepad）：`LOAD base64=8270708736` → 心跳 22 beats → `UNLOAD=ok` → beats 25→26 后停止、进程存活；health 记录 `UNLOAD manual-map 已卸载（prepare_unload + DETACH + 释放）`。结论：unload 实现可用，缺的是生产侧基址来源
- 拆出 P1-1：注入器返回并持久化 base；补一个只读 `MODULE_IN_PEB` 探测接口

**窗口期副产物**

- 发现 QQ 19:49 自重启实例（pid 27892）带进程保护：手动映射 `TLS 回调` 失败 → 回退 LoadLibraryW → `CreateRemoteThread`/`VirtualAllocEx` 均失败，`taskkill` 报 handle invalid，无法注入也无法结束
- 08 点后日志单文件涨到 309 MB（TRACE 级），仅启动时归档 → 建议运行期轮转或默认 `info`

## 2026-12-17 注入时机门控（v2.4.6 前置）

### 背景与关键修正：12-15 的天两次 QQ 崩溃不是注入时机问题

- 复核事件日志：12-14 19:49:43 pid 17468 崩在 `ntdll+0x79a64`；12-15 19:48:17 pid 24784 与 19:51:14 pid 32792 两条 WER 的「错误偏移」都是 `0x2e8942707`（模块 unknown）。
- 解析 `QQ.exe.32792.dmp`（50,411,889 B）：
  - 异常码 `0xc0000005`，`Rip=ntdll+0xa14c9`（`KiUserExceptionDispatcher+0x29`），`Rsp=0x182e001000` = 线程 19208 的栈底，栈区间 `0x182e001000..0x182e800000`（8,384,512 B）**用尽**；
  - 栈上检出 **3273 个嵌套 CONTEXT**（步长 0xA00），3272 层的保存上下文完全一致：`Rip=0x2e8942707`（不在任何已加载模块）、`Dr0=wrapper+0x7816b0`（= `g_ssoTarget`）、`Dr7=0x401`、`EFlags=0x10206`（含 RF=0x10000）；
  - 栈上同时有 3272 组 `RtlRaiseException` / `KiUserExceptionDispatcher` 帧。
- 结论：真实形态是**异常分发递归导致栈溢出**——在坏地址 `0x2e8942707` 上抛了访问违例，之后异常链里某个环节把同一上下文反复丢回 `KiUserExceptionDispatcher`（等价于返回 `EXCEPTION_CONTINUE_EXECUTION` 重跑同一条指令），3272 层后栈穿。**与注入先后无关**（稳定实例 34572/27104 的注入时延分别是 ~3s 与 ~38s，刚好各占一头）。具体是哪个处理器在重入尚未确证（候选：`crash_guard_veh` 在 VEH 里 `longjmp`、`sso_veh` 的 Dr0+RF 路径、QQ 自身异常链），列为 P1 待查。

### 注入前探测（已实现并部署）

- `native/injector.c` 新增 `sl2_loader_initialized()` + `sl2_wait_loader_ready(pid, hProc, 10000, …)`：
  - `NtQueryInformationProcess(ProcessBasicInformation)` 取 PEB → `PEB->Ldr (+0x18)` → 读 `Ldr.Initialized (+0x4)`，外加 `sl2_module_base_by_name(pid, L"kernel32.dll")` 非 0；
  - 返回 1=就绪，0=等满 10s 仍为 0（`Ldr.Initialized=0 kernel32=0`），-1=目标已退出；
  - `SL2_LoadModule`：`ready==1` 才走 `sl2_manual_map`；`ready==0` 跳过并直接回退 LoadLibraryW，health 记 `MAP_FALLBACK 加载器未就绪，跳过手动映射（…），直接 LoadLibraryW`；`ready<0` 直接抛错不注入；stderr 打 `[injector] preflight pid=… ready=… waitMs=…`。
  - 读不到 PEB（`NtQueryInformationProcess` 失败）时按“未知→就绪”处理，保持旧行为不变。

### 验证证据

| 场景 | 结果 |
|------|------|
| `test/preflight_node.js` | `VERSION: 2.4.4` / 导出齐全 / `PIDS: [27104]` / `PREFLIGHT_OK` |
| notepad 冒烟（正常，已就绪） | `[injector] preflight pid=16996 ready=1 waitMs=0 ok`；LOAD base64=8270708736、attach tick 落盘、beats 23→27、`UNLOAD=ok`、进程存活且心跳停止 |
| 挂起态 notepad（模拟未就绪，pid 8112） | `preflight pid=8112 ready=0 waitMs=10000 等待 10000ms 仍未就绪(Ldr.Initialized=0 kernel32=0)` → 日志 `MAP_FALLBACK 加载器未就绪，跳过手动映射…直接 LoadLibraryW`，全程未进 `sl2_manual_map` |
| 生产部署 | 新 `.node` 107,757 B sha256 `7778FAF30FBF4237823741ADD4087C1830153682BEE223F10EB04633772D3D2A`；旧文件改名 `snowluma-win32-x64.node.old-20261217-191147`；重启采集 19:11:44→19:11:51（约 7 秒） |
| 生产验收 | 日志 `PID=27104 already has SnowLuma pipe; will reconnect`（`existing_pipe method="reconnect"`，无二次注入）、`login detected: PID=27104 UIN=1731603179`、`member warmup completed: groups=49/49 members=43235 failed=0`、`messages.db` 最新消息距 now 1s |

### 回滚

`Move-Item D:\SnowLuma\app\native\snowluma-win32-x64.node.old-20261217-191147 D:\SnowLuma\app\native\snowluma-win32-x64.node` → 重启采集（只重启采集不重启 QQ 走 reconnect）。


## 2026-12-17 晚 2.5 续查：移除 Dr0+VEH（hook DLL v2.6.0）→ 崩溃复现，证明与 sso_veh 无关

### 本轮新证据（只读）

- ntdll 反汇编（EAT + .pdata）：`0x52310` 起是未导出的 `RtlDispatchException(ExceptionRecord, ContextRecord)`（RCX=ER, RDX=CTX）——`0x52371 call 0x79a54(ER,CTX,0)` 调 VEH 列表；`0x52376 test al,al; jne 0x52639`；`0x52639` 是「已处理」分支：`bl=1` 后再 `call 0x79a54(ER,CTX,1)` 并 `mov al,bl` 返回 1 → KiUserExceptionDispatcher 拿 TRUE → RtlRestoreContext。**说明链上确有 handler 对这条 AV 回了 EXCEPTION_CONTINUE_EXECUTION**。
- 32792 转储层结构复核：每层 0xA00 字节 = CONTEXT@C（Dr0=wrapper+0x7816b0、Dr7=0x401、EFlags 0x10206 带 RF）→ C+0x4F0 是 EXCEPTION_RECORD{0xc0000005, ExceptionAddress=0x2e8942707, NumberParameters=2, info=[0,0x10]}；RSP=C+0x720；那第 3273 个「异常 CONTEXT」（Rip=ntdll+0x5234e）其实是同一 dispatch 函数内部的现场，不是另一 handler。
- 178 个模块全量导入扫描：带 AddVectoredExceptionHandler 的只有 glib（libglib-2.0-0.dll，VEH 0x180094f00：IsDebuggerPresent==0 时只会返回 0=CONTINUE_SEARCH，已排除）、QQNT.dll（字符串动态解析，同时导入 RemoveVectoredExceptionHandler，未定）、apphelp（系统库）。
- 12-17 的 QQNT.dll 里 AddVectoredExceptionHandler 字符串只出现在一张 API 名表里（无 lea 交叉引用，应是运行时按名解析）。

### 防御性修复：hook DLL v2.6.0（删 Dr0+VEH）

- `native/hook_dll/qq_hook_v2.c` 删除 `sso_arm_thread / sso_arm_all / sso_veh / sso_watcher`+`g_ssoHits`；`sso_init` 不再 AddVectoredExceptionHandler(1, sso_veh)、不再写任何线程 Dr0/Dr7；`forward_thread` 不再自武装；this 捕获只靠 `my_send_target` detour（MinHook，a1）+ `discover_sso_this`（MSF 拓扑）。
- 构建：`dist/build-v260/qq_hook_v2.dll` 169,255 B，sha256 `A81AD9B7AF2DBDA763864668AC1B05731CBDBA91EAEEEF7F8CE682FE485DD166`（gcc 无 warning）。
- 部署：停采集 → 停 QQ → 备份 `snowluma-win32-x64.dll.old-20261217-194227`（170,764 B）→ 换新 dll → 起 QQ → 起采集（`Start-Process D:\233-offload\qq937-full\Files\QQ.exe`；`Start-Process explorer.exe '"D:\SnowLuma\start-hidden.vbs"'`）。
- 验收（19:42:42）：`PID=20664 PASS [manual-map] recv+send hook 均已就绪`；`VERCHECK recv_rva=0x1CA6BF8 send_rva=0x7816B0 OK`；`sso: target=… （v2.6.0 无 Dr0/VEH，this 由 sendhook/recv 拓扑抓）`；**`sendhook: this=1d05c950000`**（日志里第一次出现 sendhook 抓到 this）；warmup 48/49 member=41571 failed=1。

### 关键反证：换完 dll 后 19:43:32 QQ 又崩了（同形，但 Dr0~Dr7 全 0）

- 新转储 `QQ.exe.20664.dmp`（48,262,736 B），pid 20664 创建 19:42:34 → 存活 58 秒崩。
- 异常 `0xc0000005`，ExceptionAddress=`0x316f12487`（不是旧的 0x2e8942707），nparams=2，info=[0,0x10]；崩溃线程 13180，栈 `0xc81001060` 起 0x7fefa0（8.38MB）。
- 同形：`0x316f12487` 在栈上出现 **9798 次**（每 0xA00 块 3 次，步长与 32792 完全一致）；CONTEXT 指纹一样（Rbx=Rip-0x17、Rcx=Rsp+0x70、R8=2、R9=0x40、R11=-1、Rsi=R14、R12=Rsi+0x10、EFlags=0x10206 含 RF）。**Dr0/Dr1/Dr2/Dr3/Dr6/Dr7 全为 0**，且本进程没注册 sso_veh → 说明异常分发递归与我们的 Dr0/VEH 无关。
- 四次崩溃进程 uptime：17468→216s（12-14 19:46:17→19:49:52）、24784→15s、32792→93s、20664→59s；**都是启动后 1–4 分钟内**（登录/warmup 前后）——像启动期某个动作触发，不是随机时刻。
- 新转储栈上模块分布：ntdll/combase/QQNT.dll/wrapper.node/initIpc_x64.node/UIAutomationCore.DLL/aiep_sbox.dll/shiply-pcqq.node/QQ.exe…；栈上有 QLogger weblog 行 `[I][2026-12-17 +8.0 19:43:23.706][20664, 13180][00000][weblog.xlog:0, ][electron][1797507803706][Main][QLogger][ipc-apis/initNTB…]`（崩前 9 秒该线程在 ipc-apis 初始化路径）。旧 32792 转储是 AudioFoundation 链（AudioRenderer_Handler…）→ 崩的线程/子系统每次不同。
- 19:45:29 重新拉起 QQ（pid 18956）：`PASS [manual-map]` → warmup `49/49 members=43238 failed=0` → 19:47:04 仍存活、DB 最新消息距 now 1s。

### 当前判断与下一步

- 排除：注入时机（12-17 早先）、Dr0+sso_veh（本轮删除后崩溃照样复现）。
- 待查：坏地址同一 boot session 内多个进程相同（0x2e8942707）、换 session 变（0x316f12487）；候选：QQNT.dll 自己注册的 VEH、UIAutomationCore、启动期某个 handler 对 AV 回 CONTINUE_EXECUTION。后续可在 hook DLL 加只读 first-chance 记录环取证。

### 回滚

`Copy-Item D:\SnowLuma\app\native\snowluma-win32-x64.dll.old-20261217-194227 D:\SnowLuma\app\native\snowluma-win32-x64.dll -Force` → 重启 QQ + 起采集。

### 补充线索（19:5x）：四份转储里都有豆包的 aiep_sbox.dll，最外层递归帧就在它里面

- 转储模块表：17468/24784/32792/20664 **全部**加载了 `C:\Users\123\AppData\Local\Doubao\Application\app\sbox\x64\aiep_sbox.dll` + `aiep_ipc.dll`（豆包客户端沙箱模块，注入在 QQ 进程里）；当前存活的 QQ 18956 也加载着两者（160 个模块）。
- 新转储 20664 最外层（最高地址、最早）递归帧的返回地址符号化：`aiep_sbox.dll+0x74de4 / +0x15c82 / +0xec8f / +0x1b4dd / +0x3497 / +0x13a11 / +0x5c19`，紧挨着第一个 EXCEPTION_RECORD（0xc817fa230：0xc0000005, addr=0x316f12487, nparams=2, info[1]=0x10）——说明崩溃线程在进入递归前正跑在 aiep_sbox 的代码里。
- 线程栈最老一侧（栈顶）帧：QQ.exe（+0xf92bf/+0x1463ba/+0x17ed68…）→ kernel32 → ntdll → aiep_sbox；`aiep_sbox.dll` 文件大小 788,880 B，mtime 2026-12-15 19:18:20，导入表只有 `RaiseException / UnhandledExceptionFilter / SetUnhandledExceptionFilter`（没有 AddVectoredExceptionHandler）。
- 假设：QQ 每次都是由豆包宿主进程树里的 PowerShell 启动（父进程是本工具），所以必被注入 aiep_sbox。下一步实验：从 explorer / 计划任务旁路拉起 QQ，检查模块表里 aiep_sbox.dll 是否消失，再观察是否还崩。

### 12-18 19:03 又一次同款崩溃（第 5 次，55 秒）

- 19:02:46 启动 QQ（pid 25252）→ 19:03:10 注入 PASS、warmup 49/49 failed=0（19:03:29）→ **19:04:05 崩溃**（存活 55 秒），新转储 `C:\Users\123\AppData\Local\CrashDumps\QQ.exe.25252.dmp`（48,636,074 B）。
- 加上 12-14 17468(216s)、12-15 24784(15s)/32792(93s)、12-17 20664(58s)，五次崩溃的存活时长全部落在 15–216 秒，仍集中在上电后一分钟左右。
- 19:05:06 重启 QQ（pid 22964）→ 19:05:28 注入 PASS → 19:05:52 warmup 49/49 members=43241 failed=0 → 19:07:16 仍存活、DB 最新消息距 now 9 秒、近 3 分钟 17 条。**同一二进制、同一环境，第二次拉起就稳**——进一步指向启动期一次性竞态，而不是确定性缺陷。

## 2026-12-18 晚 补档器落地 + 13.2 小时离线空洞回补完成

### 背景

- QQ 于 12-18 05:48:49 断开（OneBot session closed，无崩溃转储，属正常掉线/休眠），19:03 恢复采集；期间约 13.2 小时消息未入库。
- 本次登录的内置 historySync 被跳过：`login history sync skipped because roster warmup was incomplete: friendsLoaded=false groupsLoaded=true`（19:05:52）→ 需要外部补档。

### 补档器（新脚本 `dist/backfill-gap.cjs`）

- 原理：OneBot WS（127.0.0.1:3001，access_token 鉴权）逐群调 `get_group_msg_history`（count=200，reverse_order=true），用上一页最老一条的 message_id 作锚点向旧翻页，直到最老消息 ≤ gap 起点；服务端 `storeHistoryEvent` 会把拉到的消息写入 messages.db，按 message_hash 去重。
- 限速：每调用间隔 1.5s，单调用超时 90s，单群最多 40 页；运行日志 `test/backfill-gap.log`。
- 用法：`node dist/backfill-gap.cjs <GAP_START_epoch> [GAP_END_epoch]`（默认 1797544129 → 1797591780，即 12-18 05:48:49 → 19:03:00）。

### 执行结果（19:46:18 → 19:56:26，约 10 分钟）

- 49/49 群扫描完成，共 71 次调用；唯一超时群 1094698792 单独重试成功（其最新 200 条已回溯到 11-04，gap 内 0 条，为静群）。
- gap 内条数 **2500 → 5282**（+2782，登录时漫游推送已自带 2500）；DB total 494,475 → 501,147。
- 最终小时分布（05→19 时）：4/30/108/187/264/487/1139/605/360/287/385/440/354/592/40，全时段无空洞。
- 活跃群补穿验证：757359448 gap 内 1251 条（05:51:24→19:02:47）、1026793371 1037 条、691159861 688 条、1074053064 482 条（05:49:18 起）。
- 补档期间采集不受影响：QQ 22964 持续存活，补档结束时最新消息距 now -4s、近 3 分钟 34 条。

### 备注

- 私聊未在本次回补范围（好友 roster 未加载，friendsLoaded=false；get_friend_msg_history 可用但需好友列表）。
- 后续可把本脚本挂进「采集恢复后自动补档」流程：以 DB 最后一条消息时间为 GAP_START 自动触发。

## 2026-12-20 aiep_sbox 旁路实验：假设被否证（第 6 次崩溃也不带 aiep）

### 对照实验（notepad 靶子，只读观察模块表）

- 从豆包 shell 直接 `Start-Process notepad.exe`（pid 27284）→ 模块表含 `aiep_sbox.dll` + `aiep_ipc.dll`。
- 经 WMI `Win32_Process.Create('notepad.exe')`（pid 22892，父进程 WmiPrvSE，不在豆包进程树）→ 模块表**无任何 aiep 模块**。
- ⇒ `aiep_sbox.dll` 的注入范围 = 豆包 shell 的子进程树；绕开进程树即可不注入。

### 已经自然发生的两组对照

- **现役 QQ 26260**（12-19 10:48:32 起，模块 177 个）**无 aiep_sbox / aiep_ipc**，至 12-20 10:57 已稳定运行 >24 小时。
- 但 **QQ 12840**（12-19 10:47:44 起，10:48:06 崩，存活 22 秒）模块表 164 个、**同样无 aiep 模块**，照样崩溃。转储 `QQ.exe.12840.dmp`：0xc0000005、ExceptionAddress=`0x316f12487`、info=[0(read), 0x10]、栈上 3252 条 0xc0000005 嵌套记录、Dr0/Dr7=0 —— 与有 aiep 的 20664/25252 **完全同形**。
- 三份转储（20664 / 12840 / 25252）栈内 EXCEPTION_RECORD 字段逐项相同：`code=0xc0000005, addr=0x316f12487, nparams=2, info0=0(read), info1=0x10`。⇒ `0x316f12487` 在 12-17/18/19 三次崩溃里是同一个值（12-14/15 三次为 0x2e8942707）。

### 结论

- `aiep_sbox.dll` 不是崩溃的必要条件（无它照样崩），之前「最外层递归帧落在 aiep_sbox 里」只是相关非因果（崩溃线程当时恰好跑在它的代码上）。
- 与「是否从豆包 shell 启动」也无关。
- 仍成立的规律：崩溃只发生在 QQ 启动后 15–216 秒；同一进程启动两次通常第二次就稳。
- 下一步：查 0x316f12487 的来源（哪条代码路径把 RIP 指过去 / 读 [0x10]）；或在 hook DLL 加只读 first-chance 记录环取证。

## 2026-12-20 11:12–11:29 v2.6.1（first-chance 异常记录环）部署 + 抓到第 7 次崩溃第一现场

### 改动

- `native/hook_dll/qq_hook_v2.c` 升 v2.6.1：新增 `exc_log_veh`（AddVectoredExceptionHandler(1) 仅记录、一律 CONTINUE_SEARCH，不动 Context/Dr/不 malloc）——前 40 次 first-chance 异常写 `test\first-chance.log`（含 tid/code/erAddr/rip/info/rsp/rbp/rax..r9 + 栈顶 8 个 qword），之后每 256 次记一条累计。
- 编译产物 170,424 B，sha256 `DAB037AE615B7AE38256BB941E25486BB2587584DB855278C85B239CE770A324`；旧 DLL 备份 `snowluma-win32-x64.dll.old-20261220-111245`。
- 部署后每次注入都看到 `---- first-chance VEH ring installed (v2.6.1) ----`；正常运行会记录到偶发 `0xe06d7363`（C++ 异常，良性）。

### 5 次拉起（12-20）：4 次稳，第 5 次（pid 25272）崩

- 8408（11:12:49）、26104（11:16:33）、4264（11:19:39）、1800（11:21:46）都稳定越过 230s 窗口（1800 仍带 aiep_sbox.dll，161 模块）。
- **25272（11:27:06）→ 11:28:01 崩**（存活 ~55s），转储 `QQ.exe.25272.dmp`（49,571,017 B），ticket 线程 tid=12336 栈 0xCE30401000/0x7ff000，`0x1DA182807` 出现 9903 次。

### first-chance 第一现场（tid=12336）

```
EXC #4 tid=12336 0xe06d7363 (C++ 异常)
EXC #5 tid=12336 code=0xc0000005 erAddr=rip=0x1DA182807 info=[0(read),0x10]
       rsp=0xCE30BFC120 rbp=0 rbx=0x1DA1827F0 rcx=0xCE30BFC190
       rdx=0x29DF03267A0 r8=0x29DE2D1FD80 r9=1
EXC #6..#3072+ 同一条，rsp 每次 -0xA00（同形重入）
栈顶: [0]=0 [1]=0x29DE2AF0BD0 [2]=0xCE303AB000 [3]=0x29DE2AF0BC0 [4]=ntdll+0x1813F0 [5]=ntdll+0x79B5C
```

### 新结论

- **坏 RIP 是每会话随机的**：12-20 这次 0x1DA182807，12-17/18/19 是 0x316f12487，12-14/15 是 0x2e8942707 —— 不是固定常量。
- 第一现场前一条（EXC #4）是同线程一条 C++ 异常（0xe06d7363），紧接着就是 AV；另一线程（19756）另有 3 条良性 C++ 异常。
- EXC #5 寄存器：rbx=RIP-0x17、rcx=rsp+0x70 与旧转储一致；但 r8/r9 与旧 dump（r8=2, r9=0x40）不同 → r8=0x29DE2D1FD80, r9=1，说明部分寄存器是随上下文变化的。
- 该地址不在 dump 的 memory list 里（无法静态看它的内容）。
- 生产已恢复：23084（11:28:28 起）注入 PASS（manual-map）、warmup 49/49 43247、DB 实时（11:29 查最新消息 3s 前）。
