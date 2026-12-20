# SnowLuma v2 路线图（2026-12-13 起）

> 现状基线：v2.4.4 已在生产跑通（手动映射注入器 + TLS 模拟 + unload 实现、QPS1 双管道、断线重连、health 自检、版本迁移工具、在线更新检查已接通自建 Release）。仓库 `qweqwe777/snowluma-v2` 已公开，历史已脱敏。
> 本文件只写「下一步做什么、怎么验收」，不重复实现细节；实现与协议见 `docs/SnowLuma-v2-说明.md`。

## 0. 总原则

1. **先保命，再闭环，后扩张**：稳定性优先于新功能，可复现优先于「我机器上能跑」。
2. **每次改动都要有回滚路径和验收证据**，不接受「看起来好了」。
3. **不增加新的手工步骤**：凡是每月要做两次以上的操作，都要脚本化。

## 1. P0（本周，工程化收口）

| # | 事项 | 为什么现在做 | 验收标准 |
|---|------|--------------|----------|
| P0-1 ✅ | 在线更新**真升级**演练 | 目前只验证了「检查更新」，下载→校验→暂存→重启应用→失败回滚一次没跑过 | 2026-12-14 21:16 窗口完成：Release v2.4.5 匿名 digest 与本地 sha256 双一致、资产 HTTP 可取（ZIP 魔数 `50 4B 03 04`）、暂存→重启→`[Update] 已更新至 v2.4.5`，停机 29 秒；`release.json`/`package.json`/前端 bundle 三处均 2.4.5，`login detected` + warmup 49/49 failed=0，DB 连续。**未覆盖子项**：篡改 zip 触发回滚（留待 P1） |
| P0-2 ⏸ | 生产 **unload 演练** | unload 只在 notepad 靶子上验证过，生产从未热卸载 | **阻塞**：目标进程模块表不可读（`Get-Process -Module` 返回 0 项、WMI `Win32_Module` 不可用），注入器也未把 DLL 基址落盘，升级重启后内存中的 base 丢失，无法定位待卸载镜像。靶子侧已复验通过（`UNLOAD manual-map 已卸载（prepare_unload + DETACH + 释放）`，心跳停止、进程存活）。拆为 P1-1：注入器返回并持久化 base + 提供 `MODULE_IN_PEB` 只读探测 |
| P0-3 ✅ | 发版脚本 `scripts/package-release.ps1` | 现在靠手工拷 `native` 再 `Compress-Archive`，容易把 `.old-*` 备份打进去 | 已落地：一条命令产出 `SnowLuma-vX.Y.Z-win-x64-lite.zip`，自动剔备份、打印 size + sha256、`-Publish` 直接发 Release |
| P0-4 ✅ | stdout 日志留存 | `launch.cmd` 超过 5MB 直接清空，崩溃即丢证据（本次排障已踩） | 已落地：启动时把超大日志归档到 `logs\stdout-<时间戳>.log`（保留 7 天），实测 17.4MB 旧日志完整归档 |

> P0-1 与 P0-2 都需要短暂停机（各 1–2 分钟），合并到同一个维护窗口做；P0-3 / P0-4 可随时做。

## 2. P1（2–4 周，可交付性）

### 2.1 v2.4.5：JS 层全量联调 + 首次在线升级

- 用测试号（隔离环境，见 `DUAL-ACCOUNT-PLAN.md`）跑完登录、warmup、收发、断线重连、多进程绑定。
- 以 2.4.5 作为 P0-1 的升级目标版本，一次维护窗口同时完成「联调验收 + 更新闭环」。
- 验收：干净账号从零启动到 warmup 完成 ≤ 90s，收发双向通，重启采集不触发二次注入。

### 2.2 CI（GitHub Actions，windows-latest）

- 流水线：`build.cmd` 编译 → `local_mapload.exe` 自检（`entry returned 1`）→ `version_selfcheck.ps1` 特征匹配 → 产物大小断言（`.node` 105,058B / DLL 170,764B，允许 ±0 偏差）。
- 产物作为 artifact 上传，不打进 release。
- 验收：PR 触发即跑，红/绿结果可直接作为合并门槛。

### 2.3 迁移工具自动化 `scripts/migrate.ps1`

- 输入：QQ 安装目录 + 版本号；输出：recv/send RVA、`sl2_locate.h` 补丁建议、VERCHECK 结论、拒绝/允许挂载的判定。
- 验收：拿一个未适配的 QQ 版本跑一遍，10 分钟内给出「可迁移 / 需人工」结论，且失败时绝不产出可挂载 DLL。

### 2.4 注入时机门控（已完成 2026-12-17，v2.4.6 前置）

- `native/injector.c` 注入前先探测目标进程加载器是否就绪（`PEB->Ldr->Initialized` + `kernel32.dll` 在模块链里，最多等 10s）：就绪才走手动映射；超时未就绪跳过手动映射直接回退 LoadLibraryW 并记 `MAP_FALLBACK`。
- 验收：notepad 靶子 `ready=1` 手动映射+unload 通过；挂起态 notepad（`Ldr.Initialized=0 kernel32=0`）`ready=0` 走回退不进手动映射；生产部署后采集约 7 秒恢复（`reconnect`，无二次注入），warmup 49/49 failed=0。详见 `v2-verify-result-2026-12-13.md` 2026-12-17 段。

### 2.5 异常分发递归导致栈溢出（12-14/15 三次 QQ 崩溃根因，待查；12-17 已排除 Dr0/VEH）

- minidump 证据（`QQ.exe.32792.dmp`）：`0xc0000005` 在坏地址 `0x2e8942707` → 栈上 3272 层嵌套 CONTEXT（每层 `Rip=0x2e8942707`、`Dr0=wrapper+0x7816b0`、`Dr7=0x401`、`EFlags` 含 RF）→ 8.38 MB 栈耗尽。**不是注入时机问题**。
- 12-17 晚续查：ntdll 反汇编确认 `0x52310`＝`RtlDispatchException(ER,CTX)`，其「已处理」分支 `0x52639`（`bl=1` 后再调 `0x79a54(ER,CTX,1)`）→ 确有 handler 对这条 AV 回 `EXCEPTION_CONTINUE_EXECUTION`；全 178 个模块导入扫描：glib 的 VEH 非调试器时只回 `CONTINUE_SEARCH`（排除），`QQNT.dll` 自己动态解析 `AddVectoredExceptionHandler`（未定）。
- 防御性修复：hook DLL **v2.6.0** 删掉 Dr0+VEH（`sso_arm_thread/sso_arm_all/sso_veh/sso_watcher`），this 改由 MinHook sendhook detour 首抓（部署后首条即 `sendhook: this=…`）；**反证**：部署后 19:43:32 QQ 再次崩溃（新转储 `QQ.exe.20664.dmp`，`RIP=0x316f12487`，同样 ~9800 层，**Dr0~Dr7 全 0**）→ 与 Dr0/VEH 无关。四次崩溃进程 uptime 15–216 秒，都在启动后 1–4 分钟内。
- **新线索（12-17 19:5x）**：四份崩溃转储（17468/24784/32792/20664）的模块表里都有豆包客户端的 `aiep_sbox.dll` + `aiep_ipc.dll`（`C:\Users\123\AppData\Local\Doubao\Application\app\sbox\x64\`，被注入进 QQ 进程；当前存活的 QQ 18956 也加载着）；新转储最外层（最早）的递归帧落在 `aiep_sbox.dll`（+0x74de4/+0x15c82/+0xec8f/+0x1b4dd/+0x3497/+0x13a11/+0x5c19），紧邻首个 EXCEPTION_RECORD。该 dll 只导入 `RaiseException/SetUnhandledExceptionFilter/UnhandledExceptionFilter`（无 `AddVectoredExceptionHandler`）。→ 下一实验：从 explorer 旁路拉起 QQ（不在豆包进程树内）看 `aiep_sbox.dll` 是否还被注入、崩溃是否复现。
- 12-18 19:04 又崩一次（pid 25252，存活 55s，转储 `QQ.exe.25252.dmp`）→ 五次崩溃存活 15–216s；同环境第二次拉起即稳定。
- 12-19 10:48 又崩一次（pid 12840，存活 22s，转储 `QQ.exe.12840.dmp`）→ 六次。
- **12-20 旁路实验：aiep_sbox 假设被否证**。notepad 对照：豆包 shell 直接起 → 注入 `aiep_sbox.dll/aiep_ipc.dll`；WMI `Win32_Process.Create` 起（不在豆包进程树）→ 无 aiep 模块 ⇒ 注入=豆包子进程树范围。而 12840 转储 164 模块**无 aiep 仍同形崩溃**（0xc0000005 addr=0x316f12487 info=[0,0x10] 栈上 3252 条嵌套记录 Dr0/Dr7=0），现役 QQ 26260（无 aiep）已稳定 >24h ⇒ 非元凶。另：0x316f12487 在 12-17/18/19 三份转储为同一值（12-14/15 为 0x2e8942707）。
- **12-20 v2.6.1 取证版上线**：hook DLL 加只读 first-chance VEH 记录环（前 40 条明细→ test\first-chance.log，之后每 256 条累计；纯记录、CONTINUE_SEARCH）。5 次拉起 4 稳 1 崩，第 5 次（pid 25272）抓到第一现场（tid=12336）：先一条 0xe06d7363 C++ 异常，随即 0xc0000005 rip=0x1DA182807 info=[0,0x10]，rsp 0xCE30BFC120，rbx=RIP-0x17，rcx=rsp+0x70，r8=0x29DE2D1FD80，r9=1；此后同条异常重入 3072+ 次、每次 rsp-0xA00。**坏 RIP 每会话随机**（0x1DA182807 / 0x316f12487 / 0x2e8942707），非固定值。新转储 QQ.exe.25272.dmp；生产已 23084 恢复 PASS。
- 下一步：在 VEH 里加 VirtualQuery(RIP) 记录该地址的内存属性/AllocationBase（判断是 heap/JIT 还是 image），并追 0x1DA182807 这类地址的生成来源；QQNT.dll 注册的 VEH 仍未排除。
- **12-20 第 8 次崩溃（pid 23084，11:28:28 启动、14:29:07 崩，存活约 3 小时）**：转储 `QQ.exe.23084.dmp`（49,729,406 B），first-chance 记录环同形（tid=60864，0xc0000005，erAddr=0x1DA182807）。**修正此前「坏 RIP 每会话随机」的判断**：`0x1DA182807` 在 25272 与 23084 两个不同进程里相同 —— 应为按机器/开机或 QQ 运行环境固定，而非每次进程随机（12-17~19 的 0x316f12487、12-14~15 的 0x2e8942707 应是别次开机/环境的取值）。
- **12-20 14:29–20:02 采集停摆 5.5h 的教训**：崩后无人拉起 QQ；14:43–18:41 有个旧版 QQ 9.9.33（D:\qq，pid 62348）混进来，SnowLuma 一直 OpenProcess gle=5 注入不了、qq-guard 报 INCOMPATIBLE；watchdog 每 15 分钟重启 SnowLuma 共 9 次。已在 watchdog.ps1 新增 §7.5「QQ 崩溃自愈」：QQ.exe 不在 ≥2 分钟 → 自动拉起钉住版 9.9.38-55173（3 分钟冷却、1 小时最多 6 次，超限告警）；20:02 已手动拉起 64904（hook loadlibrary PASS，3001 恢复）。
- 验收：连续 N 次注入 + 登录 + warmup 无栈溢出；或崩溃转储不再出现 `KiUserExceptionDispatcher` 递归特征。

## 3. P2（1–2 个月，能力边界）

1. **健康状态机**：`PASS / DEGRADED / FAILED / UNKNOWN` 四态定义与落盘，UNKNOWN 不再含糊（初始化中 / 已卸载 / 未注入 要能区分）。
2. **多账号 / 多开**：明确单实例边界或补齐 pid→uin 绑定与多管道路由；两套方案都要写进文档。
3. **OneBot v11 覆盖度盘点**：对齐 NapCat 接口清单，标注「已实现 / 不适用 / 待补」，决定能否直接接现成机器人框架。
4. **可观测性**：关键指标（注入耗时、管道 RTT、warmup 时长、DB 写入速率）落成本地 ring buffer，支持一键导出。

## 4. P3（长线，产品化，按需）

- 安装器与首启动引导（替代 `launch.cmd` + `wscript` 隐藏窗）
- hook DLL 代码签名 / AV 误报处理
- 崩溃转储（minidump）+ 本地崩溃上报
- WebUI 完整性：在线更新进度、回滚入口、日志级别热切换

## 5. 版本与里程碑

| 版本 | 内容 | 状态 |
|------|------|------|
| 2.4.4 | 手动映射注入器、unload 真实实现、健康校验、在线更新接入 | ✅ 生产 |
| 2.4.5 | 更新闭环 + unload 演练版（仅版本号变化，用于验证升级/回滚链路） | 2026-12-14 21:00 演练 |
| 2.4.6 | JS 层全量联调（隔离测试号）+ CI + 迁移脚本；已并入「注入时机门控」（2026-12-17 上线生产） | 进行中 |
| 2.5.x | 健康状态机、多账号、OneBot 覆盖补齐 | 待定 |

> 原本 README 里把「JS 层联调」写作 2.4.5，此处保持一致；工程化脚本（P0-3/P0-4）不单独占版本号。

## 6. 风险与前置条件

1. **QQ 大版本升级是单点风险**：当前所有定位绑在 9.9.38-55173，特征一旦失效即全线停摆 → P1-2.3 优先级应提前。
2. **仓库公开后的合规风险**：hook 细节公开可见，README 需保留免责声明；release 包不承诺分发。
3. **在线更新依赖 GitHub 可达**：网络受限时检查会失败，需保留「手动替换文件」兜底路径（文档 §8 已写）。
4. **生产停机窗口**：P0-1/P0-2 需与用户约定时间，默认低峰（凌晨/无人使用）执行，并提前备份 `app\native` 与 `data`。
