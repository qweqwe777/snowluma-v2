# SnowLuma v2.4.4（重写版）

> 2026-11-16 00:45 首发。目标：**摆脱对闭源停更 SnowLuma 2.4.2 的依赖**，自建协议端。
> 蓝图与逆向依据：`dsh-qq-collector/docs/SNOWLUMA-REWRITE.md`
>
> **完整说明（架构 / 协议 / 构建 / 部署 / 排障 / 版本迁移）：[`docs/SnowLuma-v2-说明.md`](docs/SnowLuma-v2-说明.md)**
> 后续方向与优先级：[docs/ROADMAP.md](docs/ROADMAP.md)（P0 工程化 / P1 可交付 / P2 能力边界）。

## 本版本包含什么

| 组件 | 文件 | 状态 |
|---|---|---|
| 注入器 .node | 源码 `native/injector.c`（构建产物不入库，用 `build.cmd` 生成） | ✅ 默认手动映射（不进 PEB 模块链），失败自动回退 `LoadLibraryW`；`unloadModuleManualAsync` 已实现 |
| hook DLL | `native/hook_dll/qq_hook_v2.c` | ✅ QPS1 双管道 + SSO 收发 hook（recv/send）+ op6 入站推流 + 发包观测 |
| 版本迁移工具 | `test/locate_targets.py`、`test/version_selfcheck.ps1` | ✅ 离线 RVA 定位（recv/send）+ 运行期对账 `VERCHECK=PASS` |
| 注入健康校验 | `injector.c` + `test/injector-health.log` | ✅ 双 hook 就绪才置事件，注入器等 10s 读取并落盘 PASS/FAIL/UNKNOWN |
| 文档 | `docs/v2-verify-result-2026-12-13.md` | ✅ 含 §14 大版本升级预案、§15 手动映射实现与三个崩溃坑 |

## 仓库结构

```
native/           注入器（injector.c）与 hook DLL 源码、协议头
native/hook_dll/  qq_hook_v2.c（主线）+ 历史探针/变体源码（研究过程留存）
test/             验证脚本（JS/Python/PowerShell）、手动映射冒烟靶子、离线定位器
docs/             交接文档、验证结果、2.4.4 实现记录
deploy/           部署与切换脚本
build.cmd         w64devkit + MinHook + Node 头的构建入口
```

> 二进制、日志、dump、账号信息（`test/uin.txt`）均已由 `.gitignore` 排除。

实测输出（2026-11-16）：

```
== 注入链路 ==
宿主已启动 pid = 16156
注入 test_dll.dll ...
✅ 注入成功，标记内容: injected pid=16156

== QPS1 管道 ==
✅ echo 回包: cmd="trpc.test.Echo" body="v2-ping"   （字节级正确）
✅ hello: op=1 cmd="hello" msg="snowluma-v2 ready"
PIPE_TEST_OK
```

## 与官方 2.4.2 的兼容性

> 控制台「关于」页的版本号取自前端 bundle 内联常量（`client/assets/router-*.js`），已于 2026-12-13 对齐为 `2.4.4`；详见说明文档 §15。

- **JS 层零改动可换**：`injector.c` 实现了 `injector.ts` 期待的全部 4 个函数
  （`getAllMainProcessAsync` / `loadModuleManualAsync` / `unloadModuleManualAsync` /
  `getFileHoldersAsync`），名字、参数、返回结构一致，`await` 语义兼容。
- **管道协议字节级兼容**：QPS1 帧头 40 字节按 `FrameReader` 逆向规范实现，
  管道名同款 `\\.\pipe\mojo.<pid>.control / .recv`，hello 语义同款。
- 已知差异（诚实清单，截至 2.4.4）：
  1. 注入默认手动映射（自己解析 PE + 模拟 TLS + 跨进程导入重定位），失败回退 `LoadLibraryW` 并记 `MAP_FALLBACK`。
  2. `unloadModuleManualAsync` 走 `prepare_unload` → 断管道 → `DLL_PROCESS_DETACH` → 整块释放；属"尽力而为"，生产上重启 QQ 更干净。
  3. hook DLL 已接入 SSO 收发与 op6 推流；`uin` 仍读 `test\uin.txt`（未改成从进程内取）。

## 构建

```cmd
D:\SnowLuma-v2\build.cmd
```

纯 mingw-w64（`D:\toolchains\w64devkit`）+ node.lib，不需要 MSVC/VS Build Tools。

## 测试

```bash
node test/smoke.js     # 注入链路（自编宿主，绝不碰生产 QQ.exe）
node test/pipe_test.js # QPS1 协议端到端
```

## 路线图

| 版本 | 内容 | 状态 |
|---|---|---|
| 2.4.3 | 注入器自主化 + QPS1 管道框架 + 端到端自测 | ✅ 已完成 |
| 2.4.4 | 手动映射注入器（TLS 索引模拟 + 跨进程导入重定位）、unloadModuleManualAsync 实现 | ✅ 本版 |
| 2.4.5 | 接 index.mjs 全量 JS 层联调（测试号 1278326288，隔离方案见 DUAL-ACCOUNT-PLAN.md） | 未开始 |

## 安全边界（对齐 2026-11-14 事故纪律）

- 本项目所有测试**只在自编宿主进程**做，绝不注入生产 QQ.exe；
- 测试号联调前必须先跑 `audit-endpoint.mjs`，`statusCommand` 必须关闭；
- 测试号 1278326288 **不进生产采集群**。

