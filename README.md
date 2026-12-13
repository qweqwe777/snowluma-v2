# SnowLuma v2.4.4（重写版）

> 2026-11-16 00:45 首发。目标：**摆脱对闭源停更 SnowLuma 2.4.2 的依赖**，自建协议端。
> 蓝图与逆向依据：`dsh-qq-collector/docs/SNOWLUMA-REWRITE.md`

## 本版本包含什么

| 组件 | 文件 | 状态 |
|---|---|---|
| 注入器 .node | `native/snowluma-v2-win32-x64.node`（源码 `native/injector.c`） | ✅ 可用，接口与官方 addon 逐一对齐 |
| hook DLL 框架 | `native/hook_dll/qq_hook_v2.c` → `qq_hook_v2.dll` | ✅ QPS1 双管道 + echo，SSO hook 未接入 |
| 端到端自测 | `test/smoke.js`、`test/pipe_test.js` | ✅ 全绿 |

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

- **JS 层零改动可换**：`injector.c` 实现了 `injector.ts` 期待的全部 4 个函数
  （`getAllMainProcessAsync` / `loadModuleManualAsync` / `unloadModuleManualAsync` /
  `getFileHoldersAsync`），名字、参数、返回结构一致，`await` 语义兼容。
- **管道协议字节级兼容**：QPS1 帧头 40 字节按 `FrameReader` 逆向规范实现，
  管道名同款 `\\.\pipe\mojo.<pid>.control / .recv`，hello 语义同款。
- 已知差异（诚实清单）：
  1. 注入用远程 `LoadLibraryW`（官方是手动映射，不进 PEB 模块链）。隐蔽性弱于官方，
     换来全链路可控。手动映射器在 v2.4.4。
  2. `unloadModuleManualAsync` 尚未实现（抛错提示）。
  3. hook DLL 只实现 op:1/op:2 + echo；SSO 收发转发在 v2.4.4。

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

