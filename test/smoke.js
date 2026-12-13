#!/usr/bin/env node
/* smoke.js —— v2.4.3 注入链路端到端自测
 * 流程：起自编宿主 → v2 注入器注入自编 DLL → 检查标记文件 → 报告
 * 绝不碰生产 QQ.exe。
 */
const { spawnSync, spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const ROOT = "D:/SnowLuma-v2/test";
const addon = require("D:/SnowLuma-v2/native/snowluma-v2-win32-x64.node");
const MARK = path.join(ROOT, "injected.ok");

async function main() {
  console.log("== SnowLuma v2.4.3 注入链路自测 ==");
  try { fs.unlinkSync(MARK); } catch {}

  // ① 编译测试宿主与测试 DLL（gcc 已在 PATH 或用绝对路径）
  const gcc = "D:/toolchains/w64devkit/w64devkit/bin/gcc.exe";
  spawnSync(gcc, ["-O0", "-o", path.join(ROOT, "host_app.exe"), path.join(ROOT, "host_app.c")], { stdio: "inherit" });
  spawnSync(gcc, ["-shared", "-O0", "-o", path.join(ROOT, "test_dll.dll"), path.join(ROOT, "test_dll.c")], { stdio: "inherit" });

  // ② 起宿主
  const host = spawn(path.join(ROOT, "host_app.exe"), [], { stdio: "ignore" });
  await new Promise(r => setTimeout(r, 600));
  console.log("宿主已启动 pid =", host.pid);

  // ③ 枚举（应包含宿主进程？—— 枚举的是 QQ.exe，宿主不在；仅验证 API 不崩）
  const qqPids = await addon.getAllMainProcessAsync();
  console.log("枚举 QQ.exe:", qqPids.length, "个（只读，不注入）");

  // ④ 注入测试 DLL
  console.log("注入 test_dll.dll ...");
  await addon.loadModuleManualAsync(host.pid, path.join(ROOT, "test_dll.dll"));

  // ⑤ 等标记文件
  for (let i = 0; i < 20; i++) {
    if (fs.existsSync(MARK)) break;
    await new Promise(r => setTimeout(r, 250));
  }
  if (fs.existsSync(MARK)) {
    console.log("✅ 注入成功，标记内容:", fs.readFileSync(MARK, "utf8").trim());
  } else {
    console.log("❌ 注入失败：标记文件未出现");
  }

  host.kill();
  process.exit(fs.existsSync(MARK) ? 0 : 1);
}

main().catch(e => { console.error("SMOKE FAIL:", e.message); process.exit(1); });
