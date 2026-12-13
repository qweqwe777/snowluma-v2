// preflight.js —— 预检新 .node：能否 dlopen、能否枚举 QQ 主进程
const path = "D:\\SnowLuma-v2\\snowluma-v2-win32-x64.node";
try {
  const addon = require(path);
  console.log("VERSION:", addon.version);
  console.log("EXPORTS:", Object.keys(addon).join(","));
  const pids = addon.getAllMainProcessAsync();
  console.log("PIDS:", JSON.stringify(pids));
  console.log("INTEGRITY:", JSON.stringify(addon.getRuntimeIntegrityAsync()));
  console.log("PREFLIGHT_OK");
} catch (e) {
  console.log("PREFLIGHT_FAIL:", e && e.message);
  process.exit(1);
}