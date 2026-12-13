/* inject_probe.js —— 把探针 DLL 远程 LoadLibrary 注入指定 pid（用项目自带的 injector.node） */
const addon = require("D:/SnowLuma-v2/native/snowluma-v2-win32-x64.node");
const pid = Number(process.argv[2]);
const dll = process.argv[3];
if (!pid || !dll) { console.error("usage: node inject_probe.js <pid> <dllPath>"); process.exit(2); }
(async () => {
  try {
    await addon.loadModuleManualAsync(pid, dll);
    console.log("INJECT OK pid=" + pid + " dll=" + dll);
  } catch (e) {
    console.error("INJECT FAIL:", e && e.message ? e.message : e);
    process.exit(1);
  }
})();
