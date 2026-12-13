/* 手动映射注入器冒烟测试（不碰 QQ，只拿 notepad 当靶子）
 * 用法：node manual_map_test.js
 * 检查项：① 注入返回基址 ② DLL 管道出现 ③ unload 后管道消失 ④ 进程仍存活
 */
const { spawn, execSync } = require('child_process');
const net = require('net');
const path = require('path');
const fs = require('fs');

const NODE_FILE = 'D:\\SnowLuma-v2\\snowluma-v2-win32-x64.node';
const DLL = 'D:\\SnowLuma-v2\\native\\hook_dll\\qq_hook_v2_prod.dll';

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

function pipeAlive(name) {
  return new Promise((resolve) => {
    const s = net.connect({ path: name });
    let done = false;
    const fin = (v) => { if (!done) { done = true; try { s.destroy(); } catch {} resolve(v); } };
    s.once('connect', () => fin(true));
    s.once('error', () => fin(false));
    setTimeout(() => fin(false), 800);
  });
}

function pidAlive(pid) {
  try {
    const out = execSync(`tasklist /FI "PID eq ${pid}" /NH`, { encoding: 'utf8' });
    return out.includes(String(pid));
  } catch { return false; }
}

(async () => {
  const inj = require(NODE_FILE);
  console.log('VERSION=' + inj.version);

  const child = spawn('C:\\Windows\\System32\\notepad.exe', [], { stdio: 'ignore', detached: false });
  await sleep(1200);
  const pid = child.pid;
  console.log('TARGET_PID=' + pid);

  let base = 0;
  try {
    base = await inj.loadModuleManualAsync(pid, DLL);
    console.log('LOAD_RET=0x' + (base >>> 0).toString(16) + ' base64=' + base);
  } catch (e) {
    console.log('LOAD_THROW=' + e.message);
  }
  await sleep(800);

  const ctrl = `\\\\.\\pipe\\mojo.${pid}.control`;
  const recv = `\\\\.\\pipe\\mojo.${pid}.recv`;
  const hasCtrl = await pipeAlive(ctrl);
  const hasRecv = await pipeAlive(recv);
  console.log(`PIPE control=${hasCtrl} recv=${hasRecv}`);
  console.log('ALIVE_AFTER_LOAD=' + pidAlive(pid));

  try {
    await inj.unloadModuleManualAsync(pid, base);
    console.log('UNLOAD=ok');
  } catch (e) {
    console.log('UNLOAD_THROW=' + e.message);
  }
  await sleep(1000);
  console.log(`PIPE_AFTER_UNLOAD control=${await pipeAlive(ctrl)} recv=${await pipeAlive(recv)}`);
  console.log('ALIVE_AFTER_UNLOAD=' + pidAlive(pid));

  try { child.kill(); } catch {}

  const log = fs.existsSync('D:\\SnowLuma-v2\\test\\injector-health.log')
    ? fs.readFileSync('D:\\SnowLuma-v2\\test\\injector-health.log', 'utf8').trim().split('\n').slice(-4).join('\n')
    : '(no log)';
  console.log('HEALTH_LOG_TAIL:\n' + log);
})();
