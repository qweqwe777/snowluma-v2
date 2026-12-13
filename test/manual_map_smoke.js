/* 手动映射冒烟测试 v2：靶子进程 + 指定 DLL（默认最小测试 DLL）
 * 用法：node manual_map_smoke.js [dllPath]
 */
const { spawn, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const NODE_FILE = 'D:\\SnowLuma-v2\\snowluma-v2-win32-x64.node';
const DLL = process.argv[2] || 'D:\\SnowLuma-v2\\test\\sl2_test_dll.dll';
const OUT = 'D:\\SnowLuma-v2\\test';

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
function alive(pid) {
  try { return execSync(`tasklist /FI "PID eq ${pid}" /NH`, { encoding: 'utf8' }).includes(String(pid)); }
  catch { return false; }
}
function tail(file, n) {
  try { return fs.readFileSync(file, 'utf8').trim().split('\n').slice(-n).join(' | '); } catch { return '(none)'; }
}

(async () => {
  const inj = require(NODE_FILE);
  const child = spawn('C:\\Windows\\System32\\notepad.exe', [], { stdio: 'ignore' });
  await sleep(1200);
  const pid = child.pid;
  console.log(`VERSION=${inj.version} TARGET=${pid} DLL=${path.basename(DLL)}`);

  const attach = `${OUT}\\sl2test-${pid}.attach`;
  const beat = `${OUT}\\sl2test-${pid}.heartbeat`;
  console.log('ALIVE_BEFORE_LOAD=' + alive(pid));

  let base = 0;
  try { base = await inj.loadModuleManualAsync(pid, DLL); console.log('LOAD_RET base64=' + base); }
  catch (e) { console.log('LOAD_THROW=' + e.message); }

  await sleep(1000);
  console.log(`ATTACH_FILE=${fs.existsSync(attach)} ${tail(attach, 1)}`);
  console.log(`HEARTBEAT=${fs.existsSync(beat)} beats=${fs.existsSync(beat) ? fs.readFileSync(beat, 'utf8').trim().split('\n').length : 0}`);
  console.log('ALIVE_AFTER_LOAD=' + alive(pid));

  await sleep(1200);
  const beatsBefore = fs.existsSync(beat) ? fs.readFileSync(beat, 'utf8').trim().split('\n').length : 0;

  try { await inj.unloadModuleManualAsync(pid, base); console.log('UNLOAD=ok'); }
  catch (e) { console.log('UNLOAD_THROW=' + e.message); }
  await sleep(1500);
  const beatsAfter = fs.existsSync(beat) ? fs.readFileSync(beat, 'utf8').trim().split('\n').length : 0;
  console.log(`ALIVE_AFTER_UNLOAD=${alive(pid)} beats ${beatsBefore}->${beatsAfter}`);
  await sleep(2500);
  const beatsLater = fs.existsSync(beat) ? fs.readFileSync(beat, 'utf8').trim().split('\n').length : 0;
  console.log(`ALIVE_LATER=${alive(pid)} beats_later=${beatsLater} stopped=${beatsAfter === beatsLater}`);

  try { child.kill(); } catch {}
  console.log('HEALTH_LOG_TAIL=' + tail(`${OUT}\\injector-health.log`, 2));
})();
