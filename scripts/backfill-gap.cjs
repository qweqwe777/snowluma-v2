// 补档器：通过 OneBot WS 逐群翻页 get_group_msg_history，
// 服务端会把拉到的消息写入 messages.db（storeHistoryEvent），按 message_hash 去重。
// 用法: node scripts/backfill-gap.cjs <GAP_START_epoch> [GAP_END_epoch]
//   GAP_START：空洞起点（一般为断线前最后一条消息的 timestamp）
//   GAP_END  ：空洞终点（默认为当前时间）
// 连接参数（host/port/accessToken/uin）自动从 SnowLuma 的 onebot 配置读取，不写死任何密钥。
// 环境变量可覆盖：SNOWLUMA_HOME（默认 D:/SnowLuma）、SNOWLUMA_UIN、BACKFILL_LOG。
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const HOME = (process.env.SNOWLUMA_HOME || 'D:/SnowLuma').replace(/\\/g, '/');
const GAP_START = Number(process.argv[2] || 0);
const GAP_END = Number(process.argv[3] || Math.floor(Date.now() / 1000));
if (!GAP_START) { console.error('用法: node backfill-gap.cjs <GAP_START_epoch> [GAP_END_epoch]'); process.exit(2); }

// 从 onebot_<uin>.json 里找启用的 wsServer
function loadWsConfig() {
  const dir = path.join(HOME, 'app/config');
  const files = fs.readdirSync(dir).filter(f => /^onebot_\d+\.json$/.test(f));
  const pick = process.env.SNOWLUMA_UIN ? [`onebot_${process.env.SNOWLUMA_UIN}.json`] : files;
  for (const f of pick) {
    const uin = f.match(/\d+/)[0];
    const cfg = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    const ws = (cfg.networks?.wsServers || [])[0];
    if (ws) return { uin, host: ws.host || '127.0.0.1', port: ws.port || 3001, token: ws.accessToken || '' };
  }
  throw new Error('未找到 wsServers 配置');
}
const { uin, host, port, token } = loadWsConfig();
const URL = `ws://${host}:${port}/?access_token=${encodeURIComponent(token)}`;
const DB = `file:${HOME}/app/data/${uin}/messages.db?mode=ro`;
const PAGE = 200, MAX_PAGES = 40, CALL_GAP_MS = 1500, CALL_TIMEOUT_MS = 90000;
const LOG = process.env.BACKFILL_LOG || path.join(__dirname, '..', 'test', 'backfill-gap.log');

const fmt = t => new Date(t * 1000).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false });
function log(s) { const line = `${new Date().toLocaleTimeString('zh-CN', { hour12: false })} ${s}`; console.log(line); fs.appendFileSync(LOG, line + '\n'); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function dbGapCount() {
  const db = new DatabaseSync(DB, { readOnly: true });
  const n = db.prepare('SELECT COUNT(*) n FROM messages WHERE timestamp > ? AND timestamp < ?').get(GAP_START, GAP_END).n;
  db.close(); return n;
}

let ws, seq = 0; const pending = new Map();
function call(action, params) {
  return new Promise((resolve, reject) => {
    const echo = 'bf' + (++seq);
    const timer = setTimeout(() => { pending.delete(echo); reject(new Error('timeout ' + action)); }, CALL_TIMEOUT_MS);
    pending.set(echo, { resolve, reject, timer });
    ws.send(JSON.stringify({ action, params, echo }));
  });
}

async function main() {
  log(`=== 补档开始 uin=${uin} gap=(${fmt(GAP_START)} → ${fmt(GAP_END)}) 起始 gap 内条数=${dbGapCount()} ===`);
  ws = new WebSocket(URL);
  ws.onmessage = ev => {
    let m; try { m = JSON.parse(ev.data); } catch { return; }
    if (m.echo && pending.has(m.echo)) {
      const p = pending.get(m.echo); pending.delete(m.echo); clearTimeout(p.timer);
      if (m.retcode === 0 || m.status === 'ok') p.resolve(m.data); else p.reject(new Error(`retcode=${m.retcode} ${m.wording || m.message || ''}`));
    }
  };
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('ws error')); });
  log('WS 已连接');

  const gl = await call('get_group_list', {});
  const groups = (Array.isArray(gl) ? gl : gl.groups || []).map(g => g.group_id ?? g);
  log(`群数=${groups.length}`);

  let calls = 0, seenInGap = 0, okGroups = 0; const failGroups = [];
  for (const gid of groups) {
    let anchor = 0, pages = 0, groupSeen = 0, lastOldest = Infinity, done = false;
    while (pages < MAX_PAGES && !done) {
      let data;
      try {
        const params = { group_id: gid, count: PAGE, reverse_order: true };
        if (anchor) params.message_id = anchor;
        data = await call('get_group_msg_history', params);
      } catch (e) { log(`群 ${gid} 第${pages + 1}页失败: ${e.message}`); failGroups.push(gid); break; }
      calls++; pages++;
      const msgs = data?.messages || [];
      if (!msgs.length) { done = true; break; }
      let oldest = msgs[0];
      for (const m of msgs) { if (m.time < oldest.time) oldest = m; if (m.time > GAP_START && m.time < GAP_END) groupSeen++; }
      if (oldest.time <= GAP_START) done = true;
      else if (oldest.time >= lastOldest) { log(`群 ${gid} 锚点不再前进(${fmt(oldest.time)})，停`); done = true; }
      else { anchor = oldest.message_id; lastOldest = oldest.time; }
      await sleep(CALL_GAP_MS);
    }
    seenInGap += groupSeen;
    okGroups++;
    log(`群 ${gid}: ${pages} 页, gap 内看到≈${groupSeen}, DB gap=${dbGapCount()}`);
  }
  log(`=== 补档结束: 调用 ${calls} 次, 群 ${okGroups}/${groups.length}, 失败群=[${[...new Set(failGroups)].join(',')}] , 最终 gap 内条数=${dbGapCount()} ===`);
  ws.close(); process.exit(0);
}
main().catch(e => { log('FATAL ' + e.stack); process.exit(1); });