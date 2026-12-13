#!/usr/bin/env node
/* one_shot_test.js —— v2 SSO 转发一键验证（最高效版）
 * 自动：找测试号 pid → 注入 → 连续 3 次请求 → 汇总护栏/QQ 状态
 */
const net = require("net");
const fs = require("fs");
const { execSync } = require("child_process");
const addon = require("D:/SnowLuma-v2/native/snowluma-v2-win32-x64.node");

const MAGIC = 0x31504851;
const DLL = "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2_t4.dll";
const GUARD_LOG = "D:/SnowLuma-v2/test/crash-guard.log";
const PIPE_SUFFIX = "v2t";

function encodeFrame({ op, requestId = 0, status = 0, flags = 0, value0 = 0n, cmd = "", msg = "", body = Buffer.alloc(0) }) {
  const c = Buffer.from(cmd, "utf8"), m = Buffer.from(msg, "utf8");
  const h = Buffer.alloc(40);
  h.writeUInt32LE(MAGIC, 0); h.writeUInt16LE(1, 4); h.writeUInt16LE(op, 6);
  h.writeUInt32LE(requestId, 8); h.writeInt32LE(status, 12); h.writeUInt32LE(flags, 16);
  h.writeUInt32LE(c.length, 20); h.writeUInt32LE(m.length, 24); h.writeUInt32LE(body.length, 28);
  h.writeBigUInt64LE(BigInt(value0), 32);
  return Buffer.concat([h, c, m, body]);
}

function frameReader(onFrame) {
  let hd = Buffer.alloc(40), hb = 0, pend = null;
  return (chunk) => {
    let off = 0;
    while (off < chunk.length) {
      if (!pend) {
        const n = Math.min(40 - hb, chunk.length - off);
        chunk.copy(hd, hb, off, off + n); hb += n; off += n;
        if (hb < 40) continue;
        hb = 0;
        if (hd.readUInt32LE(0) !== MAGIC) throw new Error("bad magic");
        pend = { op: hd.readUInt16LE(6), id: hd.readUInt32LE(8), status: hd.readInt32LE(12),
          cl: hd.readUInt32LE(20), ml: hd.readUInt32LE(24), bl: hd.readUInt32LE(28),
          recv: 0, p: Buffer.alloc(hd.readUInt32LE(20) + hd.readUInt32LE(24) + hd.readUInt32LE(28)) };
      }
      const n = Math.min(pend.p.length - pend.recv, chunk.length - off);
      chunk.copy(pend.p, pend.recv, off, off + n); pend.recv += n; off += n;
      if (pend.recv < pend.p.length) continue;
      const f = pend; pend = null;
      let o = 0;
      f.cmd = f.p.subarray(o, o + f.cl).toString("utf8"); o += f.cl;
      f.msg = f.p.subarray(o, o + f.ml).toString("utf8"); o += f.ml;
      f.body = Buffer.from(f.p.subarray(o, o + f.bl));
      onFrame(f);
    }
  };
}

function findTestPid() {
  let names = [];
  try { names = fs.readdirSync("\\\\.\\pipe\\"); } catch (e) { console.log("pipe list err:", e.message); }
  for (const n of names) {
    const m = /^mojo\.(\d+)\.control$/.exec(n);
    if (m && m[1] !== "28080") return parseInt(m[1], 10);
  }
  return null;
}

function sendOnce(pid, cmd, id) {
  return new Promise((resolve) => {
    const sock = net.connect(`\\\\.\\pipe\\mojo.${pid}.control.${PIPE_SUFFIX}`);
    let got = { ack: false, reply: null, err: null };
    sock.on("data", frameReader(f => {
      if (f.op === 3) { got.ack = true; }
      if (f.op === 4) { got.reply = f; sock.end(); resolve(got); }
      if (f.op === 5) { got.err = f.msg; sock.end(); resolve(got); }
    }));
    sock.on("error", e => { got.err = e.message; resolve(got); });
    sock.on("connect", () => sock.write(encodeFrame({ op: 2, requestId: id, flags: 1, cmd, body: Buffer.alloc(0) })));
    setTimeout(() => { try { sock.destroy(); } catch (e) {} resolve(got); }, 6000);
  });
}

(async () => {
  const pid = findTestPid();
  if (!pid) { console.log("FAIL: 测试号不在线（只有生产 28080）"); process.exit(2); }
  console.log(`测试号 pid=${pid}`);

  try { await addon.loadModuleManualAsync(pid, DLL); console.log("注入 OK"); }
  catch (e) { console.log("注入失败:", e.message); process.exit(3); }
  await new Promise(r => setTimeout(r, 2500));

  const before = fs.existsSync(GUARD_LOG) ? fs.readFileSync(GUARD_LOG, "utf8") : "";
  let ok = 0, bad = 0;
  for (let i = 0; i < 3; i++) {
    const r = await sendOnce(pid, "OidbSvcTrpcTcp.0xfe5_2", 0x7001 + i);
    if (r.reply) { console.log(`  #${i + 1} ✓ ack+reply (${r.reply.msg})`); ok++; }
    else { console.log(`  #${i + 1} ✗ ${r.err || "无回包"}`); bad++; }
    await new Promise(r2 => setTimeout(r2, 800));
  }

  const after = fs.existsSync(GUARD_LOG) ? fs.readFileSync(GUARD_LOG, "utf8") : "";
  const newGuards = after.split("\n").filter(l => l.includes("GUARD:") && !before.includes(l));
  console.log(`\n结果: ${ok}/3 成功, 护栏新增捕获 ${newGuards.length} 次`);
  newGuards.forEach(l => console.log("  " + l.trim()));

  const still = execSync(`tasklist /FI "PID eq ${pid}" /NH`).toString().includes(String(pid));
  console.log(`QQ ${pid} ${still ? "存活 ✓" : "已死 ✗"}`);
  process.exit(ok === 3 && newGuards.length === 0 && still ? 0 : 1);
})();
