#!/usr/bin/env node
/* v5_verify.js —— v2.5.2 完整验证（2026-12-13 晚）
 * 用法：node v5_verify.js <pid> [prefix=mojov5]
 * phase1：recv 断线重连（RECV_REUSE_OK）
 * phase2：不发请求，等 op6 收包路径帧（flags bit3=RECV_PATH，真实入站流量）→ RECV_PUSH_OK
 * phase3：op2 自发请求 → op4 status=0 + op6 flags=0 回包（body 一致）+ op6 flags bit1 观测发包帧
 *         → ALL_OK
 */
const net = require("net");
const MAGIC = 0x31504851;
const pid = Number(process.argv[2]);
const prefix = process.argv[3] || "mojov5";
if (!pid) { console.error("usage: node v5_verify.js <pid> [prefix]"); process.exit(1); }

const CMD = "trpc.msg.register_proxy.RegisterProxy.SsoGetGroupMsg";
const BODY = Buffer.from("0a0e089bbfcee90310fe9b1818fe9b181001", "hex");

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
  let header = Buffer.alloc(40), hb = 0, pending = null;
  return (chunk) => {
    let off = 0;
    while (off < chunk.length) {
      if (!pending) {
        const n = Math.min(40 - hb, chunk.length - off);
        chunk.copy(header, hb, off, off + n); hb += n; off += n;
        if (hb < 40) continue;
        hb = 0;
        if (header.readUInt32LE(0) !== MAGIC || header.readUInt16LE(4) !== 1) throw new Error("bad frame");
        const cmdLen = header.readUInt32LE(20), msgLen = header.readUInt32LE(24), bodyLen = header.readUInt32LE(28);
        pending = { op: header.readUInt16LE(6), requestId: header.readUInt32LE(8), status: header.readInt32LE(12),
                    flags: header.readUInt32LE(16), value0: header.readBigUInt64LE(32),
                    cmdLen, msgLen, bodyLen, got: 0, buf: Buffer.alloc(cmdLen + msgLen + bodyLen) };
      }
      const n = Math.min(pending.buf.length - pending.got, chunk.length - off);
      chunk.copy(pending.buf, pending.got, off, off + n); pending.got += n; off += n;
      if (pending.got < pending.buf.length) continue;
      const f = pending; pending = null;
      f.cmd = f.buf.subarray(0, f.cmdLen).toString("utf8");
      f.msg = f.buf.subarray(f.cmdLen, f.cmdLen + f.msgLen).toString("utf8");
      f.body = Buffer.from(f.buf.subarray(f.cmdLen + f.msgLen));
      onFrame(f);
    }
  };
}
const connectRecv = () => net.connect(`\\\\.\\pipe\\${prefix}.${pid}.recv`);

let phase = 1, finished = false;
let recvPathCount = 0; const recvCmds = new Set();
let obsSendSeen = false;
let replyBody = null, replyRid = 0, op6Reply = null;
let rid = 0xB001, retries = 0;
let recv, ctrl;

/* phase1：断线重连 */
console.log(`[phase1] recv 断线重连 ${prefix}.${pid}.recv`);
const r1 = connectRecv();
let got1 = false;
r1.on("error", e => { console.error("[phase1] 首连失败:", e.message); process.exit(1); });
r1.on("data", frameReader(f => { if (f.op === 7) got1 = true; }));
setTimeout(() => {
  if (!got1) { console.error("PHASE1_FAIL"); process.exit(1); }
  r1.destroy();
  setTimeout(() => {
    const r2 = connectRecv();
    let got2 = false;
    r2.on("error", e => { console.error("RECV_REUSE_FAIL:", e.message); process.exit(1); });
    r2.on("data", frameReader(f => {
      if (f.op === 7 && !got2) { got2 = true; console.log("RECV_REUSE_OK"); r2.destroy(); setTimeout(startPhase2, 700); }
    }));
    setTimeout(() => { if (!got2) { console.error("RECV_REUSE_FAIL: 重连无 LOGIN"); process.exit(1); } }, 5000);
  }, 700);
}, 2500);

/* phase2：收包路径推流 */
function startPhase2() {
  phase = 2;
  console.log("[phase2] 等 op6 收包路径帧（flags bit3），不发任何请求...");
  recv = connectRecv();
  recv.on("error", e => { console.error("[recv] error:", e.message); process.exit(1); });
  recv.on("data", frameReader(f => {
    if (f.op === 7) console.log(`[recv] LOGIN flags=${f.flags} uin=${f.value0}`);
    if (f.op === 6) {
      if (f.flags & 8) {
        recvPathCount++; recvCmds.add(f.cmd);
        if (recvPathCount <= 5) console.log(`[recvpath] seq=${f.value0} status=${f.status} cmd=${f.cmd} uin=${f.msg} bodyLen=${f.body.length}`);
        if (recvPathCount >= 3) startPhase3();
      } else if (f.flags & 2) {
        if (f.cmd === CMD) obsSendSeen = true;
      } else {
        op6Reply = f;
        if (replyBody) finish();
      }
    }
  }));
  setTimeout(() => { if (phase === 2) { console.error("RECV_PUSH_TIMEOUT: 60 秒无收包帧"); process.exit(2); } }, 60000);
}

/* phase3：自发请求回归 */
function startPhase3() {
  if (phase >= 3) return;
  phase = 3;
  console.log(`RECV_PUSH_OK（${recvPathCount} 帧入站，cmds: ${[...recvCmds].slice(0, 4).join(" | ")}）`);
  console.log("[phase3] op2→op4+op6 回归");
  ctrl = net.connect(`\\\\.\\pipe\\${prefix}.${pid}.control`);
  ctrl.on("connect", () => send());
  ctrl.on("error", e => { console.error("[ctrl] error:", e.message); process.exit(1); });
  ctrl.on("data", frameReader(f => {
    if (f.op === 4) {
      if (f.status === 0 && f.body.length > 0) {
        replyBody = f.body; replyRid = f.requestId;
        console.log(`[ctrl] op4 rid=${f.requestId} status=0 bodyLen=${f.body.length}`);
        if (op6Reply) finish();
      } else if (retries < 12) {
        retries++; rid++;
        console.log(`[ctrl] status=${f.status}，6 秒后重试`);
        setTimeout(send, 6000);
      } else { console.error("REGRESSION_FAIL"); process.exit(3); }
    }
  }));
}
function send() {
  console.log(`[ctrl] -> op2 rid=${rid}`);
  ctrl.write(encodeFrame({ op: 2, requestId: rid, flags: 1, cmd: CMD, body: BODY }));
}
function finish() {
  if (finished) return;
  finished = true;
  setTimeout(() => {   /* 等观测帧（20ms 周期）落袋 */
    const same = op6Reply.body.equals(replyBody);
    console.log(`[result] 回包 op6: seq=${op6Reply.value0} flags=${op6Reply.flags} body一致=${same}`);
    console.log(`[result] 观测发包帧(op6 flags bit1, cmd 匹配)=${obsSendSeen}`);
    if (same && op6Reply.value0 === BigInt(replyRid) && !(op6Reply.flags & 10) && obsSendSeen) {
      console.log("ALL_OK"); process.exit(0);
    }
    console.error("PARTIAL_OK（核心通过，观测帧缺失或标记异常）"); process.exit(4);
  }, 500);
}
setTimeout(() => { console.error("GLOBAL_TIMEOUT"); process.exit(2); }, 180000);