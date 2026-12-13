#!/usr/bin/env node
/* op6_verify.js —— op6 主动推包端到端验证（2026-12-13 交接文档 §8.2 续做）
 * 用法：node op6_verify.js <pid> [prefix=mojov3]
 * 流程：连 recv（收 HELLO/LOGIN）→ control 发 op2 真实 SSO 请求（SsoGetGroupMsg，
 *       body 为 12-13 实证可用的 18 字节）→ control 收 op4 回包、recv 收 op6 推包，
 *       两者 body 逐字节一致且 op6.value0=rid、LOGIN.flags bit2=1 → OP6_OK
 * 注意：recv 单实例 OUTBOUND，本脚本退出后该实例的 recv 会被残留连接占住（§6 已知限制），
 *       所以 prefix 必须用没被连过的干净实例。
 */
const net = require("net");
const MAGIC = 0x31504851;
const pid = Number(process.argv[2]);
const prefix = process.argv[3] || "mojov3";
if (!pid) { console.error("usage: node op6_verify.js <pid> [prefix]"); process.exit(1); }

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

let rid = 0x9001;
let retries = 0;
let replyBody = null;
let op6Frame = null;
let loginInfo = null;

const recv = net.connect(`\\\\.\\pipe\\${prefix}.${pid}.recv`);
recv.on("connect", () => console.log(`[recv] connected ${prefix}.${pid}.recv`));
recv.on("data", frameReader(f => {
  console.log(`[recv] <- op=${f.op} status=${f.status} flags=${f.flags} value0=${f.value0} cmd=${JSON.stringify(f.cmd)} msg=${JSON.stringify(f.msg)} bodyLen=${f.body.length}`);
  if (f.op === 7) loginInfo = f;
  if (f.op === 6) { op6Frame = f; if (replyBody) finish(); }
}));
recv.on("error", e => { console.error("[recv] error:", e.message); process.exit(1); });

const ctrl = net.connect(`\\\\.\\pipe\\${prefix}.${pid}.control`);
function send() {
  console.log(`[ctrl] -> op2 rid=${rid} cmd=${CMD} body=${BODY.length}B`);
  ctrl.write(encodeFrame({ op: 2, requestId: rid, flags: 1, cmd: CMD, body: BODY }));
}
ctrl.on("connect", () => { console.log(`[ctrl] connected ${prefix}.${pid}.control`); send(); });
ctrl.on("data", frameReader(f => {
  console.log(`[ctrl] <- op=${f.op} rid=${f.requestId} status=${f.status} msg=${JSON.stringify(f.msg)} bodyLen=${f.body.length}`);
  if (f.op === 4) {
    if (f.status === 0 && f.body.length > 0) {
      replyBody = f.body;
      console.log("[ctrl] REPLY_HEAD", f.body.subarray(0, 48).toString("hex"));
      if (op6Frame) finish();
    } else if (retries < 24) {
      retries++; rid++;
      console.log(`[ctrl] 未就绪(status=${f.status})，6 秒后第 ${retries} 次重试`);
      setTimeout(send, 6000);
    } else { console.error("OP6_FAIL: 重试耗尽"); process.exit(3); }
  }
  if (f.op === 5) console.error("[ctrl] op5 error:", f.msg);
}));
ctrl.on("error", e => { console.error("[ctrl] error:", e.message); process.exit(1); });

function finish() {
  const same = op6Frame.body.equals(replyBody);
  console.log(`[result] op6: seq(value0)=${op6Frame.value0} cmd=${op6Frame.cmd} uin(msg)=${op6Frame.msg} bodyLen=${op6Frame.body.length}`);
  console.log(`[result] LOGIN: flags=${loginInfo ? loginInfo.flags : "?"} uin=${loginInfo ? loginInfo.value0 : "?"}`);
  console.log(`[result] op4 与 op6 body 逐字节一致: ${same} (${replyBody.length}B)`);
  if (same && op6Frame.value0 === BigInt(rid) && loginInfo && (loginInfo.flags & 4)) {
    console.log("OP6_OK"); process.exit(0);
  }
  console.error("OP6_PARTIAL"); process.exit(4);
}
setTimeout(() => { console.error("OP6_TIMEOUT"); process.exit(2); }, 180000);