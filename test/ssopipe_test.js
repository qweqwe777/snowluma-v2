#!/usr/bin/env node
/* ssopipe_test.js —— 端到端验证：QPS1 op2 -> 自己的 SSO 发送 -> op4 回包
 * 用法：node ssopipe_test.js <QQ宿主pid>
 * 说明：第一次可能因「this 还没抓到」被拒（status=-1），会自动重试一次。
 */
const net = require("net");
const MAGIC = 0x31504851;
const pid = Number(process.argv[2]);
if (!pid) { console.error("usage: node ssopipe_test.js <pid>"); process.exit(1); }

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
                    cmdLen, msgLen, bodyLen, got: 0, buf: Buffer.alloc(cmdLen + msgLen + bodyLen) };
      }
      const n = Math.min(pending.buf.length - pending.got, chunk.length - off);
      chunk.copy(pending.buf, pending.got, off, off + n); pending.got += n; off += n;
      if (pending.got < pending.buf.length) continue;
      const f = pending; pending = null;
      f.cmd = f.buf.subarray(0, f.cmdLen).toString("utf8");
      f.msg = f.buf.subarray(f.cmdLen, f.cmdLen + f.msgLen).toString("utf8");
      f.body = f.buf.subarray(f.cmdLen + f.msgLen);
      onFrame(f);
    }
  };
}

const cmd = "trpc.msg.register_proxy.RegisterProxy.SsoGetGroupMsg";
const body = Buffer.from("0a0e089bbfcee90310fe9b1818fe9b181001", "hex");

let rid = 7;
let sock;
function send() {
  console.log(`-> op2 rid=${rid} cmd=${cmd} body=${body.length}B`);
  sock.write(encodeFrame({ op: 2, requestId: rid, flags: 1, cmd, body }));
}

sock = net.connect(`\\\\.\\pipe\\mojov2.${pid}.control`);
sock.on("data", frameReader(f => {
  console.log(`<- op=${f.op} rid=${f.requestId} status=${f.status} msg=${JSON.stringify(f.msg)} bodyLen=${f.body.length}`);
  if (f.op !== 4) return;
  if (f.body.length > 0) {
    console.log("BODY_HEAD", f.body.subarray(0, 64).toString("hex"));
    console.log("SSO_PIPE_OK");
    process.exit(0);
  }
  if (rid === 7) { rid = 8; console.log("首次未就绪，6 秒后重试"); setTimeout(send, 6000); }
  else { console.error("SSO_PIPE_FAIL"); process.exit(3); }
}));
sock.on("error", e => { console.error("socket error:", e.message); process.exit(1); });
sock.on("connect", () => { console.log(`connected mojov2.${pid}.control`); send(); });
setTimeout(() => { console.error("TIMEOUT"); process.exit(2); }, 60000);
