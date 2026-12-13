#!/usr/bin/env node
/* v2_sso_test.js —— 连 v2 测试管道发真实 SSO 请求，验证转发
 * v2 会调 wrapper+0x7788b0 发给 QQ（异步，reply 先回 forwarded-async）
 */
const net = require("net");
const MAGIC = 0x31504851;

function encodeFrame({ op, requestId = 0, status = 0, flags = 0, value0 = 0n, cmd = "", msg = "", body = Buffer.alloc(0) }) {
  const cmdBuf = Buffer.from(cmd, "utf8"), msgBuf = Buffer.from(msg, "utf8");
  const h = Buffer.alloc(40);
  h.writeUInt32LE(MAGIC, 0); h.writeUInt16LE(1, 4); h.writeUInt16LE(op, 6);
  h.writeUInt32LE(requestId, 8); h.writeInt32LE(status, 12); h.writeUInt32LE(flags, 16);
  h.writeUInt32LE(cmdBuf.length, 20); h.writeUInt32LE(msgBuf.length, 24); h.writeUInt32LE(body.length, 28);
  h.writeBigUInt64LE(BigInt(value0), 32);
  return Buffer.concat([h, cmdBuf, msgBuf, body]);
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
        if (header.readUInt32LE(0) !== MAGIC) { console.log("bad magic"); return; }
        pending = { op: header.readUInt16LE(6), requestId: header.readUInt32LE(8), status: header.readInt32LE(12),
          msgLen: header.readUInt32LE(24), cmdLen: header.readUInt32LE(20), bodyLen: header.readUInt32LE(28),
          recv: 0, payload: Buffer.alloc(header.readUInt32LE(20) + header.readUInt32LE(24) + header.readUInt32LE(28)) };
      }
      const n = Math.min(pending.payload.length - pending.recv, chunk.length - off);
      chunk.copy(pending.payload, pending.recv, off, off + n);
      pending.recv += n; off += n;
      if (pending.recv < pending.payload.length) continue;
      const f = pending; pending = null;
      let o = 0;
      f.cmd = f.payload.subarray(o, o + f.cmdLen).toString("utf8"); o += f.cmdLen;
      f.msg = f.payload.subarray(o, o + f.msgLen).toString("utf8"); o += f.msgLen;
      f.body = Buffer.from(f.payload.subarray(o, o + f.bodyLen));
      onFrame(f);
    }
  };
}

const pid = parseInt(process.argv[2] || "2784", 10);
const cmd = process.argv[3] || "OidbSvcTrpcTcp.0xfe5_2";

(async () => {
  console.log(`== v2 SSO 转发测试 pid=${pid} cmd=${cmd} ==`);
  const sock = net.connect(`\\\\.\\pipe\\mojo.${pid}.control.v2z`);
  let done = false;

  sock.on("data", frameReader(f => {
    console.log(`← op=${f.op} id=${f.requestId} status=${f.status} cmd=${f.cmd} msg=${f.msg} bodyLen=${f.body.length}`);
    if (f.op === 4 || f.op === 5) { done = true; sock.end(); }
  }));
  sock.on("error", e => { console.error("pipe error:", e.message); process.exit(1); });
  sock.on("connect", () => {
    console.log("已连接，发 op2 请求...");
    sock.write(encodeFrame({ op: 2, requestId: 0x6001, flags: 1, cmd, body: Buffer.alloc(0) }));
  });

  setTimeout(() => {
    console.log(done ? "完成" : "超时（无 reply）");
    process.exit(done ? 0 : 2);
  }, 8000);
})();
