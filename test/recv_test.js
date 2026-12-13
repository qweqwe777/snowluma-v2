#!/usr/bin/env node
/* recv_test.js —— 连 recv 管道，打印 HELLO / LOGIN 帧（验证 uin 检测） */
const net = require("net");
const MAGIC = 0x31504851;
const pid = Number(process.argv[2]);
const prefix = process.argv[3] || "mojov2";
if (!pid) { console.error("usage: node recv_test.js <pid> [prefix]"); process.exit(1); }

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
        if (header.readUInt32LE(0) !== MAGIC) throw new Error("bad frame");
        const cmdLen = header.readUInt32LE(20), msgLen = header.readUInt32LE(24), bodyLen = header.readUInt32LE(28);
        pending = { op: header.readUInt16LE(6), rid: header.readUInt32LE(8), status: header.readInt32LE(12),
                    flags: header.readUInt32LE(16), value0: header.readBigUInt64LE(32),
                    cmdLen, msgLen, bodyLen, got: 0, buf: Buffer.alloc(cmdLen + msgLen + bodyLen) };
      }
      const n = Math.min(pending.buf.length - pending.got, chunk.length - off);
      chunk.copy(pending.buf, pending.got, off, off + n); pending.got += n; off += n;
      if (pending.got < pending.buf.length) continue;
      const f = pending; pending = null;
      f.cmd = f.buf.subarray(0, f.cmdLen).toString("utf8");
      f.msg = f.buf.subarray(f.cmdLen, f.cmdLen + f.msgLen).toString("utf8");
      onFrame(f);
    }
  };
}

const sock = net.connect(`\\\\.\\pipe\\${prefix}.${pid}.recv`);
sock.on("data", frameReader(f => {
  console.log(`<- op=${f.op} status=${f.status} flags=${f.flags} value0=${f.value0} cmd=${JSON.stringify(f.cmd)} msg=${JSON.stringify(f.msg)}`);
}));
sock.on("error", e => { console.error("socket error:", e.message); process.exit(1); });
sock.on("connect", () => console.log(`connected ${prefix}.${pid}.recv`));
setTimeout(() => { console.log("RECV_TEST_DONE"); process.exit(0); }, 25000);
