#!/usr/bin/env node
/* pipe_probe_official.js —— 冒充 JS 客户端，向官方 DLL 的 control 管道发 op:2 请求
 * 目的：验证官方 DLL 的 SSO 转发是否工作（发 SsoGetGroupMsg 拉群消息，只读）
 * 用法：node pipe_probe_official.js <pid> [cmd] [groupUin]
 */
const net = require("net");
const MAGIC = 0x31504851;

function encodeFrame({ op, requestId = 0, status = 0, flags = 0, value0 = 0n, cmd = "", msg = "", body = Buffer.alloc(0) }) {
  const cmdBuf = Buffer.from(cmd, "utf8");
  const msgBuf = Buffer.from(msg, "utf8");
  const h = Buffer.alloc(40);
  h.writeUInt32LE(MAGIC, 0);
  h.writeUInt16LE(1, 4);
  h.writeUInt16LE(op, 6);
  h.writeUInt32LE(requestId, 8);
  h.writeInt32LE(status, 12);
  h.writeUInt32LE(flags, 16);
  h.writeUInt32LE(cmdBuf.length, 20);
  h.writeUInt32LE(msgBuf.length, 24);
  h.writeUInt32LE(body.length, 28);
  h.writeBigUInt64LE(BigInt(value0), 32);
  return Buffer.concat([h, cmdBuf, msgBuf, body]);
}

function frameReader(onFrame) {
  let header = Buffer.alloc(40), headerBytes = 0, pending = null;
  return (chunk) => {
    let off = 0;
    while (off < chunk.length) {
      if (!pending) {
        const n = Math.min(40 - headerBytes, chunk.length - off);
        chunk.copy(header, headerBytes, off, off + n);
        headerBytes += n; off += n;
        if (headerBytes < 40) continue;
        headerBytes = 0;
        if (header.readUInt32LE(0) !== MAGIC) { console.log("bad magic:", header.toString("hex")); return; }
        pending = {
          op: header.readUInt16LE(6), requestId: header.readUInt32LE(8),
          status: header.readInt32LE(12), flags: header.readUInt32LE(16),
          cmdLen: header.readUInt32LE(20), msgLen: header.readUInt32LE(24),
          bodyLen: header.readUInt32LE(28), recv: 0,
          payload: Buffer.alloc(header.readUInt32LE(20) + header.readUInt32LE(24) + header.readUInt32LE(28))
        };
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

const pid = parseInt(process.argv[2] || "0", 10);
const cmd = process.argv[3] || "trpc.msg.register_proxy.RegisterProxy.SsoGetGroupMsg";
const groupUin = process.argv[4] || "";

(async () => {
  console.log(`连接 \\\\.\\pipe\\mojo.${pid}.control`);
  const sock = net.connect(`\\\\.\\pipe\\mojo.${pid}.control`);
  let helloDone = false;

  const reader = frameReader((f) => {
    console.log(`← op=${f.op} id=${f.requestId} status=${f.status} cmd=${f.cmd} msg=${f.msg.slice(0, 60)} bodyLen=${f.body.length}`);
    if (f.op === 1 && !helloDone) {
      helloDone = true;
      console.log(`  ✓ hello: pipeName=${f.msg} pid=${f.value0}`);
      console.log("发送 op:2 请求...");
      sock.write(encodeFrame({
        op: 2, requestId: 0x5151, flags: 1, cmd,
        body: Buffer.alloc(0)
      }));
      return;
    }
    if (f.op === 4) {
      console.log(`  ✓ reply: error=${f.status} message=${f.msg}`);
      if (f.body.length >= 200) console.log("  body 前 64:", f.body.subarray(0, 64).toString("hex"));
      else if (f.body.length) console.log("  body:", f.body.toString("hex").slice(0, 200));
    }
  });

  sock.on("data", reader);
  sock.on("error", (e) => { console.error("socket error:", e.message); process.exit(1); });

  setTimeout(() => { console.log(helloDone ? "超时退出（无回包）" : "超时退出（无 hello）"); process.exit(0); }, 20000);
})();
