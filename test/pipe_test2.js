#!/usr/bin/env node
/* pipe_test2.js —— v2.4.4 协议全量验证：op1 hello / op2 请求 / op3 ack / op4 reply / op7 登录态 */
const net = require("net");
const fs = require("fs");
const { spawn, spawnSync } = require("child_process");

const addon = require("D:/SnowLuma-v2/native/snowluma-v2-win32-x64.node");
const MAGIC = 0x31504851;
const ROOT = "D:/SnowLuma-v2/test";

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
        if (header.readUInt32LE(0) !== MAGIC) throw new Error("bad magic");
        pending = { op: header.readUInt16LE(6), requestId: header.readUInt32LE(8), status: header.readInt32LE(12),
          flags: header.readUInt32LE(16), value0: header.readBigUInt64LE(32),
          cmdLen: header.readUInt32LE(20), msgLen: header.readUInt32LE(24), bodyLen: header.readUInt32LE(28),
          recv: 0, payload: Buffer.alloc(header.readUInt32LE(20)+header.readUInt32LE(24)+header.readUInt32LE(28)) };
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

(async () => {
  console.log("== v2.4.4 协议全量测试 ==");
  const gcc = "D:/toolchains/w64devkit/w64devkit/bin/gcc.exe";
  spawnSync(gcc, ["-O0", "-o", `${ROOT}/host_app.exe`, `${ROOT}/host_app.c`]);
  spawnSync(gcc, ["-shared", "-O2", "-I", "D:/SnowLuma-v2/native/hook_dll",
                  "-I", "D:/toolchains/minhook/minhook-master/include",
                  "-o", `${ROOT}/qq_hook_v2_new.dll`, "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2.c",
                  "D:/toolchains/minhook/minhook-master/build/libMinHook.a", "-static-libgcc"], { stdio: "inherit" });

  const host = spawn(`${ROOT}/host_app.exe`, [], { stdio: "ignore" });
  await new Promise(r => setTimeout(r, 600));
  await addon.loadModuleManualAsync(host.pid, `${ROOT}/qq_hook_v2_new.dll`);
  await new Promise(r => setTimeout(r, 800));

  // ① control：ack + reply
  const got = [];
  await new Promise((resolve, reject) => {
    const s = net.connect(`\\\\.\\pipe\\mojo.${host.pid}.control`);
    s.on("data", frameReader(f => {
      got.push(f.op);
      console.log(`  ← op=${f.op}${f.op===3?" (ack)":f.op===4?" (reply)":""} id=${f.requestId} cmd=${f.cmd} msg=${f.msg} body=${f.body.toString()}`);
      if (f.op === 4) resolve();
    }));
    s.on("error", reject);
    s.on("connect", () => s.write(encodeFrame({ op: 2, requestId: 7, flags: 1, cmd: "trpc.test.Ping", body: Buffer.from("v22") })));
    setTimeout(() => reject(new Error("ack/reply 超时")), 6000);
  });

  // ② recv：hello + login
  const recvOps = [];
  await new Promise((resolve, reject) => {
    const s = net.connect(`\\\\.\\pipe\\mojo.${host.pid}.recv`);
    s.on("data", frameReader(f => {
      recvOps.push(f.op);
      console.log(`  ← op=${f.op}${f.op===1?" (hello)":f.op===7?" (login)":""} msg=${f.msg}`);
      if (recvOps.includes(1) && recvOps.includes(7)) resolve();
    }));
    s.on("error", reject);
    setTimeout(() => reject(new Error("hello/login 超时")), 6000);
  });

  host.kill();
  const ok = got.includes(3) && got.includes(4) && recvOps.includes(1) && recvOps.includes(7);
  console.log(ok ? "ALL_OK (ack/reply/hello/login 全通)" : `FAIL ops=${got}/${recvOps}`);
  process.exit(ok ? 0 : 1);
})().catch(e => { console.error("TEST FAIL:", e.message); process.exit(1); });
