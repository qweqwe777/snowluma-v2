#!/usr/bin/env node
/* pipe_test.js —— 对 v2 hook DLL 的 QPS1 管道协议做端到端验证
 * 流程：起宿主 → 注入 qq_hook_v2.dll → 作为 JS 客户端连 control 管道 →
 *       发 op:2 echo 帧 → 校验回包 → 连 recv 管道 → 校验 hello。
 * 协议实现按 index.mjs FrameReader 逆向结果。
 */
const net = require("net");
const fs = require("fs");
const { spawn } = require("child_process");

const addon = require("D:/SnowLuma-v2/native/snowluma-v2-win32-x64.node");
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
        const magic = header.readUInt32LE(0), version = header.readUInt16LE(4);
        if (magic !== MAGIC || version !== 1) throw new Error("bad frame magic/version");
        pending = {
          op: header.readUInt16LE(6), requestId: header.readUInt32LE(8),
          status: header.readInt32LE(12), flags: header.readUInt32LE(16),
          value0: header.readBigUInt64LE(32),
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

async function main() {
  console.log("== qq_hook_v2 QPS1 管道协议测试 ==");
  const ROOT = "D:/SnowLuma-v2/test";
  const gcc = "D:/toolchains/w64devkit/w64devkit/bin/gcc.exe";
  const { spawnSync } = require("child_process");

  spawnSync(gcc, ["-O0", "-o", `${ROOT}/host_app.exe`, `${ROOT}/host_app.c`]);
  spawnSync(gcc, ["-shared", "-O2", `-I`, "D:/SnowLuma-v2/native/hook_dll",
                  "-o", `${ROOT}/qq_hook_v2.dll`, "D:/SnowLuma-v2/native/hook_dll/qq_hook_v2.c"],
            { stdio: "inherit" });

  const host = spawn(`${ROOT}/host_app.exe`, [], { stdio: "ignore" });
  await new Promise(r => setTimeout(r, 600));
  console.log("宿主 pid =", host.pid);

  await addon.loadModuleManualAsync(host.pid, `${ROOT}/qq_hook_v2.dll`);
  await new Promise(r => setTimeout(r, 800));   /* 等 DLL 起管道 */

  /* ① control：echo 往返 */
  const echoResult = await new Promise((resolve, reject) => {
    const sock = net.connect(`\\\\.\\pipe\\mojo.${host.pid}.control`);
    const read = frameReader(f => {
      if (f.requestId === 42) resolve(f);
    });
    sock.on("data", read);
    sock.on("error", reject);
    sock.on("connect", () => {
      sock.write(encodeFrame({ op: 2, requestId: 42, flags: 1, cmd: "trpc.test.Echo", body: Buffer.from("v2-ping") }));
    });
    setTimeout(() => reject(new Error("echo 超时")), 5000);
  });
  console.log("✅ echo 回包: cmd=%j msg=%j body=%j", echoResult.cmd, echoResult.msg, echoResult.body.toString());

  /* ② recv：hello */
  const hello = await new Promise((resolve, reject) => {
    const sock = net.connect(`\\\\.\\pipe\\mojo.${host.pid}.recv`);
    const read = frameReader(f => resolve(f));
    sock.on("data", read);
    sock.on("error", reject);
    setTimeout(() => reject(new Error("hello 超时")), 5000);
  });
  console.log("✅ hello: op=%d cmd=%j msg=%j", hello.op, hello.cmd, hello.msg);

  host.kill();
  console.log("PIPE_TEST_OK");
  process.exit(0);
}

main().catch(e => { console.error("PIPE TEST FAIL:", e.message); process.exit(1); });
