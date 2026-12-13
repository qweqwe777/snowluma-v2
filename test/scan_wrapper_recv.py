#!/usr/bin/env python3
# scan_wrapper_recv.py —— 离线扫描 wrapper.node（9.9.38），找收包路径定位线索
# 1) 投递 thunk 字节特征：48 8B 01 48 8B 80 <off32> FF E0（mov rax,[rcx]; mov rax,[rax+off]; jmp rax）
#    9.9.33 上 off=0xc8 的 thunk 在 RVA 0x4EA352（probe1/2/3 实证，24 个 SSO 命令桩都走它）
# 2) 收包相关字符串锚点（供 sl2_locate 式「字符串→lea 引用→函数」定位）
# 只读文件，不碰进程。
import struct, sys, re

PATH = r"D:\233-offload\qq937-full\Files\versions\9.9.38-55173\resources\app\wrapper.node"
data = open(PATH, "rb").read()
print(f"file size = {len(data):,}")

lfanew = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
optsize = struct.unpack_from("<H", data, lfanew + 20)[0]
sect = lfanew + 24 + optsize
secs = {}
for i in range(nsec):
    off = sect + i * 40
    name = data[off:off+8].rstrip(b"\0").decode()
    vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
    secs[name] = (rva, vsize, rawptr, rawsize)
    print(f"sec {name:8s} rva=0x{rva:X} vsize=0x{vsize:X}")

text_rva, text_sz, text_ptr, _ = secs[".text"]
text = data[text_ptr:text_ptr+text_sz]

# ---- 1) thunk 特征 ----
print("\n== thunk pattern: 48 8B 01 48 8B 80 <off> FF E0 ==")
pat = re.compile(rb"\x48\x8b\x01\x48\x8b\x80(....)\xff\xe0", re.DOTALL)
hits = {}
for m in pat.finditer(text):
    off = struct.unpack("<I", m.group(1))[0]
    hits.setdefault(off, []).append(text_rva + m.start())
for off, rvas in sorted(hits.items()):
    print(f"  vtable+0x{off:X}: {len(rvas)} hit(s) -> " + ", ".join(f"0x{r:X}" for r in rvas[:8]))
if 0xC8 in hits:
    print(f"  ★ 0xc8 thunk RVA(s): {[hex(r) for r in hits[0xC8]]}  （9.9.33 对应 0x4EA352）")

# ---- 2) 字符串锚点 ----
print("\n== string anchors in .rdata ==")
rdata_rva, rdata_sz, rdata_ptr, _ = secs[".rdata"]
rdata = data[rdata_ptr:rdata_ptr+rdata_sz]
anchors = [b"SsoSyncMsgNotify", b"OlPushService", b"MsgPush", b"SsoPushAck",
           b"RecvSSO", b"OnSsoRecv", sso_recv := b"sso_recv", b"SsoReceive",
           b"RegisterSso", b"UnRegisterSso", b"SendSSORequest cmd=",
           b"SsoHeartBeat", b"push notify", b"PushNotify", b"OnPush"]
for a in anchors:
    idxs = [m.start() for m in re.finditer(re.escape(a), rdata)]
    if idxs:
        print(f"  {a.decode():24s} x{len(idxs)}: " + ", ".join(f"0x{rdata_rva+i:X}" for i in idxs[:6]))
        # 打印首个命中前后文，看完整字符串
        i = idxs[0]
        s = rdata[max(0,i-32):i+96]
        print(f"      ctx: {s!r}")
    else:
        print(f"  {a.decode():24s} -")

# ---- 3) 谁引用了 0xc8 thunk（lea rip 相对，单遍扫描）----
if 0xC8 in hits:
    print("\n== lea refs to 0xc8 thunk ==")
    tset = set(hits[0xC8])
    refs = {t: [] for t in tset}
    for m in re.finditer(rb"\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text):
        i = m.start()
        disp = struct.unpack_from("<i", text, i + 3)[0]
        tgt = text_rva + i + 7 + disp
        if tgt in refs:
            refs[tgt].append(text_rva + i)
    for t in sorted(refs):
        print(f"  thunk 0x{t:X}: {len(refs[t])} lea ref(s): " + ", ".join(f"0x{r:X}" for r in refs[t][:12]))