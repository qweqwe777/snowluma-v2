#!/usr/bin/env python3
# scan_wrapper_recv2.py —— 收包路径定位 第二步
# A) 从 9.9.33 wrapper.node 提取 0x4EA352 投递 thunk 的真实字节，在 9.9.38 里搜同款/变体
# B) 9.9.38 里找 MsgPush / SsoSyncMsgNotify / SyncPushNotifyMsgMgr 字符串的 lea 引用，
#    用 .pdata 定位引用所在函数起始（sl2_locate 同款思路）
import struct, re, bisect

P38 = r"D:\233-offload\qq937-full\Files\versions\9.9.38-55173\resources\app\wrapper.node"
P33 = r"D:\QQ\versions\9.9.33-52230\resources\app\wrapper.node"

def load(path):
    data = open(path, "rb").read()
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
    return data, secs

def rva2off(secs, rva):
    for name, (srva, sz, ptr, rawsz) in secs.items():
        if srva <= rva < srva + max(sz, rawsz):
            return ptr + (rva - srva)
    return None

d38, s38 = load(P38)
t38rva, t38sz, t38ptr, _ = s38[".text"]
text38 = d38[t38ptr:t38ptr+t38sz]

# ---- A) 9.9.33 thunk 字节 ----
try:
    d33, s33 = load(P33)
    off33 = rva2off(s33, 0x4EA352)
    thunk33 = d33[off33:off33+24]
    print("A) 9.9.33 @0x4EA352 bytes:", thunk33.hex(" "))
    # 在 9.9.38 搜前 12 字节
    for n in (16, 12, 10, 8):
        needle = thunk33[:n]
        hits = [m.start() for m in re.finditer(re.escape(needle), text38)]
        print(f"   前{n}字节在9.9.38命中: {len(hits)} -> " + ", ".join(hex(t38rva+h) for h in hits[:8]))
        if hits: break
except FileNotFoundError:
    print("A) 9.9.33 wrapper.node 不存在，跳过")

# 宽松 thunk 变体：mov rax,[rcx] 后接 jmp/call [rax+off]
print("\nA2) 9.9.38 变体 thunk（48 8B 01 + FF A0/90/60/50 off）:")
for m in re.finditer(rb"\x48\x8b\x01\xff[\xa0\x90]", text38):
    off = struct.unpack_from("<I", text38, m.start()+4)[0]
    if off == 0xC8:
        print(f"   ★ 0x{t38rva+m.start():X}: mov rax,[rcx]; jmp/call [rax+0xc8]")
cnt = {}
for m in re.finditer(rb"\x48\x8b\x01\xff[\xa0\x90](....)", text38, re.DOTALL):
    off = struct.unpack("<I", m.group(1))[0]
    cnt[off] = cnt.get(off, 0) + 1
print("   off 分布(top10):", sorted(cnt.items(), key=lambda x:-x[1])[:10])

# ---- B) 字符串锚点 → lea 引用 → 函数起始 ----
rd38rva, rd38sz, rd38ptr, _ = s38[".rdata"]
rdata38 = d38[rd38ptr:rd38ptr+rd38sz]
pd38rva, pd38sz, pd38ptr, _ = s38[".pdata"]
pdata = d38[pd38ptr:pd38ptr+pd38sz]
nrf = len(pdata) // 12
begins = [struct.unpack_from("<I", pdata, i*12)[0] for i in range(nrf)]

def func_start(rva):
    i = bisect.bisect_right(begins, rva) - 1
    if i >= 0:
        b, e = struct.unpack_from("<II", pdata, i*12)
        if b <= rva < e: return b
    return None

anchors = {
    "MsgPush@0x4332610": 0x4332610,
    "MsgPush@0x44D4F50": 0x44D4F50,
    "MsgPush@0x44D4FB0": 0x44D4FB0,
    "SsoSyncMsgNotify@0x44CBB36": 0x44CBB36,
    "SsoSyncMsgNotify@0x48F64FC": 0x48F64FC,
    "SsoPushAck@0x44D4FBE": 0x44D4FBE,
}
print("\nB) lea refs（单遍扫描 .text）:")
refs = {k: [] for k in anchors}
rev = {v: k for k, v in anchors.items()}
for m in re.finditer(rb"\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text38):
    i = m.start()
    disp = struct.unpack_from("<i", text38, i+3)[0]
    tgt = t38rva + i + 7 + disp
    if tgt in rev:
        refs[rev[tgt]].append(t38rva + i)
for k, sites in refs.items():
    print(f"  {k}: {len(sites)} ref(s)")
    for s in sites[:6]:
        fs = func_start(s)
        print(f"     lea@0x{s:X}  func_start={'0x%X'%fs if fs else '?'}")

# SyncPushNotifyMsgMgr 字符串位置
for m in re.finditer(rb"SyncPushNotifyMsgMgr", rdata38):
    print(f"  SyncPushNotifyMsgMgr str @0x{rd38rva+m.start():X}")