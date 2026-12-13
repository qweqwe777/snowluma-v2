#!/usr/bin/env python3
# identify_funcs.py —— 离线识别 slr dispatcher 持有的两个 wrapper 函数
# 方法：.pdata 定函数边界 → 函数体内 lea rip 引用 .rdata → 提取字符串（日志锚点）
import struct, re, bisect

P38 = r"D:\233-offload\qq937-full\Files\versions\9.9.38-55173\resources\app\wrapper.node"
data = open(P38, "rb").read()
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

def rva2off(rva):
    for nm, (srva, sz, ptr, rawsz) in secs.items():
        if srva <= rva < srva + max(sz, rawsz):
            return ptr + (rva - srva)
    return None

trva, tsz, tptr, _ = secs[".text"]
text = data[tptr:tptr+tsz]
rrva, rsz, rptr, _ = secs[".rdata"]
rdata = data[rptr:rptr+rsz]
prva, psz, pptr, _ = secs[".pdata"]
pdata = data[pptr:pptr+psz]
nrf = len(pdata)//12
begins = [struct.unpack_from("<I", pdata, i*12)[0] for i in range(nrf)]

def func_range(rva):
    i = bisect.bisect_right(begins, rva) - 1
    if i >= 0:
        b, e = struct.unpack_from("<II", pdata, i*12)
        if b <= rva < e: return b, e
    return rva, rva + 512

def cstr_at_rva(rva):
    o = rva2off(rva)
    if o is None: return None
    end = data.find(b"\0", o, o+200)
    if end < 0: return None
    s = data[o:end]
    if len(s) < 4: return None
    try:
        t = s.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not all(32 <= ord(c) < 127 or c in "\t" for c in t): return None
    return t

for target in (0x1CA6BF8, 0x77EEFC, 0x7816B0):
    b, e = func_range(target)
    print(f"\n==== wrapper+0x{target:X}  func=[0x{b:X},0x{e:X}) size={e-b} ====")
    fo = rva2off(b)
    print("  head:", data[fo:fo+32].hex(" "))
    body = data[fo:fo+(e-b)]
    seen = set()
    for m in re.finditer(rb"\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", body):
        i = m.start()
        if i + 7 > len(body): break
        disp = struct.unpack_from("<i", body, i+3)[0]
        tgt = b + i + 7 + disp
        if rrva <= tgt < rrva + rsz:
            s = cstr_at_rva(tgt)
            if s and s not in seen:
                seen.add(s)
                print(f"  str@+0x{tgt:X}: {s[:110]!r}")
        if len(seen) >= 14: break