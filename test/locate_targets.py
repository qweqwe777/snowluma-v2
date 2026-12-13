# -*- coding: utf-8 -*-
"""离线定位 wrapper.node 里的两个关键函数（换 QQ 版本后先跑这个）。

用法：
    python D:\\SnowLuma-v2\\test\\locate_targets.py [wrapper.node 路径]

输出：PE 构建信息 + recv 函数 RVA（字符串锚点 "MSF recv seq:" → lea xref → .pdata）
      + send 函数 RVA（44 字节 prologue 特征）。
不需要注入、不需要 QQ 在跑，纯读文件。两个 RVA 都能定位 → 版本可用。
"""
import struct
import sys

DEFAULT = r"D:\233-offload\qq937-full\Files\versions\9.9.38-55173\resources\app\wrapper.node"
MARKER = b"MSF recv seq:"

# 与 native\hook_dll\qq_hook_v2.c 的 SSO_SIG 保持一致（44 字节）
SSO_SIG = bytes([
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
    0x48, 0x81, 0xec, 0xf8, 0x01, 0x00, 0x00, 0x48, 0x8d, 0xac, 0x24, 0x80,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x85, 0x70, 0x01, 0x00, 0x00, 0xfe, 0xff,
    0xff, 0xff, 0x48, 0x83, 0x79, 0x60, 0x00, 0x4c,
])


def parse_pe(data):
    if data[:2] != b"MZ":
        raise SystemExit("不是 PE 文件")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise SystemExit("PE 签名错误")
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    tds = struct.unpack_from("<I", data, coff + 4)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        sections.append(dict(name=name, va=va, vsize=vsize, rsize=rsize, roff=roff))
    return dict(tds=tds, magic=magic, size_of_image=size_of_image, sections=sections)


def sec(pe, name):
    for s in pe["sections"]:
        if s["name"] == name:
            return s
    return None


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    with open(path, "rb") as f:
        data = f.read()
    pe = parse_pe(data)
    print("wrapper.node : %s" % path)
    print("image size   : 0x%X" % pe["size_of_image"])
    print("build stamp  : 0x%08X" % pe["tds"])
    print("sections     : %s" % ", ".join("%s@0x%X(0x%X)" % (s["name"], s["va"], s["vsize"]) for s in pe["sections"]))

    text, rdata, pdata = sec(pe, ".text"), sec(pe, ".rdata"), sec(pe, ".pdata")
    if not (text and rdata and pdata):
        raise SystemExit("缺少 .text/.rdata/.pdata，无法定位")

    tbuf = data[text["roff"]:text["roff"] + text["rsize"]]
    rbuf = data[rdata["roff"]:rdata["roff"] + rdata["rsize"]]
    pbuf = data[pdata["roff"]:pdata["roff"] + pdata["rsize"]]
    npd = len(pbuf) // 12
    pd = [struct.unpack_from("<III", pbuf, i * 12) for i in range(npd)]

    # --- recv：字符串锚点 → lea xref → .pdata 函数起始 ---
    str_rva = None
    pos = rbuf.find(MARKER)
    if pos >= 0:
        str_rva = rdata["va"] + pos
    print("\n[recv] marker rva : %s" % ("0x%X" % str_rva if str_rva else "NOT FOUND"))
    recv_rva = None
    sites = []
    if str_rva:
        i = 0
        n = len(tbuf)
        while i + 7 <= n:
            if tbuf[i] == 0x48 and tbuf[i + 1] == 0x8D and (tbuf[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tbuf, i + 3)[0]
                tgt = text["va"] + i + 7 + disp
                if tgt == str_rva:
                    sites.append(text["va"] + i)
            i += 1
    print("[recv] xref sites  : %s" % (", ".join("0x%X" % s for s in sites) if sites else "NOT FOUND"))
    for site in sites:
        lo, hi = 0, npd
        while lo < hi:
            mid = (lo + hi) // 2
            b, e, _ = pd[mid]
            if site < b:
                hi = mid
            elif site >= e:
                lo = mid + 1
            else:
                recv_rva = b
                break
        if recv_rva:
            break
    if recv_rva:
        off = recv_rva - text["va"]
        pro = tbuf[off:off + 16]
        print("[recv] function rva: 0x%X  prologue=%s" % (recv_rva, pro.hex()))
        print("[recv] 结构签名    : %s" % ("ok（前 4 字节像函数入口）" if pro[:1] in (b"\x55", b"\x41", b"\x53", b"\x56", b"\x57", b"\x48") else "可疑"))
    else:
        print("[recv] function rva: NOT FOUND（该版本收包路径变了，需重新找锚点）")

    # --- send：44 字节 prologue 特征 ---
    hits = []
    start = 0
    while True:
        p = tbuf.find(SSO_SIG, start)
        if p < 0:
            break
        hits.append(text["va"] + p)
        start = p + 1
    print("\n[send] sig hits    : %d %s" % (len(hits), ", ".join("0x%X" % h for h in hits[:6])))
    send_rva = hits[0] if hits else None
    print("[send] function rva: %s" % ("0x%X" % send_rva if send_rva else "NOT FOUND（该版本发包入口变了）"))

    print("\n结论：recv=%s send=%s" % (
        "OK" if recv_rva else "FAIL",
        "OK" if send_rva else "FAIL"))
    print("（把这两个 RVA 与运行期 crash-guard.log 的 recvhook/sendhook target - wrapper 基址 对比即可）")
    return 0 if (recv_rva and send_rva) else 2


if __name__ == "__main__":
    sys.exit(main())
