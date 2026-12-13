/* sl2_locate.h —— 版本无关函数定位（2026-11-16 主线核心）
 *
 * 原理（官方 DLL 同款）：不依赖硬编码 RVA，靠「字符串 → 引用它的函数」两步定位。
 *   QQ 升级后函数搬家，但字符串常量和 lea 引用关系保持稳定。
 *
 * 已验证：
 *   "SendSSORequest"  → 0x7788b0（发包函数，9.9.37 实测）
 */
#ifndef SL2_LOCATE_H
#define SL2_LOCATE_H

#include <windows.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    unsigned char* base;
    size_t textRva, textSize, rdataRva, rdataSize;
    size_t pdataRva, pdataSize;
} sl2_pe_t;

static int sl2_parse_pe(unsigned char* base, sl2_pe_t* out) {
    if (!base || base[0] != 'M' || base[1] != 'Z') return 0;
    uint32_t lfanew = *(uint32_t*)(base + 0x3c);
    unsigned char* pe = base + lfanew;
    if (pe[0] != 'P' || pe[1] != 'E') return 0;
    uint16_t nsec = *(uint16_t*)(pe + 6);
    uint16_t optSize = *(uint16_t*)(pe + 20);
    unsigned char* sect = pe + 24 + optSize;
    out->base = base;
    out->textRva = out->textSize = out->rdataRva = out->rdataSize = 0;
    out->pdataRva = out->pdataSize = 0;
    for (int i = 0; i < nsec; i++) {
        unsigned char* s = sect + i * 40;
        char name[9] = {0};
        memcpy(name, s, 8);
        uint32_t vsize = *(uint32_t*)(s + 8);
        uint32_t rva = *(uint32_t*)(s + 12);
        if (strcmp(name, ".text") == 0) { out->textRva = rva; out->textSize = vsize; }
        else if (strcmp(name, ".rdata") == 0) { out->rdataRva = rva; out->rdataSize = vsize; }
        else if (strcmp(name, ".pdata") == 0) { out->pdataRva = rva; out->pdataSize = vsize; }
    }
    return out->textRva && out->rdataRva;
}

/* x64 标准函数序言检测 */
static int sl2_is_prologue(const unsigned char* p) {
    if (p[0] == 0x55) {
        /* push rbp; 后面常见 r15/r14/r13/r12/rsi/rdi/rbx 或 sub rsp */
        unsigned char b = p[1];
        if (b == 0x41 || b == 0x56 || b == 0x57 || b == 0x53 || b == 0x48) return 1;
    }
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return 1;   /* sub rsp, imm8  */
    if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xEC) return 1;   /* sub rsp, imm32 */
    if (p[0] == 0x40 && (p[1] == 0x53 || p[1] == 0x55 || p[1] == 0x56 || p[1] == 0x57)) return 1;
    return 0;
}

/* 用 .pdata（RUNTIME_FUNCTION 12 字节项）找包含某 RVA 的函数起始；
 * ★ 05:28 增强：.pdata 未命中时，向前扫描找序言（覆盖叶子函数/内联片段，
 *    这是 SnowLuma 的原查表做不到的 —— 补丁真正增值的地方） */
static uint32_t sl2_func_start(sl2_pe_t* pe, uint32_t insideRva) {
    if (pe->pdataRva && pe->pdataSize) {
        uint32_t* t = (uint32_t*)(pe->base + pe->pdataRva);
        size_t n = pe->pdataSize / 12;
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            uint32_t beg = t[mid * 3];
            uint32_t end = t[mid * 3 + 1];
            if (insideRva < beg) hi = mid;
            else if (insideRva >= end) lo = mid + 1;
            else return beg;
        }
    }
    /* 兜底：向前扫最多 0x2000 字节找序言，且中间不能有 ret（保证同一函数） */
    if (insideRva >= pe->textRva && insideRva < pe->textRva + pe->textSize) {
        unsigned char* text = pe->base + pe->textRva;
        uint32_t maxBack = insideRva - pe->textRva;
        if (maxBack > 0x2000) maxBack = 0x2000;
        for (uint32_t i = 1; i <= maxBack; i++) {
            uint32_t cand = insideRva - i;
            unsigned char* p = text + (cand - pe->textRva);
            if (!sl2_is_prologue(p)) continue;
            /* 候选点到 insideRva 之间不能有 ret（c3 / c2） */
            int hasRet = 0;
            for (uint32_t k = 0; k < i; k++) {
                unsigned char c = p[k];
                if (c == 0xC3 || c == 0xC2) { hasRet = 1; break; }
            }
            if (!hasRet) return cand;
        }
    }
    return insideRva;
}

/* 旧实现（保留作参考，已由上面的增强版取代） */
static uint32_t sl2_func_start_old(sl2_pe_t* pe, uint32_t insideRva) {
    if (!pe->pdataRva || !pe->pdataSize) return insideRva;
    uint32_t* t = (uint32_t*)(pe->base + pe->pdataRva);
    size_t n = pe->pdataSize / 12;
    size_t lo = 0, hi = n;
    while (lo < hi) {   /* 表按 BeginAddress 升序 */
        size_t mid = (lo + hi) / 2;
        uint32_t beg = t[mid * 3];
        uint32_t end = t[mid * 3 + 1];
        if (insideRva < beg) hi = mid;
        else if (insideRva >= end) lo = mid + 1;
        else return beg;
    }
    return insideRva;
}

/* 在 .rdata 里搜字符串，返回其 RVA（0 = 未找到） */
static uint32_t sl2_find_string(sl2_pe_t* pe, const char* needle) {
    size_t n = strlen(needle) + 1;
    unsigned char* start = pe->base + pe->rdataRva;
    size_t size = pe->rdataSize;
    if (size > 0x4000000) size = 0x4000000;   /* 防御：异常段大小 */
    for (size_t i = 0; i + n <= size; i++) {
        if (start[i] == (unsigned char)needle[0] && memcmp(start + i, needle, n) == 0)
            return (uint32_t)(pe->rdataRva + i);
    }
    return 0;
}

/* 在 .text 里找「lea reg,[rip+disp32] 指向 tgtRva」的指令，返回所在函数起始（近似=该 lea 所在位置） */
static unsigned char* sl2_find_ref(sl2_pe_t* pe, uint32_t tgtRva, unsigned char** refSite) {
    unsigned char* text = pe->base + pe->textRva;
    size_t size = pe->textSize;
    for (size_t i = 0; i + 7 <= size; i++) {
        /* 48 8d /r  with mod=00 rm=101 (RIP-relative): 48 8D 05/0D/15/1D/25/2D/35/3D */
        if (text[i] == 0x48 && text[i + 1] == 0x8d && (text[i + 2] & 0xC7) == 0x05) {
            int32_t disp = *(int32_t*)(text + i + 3);
            uint32_t target = (uint32_t)(pe->textRva + i + 7 + disp);
            if (target == tgtRva) {
                if (refSite) *refSite = text + i;
                return text + i;
            }
        }
    }
    return NULL;
}

/* 组合：按字符串定位函数起始 RVA（0 = 未找到） */
static uint32_t sl2_locate_fn_rva(sl2_pe_t* pe, const char* marker) {
    uint32_t strRva = sl2_find_string(pe, marker);
    if (!strRva) return 0;
    unsigned char* site = sl2_find_ref(pe, strRva, NULL);
    if (!site) return 0;
    uint32_t siteRva = (uint32_t)(pe->textRva + (site - (pe->base + pe->textRva)));
    return sl2_func_start(pe, siteRva);
}

#endif
