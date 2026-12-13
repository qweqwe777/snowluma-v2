/* sl2_ctx.h —— v2 自己的 ctx 采集器（第一步：解析 wrapper 的 PE）
 *
 * 依据：官方 FUN_180016320（decomp 已读）的解析逻辑，逐字段照抄。
 *   ctx[0]     = 模块基址
 *   ctx[1]     = SizeOfImage
 *   ctx[2]     = ImageBase（PE 首选基址）
 *   ctx[3]/[4] = .text 段（地址/大小）
 *   ctx[5]/[6] = .rdata 段（地址/大小）
 *   ctx[9]/[10]   = 导出表（地址/大小）
 *   ctx[0xb]/[0xc]= 导入表（地址/大小）
 *   ctx[0xd]   = 能力标志（FUN_180013770 的返回值，第二步补）
 *   ctx[0xe]   = 发包函数（"SendSSORequestInternal" 查表结果，第二步补）
 *   ctx[0x10]  = 服务类（".?AVMSFService@nt@@" 查表结果，第二步补）
 *
 * 这一步完全离线（只读模块内存），不需要登录、不需要任何实验。
 */
#ifndef SL2_CTX_H
#define SL2_CTX_H

#include <windows.h>
#include <stdint.h>
#include <string.h>

#define SL2_CTX_SLOTS 65

typedef struct {
    void*  slot[SL2_CTX_SLOTS];   /* 按 8 字节槽对齐，与官方 ctx 同布局 */
} sl2_ctx_t;

/* 槽位常量（0x21 之后是子对象组，暂不定义） */
#define SL2_CTX_BASE      0      /* 模块基址 */
#define SL2_CTX_SIZE      1      /* SizeOfImage */
#define SL2_CTX_PREFBASE  2      /* 首选 ImageBase */
#define SL2_CTX_TEXT      3
#define SL2_CTX_TEXTSZ    4
#define SL2_CTX_RDATA     5
#define SL2_CTX_RDATASZ   6
#define SL2_CTX_EXPORTS   9
#define SL2_CTX_EXPORTSSZ 10
#define SL2_CTX_IMPORTS   11
#define SL2_CTX_IMPORTSSZ 12
#define SL2_CTX_CAPFLAG   13
#define SL2_CTX_SENDFN    14     /* 0xe：发包函数 */
#define SL2_CTX_SVCCLASS  16     /* 0x10：服务类 */
#define SL2_CTX_KEYSYM    42     /* 0x2a：关键符号 */

static int sl2_parse_wrapper_pe(HMODULE w, sl2_ctx_t* out) {
    if (!w || !out) return 0;
    unsigned char* base = (unsigned char*)w;
    memset(out, 0, sizeof(*out));

    /* ① 校验 MZ / PE（官方 FUN_180016320 第一段） */
    if (*(uint16_t*)base != 0x5a4d) return 0;                 /* 'MZ' */
    uint32_t lfanew = *(uint32_t*)(base + 0x3c);               /* e_lfanew */
    if (*(uint32_t*)(base + lfanew) != 0x4550) return 0;       /* 'PE\0\0' */

    unsigned char* nt = base + lfanew;

    /* ② 基础字段（官方：+0x50 / +0x30） */
    out->slot[SL2_CTX_BASE]     = w;
    out->slot[SL2_CTX_SIZE]     = (void*)(uintptr_t)*(uint32_t*)(nt + 0x50);   /* SizeOfImage */
    out->slot[SL2_CTX_PREFBASE] = (void*)(uintptr_t)*(uint64_t*)(nt + 0x30);   /* ImageBase */

    /* ③ 导出表 / 导入表（官方：+0x90/+0x94 与 +0xa0/+0xa4，即 DataDirectory[0]/[1]） */
    {
        uint32_t expRva  = *(uint32_t*)(nt + 0x90);
        uint32_t expSize = *(uint32_t*)(nt + 0x94);
        if (expRva && expSize) {
            out->slot[SL2_CTX_EXPORTS]   = base + expRva;
            out->slot[SL2_CTX_EXPORTSSZ] = (void*)(uintptr_t)expSize;
        }
        uint32_t impRva  = *(uint32_t*)(nt + 0xa0);
        uint32_t impSize = *(uint32_t*)(nt + 0xa4);
        if (impRva && impSize) {
            out->slot[SL2_CTX_IMPORTS]   = base + impRva;
            out->slot[SL2_CTX_IMPORTSSZ] = (void*)(uintptr_t)impSize;
        }
    }

    /* ④ 段表：找 .text / .rdata（官方用 NumberOfSections × 0x28 遍历，比较段名前 4/6 字节） */
    {
        uint16_t nsec = *(uint16_t*)(nt + 6);
        uint16_t optSize = *(uint16_t*)(nt + 20);
        unsigned char* sect = nt + 24 + optSize;
        for (int i = 0; i < nsec; i++) {
            unsigned char* s = sect + i * 40;
            const char* name = (const char*)s;
            uint32_t vsize = *(uint32_t*)(s + 8);
            uint32_t rva   = *(uint32_t*)(s + 12);
            if (memcmp(name, ".text", 5) == 0 && name[5] == 0) {
                out->slot[SL2_CTX_TEXT]   = base + rva;
                out->slot[SL2_CTX_TEXTSZ] = (void*)(uintptr_t)vsize;
            } else if (memcmp(name, ".rdata", 6) == 0 && name[6] == 0) {
                out->slot[SL2_CTX_RDATA]   = base + rva;
                out->slot[SL2_CTX_RDATASZ] = (void*)(uintptr_t)vsize;
            }
        }
    }

    return out->slot[SL2_CTX_BASE] && out->slot[SL2_CTX_TEXT] && out->slot[SL2_CTX_RDATA];
}

#endif
