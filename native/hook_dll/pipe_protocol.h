/* pipe_protocol.h —— QPS1 帧协议（与 index.mjs FrameReader 字节级对齐）
 *
 * 规范来源：2026-11-16 对 index.mjs encodeFrame/FrameReader 的逆向（docs/SNOWLUMA-REWRITE.md §二）
 * 头 40 字节小端：
 *   0x00 u32 magic    = 0x31535051 ("QPS1")
 *   0x04 u16 version  = 1
 *   0x06 u16 op
 *   0x08 u32 requestId
 *   0x0C i32 status
 *   0x10 u32 flags    （bit0 = wantReply， PipeFlagWantReply）
 *   0x14 u32 cmdLen   (<=4096)
 *   0x18 u32 msgLen   (<=65536)
 *   0x1C u32 bodyLen  (<=16MB)
 *   0x20 u64 value0
 * 载荷 = cmd + msg + body
 */
#pragma once
/* v2.5.6：magic 必须与官方/JS 一致（JS 硬校验 827344977 = 0x31504851）。
 * 之前用的 0x31535051 只有自家测试脚本认，真实 JS 侧直接 bad frame header。 */
#define QPS1_MAGIC       0x31504851u
#define QPS1_VERSION     1
#define QPS1_HEADER_SIZE 40
#define QPS1_MAX_CMD     4096
#define QPS1_MAX_MSG     65536
#define QPS1_MAX_BODY    (16u * 1024 * 1024)

/* op 码（2026-11-16 从 index.mjs 客户端源码实证，完整语义见 SNOWLUMA-REWRITE.md §10.7） */
#define QPS1_OP_HELLO    1   /* DLL→JS  就绪（msg=管道名, value0=pid） */
#define QPS1_OP_REQUEST  2   /* JS→DLL  业务请求（cmd+body, wantReply） */
#define QPS1_OP_ACK      3   /* DLL→JS  收到请求（requestId） */
#define QPS1_OP_REPLY    4   /* DLL→JS  业务回包（status=error, msg, body） */
#define QPS1_OP_ERROR    5   /* DLL→JS  错误（status, msg；id=0+cmd=runtime 为致命） */
#define QPS1_OP_PACKET   6   /* DLL→JS  收到一个包（value0=seq, status=error, cmd, msg=uin, body） */
#define QPS1_OP_LOGIN    7   /* DLL→JS  登录态（flags bit2=已登录, value0=uin） */

#define QPS1_FLAG_WANT_REPLY 0x1u
#define QPS1_FLAG_LOGGED_IN  0x4u
/* v2.5.1：op6 观测帧标记——该帧是观测到的 SSO 发包（body=请求体），不是回包。
 * JS 侧按 flags bit1 区分「观测发包流」与「请求回包推流」。 */
#define QPS1_FLAG_OBS_SEND   0x2u
/* v2.5.2：op6 收包路径帧——MSF recv 函数观测到的入站包（回包+服务器推送），
 * value0=SSO seq，status=error_code，body=收包 body。与自发请求回包(flags=0)按 seq 去重。 */
#define QPS1_FLAG_RECV_PATH  0x8u

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint32_t requestId;
    int32_t  status;
    uint32_t flags;
    uint32_t cmdLen;
    uint32_t msgLen;
    uint32_t bodyLen;
    uint64_t value0;
} qps1_header_t;
#pragma pack(pop)

_Static_assert(sizeof(qps1_header_t) == QPS1_HEADER_SIZE, "QPS1 header must be 40 bytes");
