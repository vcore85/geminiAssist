#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

struct evp_cipher_ctx_st;

namespace pcli {
namespace protocol {
namespace wg {

/// 握手消息与数据包的线上长度（白皮书 5.4）。
const std::size_t kInitLen = 148;
const std::size_t kRespLen = 92;
const std::size_t kCookieLen = 64;
const std::size_t kDataHdr = 16;
const std::size_t kTagLen = 16;

enum MsgType { kMsgInit = 1, kMsgResp = 2, kMsgCookie = 3, kMsgData = 4 };

/// 32 字节 Curve25519 密钥或对称密钥。
struct Key {
  std::uint8_t b[32];
};

/// 只读字节区间。
struct Bytes {
  const std::uint8_t* p;
  std::size_t n;
};

/// 调用方提供的输出缓冲；函数写入 n。
struct Out {
  std::uint8_t* p;
  std::size_t cap;
  std::size_t n;
};

/// 本端身份 + 唯一 peer 的静态配置，加载后不变。预先算好 MAC/cookie 密钥和静态 DH。
struct Identity {
  Key priv;
  Key pub;
  Key peer_pub;
  Key psk;
  /// HASH(LABEL_MAC1 || peer_pub)：发给对端的消息算 mac1。
  Key mac1_peer;
  /// HASH(LABEL_MAC1 || pub)：校验对端发来的消息。
  Key mac1_self;
  /// HASH(LABEL_COOKIE || peer_pub)：解对端的 cookie reply。
  Key cookie_peer;
  /// DH(priv, peer_pub)。
  Key static_ss;
};

/// 一次握手的中间态。local_index 由调用方在发起/响应前填好。
struct Handshake {
  enum State { kNone = 0, kInitSent = 1, kInitConsumed = 2 };
  State state;
  Key c;
  Key h;
  Key e_priv;
  Key e_pub;
  Key remote_e;
  std::uint32_t local_index;
  std::uint32_t remote_index;
  /// 对端最近一次被接受的 TAI64N（防重放）。
  std::uint8_t last_ts[12];
  /// 我们最后发出那条握手消息的 mac1（cookie reply 的 AD）。
  std::uint8_t last_mac1[16];
  std::uint8_t cookie[16];
  std::int64_t cookie_ms;
  bool has_cookie;
  /// 我们最后发出的 initiation TAI64N（unix 纳秒）。新时间戳取 max(墙钟, 它+1ms)：
  /// 墙钟回拨（CPE 开机未对时）时对端不会因"早于上次"静默丢弃；可由调用方从持久化恢复。
  std::uint64_t stamp_ns;
  Handshake();
};

/// 计数器重放窗口（RFC 6479 位图，8192 位）。
struct Replay {
  std::uint64_t bits[128];
  std::uint64_t top;
  Replay();
};

/// 一组传输密钥。tx/rx 是复用的 EVP 上下文（每包只换 nonce）。
struct Keypair {
  evp_cipher_ctx_st* tx;
  evp_cipher_ctx_st* rx;
  std::uint32_t local_index;
  std::uint32_t remote_index;
  std::uint64_t send_counter;
  Replay replay;
  std::int64_t born_ms;
  bool initiator;
  bool live;
  Keypair();
  ~Keypair();
  Keypair(const Keypair&) = delete;
  Keypair& operator=(const Keypair&) = delete;
};

/// base64（标准字母表，44 字符）解成 32 字节密钥。
bool KeyFromBase64(const std::string& text, Key* out);
/// 由私钥算公钥（X25519）。
bool PublicKey(const Key& priv, Key* pub);
/// 生成随机私钥（测试与自检用）。
bool RandomKey(Key* out);
/// MakeIdentity 的输入。has_psk 为假时用全零 PSK（无 PresharedKey）。调用方用完要清零。
struct IdentityKeys {
  Key priv;
  Key peer_pub;
  bool has_psk;
  Key psk;
};

/// 组装 Identity（派生公钥、静态 DH、mac1/cookie 密钥）。
bool MakeIdentity(const IdentityKeys& keys, Identity* out);

/// 发起方：写 148 字节 Initiation（含 mac1，有 cookie 时含 mac2）。
bool CreateInitiation(const Identity& id, Handshake* hs, Out* out);
/// 发起方：吃 Response，成功后 hs 里有 c/h，可 DeriveKeypair。
bool ConsumeResponse(const Identity& id, Handshake* hs, Bytes msg);
/// 响应方：吃对端 Initiation（mac1、静态公钥、时间戳都要对）。
bool ConsumeInitiation(const Identity& id, Handshake* hs, Bytes msg);
/// 响应方：写 92 字节 Response。
bool CreateResponse(const Identity& id, Handshake* hs, Out* out);
/// 吃 cookie reply，记下 cookie（后续 Initiation 带 mac2）。
bool ConsumeCookie(const Identity& id, Handshake* hs, Bytes msg);
/// 握手完成后派生传输密钥，清掉 hs 的秘密。now_ms 记到 born_ms。
/// 调用前先设 kp->initiator（决定 T1/T2 哪个用来发）。
bool DeriveKeypair(Handshake* hs, Keypair* kp, std::int64_t now_ms);

/// 作废一组密钥（释放 EVP 上下文，live 置假）。
void ClearKeypair(Keypair* kp);

/// 封装一个内层 IP 包（n=0 为 keepalive）。out 至少 n+47 字节。
bool SealData(Keypair* kp, Bytes plain, Out* out);
/// 解封装 type 4 消息到 out；计数器过重放窗口。成功返回 true（out->n 可为 0：keepalive）。
bool OpenData(Keypair* kp, Bytes msg, Out* out);
/// type 4 消息里的 receiver index。
std::uint32_t DataReceiver(Bytes msg);

/// 两个 Identity 本地握手 + 双向收发 + 重放拒绝 + BLAKE2s 向量。
bool SelfCheck();

}  // namespace wg
}  // namespace protocol
}  // namespace pcli
