#pragma once
#include <chrono>
#include <cstdint>
#include <array>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/server/messages.hpp"
namespace ed2k::net { class EncryptedStreamSocket; struct Packet; }
namespace ed2k::share { class UploadSession; }
namespace ed2k::peer {
enum class ObfuscationPolicy { disabled, preferred, required };

struct PeerIdentity {
  server::SourceEndpoint endpoint;
  // Server sources contain only endpoint data; validated Kad sources and Source
  // Exchange v2 callers can preserve their remote user hash here. A missing hash
  // makes preferred mode use plaintext and required mode fail before dialing.
  std::optional<UserHash> user_hash;
};

inline PeerIdentity peer_identity(const PeerSource& source) {
  return PeerIdentity{{source.client_id, source.port}, source.user_hash};
}

struct C2CHandshakeResult {
  HelloInfo hello;
  MuleInfo mule_info;
};

// start_upload 的结果: 对端立即接受(ACCEPTUPLOADREQ)为 UploadAccepted; 对端把我方放入上传队列
// (QUEUERANKING)为 UploadQueued{rank}, 携带队列名次。排队是 eD2k 协议的正常路径(非致命错误)——
// 调用方应保持连接、按需等待/重新询问(UDP reask, 见后续任务), 而非像旧行为那样把 QUEUERANKING
// 当作失败放弃该源。
struct UploadAccepted {};
struct UploadQueued { std::uint16_t rank; };
// P2c A7: 对端(上传源)排队队列已满, 拒绝把我方派进队列(OP_QUEUEFULL)。与 UploadQueued 一样是
// eD2k 协议下的正常路径(非连接层错误), 但语义上等价于"该源此刻此路不通"——调用方应像
// peer_reask.hpp 的 ReaskQueueFull 一样放弃该源(errc::upload_queued, 瞬时性, 可稍后重试),
// 而不是像 UploadQueued 那样保持连接继续等。
struct UploadQueueFull {};
using UploadOutcome = std::variant<UploadAccepted, UploadQueued, UploadQueueFull>;

// mule 扩展信息交换子步(握手内)的独立短超时(P0 排队等待重构, 三层超时架构第②层)——不复用
// 调用方传入的完整 per-op timeout(生产环境 SessionConfig::task_io_timeout 默认 60s)。纯 eDonkey
// 对端(不支持该扩展, 不会回 EMULEINFOANSWER)原本要拖到整个 per-op 预算耗尽才优雅降级
// (mule_info 退化为默认值/udp_port=0, 见 Task 2), 现改为只等这个更短的值就降级, 把"纯 eDonkey
// 税"控制在可预期的小范围内。HELLO 子步不受影响, 仍使用调用方传入的完整 timeout(HELLO 失败
// 仍是硬失败)。handshake_with_mule_info 内部对 mule 子步实际使用
// std::min(timeout, kMuleHandshakeTimeout)——调用方本就传入更短 timeout 时(如测试)不会被本值拉长。
// C1 之后**只有 initiator 一侧**还有这个子步: acceptor 一侧根本不等 EMULEINFO(理由见
// handshake_acceptor_with_mule_info), 因此本常量对它不再适用。
inline constexpr std::chrono::milliseconds kMuleHandshakeTimeout{5000};

// F1 (P0): 块数据流的"空闲"超时上限 —— 自上一个有效数据子帧到达起, 多久没有新数据就认为这条
// 传输断了。**不是**"一批块必须在多久内传完"(旧行为), 也**不是** kPeerOpTimeout 那种"单次 RPC
// 等待上限":
//   - 一次 REQUESTPARTS 最多带 3 个块 = 3*184320 = 540KiB, 由对端切成几十个 ~10240 字节子帧
//     陆续送达。用"整批总时长"当预算, 慢于 (540KiB / 预算) 的源永远凑不齐一个批次(30s 预算 =>
//     18.4KB/s 以下恒为 0 字节), 且已收字节被整批丢弃。
//   - aMule 对照: DOWNLOADTIMEOUT = 100000ms, 判据 `now - m_dwLastBlockReceived > DOWNLOADTIMEOUT`
//     (src/DownloadClient.cpp), 即无活动超时; 触发后把源退回排队, 不丢已收数据。
// 取与 aMule 相同的 100s。实际生效值由调用方再与本次下载的编排预算取 min(见 download.cpp
// MultiSourceDownload::run), 使测试传入的短预算不会被本常量拉长。
inline constexpr std::chrono::milliseconds kBlockStreamIdleTimeout{std::chrono::seconds(100)};

class C2CConnection {
 public:
  explicit C2CConnection(boost::asio::any_io_executor ex);
  explicit C2CConnection(boost::asio::ip::tcp::socket&& s);
  ~C2CConnection();
  C2CConnection(const C2CConnection&) = delete;
  C2CConnection& operator=(const C2CConnection&) = delete;
  C2CConnection(C2CConnection&&) noexcept;
  C2CConnection& operator=(C2CConnection&&) noexcept;

  void set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level = 127);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    connect(const PeerIdentity& peer, ObfuscationPolicy policy,
            std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<HelloInfo,std::error_code>>
    handshake(const HelloInfo& mine, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<C2CHandshakeResult,std::error_code>>
    handshake_with_mule_info(const HelloInfo& mine, const MuleInfo& mule_info, std::chrono::milliseconds timeout);
  // Acceptor-mode handshake: the remote peer (TCP active side, e.g. a source dialing into
  // InboundListener during LowID callback) sends HELLO first; we decode it and reply with
  // HELLOANSWER. HELLO and HELLOANSWER share the same wire format (aMule ProcessHelloPacket
  // handles both), so we reuse decode_hello_answer/encode_hello; the caller sets op::HELLO
  // or op::HELLOANSWER on the net::Packet.
  boost::asio::awaitable<tl::expected<HelloInfo,std::error_code>>
    handshake_acceptor(const HelloInfo& mine, std::chrono::milliseconds timeout);
  // C1: 收 HELLO -> 回 HELLOANSWER, 到此结束, **不等** EMULEINFO(理由与对照见 .cpp 里的长注释:
  // 现代 eMule 系客户端收到带全套 tag 的 HELLOANSWER 后压根不发它, 而那段等待窗口会把对端紧随
  // 其后的 OP_ACCEPTUPLOADREQ 静默吞掉)。返回的 mule_info 由 HELLO 的 tag 推出(udp_port 等),
  // 对端若之后真的发来 EMULEINFO, 由 Impl 的消息循环即时应答(answer_mule_info)。
  boost::asio::awaitable<tl::expected<C2CHandshakeResult,std::error_code>>
    handshake_acceptor_with_mule_info(const HelloInfo& mine, const MuleInfo& mule_info, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<MuleInfo,std::error_code>>
    exchange_mule_info(const MuleInfo& mine, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<FileStatus,std::error_code>>
    request_file(const FileHash&, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<std::vector<PartHash>,std::error_code>>
    request_hashset(const FileHash&, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<std::string,std::error_code>>
    request_filename(const FileHash&, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
    start_upload(const FileHash&, std::chrono::milliseconds timeout);
  // 排队等待状态机(peer_worker, 见 download.cpp)专用: 在 start_upload 已经得到 UploadQueued 之后,
  // 继续等待对端的下一个分类结果(ACCEPTUPLOADREQ/新的 QUEUERANKING/错误), 不重发 STARTUPLOADREQ。
  // 分类语义与 start_upload 内部完全一致(复用同一个 Impl::pump_until_upload_result), 唯一区别是
  // 不发送请求帧——纯粹的"继续等待"。
  boost::asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
    wait_upload_outcome(std::chrono::milliseconds timeout);
  // idle_timeout 语义见 kBlockStreamIdleTimeout: "数据流空闲多久算断", 每收到一个有效数据子帧
  // 就重新计时; 超时时已经完整覆盖的区间照常返回(部分成功), 一个都没凑齐才以 timed_out 失败。
  //
  // wire_meter(可选, 默认 nullptr = 完全不计): **只服务于测速**的线上字节计数器。每收到一个属于
  // 本文件的有效数据子帧就加上该子帧的载荷长度(压缩传输按压缩后的线上长度计, 与 aMule
  // CUpDownClient 的 down datarate 同口径)。
  // 【为什么必须与 Block 的返回值分开】本引擎的落盘/进度记账单位是一个完整 AICH 块(184320 字节),
  // 而对端是按 ~10240 字节的子帧交付的 —— "块尚未凑齐"的整段时间里进度一动不动, 上层对进度做
  // 每秒差分得到的速度就精确地读成 0(慢于 ~180KiB/s 的源必然如此, 真实 eD2k 单源常在 5-50KiB/s,
  // 一个块要 4-37 秒才凑得齐)。用户看到的"速度频繁显示 0 B, 但数据一直在收"就是这么来的。
  // 【纪律】该计数器**可以大于**实际写盘字节: 空闲超时未凑齐的区间会被丢弃、AICH 校验失败与整
  // part MD4 重置也会让线上字节白流。因此它只能喂速率表, 绝不能当进度显示、绝不能持久化进
  // .part.met —— 进度的唯一真值仍是 PartFile 的块级状态。
  boost::asio::awaitable<tl::expected<std::vector<Block>,std::error_code>>
    request_blocks(const FileHash&, std::array<std::uint32_t,3> starts, std::array<std::uint32_t,3> ends,
                   std::chrono::milliseconds idle_timeout, std::uint64_t* wire_meter = nullptr);
  boost::asio::awaitable<tl::expected<std::vector<Block>,std::error_code>>
    request_blocks_i64(const FileHash&, std::array<std::uint64_t,3> starts, std::array<std::uint64_t,3> ends,
                       std::chrono::milliseconds idle_timeout, std::uint64_t* wire_meter = nullptr);
  // OP_CANCELTRANSFER(0x56, eDonkey, 空载荷): 告诉对端"我不要这次 REQUESTPARTS 剩下的块了"。
  // 【为什么需要】只 close() socket 不够: 对端已经把最多三个区间(~360KiB)排进了它的发送队列并
  // 把上传槽记在我方名下, TCP 断开对它只是一次写失败, 那份带宽与那个槽还要继续挂一段时间。
  // 故放弃一个正在传输的源(含空闲卡死的源)时应先显式发它, 之后才收连接。
  // 【调用纪律 —— 只在真的要放弃这条连接时发】aMule 收到本包的动作是
  // CUploadQueue::RemoveFromUploadQueue(ClientTCPSocket.cpp OP_CANCELTRANSFER 分支), 即把我方
  // 整个踢出它的上传队列。所以它**不能**用在"这批没凑齐、待会儿还要接着从同一条连接要块"的路径上
  // (如 request_blocks 的空闲超时部分成功) —— 那样会把排队半天才拿到的槽白白还回去。正确位置是
  // 取消/完成/换源这类"接下来就 close()"的收尾处, 发完立即 close。
  boost::asio::awaitable<tl::expected<void,std::error_code>> cancel_transfer();
  // AICH master hash exchange (OP_AICHFILEHASHREQ 0x9E -> OP_AICHFILEHASHANS 0x9D, both OP_EMULEPROT)
  boost::asio::awaitable<tl::expected<AICHHash,std::error_code>>
    request_aich_master_hash(const FileHash&, std::chrono::milliseconds timeout);
  // SourceExchange v2 (OP_REQUESTSOURCES2 0x83 -> OP_ANSWERSOURCES2 0x84, both OP_EMULEPROT)
  boost::asio::awaitable<tl::expected<SourceExchangeAnswer,std::error_code>>
    request_sources2(const FileHash&, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    send_file_desc(std::uint8_t rating, std::string_view comment);
  // AICH part recovery data (OP_AICHREQUEST 0x9B -> OP_AICHANSWER 0x9C, both OP_EMULEPROT)
  boost::asio::awaitable<tl::expected<AICHRecoveryData,std::error_code>>
    request_aich_proof(const FileHash&, const AICHHash& master, std::uint16_t part_index, std::chrono::milliseconds timeout);
  void close() noexcept;
  bool encrypted() const noexcept;
 private:
  friend class InboundListener;
  friend class ed2k::share::UploadSession;
  C2CConnection(ed2k::net::EncryptedStreamSocket&& stream, std::optional<IPv4> remote);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    send_packet(const ed2k::net::Packet& packet);
  boost::asio::awaitable<tl::expected<ed2k::net::Packet,std::error_code>>
    recv_packet(std::chrono::milliseconds timeout);
  // 预读缓存(P1 统一入站分诊): InboundListener 的分诊协程需要先读对端的 HELLO 才能决定连接
  // 归属(按 client_id 路由下载回调 / 交上传 sink), 但消费方的协议流程(handshake_acceptor* /
  // UploadSession::handshake)自己要收这一帧。分诊读完把原始 Packet 塞回这里, 下一次
  // recv_packet 先吐缓存再碰网络 —— 消费方对"帧已被预读"完全无感, 协议时序不变。
  void push_front_packet(ed2k::net::Packet packet);
  boost::asio::any_io_executor executor();
  std::optional<IPv4> remote_ip() const;
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}
