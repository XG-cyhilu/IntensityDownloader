#pragma once
#include <chrono>
#include <memory>
#include <optional>
#include <system_error>
#include <tl/expected.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include "ed2k/infra/client_list.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/net/connection.hpp"
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/share/client_credits.hpp"
#include "ed2k/share/known_file.hpp"
#include "ed2k/share/upload_queue.hpp"
#include "ed2k/share/upload_throttler.hpp"

namespace ed2k::share {

class UploadSession {
 public:
  UploadSession(ed2k::peer::C2CConnection&& connection,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self);
  // P1 统一入站分诊: Session::run_upload 经 InboundListener 的 upload sink 拿到的是已就绪的
  // C2CConnection(对端 HELLO 在预读缓存里), 本变体与 socket 全参版能力对齐(udp_reask_port
  // 语义见下方 socket 版注释)。handshake() 无需感知预读: 它照常 recv, 先吐缓存后碰网络。
  UploadSession(ed2k::peer::C2CConnection&& connection,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self,
                boost::asio::any_io_executor disk_executor,
                UploadQueue* queue = nullptr,
                UploadBandwidthThrottler* throttler = nullptr,
                ClientCredits* credits = nullptr,
                std::uint16_t udp_reask_port = 0);
  UploadSession(boost::asio::ip::tcp::socket&& socket,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self);
  UploadSession(boost::asio::ip::tcp::socket&& socket,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self,
                boost::asio::any_io_executor disk_executor);
  UploadSession(boost::asio::ip::tcp::socket&& socket,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self,
                boost::asio::any_io_executor disk_executor,
                UploadQueue* queue);
  UploadSession(boost::asio::ip::tcp::socket&& socket,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self,
                boost::asio::any_io_executor disk_executor,
                UploadQueue* queue,
                UploadBandwidthThrottler* throttler);
  // udp_reask_port(P2c A8): 本会话向对端通告的 UDP reask 端口(EMULEINFOANSWER 的 MuleInfo.udp_port)
  // ——只有调用方(Session::Impl::run_upload)确认自己的 UDP reask 应答 socket(share_udp_)真的
  // 绑定成功时才应传入非 0 值; 默认 0(如实通告"不可达", 与其余构造函数/既有调用方完全一致的
  // 降级行为, 见 handle() 内 EMULEINFO 分支与 download.cpp::default_mule_info() 的对称注释)。
  UploadSession(boost::asio::ip::tcp::socket&& socket,
                KnownFileDB& files,
                ed2k::peer::HelloInfo self,
                boost::asio::any_io_executor disk_executor,
                UploadQueue* queue,
                UploadBandwidthThrottler* throttler,
                ClientCredits* credits,
                std::uint16_t udp_reask_port = 0);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
    run(std::chrono::milliseconds timeout);
  // S3 领槽闭环: 接受一条**由我方拨出、发起方握手已经做完**的连接, 跳过 handshake() 直接进消息循环。
  // 【为什么必须有这个入口】run() 是**接受方**语义 —— 它先 recv 一个 OP_HELLO 再回 HELLOANSWER
  // (见 .cpp handshake())。而服务器转达 OP_CALLBACKREQUESTED 时我们是**发起方**: 由我方拨出 TCP、
  // 先发 HELLO、读对端的 HELLOANSWER(session.cpp::run_callback_dial 用
  // C2CConnection::handshake_with_mule_info 完成)。把那条连接丢给 run() 会让它等一个永远不会来的
  // HELLO 直到超时 —— 我方 LowID 时整条上传链路对所有 HighID 请求方因此都是断的(LowID 排队轮到
  // 我们领槽时, 上传方同样是走服务器 callback 通道叫我们回连)。
  // peer_hello 就是从 HELLOANSWER 解出的对端身份, 语义与 handshake() 里 `peer_ = *peer` 完全一致
  // (note_peer_as_source / sources_for_exchange / 队列条目归还都以它为准)。
  // 对照 eMule: CUpDownClient::ConnectionEstablished() 之后主动/被动两侧走的是同一个消息循环。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    run_after_handshake(ed2k::peer::HelloInfo peer_hello, std::chrono::milliseconds timeout);
  void set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level = 127);
  // F5: 注入"我见过谁"的登记表。每当对端就某个我们分享的文件发来 REQUESTFILENAME/SETREQFILEID/
  // HASHSETREQUEST, 就把它 upsert 进这张表并 attach_source 到该文件 —— 它正在向我们要这个文件,
  // 因此它自己也是这个文件的一个源。
  // 【为什么必须有这一步】KnownFileDB::add_source 是我们回答别人 OP_REQUESTSOURCES2 时唯一的
  // 数据来源(见 handle() 里的 encode_answer_sources2(hash, file->sources)), 而它此前**在生产
  // 代码里从来没有被调用过**(只有单测调过) —— 于是我方的源交换答复恒为空: 只向别人索取源,
  // 从不回馈。对端客户端普遍会因此降低对我们的源交换优先级, 我们自己也拿不到对等的回报。
  // 为空(默认) = 不登记, 行为与引入前完全一致(既有测试/调用方不受影响)。
  void set_client_list(infra::ClientList* clients) noexcept { clients_ = clients; }

 private:
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    handshake(std::chrono::milliseconds timeout);
  // run() 与 run_after_handshake() 共用的"握手之后"消息循环(排队短轮询等语义见 .cpp 实现注释)。
  // 两个入口的差异只在如何得到 peer_, 之后的协议处理必须逐字一致 —— 拆出来而不是复制一份, 免得
  // 将来只改其中一条路径。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    message_loop(std::chrono::milliseconds timeout);
  // 两个入口共用的 IP 过滤前置。命中过滤返回 true(连接已在内部关闭)。
  bool blocked_by_ip_filter();
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    handle(const ed2k::net::Packet& pkt);
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    send_not_found(const ed2k::FileHash& hash);
  // AICH 服务失败的标准应答(只含 file_hash 的 16 字节 OP_AICHANSWER)。理由见 .cpp 里
  // AICHREQUEST 分支的注释: 失败不该断链, 也不该发 ident==1 的非法 recovery data。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    send_aich_failure(const ed2k::FileHash& hash);
  // P1(.part 参与分享): 分享表查找的唯一入口 —— 先查完整文件, 未命中才回退到"下载中的部分
  // 文件"表。优先级不能反过来: 同一个 hash 在下载刚完成的瞬间两边都有条目(成品已 add 而部分
  // 条目还没摘), 完整文件才是能整份服务的那一份(见 known_file.hpp find_partial 的约定)。
  // 【为什么必须集中成一个函数】此前 handle() 里有八处各自裸调 files_.find(), 漏掉任何一处,
  // 那条 opcode 对下载中的文件就依旧答 FILEREQANSNOFIL —— 整条部分分享链路只要有一处漏网,
  // 对端就会把我们当成"没有这个文件"的死源而整个放弃。
  const KnownFile* find_shared(const ed2k::FileHash& hash) const;
  // [start,end) 是否完整落在该条目**可以对外服务**的 part 内。完整文件(available_parts 为空)
  // 恒为真; 部分文件逐 part 查 available_parts —— 位图只由 MD4 已通过的 part 置位, 未校验的
  // 字节一个都不能放行, 否则我们会把坏数据传播给整个 swarm。
  static bool servable_range(const KnownFile& file, std::uint64_t start, std::uint64_t end);
  // OP_FILESTATUS 的载荷: 完整文件发空位图(partcount==0, eMule 读作"整份都有"), 部分文件发
  // available_parts 的真实位图。单开一个函数是因为 std::vector<bool> 是位压缩特化, 取不到
  // encode_file_status 需要的连续 bool 存储, 展开动作两个调用点都要做一遍。
  static std::vector<std::byte> file_status_payload(const ed2k::FileHash& hash, const KnownFile& file);
  boost::asio::awaitable<tl::expected<std::vector<std::byte>, std::error_code>>
    read_range(const KnownFile& file, std::uint64_t start, std::uint64_t end);
  // 部分文件收到落在未校验区间的块请求时的标准应答: 空载荷的 OP_OUTOFPARTREQS。
  // 语义是"我此刻没有你要的那些块" —— 对端据此把我们记为 no-needed-parts(短冷却后还会回来),
  // 而不是坏源/死源。见 handle() 的 REQUESTPARTS 分支注释。
  boost::asio::awaitable<tl::expected<void, std::error_code>> send_out_of_part_reqs();
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    send_requested_parts(const KnownFile& file, const ed2k::peer::RequestParts& req);
  // F5: 把当前对端登记为 hash 这个文件的一个源(见 set_client_list)。同步、无 IO。
  void note_peer_as_source(const ed2k::FileHash& hash);
  // F5: 该文件的源表, 剔除发问者自己(理由见 .cpp 实现处注释)。
  std::vector<ed2k::peer::PeerSource> sources_for_exchange(const KnownFile& file) const;

  ed2k::peer::C2CConnection conn_;
  KnownFileDB& files_;
  ed2k::peer::HelloInfo self_;
  std::optional<ed2k::peer::HelloInfo> peer_;
  std::optional<ed2k::FileHash> current_file_;
  boost::asio::any_io_executor disk_executor_;
  UploadQueue* queue_ = nullptr;
  UploadBandwidthThrottler* throttler_ = nullptr;
  ClientCredits* credits_ = nullptr;
  std::shared_ptr<const infra::IPFilter> ip_filter_;
  std::uint8_t ip_filter_level_ = 127;
  // F5: 见 set_client_list。非拥有指针, 生命周期由调用方(Session::Impl)保证覆盖本会话。
  infra::ClientList* clients_ = nullptr;
  // P2c A8: 本会话向对端通告的 UDP reask 端口; 0 = 不可达(降级为纯 TCP)。
  std::uint16_t udp_reask_port_ = 0;
  // P2c A8: 当前是否处于"已答 QUEUERANKING, 尚未 ACCEPTUPLOADREQ"的排队态; run() 主循环据此把
  // recv_packet 的等待预算收紧为短轮询, 每轮顺带重新检查槽位是否已释放(见 run() 实现注释)。
  bool is_queued_ = false;
  // is_queued_ 为真时, 排队中的具体文件 hash(供轮询重新调用 queue_->enqueue() 用)。
  std::optional<ed2k::FileHash> queued_hash_;
};

} // namespace ed2k::share
