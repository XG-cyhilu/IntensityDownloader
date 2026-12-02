#include "ed2k/share/upload_session.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/crypto/sha1.hpp"
#include "ed2k/hash/aich_hasher.hpp"
#include "ed2k/peer/c2c_opcodes.hpp"
#include "ed2k/util/error.hpp"
#include <algorithm>
#include <fstream>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

namespace ed2k::share {
namespace asio = boost::asio;
namespace {
constexpr std::uint64_t sending_part_chunk_size = 10240;
constexpr std::uint64_t preview_frame_size = 256ull * 1024ull;
// P2c A8: run() 排队态短轮询间隔(见 run() 实现注释)。刻意与下载侧 kReaskInterval(60s)/
// kUploadQueuePollInterval 各自独立解耦——这里只是"多快检查一次自己是否轮到了", 不是协议往返
// 预算, 取值参考本文件既有惯例(session.cpp accept_loop 1s、InboundListener kAcceptPollSlice
// 20ms)——150ms 足够快地发现槽位释放, 又不至于空转过密。
constexpr std::chrono::milliseconds kUploadQueuePollInterval{150};

// P0-4: run() 的**一切**退出路径都必须归还上传槽。修复前归还只有一个调用点(recv_packet 返回
// connection_closed 的那条分支), 而最常见的上传终止方式——对端在我们泵 SENDINGPART 期间关闭/RST,
// send_packet 失败 → handle() 返回错误 → run() 原样 co_return——以及非排队态的 per-op 读超时,
// 全都不清理。每这么终止一次就永久泄漏一个 active_ 槽, 攒够 max_upload_slots 次之后 enqueue 对
// 所有新请求只能答 queued/full, 整条上传链路堵死到进程重启为止。放成协程局部量: 协程帧无论怎样
// 销毁(正常 co_return / 抛异常 / 被取消)局部量都会析构。peer_ 用指针延迟取值——握手完成前它是
// 空的, 那种早退本就没有任何队列状态要清。
//
// W3-1: 归还的是**槽位**(release), 不是排队条目(remove)。这两件事的寿命完全不同:
//  - 活跃上传槽与 TCP 连接同寿 —— 连接没了就没人在收数据, 槽位必须立刻还给下一个人;
//  - 排队条目比 TCP 连接活得久 —— eMule/aMule 的下载方拿到 OP_QUEUERANKING 之后按惯例就断开
//    TCP(空闲即断), 之后靠 UDP OP_REASKFILEPING 保住位置, 上传方用 MAX_PURGEQUEUETIME(1h)清逐。
//    修复前这里一律 remove(), 于是**绝大多数真实 eMule 对端**一断开就被我们除名, 它后续的
//    UDP re-ask 必然落空, 我方分享的文件对这类对端几乎永远不会开始上传 —— 只有恰好撞上空槽
//    时刻首次请求的对端才被服务。现在让条目按 last_seen 自然过期(见 upload_queue.hpp
//    kMaxQueueAge), 空槽也不会被断线条目锁住(见 kTcpPresenceWindow)。
struct UploadSlotGuard {
  UploadQueue* queue = nullptr;
  const std::optional<ed2k::peer::HelloInfo>* peer = nullptr;
  ~UploadSlotGuard() {
    if(queue && peer && *peer) queue->release((*peer)->user_hash);
  }
};

using Digest = std::array<std::byte, 20>;

Digest sha1_cat(const Digest& l, const Digest& r) {
  ed2k::crypto::SHA1 h;
  h.update(l);
  h.update(r);
  return h.finish();
}

struct Split { std::uint64_t n_left, n_right, base_left, base_right; };
Split split_children(std::uint64_t n, std::uint64_t base, bool is_left) {
  std::uint64_t n_blocks = n / base + ((n % base) != 0 ? 1 : 0);
  std::uint64_t n_left = ((is_left ? n_blocks + 1 : n_blocks) / 2) * base;
  std::uint64_t n_right = n - n_left;
  std::uint64_t bl = (n_left <= PART_SIZE) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART_SIZE;
  std::uint64_t br = (n_right <= PART_SIZE) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART_SIZE;
  return {n_left, n_right, bl, br};
}

Digest subtree_root(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left) {
  if(n <= base) return ed2k::crypto::sha1(d.first(static_cast<std::size_t>(n)));
  auto s = split_children(n, base, is_left);
  return sha1_cat(subtree_root(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true),
                  subtree_root(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false));
}

void collect_leaves(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left,
                    std::uint32_t ident, std::vector<ed2k::peer::AICHProofHash>& out) {
  if(n <= base) {
    ed2k::peer::AICHProofHash p;
    p.identifier = ident;
    p.hash = ed2k::crypto::sha1(d.first(static_cast<std::size_t>(n)));
    out.push_back(p);
    return;
  }
  auto s = split_children(n, base, is_left);
  collect_leaves(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true, (ident << 1) | 1, out);
  collect_leaves(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false, ident << 1, out);
}

void collect_recovery(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left,
                      std::uint32_t ident, std::uint64_t part_off, std::uint64_t part_size,
                      std::vector<ed2k::peer::AICHProofHash>& out) {
  if(part_off == 0 && part_size == n) {
    collect_leaves(d, n, base, is_left, ident, out);
    return;
  }
  auto s = split_children(n, base, is_left);
  const std::uint32_t left_ident = (ident << 1) | 1;
  const std::uint32_t right_ident = ident << 1;
  if(part_off < s.n_left) {
    ed2k::peer::AICHProofHash p;
    p.identifier = right_ident;
    p.hash = subtree_root(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false);
    out.push_back(p);
    collect_recovery(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true,
                     left_ident, part_off, part_size, out);
  } else {
    ed2k::peer::AICHProofHash p;
    p.identifier = left_ident;
    p.hash = subtree_root(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true);
    out.push_back(p);
    collect_recovery(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false,
                     right_ident, part_off - s.n_left, part_size, out);
  }
}

tl::expected<std::vector<ed2k::peer::AICHProofHash>, std::error_code>
recovery_for(std::span<const std::byte> full, std::uint16_t part_index) {
  if(full.empty()) return tl::unexpected(make_error_code(errc::io_error));
  const std::uint64_t n = static_cast<std::uint64_t>(full.size());
  const std::uint64_t pstart = static_cast<std::uint64_t>(part_index) * PART_SIZE;
  if(pstart >= n) return tl::unexpected(make_error_code(errc::io_error));
  const std::uint64_t psize = std::min(PART_SIZE, n - pstart);
  const std::uint64_t root_base = (n <= PART_SIZE) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART_SIZE;
  std::vector<ed2k::peer::AICHProofHash> out;
  collect_recovery(full, n, root_base, true, 1, pstart, psize, out);
  return out;
}
}

UploadSession::UploadSession(ed2k::peer::C2CConnection&& connection,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self)
  : conn_(std::move(connection)), files_(files), self_(std::move(self)),
    disk_executor_(conn_.executor()) {}

UploadSession::UploadSession(ed2k::peer::C2CConnection&& connection,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self,
                             asio::any_io_executor disk_executor,
                             UploadQueue* queue,
                             UploadBandwidthThrottler* throttler,
                             ClientCredits* credits,
                             std::uint16_t udp_reask_port)
  : conn_(std::move(connection)), files_(files), self_(std::move(self)),
    disk_executor_(std::move(disk_executor)), queue_(queue), throttler_(throttler), credits_(credits),
    udp_reask_port_(udp_reask_port) {}

UploadSession::UploadSession(asio::ip::tcp::socket&& socket,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self)
  : conn_(std::move(socket)), files_(files), self_(std::move(self)), disk_executor_(conn_.executor()) {}

UploadSession::UploadSession(asio::ip::tcp::socket&& socket,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self,
                             asio::any_io_executor disk_executor)
  : conn_(std::move(socket)), files_(files), self_(std::move(self)), disk_executor_(std::move(disk_executor)) {}

UploadSession::UploadSession(asio::ip::tcp::socket&& socket,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self,
                             asio::any_io_executor disk_executor,
                             UploadQueue* queue)
  : conn_(std::move(socket)),
    files_(files),
    self_(std::move(self)),
    disk_executor_(std::move(disk_executor)),
    queue_(queue) {}

UploadSession::UploadSession(asio::ip::tcp::socket&& socket,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self,
                             asio::any_io_executor disk_executor,
                             UploadQueue* queue,
                             UploadBandwidthThrottler* throttler)
  : conn_(std::move(socket)),
    files_(files),
    self_(std::move(self)),
    disk_executor_(std::move(disk_executor)),
    queue_(queue),
    throttler_(throttler) {}

UploadSession::UploadSession(asio::ip::tcp::socket&& socket,
                             KnownFileDB& files,
                             ed2k::peer::HelloInfo self,
                             asio::any_io_executor disk_executor,
                             UploadQueue* queue,
                             UploadBandwidthThrottler* throttler,
                             ClientCredits* credits,
                             std::uint16_t udp_reask_port)
  : conn_(std::move(socket)),
    files_(files),
    self_(std::move(self)),
    disk_executor_(std::move(disk_executor)),
    queue_(queue),
    throttler_(throttler),
    credits_(credits),
    udp_reask_port_(udp_reask_port) {}

void UploadSession::set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level) {
  ip_filter_ = std::move(filter);
  ip_filter_level_ = level;
}

// F5: 把当前对端登记为该文件的一个源, 使我方的 OP_ANSWERSOURCES2 不再恒为空(动机与背景见
// upload_session.hpp set_client_list 注释)。
// 端口取 HELLO 里对端自报的监听端口(ClientList::source_for 会连同 user_hash 一起组成 PeerSource,
// 这正是 encode_answer_sources2 需要的三元组); IP 取真实来源 IP 而不是对端自报的 client_id ——
// LowID 对端报的是服务器分配的 ID, 不是可连地址。缺任何一项(未握手 / 端口为 0 / 拿不到来源 IP)
// 就不登记: 宁可少答一个源, 也不能把一个连不上的地址传播给别人。
// F5: 源交换答复里必须剔除**发问者自己**。它已经知道自己是源, 把它回给它没有任何信息量; 更
// 重要的是 note_peer_as_source 会在处理 MULTIPACKET(源交换请求正是包在 MULTIPACKET 里发来的)
// 的开头就把发问者登记进该文件的源表, 不剔除的话它会在自己的答复里看到自己 —— 下载侧虽然有
// 自连过滤(download.cpp merge_new_sources 的 identity.client_id 判定), 但那道防线依赖对端如实
// 通告 client_id, 不该由我们这边制造这种垃圾条目。eMule 的应答侧同样按 user_hash 排除请求方。
std::vector<ed2k::peer::PeerSource> UploadSession::sources_for_exchange(const KnownFile& file) const {
  std::vector<ed2k::peer::PeerSource> out;
  out.reserve(file.sources.size());
  for(const auto& source : file.sources) {
    if(peer_ && source.user_hash == peer_->user_hash) continue;
    out.push_back(source);
  }
  return out;
}

// P1(.part 参与分享): 见 upload_session.hpp 的声明处注释(优先级与"集中成一个入口"的理由)。
const KnownFile* UploadSession::find_shared(const ed2k::FileHash& hash) const {
  if(const KnownFile* complete = files_.find(hash)) return complete;
  return files_.find_partial(hash);
}

// P1(.part 参与分享): 部分文件的供块闸门。判据与 PartFile::read_verified 完全一致(逐 part 查
// 位图), 但刻意不反向依赖 download 层 —— 位图已经随 KnownFile 一起放进了 KnownFileDB, 上传侧
// 需要的信息在手上, 只是一次范围比较。
// 空区间(start==end)视为可服务: 调用方对零长请求本来就不会读盘, 让它在这里被判成"未校验"只会
// 把一个无害的边界情形变成 OP_OUTOFPARTREQS。
bool UploadSession::servable_range(const KnownFile& file, std::uint64_t start, std::uint64_t end) {
  if(!file.is_partial()) return true;          // 空位图 = 完整文件, 全部 part 可服务
  if(end <= start) return true;
  if(end > file.size) return false;
  const std::size_t first = static_cast<std::size_t>(start / PART_SIZE);
  const std::size_t last  = static_cast<std::size_t>((end - 1) / PART_SIZE);
  for(std::size_t p = first; p <= last; ++p){
    if(p >= file.available_parts.size() || !file.available_parts[p]) return false;
  }
  return true;
}

// P1(.part 参与分享): 见 upload_session.hpp 声明处。展开一次连续 bool 数组的代价: part 数即便
// 对 100GB 的文件也只有一万出头, 相对一次网络往返可忽略; 完整文件走空位图分支, 不分配。
std::vector<std::byte> UploadSession::file_status_payload(const ed2k::FileHash& hash,
                                                          const KnownFile& file) {
  if(!file.is_partial()) return ed2k::peer::encode_file_status(hash, {});
  const std::size_t n = file.available_parts.size();
  auto bits = std::make_unique<bool[]>(n);
  for(std::size_t i = 0; i < n; ++i) bits[i] = file.available_parts[i];
  return ed2k::peer::encode_file_status(hash, std::span<const bool>(bits.get(), n));
}

void UploadSession::note_peer_as_source(const ed2k::FileHash& hash) {
  if(!clients_ || !peer_) return;
  const auto ip = conn_.remote_ip();
  if(!ip || peer_->port == 0) return;
  clients_->upsert(peer_->user_hash, *ip, peer_->port, std::chrono::system_clock::now());
  clients_->attach_source(files_, hash, peer_->user_hash);
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::handshake(std::chrono::milliseconds timeout) {
  auto rp = co_await conn_.recv_packet(timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  if(rp->opcode != ed2k::peer::op::HELLO)
    co_return tl::unexpected(make_error_code(errc::server_protocol_error));
  auto peer = ed2k::peer::decode_hello(rp->payload);
  if(!peer) co_return tl::unexpected(peer.error());
  peer_ = *peer;
  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eDonkey;
  ans.opcode = ed2k::peer::op::HELLOANSWER;
  ans.payload = ed2k::peer::encode_hello(self_);
  auto sr = co_await conn_.send_packet(ans);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::send_not_found(const ed2k::FileHash& hash) {
  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eDonkey;
  ans.opcode = ed2k::peer::op::FILEREQANSNOFIL;
  ans.payload = ed2k::peer::encode_set_req_file(hash);
  co_return co_await conn_.send_packet(ans);
}

// AICH 服务失败的标准应答: 只含 file_hash 的 16 字节 OP_AICHANSWER(见 AICHREQUEST 分支注释)。
// c2c_messages 里没有对应的 encode 原语(encode_aich_answer 恒带 part_index+master+计数段),
// 载荷就是裸 hash, 直接写。解码侧已认得这个形态(decode_aich_answer 对 16 字节置 failed=true)。
asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::send_aich_failure(const ed2k::FileHash& hash) {
  ed2k::codec::ByteWriter w;
  w.hash16(hash);
  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eMule;
  ans.opcode = ed2k::peer::op::AICHANSWER;
  ans.payload = w.take();
  co_return co_await conn_.send_packet(ans);
}

// P1(.part 参与分享): 块请求落在未校验区间时的应答, 见 upload_session.hpp 声明处。
// 空载荷、eDonkey 协议标记 —— aMule 的 OP_OUTOFPARTREQS 就在 OP_EDONKEYPROT 命名空间下, 且
// 下载侧收到它即结束本轮多响应循环(本引擎的对称实现见 c2c_connection.cpp 的 request_blocks)。
asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::send_out_of_part_reqs() {
  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eDonkey;
  ans.opcode = ed2k::peer::op::OUTOFPARTREQS;
  co_return co_await conn_.send_packet(ans);
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::handle(const ed2k::net::Packet& pkt) {
  // P2c A8: 应答对端(下载方)在 HELLO/HELLOANSWER 之后可能发来的 EMULEINFO, 通告我方真实的
  // UDP reask 端口(udp_reask_port_)。刻意实现为 handle() 里"这个 opcode 就这么处理"的一条
  // 普通分支, 而不是像 handshake_with_mule_info/handshake_acceptor_with_mule_info 那样在
  // 握手内部专门 pump_until(EMULEINFO, kMuleHandshakeTimeout) 阻塞等待——那样做会在"对端根本
  // 不发 EMULEINFO"的场景(既有测试大量使用的裸 HELLO 客户端)里, 把对端紧随其后发来的下一个
  // 真实请求包(如 STARTUPLOADREQ)当"等待期间的噪声"静默吞掉, 直到整个 mule 子步超时才继续,
  // 拖慢且破坏既有测试的握手后第一包语义。现在的写法:发不发 EMULEINFO 都不影响后续任何一个
  // 包的处理顺序, 对端不发就什么都不做(udp_port 由对端保持默认值 0, 优雅降级为纯 TCP 被动)。
  if(pkt.opcode == ed2k::peer::op::EMULEINFO && pkt.protocol == ed2k::net::proto::eMule) {
    ed2k::peer::MuleInfo mine;
    mine.udp_port = udp_reask_port_;
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eMule;
    ans.opcode = ed2k::peer::op::EMULEINFOANSWER;
    ans.payload = ed2k::peer::encode_mule_info(mine);
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode == ed2k::peer::op::MULTIPACKET || pkt.opcode == ed2k::peer::op::MULTIPACKET_EXT) {
    ed2k::codec::ByteReader r(pkt.payload);
    auto hash = r.hash16();
    const auto advertised_size = pkt.opcode == ed2k::peer::op::MULTIPACKET_EXT ? r.u64() : 0;
    if(!r.ok()) co_return tl::unexpected(make_error_code(errc::buffer_underflow));

    const KnownFile* file = find_shared(hash);
    if(!file) co_return co_await send_not_found(hash);
    // MULTIPACKET_EXT 的 u64 声明大小是请求方"我要的是这个大小的文件"的断言, 必须与本地文件比对:
    // ed2k hash 相同而大小不同的文件是真实存在的(截断/补零的伪造文件, 以及 4GiB 边界上的旧式
    // hash 碰撞), 照着我们自己的大小去答文件名/状态/块, 对端会把两份不同的文件当成同一份混着写。
    // 修复前这个字段解析出来就被 (void) 掉了。eMule 的应答侧同样把它当硬校验: 声明大小与本地
    // 不符即按"没有这个文件"作答, 并终止整条 multipacket 的处理。
    if(pkt.opcode == ed2k::peer::op::MULTIPACKET_EXT && advertised_size != file->size)
      co_return co_await send_not_found(hash);
    current_file_ = hash;
    note_peer_as_source(hash);   // F5: 同上, multipacket 路径同样要登记(见 note_peer_as_source)

    while(r.remaining() > 0 && r.ok()) {
      const auto subop = r.u8();
      ed2k::net::Packet ans;
      switch(subop) {
        case ed2k::peer::op::REQUESTFILENAME:
          ans.protocol = ed2k::net::proto::eDonkey;
          ans.opcode = ed2k::peer::op::REQFILENAMEANSWER;
          ans.payload = ed2k::peer::encode_req_filename_answer(hash, file->name);
          break;
        case ed2k::peer::op::SETREQFILEID:
          ans.protocol = ed2k::net::proto::eDonkey;
          ans.opcode = ed2k::peer::op::FILESTATUS;
          // P1: 部分文件必须发**真实位图**(见下方独立 SETREQFILEID 分支的完整理由); 完整文件
          // 仍发空位图(eMule 对 partcount==0 的解读就是"整份都有")。
          ans.payload = file_status_payload(hash, *file);
          break;
        case ed2k::peer::op::AICHFILEHASHREQ:
          // P1: 下载中的部分文件算不出正确的 AICH 树根(PartFile::to_partial_known_file 刻意
          // 留空), 发一个全零根比不发危险得多 —— 对端会拿它去校验 recovery data, 于是把好数据
          // 判成坏的。这里什么都不答, 语义等同"我没有这个文件的 AICH hashset"(eMule 同样只在
          // 持有有效 AICH hashset 时才回 OP_AICHFILEHASHANS)。continue 跳过本子请求的发送,
          // multipacket 里其余子请求照常处理。
          if(file->is_partial()) continue;
          ans.protocol = ed2k::net::proto::eMule;
          ans.opcode = ed2k::peer::op::AICHFILEHASHANS;
          ans.payload = ed2k::peer::encode_aich_file_hash_ans(hash, file->aich_root);
          break;
        case ed2k::peer::op::REQUESTSOURCES2: {
          const auto requested_version = r.u8();
          const auto requested_options = r.u16();
          (void)requested_options;
          if(!r.ok()) co_return tl::unexpected(make_error_code(errc::buffer_underflow));
          ans.protocol = ed2k::net::proto::eMule;
          ans.opcode = ed2k::peer::op::ANSWERSOURCES2;
          ans.payload = ed2k::peer::encode_answer_sources2(
            hash, sources_for_exchange(*file),
            std::min<std::uint8_t>(requested_version ? requested_version : 4, 4));
          break;
        }
        default:
          co_return tl::expected<void, std::error_code>{};
      }
      auto sr = co_await conn_.send_packet(ans);
      if(!sr) co_return tl::unexpected(sr.error());
    }
    if(!r.ok()) co_return tl::unexpected(make_error_code(errc::buffer_underflow));
    co_return tl::expected<void, std::error_code>{};
  }

  if(pkt.opcode == ed2k::peer::op::ASKSHAREDFILES) {
    std::vector<ed2k::peer::SharedFileEntry> entries;
    entries.reserve(files_.files().size() + files_.partial_files().size());
    for(const auto& file : files_.files()) {
      entries.push_back({file.hash, self_.client_id, self_.port});
    }
    // P1: 下载中的部分文件同样出现在"我分享了什么"的答复里 —— eMule 把 CPartFile 一并放进
    // CSharedFileList, 问的人本来就是为了发现可下的源。此处若只报完整文件, 对端就永远不会
    // 就那些文件向我们发请求, 上面刚接通的部分文件供块路径等于没人会走。
    for(const auto& file : files_.partial_files()) {
      entries.push_back({file.hash, self_.client_id, self_.port});
    }
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eDonkey;
    ans.opcode = ed2k::peer::op::ASKSHAREDFILESANSWER;
    ans.payload = ed2k::peer::encode_shared_files_answer(entries);
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode == ed2k::peer::op::REQUESTSOURCES2) {
    auto decoded = ed2k::peer::decode_request_sources2(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    const KnownFile* file = find_shared(decoded->hash);
    if(!file) co_return co_await send_not_found(decoded->hash);
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eMule;
    ans.opcode = ed2k::peer::op::ANSWERSOURCES2;
    // 与上面 MULTIPACKET 分支同口径: 按 min(对端请求的版本, 我方上限 4) 应答。此前这里不传
    // version, 走默认形参 4 —— 上限为 2/3 的对端(较老 eMule / 第三方客户端)会按包内 version
    // 校验条目宽度后整包丢弃, 我们攒起来的源表对这类对端等于没发, 且无从察觉。
    // decoded->version 为 0 表示请求里没带版本字段(裸 16 字节 hash 的旧式请求), 退回我方上限 4。
    ans.payload = ed2k::peer::encode_answer_sources2(
      file->hash, sources_for_exchange(*file),
      std::min<std::uint8_t>(decoded->version ? decoded->version : 4, 4));
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode == ed2k::peer::op::FILEDESC) {
    auto decoded = ed2k::peer::decode_file_desc(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    // 方向: OP_FILEDESC 是**文件持有者**在应答 OP_REQUESTFILENAME 时向请求方通告自己这份文件的
    // rating/comment(eMule CUpDownClient::SendFileDesc 只在应答侧发, 接收侧是下载方, 存进的是它
    // 正在下载的 CPartFile 的评论表)。本会话是持有者、对端是请求方, 它发来的 FILEDESC 描述的是
    // **它那边**的副本, 修复前却被 files_.set_file_desc(current_file_, ...) 写进了我方共享文件的
    // 元数据 —— 任意对端都能改我们自己文件的评分与评论(且 known.met 落盘后长期留存)。
    // 我方不消费对端评论, 收下即丢弃; 保留解码只是让坏包仍按协议错误处理, 与其余分支同口径。
    co_return tl::expected<void, std::error_code>{};
  }

  if(pkt.opcode == ed2k::peer::op::REQUESTPREVIEW) {
    auto decoded = ed2k::peer::decode_file_hash_request(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    const KnownFile* file = find_shared(*decoded);
    if(!file) co_return co_await send_not_found(*decoded);
    auto data = co_await read_range(*file, 0, std::min<std::uint64_t>(file->size, preview_frame_size));
    // P1: 部分文件的开头那一段可能还没下到/还没校验, read_range 会以 no_needed_parts 拒绝。
    // 这种情况下什么都不答(预览是可选功能, eMule 对答不上来的预览请求同样是静默不回), 而不是
    // 把整条连接打掉 —— 对端此刻很可能正排队等我们的块, 为一次预览断链的代价完全不成比例。
    if(!data && data.error() == make_error_code(errc::no_needed_parts))
      co_return tl::expected<void, std::error_code>{};
    if(!data) co_return tl::unexpected(data.error());
    const std::array<std::span<const std::byte>, 1> frames{std::span<const std::byte>(*data)};
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eMule;
    ans.opcode = ed2k::peer::op::PREVIEWANSWER;
    ans.payload = ed2k::peer::encode_preview_answer(*decoded, frames);
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode == ed2k::peer::op::STARTUPLOADREQ) {
    auto decoded = ed2k::peer::decode_file_hash_request(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    const KnownFile* file = find_shared(*decoded);
    if(!file) co_return co_await send_not_found(*decoded);
    files_.note_request(*decoded);  // 每文件请求数统计

    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eDonkey;
    if(!queue_ || !peer_) {
      ans.opcode = ed2k::peer::op::ACCEPTUPLOADREQ;
      is_queued_ = false;
    } else {
      // ip 供 P2c A8 的 UDP REASKFILEPING 应答按 (ip, file_hash) 反查本条排队记录用(remote_ip()
      // 取不到时——非 IPv4/已断连——退化为默认 IPv4{}, 该记录只是暂时无法被 UDP reask 命中,
      // 不影响 TCP 侧 accepted/queued/full 判定本身)。
      auto decision = queue_->enqueue(peer_->user_hash, *decoded, conn_.remote_ip().value_or(IPv4{}));
      if(decision.state == UploadQueueState::accepted) {
        ans.opcode = ed2k::peer::op::ACCEPTUPLOADREQ;
        is_queued_ = false;
      } else if(decision.state == UploadQueueState::full) {
        // 队列已满: 不入队、不占用 is_queued_ 轮询路径, 但**答的是 QUEUERANKING 而不是 QUEUEFULL**。
        // eMule 的 TCP 命名空间里根本没有 OP_QUEUEFULL —— 0x93 在 OP_EMULEPROT 下是
        // OP_MULTIPACKETANSWER, 真实 aMule 收到空载荷的 0xC5/0x93 会在 ProcessExtPacket 里对它
        // ReadHash() 抛 CEOFException, 记一次非法包并 Disconnect(); QUEUEFULL 只存在于 UDP reask
        // 应答(OP_REASKFILEPING 的否定答复)里, 那条路在 session.cpp 的 udp_reask_loop, 不受影响。
        // 拿不到槽位一律回 OP_QUEUERANKING。
        // 排名取"队尾估计值"(当前排队人数 + 1): 请求方并没有真的入队(rank() 会返回 0, 而 0 在
        // eMule 语义里意味着"马上轮到你"), 如实告诉它前面还有多少人才是它据以决定放弃/重试的依据。
        ans.protocol = ed2k::net::proto::eMule;
        ans.opcode = ed2k::peer::op::QUEUERANKING;
        ans.payload = ed2k::peer::encode_queue_ranking(
          static_cast<std::uint16_t>(std::min<std::size_t>(queue_->queued_size() + 1, 0xFFFFu)));
        is_queued_ = false;
      } else {
        // F3 (P0): OP_QUEUERANKING 必须走 **eMule 协议标记(0xC5)** —— aMule 只在
        // ProcessExtPacket(OP_EMULEPROT) 的分派表里认这个 opcode; 在 eDonkey(0xE3) 命名空间下
        // 0x60 是 OP_ASKSHAREDFILESDIRANS, 对端会对这份载荷做 ReadString() 并因缓冲耗尽抛
        // CEOFException -> Disconnect()。即修复前, 任何被我们放进上传队列的真实 eMule/aMule
        // 对端都会被它自己的解析器当场断开(载荷长度也不对, 见 encode_queue_ranking)。
        ans.protocol = ed2k::net::proto::eMule;
        ans.opcode = ed2k::peer::op::QUEUERANKING;
        ans.payload = ed2k::peer::encode_queue_ranking(decision.rank);
        // P2c A8: 记住"排队中"状态与具体文件, 供 run() 主循环短轮询期间重新调用 queue_->enqueue()
        // 检查槽位是否已释放(见该函数注释)——这是让排队晋升在"没有任何一方重发 STARTUPLOADREQ/
        // 没有专门的跨协程通知通道"时依然会发生的唯一途径, 与 UDP reask 的到达与否解耦。
        is_queued_ = true;
        queued_hash_ = *decoded;
      }
    }
    co_return co_await conn_.send_packet(ans);
  }

  // F5: >4GiB 文件的下载方发的是 OP_REQUESTPARTS_I64(0xA3, 6 个 u64 偏移); 修复前只认
  // OP_REQUESTPARTS(0x47), 于是对大文件的块请求被整包忽略, 对端只能干等到超时。
  if(pkt.opcode == ed2k::peer::op::REQUESTPARTS ||
     pkt.opcode == ed2k::peer::op::REQUESTPARTS_I64) {
    auto decoded = pkt.opcode == ed2k::peer::op::REQUESTPARTS_I64
        ? ed2k::peer::decode_request_parts_i64(pkt.payload)
        : ed2k::peer::decode_request_parts(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    const KnownFile* file = find_shared(decoded->hash);
    if(!file) co_return co_await send_not_found(decoded->hash);
    // U1: 只有**持有上传槽**的对端才能拿到块数据。修复前本分支解码后只查文件存在性就开泵, 全程
    // 不问队列 —— 跳过 OP_STARTUPLOADREQ 直接发 OP_REQUESTPARTS 就能拿全速数据(leech mod 的标准
    // 手法), max_upload_slots / 排队公平性 / 限速语义随之全部作废, 老实排队的人被插队者挤占带宽。
    // aMule 只对 US_UPLOADING 状态的 client 处理块请求: 不是上传态就改回 OP_QUEUERANKING,
    // 一个字节数据都不发。
    // queue_ 为空 = 调用方没有接队列(单测/裸会话), 保持"不设限"的原行为。
    if(queue_ && peer_ && !queue_->has_slot(peer_->user_hash)) {
      ed2k::net::Packet ans;
      ans.protocol = ed2k::net::proto::eMule;   // 协议标记同 STARTUPLOADREQ 分支的 QUEUERANKING(F3)
      ans.opcode = ed2k::peer::op::QUEUERANKING;
      ans.payload = ed2k::peer::encode_queue_ranking(queue_->rank(peer_->user_hash));
      co_return co_await conn_.send_packet(ans);
    }
    co_return co_await send_requested_parts(*file, *decoded);
  }

  if(pkt.opcode == ed2k::peer::op::AICHFILEHASHREQ) {
    auto decoded = ed2k::peer::decode_file_hash_request(pkt.payload);
    if(!decoded) co_return tl::unexpected(decoded.error());
    const KnownFile* file = find_shared(*decoded);
    if(!file) co_return co_await send_not_found(*decoded);
    // P1: 部分文件不答 AICH 根(理由同 MULTIPACKET 里的同名子请求: 残缺文件算不出正确的树根,
    // 给一个假的会让对端把好数据判成坏的)。刻意不回 FILEREQANSNOFIL —— 那等于告诉对端"这个
    // 文件我没有", 它会连带放弃我们能供的那些 part。
    if(file->is_partial()) co_return tl::expected<void, std::error_code>{};
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eMule;
    ans.opcode = ed2k::peer::op::AICHFILEHASHANS;
    ans.payload = ed2k::peer::encode_aich_file_hash_ans(*decoded, file->aich_root);
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode == ed2k::peer::op::AICHREQUEST) {
    ed2k::codec::ByteReader r(pkt.payload);
    auto hash = r.hash16();
    const auto part_index = r.u16();
    const auto requested_master = ed2k::AICHHash::from_bytes(r.hash20());
    if(!r.ok()) co_return tl::unexpected(make_error_code(errc::buffer_underflow));
    const KnownFile* file = find_shared(hash);
    // AICH 服务失败(文件不认识 / master 对不上 / 读盘出错 / 造不出 recovery data)一律回**只含
    // file_hash 的 16 字节 OP_AICHANSWER**, 而不是把整条连接打掉。修复前 master 不符时
    // co_return unexpected(hash_mismatch), 经 run() 的 `if(!hr) co_return unexpected` 直接断链,
    // 该对端此刻正在进行的排队/下载一并作废——而 AICH 只是 MD4 失败后的可选恢复手段, 一次拿不到
    // 恢复数据完全不该有这种代价。对照 eMule ProcessExtPacket(OP_AICHREQUEST) 的收尾("if we can't
    // help, send a packet with only the hash")。
    if(!file) co_return co_await send_aich_failure(hash);
    // P1: 下载中的部分文件走既有的失败应答 —— 它既没有正确的 master(条目里的 aich_root 是零值,
    // 必然与对端请求的对不上), 也没有完整数据来生成 recovery data。走这条路而不是让下面的
    // master 比较去兜: 意图明确, 且省掉一次注定失败的整文件读盘。
    if(file->is_partial()) co_return co_await send_aich_failure(hash);
    if(requested_master != file->aich_root) co_return co_await send_aich_failure(hash);
    // P0-3(上传侧): file->size <= AICH_BLOCK_SIZE(EMBLOCKSIZE) 的文件整棵 AICH 树退化成"只有根",
    // 唯一的叶就是 master 本身(ident==1)。这种 recovery data 是**非法**的: 接收方会把
    // identifier==1 的条目判为非法而整包拒收, eMule CAICHHashSet::CreatePartRecoveryData 也在
    // m_pHashTree.m_nDataSize <= EMBLOCKSIZE 时直接 return false, 根本不生成。判据与
    // download::AICHChecker::applicable()(include/ed2k/download/aich_checker.hpp) 是同一条, 这里
    // 不复用那个类是为了不让 share 层反向依赖 download 层——只是一次尺寸比较。
    if(file->size <= static_cast<std::uint64_t>(AICH_BLOCK_SIZE))
      co_return co_await send_aich_failure(hash);
    auto full = co_await read_range(*file, 0, file->size);
    if(!full) co_return co_await send_aich_failure(hash);
    auto proof = recovery_for(*full, part_index);
    if(!proof) co_return co_await send_aich_failure(hash);
    ed2k::net::Packet ans;
    ans.protocol = ed2k::net::proto::eMule;
    ans.opcode = ed2k::peer::op::AICHANSWER;
    ans.payload = ed2k::peer::encode_aich_answer(hash, file->aich_root, part_index, *proof);
    co_return co_await conn_.send_packet(ans);
  }

  if(pkt.opcode != ed2k::peer::op::REQUESTFILENAME &&
     pkt.opcode != ed2k::peer::op::SETREQFILEID &&
     pkt.opcode != ed2k::peer::op::HASHSETREQUEST) {
    co_return tl::expected<void, std::error_code>{};
  }

  auto decoded = ed2k::peer::decode_file_hash_request(pkt.payload);
  if(!decoded) co_return tl::unexpected(decoded.error());
  const auto& hash = *decoded;
  const KnownFile* file = find_shared(hash);
  if(!file) co_return co_await send_not_found(hash);
  current_file_ = hash;
  note_peer_as_source(hash);   // F5: 对端正在向我们要这个文件 -> 它也是这个文件的一个源

  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eDonkey;
  switch(pkt.opcode) {
    case ed2k::peer::op::REQUESTFILENAME:
      ans.opcode = ed2k::peer::op::REQFILENAMEANSWER;
      ans.payload = ed2k::peer::encode_req_filename_answer(hash, file->name);
      break;
    case ed2k::peer::op::SETREQFILEID:
      ans.opcode = ed2k::peer::op::FILESTATUS;
      // P1(.part 参与分享): 位图取条目自己的 available_parts —— 完整文件那里是空的, 编码出的
      // partcount 为 0, 与本改动之前逐字节相同(eMule 对 partcount==0 的解读就是"整份都有");
      // 下载中的部分文件则如实报出"哪些 part 我这儿可以给"。
      // 【为什么恒发空位图是错的】对端拿 FILESTATUS 决定向我们请求哪些块: 报"整份都有"之后,
      // 它会请求我们还没下到的区间, 我们只能拒绝或(修复前)把文件空洞当数据发出去 —— 前者浪费
      // 双方一轮往返并让对端把我们当坏源, 后者直接污染它的下载。
      ans.payload = file_status_payload(hash, *file);
      break;
    case ed2k::peer::op::HASHSETREQUEST: {
      // eMule 的 hashset 条目数是 ED2KPartHashCount: **单 part 文件(size < PARTSIZE)的 count 是 0**
      // ——CKnownFile 建表时 `if (m_hashlist.GetCount() == 1) m_hashlist.RemoveAll()`, 因为单 part
      // 文件的 part hash 就是文件 hash 本身, 再发一遍没有信息量。而我们的 KnownFileDB 对这类文件
      // 恰好存着 1 条 part hash, 修复前会发出 count==1 的非标应答(对端按 ED2KPartHashCount 校验
      // 数量, 对不上就丢弃/断开)。判据是 < 而非 <=: size 恰为 PART_SIZE 时 count 是
      // **2**(Red 变体的空尾 part MD4(""), 见 ed2k_hasher.hpp 与 download.cpp 里同一处 P0-2 注释),
      // 那属于正常的多 part 分支。
      // 另一半修复: part_hashes 为空时修复前**一个字节都不回**, 对端只能干等到超时把我们当死源;
      // 现在单 part 文件照发 hash + u16(0), 多 part 却没有 hashset 的(DB 不一致, 正常不会发生)
      // 走 send_not_found —— 没有 hashset 对端就无法校验 part, 明说"给不了"好过让它挂着。
      const bool single_part = file->size < PART_SIZE;
      if(!single_part && file->part_hashes.empty()) co_return co_await send_not_found(hash);
      ans.opcode = ed2k::peer::op::HASHSETANSWER;
      if(single_part) ans.payload = ed2k::peer::encode_hashset_answer(hash, {});
      else ans.payload = ed2k::peer::encode_hashset_answer(hash, file->part_hashes);
      break;
    }
    default:
      co_return tl::expected<void, std::error_code>{};
  }

  auto sr = co_await conn_.send_packet(ans);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<std::vector<std::byte>, std::error_code>>
UploadSession::read_range(const KnownFile& file, std::uint64_t start, std::uint64_t end) {
  // P1(.part 参与分享): 供块闸门必须在**碰盘之前**。修复前本函数无条件按 file.path 读, 对一个
  // 下载中的文件就是把未校验的字节(乃至稀疏文件的空洞, 读出来是一片 0)当数据发出去 —— 我们会
  // 把坏数据传播给整个 swarm, 而对端只会把损坏记在自己头上重下。只有 MD4 已通过的 part 才可以
  // 对外服务, 这正是 eMule 只分享已校验 part 的原因。
  // 在 disk hop 之前判: 被拒的请求根本不需要去磁盘执行器上转一圈。
  if(!servable_range(file, start, end))
    co_return tl::unexpected(make_error_code(errc::no_needed_parts));
  const auto net_executor = conn_.executor();
  co_await asio::post(disk_executor_, asio::bind_executor(disk_executor_, asio::use_awaitable));
  tl::expected<std::vector<std::byte>, std::error_code> result;
  if(start > end || end > file.size) {
    result = tl::unexpected(make_error_code(errc::io_error));
  } else {
    std::vector<std::byte> data(static_cast<std::size_t>(end - start));
    std::ifstream in(file.path, std::ios::binary);
    if(!in) {
      result = tl::unexpected(make_error_code(errc::io_error));
    } else {
      in.seekg(static_cast<std::streamoff>(start));
      in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
      if(static_cast<std::size_t>(in.gcount()) != data.size()) {
        result = tl::unexpected(make_error_code(errc::io_error));
      } else {
        result = std::move(data);
      }
    }
  }
  co_await asio::post(net_executor, asio::bind_executor(net_executor, asio::use_awaitable));
  co_return result;
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::send_requested_parts(const KnownFile& file, const ed2k::peer::RequestParts& req) {
  // F5: 每个包按它自己的实际偏移选宽 —— aMule CUploadDiskIOThread::CreateStandardPackets:
  //     bool bLargeBlocks = (startpos > 0xFFFFFFFF) || (endpos > 0xFFFFFFFF);
  //     CPacket(..., bLargeBlocks ? OP_EMULEPROT : OP_EDONKEYPROT,
  //                  bLargeBlocks ? OP_SENDINGPART_I64 : OP_SENDINGPART);
  // 即同一个 >4GiB 文件里, 落在前 4GiB 的包仍用窄 opcode。修复前本函数无论偏移多大都用窄
  // opcode + u32 编码, >4GiB 处的偏移被静默截断(offset mod 2^32), 对端会把数据写到错误位置。
  auto large_offsets = [](std::uint64_t start, std::uint64_t end) {
    return start > 0xFFFFFFFFull || end > 0xFFFFFFFFull;
  };

  auto send_uncompressed = [&](std::uint64_t start, std::span<const std::byte> data)
      -> asio::awaitable<tl::expected<void, std::error_code>> {
    std::uint64_t cur = start;
    std::span<const std::byte> remaining = data;
    while(!remaining.empty()) {
      const auto n = std::min<std::uint64_t>(sending_part_chunk_size, remaining.size());
      auto chunk = remaining.first(static_cast<std::size_t>(n));
      const bool large = large_offsets(cur, cur + n);
      ed2k::net::Packet ans;
      ans.protocol = large ? ed2k::net::proto::eMule : ed2k::net::proto::eDonkey;
      ans.opcode = large ? ed2k::peer::op::SENDINGPART_I64 : ed2k::peer::op::SENDINGPART;
      ans.payload = large ? ed2k::peer::encode_sending_part_i64(req.hash, cur, chunk)
                          : ed2k::peer::encode_sending_part(req.hash, cur, chunk);
      if(throttler_) co_await throttler_->acquire(chunk.size());
      auto sr = co_await conn_.send_packet(ans);
      if(!sr) co_return tl::unexpected(sr.error());
      if(credits_ && peer_) credits_->add_uploaded(peer_->user_hash, chunk.size());
      cur += n;
      remaining = remaining.subspan(static_cast<std::size_t>(n));
    }
    co_return tl::expected<void, std::error_code>{};
  };

  for(std::size_t i = 0; i < req.starts.size(); ++i) {
    std::uint64_t cur = req.starts[i];
    std::uint64_t end = req.ends[i];
    if(cur >= end) continue;
    // 单个请求区间的长度上限是 EMBLOCKSIZE(=AICH_BLOCK_SIZE, 184320): eMule/aMule 的下载侧按块
    // 请求(CPartFile::GetNextRequestedBlock 切出的 Requested_Block_Struct 恒 <= EMBLOCKSIZE, 一条
    // OP_REQUESTPARTS 最多 3 个这样的块), 上传侧据此逐块读盘/压缩。修复前这里对区间长度零校验:
    // 一条 (0, file_size) 请求 + 对端声明支持压缩, 就能让我们对一个 GB 级共享文件做单次全量读盘 +
    // 等大内存分配 + zlib 压缩(read_range 一次性 resize 到 end-start), 一个包打爆内存。超限部分
    // 直接截断而不是整条拒绝: 合法对端本就不会越界, 越界者也能拿到它请求的第一个块并据此继续。
    // (先减后加: cur < end 已成立, end-cur 不会下溢; 只有确实超限时才算 cur+上限, 也就不会上溢)
    if(end - cur > AICH_BLOCK_SIZE) end = cur + AICH_BLOCK_SIZE;

    // P1(.part 参与分享): 请求落在我们尚未校验的区间 —— 回 OP_OUTOFPARTREQS 并结束本次请求的
    // 处理。这是 eD2k 里"我此刻没有你要的那些块"的标准说法: 对端据此把我们记为 no-needed-parts
    // (短冷却后还会回来问, 因为我们随时可能下完新的 part), 而不是坏源或死源。
    // 【为什么不是逐区间跳过而是整条结束】OP_REQUESTPARTS 一包最多 3 个区间, 而 OUTOFPARTREQS
    // 在下载侧的语义就是"本轮多响应循环到此为止"(见 c2c_connection.cpp request_blocks 对该
    // opcode 的处理)。先发几个 SENDINGPART 再发它是合法的, 但继续处理后续区间就没有意义了 ——
    // 对端已经不再读了。
    if(!servable_range(file, cur, end)) co_return co_await send_out_of_part_reqs();

    if(peer_ && peer_->supports_compression) {
      auto data = co_await read_range(file, cur, end);
      if(!data) co_return tl::unexpected(data.error());
      auto payload = ed2k::peer::encode_compressed_part(req.hash, cur, *data);
      auto segment = ed2k::peer::decode_compressed_part_segment(payload);
      if(!segment) co_return tl::unexpected(segment.error());
      const auto packed_size = segment->compressed_size;
      if(packed_size > 0 && packed_size < data->size()) {
        std::span<const std::byte> packed(segment->data.data(), segment->data.size());
        std::size_t offset = 0;
        // F5: 压缩包同样按实际偏移选宽(aMule CreatePackedPackets 的 isLargeBlock 判定);
        // OP_COMPRESSEDPART_I64 的头是 hash + u64 起始偏移 + u32 压缩后总长。
        const bool large = large_offsets(cur, end);
        while(offset < packed.size()) {
          const auto n = std::min<std::size_t>(static_cast<std::size_t>(sending_part_chunk_size), packed.size() - offset);
          ed2k::codec::ByteWriter w;
          w.hash16(req.hash);
          if(large) w.u64(cur); else w.u32(static_cast<std::uint32_t>(cur));
          w.u32(packed_size);
          w.blob(packed.subspan(offset, n));
          ed2k::net::Packet ans;
          ans.protocol = ed2k::net::proto::eMule;
          ans.opcode = large ? ed2k::peer::op::COMPRESSEDPART_I64 : ed2k::peer::op::COMPRESSEDPART;
          ans.payload = w.take();
          if(throttler_) co_await throttler_->acquire(n);
          auto sr = co_await conn_.send_packet(ans);
          if(!sr) co_return tl::unexpected(sr.error());
          offset += n;
        }
        if(credits_ && peer_) credits_->add_uploaded(peer_->user_hash, data->size());
        continue;
      }

      auto sr = co_await send_uncompressed(cur, *data);
      if(!sr) co_return tl::unexpected(sr.error());
      continue;
    }

    while(cur < end) {
      const std::uint64_t chunk_end = std::min<std::uint64_t>(cur + sending_part_chunk_size, end);
      auto data = co_await read_range(file, cur, chunk_end);
      if(!data) co_return tl::unexpected(data.error());
      const bool large = large_offsets(cur, chunk_end);   // F5: 同 send_uncompressed, 逐包选宽
      ed2k::net::Packet ans;
      ans.protocol = large ? ed2k::net::proto::eMule : ed2k::net::proto::eDonkey;
      ans.opcode = large ? ed2k::peer::op::SENDINGPART_I64 : ed2k::peer::op::SENDINGPART;
      ans.payload = large ? ed2k::peer::encode_sending_part_i64(req.hash, cur, *data)
                          : ed2k::peer::encode_sending_part(req.hash, cur, *data);
      if(throttler_) co_await throttler_->acquire(data->size());
      auto sr = co_await conn_.send_packet(ans);
      if(!sr) co_return tl::unexpected(sr.error());
      if(credits_ && peer_) credits_->add_uploaded(peer_->user_hash, data->size());
      cur = chunk_end;
    }
  }
  co_return tl::expected<void, std::error_code>{};
}

bool UploadSession::blocked_by_ip_filter() {
  if(!ip_filter_) return false;
  auto remote = conn_.remote_ip();
  if(!remote || !ip_filter_->blocked(*remote, ip_filter_level_)) return false;
  conn_.close();
  return true;
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::run(std::chrono::milliseconds timeout) {
  UploadSlotGuard queue_guard{queue_, &peer_};   // P0-4 / W3-1: 见 UploadSlotGuard 注释
  if(blocked_by_ip_filter()) co_return tl::unexpected(make_error_code(errc::ip_filtered));
  auto hs = co_await handshake(timeout);
  if(!hs) co_return tl::unexpected(hs.error());
  co_return co_await message_loop(timeout);
}

// S3 领槽闭环: 动机与方向辨析见 upload_session.hpp 里本函数的声明处注释。
asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::run_after_handshake(ed2k::peer::HelloInfo peer_hello, std::chrono::milliseconds timeout) {
  // P0-4: 与 run() 用**同一个**守卫。本入口同样会在 handle() 里领到活跃槽, 每条退出路径都必须
  // 归还 —— 漏一次就永久泄漏一个上传槽, 攒够 max_upload_slots 次整条队列堵死(见 UploadSlotGuard
  // 的长注释, 其中也说明了为什么归还的是槽位而不是排队条目)。
  UploadSlotGuard queue_guard{queue_, &peer_};
  // IP 过滤照做: 回连目标是**服务器转达**的 ip:port, 并不比一条入站连接更可信。
  if(blocked_by_ip_filter()) co_return tl::unexpected(make_error_code(errc::ip_filtered));
  // peer_ 是 handshake() 的唯一产出, 也是本类其余部分判断"已握手"的依据: 不填的话
  // note_peer_as_source(源登记)、sources_for_exchange(剔除发问者)与 QueueEntryGuard(队列归还)
  // 会全部静默失效 —— 表现为上传能跑但源交换恒为空、且每条回连会话结束都漏一个槽。
  peer_ = std::move(peer_hello);
  co_return co_await message_loop(timeout);
}

asio::awaitable<tl::expected<void, std::error_code>>
UploadSession::message_loop(std::chrono::milliseconds timeout) {
  while(true) {
    // P2c A8: 排队中(is_queued_)时把 recv_packet 的等待预算收紧为短轮询(kUploadQueuePollInterval)
    // ——不是为了收对端的包(排队期间对端不会重发 STARTUPLOADREQ, 只可能被动等或走 UDP reask),
    // 而是借每次超时的机会重新调用 queue_->enqueue() 检查槽位是否已释放。这是本引擎让"排队晋升"
    // 在没有专门跨协程通知通道时依然会发生的机制——与 D1 式等待者注册表不同, 这里不需要仲裁多个
    // 等待者, 单纯是"定期问一下自己是否轮到了", 故用最简单的短超时轮询(同 accept_loop/kad_run
    // 既有惯例), 不引入新的 channel/通知原语。非排队态行为与改动前完全一致(用调用方传入的完整
    // per-op timeout, 超时即视为连接层错误向上抛出)。
    const auto wait_budget = is_queued_ ? std::min(timeout, kUploadQueuePollInterval) : timeout;
    auto rp = co_await conn_.recv_packet(wait_budget);
    if(!rp) {
      if(rp.error() == make_error_code(errc::connection_closed)) {
        // 活跃槽由 queue_guard 归还(P0-4); 排队条目**刻意保留** —— 对端拿到排名之后断开 TCP 正是
        // eMule/aMule 的常态, 它接下来靠 UDP re-ask 保位置(W3-1, 见 UploadSlotGuard 注释)。
        co_return tl::expected<void, std::error_code>{};
      }
      if(is_queued_ && rp.error() == make_error_code(errc::timed_out)) {
        // 排队中的短轮询超时: 非致命, 重新检查槽位是否已释放; 若已晋升则主动下发 ACCEPTUPLOADREQ
        // (对端此刻可能正被动等 TCP、也可能正等 UDP REASKACK/下一轮再来问, 两者都不冲突: 已晋升
        // 之后再来的 REASKFILEPING 只会在 UDP 应答里看到同一个"已不在队列"结果, 见
        // session.cpp::udp_reask_loop 与 UploadQueue::find_queued 的语义)。
        if(queue_ && peer_ && queued_hash_) {
          auto decision = queue_->enqueue(peer_->user_hash, *queued_hash_);
          if(decision.state == UploadQueueState::accepted) {
            is_queued_ = false;
            ed2k::net::Packet ans;
            ans.protocol = ed2k::net::proto::eDonkey;
            ans.opcode = ed2k::peer::op::ACCEPTUPLOADREQ;
            auto sr = co_await conn_.send_packet(ans);
            if(!sr) co_return tl::unexpected(sr.error());
          }
        }
        continue;   // 本轮是超时, 没有真实的包需要交给 handle()
      }
      co_return tl::unexpected(rp.error());
    }
    auto hr = co_await handle(*rp);
    if(!hr) co_return tl::unexpected(hr.error());
  }
}

} // namespace ed2k::share
