#include "ed2k/download/download.hpp"
#include "ed2k/download/part_file.hpp"
#include "ed2k/download/block_allocator.hpp"
#include "ed2k/download/aich_checker.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/peer/peer_reask.hpp"
#include "ed2k/net/udp_socket.hpp"
#include "ed2k/server/udp_connection.hpp"
#include "ed2k/share/client_credits.hpp"
#include "ed2k/util/error.hpp"
#include "crypto/md4.hpp"
#include "util/diag_fmt.hpp"
#include <algorithm>
#include <deque>
#include <optional>
#include <cassert>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
namespace ed2k::download {
namespace {
// 审计 C6 (3-block 请求流水线): eD2k REQUESTPARTS 固定携带 3 个 (start,end) 槽位, eMule 标准做法
// 是尽量填满这 3 槽 —— 单次往返换回最多 3 个块(相比逐块一次往返一个块, 同一源上约 3 倍吞吐:
// 每 3*AICH_BLOCK_SIZE≈540KiB 一次 RTT, 而非每 AICH_BLOCK_SIZE≈180KiB 一次)。dispatch_blocks_phase
// (单源 legacy 路径) 与 pull_blocks_phase (raccoon 多源路径) 共用同一深度。
inline constexpr std::size_t kPipelineDepth = 3;
// 审计 C7: dispatch_blocks_phase(单源 legacy 路径) 对"批次内区间被源拒绝"(OUTOFPARTREQS 提前
// 结束, 或返回里缺少某些请求区间)的有界重试上限——超过此数仍未服务完的区间放弃重试, 交由
// Download::run() 末尾的 pf.complete() 门兜底判定未完成(保守: 不误报成功), 而不是对着永久
// 拒绝的源死循环。取值与 pull_blocks_phase/MultiSourceDownload::run() 的 max_retries 默认值(3)
// 同一约定("N 次重试" = 最初一次 + N 次重试)。
inline constexpr std::size_t kMaxUnservedRetries = 3;

// setup 阶段单源取 hashset 的超时上限: 不让一个源(尤其我方 LowID 时注定超时的 LowID 回调源)
// 吃满整个 total_timeout(实测单个 LowID 源卡满 300s 是"11 分钟"主因)。健康 HighID 源直连 +
// 握手 + FILESTATUS 通常 1-2s, 15s 足够容忍慢源, 又不至于在坏源上长时间空等。
inline constexpr std::chrono::seconds kSetupPerSourceTimeout{15};

// 可选步骤(结果被丢弃/失败不致命, 如 OP_REQUESTFILENAME)的等待上限。
inline constexpr std::chrono::seconds kOptionalStepTimeout{5};

// 单个 peer 上一次 RPC(握手/文件请求/块请求)的等待上限。total_timeout 是"整个下载编排的
// 总预算"(生产 300s), 不该被当成每个网络操作的超时——一个静默的对端会独占一个 worker 整整
// 300s: 期间既不换源(表现为起步慢), 文件下完后也察觉不到(表现为收尾慢)。30s 对真实 peer
// 的握手/应答绰绰有余。
inline constexpr std::chrono::seconds kPeerOpTimeout{30};

kad::KadID kad_id_from_hash(const FileHash& hash) {
  return kad::KadID::from_bytes(hash.bytes());
}

std::uint32_t ipv4_to_wire(IPv4 ip) noexcept {
  const auto host = ip.host();
  return ((host & 0x000000ffu) << 24) |
         ((host & 0x0000ff00u) << 8) |
         ((host & 0x00ff0000u) >> 8) |
         ((host & 0xff000000u) >> 24);
}

bool same_source(const server::SourceEndpoint& lhs, const server::SourceEndpoint& rhs) noexcept {
  return lhs.id == rhs.id && lhs.port == rhs.port;
}

// Task 6 错误分类: 判断源级失败应"退避重连同一源/编排监督稍后重试"(transient)还是应"彻底
// 放弃该源"(terminal)。
// TRANSIENT — 与网络层瞬时状态相关, 同源换一次连接/等一等大概率能恢复:
//   - timed_out:         握手/请求超时(对端一时无响应, 不代表源已失效)。
//   - connection_closed: 连接被对端关闭/读写失败(EOF、RST 等, 见 net::Connection 的错误映射)。
//   - upload_queued:     排队等待放弃(queue_wait_phase 里 reask 收到 QUEUEFULL——源此刻上传槽
//                        满, 不代表源没有这个文件; kQueueWaitMax 耗尽走的是 timed_out, 已覆盖)。
//   - connect_failed:    (F2 修正) TCP 连接没建起来。这**不是**"这个源有没有这个文件"的确定性
//                        判断, 而是纯粹的网络层事件(对端一时不可达、NAT/防火墙抖动、连接数打满)。
//                        旧分类把它归为 terminal, 于是一次连接失败就永久放弃该源, 而该源仍留在
//                        known_sources 里被去重挡住后续所有 GETSOURCES/Kad 补源 —— 源数只减不增,
//                        正是"连了一堆 peer 却越来越少"的一半成因。aMule 对照: 连不上的源不会被
//                        当场除名, 而是进 CDeadSourceList(src/DeadSourceList.cpp)并在超时后重新
//                        可用, 期间 CDownloadQueue 继续轮换尝试其余源。
// F2 注意: errc::no_needed_parts(对端答 OUTOFPARTREQS)**刻意不列入 transient**——它不该让
// peer_worker 立刻退避重连同一个源(重连就要重发文件请求, 落进 eMule MIN_REQUESTTIME 的
// aggressive 判定区间), 而应像对照实现那样干脆断开、把该源以短冷却放进重试池等下一轮复活
// (见 peer_worker 里的 retry_pool 分支与 kNoNeededPartsCooldown)。它同样不属于下面的
// TERMINAL —— "不重试" 与 "永久放弃" 在 F2 之后是两回事。
// TERMINAL — 与"这个源到底有没有这个文件/数据是否正确"相关的确定性判断, 重连不会改变结论,
// 因此除上面显式列出的以外一律按 terminal 处理(含 file_not_found/hash_mismatch/block_corrupt/
// ip_filtered 等, 以及未来新增错误码如 Task 7 的双 LowID——不了解语义的错误码默认不重试,
// 比默认重试更安全)。
// audit A 注意: errc::disk_error **根本走不到本函数的分类里** —— 它是本地磁盘故障, 与源的好坏
// 无关, 因此在 pull_blocks_phase 里就调 st.abort_fatal() 终止整个任务(见 SharedState::fatal)。
// 若哪天有新路径让它落到这里, 按上面的默认规则会被当 terminal 丢弃该源, 那是错的: 一个盘坏了,
// 换源没有意义, 该修的是那条新路径, 让它同样走 abort_fatal。
bool is_transient(std::error_code ec) noexcept {
  return ec == make_error_code(errc::timed_out) ||
         ec == make_error_code(errc::connection_closed) ||
         ec == make_error_code(errc::upload_queued) ||
         ec == make_error_code(errc::connect_failed);
}

// F3: 只有 connectable 的条目才转成可拨号端点; 分类规则与取舍见 download.hpp KadSourceKind。
std::optional<server::SourceEndpoint> endpoint_from_kad_source(const kad::KadSearchEntry& entry) {
  if (kad_source_kind(entry) != KadSourceKind::connectable) {
    return std::nullopt;
  }
  return server::SourceEndpoint{ipv4_to_wire(*kad::source_ip(entry)), kad::source_tcp_port(entry)};
}

peer::HelloInfo default_hello(peer::ObfuscationPolicy policy = peer::ObfuscationPolicy::disabled,
                              std::optional<UserHash> local_user_hash = std::nullopt,
                              const DownloaderIdentity& identity = {}) {
  peer::HelloInfo mine;
  mine.user_hash = local_user_hash.value_or(
      *ed2k::UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  // 身份如实通告(对照 aMule BaseClient::ProcessHelloTypePacket): client_id=0 会被对端用真实
  // 来源 IP 覆盖并按"可回连 HighID"处理, 发槽时回连我们通告的 tcp_port; NAT 后连不进 ->
  // 静默移出队列且等待时间清零。LowID 如实通告后对端改走 LowID 发槽路径(等我们重连时当场发
  // ACCEPTUPLOADREQ), 这是 eD2k 为 NAT 下载方设计的原生通道。见 DownloaderIdentity 注释。
  mine.client_id = identity.client_id;
  mine.server_ip = identity.server_ip;
  mine.server_port = identity.server_port;
  mine.nickname = "ed2k";
  mine.version = 0x3C;
  mine.port = identity.tcp_port;
  // F4: HELLO 的 CT_EMULE_UDPPORTS 与 OP_EMULEINFO 的 ET_UDPPORT 通告同一个真实端口 —— 只解析
  // HELLO 的对端此前完全不知道我们的 reask 端口。
  mine.udp_port = identity.announce_udp_port;
  mine.supports_obfuscation = policy != peer::ObfuscationPolicy::disabled;
  mine.requests_obfuscation = policy != peer::ObfuscationPolicy::disabled;
  mine.requires_obfuscation = policy == peer::ObfuscationPolicy::required;
  return mine;
}

// 我方"作为下载方连出去"时在 mule-info 握手中通告的信息。announce_udp_port 是本次下载共享
// reask UdpSocket 的真实本地端口(run() 在 fetch 前创建并取端口): 排队保活 REASKFILEPING 从
// 该 socket 发出, 对端按 (来源IP, 我方通告的 udp_port) 反查其上传队列里的排队记录——通告 0
// (旧行为)会让对端查无此人而回 QUEUEFULL, 我方误以为队列满而弃源重排, 队列名次每轮清零。
// 单源旧 API(Download::run)无 reask socket, 传 0 维持既有行为。
peer::MuleInfo default_mule_info(std::uint16_t announce_udp_port = 0) {
  peer::MuleInfo info;
  info.udp_port = announce_udp_port;
  // F4: 能力通告必须与实际实现一致, 且 HELLO 的 misc_options1 与这里必须说同一件事
  //(修复前 HELLO 说 udp=0/ext=0, 这里说 udp=2/ext=0, 自相矛盾)。
  // - udp_version=4: 对端用**我们通告的**版本决定 REASKACK 的格式(aMule ClientUDPSocket.cpp
  //   OP_REASKFILEPING 分支全部取 sender->GetUDPVersion()), 我们现在按 v4 解析(前置 part 状态,
  //   见 peer_reask.cpp/decode_reask_ack), 故如实通告 4。我们发出的 REASKFILEPING 仍是裸 16 字节
  //   hash —— 在 v4 分支里对端会调 ProcessExtendedInfo, 而它在 extended_requests==0 时原样早退,
  //   不读也不抛(且 SetLastUpRequest() 在此之前已执行, 排队位置照常刷新)。
  // - extended_requests_version 必须保持 0: 详见 c2c_messages.cpp misc_options1 的长注释 ——
  //   通告 >0 会让 aMule 对我们裸 16 字节的 OP_SETREQFILEID 抛 CInvalidPacket 并断开连接。
  info.udp_version = 4;
  info.extended_requests_version = 0;
  return info;
}

// 对端是否具备接受 SX2 源交换请求的能力。对照 aMule CUpDownClient::IsSourceRequestAllowed 的
// 能力前置条件(src/DownloadClient.cpp:191)是
//   ExtProtocolAvailable() && (SupportsSourceExchange2() || GetSourceExchange1Version() > 1)
// 但那个"或"的后半截在 aMule 里是有下文的: 它随后按 SupportsSourceExchange2() 二选一, 只对
// 支持 SX2 的对端发 OP_REQUESTSOURCES2, 对只有 SX1 的老对端改发 OP_REQUESTSOURCES(0x81)
// (DownloadClient.cpp:249-262)。本引擎只实现了 SX2 一侧, 因此这里必须收窄成"只认 SX2 位"——
// 若照抄那个"或", 一个只通告 SX1 的老客户端会收到它根本不认识的 SX2 请求, 我们则白白等满
// 一整个 kSourceExchangeTimeout 才放弃, 纯粹是给每个这类对端的握手凭空加一段延迟。
//
// 判定只看 HELLO 里的 misc-options 位域, 刻意不看 MuleInfo::source_exchange_version ——
// handshake_with_mule_info 在对端不支持 eMule 扩展(纯 eDonkey 客户端, EMULEINFO 交换超时)时
// 会退化返回默认构造的 MuleInfo, 而 MuleInfo 的该字段默认值恰是 3, 用它判定会把纯 eDonkey
// 对端误判成支持源交换。HelloInfo::supports_source_exchange2 默认 false, 只有对端真的发来
// CT_EMULE_MISCOPTIONS2 标签且置了第 10 位才会为真, 才是可信信号; 该标签本身只出现在 eMule
// 扩展 HELLO 里, 于是也一并覆盖了 ExtProtocolAvailable() 那一项。
bool peer_supports_source_exchange(const peer::HelloInfo& hello) noexcept {
  return hello.supports_source_exchange2;
}

std::size_t data_part_count(std::uint64_t size) noexcept {
  return static_cast<std::size_t>((size + PART_SIZE - 1) / PART_SIZE);
}

std::vector<bool> normalize_file_status_parts(std::vector<bool> parts, std::uint64_t size) {
  // aMule 对完整共享文件发 FILESTATUS count=0 (无 part 位图): ClientTCPSocket.cpp OP_SETREQFILEID
  // 处理 `if(reqfile->IsPartFile()) WritePartStatus else WriteUInt16(0)`。语义 = 对端拥有整文件
  // (所有 part 可用), 不是 "0 part"。非空位图 (PartFile 不完整源) 按实际 have-part 过滤。
  if(parts.empty()) parts.assign(data_part_count(size), true);
  return parts;
}

// 审计 C5: 校验收到的 hashset 是否与文件 hash 密码学一致 —— eD2k 协议定义多 part 文件的
// file_hash = MD4(按序拼接的所有 part hash 字节)。首个应答源(或任一源)的 hashset 会被直接
// 采纳为后续块级 MD4 校验的基准(见下方 fetch_hashset_phase/fetch_hashset/setup_source_phase);
// 若不校验这层关系, 恶意源可以伪造一组"自洽"的假 part hash —— 攻击者就着自己伪造的数据计算出
// 真实 MD4 当作这些假 hash, 使得后续逐块 MD4 校验对着伪造数据也能通过, 块级校验形同虚设。只要
// MD4 具备抗第二原像性(攻击者找不出一组假 part hash, 使其拼接后的 MD4 恰好等于真实
// file_hash), 这层校验就能挡下该伪造, 拒绝采纳并把该源当作坏源处理。
// 仅在 size>=PART_SIZE 时的有 hashset 分支调用(见各调用点的 if(size>=PART_SIZE) 守卫); 真正的
// 单 part 文件(size<PART_SIZE)完全不请求 hashset(part_hashes 为空, 由 PartFile 构造器自合成
// {file_hash}), 不受影响。
// P0-2 注意: size 恰为 PART_SIZE 整数倍时对端给的 hashset 比数据 part 数多一个(Red 变体的空尾
// part MD4(""), aMule ED2KPartHashCount = size/PARTSIZE+1), 而 file_hash 正是这 n+1 个 hash 拼接
// 后的 MD4 —— 本函数对这种 hashset 天然成立, 无需特判; 反倒是**少**了空尾 hash 的伪 hashset 会
// 在这里被正确拒绝。
bool hashset_matches_file_hash(const FileHash& file_hash, const std::vector<PartHash>& part_hashes) {
  std::vector<std::byte> concat;
  concat.reserve(part_hashes.size() * 16);
  for(const auto& p : part_hashes) for(auto b : p.bytes()) concat.push_back(b);
  return FileHash::from_bytes(crypto::md4(concat)) == file_hash;
}

struct FileSetup {
  std::vector<PartHash> part_hashes;
  std::vector<bool> peer_parts;
  std::uint16_t source_udp_port = 0;   // 源通告的 UDP 端口 (ET_UDPPORT); 0=未通告/纯 eDonkey
};

boost::asio::awaitable<tl::expected<FileSetup,std::error_code>>
fetch_hashset_phase(peer::C2CConnection& conn,
                    const FileHash& hash,
                    std::uint64_t size,
                    std::chrono::milliseconds timeout) {
  auto fs = co_await conn.request_file(hash, timeout);
  if(!fs) co_return tl::unexpected(fs.error());
  // 单 part 文件(size < PART_SIZE)跳过 hashset (aMule 不应答); 传空 part_hashes, PartFile 自合成
  // {file_hash}。判据是 >= 而非 > : 见下方 fetch_hashset 里同款守卫处的 P0-2 长注释。
  std::vector<PartHash> part_hashes;
  if(size >= PART_SIZE){
    auto hs = co_await conn.request_hashset(hash, timeout);
    if(!hs) co_return tl::unexpected(hs.error());
    // 审计 C5: 拒绝拼接 MD4 与 file_hash 不符的伪造 hashset, 不采纳, 按坏源处理。
    if(!hashset_matches_file_hash(hash, *hs)) co_return tl::unexpected(make_error_code(errc::hash_mismatch));
    part_hashes = std::move(*hs);
  }
  co_return FileSetup{std::move(part_hashes), normalize_file_status_parts(std::move(fs->parts), size)};
}

// P0 架构决策#3: 返回 UploadOutcome(而非过去丢弃结果的 void)——Accepted/Queued{rank} 均是
// eD2k 协议的正常路径, 由调用方(peer_worker)决定是否需要进入排队等待循环。Download::run()
// (单源, 非 raccoon 路径) 目前仍只检查 !upload 而不消费具体结果, 保留其既有行为不变
// (该单源路径不在本任务范围, 见 task-5 report 的 Concerns)。
boost::asio::awaitable<tl::expected<peer::UploadOutcome,std::error_code>>
start_upload_phase(peer::C2CConnection& conn,
                   const FileHash& hash,
                   std::chrono::milliseconds timeout) {
  // 文件名结果被丢弃, 却不该连"等待"也一并奉陪: 裸传 timeout(生产 300s)时, 一个静默的对端
  // 能让 worker 在这一步干等满 300s, 再在 start_upload 又等 300s —— 文件早已下完也察觉不到
  // (本步无完成检查), 正是"进度 100% 后任务迟迟不结束"的首要来源。可选步给短预算即可。
  (void)co_await conn.request_filename(hash, std::min<std::chrono::milliseconds>(timeout, kOptionalStepTimeout));
  co_return co_await conn.start_upload(hash, timeout);
}

boost::asio::awaitable<tl::expected<void,std::error_code>>
dispatch_blocks_phase(peer::C2CConnection& conn,
                      PartFile& pf,
                      const FileHash& hash,
                      std::uint64_t size,
                      std::vector<bool> peer_parts,
                      std::chrono::milliseconds block_idle_timeout) {
  auto missing = pf.missing_parts_peer_has(peer_parts);
  // 缺失 part 位图: 用于跳过对端没有 / 已完成的 part。
  std::vector<bool> need_part(data_part_count(size), false);
  for(std::uint32_t p : missing) need_part[p] = true;
  // 审计 C4: >4GiB 文件的块偏移超出 32-bit REQUESTPARTS 的表示范围 —— static_cast<uint32_t>
  // 会静默截断高位(offset mod 2^32), 请求/写入落到错误偏移, 造成静默数据损坏而非报错。与
  // MultiSourceDownload::pull_blocks_phase 的 large_file 判定同一阈值/同一 request_blocks_i64
  // 编解码路径(该路径已被 Beyond4GiBBoundaryRoundTrip 验证), 此处复用而非另造一套编码。
  const bool large_file = size > (std::uint64_t(1) << 32);
  std::size_t np = data_part_count(size);

  // 审计 C6: 本路径 (单源 legacy Download::run) 没有 BlockAllocator, 用本地游标 (cur_p, cur_b)
  // 顺序产出下一个待下载块 —— 跳过对端没有/已完成的 part 及已下载块, 绝不跨 part 边界(与
  // aMule 两级树 per-part 叶序一致)。批量凑齐最多 kPipelineDepth 个块后一次性发起单个
  // REQUESTPARTS(而非每块一次往返), 与 pull_blocks_phase 的 BlockAllocator::next_blocks_for_parts
  // 同一流水线思路; 单源顺序消费, 无并发, 不需要共享队列。
  std::size_t cur_p = 0, cur_b = 0;
  auto next_pending = [&]() -> std::optional<std::tuple<std::size_t,std::size_t,std::uint64_t,std::uint64_t>> {
    while(cur_p < np){
      if(cur_p >= need_part.size() || !need_part[cur_p]){ ++cur_p; cur_b = 0; continue; }
      std::uint64_t pstart = static_cast<std::uint64_t>(cur_p) * PART_SIZE;
      std::uint64_t plen = std::min(PART_SIZE, size - pstart);
      std::size_t nb = static_cast<std::size_t>((plen + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE);
      if(cur_b >= nb){ ++cur_p; cur_b = 0; continue; }
      if(pf.is_block_done(cur_p, cur_b)){ ++cur_b; continue; }
      std::uint64_t start = pstart + static_cast<std::uint64_t>(cur_b) * AICH_BLOCK_SIZE;
      std::uint64_t end = std::min(start + AICH_BLOCK_SIZE, pstart + plen);
      auto result = std::make_tuple(cur_p, cur_b, start, end);
      ++cur_b;
      return result;
    }
    return std::nullopt;
  };

  // 审计 C7 (被 C6 3-block 流水线暴露): 单次 REQUESTPARTS 的 3 个槽位, 源可能只服务其中一部分
  // 就 OUTOFPARTREQS(如上传槽中途被抢占)——若放任游标越过被拒绝的区间, 它们将永远不被重新
  // 请求(本函数修复前的行为, 见 git 历史)。这里按 (start,end) 精确匹配已服务区间(与
  // pull_blocks_phase 的 requeue 手法同一思路, 不依赖返回顺序与批次顺序一致), 把未匹配到的
  // 区间收进下一轮重试, 有界(kMaxUnservedRetries)以避免对永久拒绝的源死循环。
  for(;;){
    std::vector<std::tuple<std::size_t,std::size_t,std::uint64_t,std::uint64_t>> batch;
    batch.reserve(kPipelineDepth);
    while(batch.size() < kPipelineDepth){
      auto nb = next_pending();
      if(!nb) break;
      batch.push_back(*nb);
    }
    if(batch.empty()) break;   // 该 part 位图内全部块均已下载完成

    for(std::size_t attempt = 0;;){
      std::array<std::uint64_t,3> starts64{0,0,0}, ends64{0,0,0};
      for(std::size_t i=0;i<batch.size();++i){
        starts64[i] = std::get<2>(batch[i]);
        ends64[i] = std::get<3>(batch[i]);
      }

      tl::expected<std::vector<peer::Block>,std::error_code> result;
      if(large_file){
        result = co_await conn.request_blocks_i64(hash, starts64, ends64, block_idle_timeout);
      } else {
        std::array<std::uint32_t,3> starts32{0,0,0}, ends32{0,0,0};
        for(std::size_t i=0;i<3;++i){
          starts32[i] = static_cast<std::uint32_t>(starts64[i]);
          ends32[i] = static_cast<std::uint32_t>(ends64[i]);
        }
        result = co_await conn.request_blocks(hash, starts32, ends32, block_idle_timeout);
      }

      if(!result){
        // accumulate_blocks 把"本轮批次内一个区间都没服务"(如立即 OUTOFPARTREQS)映射为
        // errc::no_needed_parts(F2 之前是 io_error) —— 这是"这轮被拒绝, 可重试"的唯一信号;
        // 其它错误码(超时/连接断开/解码失败等)是真正的硬错误, 原样向上传播, 不重试
        // (与本函数修复前行为一致)。
        if(result.error() != make_error_code(errc::no_needed_parts))
          co_return tl::unexpected(result.error());
        if(++attempt > kMaxUnservedRetries) break;   // 放弃本批, 交由 pf.complete() 兜底判定未完成
        continue;                                    // 整批本轮无一服务, 原样重新请求
      }

      // 已匹配到的区间立即写盘; 未匹配到的(源本轮未服务)收进 unserved 准备重试。
      std::vector<std::tuple<std::size_t,std::size_t,std::uint64_t,std::uint64_t>> unserved;
      for(auto& pb : batch){
        auto it = std::find_if(result->begin(), result->end(), [&](const peer::Block& b){
          return b.start == std::get<2>(pb) && b.end == std::get<3>(pb);
        });
        if(it == result->end()){ unserved.push_back(pb); continue; }
        auto w = pf.write_block(it->start, it->end, it->data);
        if(!w) co_return tl::unexpected(w.error());
      }
      if(unserved.empty()) break;                    // 本批全部服务完毕
      if(++attempt > kMaxUnservedRetries) break;      // 放弃剩余未服务区间, 同上交给 pf.complete() 兜底
      batch = std::move(unserved);                    // 仅重新请求未被服务的区间
    }
  }
  co_return tl::expected<void,std::error_code>{};
}
} // namespace

KadSourceKind kad_source_kind(const kad::KadSearchEntry& entry) {
  // 必须用 source_type_checked: source_type() 对"缺标签/值越界"也返回 0, 而 0 现在是合法的
  // 普通源类型 —— 不区分就会把任何畸形条目当成可拨号的源(见 kad/messages.hpp 该函数注释)。
  const auto type_opt = kad::source_type_checked(entry);
  if (!type_opt) return KadSourceKind::unusable;
  const auto type = *type_opt;
  // 3/5 = buddy callback, 6 = direct callback(eMule TAG_SOURCETYPE 的取值语义, 见 download.hpp
  // 里 KadSourceKind 的六种 type 对照表)。
  // 我方目前既没实现 buddy 中转也没实现 direct Kad 回调, 且作为 LowID 下载方本来也消费不了
  // 它们 —— 但仍要如实分类出来, 以便计入"已知源数"统计, 并为将来接上 callback 留好位置。
  if (type == 3 || type == 5 || type == 6) return KadSourceKind::callback_only;
  // 0/1/4 = 直连语义。type 0 此前被一并丢弃, 是 Kad 腿源数偏少的直接原因之一。
  if (type != 0 && type != 1 && type != 4) return KadSourceKind::unusable;
  const auto ip = kad::source_ip(entry);
  const auto tcp_port = kad::source_tcp_port(entry);
  if (!ip || ip->host() == 0 || tcp_port == 0) return KadSourceKind::unusable;
  return KadSourceKind::connectable;
}

std::optional<peer::PeerIdentity>
peer_identity_from_kad_source(const kad::KadSearchEntry& entry) {
  auto endpoint = endpoint_from_kad_source(entry);
  if (!endpoint) return std::nullopt;
  return peer::PeerIdentity{*endpoint, UserHash::from_bytes(entry.answer_id.bytes())};
}

Download::Download(boost::asio::any_io_executor ex, const std::filesystem::path& out,
                   const FileHash& hash, std::uint64_t size, const ed2k::server::SourceEndpoint& source)
  : Download(ex, out, hash, size, peer::PeerIdentity{source, std::nullopt},
             peer::ObfuscationPolicy::disabled) {}

Download::Download(boost::asio::any_io_executor ex, const std::filesystem::path& out,
                   const FileHash& hash, std::uint64_t size, peer::PeerIdentity source,
                   peer::ObfuscationPolicy policy, std::optional<UserHash> local_user_hash)
  : conn_(ex), out_(out), hash_(hash), size_(size), source_(std::move(source)),
    obfuscation_policy_(policy), local_user_hash_(std::move(local_user_hash)) {}

void Download::set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level) {
  ip_filter_ = std::move(filter);
  ip_filter_level_ = level;
  conn_.set_ip_filter(ip_filter_, ip_filter_level_);
}

boost::asio::awaitable<tl::expected<void,std::error_code>>
Download::run(std::chrono::milliseconds timeout){
  conn_.set_ip_filter(ip_filter_, ip_filter_level_);
  auto cr = co_await conn_.connect(source_, obfuscation_policy_, timeout);
  if(!cr) co_return tl::unexpected(cr.error());
  auto hr = co_await conn_.handshake_with_mule_info(default_hello(obfuscation_policy_, local_user_hash_),
                                                    default_mule_info(), timeout);
  if(!hr) co_return tl::unexpected(hr.error());
  source_udp_port_ = hr->mule_info.udp_port;
  auto setup = co_await fetch_hashset_phase(conn_, hash_, size_, timeout);
  if(!setup) co_return tl::unexpected(setup.error());
  setup->source_udp_port = source_udp_port_;
  PartFile pf(out_, size_, hash_, std::move(setup->part_hashes));
  // audit A(与 MultiSourceDownload::run 同款的开工前判定): 输出打不开就一个字节都不下, 直接以
  // disk_error 收场 —— 绝不让"每次写盘都是静默 no-op 却照样记账"的假下载跑起来。
  if(!pf.open_for_write()) co_return tl::unexpected(make_error_code(errc::disk_error));
  auto upload = co_await start_upload_phase(conn_, hash_, timeout);
  if(!upload) co_return tl::unexpected(upload.error());
  // F1: 块传输用"空闲超时"而非"整批总时长"(见 peer::kBlockStreamIdleTimeout)。与调用方预算取 min,
  // 使传入短 timeout 的调用方/测试不会被 100s 常量拉长。
  auto dispatched = co_await dispatch_blocks_phase(conn_, pf, hash_, size_,
                                                   std::move(setup->peer_parts),
                                                   std::min<std::chrono::milliseconds>(timeout, peer::kBlockStreamIdleTimeout));
  if(!dispatched) co_return tl::unexpected(dispatched.error());
  // 关键安全网(C6/C7 后): dispatch_blocks_phase 采用 3 块流水线批处理, 若源中途只服务了部分块
  // (如 1-of-3 后 OUTOFPARTREQS)会在本次 run 内按 (start,end) 精确重试未服务的区间(有界,
  // kMaxUnservedRetries)——但源若在有界次数内持续拒绝同一区间, dispatch 仍会放弃该区间、正常
  // 返回(不当作硬错误), 该区间的字节永远不会写入。本 pf.complete() 门是"不误报成功"的最后一道
  // 保证: 只要有 part 的 MD4 未通过/字节缺失就以 io_error 返回。重构 Download::run() 时切勿删除
  // 此门(否则有界放弃后的残留缺口会退化为静默假成功)。多源 pull_blocks_phase 自身会重排队给其它
  // worker/源, 不依赖此门。
  if(!pf.complete()) co_return tl::unexpected(make_error_code(errc::io_error));
  pf.discard_met();   // 完成后清理续传记账(同 MultiSourceDownload::run 收尾)
  co_return tl::expected<void,std::error_code>{};
}

struct MultiSourceDownload::Impl {
  Impl(boost::asio::any_io_executor net_ex,
       boost::asio::any_io_executor disk_ex_arg,
       std::filesystem::path out_arg, FileHash hash_arg, std::uint64_t size_arg,
       std::optional<AICHHash> aich_arg,
       std::vector<peer::PeerIdentity> sources_arg,
       std::optional<std::reference_wrapper<server::ServerConnection>> server_conn_arg,
       std::optional<std::reference_wrapper<peer::InboundListener>> listener_arg,
       std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network_arg,
       std::vector<kad::Contact> kad_peers_arg,
       std::shared_ptr<const infra::IPFilter> ip_filter_arg,
       std::uint8_t ip_filter_level_arg,
       peer::ObfuscationPolicy obfuscation_policy_arg,
       std::optional<UserHash> local_user_hash_arg,
       ProgressFn on_progress_arg,
       std::shared_ptr<const bool> stop_arg)
    : ex(net_ex), disk_ex(std::move(disk_ex_arg)), out(std::move(out_arg)), hash(hash_arg), size(size_arg),
      aich(std::move(aich_arg)), sources(std::move(sources_arg)),
      server_conn(std::move(server_conn_arg)), listener(std::move(listener_arg)),
      kad_network(std::move(kad_network_arg)), kad_peers(std::move(kad_peers_arg)),
      ip_filter(std::move(ip_filter_arg)),
      ip_filter_level(ip_filter_level_arg), obfuscation_policy(obfuscation_policy_arg),
      local_user_hash(std::move(local_user_hash_arg)), on_progress(std::move(on_progress_arg)),
      stop(std::move(stop_arg)) {}

  boost::asio::any_io_executor ex;
  boost::asio::any_io_executor disk_ex;   // 默认 = ex (同步等效), Builder.disk_executor 注入 disk 池
  std::filesystem::path out;
  FileHash hash;
  std::uint64_t size;
  std::optional<AICHHash> aich;
  std::vector<peer::PeerIdentity> sources;
  std::optional<std::reference_wrapper<server::ServerConnection>> server_conn;
  std::optional<std::reference_wrapper<peer::InboundListener>> listener;
  std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network;
  // B4: kad_network 若为 ephemeral 实例(自己的路由表为空), run() 不能再从它自己的路由表取
  // peers——必须由调用方(如 Session::run_task)从主路由表快照后显式传入。与 kad_network 是
  // "有没有 Kad 网络对象可用"和"该向谁发 find_sources 请求"两个独立维度。
  std::vector<kad::Contact> kad_peers;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  peer::ObfuscationPolicy obfuscation_policy = peer::ObfuscationPolicy::disabled;
  std::optional<UserHash> local_user_hash;
  ProgressFn on_progress;
  std::shared_ptr<const bool> stop;
  DownloaderIdentity identity;   // set_downloader_identity 注入; 默认值 = 旧行为(client_id=0)
  // 源统计回调(见 download.hpp StatsFn 注释)。与 kad_peers_provider 同为 Builder::build() 的后置
  // 注入, 不再膨胀上面的多参构造链; 为空 = 不上报。
  StatsFn on_stats;
  // P1(.part 参与分享): 可服务 part 集合的变化通知(见 download.hpp PartialShareFn 注释)。
  // 同为 Builder::build() 的后置注入; 为空 = 不通知。
  PartialShareFn on_partial_share;
  // Kad 周期补源(冷启动修复): source_reask_supervisor 每轮取主路由表最新快照用, 见 download.hpp
  // KadPeersProvider 注释。由 Builder::build() 后置注入(与 identity 的后置注入同一模式, 不再
  // 膨胀上面的多参构造链); 为空 = 无周期 Kad 补源(引入前行为)。
  KadPeersProvider kad_peers_provider;
  // F1: 周期性全局 UDP 取源(GLOBGETSOURCES2)的服务器列表提供者, 见 download.hpp
  // UdpSourceServersProvider 注释。同为 Builder::build() 的后置注入; 为空 = 不做周期 UDP 取源。
  UdpSourceServersProvider udp_source_servers_provider;
  // F6: 同时连接/传输的对端数上限, 见 download.hpp kDefaultMaxPeerConnections。
  std::size_t max_peer_connections = kDefaultMaxPeerConnections;
  // 反封禁记账(见 file_request_ledger.hpp)。为空 = 调用方没有跨下载共用的账本, run() 自建一份
  // run 级的(CLI/单测路径); 非空 = 与调用方的其它下载共用同一份(Session 路径)。
  std::shared_ptr<FileRequestLedger> file_request_ledger;
  // 诊断事件落点(见 ed2k/util/diag.hpp)。Builder::build() 后置注入; 默认构造 = 关闭, 埋点零开销。
  DiagSink diag;
  // 测速计数器(见 download.hpp Builder::wire_meter 注释)。Builder::build() 后置注入; 为空 = 不计数。
  std::shared_ptr<std::uint64_t> wire_meter;
  // 对端信用记账(见 download.hpp Builder::client_credits 注释)。Builder::build() 后置注入;
  // 为空 = 不记账。生命周期由调用方保证覆盖 run()(与 server_conn/listener 同一契约)。
  share::ClientCredits* credits = nullptr;
};

MultiSourceDownload::MultiSourceDownload(boost::asio::any_io_executor ex,
                                          const std::filesystem::path& out,
                                          const FileHash& hash, std::uint64_t size,
                                          const std::optional<AICHHash>& aich,
                                          std::vector<server::SourceEndpoint> sources,
                                          server::ServerConnection* server_conn,
                                          peer::InboundListener* listener)
  : impl_(std::make_unique<Impl>(
      ex, ex, out, hash, size, aich, [&] {
        std::vector<peer::PeerIdentity> peers;
        peers.reserve(sources.size());
        for (auto& endpoint : sources) peers.push_back(peer::PeerIdentity{endpoint, std::nullopt});
        return peers;
      }(),
      server_conn ? std::optional<std::reference_wrapper<server::ServerConnection>>(std::ref(*server_conn)) : std::nullopt,
      listener ? std::optional<std::reference_wrapper<peer::InboundListener>>(std::ref(*listener)) : std::nullopt,
      std::nullopt, std::vector<kad::Contact>{}, nullptr, 127, peer::ObfuscationPolicy::disabled,
      std::nullopt, nullptr, nullptr)) {}

MultiSourceDownload::MultiSourceDownload(boost::asio::any_io_executor net_ex,
                                         boost::asio::any_io_executor disk_ex,
                                         std::filesystem::path out, FileHash hash, std::uint64_t size,
                                         std::optional<AICHHash> aich,
                                         std::vector<peer::PeerIdentity> sources,
                                         std::optional<std::reference_wrapper<server::ServerConnection>> server_conn,
                                         std::optional<std::reference_wrapper<peer::InboundListener>> listener,
                                         std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network,
                                         std::vector<kad::Contact> kad_peers,
                                         std::shared_ptr<const infra::IPFilter> ip_filter,
                                         std::uint8_t ip_filter_level,
                                         peer::ObfuscationPolicy obfuscation_policy,
                                         std::optional<UserHash> local_user_hash,
                                         ProgressFn on_progress,
                                         std::shared_ptr<const bool> stop)
  : impl_(std::make_unique<Impl>(net_ex, std::move(disk_ex), std::move(out), hash, size,
                                 std::move(aich), std::move(sources), std::move(server_conn),
                                 std::move(listener), std::move(kad_network), std::move(kad_peers),
                                 std::move(ip_filter), ip_filter_level, obfuscation_policy,
                                 std::move(local_user_hash),
                                 std::move(on_progress), std::move(stop))) {}

MultiSourceDownload::~MultiSourceDownload() = default;
MultiSourceDownload::MultiSourceDownload(MultiSourceDownload&&) noexcept = default;
MultiSourceDownload& MultiSourceDownload::operator=(MultiSourceDownload&&) noexcept = default;

void MultiSourceDownload::set_disk_executor(boost::asio::any_io_executor ex) {
  impl_->disk_ex = std::move(ex);
}

void MultiSourceDownload::set_downloader_identity(DownloaderIdentity identity) {
  impl_->identity = identity;
}

MultiSourceDownload MultiSourceDownload::Builder::build() {
  MultiSourceDownload d(net_ex_, disk_ex_, std::move(out_), hash_, size_,
                        std::move(aich_), std::move(sources_),
                        std::move(server_), std::move(listener_),
                        std::move(kad_network_), std::move(kad_peers_),
                        std::move(ip_filter_), ip_filter_level_,
                        obfuscation_policy_, std::move(local_user_hash_),
                        std::move(on_progress_), std::move(stop_));
  // 后置注入(与 set_downloader_identity 同模式): 不再逐层膨胀私有构造/Impl 构造的参数列表。
  // build() 定义于本文件, Impl 定义可见; Builder 是嵌套类, 可访问 impl_。run() 之前值已就位。
  d.impl_->kad_peers_provider = std::move(kad_peers_provider_);
  d.impl_->udp_source_servers_provider = std::move(udp_source_servers_provider_);
  d.impl_->max_peer_connections = max_peer_connections_;
  d.impl_->on_stats = std::move(on_stats_);
  d.impl_->on_partial_share = std::move(on_partial_share_);
  d.impl_->file_request_ledger = std::move(file_request_ledger_);
  d.impl_->diag = std::move(diag_);
  d.impl_->wire_meter = std::move(wire_meter_);
  d.impl_->credits = credits_;
  return d;
}

// === raccoon 多源并发 (P4c-3) ===
// 设计 spec §3: 单 io_context/单网络线程 + co_spawn 多 worker + 共享无锁状态。
// 块分发 = 同步 next_block_for_parts(has_part) (非阻塞 pop, 按对端 part 位图过滤);
// 完成信号 = asio::experimental::channel (awaitable, 不阻塞线程)。禁用 condition_variable
// (会阻塞唯一网络线程 → 死锁)。PartFile/BlockAllocator/SharedState 仅网络线程访问 → 无 mutex。
//
// fetch_hashset: setup 阶段顺序从首个可用源拿 hashset (鸡生蛋: 共享 PartFile/BlockAllocator
// 构造依赖 part_hashes)。其连接复用给该源 worker (设计 spec §1.4: 连接复用, 免重连)。
struct FetchResult {
  std::vector<PartHash> part_hashes;
  std::vector<bool> fs_parts;                     // 对端 part 可用位图 (FILESTATUS)
  std::optional<ed2k::peer::C2CConnection> conn;  // setup 连接, 复用给该源 worker
  std::uint16_t source_udp_port = 0;              // 源通告的 UDP 端口; 0=未通告/纯 eDonkey
  bool peer_supports_sx2 = false;                 // 源是否通告支持 SX2 源交换(见 peer_supports_source_exchange)
  // C4: 源是否通告支持 AICH(HELLO misc-options1 的 aich 版本位)。不支持就别发 AICHFILEHASHREQ,
  // 见 negotiate_aich_phase。
  bool peer_supports_aich = false;
  // 对端在握手里给出的 user hash: credits 分账的键(见 pull_blocks_phase 里的 add_downloaded)。
  // 纯 eDonkey 对端/握手降级时可能没有 -> 该源不分账。
  std::optional<UserHash> peer_user_hash;
};

// P3: LowID 回调的等待腿 —— accept_peer 与"服务器说这个 client_id 的回调失败了"竞速。
//
// 症状(修复前): 我方发出 OP_CALLBACKREQUEST 之后无条件 co_await accept_peer(timeout, ...),
// 唯一的退出手段是等满超时(setup 路径 kSetupPerSourceTimeout=15s, worker 路径 peer_op_timeout
// 生产 30s / GDownload 侧 300s)。而服务器在那个 LowID 客户端已离线/不可达时**立刻**回一帧
// OP_CALLBACK_FAIL(0x36, 载荷 = 我们请求的 client_id, 见 server/connection.cpp kOpCallbackFail),
// 明确告诉我们"别等了"。这一帧此前被解码、被 dispatch, 然后掉在地上没有任何消费者 —— 源表里
// 陈旧 LowID 源一多(服务器索引里这类源占比很高), worker 轮转就被成倍拖慢: 每个死 LowID 源白
// 占一整个超时, 期间它既不让位也拿不到任何数据。
// 正确处理: 收到 OP_CALLBACK_FAIL 就把该 client_id 对应的回调等待当场结束(从待回调集合移除),
// 该源立刻让位, 而不是一路耗到超时。
//
// 【为什么用 channel 而不是标志位 + 轮询】事件在 dispatch_push 里同步派发(网络线程), 而我们
// 要的正是"当场放弃"; 轮询意味着白等一个切片, 且要多一个协程。channel 容量 1 + try_send:
// 事件在我们订阅之前/之后重复到达都只唤醒一次, 且绝不阻塞派发线程。
//
// 【错误码取 connect_failed】它在 is_transient() 里是瞬时的(见该函数注释): 服务器说的是"此刻
// 联系不上他", 不是"他没有这个文件"。源因此留在源表里、进死源冷却后仍可复活, 与 aMule 把连不
// 上的源放进 CDeadSourceList 而非当场除名一致。
//
// 【订阅生命周期】Subscription 是本协程帧里的局部量, 无论哪条腿胜出、异常还是被上层取消, 帧
// 销毁即退订; sink 只捕获值(client_id + channel 的 shared_ptr), 不持有本帧的任何引用。
static boost::asio::awaitable<tl::expected<ed2k::peer::C2CConnection,std::error_code>>
await_lowid_callback(ed2k::peer::InboundListener& listener,
                     ed2k::server::ServerConnection& server_conn,
                     std::uint32_t client_id,
                     std::chrono::milliseconds timeout){
  using namespace boost::asio::experimental::awaitable_operators;
  auto ex = co_await boost::asio::this_coro::executor;
  auto failed = std::make_shared<boost::asio::experimental::channel<void(boost::system::error_code)>>(ex, 1);
  auto sub = server_conn.on_event([client_id, failed](const server::ServerEvent& ev){
    auto* cf = std::get_if<server::CallbackFailedEvent>(&ev);
    if(cf == nullptr || cf->client_id != client_id) return;
    failed->try_send(boost::system::error_code{});
  });
  auto wait_failed = [failed]() -> boost::asio::awaitable<void>{
    co_await failed->async_receive(boost::asio::as_tuple(boost::asio::use_awaitable));
  };
  // P1 统一分诊: 按 client_id 精确路由 —— 我方 CALLBACKREQUEST 用的就是这个 id, 对端回连的
  // HELLO 会如实携带它, 分诊器据此把连接派给本等待者(多个并发 LowID 源各等各的)。
  auto raced = co_await (listener.accept_peer(timeout, client_id, std::nullopt) || wait_failed());
  if(raced.index() == 1) co_return tl::unexpected(make_error_code(errc::connect_failed));
  co_return std::get<0>(std::move(raced));
}

static boost::asio::awaitable<tl::expected<FetchResult,std::error_code>>
fetch_hashset(boost::asio::any_io_executor ex,
              const ed2k::peer::PeerIdentity& source, const FileHash& hash,
              std::uint64_t size,
              std::chrono::milliseconds timeout,
              std::optional<std::reference_wrapper<ed2k::server::ServerConnection>> server_conn,
              std::optional<std::reference_wrapper<ed2k::peer::InboundListener>> listener,
              std::shared_ptr<const infra::IPFilter> ip_filter,
              std::uint8_t ip_filter_level,
              ed2k::peer::ObfuscationPolicy obfuscation_policy,
              std::optional<UserHash> local_user_hash,
              const DownloaderIdentity& identity = {}){
  bool accepted = false;   // LowID 回调路径下我方是 TCP acceptor, 握手角色随之翻转
  std::optional<ed2k::peer::C2CConnection> conn_opt;
  if(source.endpoint.low_id()){
    if(!server_conn || !listener) co_return tl::unexpected(make_error_code(errc::connect_failed));
    auto cb = co_await server_conn->get().callback_request(source.endpoint.id, timeout);
    if(!cb) co_return tl::unexpected(cb.error());
    // P3: 等待与 OP_CALLBACK_FAIL 竞速(见 await_lowid_callback)。混淆判定/IP 过滤已由分诊器按
    // listener 级 TriageConfig 统一处理, 不再逐调用传参; 返回的连接已就绪, HELLO 在预读缓存里
    // 等下方 handshake_acceptor_with_mule_info 照常消费。
    auto acc = co_await await_lowid_callback(listener->get(), server_conn->get(),
                                             source.endpoint.id, timeout);
    if(!acc) co_return tl::unexpected(acc.error());
    conn_opt.emplace(std::move(*acc));
    accepted = true;
  } else {
    ed2k::peer::C2CConnection c(ex);
    c.set_ip_filter(ip_filter, ip_filter_level);
    auto cr = co_await c.connect(source, obfuscation_policy, timeout);
    if(!cr) co_return tl::unexpected(cr.error());
    conn_opt.emplace(std::move(c));
    accepted = false;
  }
  tl::expected<ed2k::peer::C2CHandshakeResult,std::error_code> hr;
  if(accepted) hr = co_await conn_opt->handshake_acceptor_with_mule_info(
      default_hello(obfuscation_policy, local_user_hash, identity),
      default_mule_info(identity.announce_udp_port), timeout);
  else         hr = co_await conn_opt->handshake_with_mule_info(
      default_hello(obfuscation_policy, local_user_hash, identity),
      default_mule_info(identity.announce_udp_port), timeout);
  if(!hr) co_return tl::unexpected(hr.error());
  auto fs = co_await conn_opt->request_file(hash, timeout);
  if(!fs) co_return tl::unexpected(fs.error());
  // P0-2: 判据是 **size >= PART_SIZE**, 不是 >。
  // 有没有 hashset 由 eMule 的 ED2KPartHashCount 决定: ED2KPartCount = size/PARTSIZE + 1, 该值 > 1
  // 时 hash 数 = ED2KPartCount, 否则为 0 —— 即 size >= PARTSIZE 一律有 hashset(恰为 PARTSIZE 时
  // 是 2 个: part0 的 MD4 加上 Red 变体的空尾 MD4(""))。
  // 此前写成 `> PART_SIZE`: 恰为整数倍的文件被当成单 part 文件跳过 hashset, PartFile 于是自合成
  // {file_hash} 当 part 0 的期望值, 而 file_hash = MD4(MD4(part0)||MD4("")) ≠ MD4(part0) ——
  // part 0 永远校验不过, block_corrupt -> reset_part -> 整 part 重下, 每轮烧 9.28MB 的无限循环。
  // 真正的单 part 文件(size < PARTSIZE)仍跳过: aMule GetHashCount()==0 时 SendHashsetPacket 直接
  // return, 问了也不会有应答(UploadClient.cpp SendHashsetPacket 守卫)。
  std::vector<PartHash> part_hashes;
  if(size >= PART_SIZE){
    auto hs = co_await conn_opt->request_hashset(hash, timeout);
    if(!hs) co_return tl::unexpected(hs.error());
    // 审计 C5: 拒绝拼接 MD4 与 file_hash 不符的伪造 hashset, 不采纳, 按坏源处理(setup 循环会
    // 顺次尝试下一源, 见 run() 里 fetch_hashset 的调用循环)。
    if(!hashset_matches_file_hash(hash, *hs)) co_return tl::unexpected(make_error_code(errc::hash_mismatch));
    part_hashes = std::move(*hs);
  }
  FetchResult r;
  r.part_hashes = std::move(part_hashes);
  r.fs_parts = std::move(fs->parts);
  r.conn = std::move(conn_opt);
  r.source_udp_port = hr->mule_info.udp_port;
  r.peer_supports_sx2 = peer_supports_source_exchange(hr->hello);
  r.peer_supports_aich = hr->hello.supports_aich;
  r.peer_user_hash = hr->hello.user_hash;
  co_return r;
}

// === setup 阶段的并发竞速(本次修复的主体, 缺陷与实测数据见 run() 里的长注释) ===
// 一次探测 = 对一个源跑一遍 fetch_hashset。所有探测把结果写进同一个 SetupRace, 由 run() 轮询。
// 只用下标寻址、绝不跨 co_await 持有元素引用 —— 探测协程与轮询方同在网络线程, 但彼此的挂起点
// 交错, 引用式访问在 vector 扩容后就会悬垂(SetupRace::probes 因此还额外 reserve 到源数上限)。
struct SetupProbe {
  std::size_t source_index = 0;   // 在 run() 的 self.sources 里的下标(该表只增不重排)
  bool settled = false;           // 探测协程已写完结果
  bool ok = false;
  FetchResult result;             // ok 时有效; conn 会被移交给该源的 worker 复用
  std::error_code err;            // !ok 时有效
};
struct SetupRace {
  std::vector<SetupProbe> probes;
};

// 启动一个探测协程(detached)。
// **所有捕获必须按值/shared_ptr**: 本协程可能比 run() 活得更久 —— run() 一旦拿到胜出者就立刻
// 继续往下走, 不等其余探测; 极端情况下(setup 整体失败) run() 直接返回而探测还在飞。因此它绝不
// 能持有 run() 帧上的任何东西, 也不能持有调用方拥有的 ServerConnection/InboundListener 引用
// (那两个的生命周期只承诺覆盖 run())。这正是并发探测**只覆盖 HighID 源**的第二个理由: 只有
// LowID 路径才需要那两个引用。第一个理由见 run() 里的注释。
// 与 poll_udp_global_sources 的孤儿子协程同一安全论证(见该函数注释): 孤儿最多再跑一个
// per-probe 超时就自行结束, 结果写进它自己那份 shared_ptr 后被丢弃。
static void launch_setup_probe(std::shared_ptr<SetupRace> race, std::size_t slot,
                               boost::asio::any_io_executor ex,
                               ed2k::peer::PeerIdentity source, FileHash hash, std::uint64_t size,
                               std::chrono::milliseconds timeout,
                               std::shared_ptr<const infra::IPFilter> ip_filter,
                               std::uint8_t ip_filter_level,
                               ed2k::peer::ObfuscationPolicy obfuscation_policy,
                               std::optional<UserHash> local_user_hash,
                               DownloaderIdentity identity,
                               DiagSink diag){
  boost::asio::co_spawn(ex,
    [race, slot, ex, source = std::move(source), hash, size, timeout, ip_filter, ip_filter_level,
     obfuscation_policy, local_user_hash, identity, diag = std::move(diag)]()
        -> boost::asio::awaitable<void>{
      // 埋点(setup 竞速的逐源明细, 问题 2): 每个探测各自计时。竞速窗口宽 20, 一次下载最多几十条,
      // 放 debug —— 它回答的正是"哪些源在竞速、败者各自因为什么失败"。
      const auto t0 = std::chrono::steady_clock::now();
      diag.debug(diag_cat::download, [&]{
        return fmt::format("setup probe start slot={} {}", slot, diag_fmt::endpoint(source.endpoint));
      });
      auto r = co_await fetch_hashset(ex, source, hash, size, timeout,
                                      std::nullopt, std::nullopt, ip_filter, ip_filter_level,
                                      obfuscation_policy, local_user_hash, identity);
      auto& p = race->probes[slot];   // 下标寻址, 且此后到函数结束无挂起点
      if(r){ p.ok = true; p.result = std::move(*r); }
      else { p.err = r.error(); }
      p.settled = true;
      diag.debug(diag_cat::download, [&]{
        return fmt::format("setup probe {} slot={} {} in {}ms{}", r ? "ok" : "fail", slot,
                           diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                           r ? std::string{} : fmt::format(" err={}", diag_fmt::ec(p.err)));
      });
      co_return;
    }, boost::asio::detached);
}

// === 开局 Kad 取源: 一条后台腿, 不再是 setup 竞速的前置闸 ===
//
// 症状(修复前, 真实 eD2k 网络实测):
//   4121ms  download start ... initial_sources=2
//   24124ms opening Kad lookup over 10 peer(s) -> 116 answers ... in 20002ms (sources now 60)
//   24124ms setup race begin
// 整整 20.0 秒里一个源都没拨、一个字节都没落盘, 而 UI 早已显示"正在下载"。20002ms 说明这次查询
// 等满的是写死的 kKadReaskQueryTimeout, 而不是"拿够了就返回"——它是一次串行的迭代式查找, 逐个
// 候选各等一个查询步, 直到 deadline 或候选耗尽(见 KadNetwork::find_sources)。
// 正确的形状: Kad 查源自始至终只是背景中的一条腿, 从不挡在拨号前面 —— 从 t=0 起就按并发上限
// 把"正在连接/正在传输"的名额填满, Kad 的结果随到随并入源表。
//
// 为什么不能简单地"有源就不等 Kad": 上面那次服务器只给了 2 个源, 它们很可能根本不够, 而
// setup 一旦以 connect_failed 收场整个任务就直接失败。所以竞速在**候选耗尽**时仍然必须等这条
// 腿(见 run() 里的循环退出条件), 只是不再把它排在拨号之前。
//
// 结果的去向: find_sources 挪进一个 detached 协程, 结果先"停"在本结构里, 由两个消费者取走 ——
//   1) setup 竞速的轮询循环(SharedState 此刻还不存在): 直接并进 self.sources 与竞速候选队列;
//   2) SharedState 建好之后的 open_kad_merger: 走既有的 merge_new_sources 路径(去重 + spawn worker)。
struct OpenKadLookup {
  bool running = false;                                          // 查询协程仍在飞
  std::shared_ptr<bool> abort = std::make_shared<bool>(false);   // 促其在一个查询步内收敛
  std::vector<ed2k::peer::PeerIdentity> fresh;                   // 待取走的可直连源(已过 ip_filter)
  std::vector<kad::KadID> callback_only;                         // 仅计数, 见 KadSourceKind
  std::size_t answers = 0;                                       // 应答总数(诊断用)
};

// 启动开局 Kad 查询(detached)。
// **生命周期契约(与 launch_setup_probe 最关键的区别)**: 本协程持有调用方拥有的 KadNetwork&
// —— Session::run_task 里那个 ephemeral query_node 的存活只承诺覆盖 dl.run()。因此它**不能**
// 像 setup 探测那样被当成孤儿丢下: run() 的每一个出口都必须先把 abort 置位、再等到 running
// 变 false(setup 阶段的早退由 run() 内联 join, 之后的正常路径由 open_kad_merger 接手)。
// abort 谓词让这段等待收敛到一个 Kad 查询步(500ms), 于是"为了生命周期而 join"不会把 20s 的
// 查询预算变成 run() 的收尾延迟 —— 否则就是拿缺陷 1 去换缺陷 2。
static void launch_open_kad_lookup(std::shared_ptr<OpenKadLookup> lookup,
                                   kad::KadNetwork& kad_network,
                                   boost::asio::any_io_executor ex,
                                   std::vector<kad::Contact> peers,
                                   kad::KadID file_id, std::uint64_t size,
                                   std::chrono::milliseconds timeout,
                                   std::shared_ptr<const infra::IPFilter> ip_filter,
                                   std::uint8_t ip_filter_level,
                                   DiagSink diag){
  lookup->running = true;
  boost::asio::co_spawn(ex,
    [lookup, &kad_network, peers = std::move(peers), file_id, size, timeout, ip_filter,
     ip_filter_level, diag = std::move(diag)]() -> boost::asio::awaitable<void>{
      const auto t0 = std::chrono::steady_clock::now();
      auto abort = lookup->abort;   // 按值持有: 谓词的生命周期必须覆盖整个查询
      auto found = co_await kad_network.find_sources(peers, file_id, size, timeout,
                                                     [abort]{ return *abort; });
      // 埋点(问题 1 的 Kad 一问, 开局那次)。它此刻已不再阻塞下载启动, 但"这条腿到底给回了多少
      // 源、花了多久"仍然是"源数为什么这么少"的第一手证据。
      if(!found){
        diag.debug(diag_cat::kad, [&]{
          return fmt::format("opening Kad lookup over {} peer(s) failed after {}ms: {}",
                             peers.size(), diag_fmt::ms_since(t0), diag_fmt::ec(found.error()));
        });
      } else {
        lookup->answers = found->size();
        for(const auto& entry : *found){
          // F3: callback-only(type 3/5/6)源不进源表(会白连), 但计入已知源数, 见 KadSourceKind。
          if(kad_source_kind(entry) == KadSourceKind::callback_only){
            if(std::find(lookup->callback_only.begin(), lookup->callback_only.end(), entry.answer_id)
               == lookup->callback_only.end())
              lookup->callback_only.push_back(entry.answer_id);
            continue;
          }
          auto identity = peer_identity_from_kad_source(entry);
          if(!identity) continue;
          if(ip_filter && ip_filter->blocked(IPv4::from_wire(identity->endpoint.id), ip_filter_level))
            continue;
          lookup->fresh.push_back(std::move(*identity));   // 与源表的去重留给取走它的一方
        }
        diag.info(diag_cat::kad, [&]{
          return fmt::format("opening Kad lookup over {} peer(s) -> {} answers, {} connectable, "
                             "{} callback-only in {}ms (background leg, setup race unblocked)",
                             peers.size(), lookup->answers, lookup->fresh.size(),
                             lookup->callback_only.size(), diag_fmt::ms_since(t0));
        });
      }
      // 本行之后本协程不再触碰 kad_network: running 归零即是 run() 可以安全返回的信号。
      lookup->running = false;
      co_return;
    }, boost::asio::detached);
}

// === P0 排队等待重构: 排队等待用的常量与共享 UDP reask 基础设施 ===
// 排队存活总上限(架构决策#2 第③层): 独立于 per-op 快超时, 只要有 inbound(REASKACK/QUEUERANKING/
// 任何帧)就在 queue_wait_phase 里刷新; 只有连接真正沉默/死掉才会触发。可被 st.stop/取消提前打断。
inline constexpr std::chrono::minutes kQueueWaitMax{30};
// 单次 reask 的往返预算(短, 与 kReaskInterval=60s 的排队间隔解耦, 见 peer_reask.hpp 顶部注释与
// 架构决策#1): 让串行化的调用不会拖得比间隔还长。
inline constexpr std::chrono::milliseconds kReaskCallTimeout{3000};
// queue_wait_phase 里"继续监听 TCP 同时做一次 reask"的竞速(见该函数注释)中, TCP 侧的预算比
// kReaskCallTimeout 多出的余量——保证 reask 自身的超时总是先于这个 TCP 预算到期, 使 TCP 分支
// 只可能因为"确实收到了新帧"而提前赢得竞速, 不会因为自己的超时抢先(令 reask 的结果被白白丢弃)。
inline constexpr std::chrono::milliseconds kReaskRaceMargin{500};

// === Task 6: 源重试/重连 + 编排周期重问的常量与取消安全等待基础设施 ===
// 单个 peer_worker 对同一源的 transient 重连上限(不含最初一次连接; 与本文件既有的
// max_retries/AICH 块级重试计数同一约定——"N 次重试"=最初一次 + N 次重试, 见 pull_blocks_phase
// 里 `++retry > max_retries` 的计数方式)。达到上限后彻底放弃该源(转交编排监督, 见下), 而不是
// 无限重连同一个可能已经不可达的源。
inline constexpr std::size_t kMaxSourceReconnect = 3;
// F2 死源冷却(对照 aMule CDeadSourceList, src/DeadSourceList.cpp BLOCKTIME/BLOCKTIMEFW):
// 基准值 kDeadSourceCooldown 定义在 download.hpp(可经 MultiSourceDownload::run 的同名形参覆盖,
// 测试用短值)。aMule 的每文件列表是 45min(可直连 HighID) / 60min(LowID, 防火墙后重连成本更高),
// 全局列表是 30/45min; 本表按下载(文件)划分, 故取 per-file 档。LowID 档由 HighID 档按 aMule 的
// 60/45 比例推导, 使覆盖基准值时两档一起缩放。
inline constexpr std::chrono::milliseconds dead_source_cooldown_for(std::chrono::milliseconds base, bool low_id) noexcept {
  return low_id ? base * 4 / 3 : base;
}
// F2: 对端答 OUTOFPARTREQS("我此刻没有你要的块", errc::no_needed_parts)之后的复活冷却。
// 刻意远短于死源冷却: 这不是坏源 —— 它只是此刻手上没有我们缺的那几块, 而它自己也在下载,
// 几分钟后很可能就补齐了新的 part。对照 eMule 的 DS_NONEEDEDPARTS: 这类对端不算死源, 调度器
// 后续照常会再选中它。
inline constexpr std::chrono::milliseconds kNoNeededPartsCooldown{std::chrono::minutes(3)};
// 编排监督(source_reask_supervisor)的"无源可用"有界放弃阈值(Task 6 review 修复 Important#1):
// 连续这么多轮周期重问都既没合并到新源、又没有 transient 重试源、且当前无任何活跃 worker(源已
// 彻底耗尽, 服务器也提供不了新源)时, 监督退出、run() 以源耗尽错误(first_err/io_error)返回, 而不是
// 永久挂在 downloading/0B/s 白占一个并发下载槽。取 3(配合默认 3 分钟周期≈最多多等 ~9 分钟)给晚到
// 的源留机会但有上界; 任一进展(合并到新源、有重试源、或仍有活跃 worker)即把计数清零重新计。
inline constexpr std::size_t kMaxEmptyReaskCycles = 3;
// source_reask_supervisor 单轮 Kad find_sources 的超时上限(与 kSetupPerSourceTimeout 同思路:
// 不让单次查询吃满整个 total_timeout)。迭代式 Kad 查源在路由表混有大量失联节点时每个候选最多
// 消耗 ~2*500ms(见 network.cpp k_search_step_timeout/k_search_max_candidates), 不设上限最长可
// 拖满 total_timeout。20s 对健康网络的查源收敛绰绰有余(实测数秒)。
// 注: "监督在 co_await find_sources 期间无法响应取消/完成"这一条已由 find_sources 的 abort
// 谓词解决(见该函数声明), 本上限现在只管"单轮别查太久", 不再兼当收尾延迟的唯一上界。
inline constexpr std::chrono::milliseconds kKadReaskQueryTimeout{std::chrono::seconds(20)};
// source_reask_supervisor 那条全局 UDP 取源腿(poll_udp_global_sources)的**单台**超时上限。
// 与 Kad 查询共用 20s 是错的: 这一步是并行发问 + 等齐全部应答的 barrier, 整步耗时因此等于
// **最慢那一台**, 而用户的 server.met 里实测就有恒定烧满超时的服务器。理由与标定数据不在这里
// 重复, 见 session/session.cpp 的 udp_source_poll_timeout 注释(ed2k-tool sources-udp 实测:
// 有应答的 7 台全部在 400ms 以内返回, 213.141.198.207 恒定烧满; --timeout:1000 与 2000 的源
// 并集相同, 取 2s 已是 5 倍余量)。慢过 2s 的服务器不会被永久放弃 —— 本监督每
// kUdpGlobalSourceReaskInterval 还会再问一轮。取 min 而非写死, 让传短超时的测试仍按测试的值走。
inline constexpr std::chrono::milliseconds kUdpGlobalSourcePollTimeout{std::chrono::seconds(2)};
// 可取消等待(退避重连 / 监督重问定时器)的轮询切片粒度: 与其一次性睡满整段时长, 不如切成短片段
// 循环, 每片之间重新检查 st.stopped()/st.alloc.complete()——保证 cancel/shutdown 或"文件已被
// 其它源下完"能在一个切片内被发现, 而不是被整段退避/3 分钟定时器"吞掉"。取值参考本文件既有的
// 轮询式取消检查粒度(如 session.cpp accept_loop 的 1s 轮询), 200ms 足够快又不至于空转过密。
inline constexpr std::chrono::milliseconds kCancellableWaitSlice{200};
// cancellable_wait() 的实现见 SharedState 定义之后(依赖 SharedState::stopped()/alloc)。
// done_ch(ResultCh) 容量相对初始 worker 数的余量: 覆盖 source_reask_supervisor 动态增补的新源/
// transient 重试源(单次 GETSOURCES 应答受协议 u8 计数上限 255, 加上重试池, 留足余量避免
// try_send 因容量不足而静默丢 token——那会让 run() 的收尾等待永久挂起, 见 run() 内注释)。
inline constexpr std::size_t kDoneChannelHeadroom = 1024;

// === SX2 源交换(下载方)的节流常量: 逐条对照 aMule, 不自创节律 ===
// 动机: 实测本引擎只拿到 5 个源、对照客户端 MotrixNext 同文件 42 个源, 尾部块始终没有对端能供,
// 下载停滞。服务器 GETSOURCES + Kad 之外, 成熟客户端还有第三条腿——向"已经连上的每个对端"要它
// 知道的源(eMule Source Exchange)。本引擎此前只实现了应答侧, 从不主动问, 缺的就是这条腿。
//
// 频率下限必须严格遵守: aMule 的应答侧(ClientTCPSocket.cpp:1426-1436)对同一对端按同样的节律
// 做限流, 问得过频只会被静默忽略(不会得到更多源), 且属于协议礼节问题。以下常量取自
// aMule src/include/protocol/ed2k/Constants.h:38-43,51,66:
//   SOURCECLIENTREASKS = MIN2MS(40)   → 同一对端的最小重问间隔(稀有文件)
//   MINCOMMONPENALTY   = 4            → 文件不稀有时该间隔乘 4(160 分钟)
//   RARE_FILE          = 50           → "稀有"阈值
//   MAX_SOURCES_FILE_SOFT = 500       → 源已足够多就不再问(aMule 用 thePrefs 的软上限)
// 注意 aMule 的对端级计时是从"对端上次应答"起算(GetLastSrcAnswerTime), 我们从"我方上次发问"
// 起算——更保守(发问总是先于应答), 不会比 aMule 问得更频繁。
//
// F5: **文件级(跨对端)闸门已整体去掉**。它原本是 aMule 的 SOURCECLIENTREASKF(稀有 5 分钟 /
// 不稀有 20 分钟), 限制的是"多久才允许换一个新对端问一次"。去掉的理由: 这道门只在"源已经够
// 多、要防止自己滥发 SX2"的处境下才有意义(它本质上是 per-file 的礼节节流, 而 SX2 的开销其实
// 落在**每个对端**头上)。而我们真正的处境是"源太少", 这道门恰好把"迅速向每个新连上的
// 对端各问一次、把源数拉起来"这件最需要做的事按分钟级掐死: 源数一旦越过极稀有阈值(10),
// 就变成每 5 分钟才敢问一个新对端。去掉它之后, 防滥用完全由下面的 per-peer 记账承担 ——
// sx2_last_ask 是整次下载持久的, 同一个对端事实上只会被问一次(重连也不会重问, 除非真的过了
// 40 分钟), 这比"每条新连接都问一次"的常见做法还要保守, 不存在礼节问题。
inline constexpr std::chrono::milliseconds kSourceExchangeMinInterval{std::chrono::minutes(40)};
inline constexpr int kSourceExchangeCommonPenalty = 4;
inline constexpr std::size_t kSourceExchangeRareFile = 50;
inline constexpr std::size_t kSourceExchangeMaxSources = 500;
// 单次 SX2 往返的预算: 与 kReaskCallTimeout(3s) 同思路——源交换是"锦上添花"的补源手段, 绝不
// 能拖慢真正的下载握手(它就插在 setup 完成与 STARTUPLOADREQ 之间)。对端不支持/不想答时我们
// 只损失这点时间, 且失败一律忽略(见 exchange_sources_phase)。
inline constexpr std::chrono::milliseconds kSourceExchangeTimeout{5000};

// 排队等待 UDP reask 的串行化门闸(架构决策#1): net::UdpSocket::recv_datagram 是裸
// async_receive_from, 不支持多路等待者(peer_reask.hpp 顶部注释已详述该限制)。用容量=1 的
// channel 当二元信号量: 取到令牌(recv 成功)= 获得排他使用权; try_send 放回令牌 = 释放。
// 一个共享 UdpSocket + 一个共享 ReaskGate 活在 SharedState 一级, 所有 peer_worker 的排队等待
// 循环共用同一份, 保证同一时刻至多一个 reask_source 调用在等待该 socket 的 recv。
using ReaskGate = boost::asio::experimental::channel<void(boost::system::error_code)>;

// 持有 ReaskGate 令牌期间的 RAII: 析构时放回令牌, 覆盖"正常用完"与"被 || 取消, 协程收尾"两种
// 路径(awaitable_operators 的 wait_for_one_success 保证输家协程会跑完自己的收尾逻辑, 而不是被
// 直接销毁——析构函数因此总会被调用, 见 queue_wait_phase 里的使用)。只能通过 reask_gate_acquire
// 构造(已获得令牌后才允许持有本对象)。
struct ReaskGateGuard {
  ReaskGate* gate;
  explicit ReaskGateGuard(ReaskGate& g) : gate(&g) {}
  ~ReaskGateGuard(){ if(gate) gate->try_send(boost::system::error_code{}); }
  ReaskGateGuard(const ReaskGateGuard&) = delete;
  ReaskGateGuard& operator=(const ReaskGateGuard&) = delete;
  ReaskGateGuard(ReaskGateGuard&& other) noexcept : gate(other.gate) { other.gate = nullptr; }
  ReaskGateGuard& operator=(ReaskGateGuard&&) = delete;
};
boost::asio::awaitable<ReaskGateGuard> reask_gate_acquire(ReaskGate& gate){
  co_await gate.async_receive(boost::asio::use_awaitable);   // 容量1: 拿不到令牌就在此挂起等释放
  co_return ReaskGateGuard(gate);
}

// 反封禁记账 FileRequestLedger 现已移到 include/ed2k/download/file_request_ledger.hpp ——
// 它的生命周期是 **Session 级**(所有任务共用一份, 跨暂停/恢复存活), 因此必须是一个公开类型
// 才能由 Session::Impl 持有并经 Builder::file_request_ledger 注入。设计、键的选择与线程契约
// 全部见该头文件顶部的长注释。本文件里对它的访问一律经 SharedState 的薄转发(见下)。

// 共享状态 (仅网络线程访问 → 无锁)。PartFile/BlockAllocator 跨 worker 共享; AICHChecker
// 无状态, setup 后构造一次共享; aich_active 为 per-worker (每 worker 与己方 peer 协商 master)。
struct SharedState {
  PartFile pf;
  BlockAllocator alloc;
  std::optional<AICHChecker> checker;
  std::optional<AICHHash> aich;
  FileHash hash;
  std::uint64_t size;
  boost::asio::any_io_executor disk_ex;   // M3: PartFile::write_block_async 卸载用
  net::UdpSocket reask_sock;              // 排队等待 UDP reask 共享 socket (架构决策#1)
  ReaskGate reask_gate;                   // 上述 socket 的串行化门闸; 构造后立即塞一个令牌(见 run())
  bool complete = false;
  std::size_t active_workers = 0;
  // F6: 并发对端连接数上限与当前占用数(见 download.hpp kDefaultMaxPeerConnections)。
  // used_peer_connections 只统计"正在连接/正在传输"的 worker; 排队中的 worker 会主动交还名额
  // (名额只对"正在连接/正在传输"两态计数, 见 download.hpp 该常量处的长注释)。
  // 单网络线程访问, 无需原子。
  std::size_t max_peer_connections = kDefaultMaxPeerConnections;
  std::size_t used_peer_connections = 0;
  // F6/F4: 此刻处于排队态(已收到 QUEUERANKING, 尚未被 ACCEPTUPLOADREQ 接受)的 worker 数。
  // 纯观测量: 供测试断言"排队的源确实没有占用并发额度", 生产逻辑不读它。
  std::size_t queued_workers = 0;
  // F6 观测量: used_peer_connections 到达过的峰值, 供测试断言上限确实生效。
  std::size_t peak_peer_connections = 0;
  // F3: Kad 返回的 callback-only 源(type 3/5 buddy callback, type 6 direct callback)的 Kad ID。
  // 这些源确实持有该文件, 只是防火墙后、必须经 buddy/direct 回调才能触达, 而本引擎尚未实现这两
  // 条回调通道 —— 所以它们**不进** known_sources(不 spawn worker, 避免白连白占额度), 但要如实
  // 计入上报给调用方的"已知源数"(见 download.hpp StatsFn 的 known_sources 口径), 便于观察 Kad
  // 到底给回了多少源。按 Kad ID 去重(3/5 给出的 IP 其实是 buddy 的地址, 不能当身份用)。
  std::vector<kad::KadID> callback_only_sources;
  // 若该 Kad 源尚未记录过则记入并返回 true(用于统计, 见上)。
  bool note_callback_only_source(const kad::KadID& id) {
    assert_owner();
    if(std::find(callback_only_sources.begin(), callback_only_sources.end(), id)
       != callback_only_sources.end()) return false;
    callback_only_sources.push_back(id);
    return true;
  }
  std::optional<std::error_code> first_err;
  // 最近一次上报的进度。**不是一个累加器**: 它只是 pf.done_bytes() 的缓存副本, 每次都由
  // sync_progress() 整体重取(见该函数注释)。除 sync_progress 外任何地方都不得写它。
  std::uint64_t bytes_done = 0;
  // 测速计数器(见 download.hpp Builder::wire_meter 与 peer/c2c_connection.hpp request_blocks 的
  // wire_meter 注释)。**与 bytes_done 是两个概念, 刻意不合并**:
  //   bytes_done = 已落盘、能持久化、由 pf.done_bytes() 重取得来的真值(可因整 part 重置而回落);
  //   *wire_meter = 此刻线上流过的字节, 只喂速率表, 允许大于前者, 永不落 .part.met。
  // 由 run() 从 Impl 拷入(拷贝 = 一次引用计数); 为空 = 不计数。
  std::shared_ptr<std::uint64_t> wire_meter;
  // 对端信用记账(见 download.hpp Builder::client_credits)。**与 wire_meter/bytes_done 都不同**:
  // 它记的是"从某个对端拿到了多少字节", 按对端 user hash 分账, 供我方上传队列算互惠优先级。
  // 只在块真正落盘成功后累加(见 pull_blocks_phase) —— 线上白流的字节(空闲超时丢弃、整 part MD4
  // 重置)不该算成对端的功劳。为空 = 不记账。
  share::ClientCredits* credits = nullptr;
  // 诊断事件落点(见 ed2k/util/diag.hpp)。由 run() 从 Impl 拷入(拷贝 = 一次引用计数)。默认构造 =
  // 关闭, 所有埋点退化为一次整数比较。worker 侧走 WorkerContext::diag(同一个 sink 的拷贝), 二者
  // 内容一致 —— 分两处只是因为 SharedState 与 WorkerContext 的可见范围不同。
  DiagSink diag;
  ProgressFn on_progress;
  // 源统计回调(见 download.hpp StatsFn 注释)。SharedState 刻意不持有源表(见 sx2_take_slot 注释),
  // 故已知源数由调用点传入 —— 所有触发点手上都正好有那份唯一的 known_sources 引用。
  StatsFn on_stats;
  // P1(.part 参与分享): 可服务 part 集合的变化通知(见 download.hpp PartialShareFn 注释)。
  PartialShareFn on_partial_share;
  // 上一次通知出去的"已校验 part 数", 用来判断集合是否真的变了 —— sync_progress 每写成功一块
  // 就走一次, 而 part 级的变化最多每 ~9.28MB 才发生一次, 不做这层比较就是每块一次多余的位图
  // 拷贝 + std::function 调用 + KnownFile 构造(含 part_hashes 整表拷贝)。
  std::size_t published_verified_parts = 0;
  std::shared_ptr<const bool> stop;
  // Task 6: source_reask_supervisor 是否仍存活。run() 的收尾等待循环据此判断——只要它还在跑,
  // 就可能继续增补新 worker(active_workers 因此可能回升), run() 就不能提前返回析构本 SharedState
  // (supervisor 持有 SharedState&, 提前析构 = 悬垂引用)。仅由 run()(启动前置 true)与
  // source_reask_supervisor 自身(退出前置 false)读写, 同一网络线程, 无锁。
  bool supervisor_active = false;
  // F2 死源列表(对照 aMule CDeadSourceList, src/DeadSourceList.cpp; 取代原先只收 transient 源、
  // 且没有过期概念的 transient_retry_pool): 被 peer_worker 最终放弃的源不再无声消失, 而是带一个
  // "最早可重试时刻"留在这里, source_reask_supervisor 每轮取走已到期的重新 spawn(全新 worker,
  // 全新重连预算)。真正 terminal 的失败(file_not_found/hash_mismatch/block_corrupt/ip_filtered)
  // 不进表 —— 它们留在 known_sources 里被去重永久挡住, 正是 aMule IsDeadSource 想要的效果。
  struct DeadSource {
    peer::PeerIdentity source;
    std::chrono::steady_clock::time_point retry_after;
  };
  std::vector<DeadSource> retry_pool;
  // PS1: 被永久放弃(terminal)的源数。known_sources 只增不删 —— 它同时是去重表, 那正是 aMule
  // IsDeadSource 的拦截语义, 不能动(见 merge_new_sources 注释)。于是需要另一个计数才能回答
  // "此刻还有多少源真的可用"。仅由 peer_worker 的 terminal 放弃分支递增, 每个源至多一次
  // (进了这个分支的源既不入 retry_pool, 也再不会被去重放行 -> 不会被重新 spawn)。
  std::size_t dead_sources = 0;
  // PS1: 存活源数 = 迄今见过的源 - 永久放弃的 - 正在冷却的。
  // **配额(kSourceExchangeMaxSources / kMaxKadSourcesPerFile)必须按这个口径算, 不能按
  // known_sources.size()**: 后者是"累计见过", 热门文件几小时就见满 500, 此后服务器/Kad/SX2 的
  // 每一轮补源都被 merge_new_sources 的上限 break 掉, 而存量源随对端下线只减不增 —— 下载越久
  // 越慢直至归零, UI 上还显示着 known=500 掩盖了补源已停摆。对照 aMule GetMaxSourcePerFile:
  // 它比的是**当前**源数(死源已从源列表移除), 而 500 这个数本身只该管住"一次 SX 应答能带回
  // 多少条", 不该被当成"这辈子只允许认识 500 个源"。
  // known 由调用方传入(SharedState 刻意不持有源表, 见 sx2_take_slot 注释)。
  std::size_t live_source_count(std::size_t known) const {
    assert_owner();
    const std::size_t parked = dead_sources + retry_pool.size();
    return known > parked ? known - parked : 0;
  }
  // F4: 排队保活登记表。**不依附于任何一条 TCP 连接** —— 这是本项修复的核心。
  // 修复前 UDP REASKFILEPING 只在 queue_wait_phase 内部、且只在该 worker 还抱着 TCP 连接时才发;
  // 而 eMule/aMule 对排队中的下载方约 40s 空闲就主动断开 TCP, 于是我们立刻以 upload_queued 退出
  // 排队循环, 转入 max(reconnect_backoff, peer_reask_interval)=600s 的退避 —— 这 600 秒里一个
  // reask 都不发, 排队位置就此自生自灭("掉槽就归零")。
  // 正确的形状: 收到 OP_QUEUERANKING 之后 TCP 连接是可以放掉的, 排队位改由**与任何连接无关**
  // 的常驻 UDP 循环按对端级周期(kPeerReaskInterval)保活 —— 这也正是 eMule 用 UDP
  // REASKFILEPING 而不是靠长连接守住队列位置的原因。
  // 本表由 queued_reask_supervisor 常驻扫描; 登记发生在观察到 QUEUERANKING 的那一刻, 注销发生在
  // 被接受 / 该源被永久放弃时。
  // 本表只回答"往哪儿发", **不回答"什么时候可以发"** —— 相位统一由下方 file_request_log 这
  // 唯一一份记账决定(见 take_file_request_slot 的长注释)。
  struct QueuedSource {
    server::SourceEndpoint endpoint;                    // 身份与去重(与 same_source 同口径)
    boost::asio::ip::udp::endpoint reask_ep;            // 源通告的 UDP reask 端点
  };
  std::vector<QueuedSource> queued_reask;
  // F4: queued_reask_supervisor 是否仍存活(与 supervisor_active 同一收尾语义, 见 run())。
  bool queued_reask_active = false;
  // setup 竞速的收尾协程(setup_probe_adopter)是否仍存活。语义同上: 它还会继续 spawn 新 worker
  // (那些探测尚未结算的源), run() 因此不能在它退出前返回析构本 SharedState。
  bool setup_adopt_active = false;
  // 开局 Kad 后台查询的收尾/合并协程(open_kad_merger)是否仍存活。语义同上, 外加一条更硬的
  // 约束: 那条后台查询持有**调用方拥有**的 KadNetwork&(生命周期只承诺覆盖 run()), 因此 run()
  // 不仅不能提前析构 SharedState, 更不能在它退出前返回。见 launch_open_kad_lookup。
  bool open_kad_active = false;
  // F4: 登记一个排队中的源。两类源**不**登记:
  //   (a) udp_port == 0(纯 eDonkey 对端 / mule 扩展协商失败): 无从寻址, 只能靠 TCP 被动等待;
  //   (b) LowID 源: endpoint.id 是服务器分配的编号而**不是**地址(见 server/messages.hpp 的
  //       low_id()), IPv4::from_wire(id) 出来是一个可路由、但与该对端毫无关系的公网地址
  //       (LowID 的高位字节恒为 0, 于是形如 a.b.c.0)。把它登记进这张**整场下载常驻**的表,
  //       结果是: 真正的 LowID 对端一个保活包都收不到(F4 对它们完全无效), 而我们每
  //       peer_reask_interval 就对一台无辜主机发一次非请求 UDP; 更糟的是这条注定石沉大海的
  //       reask 会占满串行的 reask_gate 直到 kReaskCallTimeout, 把同一下载里**其它**源的保活
  //       一并饿死。LowID 对端只能靠服务器回调重新拨号, 排队保活对它们结构性不可用。
  //       表项也不会被自动清理: forget_queued_source 只在"被 ACCEPTUPLOADREQ 接受"或"terminal
  //       放弃"时调用, 而这条源走的是 transient/retry_pool 分支。
  void note_queued_source(const server::SourceEndpoint& ep, IPv4 ip, std::uint16_t udp_port) {
    assert_owner();
    if(udp_port == 0 || ep.low_id()) return;
    auto it = std::find_if(queued_reask.begin(), queued_reask.end(),
                           [&](const QueuedSource& q){ return same_source(q.endpoint, ep); });
    if(it != queued_reask.end()) return;   // 已在表里: 不因重连而重复登记
    queued_reask.push_back(QueuedSource{
      ep, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4(ip.host()), udp_port)});
  }
  void forget_queued_source(const server::SourceEndpoint& ep) {
    assert_owner();
    queued_reask.erase(std::remove_if(queued_reask.begin(), queued_reask.end(),
                                      [&](const QueuedSource& q){ return same_source(q.endpoint, ep); }),
                       queued_reask.end());
  }
  // === 反封禁: 每对端"文件请求"相位记账 ===
  // 账本本体见 include/ed2k/download/file_request_ledger.hpp 的长注释。SharedState **不拥有**
  // 它, 只借用: 它的生命周期比一次下载长得多(Session 级, 所有任务共用; 没有 Session 的调用方
  // 则由 run() 的协程帧持有一份 run 级的), 而 SharedState 要等 setup 拿到 part_hashes 之后才
  // 构造得出来 —— setup 阶段的并发探测早就在用同一本账拨号了。
  // 指针在 run() 构造完 SharedState 后立即回填, 且 run() 的协程帧保活账本到最后一个 worker
  // 退出(收尾等待循环), 因此对 worker/监督而言恒为有效指针。下面全是薄转发, 保留原有方法名/
  // 语义, 顺带补上 owner 断言。
  FileRequestLedger* file_requests = nullptr;
  std::chrono::milliseconds file_request_wait(const server::SourceEndpoint& ep) const {
    assert_owner(); return file_requests->wait(ep);
  }
  bool file_request_due(const server::SourceEndpoint& ep) const {
    assert_owner(); return file_requests->due(ep);
  }
  bool take_file_request_slot(const server::SourceEndpoint& ep, std::chrono::milliseconds interval) {
    assert_owner(); return file_requests->take_slot(ep, interval);
  }
  bool try_reserve_file_request(const server::SourceEndpoint& ep) {
    assert_owner(); return file_requests->try_reserve(ep);
  }
  void commit_file_request(const server::SourceEndpoint& ep, std::chrono::milliseconds interval) {
    assert_owner(); file_requests->commit(ep, interval);
  }
  void release_file_request_reservation(const server::SourceEndpoint& ep) {
    assert_owner(); file_requests->release_reservation(ep);
  }
  // SX2 源交换的每对端节流记账: 记录上次向该对端发出 OP_REQUESTSOURCES2 的时刻, 用于兑现
  // kSourceExchangeMinInterval 下限(见该常量注释)。key 用端点(id+port)而非 PeerIdentity——
  // 与本文件既有的 same_source 去重口径一致(user_hash 可能缺失, 不能参与同一性判定)。
  // 记账必须活在 SharedState 一级(而非 peer_worker 协程帧): 同一个源会被 peer_worker 的退避
  // 重连、以及 source_reask_supervisor 的死源表到期重试反复重新连接, 每次都是全新的协程帧;
  // 若把"上次问过"记在帧里, 每次重连都会重新问一遍, 恰好落进 aMule 判定滥用的高频区间。
  // 源数量级为百, 线性扫描代价可忽略, 沿用本文件既有的 vector + same_source 扫描风格。
  std::vector<std::pair<server::SourceEndpoint, std::chrono::steady_clock::time_point>> sx2_last_ask;
  // 判定此刻是否允许向该对端发起 SX2 请求; 允许则顺带记下对端级时刻(调用即消费配额, 调用方
  // 拿到 true 后应当真的发出请求)。
  // F5 之后只剩两道门(去掉文件级闸门的理由见 kSourceExchangeMinInterval 上方的长注释):
  //   1) 源已经够多(>= 软上限 500)→ 不问;
  //   2) 同一对端的最小重问间隔: 稀有(<= 50 源)40 分钟, 否则 * MINCOMMONPENALTY = 160 分钟。
  //      由于 sx2_last_ask 的记账活到整次下载结束, 实际效果就是"每个对端只问一次"(重连也不会
  //      重问), 比"每条新连接问一次、无任何时间节流"的做法保守得多。
  // known_source_count 由调用方传入(即 run() 的 self.sources 规模), SharedState 自己不持有源表。
  // **两道门都按存活口径判(live_source_count), 不按传入的累计数**——与 merge_new_sources 同一
  // 理由(见 live_source_count 注释): known_sources 只增不删(它兼任去重表), 累计见过 500 个端点
  // 之后即使存活源只剩十几个, 这里也会永久返回 false, 源交换整条腿就此停摆; 而"正在下的这个
  // 文件"恰恰是对端源知识最丰富的地方。第 2 道门同理: 用累计数判稀有会把一个只剩几个源的文件
  // 当成热门文件, 冷却期从 40 分钟拉长到 160 分钟, 越缺源越问不动。
  // 对照 aMule IsSourceRequestAllowed: 比的是 GetSourceCount(), 即**当前**源数(死源已从源列表
  // 移除), 与本函数的存活口径一致。
  bool sx2_take_slot(const server::SourceEndpoint& ep, std::size_t known_source_count) {
    assert_owner();
    const std::size_t live = live_source_count(known_source_count);
    if(live >= kSourceExchangeMaxSources) return false;
    const auto now = std::chrono::steady_clock::now();
    const bool rare = live <= kSourceExchangeRareFile;
    const auto penalty = rare ? 1 : kSourceExchangeCommonPenalty;
    const auto peer_gap = kSourceExchangeMinInterval * penalty;
    auto it = std::find_if(sx2_last_ask.begin(), sx2_last_ask.end(),
                           [&](const auto& kv){ return same_source(kv.first, ep); });
    if(it != sx2_last_ask.end()){
      if(now - it->second < peer_gap) return false;   // 该对端还在冷却期
      it->second = now;
    } else {
      sx2_last_ask.emplace_back(ep, now);             // 首次遇到该对端: 放行
    }
    return true;
  }
  // audit A: 致命错误闸门。目前唯一的来源是 errc::disk_error(本地磁盘写不进去)。
  // **为什么要终止整个任务而不是丢弃一个源**: 盘坏了跟对端毫无关系, 换源只会让每个源各自灌满
  // 一个 part(最多 9.28MB)、再各自因回读失败被永久报废一遍 —— 用户看到"源一个个都坏掉", 真因
  // 是自己的盘。终止是唯一有意义的收场。
  // **为什么复用 stopped()**: 全部 worker/监督的协作式退出点都已经在查 stopped(), 复用它就不必
  // 在三十来处逐一插新条件(那才是真正的回归风险)。代价是 run() 收尾必须把 fatal 判在 stopped
  // 之前, 否则会把磁盘故障报成"用户取消"(见 run() 尾部)。
  // **刻意不复用 first_err**: first_err 记的是"最早的那个错误"(set_error 已有值就不覆盖), 而致命
  // 错误恰恰相反 —— 它通常发生在若干次无关的瞬时失败(超时/断连)之后, 却是唯一说明白结局的那个。
  // 分开存, run() 收尾才能如实返回磁盘错误, 而不是一条早就被重试掩盖过去的 timed_out。
  std::optional<std::error_code> fatal;
  void abort_fatal(std::error_code ec) {
    assert_owner();
    if(!fatal) fatal = ec;   // 首个致命判决即结局, 之后 worker 收尾时报的 cancelled 不得盖住它
    set_error(ec);           // first_err 仍按既有语义只记最早的那个(诊断用, 不参与结局判定)
  }
  bool stopped() const noexcept { return (stop && *stop) || fatal.has_value(); }
  // F6: 无条件占用一个并发名额(不检查上限)。仅用于"已被对端 ACCEPTUPLOADREQ 接受、必须立刻
  // 发 REQUESTPARTS"这一步 —— 让它排队等名额会被对端判为不请求而收回槽位, 得不偿失; 允许
  // 短暂超出上限, 理由见 download.hpp kDefaultMaxPeerConnections 注释第三段。
  void take_peer_connection() {
    assert_owner();
    ++used_peer_connections;
    peak_peer_connections = std::max(peak_peer_connections, used_peer_connections);
    emit_stats_now();   // "实际连接数"变了就上报(见 DownloadStats::connections)
  }
  // F6: 名额未满时占用一个并返回 true; 已满返回 false(调用方稍后重试)。
  bool try_take_peer_connection() {
    assert_owner();
    if(used_peer_connections >= max_peer_connections) return false;
    take_peer_connection();
    return true;
  }
  void release_peer_connection() {
    assert_owner();
    if(used_peer_connections > 0) --used_peer_connections;
    emit_stats_now();
  }
  // 进出"排队等放行"状态(见 DownloadStats::queued)。集中成一对方法而不是散着 ++/--,
  // 是为了让每次变化都必然带一次上报。
  void enter_queued_state() { assert_owner(); ++queued_workers; emit_stats_now(); }
  void leave_queued_state() { assert_owner(); if(queued_workers > 0) --queued_workers; emit_stats_now(); }
  // 进出"被反封禁相位闸门挡住"状态(见 DownloadStats::request_gated)。与排队那一对同构: 成对
  // 的方法保证每次变化都必然带一次上报, 否则 UI 上的数字会卡在进入闸门那一刻。
  // 存端点而不是只存计数: 剩余时间要按端点去问账本(FileRequestLedger::wait), 而每个被挡住的
  // worker 的剩余时间各不相同, 只留一个计数就再也算不出"最短还要等多久"。端点按值拷贝(而不是
  // 指向 worker 协程帧里那个 source 的指针): 协程帧的存活期由 worker 自己决定, 万一有一条退出
  // 路径漏调 leave_request_gate, 悬垂指针会变成读越界而不是一个偏大的计数。
  void enter_request_gate(const server::SourceEndpoint& ep) {
    assert_owner();
    gated_sources.push_back(ep);
    emit_stats_now();
  }
  void leave_request_gate(const server::SourceEndpoint& ep) {
    assert_owner();
    auto it = std::find_if(gated_sources.begin(), gated_sources.end(),
                           [&](const server::SourceEndpoint& e){ return same_source(e, ep); });
    if(it != gated_sources.end()) gated_sources.erase(it);
    emit_stats_now();
  }
  // 当下被闸门挡住的 worker 里最短的剩余等待; 没有被挡住的则为 zero(见 DownloadStats)。
  std::chrono::milliseconds min_request_gate_remaining() const {
    assert_owner();
    if(gated_sources.empty() || !file_requests) return std::chrono::milliseconds::zero();
    auto best = std::chrono::milliseconds::max();
    for(const auto& ep : gated_sources) best = std::min(best, file_requests->wait(ep));
    return best;
  }
  std::vector<server::SourceEndpoint> gated_sources;
  // 把进度重取为"盘上已认可的字节"(pf.done_bytes())并上报。
  // **刻意不做增量累加**: 累加式记账(每写成功一块 += 块长)在整 part 因 MD4 不符被 reset_part 时
  // 会与真值发散 —— 那一刻该 part 已落盘的字节全部作废、全部块退回待下载(见 part_file.cpp audit
  // C1), 却没有任何一处能把它们从累加值里扣回来; 于是同一批字节被重下时又累加一遍, 一次 run 内
  // 只要坏过一个 part, 进度就永久高出约一个 PART_SIZE, 逼近结尾时甚至超过 total_size(消费方据此
  // 算出的百分比/ETA 全错, 以"进度还在涨"为前提的停滞检测也会被重下期间平稳上涨的假进度骗过)。
  // 重取而非"减去正确的数"是因为后者需要额外记账且极易算错: done_bytes() 每次都从块位图重算,
  // 与 save_met() 落盘的是同一份状态, 于是 bytes_done 在任何时刻都等于 .part.met 会写下的完成量,
  // 天然一致, 也天然自愈(重置后自动回落, 重下后自动涨回)。
  // 代价是每写成功一块扫一遍块位图。如实说: 那个"已完成的 part 走 O(1)"的快路径只覆盖已完成的
  // part, **未开始的 part 照样逐块扫**, 而它们在下载前中期占多数 —— 即本调用是 O(total_blocks),
  // 整场下载 O(total_blocks^2), 开销最高的是开局而不是末期(标定数字见 part_file.cpp done_bytes
  // 注释: 20GB 约 45-113us/次)。但 eD2k 真实聚合速率每秒才 1-3 块, 相对一次 184320 字节的网络
  // 接收 + 落盘完全可以忽略; 换来的是"进度真值"这条不变量不依赖任何调用顺序:
  // 重复写同一块(幂等短路)、别的 worker 正卡在整 part 回读校验里, 都不会让它多算一个字节。
  // **进度因此可能回退**, 这是修复的目的而非缺陷, 消费方必须容忍(见 part_file.hpp done_bytes)。
  void sync_progress() {
    assert_owner();
    bytes_done = pf.done_bytes();
    // 顺序是契约(见 download.hpp PartialShareFn 注释): 先登记分享条目再上报进度, 于是调用方
    // 观察到进度推进的那一刻, 对应的 part 已经可以对外服务 —— 否则消费方(以及测试)会看到一个
    // "进度到了但还没得分享"的中间态, 而那个窗口的长短取决于回调实现, 无法推理。
    publish_partial_share();
    if(on_progress) on_progress(bytes_done, size);
  }
  // P1(.part 参与分享): 把"此刻哪些 part 已通过 MD4"推给调用方(Session -> KnownFileDB 的部分
  // 文件表 -> 上传侧供块)。集合没变就什么都不做(published_verified_parts 的作用, 见其声明)。
  // 用"已校验 part 数"而不是位图本身做比较: 位图是单调的(唯一置位处是 MD4 通过, reset_part 只
  // 作用于未校验 part), 数量相等即集合相等, 一个整数比较就够。
  // 计数为 0 时不回调: to_partial_known_file() 本来就会以 no_needed_parts 拒绝(没有任何字节
  // 可供, 通告出去只会换来一堆注定被拒的 REQUESTPARTS)。
  void publish_partial_share() {
    if(!on_partial_share) return;
    const auto parts = pf.verified_parts();
    const auto n = static_cast<std::size_t>(std::count(parts.begin(), parts.end(), true));
    if(n == published_verified_parts) return;
    published_verified_parts = n;
    if(n == 0) return;
    auto entry = pf.to_partial_known_file();
    if(!entry) return;
    // 与 emit_stats_now 同一理由: 本函数的调用点位于块写盘的热路径与协程展开路径上, 调用方
    // 回调抛异常不该让一次下载崩掉。
    try { on_partial_share(*entry); } catch(...) {}
  }
  // 上报"当下"的源统计。known 由调用方传入(即 run() 的 self.sources 规模, 见 on_stats 注释);
  // F3: 再加上已见过但暂时触达不了的 callback-only Kad 源 —— 它们同样属于"迄今见过的全部源"。
  void emit_stats(std::size_t known) {
    assert_owner();
    known_source_hint = known;
    emit_stats_now();
  }
  // 名额/排队这两个数字的变化点(take/release_peer_connection、enter/leave_queued_state)手上
  // 没有源表, 所以缓存最近一次由调用方给出的已知源数。SharedState 刻意不持有源表(见
  // sx2_take_slot 注释), 这个 hint 是唯一的折中; 它只影响上报, 不参与任何判定。
  std::size_t known_source_hint = 0;
  // setup 竞速阶段仍在飞的并发探测数(它们是真实 TCP 连接, 但由 run()/adopter 直接记账而不是
  // 经 ConnectionSlot, 见 setup_probe_adopter)。
  void emit_stats_now() {
    if(!on_stats) return;
    // 统计回调可能在 ConnectionSlot 析构(即协程展开)途中被调用, 那里是 noexcept 上下文 ——
    // 调用方的回调若抛异常会直接 terminate。统计不该有这种致命性, 就地吞掉。
    try {
      on_stats(DownloadStats{known_source_hint + callback_only_sources.size(), active_workers,
                             used_peer_connections, queued_workers,
                             gated_sources.size(), min_request_gate_remaining()});
    } catch(...) {}
  }
#ifndef NDEBUG
  std::thread::id owner_thread = std::this_thread::get_id();
  void assert_owner() const { assert(owner_thread == std::this_thread::get_id()); }
#else
  void assert_owner() const noexcept {}
#endif
  void set_error(std::error_code ec) {
    assert_owner();
    if(ec && !first_err) first_err = ec;
  }
  void dec_active_workers() {
    assert_owner();
    if(active_workers > 0) --active_workers;
  }
  void mark_complete() {
    assert_owner();
    complete = true;
  }
};

// 可取消的定时等待(Task 6): 睡眠 duration, 但按 kCancellableWaitSlice 切片轮询, 一旦
// st.stopped()(用户取消/Session::shutdown)或 st.alloc.complete()(整文件已被其它源下完, 无需
// 再等)命中即立即返回, 不吞掉这两类信号。供 peer_worker 的退避重连与 source_reask_supervisor
// 的周期定时器共用——调用方返回后自行重新检查这两个条件决定下一步(继续重连/重问, 还是收尾
// 退出), 本函数不区分"等满"/"被提前唤醒"这两种返回路径(调用方的后续检查已经足够)。
static boost::asio::awaitable<void>
cancellable_wait(SharedState& st, boost::asio::any_io_executor ex, std::chrono::milliseconds duration){
  using clock_type = std::chrono::steady_clock;
  const auto deadline = clock_type::now() + duration;
  boost::asio::steady_timer timer(ex);
  while(clock_type::now() < deadline){
    if(st.stopped() || st.alloc.complete()) co_return;
    const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
    const auto step = std::min(kCancellableWaitSlice, std::max(remain, std::chrono::milliseconds{0}));
    if(step <= std::chrono::milliseconds{0}) co_return;
    timer.expires_after(step);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
}

// "用户取消 / 整文件已被其它源下完"的轮询监视协程。语义与 pull_blocks_phase 内部的 abort_watch、
// queue_wait_phase 的 completion_watch 完全一致, 抽出来供那两处之外的调用点复用。
static boost::asio::awaitable<void>
abort_watch(SharedState& st){
  boost::asio::steady_timer timer(co_await boost::asio::this_coro::executor);
  for(;;){
    if(st.stopped() || st.alloc.complete()) co_return;
    timer.expires_after(kCancellableWaitSlice);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
}

// 把一次"只等对端应答"的 RPC 与上面的监视竞速, 使它对取消/完成的响应粒度收敛到一个切片。
//
// 动机(实测, 真实 eD2k 网络 3.3MB 单 part 文件): 34.1s 数据已全部落盘且逐 part MD4 通过, 而
// "download complete" 到 59.8s 才打出 —— 25.7 秒全花在等那些卡在 connect/handshake 里的 worker
// 各自跑满 peer_op_timeout(生产 30s; 光是 Windows 的 TCP SYN 重传就要 21s, 日志里那条
// "setup failed at connect after 21051ms" 即是)。文件已经下完之后这些在途 RPC 的结果无论如何
// 都不会被用到, 没有任何理由让它们把任务状态从"已完成"再往后拖一整个超时 —— 那正是用户报的
// "进度条都走完了还显示下载中"。
//
// 安全性: 输家协程被取消, 它读到一半的帧不会污染任何东西 —— 这条连接随本次尝试一并放弃
// (worker 无论退出还是重连都是全新连接), 与 pull_blocks_phase 里既有的同款竞速同一论证。
// 返回 cancelled 只是"本次没有结果"的占位: 调用方(peer_worker / run_source_session)紧接着就会
// 重新判定 stopped()/alloc.complete() 并走各自的和平退出分支, 该错误码不会进 st.first_err。
template <class T>
static boost::asio::awaitable<tl::expected<T,std::error_code>>
abortable(SharedState& st, boost::asio::awaitable<tl::expected<T,std::error_code>> op){
  using namespace boost::asio::experimental::awaitable_operators;
  auto r = co_await (std::move(op) || abort_watch(st));
  if(r.index() == 0) co_return std::get<0>(std::move(r));
  co_return tl::unexpected(make_error_code(errc::cancelled));
}

// F6: 并发对端连接名额的 RAII 持有者。析构自动交还, 覆盖 peer_worker 的全部退出路径(成功/
// 放弃/取消/协程被销毁)。可以中途 release() 主动交还(进入排队等待或退避重连之前), 之后再用
// take()/co_await acquire_peer_connection() 重新占用。
struct ConnectionSlot {
  SharedState* st = nullptr;     // 非空 = 此刻确实持有一个名额
  SharedState* home = nullptr;   // 名额归属的下载; release() 之后仍保留, 供 retake() 用
  ConnectionSlot() = default;
  explicit ConnectionSlot(SharedState& s) : st(&s), home(&s) {}
  ~ConnectionSlot(){ release(); }
  ConnectionSlot(const ConnectionSlot&) = delete;
  ConnectionSlot& operator=(const ConnectionSlot&) = delete;
  ConnectionSlot(ConnectionSlot&& o) noexcept : st(o.st), home(o.home) { o.st = nullptr; o.home = nullptr; }
  ConnectionSlot& operator=(ConnectionSlot&& o) noexcept {
    if(this != &o){ release(); st = o.st; home = o.home; o.st = nullptr; o.home = nullptr; }
    return *this;
  }
  bool held() const noexcept { return st != nullptr; }
  void release(){ if(st){ st->release_peer_connection(); st = nullptr; } }
  // 无条件占用(见 SharedState::take_peer_connection 注释)。已持有时不重复占用。
  void take(SharedState& s){ if(!st){ s.take_peer_connection(); st = &s; home = &s; } }
  // 中途 release() 之后重新占用同一份名额(无条件, 语义同 take)。给 setup_source_phase 的
  // LowID 回调等待用 —— 那里拿不到 SharedState&, 只拿得到本 guard 的指针。
  void retake(){ if(!st && home) take(*home); }
};

// F6: 等到有空闲并发名额为止, 返回持有该名额的 guard; 用户取消/整文件已完成时返回未持有的
// guard(调用方据此收尾)。切片轮询而非 channel 挂起: 与本文件既有的 cancellable_wait 同一模式,
// 每片重新检查 stopped()/complete(), 不吞掉取消信号, 也避免 channel 取消语义带来的
// "令牌被消费但结果被丢弃"竞态。
static boost::asio::awaitable<ConnectionSlot>
acquire_peer_connection(SharedState& st, boost::asio::any_io_executor ex){
  boost::asio::steady_timer timer(ex);
  // 埋点(并发名额, 问题 4): **只在真的等过**才记一条 —— 拿得到名额是绝大多数情况, 给它记日志
  // 等于每个 worker 每轮循环一行噪声。"取不到名额、等了多久"才是要回答的问题: 它区分了
  // "源连不上"与"源很多但全堵在名额上"(后者正是 F6 上限引入后出现的那类停滞)。
  bool waited = false;
  const auto t0 = std::chrono::steady_clock::now();
  for(;;){
    if(st.stopped() || st.alloc.complete()){
      if(waited) st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("slot wait aborted after {}ms (stopped={} complete={})",
                           diag_fmt::ms_since(t0), st.stopped(), st.alloc.complete());
      });
      co_return ConnectionSlot{};
    }
    if(st.try_take_peer_connection()){
      if(waited) st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("slot acquired after {}ms wait ({}/{} in use)", diag_fmt::ms_since(t0),
                           st.used_peer_connections, st.max_peer_connections);
      });
      co_return ConnectionSlot{st};
    }
    if(!waited){
      waited = true;
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("slot full ({}/{}), waiting", st.used_peer_connections,
                           st.max_peer_connections);
      });
    }
    timer.expires_after(kCancellableWaitSlice);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
}

// 反封禁: 等到该对端的"文件请求"相位到期(记账与理由见 SharedState 的 file_request_log 一节)。
// 与 acquire_peer_connection/cancellable_wait 同一套切片轮询模型: 每片重新检查 stopped()/
// complete(), 用户取消与"文件已被其它源下完"都能在一个切片内被发现, 不被一整个
// peer_reask_interval(生产 600s)吞掉。最后一片按剩余时间收敛, 于是唤醒点恰好落在到期时刻 ——
// 常驻 UDP 循环那 200ms 的粗网格因此几乎不可能抢在 worker 前面。
// **只等不预留**: 预留由调用方在拿到并发名额之后紧接着做(见 peer_worker), 免得"等名额"的那段
// 时间把该对端的 UDP 保活一并锁死。返回 false = 取消 / 整文件已完成, 调用方应当就地收尾。

// 相位闸门的进/出记账 RAII(见 SharedState::enter_request_gate): 把"这个 worker 正被闸门挡住"
// 登记进统计, 并保证在 await_file_request_slot 的**每一条**退出路径上撤销 —— 两处 co_return、
// 以及协程被外部销毁(取消)时的帧展开。少撤销一次, UI 上那个计数就永远回不到零。
struct RequestGateMark {
  SharedState* st = nullptr;
  const server::SourceEndpoint* ep = nullptr;   // 指向 peer_worker 协程帧里按值持有的 source
  bool marked = false;
  RequestGateMark(SharedState& s, const server::SourceEndpoint& e) : st(&s), ep(&e) {}
  ~RequestGateMark(){ if(marked) st->leave_request_gate(*ep); }
  RequestGateMark(const RequestGateMark&) = delete;
  RequestGateMark& operator=(const RequestGateMark&) = delete;
  void enter(){ if(!marked){ marked = true; st->enter_request_gate(*ep); } }
};

static boost::asio::awaitable<bool>
await_file_request_slot(SharedState& st, boost::asio::any_io_executor ex,
                        const server::SourceEndpoint& ep){
  boost::asio::steady_timer timer(ex);
  // 埋点(防封禁账本, 问题 5): 同样只在真的被挡下时才记 —— 首次连某个源恒放行, 给放行记日志
  // 就是每个源一行噪声。被挡下时记"挡了多久、为哪个 peer", 这正是"一个源明明还在、却几百秒
  // 没有任何动作"的解释(生产 peer_reask_interval=600s, 远超一般人对"卡住"的耐心阈值)。
  // 日志之外还要进统计(gate_mark): 日志只有开了诊断的人看得到, 而"恢复后 0 连接 0 速度"是
  // 每个用户都会看到的表象, 必须有一条走到 UI 的路。
  bool gated = false;
  RequestGateMark gate_mark(st, ep);
  const auto t0 = std::chrono::steady_clock::now();
  for(;;){
    if(st.stopped() || st.alloc.complete()){
      if(gated) st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} file-request gate aborted after {}ms", diag_fmt::endpoint(ep),
                           diag_fmt::ms_since(t0));
      });
      co_return false;
    }
    const auto remain = st.file_request_wait(ep);
    if(remain <= std::chrono::milliseconds::zero()){
      if(gated) st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} file-request gate released after {}ms", diag_fmt::endpoint(ep),
                           diag_fmt::ms_since(t0));
      });
      co_return true;
    }
    if(!gated){
      gated = true;
      gate_mark.enter();   // 统计上报: "进入闸门"
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} file-request gated for {}ms (anti-ban phase)",
                           diag_fmt::endpoint(ep), diag_fmt::as_ms(remain));
      });
    }
    timer.expires_after(std::min(kCancellableWaitSlice, remain));
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
}

// 相位预留的 RAII 归还: 覆盖一次连接尝试的全部退出路径。commit_file_request 之后再调用是无害
// 的空操作(预留位已被清), 因此不需要区分"发出去了没有"。
struct FileRequestReservation {
  SharedState* st = nullptr;
  const server::SourceEndpoint* ep = nullptr;   // 指向 peer_worker 协程帧里按值持有的 source
  FileRequestReservation() = default;
  FileRequestReservation(SharedState& s, const server::SourceEndpoint& e) : st(&s), ep(&e) {}
  ~FileRequestReservation(){ release(); }
  FileRequestReservation(const FileRequestReservation&) = delete;
  FileRequestReservation& operator=(const FileRequestReservation&) = delete;
  void release(){ if(st){ st->release_file_request_reservation(*ep); st = nullptr; } }
};

// 完成信号 channel: worker/supervisor 退出时 try_send 发一个 token; run() 按状态驱动收 token。
// 签名 void(boost::system::error_code, int): 首参 error_code 被 use_awaitable 当操作状态
// (始终 success), int 为可忽略的 token。错误经 st.first_err 传递 (worker 在 finish 内写入,
// 单网络线程无竞争)。对照 boost asio experimental::channel 文档示例。
using ResultCh = boost::asio::experimental::channel<void(boost::system::error_code, int)>;

struct PeerSetup {
  ed2k::peer::C2CConnection conn;
  std::vector<bool> fs_parts;
  std::uint16_t source_udp_port = 0;   // 源通告的 UDP 端口; 0=未通告/纯 eDonkey (供 Task 4 reask 寻址)
  bool peer_supports_sx2 = false;      // 源是否通告支持 SX2 源交换(见 peer_supports_source_exchange)
  bool peer_supports_aich = false;     // C4: 源是否通告支持 AICH(见 negotiate_aich_phase)
  std::optional<UserHash> peer_user_hash;   // credits 分账的键(见 pull_blocks_phase)
};

static boost::asio::awaitable<tl::expected<PeerSetup,std::error_code>>
setup_source_phase(boost::asio::any_io_executor ex,
                   const ed2k::peer::PeerIdentity& source,
                   std::optional<ed2k::peer::C2CConnection> pre_conn,
                   std::vector<bool> pre_parts,
                   std::uint16_t pre_udp_port,
                   bool pre_supports_sx2,
                   bool pre_supports_aich,
                   std::optional<UserHash> pre_user_hash,
                   const FileHash& hash,
                   std::uint64_t size,
                   std::chrono::milliseconds timeout,
                   std::optional<std::reference_wrapper<ed2k::server::ServerConnection>> server_conn,
                   std::optional<std::reference_wrapper<ed2k::peer::InboundListener>> listener,
                   std::shared_ptr<const infra::IPFilter> ip_filter,
                   std::uint8_t ip_filter_level,
                   ed2k::peer::ObfuscationPolicy obfuscation_policy,
                   std::optional<UserHash> local_user_hash,
                   const DownloaderIdentity& identity = {},
                   // F6: 调用方持有的并发名额 guard(可为 nullptr = 未接入名额管理)。LowID 回调
                   // 等待期间要把它交还, 见下方 accept_peer 处注释。
                   ConnectionSlot* slot = nullptr,
                   // 诊断落点。**按值**而非按引用: 本函数是协程, 按引用持有的形参在挂起点之后
                   // 依赖调用方帧的存活, 而 DiagSink 拷贝仅为一次引用计数, 没有理由冒这个险。
                   DiagSink diag = {},
                   // P3: "本次尝试有没有真的发出过文件请求(OP_SETREQFILEID)"的回执。调用方据此
                   // 分档退避: eMule CheckForAggressiveRequests 计的是**文件请求**的间隔, 连
                   // HELLO 都没答上来的失败根本没进过那本账, 不该吃 600s 的反封禁退避。指向
                   // peer_worker 帧里的局部量, 生命周期覆盖本函数全程; 为空 = 调用方不关心。
                   bool* file_request_sent = nullptr) {
  // 埋点(peer 生命周期, 问题 3): 整个 setup 只在**失败点**逐步记, 成功则收敛成末尾一条汇总 ——
  // 每步都记的话 180 个源就是 900 行, 而排查真正要知道的是"卡在哪一步"。
  const auto t0 = std::chrono::steady_clock::now();
  if(pre_conn.has_value()){
    // 复用 setup 连接 (已 HELLO+EMULEINFO+SETREQFILEID; 多 part 还含 HASHSETREQUEST); 直接进
    // REQUESTFILENAME。udp_port / SX2 / AICH 能力与对端 user hash 沿用 fetch_hashset 阶段已捕获
    // 的值, 不重新握手。
    // P3: 复用的这条连接上 OP_SETREQFILEID 早已发出过, 故如实置位。
    if(file_request_sent) *file_request_sent = true;
    diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} setup reuses probe connection (udp_port={} sx2={})",
                         diag_fmt::endpoint(source.endpoint), pre_udp_port, pre_supports_sx2);
    });
    co_return PeerSetup{std::move(*pre_conn), std::move(pre_parts), pre_udp_port, pre_supports_sx2,
                        pre_supports_aich, std::move(pre_user_hash)};
  }

  bool accepted = false;
  std::optional<ed2k::peer::C2CConnection> conn_opt;
  if(source.endpoint.low_id()){
    if(!server_conn || !listener) co_return tl::unexpected(make_error_code(errc::connect_failed));
    auto cb = co_await server_conn->get().callback_request(source.endpoint.id, timeout);
    if(!cb){
      diag.debug(diag_cat::peer, [&]{
        return fmt::format("{} setup failed at lowid callback_request: {}",
                           diag_fmt::endpoint(source.endpoint), diag_fmt::ec(cb.error()));
      });
      co_return tl::unexpected(cb.error());
    }
    // F6 修复: 等回调回连进来的这段时间**不占**并发名额。callback_request 只是把 CALLBACKREQUEST
    // 投给服务器就返回(见 server/connection.cpp: 它连应答都不等), 真正的等待全在下面的
    // accept_peer 里, 上限是裸 timeout —— 生产 peer_op_timeout 为 30s、GDownload 侧配到 300s;
    // 而我方也在 NAT 后时这个回调根本不会到达。名额若一路占着, max_peer_connections(20)个
    // LowID worker 就能把整个并发预算顶满一整个超时: 退避结束的 HighID 源、监督新补进来的每
    // 一个源全部卡在 acquire_peer_connection 的轮询里 —— 表象正是"已知源几十个、活跃连接接近
    // 0、速度 0", 而这恰恰是并发上限引入之后才出现的(此前 LowID 的等待不占用任何人)。
    // 口径与 download.hpp 的并发上限注释一致: 只有"正在连接/正在传输"才占额度, 而"已发出
    // 回调请求、正等对端回连"是独立的一档等待态, 明确不占额度。
    // 无论成败都在 accept_peer 返回后立即无条件重新占用(允许短暂超出上限, 同
    // run_source_session 里"被接受后立即 take"的理由): 本函数因此对调用方保持"进出时名额状态
    // 不变"的不变量, 名额的最终归还仍由调用方的 guard 统一负责。
    if(slot) slot->release();
    // P3: 等待与服务器的 OP_CALLBACK_FAIL 竞速 —— 那一帧一到就当场放弃该源, 不再白等满
    // timeout(生产 30s / GDownload 300s)。理由与对照见 await_lowid_callback 的声明处注释。
    auto acc = co_await await_lowid_callback(listener->get(), server_conn->get(),
                                             source.endpoint.id, timeout);
    if(slot) slot->retake();
    if(!acc){
      diag.debug(diag_cat::peer, [&]{
        return fmt::format("{} setup failed waiting for lowid callback after {}ms: {}",
                           diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                           diag_fmt::ec(acc.error()));
      });
      co_return tl::unexpected(acc.error());
    }
    conn_opt.emplace(std::move(*acc));
    accepted = true;
  } else {
    ed2k::peer::C2CConnection c(ex);
    c.set_ip_filter(ip_filter, ip_filter_level);
    auto cr = co_await c.connect(source, obfuscation_policy, timeout);
    if(!cr){
      diag.debug(diag_cat::peer, [&]{
        return fmt::format("{} setup failed at connect after {}ms: {}",
                           diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                           diag_fmt::ec(cr.error()));
      });
      co_return tl::unexpected(cr.error());
    }
    conn_opt.emplace(std::move(c));
    accepted = false;
  }

  tl::expected<ed2k::peer::C2CHandshakeResult,std::error_code> hr;
  if(accepted) hr = co_await conn_opt->handshake_acceptor_with_mule_info(
      default_hello(obfuscation_policy, local_user_hash, identity),
      default_mule_info(identity.announce_udp_port), timeout);
  else         hr = co_await conn_opt->handshake_with_mule_info(
      default_hello(obfuscation_policy, local_user_hash, identity),
      default_mule_info(identity.announce_udp_port), timeout);
  if(!hr){
    diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} setup failed at handshake after {}ms: {}",
                         diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                         diag_fmt::ec(hr.error()));
    });
    co_return tl::unexpected(hr.error());
  }
  // P3: 下一行就是 OP_SETREQFILEID —— 从此刻起本次尝试**已经进了 eMule 的文件请求账本**
  // (aMule ClientTCPSocket OP_SETREQFILEID 分支即 AddRequestCount), 失败要吃 MIN_REQUESTTIME
  // 档的长退避。置位放在发出之前而不是之后: 宁可保守地多退避一次, 也不能少退避。
  if(file_request_sent) *file_request_sent = true;
  auto fs = co_await conn_opt->request_file(hash, timeout);
  if(!fs){
    diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} setup failed at request_file after {}ms: {}",
                         diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                         diag_fmt::ec(fs.error()));
    });
    co_return tl::unexpected(fs.error());
  }
  // 真正的单 part 文件(size < PART_SIZE)跳过 hashset (aMule 不应答); 其余照常请求 (mock 序列要求,
  // 结果丢弃 —— 该 part_hashes 本身不会被采纳进任何 PartFile, 见 fetch_hashset 的"鸡生蛋"注释)。
  // P0-2: 判据 >= 与 fetch_hashset/fetch_hashset_phase 两处必须完全一致, 否则同一个文件在
  // "竞速胜出者"与"后续 worker"两条路上对同一对端发出的帧序列会不同, 对端按序应答就会错位。
  // 审计 C5: 即便结果被丢弃, 仍需校验拼接 MD4 与 file_hash 一致, 否则说谎的源会被当作正常源
  // 继续参与下载(其块数据仍受 PartFile 逐 part MD4 保护, 但迟迟才会在真正传块时才暴露, 不如
  // 在 setup 阶段就把它当坏源直接拒绝)。
  if(size >= PART_SIZE){
    auto hs = co_await conn_opt->request_hashset(hash, timeout);
    if(!hs){
      diag.debug(diag_cat::peer, [&]{
        return fmt::format("{} setup failed at request_hashset after {}ms: {}",
                           diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0),
                           diag_fmt::ec(hs.error()));
      });
      co_return tl::unexpected(hs.error());
    }
    if(!hashset_matches_file_hash(hash, *hs)){
      // 这条是 warn 而不是 debug: 源给出的 hashset 拼接 MD4 与 file_hash 对不上 = 该源在说谎
      // (伪造 hashset 可以让后续逐块 MD4 校验对着伪造数据也通过, 见 hashset_matches_file_hash
      // 的长注释)。这属于"应当被注意到"的事件, 不是普通的连接失败。
      diag.warn(diag_cat::peer, [&]{
        return fmt::format("{} setup rejected: hashset does not match file hash (bad source)",
                           diag_fmt::endpoint(source.endpoint));
      });
      co_return tl::unexpected(make_error_code(errc::hash_mismatch));
    }
  }
  // 成功汇总: 一个源一行, 带上后续排查最常用的三项 —— 对端能供几个 part(源明明"连上了"却
  // 一个块都拿不到, 多半是这里就 0)、是否通告 UDP 端口(0 = 排队保活对它结构性不可用)、
  // 是否支持 SX2(决定这个源能不能反过来给我们补源)。
  const std::size_t servable = static_cast<std::size_t>(
      std::count(fs->parts.begin(), fs->parts.end(), true));
  diag.debug(diag_cat::peer, [&]{
    return fmt::format("{} setup ok in {}ms parts={}/{} udp_port={} sx2={}",
                       diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(t0), servable,
                       fs->parts.size(), hr->mule_info.udp_port,
                       peer_supports_source_exchange(hr->hello));
  });
  co_return PeerSetup{std::move(*conn_opt), std::move(fs->parts), hr->mule_info.udp_port,
                      peer_supports_source_exchange(hr->hello), hr->hello.supports_aich,
                      hr->hello.user_hash};
}

static boost::asio::awaitable<bool>
negotiate_aich_phase(ed2k::peer::C2CConnection& conn,
                     SharedState& st,
                     bool peer_supports_aich,
                     std::chrono::milliseconds timeout) {
  // M4c: AICH master-hash 协商 + 降级 (per-worker)。匹配才启用两级 verify_block;
  // 不匹配/不支持 AICH → 降级无 AICH 下载 (part-hash MD4 仍兜底)。
  // P0-3: 还要看 AICHChecker::applicable() —— file_size <= AICH_BLOCK_SIZE 的文件整棵树退化成
  // "只有根", 而 recovery data 按协议从不携带 ident==1, verify_block 对这类文件**结构性恒假**
  // (见 aich_checker.hpp applicable() 处的长注释)。不门住的话每个源的首块都"校验失败", 重试耗尽
  // 后按 block_corrupt 弃源, 轮完所有源整场下载失败 —— ≤180KB 且链接带 h= 的文件必然下不下来。
  // st.checker 在 run() 里与 st.aich 同时 emplace(见 `if(self.aich) st.checker.emplace(...)`),
  // 故 aich 有值时 checker 必然可见; 判空只是防御。
  // C4: 对端没通告 AICH 能力(纯 eDonkey / 旧客户端)时直接跳过, 不发 OP_AICHFILEHASHREQ。
  // 修复前这里只看链接有没有 h=, 对**每个**源都发一遍并 pump 满 timeout; 而调用点在拿到上传槽
  // **之后** —— 于是这类源槽已授予却 30 秒不发第一个块请求, 对端多半先把槽收回去了。
  // 握手解析出的 hello.supports_aich 此前全仓库无任何使用点 —— 对端 misc-options 里 AICH 版本
  // 为 0 就该直接跳过, 这是握手通告存在的意义。
  if(!peer_supports_aich) co_return false;
  if(!st.aich.has_value() || !(st.checker && st.checker->applicable())) co_return false;
  auto mh = co_await conn.request_aich_master_hash(st.hash, timeout);
  co_return mh && *mh == *st.aich;
}

static boost::asio::awaitable<tl::expected<void,std::error_code>>
pull_blocks_phase(ed2k::peer::C2CConnection& conn,
                  SharedState& st,
                  std::vector<bool> fs_parts,
                  // C3: **按引用**。对端答"生成不出恢复数据"时本函数会就地把该源降级为不做 AICH,
                  // 而中途被打回排队(upload_queued)后 run_source_session 会再次调用本函数 —— 降级
                  // 必须活在调用方的帧里, 否则每次回来都要重新问一遍、重新失败一遍。
                  bool& aich_active,
                  std::chrono::milliseconds timeout,
                  std::chrono::milliseconds block_idle_timeout,
                  std::size_t max_retries,
                  // 诊断用的源身份。按引用与本函数既有的形参风格一致(queue_wait_phase 同款):
                  // 它指向 peer_worker 协程帧里按值持有的 source, 生命周期覆盖本函数全程。
                  const server::SourceEndpoint& source_endpoint,
                  // 对端在握手里给出的 user hash(纯 eDonkey 对端可能没有)。仅用于 credits 分账,
                  // 生命周期同上(指向 peer_worker 帧里的 PeerSetup)。
                  const std::optional<UserHash>& peer_user_hash) {
  using namespace boost::asio::experimental::awaitable_operators;
  // 埋点(块分配, 问题 6): 逐批 trace(高频, 默认不开), 收尾一条 debug 汇总"这个源到底供了多少块"。
  // 这正是"连上了、也被接受了, 却仍然 0 速度"与"确实在供块只是慢"的分水岭。
  const auto pull_t0 = std::chrono::steady_clock::now();
  std::size_t blocks_written = 0;
  std::uint64_t bytes_written = 0;
  // servable = 对端可服务 part 集合 (初始 = FILESTATUS), 空响应时收缩 (防部分 part 死循环)。
  std::vector<bool> servable = normalize_file_status_parts(std::move(fs_parts), st.size);
  bool large_file = st.size > (std::uint64_t(1) << 32);
  std::size_t retry = 0;
  using PendingBlock = std::tuple<std::size_t,std::size_t,std::uint64_t,std::uint64_t>;
  auto part_of = [](const PendingBlock& p) { return std::get<0>(p); };
  auto block_of = [](const PendingBlock& p) { return std::get<1>(p); };
  auto start_of = [](const PendingBlock& p) { return std::get<2>(p); };
  auto end_of = [](const PendingBlock& p) { return std::get<3>(p); };
  // 审计 C8: AICH proof 按 part 缓存 —— proof 按协议定义就是 part 级的(同 part 内任意块的恢复
  // 数据完全相同, 见 aich_checker.hpp verify_block 注释), 一个满 part 最多 53 块, 逐块各自
  // request_aich_proof 会把同一份数据重复拉取多达 53 次, 纯浪费往返(eMule 语义是一 part 一次)。
  // 生命周期 = 本次 pull_blocks_phase 调用(单个 source session 尝试, 见函数头注释); 中途被源打回
  // 排队(errc::upload_queued)后 run_source_session 会重新调用本函数, 缓存随局部变量一起重置——
  // 至多让该 part 再多拉一次 proof, 不影响正确性, 属有意选择(任务要求"优先绑定调用作用域", 不进
  // SharedState: 多源场景下不同 worker 从共享 BlockAllocator 分到同一 part 的块很少见, 且各 worker
  // 独立缓存互不冲突, 无需跨 worker 共享/加锁)。
  std::unordered_map<std::size_t, ed2k::peer::AICHRecoveryData> aich_proof_cache;

  // F1: 块传输的空闲超时(生产 60s, 见 run() 里的取值)合法地远长于单次 RPC 上限——一个慢源可以
  // 花几分钟传完一个批次而全程"健康"。因此"用户暂停/取消"与"整文件已被其它源下完"这两个信号的
  // 响应延迟不能再依赖块请求自己超时: 与 queue_wait_phase 同款, 用一个轮询监视协程与块请求竞速。
  // 监视胜出时块请求协程被取消——其读到一半的帧残留不会污染任何东西, 因为该连接随本次 source
  // session 结束一并放弃(worker 退出/重连时都是全新连接)。
  auto abort_watch = [&st]() -> boost::asio::awaitable<void> {
    boost::asio::steady_timer timer(co_await boost::asio::this_coro::executor);
    for(;;){
      if(st.stopped() || st.complete || st.alloc.complete()) co_return;
      timer.expires_after(kCancellableWaitSlice);
      co_await timer.async_wait(boost::asio::use_awaitable);
    }
  };

  while(!st.alloc.complete()){
    if(st.complete) break;
    if(st.stopped()) co_return tl::unexpected(make_error_code(errc::cancelled));
    // 审计 C6: 一次性分配最多 kPipelineDepth(3) 个可服务块, 装进单个 REQUESTPARTS 的 3 个槽位——
    // 一次往返换回最多 3 块, 而非逐块往返(eMule 标准 3-block 流水线, ~3x 吞吐)。批次内的块可能
    // 跨越不同 part(与真实 eMule GetNextRequestedBlock 一致), 单块本身仍不跨 part 边界。
    auto batch = st.alloc.next_blocks_for_parts(servable, kPipelineDepth);
    if(batch.empty()){
      // 此刻分不出任何本对端可服务的块, 而整文件尚未完成(循环条件已保证 !alloc.complete())。
      // 两种成因合流于此: (a) 待下队列暂时空了 —— 剩余的块正被别的 worker 攥在手里(收尾阶段的
      // 常态); (b) 队列里剩下的块这个对端没有那几个 part。
      st.diag.debug(diag_cat::download, [&]{
        return fmt::format("{} no servable block left (wrote {} blocks / {} bytes in {}ms, "
                           "workers={} complete={})",
                           diag_fmt::endpoint(source_endpoint), blocks_written, bytes_written,
                           diag_fmt::ms_since(pull_t0), st.active_workers, st.complete);
      });
      if(st.complete) co_return tl::expected<void,std::error_code>{};
      // 只剩我一个 worker 且文件补不齐 = 真正的源耗尽, 维持既有的 io_error 结局(run() 据此以
      // 失败收场, 而不是无限等一个不可能出现的源)。
      if(st.active_workers <= 1) co_return tl::unexpected(make_error_code(errc::io_error));
      // PS2: 兄弟 worker 还在跑时**不能按成功退出**。修复前这里返回成功, peer_worker 随即
      // finish + co_return —— 该源既不进 retry_pool, 又被 known_sources 的去重永久挡住, 整场
      // 下载再也不会用它。于是收尾阶段最后几块被慢源 A 攥着时, 好源 B..F 全部"和平退休";
      // A 若随后 terminal 失败(如 block_corrupt), workers 归零、监督连续 3 轮空转后放弃,
      // 任务在 >99% 处以失败收场 —— 尽管 B..F 明明持有这些 part(docs/GAP_AUDIT_vs_aMule.md
      // Part 8「瓶颈 B」实测现象的机制层根因)。
      // 改为复用既有的 no_needed_parts 语义: 断开、短冷却进 retry_pool、**不算死源**, 由
      // source_reask_supervisor 到期重新拉起。对照 eMule 的 DS_NONEEDEDPARTS: 无块可请求的对端
      // **留在源表**里, 调度器后续照常再选中。
      co_return tl::unexpected(make_error_code(errc::no_needed_parts));
    }
    st.diag.trace(diag_cat::download, [&]{
      std::string spec;
      for(const auto& pb : batch){
        if(!spec.empty()) spec += ",";
        spec += fmt::format("{}/{}", part_of(pb), block_of(pb));
      }
      return fmt::format("{} <- REQUESTPARTS [{}]", diag_fmt::endpoint(source_endpoint), spec);
    });

    std::array<std::uint64_t,3> starts64{0,0,0}, ends64{0,0,0};
    for(std::size_t i=0;i<batch.size();++i){
      starts64[i] = start_of(batch[i]);
      ends64[i] = end_of(batch[i]);
    }

    // 审计 C4/F5: 请求编码的宽度按文件大小选择(>4GiB 用 I64 版 REQUESTPARTS); 应答端每个数据帧
    // 用哪种宽度由对端按该帧的实际偏移决定, 由 accumulate_blocks 逐帧接受, 与此处无关。
    // wire_meter: 每个到达的数据子帧(~10240 字节)就加一次, 供 Session 的 1 秒采样差分算速度。
    // 进度(st.sync_progress)仍然只在整块写盘成功后才动 —— 两个计数器各司其职, 见
    // SharedState::wire_meter 注释。
    auto* wire_meter = st.wire_meter.get();
    auto request_batch = [&]() -> boost::asio::awaitable<tl::expected<std::vector<ed2k::peer::Block>,std::error_code>> {
      if(large_file) co_return co_await conn.request_blocks_i64(st.hash, starts64, ends64, block_idle_timeout, wire_meter);
      std::array<std::uint32_t,3> starts32{0,0,0}, ends32{0,0,0};
      for(std::size_t i=0;i<3;++i){
        starts32[i] = static_cast<std::uint32_t>(starts64[i]);
        ends32[i] = static_cast<std::uint32_t>(ends64[i]);
      }
      co_return co_await conn.request_blocks(st.hash, starts32, ends32, block_idle_timeout, wire_meter);
    };

    std::vector<ed2k::peer::Block> blocks;
    const auto request_started = std::chrono::steady_clock::now();
    {
      auto raced = co_await (request_batch() || abort_watch());
      if(raced.index() == 1){
        // 监视胜出: 取消 / 整文件已完成。整批退回队列后按既有语义收尾(取消 -> cancelled;
        // 已完成 -> 和平退出, 由 run() 末尾的 pf.complete() 判定成功)。
        for(auto& pb : batch) st.alloc.requeue_block(part_of(pb), block_of(pb));
        if(st.stopped()) co_return tl::unexpected(make_error_code(errc::cancelled));
        co_return tl::expected<void,std::error_code>{};
      }
      auto& r = std::get<0>(raced);
      if(!r){
        for(auto& pb : batch) st.alloc.requeue_block(part_of(pb), block_of(pb));   // 整批未服务, 全部退回
        st.diag.debug(diag_cat::download, [&]{
          return fmt::format("{} block request failed after {}ms: {} (wrote {} blocks so far)",
                             diag_fmt::endpoint(source_endpoint), diag_fmt::ms_since(request_started),
                             diag_fmt::ec(r.error()), blocks_written);
        });
        co_return tl::unexpected(r.error());
      }
      blocks = std::move(*r);
    }
    st.diag.trace(diag_cat::download, [&]{
      return fmt::format("{} -> {}/{} blocks in {}ms", diag_fmt::endpoint(source_endpoint),
                         blocks.size(), batch.size(), diag_fmt::ms_since(request_started));
    });

    // 审计 C7 (留后续任务处理, 本任务只需不崩溃): 按 (start,end) 精确匹配把返回的 Block 对回
    // 批次里的 (part, block_in_part) —— accumulate_blocks 对每个"完成"区间回填的正是请求时的原始
    // start/end(见 c2c_connection.cpp consume_block/accumulate_blocks 末尾构造), 故精确匹配可靠,
    // 且不依赖返回顺序与批次顺序一致(批次中间某个区间提前 OUTOFPARTREQS 未被服务时, 后续区间仍可能
    // 正常送达, 顺序假设会误判)。未匹配到的项 = 对端未服务该区间, 标其 part 不可服务 + requeue,
    // 不致命、继续处理批次内其它已到达的块。
    //
    // F1: "批次只被服务了一部分"有两种成因, 必须区分对待:
    //   (a) 对端主动拒绝(OUTOFPARTREQS / 干脆少回几个区间) —— 这是"该 part 我这儿没有/不给",
    //       标记 servable=false 是对的, 否则会对着永远拒绝的区间空转。
    //   (b) 数据流中途沉默直到空闲超时(源半死) —— accumulate_blocks 现在会把已凑齐的区间照常
    //       返回(不再整批丢弃, 这正是 F1 的核心), 于是这种情况看起来也像"部分服务"。但把它当成
    //       (a) 处理会有害: 源并没有拒绝这些 part, 却被永久标记不可服务, 进而可能让本 worker 以
    //       io_error(terminal, 不重试)退出 —— 修复前它走的是 timed_out(transient, 会重连重试)。
    // 判据: 本次请求耗满了整个空闲预算 = 流真的沉默过。命中 (b) 时不标 servable, 已到达的块照常
    // 落盘(绝不丢弃), 未到达的退回队列, 最后以 timed_out 结束本次会话, 保持与修复前一致的分类。
    const bool stream_idled_out =
        blocks.size() < batch.size() &&
        (std::chrono::steady_clock::now() - request_started) >= block_idle_timeout;
    std::size_t next_unprocessed = batch.size();   // 若无提前退出, 视为"批次已全部处理完"
    bool early_exit = false;
    std::error_code early_ec;
    for(std::size_t i = 0; i < batch.size(); ++i){
      auto& pb = batch[i];
      auto it = std::find_if(blocks.begin(), blocks.end(), [&](const ed2k::peer::Block& b){
        return b.start == start_of(pb) && b.end == end_of(pb);
      });
      if(it == blocks.end()){
        if(!stream_idled_out) servable[part_of(pb)] = false;   // F1(b): 沉默 != 该 part 不可服务
        st.alloc.requeue_block(part_of(pb), block_of(pb));
        continue;
      }
      ed2k::peer::Block& b = *it;
      // C2 先验证后写入: AICH 启用时先拉 proof + verify_block, 通过才写盘;
      // 校验失败 requeue 同源重试, 超 max_retries 返回 block_corrupt 让该源退出 (块回队列, 他源可取)。
      if(aich_active){
        std::size_t pidx = part_of(pb);
        // 审计 C8: 先查 part 级缓存, 命中则跳过网络往返直接复用; 未命中 (本 part 首块) 才真正
        // request_aich_proof, 成功后写入缓存供本 part 后续块复用。proof 取自 cache 条目地址, 生命
        // 周期与 aich_proof_cache 一致(函数返回前不失效, unordered_map 的 emplace 不会使其它元素
        // 的引用失效)。
        const ed2k::peer::AICHRecoveryData* proof = nullptr;
        if(auto cit = aich_proof_cache.find(pidx); cit != aich_proof_cache.end()){
          proof = &cit->second;
        } else {
          auto rd = co_await conn.request_aich_proof(st.hash, *st.aich,
                                                     static_cast<std::uint16_t>(pidx), timeout);
          // 架构决策#4 (review 修复): 等 AICH proof 期间也可能中途收到 QUEUERANKING——
          // request_aich_proof 内部走 pump_until, 对 QUEUERANKING 早已映射为 errc::upload_queued
          // (c2c_connection.cpp pump_until)。与上方 request_blocks(_i64) 分支同款: 原样传播该错误
          // 给 peer_worker 的循环回 queue_wait_phase 重新排队, 而不是落入下面"校验失败"分支当作
          // 数据损坏计入 max_retries——否则会在重试耗尽后误判为 block_corrupt 放弃该源。批次里排在
          // 后面、尚未处理到的块在下面统一 requeue(不丢失)。
          if(!rd && rd.error() == make_error_code(errc::upload_queued)){
            st.alloc.requeue_block(part_of(pb), block_of(pb));
            early_ec = rd.error(); early_exit = true; next_unprocessed = i + 1; break;
          }
          // C3: "对端**生成不出**恢复数据"不是校验失败, 更不是坏源。eMule 对这种情况的标准应答
          // 是只含 file_hash 的 16 字节 OP_AICHANSWER, 由 decode_aich_answer 置 failed=true
          // (c2c_connection.cpp request_aich_proof 对该长度跳过回显 master 校验)。hash_mismatch
          // (对端回显了一个别的 master)一并按同一处置: 两者都表示"这个对端给不出可用的 proof"。
          // 处置 = **把这个源降级为不做 AICH, 继续正常下载**, 而不是走下面的"校验失败"分支
          // (requeue + ++retry, 三次后 block_corrupt 把一个健康源整个丢弃)。降级不削弱完整性:
          // AICH 只是块级的提前发现手段, 数据的真正保证始终是 PartFile 的逐 part MD4。
          // 对端答"没有 recovery data"是它的正常状态之一(它自己也可能还没算出 AICH), 静默跳过
          // 即可, 连接与该源照常保留。
          // 刻意**不写进 aich_proof_cache**: 缓存里只该有"能用的 proof"; 降级之后 aich_active 为
          // 假, 本轮及后续批次都不会再查它, 缓存一个不可用条目只会让语义变模糊。
          const bool aich_unusable =
              (rd && rd->failed) || (!rd && rd.error() == make_error_code(errc::hash_mismatch));
          if(aich_unusable){
            aich_active = false;
            st.diag.debug(diag_cat::peer, [&]{
              return fmt::format("{} AICH recovery data unavailable for part {}, downgrading this "
                                 "source to part-hash MD4 only", diag_fmt::endpoint(source_endpoint),
                                 pidx);
            });
          }
          // 只有拉取成功才写入缓存——失败(超时/连接错误/echoed master 不符等)不缓存坏条目,
          // proof 保持 nullptr, 下面按现有"校验失败"语义 requeue+计入 max_retries, 下次重试
          // (可能同源同块)会重新走一次真实 request_aich_proof, 而不是记住一个空/坏结果。
          if(rd && !rd->failed){
            auto ins_it = aich_proof_cache.emplace(pidx, std::move(*rd)).first;
            proof = &ins_it->second;
          }
        }
        // C3: 上面刚把该源降级(aich_active 已置假)时, 本块不再做 AICH 校验, 直接落盘由 part 级
        // MD4 兜底 —— 绝不能落进下面的"校验失败"分支, 那正是"健康源被当成坏源丢弃"的那条路。
        bool ok = !aich_active;
        if(aich_active && proof)
          ok = st.checker->verify_block(part_of(pb), block_of(pb), b.data,
                                        std::span<const ed2k::peer::AICHProofHash>(proof->hashes));
        if(!ok){
          st.alloc.requeue_block(part_of(pb), block_of(pb));
          if(++retry > max_retries){
            early_ec = make_error_code(errc::block_corrupt); early_exit = true; next_unprocessed = i + 1; break;
          }
          // 同源重下该块(已 requeue, next_blocks_for_parts 之后会再取到)——继续处理批次里
          // 已到达的下一块, 不能整批放弃(会丢弃已成功接收但尚未写盘的其它块数据)。
          continue;
        }
      }
      auto w = co_await st.pf.write_block_async(b.start, b.end, b.data, st.disk_ex);
      if(!w){
        // F6: block_corrupt = 该 part 凑满后的 MD4 校验没过。PartFile 此时已把整个 part 的记账
        // 清零(block_done 全 false + part_filled 归零, 见 part_file.cpp audit C1), BlockAllocator
        // 必须同步复位整个 part —— 否则只有当前这一块被退回队列, 而 alloc 里该 part 其余块仍是
        // done: 重下这一块后 mark_block_done 看到 done_ 全满就宣告整文件完成, 可 PartFile 那边
        // 字节根本没凑够、MD4 再没跑过, run() 末尾的 pf.complete() 门于是把整个任务判失败(用户
        // 看到的是"必须重启任务, 靠续传才能救回来")。复位后该 part 的全部块可以被任意源重下重验。
        if(w.error() == make_error_code(errc::block_corrupt)) st.alloc.reset_part(part_of(pb));
        else st.alloc.requeue_block(part_of(pb), block_of(pb));
        // audit A: 磁盘写入失败与源无关 —— 这块数据是好的, 是我方的盘写不进去。丢弃这个源换下
        // 一个只会把每个源都白白报废一遍(而且每次都要灌满一个 part 才发现)。就地终止整个任务,
        // 由 run() 收尾把 disk_error 如实返回给调用方(块已在上面 requeue, resume 时照常重下)。
        if(w.error() == make_error_code(errc::disk_error)) st.abort_fatal(w.error());
        // 写失败的两条分支(MD4 不符 / 回读失败)PartFile 那侧都会 reset_part —— 该 part 先前已
        // 落盘的字节全部作废, 进度必须随之如实回落(见 SharedState::sync_progress)。此处不区分
        // 错误码统一重取: done_bytes() 是纯函数, 记账没变时重取只是原值再上报一次, 无害。
        st.sync_progress();
        // MD4 判决本身由 PartFile 那侧记(它才知道是不符还是回读失败, 见 part_file.cpp);
        // 这里补记"于是这个源被怎么处理了", 两条合起来才是完整因果。
        st.diag.debug(diag_cat::download, [&]{
          return fmt::format("{} write_block failed for part {} block {}: {} ({})",
                             diag_fmt::endpoint(source_endpoint), part_of(pb), block_of(pb),
                             diag_fmt::ec(w.error()),
                             w.error() == make_error_code(errc::block_corrupt)
                                 ? "whole part reset" : "block requeued");
        });
        early_ec = w.error(); early_exit = true; next_unprocessed = i + 1; break;
      }
      st.sync_progress();
      ++blocks_written;
      bytes_written += (b.end - b.start);
      // 对端信用: 记"我们从该对端下载到的字节"(eMule GetDownloadedTotal), 它是 score_ratio 的
      // 分子 —— 不在这里记, 我方上传队列里所有对端的比值就恒退化成 1.0, 互惠排序形同虚设。
      // 记在写盘成功之后(而不是收到帧时): 与 bytes_written 同一口径, 空闲超时丢弃/整 part 重置
      // 白流的字节不算对端的功劳。对端没给 user hash(纯 eDonkey 客户端)时无从分账, 跳过。
      if(st.credits && peer_user_hash) st.credits->add_downloaded(*peer_user_hash, b.end - b.start);
      // 第一块是"这个源真的能供数据"的证据 —— 在此之前的一切(连上、握手、被接受)都还不算数。
      // 只报第一块(info), 其余走上面的批次级 trace, 否则一次下载几千行。
      if(blocks_written == 1) st.diag.info(diag_cat::download, [&]{
        return fmt::format("{} first block received ({} bytes, {}ms after first request)",
                           diag_fmt::endpoint(source_endpoint), b.end - b.start,
                           diag_fmt::ms_since(pull_t0));
      });
      if(st.alloc.mark_block_done(part_of(pb), block_of(pb))){
        // 整文件已完成: 批次里不可能还有其它尚未标 done 的块(它们此刻仍是本 worker 独占的本地
        // 状态, complete() 扫描到它们为 false 就不会在此提前返回 true)——无需继续本批次。
        st.mark_complete();
        break;
      }
      retry = 0;   // 成功一块, 重置同源重试计数
    }
    if(early_exit){
      // 提前退出前尚未轮到处理的批次剩余项(若有)也必须 requeue —— 否则这些已从 pending_ 弹出、
      // 但从未写盘也从未 requeue 的块会永久丢失(既不在 done_ 也不在 pending_ 里)。
      for(std::size_t j = next_unprocessed; j < batch.size(); ++j)
        st.alloc.requeue_block(part_of(batch[j]), block_of(batch[j]));
      co_return tl::unexpected(early_ec);
    }
    // F1(b): 已到达的块此刻都已落盘, 未到达的都已退回队列 —— 现在才把"流沉默过"如实上报,
    // 让 peer_worker 按 transient 重连重试该源(st.complete 时不报: 文件已下完, 无谓失败)。
    if(stream_idled_out && !st.complete){
      // F1(b) 的那条路径。它与"对端拒绝该 part"长得很像但成因完全不同(源半死 vs 源不给),
      // 而两者的处置也不同(前者退避重连, 后者标 part 不可服务), 故必须能在日志里区分开。
      st.diag.debug(diag_cat::download, [&]{
        return fmt::format("{} block stream went idle for {}ms, ending session as timed_out "
                           "(wrote {} blocks / {} bytes)", diag_fmt::endpoint(source_endpoint),
                           diag_fmt::as_ms(block_idle_timeout), blocks_written, bytes_written);
      });
      co_return tl::unexpected(make_error_code(errc::timed_out));
    }
  }
  st.diag.debug(diag_cat::download, [&]{
    return fmt::format("{} block session done: {} blocks / {} bytes in {}ms",
                       diag_fmt::endpoint(source_endpoint), blocks_written, bytes_written,
                       diag_fmt::ms_since(pull_t0));
  });
  co_return tl::expected<void,std::error_code>{};
}

// P0 架构决策#3: 排队等待循环。start_upload/accumulate_blocks/AICH proof 等待中途都可能得到
// UploadQueued/errc::upload_queued(见 c2c_connection.cpp 的 accumulate_blocks 中途降级, 与本文件
// pull_blocks_phase AICH 分支对 request_aich_proof 的同款传播, 均属架构决策#4)——本函数
// 统一处理"保持 TCP 连接、等到真正被接受(或彻底放弃)为止"这一段。
//
// 每轮循环并发等待两类事件之一(architecture decision #3 的"TWO events"): (a) TCP 帧: 用
// conn.wait_upload_outcome(peer_reask_interval) 等到下一个 ACCEPTUPLOADREQ/新 QUEUERANKING/错误,
// 或干等满 peer_reask_interval 收不到任何东西(超时)。peer_reask_interval 生产默认
// peer::kReaskInterval(60s, 见调用方 run()/peer_worker 的参数默认值), 测试可传短值避免真实
// 等待(P2c A8 engine-to-engine 测试用此缩短排队保活周期)。(b) 若 (a) 超时且源通告了 UDP 端口
// (source_udp_port!=0), 串行化(架构决策#1, 经 ReaskGate)发起一次 reask_source, 同时不放弃 TCP
// 监听——用 awaitable_operators 的 || 竞速"继续等 TCP"和"这次 reask", 让 ACCEPTUPLOADREQ 若恰好
// 在 reask 往返期间到达也能被立刻捕捉; reask 自身的预算(kReaskCallTimeout)严格小于竞速中 TCP
// 侧的预算(kReaskCallTimeout+kReaskRaceMargin), 故 TCP 分支只可能因为"真收到帧"胜出, 不会因自己
// 的超时抢先吃掉 reask 的结果(见 kReaskRaceMargin 注释)。source_udp_port==0(纯 eDonkey 对端/
// mule 扩展协商失败, 见 Task 2)时无法探活, 只能纯被动继续等 TCP。
//
// 存活总上限 kQueueWaitMax(架构决策#2 第③层)独立于 per-op 快超时, 每当任何 inbound(新排名/
// reask 有响应)到来就刷新——只有连接真正沉默/死掉才会触发, 返回 errc::timed_out。
// st.stop/取消在每轮循环边界检查(与既有 pull_blocks_phase/run_task 的协作式取消模型一致, 见
// download.cpp/session.cpp 现有 st.stopped() 用法), 返回 errc::cancelled(不是 timed_out)。
//
// 退出条件汇总: ACCEPTUPLOADREQ → 成功返回(调用方转下载); QUEUEFULL(TCP 侧或 reask 侧) →
// 放弃该源(errc::upload_queued, 瞬时性, Task 6 可重试); kQueueWaitMax 耗尽 → errc::timed_out;
// st.stop/取消 → errc::cancelled; 连接层面真实错误(如 connection_closed) → 原样放弃该源。
static boost::asio::awaitable<tl::expected<void,std::error_code>>
queue_wait_phase(ed2k::peer::C2CConnection& conn, SharedState& st,
                 std::uint16_t source_udp_port, IPv4 source_ip,
                 std::chrono::milliseconds peer_reask_interval,
                 const server::SourceEndpoint& source_endpoint) {
  using namespace boost::asio::experimental::awaitable_operators;
  using clock_type = std::chrono::steady_clock;
  auto liveness_deadline = clock_type::now() + kQueueWaitMax;
  const auto reask_ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v4(source_ip.host()), source_udp_port);

  // 分类一次 UploadOutcome 结果: Accepted → 有定论(成功); Queued → 刷新存活期, 无定论(继续等);
  // 错误且为 timed_out → 无定论(本轮静默, 交给调用方决定下一步); 其它错误 → 有定论(放弃该源)。
  auto classify = [&](tl::expected<ed2k::peer::UploadOutcome,std::error_code>& outcome)
      -> std::optional<tl::expected<void,std::error_code>> {
    if(!outcome){
      if(outcome.error() == make_error_code(errc::timed_out)) return std::nullopt;
      // eMule/aMule 不为排队中的下载方保持 TCP 连接(空闲约 40s 即主动断开, CONNECTION_TIMEOUT)。
      // 因此排队等待期间的 connection_closed 是协议常态, 不代表源失效——转成 upload_queued(瞬时,
      // 由 peer_worker 按 kReaskInterval 间隔重连重问), 避免其用短退避立即重连重发 STARTUPLOADREQ:
      // 那会被对端判为 aggressive 并封禁, 排队位置清零、永不轮到上传槽(见 peer_reask.hpp 注释)。
      if(outcome.error() == make_error_code(errc::connection_closed))
        return tl::unexpected(make_error_code(errc::upload_queued));
      return tl::unexpected(outcome.error());
    }
    if(std::holds_alternative<ed2k::peer::UploadAccepted>(*outcome))
      return tl::expected<void,std::error_code>{};
    // P2c A7: 对端队列已满(见 UploadOutcome::UploadQueueFull)——与 UDP reask 侧的 QUEUEFULL 同一
    // 语义, 放弃该源(瞬时性, errc::upload_queued, Task 6 编排监督可稍后重试), 不当作"继续排队"。
    if(std::holds_alternative<ed2k::peer::UploadQueueFull>(*outcome))
      return tl::unexpected(make_error_code(errc::upload_queued));
    liveness_deadline = clock_type::now() + kQueueWaitMax;   // Queued: 收到新排名, 刷新存活期
    // 排名变化是"排队到底有没有在推进"的唯一信号 —— 排名长期不动 = 这个源等下去也没用。
    // 频率受 peer_reask_interval(生产 600s)约束, 一次下载至多几十条, 放 debug。
    st.diag.debug(diag_cat::queue, [&]{
      return fmt::format("{} queue rank update -> {}", diag_fmt::endpoint(source_endpoint),
                         std::get<ed2k::peer::UploadQueued>(*outcome).rank);
    });
    return std::nullopt;
  };

  // 完成/取消监视协程: 整文件已被其它源下完(alloc.complete)或用户取消时, 打断长达
  // peer_reask_interval(生产 600s)的帧等待——否则文件下完后, 仍在排队的 worker 会把
  // run() 的收尾拖满一整个等待周期, 上层任务状态迟迟不能转"已完成"。250ms 轮询粒度
  // 与 cancellable_wait 的切片检查同精神。
  auto completion_watch = [&st]() -> boost::asio::awaitable<void> {
    boost::asio::steady_timer timer(co_await boost::asio::this_coro::executor);
    for(;;){
      if(st.stopped() || st.alloc.complete()) co_return;
      timer.expires_after(std::chrono::milliseconds(250));
      co_await timer.async_wait(boost::asio::use_awaitable);
    }
  };

  for(;;){
    if(st.stopped()) co_return tl::unexpected(make_error_code(errc::cancelled));
    if(st.alloc.complete()) co_return tl::expected<void,std::error_code>{};   // 文件已下完: 和平退出
    if(clock_type::now() >= liveness_deadline) co_return tl::unexpected(make_error_code(errc::timed_out));

    auto waited = co_await (conn.wait_upload_outcome(peer_reask_interval) || completion_watch());
    if(waited.index() == 1){
      // 监视胜出: 取消或文件完成。取消由循环顶判定; 完成 -> 和平退出(run_source_session 的
      // pull_blocks 对 alloc.complete 立即返回成功, worker 正常收尾)。
      continue;
    }
    auto& tcp_result = std::get<0>(waited);
    if(auto done = classify(tcp_result)) co_return *done;
    if(tcp_result) continue;                 // Queued(已刷新存活期): 直接下一轮, 不必 reask
    // 走到这里 = 本轮 kReaskInterval 内 TCP 静默无新帧(tcp_result 持有 timed_out)。
    if(source_udp_port == 0) continue;        // 纯 TCP 被动: 无法探活, 只能继续等下一个 kReaskInterval
    // 反封禁: 与另外两个文件请求发出点(常驻 queued_reask_supervisor 的 UDP reask、
    // run_source_session 的 TCP STARTUPLOADREQ)共用同一份 per-peer 相位记账 —— 三条路径都要
    // 经这道闸, 对同一对端的文件请求间隔才恒 >= peer_reask_interval(生产 600s > eMule
    // MIN_REQUESTTIME 590s)。拿不到配额说明刚刚才有别的路径替我们发过, 本轮跳过继续被动等 TCP。
    if(!st.take_file_request_slot(source_endpoint, peer_reask_interval)){
      // 账本挡下(问题 5): 刚刚有别的路径(常驻 UDP 循环 / worker 的 TCP STARTUPLOADREQ)替我们
      // 发过了。本轮跳过是**正确行为**而非故障, 但它解释了"为什么这个 worker 看起来什么都没做"。
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} reask skipped: ledger holds phase for another {}ms",
                           diag_fmt::endpoint(source_endpoint),
                           diag_fmt::as_ms(st.file_request_wait(source_endpoint)));
      });
      continue;
    }

    auto guard = co_await reask_gate_acquire(st.reask_gate);   // 架构决策#1: 串行化
    auto race = co_await (conn.wait_upload_outcome(kReaskCallTimeout + kReaskRaceMargin)
                       || peer::reask_source(st.reask_sock, reask_ep, st.hash, kReaskCallTimeout));
    (void)guard;   // 仅靠析构释放令牌, 变量本身不再读取

    if(race.index() == 0){
      auto& tcp2 = std::get<0>(race);
      if(auto done = classify(tcp2)) co_return *done;
      continue;   // Queued(已刷新)或理论不可达的 timed_out(见上方竞速预算注释)——继续下一轮
    }
    auto& reask_outcome = std::get<1>(race);
    if(std::holds_alternative<peer::ReaskRank>(reask_outcome)){
      liveness_deadline = clock_type::now() + kQueueWaitMax;   // 收到 REASKACK: 刷新存活期
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} reask -> REASKACK rank={}", diag_fmt::endpoint(source_endpoint),
                           std::get<peer::ReaskRank>(reask_outcome).rank);
      });
      continue;
    }
    if(std::holds_alternative<peer::ReaskQueueFull>(reask_outcome)){
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} reask -> QUEUEFULL, dropping source",
                           diag_fmt::endpoint(source_endpoint));
      });
      co_return tl::unexpected(make_error_code(errc::upload_queued));   // 队列已满: 放弃该源
    }
    if(std::holds_alternative<peer::ReaskFileNotFound>(reask_outcome)){
      st.diag.debug(diag_cat::queue, [&]{
        return fmt::format("{} reask -> FILENOTFOUND, retiring source",
                           diag_fmt::endpoint(source_endpoint));
      });
      // 对端明说"我这儿没有这个文件"。这与队列满不是一回事: 队满还值得等, 这个不值得 ——
      // 按 file_not_found 处置(peer_worker 会把它放进死源表按 45min 档冷却复活, 而不是永久除名:
      // 对端稍后开始下同一个文件是常态)。
      co_return tl::unexpected(make_error_code(errc::file_not_found));
    }
    st.diag.debug(diag_cat::queue, [&]{
      return fmt::format("{} reask -> no answer (peer silent, still waiting)",
                         diag_fmt::endpoint(source_endpoint));
    });
    // ReaskUnavailable: 非致命, 未证实源仍存活, 不刷新存活期, 继续被动等待。
  }
}

// P0-5: 对端回连之后等 OP_ACCEPTUPLOADREQ 的预算。eMule 的 CUpDownClient::ConnectionEstablished
// 在连接建立(即收到我方 HELLOANSWER)的同一轮就把 ACCEPTUPLOADREQ 发出来(US_CONNECTING/
// US_WAITCALLBACK 且 IsDownloading(this) 分支), 而我方收到该包就该立即转入请求块 —— 所以这一步
// 只需要"一个 RTT + 余量"的短预算, 不必是完整的 peer_op_timeout。
// 短预算同时限住了 IP 误匹配的代价: 一条被本 worker 的 waiter
// 误接走的陌生入站(它其实是来下载我们分享的文件的)最多让本 worker 空等这么久。
inline constexpr std::chrono::milliseconds kCallbackAcceptTimeout{10000};

// 单次"已建立连接"会话(Task 6 从原 peer_worker 抽出): start_upload → (若 Queued, 排队等待直到
// 被接受或放弃, 见 queue_wait_phase) → AICH master 协商 (per-worker) → 按 next_block_for_parts
// (has_part) 取块 (仅请求对端有该 part 的块) → request_blocks → AICH verify (若启用) →
// write_block → mark_done; 若中途被源重新打回排队(errc::upload_queued, 架构决策#4), 回到排队
// 等待循环而不是判该源失败。返回"这次连接尝试"的最终结果——成功(含"文件已被其它源下完, 我这
// 份工作无需再做"这种和平退出)或失败错误码。抽出后, peer_worker 的外层重连重试循环(Task 6)
// 只需要在每次尝试前调用 setup_source_phase(全新连接)+ 本函数, 不必复制一份控制流。
// F6(slot 形参): 排队等待期间必须交还并发连接名额, 见下方 queued_wait 注释。可为 nullptr
// (未接入名额管理的调用方), 此时退化为改动前的行为。
//
// P0-5(already_accepted): 本次会话由"对端轮到我们时主动回连"发起时为 true —— 见 peer_worker
// 退避处的长注释。此时**不发** STARTUPLOADREQ、**不推进**反封禁账本, 只等对端紧随握手而来的
// OP_ACCEPTUPLOADREQ(预算见 kCallbackAcceptTimeout)。
static boost::asio::awaitable<tl::expected<void,std::error_code>>
run_source_session(ed2k::peer::C2CConnection& conn, SharedState& st, std::vector<bool> fs_parts,
                   std::uint16_t source_udp_port, IPv4 source_ip,
                   std::chrono::milliseconds timeout, std::chrono::milliseconds block_idle_timeout,
                   std::size_t max_retries,
                   std::chrono::milliseconds peer_reask_interval,
                   ConnectionSlot* slot,
                   const server::SourceEndpoint& source_endpoint,
                   // C4/credits: 握手拿到的对端能力与身份。按引用与 source_endpoint 同款 ——
                   // 它们指向 peer_worker 帧里的 PeerSetup, 生命周期覆盖本函数全程。
                   bool peer_supports_aich,
                   const std::optional<UserHash>& peer_user_hash,
                   bool already_accepted = false){
  // LowID 源的 endpoint.id 是服务器分配的编号而**不是**地址(见 server/messages.hpp low_id()),
  // 于是调用方算出来的 source_ip = IPv4::from_wire(id) 指向一台与该对端毫无关系的主机。对这类
  // 源一律按"没有 UDP 端点"处理(与 udp_port==0 的纯 eDonkey 对端同一条纯 TCP 被动等待路径),
  // 既不在 queue_wait_phase 里往错误地址发 reask, 也不把它登记进常驻保活表 —— 详见
  // SharedState::note_queued_source 的 (b) 项注释。
  const std::uint16_t reask_udp_port = source_endpoint.low_id() ? std::uint16_t{0} : source_udp_port;
  // F6: 排队等待包装。排队不是"正在连接"也不是"正在传输"(只有这两态才占名额, 见 download.hpp
  // kDefaultMaxPeerConnections 的口径说明), 因此进入排队等待前交还名额, 让位给还没连上的源;
  // 排队本身是 eD2k 的常态, 不交还的话一批"只是在排队"的源会把全部名额占死。
  // 被接受(queue_wait_phase 成功返回)之后无条件重新占用 —— 此刻必须立刻发 REQUESTPARTS, 让它
  // 再去排队等名额会被对端判为不请求而收回槽位(理由见 download.hpp kDefaultMaxPeerConnections)。
  //
  // F4: 同时把该源登记进**与连接无关**的排队保活表(SharedState::queued_reask)。登记刻意不在
  // queue_wait_phase 返回时注销 —— 对端断开 TCP 之后我们正是靠常驻 UDP 循环维持排队位置, 那
  // 才是最需要它的时候。只有真正被接受(转入下载)时才注销。
  auto queued_wait = [&]() -> boost::asio::awaitable<tl::expected<void,std::error_code>> {
    if(slot) slot->release();
    st.note_queued_source(source_endpoint, source_ip, reask_udp_port);
    st.enter_queued_state();
    // 埋点(排队, 问题 3): 进出排队各一条。reask_udp_port==0 单独标出 —— 那意味着该源的排队保活
    // 结构性不可用(纯 eDonkey 对端, 或 LowID 源的 id 根本不是地址), 排队位置只能靠对端不主动
    // 断 TCP 来维持, 是"排着排着就归零"的高发场景。
    const auto q0 = std::chrono::steady_clock::now();
    st.diag.debug(diag_cat::queue, [&]{
      return fmt::format("{} entering upload queue (reask_udp_port={}{})",
                         diag_fmt::endpoint(source_endpoint), reask_udp_port,
                         reask_udp_port == 0 ? ", keep-alive unavailable" : "");
    });
    auto r = co_await queue_wait_phase(conn, st, reask_udp_port, source_ip, peer_reask_interval,
                                       source_endpoint);
    st.leave_queued_state();
    if(r){
      st.forget_queued_source(source_endpoint);   // 已被接受: 不再需要排队保活
      if(slot) slot->take(st);                    // 立即恢复计数(允许短暂超出上限)
    }
    // 从排队里被放行是整条流水线上最关键的一次状态跃迁(在此之前一个字节都下不到), 故记 info。
    if(r) st.diag.info(diag_cat::queue, [&]{
      return fmt::format("{} left queue: accepted after {}ms", diag_fmt::endpoint(source_endpoint),
                         diag_fmt::ms_since(q0));
    });
    else st.diag.debug(diag_cat::queue, [&]{
      return fmt::format("{} left queue after {}ms: {}", diag_fmt::endpoint(source_endpoint),
                         diag_fmt::ms_since(q0), diag_fmt::ec(r.error()));
    });
    co_return r;
  };

  tl::expected<peer::UploadOutcome,std::error_code> upload;
  if(already_accepted){
    // P0-5: 对端主动回连 = 它已经在给我们发槽(eMule ConnectionEstablished 的
    // US_CONNECTING/US_WAITCALLBACK 分支: IsDownloading(this) 为真就直接送 OP_ACCEPTUPLOADREQ)。
    // 这里**绝不能**再走 start_upload_phase:
    //   (a) REQUESTFILENAME + STARTUPLOADREQ 里的 OP_SETREQFILEID 是一次全新的**文件请求**,
    //       会撞上 eMule CheckForAggressiveRequests 的 MIN_REQUESTTIME(590s)下限并累计计分;
    //   (b) 对端此刻等的是我方的 OP_REQUESTPARTS, 多问一遍文件只是白费一个往返, 期间它很可能
    //       已经因为"给了槽却不请求"把槽收回。
    // 同理**不 commit_file_request**: 被动接受一条回连, 我方一个文件请求都没发出去, 账本不该
    // 被推进(推进了反而会把常驻 UDP 保活与下一次 TCP 重连一起再锁 600s)。
    upload = co_await abortable<peer::UploadOutcome>(
        st, conn.wait_upload_outcome(std::min(timeout, kCallbackAcceptTimeout)));
  } else {
    // 反封禁: 在这里推进本对端的"文件请求"相位。STARTUPLOADREQ 在 eMule 眼里与 UDP REASKFILEPING
    // 同属"文件请求", 三个发出点共用 SharedState::file_request_log 这唯一一份记账(理由见
    // take_file_request_slot / try_reserve_file_request)。配额早在 peer_worker 拨号之前就已经
    // 预留好, 两条 UDP 路径在此期间会自行让路, 所以这里是无条件 commit 而不是再抢一次。
    // 推进点放在 start_upload_phase 之前(它内部先发一个可选的 REQUESTFILENAME 再发
    // STARTUPLOADREQ): 略微保守一点, 方向正确。
    st.commit_file_request(source_endpoint, peer_reask_interval);
    // abortable: 单次 STARTUPLOADREQ 的等待上限是 peer_op_timeout(生产 30s)。文件被别的源下完
    // (或用户取消)之后再干等它, 就是 run() 收尾时那段"进度满格却仍显示下载中"的时间。见 abortable。
    upload = co_await abortable<peer::UploadOutcome>(st, start_upload_phase(conn, st.hash, timeout));
  }
  // 埋点(问题 3 的核心一问: "对方回的是 ACCEPTUPLOADREQ 还是 QUEUERANKING, 排名多少")。
  // 这是整个 eD2k 下载最有诊断价值的一条 —— "多连接 0 速度"几乎总能在这里被一眼定性:
  // 全是 Queued{rank=大数} = 源都在排队(要等), 全是 QUEUEFULL = 源队列满(该换源),
  // 有 Accepted 却仍 0 速度 = 问题在块传输而不是在接入。
  const char* const upload_step = already_accepted ? "callback slot" : "start_upload";
  if(!upload){
    st.diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} {} failed: {}", diag_fmt::endpoint(source_endpoint), upload_step,
                         diag_fmt::ec(upload.error()));
    });
    co_return tl::unexpected(upload.error());
  }
  st.diag.debug(diag_cat::peer, [&]{
    if(std::holds_alternative<peer::UploadAccepted>(*upload))
      return fmt::format("{} {} -> ACCEPTUPLOADREQ", diag_fmt::endpoint(source_endpoint), upload_step);
    if(const auto* q = std::get_if<peer::UploadQueued>(&*upload))
      return fmt::format("{} {} -> QUEUERANKING rank={}",
                         diag_fmt::endpoint(source_endpoint), upload_step, q->rank);
    return fmt::format("{} {} -> QUEUEFULL", diag_fmt::endpoint(source_endpoint), upload_step);
  });
  // TCP 上这条现在**不可达**: eMule 的 TCP 命名空间没有 OP_QUEUEFULL(0x93 在那里是
  // MULTIPACKETANSWER), pump_until_upload_result 因此已不再产出 UploadQueueFull, 我方上传侧也改回
  // 按标准答 QUEUERANKING。分支保留是为了让 UploadOutcome 这个 variant 对协议保持完整描述, 且
  // UDP reask 侧真实存在的 QUEUEFULL(peer_reask.cpp 的 ReaskQueueFull)语义与此处一致 —— 一旦哪天
  // 把 UDP 结果并进同一个 outcome, 这里不需要改。
  if(std::holds_alternative<peer::UploadQueueFull>(*upload))
    co_return tl::unexpected(make_error_code(errc::upload_queued));
  if(std::holds_alternative<peer::UploadQueued>(*upload)){
    auto waited = co_await queued_wait();
    if(!waited) co_return tl::unexpected(waited.error());
  } else if(already_accepted){
    // P0-5: 回连领槽成功。与 queued_wait 被接受时的收尾同款 —— 注销排队保活登记(已经在传输的
    // 源再往它的 UDP 端口打 REASKFILEPING 只会白占那份唯一的 per-peer 文件请求配额)。名额不必
    // 在这里 take: 调用方(peer_worker 的回连分支)在进入本函数之前就已经无条件占好了。
    st.forget_queued_source(source_endpoint);
    // 与 queued_wait 里"left queue: accepted"同级(info): 这是整条流水线上最关键的一次状态跃迁,
    // 而且它回答的正是真网实测里那个"排了几小时的队到底有没有轮到过我们"。
    st.diag.info(diag_cat::queue, [&]{
      return fmt::format("{} left queue: accepted via peer callback",
                         diag_fmt::endpoint(source_endpoint));
    });
  }

  // AICH master-hash 协商同样是一次 peer_op_timeout 量级的等待, 理由同上。
  bool aich_active = false;
  {
    using namespace boost::asio::experimental::awaitable_operators;
    auto negotiated = co_await (negotiate_aich_phase(conn, st, peer_supports_aich, timeout)
                                || abort_watch(st));
    if(negotiated.index() == 1) co_return tl::unexpected(make_error_code(errc::cancelled));
    aich_active = std::get<0>(negotiated);
  }
  for(;;){
    // fs_parts 不 move: 中途被打回排队后, 循环回来还要再用同一份初始 FILESTATUS 位图重新构建
    // servable(见 pull_blocks_phase 内 normalize_file_status_parts); 值拷贝成本低(bool 位图)。
    // aich_active 按引用传入: C3 的降级要跨这层循环留住(见 pull_blocks_phase 的形参注释)。
    auto pulled = co_await pull_blocks_phase(conn, st, fs_parts, aich_active, timeout,
                                             block_idle_timeout, max_retries, source_endpoint,
                                             peer_user_hash);
    if(pulled) co_return tl::expected<void,std::error_code>{};
    if(pulled.error() != make_error_code(errc::upload_queued)) co_return tl::unexpected(pulled.error());
    // 中途被源打回排队 (架构决策#4, accumulate_blocks 新识别的信号): 回排队等待循环而非直接放弃
    // 该源。此路径未解出具体新排名(保持 accumulate_blocks 改动最小化), queue_wait_phase 不需要
    // 排名输入, 无影响。
    auto requeued = co_await queued_wait();
    if(!requeued) co_return tl::unexpected(requeued.error());
    // 重新被接受: 循环回去继续 pull_blocks_phase(同一连接/文件, aich_active 不变无需重新协商)。
  }
}

// Task 6: spawn_worker/source_reask_supervisor/peer_worker 共用的"整次下载不变"配置打包。
// MultiSourceDownload::Impl 是私有嵌套类型(仅类自身与友元 Builder 可见), 本文件里的自由函数不能
// 直接引用它——用这个小结构体收敛这几个调用点的公共字段。全部字段按值持有(shared_ptr/
// optional<reference_wrapper> 拷贝代价低), 因此可以安全地按值发给协程帧长期持有。
// peer_reask_interval(P2c A8 新增): 同属"整次下载不变"的配置, 直接放进本结构体而非像
// reconnect_backoff 那样另开一个直传参数——这样各调用点都不必逐一新增实参, 只需在 run() 构造
// wc 时填一次。SX2 源交换(本次改动)让 peer_worker 也需要这一整套字段(它要能自己 spawn 新
// worker), 于是 peer_worker 从原先摊平的一长串形参改为直接接收本结构体, 参数表反而更短——
// P0 的 block_idle_timeout / dead_source_cooldown 也因此不再另开形参, 直接从 wc 读。
struct WorkerContext {
  boost::asio::any_io_executor ex;
  std::optional<std::reference_wrapper<ed2k::server::ServerConnection>> server_conn;
  std::optional<std::reference_wrapper<ed2k::peer::InboundListener>> listener;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level;
  ed2k::peer::ObfuscationPolicy obfuscation_policy;
  std::optional<UserHash> local_user_hash;
  std::chrono::milliseconds peer_reask_interval;
  // F1: 块数据流的空闲超时(见 peer::kBlockStreamIdleTimeout)。与 timeout(单次 RPC 上限)是两回事,
  // 故单独一项而非复用——同属"整次下载不变"的配置, 放这里让所有 spawn_worker 调用点都不必新增实参。
  std::chrono::milliseconds block_idle_timeout;
  // F2: 死源冷却基准值(见 download.hpp kDeadSourceCooldown), 同属"整次下载不变"的配置。
  std::chrono::milliseconds dead_source_cooldown;
  DownloaderIdentity identity;   // 对源通告的自身身份(client_id/server/tcp_port/reask udp 端口)
  // Kad 周期补源(冷启动修复): source_reask_supervisor 每轮 find_sources 用的查询实例, 与
  // Impl::kad_network 同一引用(调用方注入的 ephemeral 查询节点, 生命周期由调用方保证覆盖
  // run() 全程)。为空 = 未启用 Kad, 监督的 Kad 补源块整体跳过。
  std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network;
  // 诊断事件落点(见 ed2k/util/diag.hpp)。WorkerContext 整体按值发给每个 peer_worker 协程帧, 因此
  // DiagSink 必须是廉价可拷贝的 —— 它内部持 shared_ptr, 一次拷贝只是引用计数 +1, 不复制
  // std::function(否则每 spawn 一个 worker 就是一次堆分配, 而 worker 可以有一两百个)。
  DiagSink diag;
};

// peer_worker/spawn_worker 互相调用(worker 经 SX2 源交换合并到新源后要自己 spawn 新 worker),
// 故此处前置声明; 定义分别在下方与 source_reask_supervisor 之前。
static boost::asio::awaitable<void>
peer_worker(WorkerContext wc, ed2k::peer::PeerIdentity source,
            std::optional<ed2k::peer::C2CConnection> pre_conn, std::vector<bool> pre_parts,
            std::uint16_t pre_udp_port, bool pre_supports_sx2, bool pre_supports_aich,
            std::optional<UserHash> pre_user_hash, SharedState& st,
            std::vector<ed2k::peer::PeerIdentity>& known_sources,
            std::chrono::milliseconds timeout, std::size_t max_retries,
            std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch);
static void
spawn_worker(const WorkerContext& wc, const ed2k::peer::PeerIdentity& source, SharedState& st,
            std::vector<ed2k::peer::PeerIdentity>& known_sources,
            std::chrono::milliseconds timeout, std::size_t max_retries,
            std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch,
            std::optional<ed2k::peer::C2CConnection> pre_conn,
            std::vector<bool> pre_parts, std::uint16_t pre_udp_port, bool pre_supports_sx2,
            bool pre_supports_aich, std::optional<UserHash> pre_user_hash);

// P0-5: 排队退避期间"等对端回连来发槽"的等待器。
//
// 症状(修复前): eMule/aMule 不为排队中的下载方保持 TCP(空闲约 40s 即断, CONNECTION_TIMEOUT),
// 轮到我们时它**主动回连**并在握手后立刻发 OP_ACCEPTUPLOADREQ(CUpDownClient::ConnectionEstablished
// 的 US_CONNECTING/US_WAITCALLBACK 分支)。而我方 worker 在退避期(max(reconnect_backoff,
// peer_reask_interval), 生产 600s)里**没有登记任何 waiter**, 于是那条回连在
// InboundListener::route() 里落到第 3 步被分享上传 sink 吞掉(无 sink 时第 5 步直接丢弃),
// ACCEPTUPLOADREQ 无人消费; 对端等不到 REQUESTPARTS 就收回槽并把我们移出队列 —— 排几小时的队
// 系统性作废, 只有恰好在我方 600s 周期重拨的那次会话里被当场接受才拿得到槽。
// 正确的形状: 监听端口 accept 到的入站连接要能被认领回**正在等这个源**的下载, 收到
// OP_ACCEPTUPLOADREQ 就地转入请求块 —— 而不是把它当成一条纯粹的上传服务连接。
//
// 【为什么不改 route() 的优先级】route() 的第 2 步(按来源 IP 匹配 waiter)本来就排在上传 sink
// 之前(inbound_listener.cpp 的 1-5 顺序), 所以只要排队中的 worker 在退避期间登记一个 waiter,
// 回连自然被路由过来, 分诊器一个字节都不用改。
//
// 【身份判据】同时给出两项(route 先试 client_id 再试 IP):
//   - expected_client_id = source.endpoint.id。HighID 源的 client_id 就是它的 IP 网络序, 与
//     endpoint.id 恒等, 是**强**判据; LowID 源的 endpoint.id 是服务器编号, 对端回连时 HELLO
//     里如实带的也正是这个编号, 同样精确。二者不可能撞车(low_id() 的判据是 id<0x1000000,
//     HighID 的 id 恒 >= 0x1000000)。
//   - expected_ip 仅对 HighID 源给出(LowID 的 endpoint.id 不是地址, 见 note_queued_source 的
//     (b) 项), 用于兜住"对端没连服务器 -> HELLO.client_id==0 -> 第 1 步被跳过"的常见情形。
// 【误匹配的代价】同一 IP 可能同时是别的任务的源, 也可能有陌生对端(来下载我们分享的文件)连入。
// route 的 IP waiter 是先到先得, 于是一条不相干的入站可能被本 worker 吃掉: 它握完手不会发
// ACCEPTUPLOADREQ, run_source_session 至多空等 kCallbackAcceptTimeout 就以 timed_out 收场,
// worker 回到既有的重试/退避循环 —— 有界、不会永久卡住; 代价是那一条入站上传请求丢失一次
// (对端会重连)。这是本修复刻意接受的取舍。
//
// 返回 nullopt = 这段退避里没等到回连(含 listener 已关闭等提前失败: 那时把退避剩下的时间补齐
// 再返回, **绝不能**让一次早失败把 590s 反封禁下限的退避提前结束)。
static boost::asio::awaitable<std::optional<ed2k::peer::C2CConnection>>
await_upload_slot_callback(SharedState& st, const WorkerContext& wc,
                           const server::SourceEndpoint& ep, IPv4 source_ip,
                           std::chrono::milliseconds budget){
  const auto t0 = std::chrono::steady_clock::now();
  std::optional<std::uint32_t> expected_id;
  if(ep.id != 0) expected_id = ep.id;
  std::optional<IPv4> expected_ip;
  if(!ep.low_id()) expected_ip = source_ip;
  auto acc = co_await wc.listener->get().accept_peer(budget, expected_id, expected_ip);
  if(acc){
    st.diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} inbound callback accepted after {}ms of backoff",
                         diag_fmt::endpoint(ep), diag_fmt::ms_since(t0));
    });
    co_return std::optional<ed2k::peer::C2CConnection>(std::move(*acc));
  }
  const auto used = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0);
  if(used < budget) co_await cancellable_wait(st, wc.ex, budget - used);
  co_return std::nullopt;
}

// F1: 向一批服务器 UDP 端点**并行**发 GLOBGETSOURCES2, 返回所有应答里的源(未去重, 交给
// merge_new_sources 的既有去重口径处理)。
// 并行而非逐台顺序: 20 台 * per-server 超时的顺序阻塞会把监督卡在这一步上, 期间它既不能响应
// 取消/完成、也做不了 Kad 补源与死源复活; 并行之后整轮耗时收敛到一个 timeout。
// 每台服务器各自一个临时 UdpServerConnection(各自独立 socket) —— 与 Session::run_task 里
// ephemeral Kad 节点同一思路, 不复用/不共享任何既有单读者 socket, 天然满足 UdpServerConnection
// 的单读者约束。单台超时/协议错误只丢弃该台结果, 不影响其余。全部子协程与父协程同在网络线程
// 上跑, 对共享 out 的写入无竞争。
//
// 等待可被 st.stopped()/alloc.complete() 打断(本轮结果一并丢弃)。改动前这里是"收满 N 个完成
// 令牌才返回"的**硬 barrier**, 签名里连 SharedState& 都没有: 用户点关闭/暂停/取消之后,
// supervisor 仍要陪最慢的那一台服务器走完整个超时, 期间既不发 done_ch 令牌也不清
// supervisor_active -> run() 的收尾循环收敛不了 -> 宿主 3s drain 到期强制 io_context::stop()
// -> run() 走不到 st.pf.save_met(), 自上次节流落盘(每 16 块约 2.8MiB)以来的块级进度全部丢失,
// 已完成任务还会残留 .part.met。
// 提前返回是安全的: 子协程各自持有 done/out 的 shared_ptr(父协程那份副本析构不影响它们),
// 也完全不触碰 st/known_sources; 它们最多再跑一个 timeout 就自行结束, 结果被丢弃即可。
static boost::asio::awaitable<std::vector<server::SourceEndpoint>>
poll_udp_global_sources(SharedState& st, boost::asio::any_io_executor ex,
                        std::vector<UdpSourceServer> targets,
                        FileHash hash, std::uint64_t size,
                        std::chrono::milliseconds timeout){
  std::vector<server::SourceEndpoint> merged;
  if(targets.empty()) co_return merged;
  // 完成计数改用共享计数器 + 切片轮询(与 cancellable_wait/acquire_peer_connection 同一模型),
  // 而非 channel 的阻塞收令牌: 后者要么不可中断, 要么就得依赖"取消一个已被消费的令牌"这种
  // 容易出竞态的语义。单线程执行器上对该计数器的读写无竞争。
  auto done = std::make_shared<std::size_t>(0);
  auto out = std::make_shared<std::vector<server::SourceEndpoint>>();
  // 逐台归因(问题 1 的 "哪台超时")。sink **按值**捕获: 父协程可能提前返回(见上方长注释), 这些
  // 子协程会成为孤儿继续跑到自己的超时 —— 那正是最需要这条日志的情形, 因此绝不能捕获 st 的引用。
  const DiagSink diag = st.diag;
  for(const auto& target : targets){
    boost::asio::co_spawn(ex,
      [ex, target, hash, size, timeout, done, out, diag]() -> boost::asio::awaitable<void>{
        const auto t0 = std::chrono::steady_clock::now();
        // 完成计数必须由 RAII 记, 不能写在协程末尾: UdpServerConnection 的构造会同步 open+bind
        // 一个新 socket(net::UdpSocket 用的是抛异常的那个 asio 重载), 文件描述符耗尽/bind 失败
        // 时会**抛出**并跳过末尾的自增 —— 父协程那句 "等到全部完成" 就永远等不到, 整个
        // source_reask_supervisor 卡死, 连带 run() 的收尾等待永久挂起(supervisor_active 再不会
        // 清)。本轮一次性开 20 个 socket, 这条路径并非理论风险。
        struct Token {
          std::shared_ptr<std::size_t> done;
          ~Token(){ ++(*done); }
        } token{done};
        try {
          server::UdpServerConnection conn(ex, target.ip, target.port);
          auto r = co_await conn.get_sources(hash, size, timeout, target.udp_flags);
          conn.close();
          if(r) out->insert(out->end(), r->sources.begin(), r->sources.end());
          diag.debug(diag_cat::server, [&]{
            return fmt::format("udp {} -> {} in {}ms", diag_fmt::ipport(target.ip, target.port),
                               r ? fmt::format("{} source(s)", r->sources.size())
                                 : fmt::format("failed: {}", diag_fmt::ec(r.error())),
                               diag_fmt::ms_since(t0));
          });
        } catch(...) {
          // 单台服务器的 socket 建不起来/查询异常不致命: 丢弃该台结果, 其余照常(与超时同待遇)。
          diag.debug(diag_cat::server, [&]{
            return fmt::format("udp {} -> threw after {}ms (socket/bind failure)",
                               diag_fmt::ipport(target.ip, target.port), diag_fmt::ms_since(t0));
          });
        }
        co_return;
      }, boost::asio::detached);
  }
  boost::asio::steady_timer timer(ex);
  while(*done < targets.size()){
    if(st.stopped() || st.alloc.complete()) co_return merged;   // 取消/已完成: 放弃本轮结果
    timer.expires_after(kCancellableWaitSlice);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
  co_return std::move(*out);
}

// 把一批候选源过滤后合并进 known_sources 并各自 spawn 一个 worker, 返回实际增补的数量。
// 过滤口径与本文件既有的三处补源分支完全一致(ip_filter → 自身回环 → known_sources 按
// same_source 去重), 抽出来供 source_reask_supervisor(服务器 GETSOURCES / Kad find_sources)
// 与 peer_worker(SX2 源交换)共用, 避免同一套判定散落四处各写一遍。
// 自身回环过滤是 SX2 特有的必要项: 对端的源表里几乎必然包含"我们自己"(我们正在从它下载,
// 它把我们登记为该文件的一个源), 不过滤就会自连自己——服务器/Kad 补源路径此前不需要这条是
// 因为服务器不会把请求者自己回给请求者。identity.client_id 为 0(未通告身份, 多数单测场景)
// 时该判定自然失效, 与改动前行为一致。
// 与 F2 死源列表(st.retry_pool)的关系: 本函数**不需要**额外查死源表。known_sources 是只增不删的
// (全文件唯一一处写入就是下面的 push_back, 没有任何路径 erase), 被 peer_worker 放弃的源因此永远
// 留在里面, 于是"冷却中的死源"必然命中下面的 same_source 去重而不会被重复 spawn —— 这正是
// aMule IsDeadSource 的拦截语义。冷却到期后的复活是 source_reask_supervisor 直接调 spawn_worker
// 完成的(刻意绕开本函数, 否则会被这条去重挡回去), 见该处注释。
static std::size_t
merge_new_sources(const WorkerContext& wc, SharedState& st,
                  std::vector<ed2k::peer::PeerIdentity>& known_sources,
                  const std::vector<ed2k::peer::PeerIdentity>& candidates,
                  std::chrono::milliseconds timeout, std::size_t max_retries,
                  std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch){
  std::size_t spawned = 0;
  for(const auto& cand : candidates){
    // 摄入上限(对照 aMule PartFile.cpp:3041-3056 的 `if(GetMaxSourcePerFile() > GetSourceCount())
    // ... else break;`): 源表到顶就停止吸收剩余条目。除了呼应 aMule 的软上限, 这里还是一道
    // 必要的防护 —— SX2 应答的 count 是对端给的 u16, 一个恶意对端可以在一个包里塞上万个源,
    // 若不设上限就会被它一次性诱导 spawn 上万个 worker(连接风暴 + done_ch 令牌溢出)。
    // PS1: 计数口径必须是**存活源**而非 known_sources.size()。aMule 比的正是 GetSourceCount()
    // (当前源数, 死源已被移出源列表), 而我们的 known_sources 只增不删(它兼任去重表) —— 用它当
    // 配额会把 terminal 死源与 45min 冷却中的源一起算进 500, 于是"见满 500 之后再也吸收不了任何
    // 新源", 越下越慢。见 SharedState::live_source_count。
    if(st.live_source_count(known_sources.size()) >= kSourceExchangeMaxSources) break;
    if(cand.endpoint.id == 0 || cand.endpoint.port == 0) continue;   // 明显无效条目
    if(wc.identity.client_id != 0 && cand.endpoint.id == wc.identity.client_id &&
       cand.endpoint.port == wc.identity.tcp_port) continue;          // 我们自己
    // LowID 源必须走服务器回调 + 入站监听才连得上(见 setup_source_phase); 二者缺一时该源注定
    // 以 connect_failed 收场, 白占一个 worker 名额、还可能把这个无意义的错误码抢先写进
    // st.first_err 盖住真正的失败原因。直接跳过。
    if(cand.endpoint.low_id() && (!wc.server_conn || !wc.listener)) continue;
    if(wc.ip_filter && wc.ip_filter->blocked(IPv4::from_wire(cand.endpoint.id), wc.ip_filter_level)) continue;
    const bool known = std::any_of(known_sources.begin(), known_sources.end(),
                                   [&](const peer::PeerIdentity& cur){ return same_source(cur.endpoint, cand.endpoint); });
    if(known) continue;
    known_sources.push_back(cand);
    spawn_worker(wc, cand, st, known_sources, timeout, max_retries, reconnect_backoff, done_ch,
                 std::nullopt, {}, 0, false, false, std::nullopt);
    ++spawned;
  }
  return spawned;
}

// SX2 源交换(下载方): 向一个刚握手完成、且通告支持源交换的对端索要它知道的、同一文件的其它源,
// 把新源并入 known_sources 并各自 spawn worker。这是本次改动的核心——此前本引擎只实现了应答侧
// (upload_session.cpp 会回答别人的 OP_REQUESTSOURCES2), 下载侧从不主动问, 源数因此只能靠服务器
// GETSOURCES + Kad 两条腿, 实测只有 5 个而对照客户端有 42 个。
//
// 时机对照 aMule: 请求被折进 SendFileRequest 一并发出(src/DownloadClient.cpp:249-262), 即"握手
// 完成、文件请求已发、尚未进上传队列"这一刻, 而不是某个周期性轮询。我们同样放在 setup 完成之后、
// start_upload 之前——既复用了这条已经建好的连接, 又不会打断后续的排队/取块状态机。
//
// 失败一律忽略(不改变该源本身的成败判定): 源交换是补源手段, 对端不答/答错/超时都不该让一个
// 本来能正常供块的源被判死。特别注意 pump_until 会把 FILEREQANSNOFIL 映射成 file_not_found,
// 而那在本引擎里是 terminal 错误——若把这里的错误往上抛, 一个只是"不愿共享源表"的好源会被
// 永久放弃。故此函数返回 void。
//
// 频率由 st.sx2_take_slot 统一把关(aMule 的 IsSourceRequestAllowed 对偶, 见该函数注释); 只有
// 拿到配额才真正发包, 保证同一对端不会被反复追问。
static boost::asio::awaitable<void>
exchange_sources_phase(ed2k::peer::C2CConnection& conn, const WorkerContext& wc, SharedState& st,
                       const ed2k::peer::PeerIdentity& source,
                       std::vector<ed2k::peer::PeerIdentity>& known_sources,
                       std::chrono::milliseconds timeout, std::size_t max_retries,
                       std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch){
  if(!st.sx2_take_slot(source.endpoint, known_sources.size())) co_return;
  auto ans = co_await conn.request_sources2(st.hash, std::min(timeout, kSourceExchangeTimeout));
  // 埋点(取源第三条腿, 问题 1: "SX2 换到多少")。频率受 sx2_take_slot 严格限流(每对端实际只问
  // 一次), 一次下载至多几十条, 放 info —— 它与服务器/Kad 两条腿的汇总同级, 共同回答"源到底
  // 从哪来的"。
  if(!ans){
    st.diag.debug(diag_cat::sx, [&]{
      return fmt::format("{} source exchange failed (ignored): {}",
                         diag_fmt::endpoint(source.endpoint), diag_fmt::ec(ans.error()));
    });
    co_return;                                          // 见函数头: 一律忽略, 不影响该源的成败
  }
  if(st.stopped() || st.alloc.complete()) co_return;
  std::vector<ed2k::peer::PeerIdentity> candidates;
  candidates.reserve(ans->sources.size());
  // PeerSource → PeerIdentity: 复用 c2c_connection.hpp 的 peer_identity(), 它同时保留对端给出的
  // user_hash(混淆策略需要, 见 PeerIdentity 注释)——这正是 SX2 相对服务器 GETSOURCES 的优势,
  // 服务器只给 id+port 拿不到 user_hash。
  for(const auto& s : ans->sources) candidates.push_back(ed2k::peer::peer_identity(s));
  const std::size_t merged = merge_new_sources(wc, st, known_sources, candidates, timeout,
                                               max_retries, reconnect_backoff, done_ch);
  st.diag.info(diag_cat::sx, [&]{
    return fmt::format("{} source exchange -> {} offered, {} new (known now {})",
                       diag_fmt::endpoint(source.endpoint), ans->sources.size(), merged,
                       known_sources.size());
  });
  co_return;
}

// raccoon worker(Task 6 扩展): 连接 source → (复用 setup 连接或全新连接) → run_source_session。
// 一次尝试失败后先分类(is_transient): transient 且重连预算未耗尽 → 退避(cancellable_wait, 可被
// 取消/整文件已完成提前打断)后对同一源发起全新连接重试(不复用旧连接/pre_conn——旧连接大概率
// 已死, pre_conn 只在最初一次真正有效); terminal, 或 transient 但预算已耗尽(kMaxSourceReconnect,
// 计数约定见该常量注释) → 彻底放弃该源。彻底放弃且原因是 transient 时把源连同"最早可重试时刻"
// 记入 st.retry_pool(F2 死源列表)——供 source_reask_supervisor 在冷却到期后重新尝试(全新的
// peer_worker 调用, 拿到全新的重连预算)。源耗尽(无对端可服务块)或成功 → finish 退出; 整文件
// 完成由 st.complete 判定 (最后一块 mark_done 置位)。
static boost::asio::awaitable<void>
peer_worker(WorkerContext wc,                  // 按值: 见 spawn_worker 注释(监督的副本可能先于 worker 消亡)
            ed2k::peer::PeerIdentity source,   // 按值: 协程帧独立持有, 跨自身所有挂起点(重连退避)有效
            std::optional<ed2k::peer::C2CConnection> pre_conn,
            std::vector<bool> pre_parts,
            std::uint16_t pre_udp_port,
            bool pre_supports_sx2,
            bool pre_supports_aich,
            std::optional<UserHash> pre_user_hash,
            SharedState& st,
            std::vector<ed2k::peer::PeerIdentity>& known_sources,
            std::chrono::milliseconds timeout, std::size_t max_retries,
            std::chrono::milliseconds reconnect_backoff,
            ResultCh& done_ch){
  // 埋点(peer 生命周期, 问题 3): worker 起止各一条。这是 debug 级日志的主干 —— 一次下载 N 个源
  // 就是 2N 行, 用它可以直接数出"多少源连都没连上/多少在排队/多少真的供了块", 而这三个数此前
  // 只能靠 DownloadStats 那几个瞬时计数器猜。
  const auto worker_t0 = std::chrono::steady_clock::now();
  auto finish = [&](std::error_code ec){
    st.set_error(ec);        // 首个失败错误 (单网络线程 → 无竞争)
    st.dec_active_workers();
    st.emit_stats(known_sources.size());   // 活跃数下降的唯一路径(见 spawn_worker 内的对偶上报)
    wc.diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} worker exit after {}ms: {} (workers left={})",
                         diag_fmt::endpoint(source.endpoint), diag_fmt::ms_since(worker_t0),
                         diag_fmt::ec(ec), st.active_workers);
    });
    done_ch.try_send(boost::system::error_code{}, 0);   // capacity 足够大, 永不阻塞; 纯完成信号
  };

  const IPv4 source_ip = IPv4::from_wire(source.endpoint.id);
  // pre_conn 在下一行才被 move 走, 此处读取仍然有效。
  wc.diag.debug(diag_cat::peer, [&]{
    return fmt::format("{} worker start (lowid={} reused_conn={})",
                       diag_fmt::endpoint(source.endpoint), source.endpoint.low_id(),
                       pre_conn.has_value());
  });
  std::optional<ed2k::peer::C2CConnection> conn_for_attempt = std::move(pre_conn);
  std::vector<bool> parts_for_attempt = std::move(pre_parts);
  std::uint16_t udp_port_for_attempt = pre_udp_port;
  bool sx2_for_attempt = pre_supports_sx2;
  bool aich_for_attempt = pre_supports_aich;
  std::optional<UserHash> user_hash_for_attempt = std::move(pre_user_hash);
  std::size_t reconnects = 0;
  // P0-5: 本轮的 conn_for_attempt 是不是"对端主动回连来发槽"那一条(见下方退避处的长注释)。
  // 为真时本轮**跳过**反封禁闸门/预留、并让 run_source_session 直接收 ACCEPTUPLOADREQ 而不是
  // 重发 STARTUPLOADREQ —— 被动接受一条回连不是我方发出的文件请求。
  bool resume_accepted = false;
  // P0-5: 对端上一次会话通告过的 FILESTATUS。回连那条路上我们不会(也不该)再发一次
  // OP_SETREQFILEID, 拿不到新的 FILESTATUS, 只能沿用上一次的位图 —— 对端手上的 part 只会变多
  // 不会变少, 沿用是保守的一侧(顶多少请求几个它新下完的 part, 下一次重连自然会补上)。
  std::vector<bool> last_fs_parts;
  // P0-5: 这个源是否**曾经**把我们放进过它的上传队列。只有排过队才值得在退避期间挂一个 waiter
  // 等回连 —— 从没排过队的源(连都没连上/握手就失败)不会有人来给我们发槽, 挂 waiter 只是徒增
  // 误接陌生入站的机会。一旦为真就一直为真: 后续重试若在握手阶段就被断开(connection_closed),
  // 我们仍然在对端队列里, 那正是最需要接住回连的时候。
  bool ever_queued = false;

  for(;;){
    // 反封禁第一步(必须在拨号之前): 等到该对端的"文件请求"相位到期。本 worker 稍后发的
    // STARTUPLOADREQ 与两条 UDP REASKFILEPING 路径共用同一份 per-peer 记账, 因此这里等到的
    // 配额与 UDP 侧是同一个时钟(修复前两者各走各的, 见 file_request_log 一节的长注释)。
    // 放在拨号之前而不是 STARTUPLOADREQ 之前有两个理由: 等待期间既不占并发名额, 也不抱着一条
    // 对端 40s 就会掐掉的 TCP 连接空等。这道闸同时覆盖了死源表到期复活那条路径 —— 它对
    // upload_queued/timed_out/connection_closed 的冷却取 0, 没有这道闸就会在
    // source_reask_interval(生产 3 分钟)之后立刻重发一次 STARTUPLOADREQ 而击穿 590s 下限。
    // 第二步(预留)在拿到并发名额之后, 见下方。
    // P0-5: 回连那一轮**整体跳过**这道闸 —— 闸门量的是"我方多久没对该对端发过文件请求", 而
    // 被动接受一条回连一个文件请求都不发。不跳过就是自废武功: 上一轮会话的 commit 让相位一直
    // 锁到 600s 之后, 而回连往往在退避刚开始不久就来了, 挂在这里等满等于把刚拿到的槽还回去。
    if(!resume_accepted && !co_await await_file_request_slot(st, wc.ex, source.endpoint)){
      // 取消 -> cancelled; 整文件已被其它源下完 -> 和平退出(与下方收尾判定同口径)。
      finish(st.stopped() ? make_error_code(errc::cancelled) : std::error_code{});
      co_return;
    }
    // F6: 每次连接尝试前先取一个并发名额; 名额满时在此等待(切片轮询, 取消/整文件完成可立即
    // 退出)。guard 析构自动交还, 覆盖下面全部退出路径。排队期间由 run_source_session 内部
    // 主动交还(见其 queued_wait 注释), 退避重连期间由本循环下方显式交还。
    ConnectionSlot slot;
    if(resume_accepted){
      // P0-5: 已经被授予上传槽的回连**无条件**占名额(允许短暂超出上限), 与 run_source_session
      // queued_wait 里"被接受后立刻 slot->take"同一条理由(见 download.hpp
      // kDefaultMaxPeerConnections 的"上限不适用于已经拿到上传槽的对端"): 此刻必须立刻发
      // REQUESTPARTS, 再去排队等名额只会让对端因"给了槽却不请求"把它收回。
      slot.take(st);
    } else {
      slot = co_await acquire_peer_connection(st, wc.ex);
      if(!slot.held()){
        // 取消 -> cancelled; 整文件已被其它源下完 -> 和平退出(与下方既有收尾判定同口径)。
        finish(st.stopped() ? make_error_code(errc::cancelled) : std::error_code{});
        co_return;
      }
    }
    // 拿到名额之后**才**预留配额。预留(而不是"只查一眼就去拨号")是必需的: 拨号 + 握手要好几个
    // 往返, 期间常驻 UDP 循环会把刚到期的配额抢走, 而 worker 退避后重来又撞上同一格 200ms 轮询
    // —— TCP 这条**唯一能收到 ACCEPTUPLOADREQ 的晋升路径**于是被系统性饿死(实测: 只加闸不加
    // 预留时, 整个测试窗口里 STARTUPLOADREQ 只发得出第一个)。
    // 放在名额之后而不是相位闸那一步: 等名额可能因为上限已满而耗时很久, 预留跨过那段等待会把
    // 该对端的 UDP 保活一并锁住, 恰好把 F4 要修的"掉槽就归零"又变回来。等名额期间常驻循环若
    // 确实用掉了这一轮配额, 就交还名额、回到循环顶重新等一个完整周期。
    // P0-5: 同上 —— 回连那一轮不发文件请求, 因此既不预留也不提交, 让常驻 UDP 保活在这段时间里
    // 继续正常使用配额(reservation 保持空 optional, 析构自然是空操作)。
    std::optional<FileRequestReservation> reservation;
    if(!resume_accepted && !st.try_reserve_file_request(source.endpoint)){
      slot.release();
      // **必须先睡一个切片再回循环顶**, 不能裸 continue —— 那是一个没有挂起点的活锁:
      // 抢不到预留只有一种成因, 就是**别人**(同一对端的另一个 worker, 或 setup 探测)此刻
      // 正持有 reserved。而 FileRequestLedger::wait() 刻意不看 reserved(见其注释), 于是回到
      // 循环顶时 await_file_request_slot 立刻返回 true、acquire_peer_connection 也立刻拿到
      // 名额(两者都只在真要等的时候才 co_await), 一圈下来一个挂起点都没有 —— 单线程
      // io_context 被这个协程独占, 持有预留的那一方永远得不到执行机会去释放它。
      // 实测(Linux, Download.QueueKeepAliveReasksSurviveTheTcpConnectionBeingDropped):
      // 同一毫秒内刷出成百上千次重试, 常驻 UDP 保活循环从此再没被调度过, 保活包数掉到 1。
      // 睡一个 kCancellableWaitSlice 与本文件其余"等条件"的写法(cancellable_wait /
      // acquire_peer_connection / await_file_request_slot)同一模型, 且取消/整文件完成时会
      // 提前返回, 不会拖慢收尾。
      co_await cancellable_wait(st, wc.ex, kCancellableWaitSlice);
      continue;
    }
    // 预留的归还: 本次尝试没能真的发出 STARTUPLOADREQ(连不上/握手失败/取消)时原样退回,
    // 相位保持不变; 发出去了则 commit 已经清掉预留位, 这里退化为空操作。
    if(!resume_accepted) reservation.emplace(st, source.endpoint);
    // abortable: connect / handshake / SETREQFILEID / HASHSETREQUEST 每一步都是一次
    // peer_op_timeout(生产 30s)量级的**不可打断**等待, 而一个不可达的地址光靠 Windows 的 TCP
    // SYN 重传就能吃掉 21s。整文件被别的源下完(或用户取消)之后, 这些等待就是 run() 收尾那段
    // "进度条走完了还显示下载中"的全部来源 —— 实测 25.7 秒。见 abortable 的长注释。
    // P3: 本次尝试是否已经发出过 OP_SETREQFILEID(见 setup_source_phase 的同名形参)。每次尝试
    // 重新清零 —— 分档判据问的是"**这一次**有没有进过 eMule 的文件请求账本"。
    bool file_request_sent = false;
    auto setup = co_await abortable<PeerSetup>(st,
        setup_source_phase(wc.ex, source, std::move(conn_for_attempt), std::move(parts_for_attempt),
                           udp_port_for_attempt, sx2_for_attempt, aich_for_attempt,
                           user_hash_for_attempt, st.hash, st.size, timeout,
                           wc.server_conn, wc.listener,
                           wc.ip_filter, wc.ip_filter_level, wc.obfuscation_policy,
                           wc.local_user_hash, wc.identity, &slot, wc.diag, &file_request_sent));
    tl::expected<void,std::error_code> result;
    if(setup){
      // P0-5: 记住对端这一轮通告的 FILESTATUS —— 若它随后断开、稍后又回连来发槽, 那条回连上
      // 我们不会重发 OP_SETREQFILEID(见 run_source_session 的 already_accepted 分支), 拿不到新的
      // FILESTATUS, 只能沿用这一份。
      last_fs_parts = setup->fs_parts;
      // SX2 源交换: 在文件请求已完成、尚未 STARTUPLOADREQ 的这一刻问对端要更多源(时机与频控
      // 依据见 exchange_sources_phase 注释)。只对通告支持源交换的对端发起, 失败静默忽略。
      // 同样与 abort_watch 竞速: 它的预算是 kSourceExchangeTimeout(5s), 补源在文件已下完之后
      // 毫无意义, 却照样能把收尾拖上 5 秒。
      // P0-5: 回连那一轮 sx2_for_attempt 被刻意置 false(见退避处), 于是这里整段跳过 —— 对端
      // 已经在等我方的 REQUESTPARTS, 插一次 SX2 往返既拖慢领槽, 也让 request_sources2 的
      // pump 有机会把紧随其后的 ACCEPTUPLOADREQ 当成噪声吞掉。
      if(setup->peer_supports_sx2 && !st.stopped() && !st.alloc.complete()){
        using namespace boost::asio::experimental::awaitable_operators;
        co_await (exchange_sources_phase(setup->conn, wc, st, source, known_sources,
                                         timeout, max_retries, reconnect_backoff, done_ch)
                  || abort_watch(st));
      }
      result = co_await run_source_session(setup->conn, st, setup->fs_parts, setup->source_udp_port,
                                           source_ip, timeout, wc.block_idle_timeout, max_retries,
                                           wc.peer_reask_interval, &slot, source.endpoint,
                                           setup->peer_supports_aich, setup->peer_user_hash,
                                           resume_accepted);
    } else {
      result = tl::unexpected(setup.error());
    }
    // OP_CANCELTRANSFER: 只 close() 不够 —— 对端此刻可能已把最多三个区间(~360KiB)排进它的发送
    // 队列, 并把上传槽继续记在我方名下, TCP 断开对它只是一次写失败, 那份带宽与那个槽还要再挂
    // 一段时间; 我方随后重连同一源时它仍认为旧会话占着槽, 更容易把我们判成"请求了不收"的 leecher。
    // 因此传输停滞/收尾时要显式发 OP_CANCELTRANSFER, 让对端当场释放那份带宽与那个槽。
    // 【发送条件 —— 严格遵守 c2c_connection.hpp:145-155 的调用纪律】aMule 收到本包会执行
    // CUploadQueue::RemoveFromUploadQueue, 即把我方整个踢出它的上传队列。所以:
    //   - upload_queued(我们正排着队等槽)绝对不能发, 否则等于亲手把排了几小时的位置还回去,
    //     那正是 F4 要修的"掉槽就归零";
    //   - setup 阶段失败时连接要么没建起来、要么还没进入块传输, 没有在途区间可取消;
    //   - 只在"确实进过块传输、且接下来就 close" 的收尾发: 取消、整文件已完成、以及本源终止。
    if(setup){
      const bool queued = !result && result.error() == make_error_code(errc::upload_queued);
      // 和平退休(result 成功且文件未完成: 暂时没有可分配的块)也不发 —— 那条路下没有在途区间,
      // 而这个源随后还会被重新拉起, 没必要主动放弃它的槽。
      const bool abandoning = !queued && (!result || st.stopped() || st.alloc.complete());
      if(abandoning) (void)co_await setup->conn.cancel_transfer();
    }
    // 本次尝试到此结束: 立刻归还预留(commit 过则是空操作)。**不能**等循环体末尾析构 —— 下面
    // 还有一段 max(reconnect_backoff, peer_reask_interval) 的退避, 预留拖到那之后会让常驻 UDP
    // 保活在整个退避期间无法发包, 恰好把 F4 要修的"掉槽就归零"又变回来。
    if(reservation) reservation->release();
    if(result){ finish(std::error_code{}); co_return; }
    // 文件已被其它源下完: 本次失败(多半是完成瞬间被打断的在途 RPC)无关紧要, 和平退出而不是
    // 把它记进 st.first_err —— 否则收尾判定可能把一次成功的下载报成失败。
    if(st.alloc.complete()){ finish(std::error_code{}); co_return; }

    const auto ec = result.error();
    if(st.stopped()){ finish(make_error_code(errc::cancelled)); co_return; }
    const bool can_retry = is_transient(ec) && reconnects < kMaxSourceReconnect;
    if(!can_retry){
      // F2: 彻底放弃该源时记入死源表(带过期时刻), 而不是让它无声消失却仍占着 known_sources 的
      // 去重位。冷却时长按失败性质分档:
      //   - connect_failed = 一次连接都没建起来 -> 正是 aMule CDeadSourceList 收录的那类失败,
      //     用其 per-file 档(45min HighID / 60min LowID); 立刻重试只会对着不可达的地址空转。
      //   - 其余 transient(timed_out/connection_closed/upload_queued) = 连接建起来过, 源确实可达,
      //     只是这一次没成 -> 冷却 0, 下一个监督周期(source_reask_interval)就重试, 与既有行为一致
      //     (给它们也套上 45 分钟冷却反而会减少可用源, 与本项修复的目的相反)。
      //   - no_needed_parts = 对端答 OUTOFPARTREQS("我此刻没有你要的块") -> 这**不是**坏源, 只是
      //     此刻手上没有我们需要的那几块; 用一个短冷却(kNoNeededPartsCooldown, 几分钟)后复活,
      //     它随时可能下完新的 part 变得有用。对照 eMule 的 DS_NONEEDEDPARTS 生命周期: 断开
      //     连接、不算死源、不占额度, 之后仍会被调度选中。
      //   - file_not_found = 对端答 FILEREQANSNOFIL("我现在没有共享这个文件") -> P2 修正: 这**不是**
      //     永久判决。一个此刻恰好没在共享该文件的对端稍后开始下同一文件是常态(它自己也在下,
      //     下完一个 part 就开始共享), 而永久除名之后它还占着 known_sources 的去重位, 服务器/Kad/
      //     SX2 再返回它也进不来 —— 源只减不增。用 aMule CDeadSourceList 的 45min per-file 档冷却
      //     后复活, 与 connect_failed 同档 —— "没有这个文件"记的是**一次观察**, 冷却到期就该
      //     把该源放回可用集合重新试。
      //   - terminal(hash_mismatch/block_corrupt/ip_filtered/...) -> 不入表, 永久放弃。这些是"这个源
      //     的数据不可信"的确定性判断, 等多久都不会变。
      if(is_transient(ec) || ec == make_error_code(errc::no_needed_parts) ||
         ec == make_error_code(errc::file_not_found)){
        std::chrono::milliseconds cooldown = std::chrono::milliseconds::zero();
        if(ec == make_error_code(errc::connect_failed) || ec == make_error_code(errc::file_not_found))
          cooldown = dead_source_cooldown_for(wc.dead_source_cooldown, source.endpoint.low_id());
        else if(ec == make_error_code(errc::no_needed_parts))
          // 与 dead_source_cooldown 取 min(生产 45min 档远长于本语义所需), 再与 peer_reask_interval
          // 取 max —— **后者是防封禁下限, 不能省**: 复活走的是全新 setup_source_phase, 即一次全新
          // 的 TCP 连接 + SETREQFILEID/STARTUPLOADREQ, 而 OUTOFPARTREQS 本身只可能出现在"已经发过
          // 文件请求"之后。若只取 min(3 分钟), 对一个持续答 OUTOFPARTREQS 的对端就是每 3 分钟重发
          // 一次文件请求, 正落在 aMule CheckForAggressiveRequests 的 MIN_REQUESTTIME(590s)窗口内,
          // 累计计分后被 Ban 2 小时 —— 与下方 asked_for_file 退避取 max(.., peer_reask_interval)
          // 完全同一条理由。生产结果 = max(180s, 600s) = 600s。
          cooldown = std::max(std::min(wc.dead_source_cooldown, kNoNeededPartsCooldown),
                              wc.peer_reask_interval);
        st.retry_pool.push_back(SharedState::DeadSource{source, std::chrono::steady_clock::now() + cooldown});
        // "这个源被放进死源表, 冷却 N 秒后才会被监督重新拉起" —— 用户看到的现象是源数不变但活动
        // 归零, 而此前完全没有任何东西解释这段静默。
        wc.diag.debug(diag_cat::peer, [&]{
          const char* why = ec == make_error_code(errc::no_needed_parts)   ? "OUTOFPARTREQS"
                          : ec == make_error_code(errc::file_not_found)    ? "FILEREQANSNOFIL"
                                                                           : "transient failure";
          return fmt::format("{} parked in dead-source pool for {}ms after {}: {}",
                             diag_fmt::endpoint(source.endpoint), diag_fmt::as_ms(cooldown),
                             why, diag_fmt::ec(ec));
        });
      } else {
        // F4: 真正 terminal 的放弃(该源永远不会再被重试)才注销排队保活登记。transient/
        // no_needed_parts/file_not_found 走上面的重试池, 期间必须继续保活 —— 那正是"掉槽就归零"
        // 要修的场景。
        st.forget_queued_source(source.endpoint);
        // PS1: 永久放弃的源不再是"存活源", 但它必须继续留在 known_sources 里当去重表(aMule
        // IsDeadSource 语义)。配额的计数口径因此要靠这个计数器扣除, 见 live_source_count。
        ++st.dead_sources;
      }
      finish(ec);
      co_return;
    }
    ++reconnects;
    // 退避分层: 只有"已经发出过文件请求/进过队列"的失败才受 eMule 重问节律约束。
    // aMule CheckForAggressive 对两次文件请求间隔 < MIN_REQUESTTIME(590s) 累计加分, 达阈值
    // Ban(2h) 且 ban 期间请求被静默忽略 —— 我们看到的就是 timeout/connection_closed, 若用短
    // 退避重连重发 STARTUPLOADREQ 就会每次 +3, ban 永续自锁。故这两类用 peer_reask_interval。
    // 而 connect_failed 等"连都没连上"的失败根本没发出文件请求, 不涉及该节律, 仍用短退避快速
    // 重试(也保持既有测试语义: dl.run(...,reconnect_backoff) 对连接类失败依然是快退避)。
    // P3: 判据必须同时看**失败发生在文件请求之前还是之后**, 只看错误码是不够的 —— 连 HELLO 都
    // 没应答上来的 timed_out / connection_closed 一个文件请求都没发过(账本里的预留也按"未发出"
    // 原样归还了), eMule 的 AddRequestCount 从未被触发, 却照样吃 600s 退避, 白白把一个可能只是
    // 一时抖动的源冻上十分钟。file_request_sent 由 setup_source_phase 在发出 OP_SETREQFILEID
    // **之前**置位(复用探测连接时同样置位, 那条连接上早就发过了), 因此这里是保守的一侧:
    // 凡是可能进过文件请求账本的路径一律仍走长退避。
    const bool asked_for_file = file_request_sent &&
                                (ec == make_error_code(errc::upload_queued) ||
                                 ec == make_error_code(errc::timed_out) ||
                                 ec == make_error_code(errc::connection_closed));
    const auto backoff = asked_for_file ? std::max(reconnect_backoff, wc.peer_reask_interval)
                                        : reconnect_backoff;
    // 退避时长是"下一次动作要等多久"的直接答案。asked_for_file 那档在生产是 600s —— 日志里看到
    // 一堆 600000ms 退避, 就说明源都在 eMule 防封禁节律的约束下, 而不是引擎卡死了。
    wc.diag.debug(diag_cat::peer, [&]{
      return fmt::format("{} attempt {} failed ({}), backing off {}ms before retry",
                         diag_fmt::endpoint(source.endpoint), reconnects, diag_fmt::ec(ec),
                         diag_fmt::as_ms(backoff));
    });
    // F6: 退避期间不占并发名额 —— 它既不在连接也不在传输(退避重试态与排队态同理, 都不计入
    // 名额, 见 download.hpp kDefaultMaxPeerConnections)。名额在下一轮循环顶重新申请。
    slot.release();
    if(ec == make_error_code(errc::upload_queued)) ever_queued = true;
    // P0-5: 退避不再是"干等"。排过队的源在这段时间里随时可能轮到我们 —— eMule 早就把排队中的
    // TCP 断了, 轮到时它**主动回连**并在握手后立刻发 OP_ACCEPTUPLOADREQ。把退避定时器与
    // "等这条回连"竞速(既有的 awaitable_operators || 组合, 与 queue_wait_phase / abortable 同款):
    // 定时器胜出 = 照常重连重试; 回连胜出 = 走下面的 accepted 路径直接领槽。
    // 详见 await_upload_slot_callback 的长注释(症状/对照/身份判据/误匹配代价)。
    std::optional<ed2k::peer::C2CConnection> callback_conn;
    if(ever_queued && wc.listener){
      using namespace boost::asio::experimental::awaitable_operators;
      auto raced = co_await (cancellable_wait(st, wc.ex, backoff)
                          || await_upload_slot_callback(st, wc, source.endpoint, source_ip, backoff));
      if(raced.index() == 1) callback_conn = std::move(std::get<1>(raced));
    } else {
      co_await cancellable_wait(st, wc.ex, backoff);
    }
    if(st.stopped()){ finish(make_error_code(errc::cancelled)); co_return; }
    if(st.alloc.complete()){ finish(std::error_code{}); co_return; }   // 退避期间他源已下完整文件
    // 重连是全新握手, SX2/AICH 能力与对端 user hash 都会由新的 setup_source_phase 重新读出
    // (pre_* 仅对最初一次有效)。
    conn_for_attempt.reset(); parts_for_attempt.clear(); udp_port_for_attempt = 0;
    sx2_for_attempt = false; aich_for_attempt = false; user_hash_for_attempt.reset();
    resume_accepted = false;
    if(callback_conn){
      // 接住了回连。我方在这条连接上是 **acceptor**(对端主动拨过来, HELLO 已由分诊器读走并塞回
      // 预读缓存), 因此走与 LowID 回调完全相同的 handshake_acceptor_with_mule_info —— 收 HELLO、
      // 回 HELLOANSWER, 不等 EMULEINFO(见 c2c_connection.hpp 的 C1 注释: 等它会把紧随其后的
      // OP_ACCEPTUPLOADREQ 静默吞掉)。
      auto mine = default_hello(wc.obfuscation_policy, wc.local_user_hash, wc.identity);
      auto mule = default_mule_info(wc.identity.announce_udp_port);
      auto hr = co_await abortable<ed2k::peer::C2CHandshakeResult>(
          st, callback_conn->handshake_acceptor_with_mule_info(mine, mule, timeout));
      if(hr){
        conn_for_attempt.emplace(std::move(*callback_conn));
        parts_for_attempt = last_fs_parts;          // 见 last_fs_parts 的声明处注释
        udp_port_for_attempt = hr->mule_info.udp_port;
        // SX2 刻意置 false: 领槽路径上一次多余的往返都不该有(见上面 exchange_sources_phase 处)。
        sx2_for_attempt = false;
        aich_for_attempt = hr->hello.supports_aich;
        user_hash_for_attempt = hr->hello.user_hash;
        resume_accepted = true;
      } else {
        // 握手都没走完的回连直接丢弃, 回到普通重连路径。**不补退避**: 下一轮循环顶的
        // await_file_request_slot 会按同一份账本把我们拦到相位到期为止, 反封禁下限不会被绕过。
        wc.diag.debug(diag_cat::peer, [&]{
          return fmt::format("{} inbound callback handshake failed: {}",
                             diag_fmt::endpoint(source.endpoint), diag_fmt::ec(hr.error()));
        });
      }
    }
  }
}

// 启动一个新的 peer_worker(Task 6): 递增 active_workers 后 co_spawn, 供 run() 的初始批次、
// source_reask_supervisor 的新源/死源表到期重试、以及 SX2 源交换合并进来的新源共用, 避免重复
// "递增计数 + co_spawn"样板。pre_conn/pre_parts/pre_udp_port/pre_supports_sx2 默认空——仅 run()
// 里复用 setup 阶段连接的那一个源会传实参。
// wc 按值传给 peer_worker(不是按引用): source_reask_supervisor 自己就持有一份 WorkerContext
// 副本, 而它增补的 worker 完全可能活得比监督本身更久(监督退出条件与 worker 无关), 传引用会
// 在监督退出后变成悬垂。known_sources 则相反, 必须传引用——它是 run() 里那一份唯一的源表
// (Impl::sources), 监督与各 worker 都要在其上做去重与增补。
static void
spawn_worker(const WorkerContext& wc, const ed2k::peer::PeerIdentity& source, SharedState& st,
            std::vector<ed2k::peer::PeerIdentity>& known_sources,
            std::chrono::milliseconds timeout, std::size_t max_retries,
            std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch,
            std::optional<ed2k::peer::C2CConnection> pre_conn = std::nullopt,
            std::vector<bool> pre_parts = {}, std::uint16_t pre_udp_port = 0,
            bool pre_supports_sx2 = false, bool pre_supports_aich = false,
            std::optional<UserHash> pre_user_hash = std::nullopt){
  ++st.active_workers;
  // 统计上报的唯一"增长"触发点: 服务器周期重问 / Kad 周期查源 / SX2 源交换合并新源后, 都必然
  // 经 merge_new_sources 走到这里(它 push_back 之后紧接着调用本函数), 死源冷却到期的复活也走
  // 这里 —— 因此一处上报即可覆盖 known_sources 与 active_workers 的全部增长路径。
  st.emit_stats(known_sources.size());
  boost::asio::co_spawn(wc.ex,
    peer_worker(wc, source, std::move(pre_conn), std::move(pre_parts), pre_udp_port,
                pre_supports_sx2, pre_supports_aich, std::move(pre_user_hash), st, known_sources,
                timeout, max_retries, reconnect_backoff, done_ch),
    boost::asio::detached);
}

// setup 竞速的收尾协程: 胜出者已经产出 hashset、SharedState 已经建好, 但同一批里还有若干探测
// 仍在飞。本协程等它们逐个结算, 并按结果给对应的源 spawn worker。
//
// 为什么不能在 run() 里就地把这些源 spawn 掉: 那会对同一个对端**同时**开两条连接(探测一条,
// worker 一条), 两条都会走一遍握手 + OP_SETREQFILEID, 随后 worker 还要发 STARTUPLOADREQ ——
// 正是"并发击穿防封禁记账"的那个洞。本协程把"一个源同一时刻只有一次拨号"这条不变量守住:
// 探测在飞 = 该源的相位记账里带着预留(run() 在启动探测前 try_reserve), 谁都不许碰它; 探测结算
// 之后才归还预留并 spawn worker。
//
// 成功的探测(只是没赢得竞速)**连接照样复用** —— 交给 worker 当 pre_conn。这不只是省一次拨号:
// 它使"每个对端在一个 peer_reask_interval 窗口内只被拨一次号、只收到一次 OP_SETREQFILEID、
// 只收到一次 OP_STARTUPLOADREQ"这件事对全部源成立, 而不是像修复前那样只对胜出者成立。
// 失败的探测没有可复用的连接, 该源退回普通的全新拨号路径(它此前一个文件请求都没发出去,
// 相位未被推进, 所以不欠冷却)。
//
// 名额记账: 每个在飞的探测都占着一条真实 TCP 连接, 因此本协程一进来就替它们各取一个连接名额
// (take_peer_connection, 无条件——它们已经连上了, 不是"申请"而是"如实登记"), 结算一个放一个。
// 不这么做的话 used_peer_connections 会在 setup 之后的头十几秒里系统性低报, max_peer_connections
// 形同虚设, 而新加的 DownloadStats::connections 也会跟着说谎。
// 收尾与两个 supervisor 同构: setup_adopt_active 在 co_spawn 之前由 run() 同步置位, 本协程退出
// 前清位并发一个 done_ch 令牌, 使 run() 的收尾等待能收敛。
static boost::asio::awaitable<void>
setup_probe_adopter(WorkerContext wc, std::shared_ptr<SetupRace> race,
                    std::vector<std::size_t> pending_slots, SharedState& st,
                    std::vector<ed2k::peer::PeerIdentity>& known_sources,
                    std::chrono::milliseconds timeout, std::size_t max_retries,
                    std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch){
  // 收尾契约说明(2026-07 复审结论): setup_adopt_active 清位 + done_ch 令牌**刻意不用 RAII**。
  // guard 析构会在"协程帧被 io_context 强杀销毁"时也执行(宿主 drain 超时强制 stop 的兜底路径,
  // 真实发生过), 而 st/done_ch 都活在 run() 的协程帧上, 帧间销毁顺序无保证 —— guard 摸它们
  // 就是 UAF。手动收尾在 co_await 抛异常(bad_alloc 级罕见)时会漏发令牌, 但那条路径宿主本就
  // 走 drain 超时兜底; 两害相权, 不引入确定性更差的悬垂访问。
  std::size_t held = pending_slots.size();
  for(std::size_t i = 0; i < pending_slots.size(); ++i) st.take_peer_connection();
  std::vector<char> adopted(pending_slots.size(), 0);
  std::size_t remaining = pending_slots.size();
  boost::asio::steady_timer timer(wc.ex);
  while(remaining > 0){
    // 取消 / 整文件已由其它源下完: 不再 spawn 新 worker。仍在飞的探测就此成为孤儿, 安全性
    // 论证见 launch_setup_probe(纯值/shared_ptr 捕获, 不触碰 st 与源表)。
    if(st.stopped() || st.alloc.complete()) break;
    for(std::size_t i = 0; i < pending_slots.size(); ++i){
      if(adopted[i]) continue;
      const std::size_t slot = pending_slots[i];
      if(!race->probes[slot].settled) continue;
      adopted[i] = 1;
      --remaining;
      if(held > 0){ st.release_peer_connection(); --held; }   // 先还探测的名额, 再让 worker 自己申请
      // 按值取一份源身份: known_sources 会被 merge_new_sources push_back 撑大, 引用可能失效。
      const ed2k::peer::PeerIdentity source = known_sources[race->probes[slot].source_index];
      st.release_file_request_reservation(source.endpoint);   // 探测结束, 预留交回给该源的 worker
      // 与 run() 的 spawn 循环同一条判定: 相位未到期就别把连接塞给 worker —— 它得先等满剩余的
      // peer_reask_interval 才能发 STARTUPLOADREQ, 那条连接必然先被对端掐掉。见那里的长注释。
      const bool phase_due = st.file_request_due(source.endpoint);
      auto& p = race->probes[slot];
      if(p.ok && phase_due){
        spawn_worker(wc, source, st, known_sources, timeout, max_retries, reconnect_backoff, done_ch,
                     std::move(p.result.conn), std::move(p.result.fs_parts),
                     p.result.source_udp_port, p.result.peer_supports_sx2,
                     p.result.peer_supports_aich, p.result.peer_user_hash);
      } else {
        spawn_worker(wc, source, st, known_sources, timeout, max_retries, reconnect_backoff, done_ch,
                     std::nullopt, {}, 0, false);
      }
    }
    if(remaining == 0) break;
    timer.expires_after(kCancellableWaitSlice);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
  // 提前退出(取消 / 整文件已被下完)时, pending_slots 里尚未结算的探测就此成为孤儿 —— 它们在
  // **Session 级**账本里占着的拨号预留必须在这里归还。漏一条 reserved=true 是**永久**的:
  // due() 对该对端从此恒为 false, 本 Session 后续所有任务都再也拨不动它, 而账本的过期裁剪
  // (prune)刻意不碰带预留的条目, 没有任何路径会替我们清掉它(f9b8ae7 提交信息点名的失败模式)。
  // 归还之后, 孤儿探测最多让别的任务对同一对端并发拨一次号(探测只发握手/SETREQFILEID/
  // HASHSETREQUEST, 一个都不计入 eMule 的 AddRequestCount, 不消费防封禁配额), 取舍与 run() 里
  // SetupDialReservations 兜底 setup 早退路径时的完全一致。
  // 孤儿探测已经建立的那条 TCP 连接不会泄漏: 它写进各自的 SetupProbe::result.conn, 而 SetupRace
  // 由本协程与 run() 之外只剩那些探测协程自己持有 shared_ptr —— 最后一个探测结束(至多再一个
  // per-probe 超时)时 SetupRace 析构, C2CConnection 随之析构并关闭 socket。
  for(std::size_t i = 0; i < pending_slots.size(); ++i){
    if(adopted[i]) continue;
    st.release_file_request_reservation(
        known_sources[race->probes[pending_slots[i]].source_index].endpoint);
  }
  while(held > 0){ st.release_peer_connection(); --held; }
  st.setup_adopt_active = false;
  // 竞速败者被接管的收尾。修复前这些源是被**永久丢弃**的(而且照样占着 known_sources 的去重位),
  // 现在一律转成 worker —— 这条汇总正是"接管确实发生了"的证据。
  st.diag.debug(diag_cat::download, [&]{
    return fmt::format("setup adopter done: {}/{} late probe(s) adopted as workers",
                       pending_slots.size() - remaining, pending_slots.size());
  });
  done_ch.try_send(boost::system::error_code{}, 0);
  co_return;
}

// 开局 Kad 后台查询的收尾/合并协程(与 setup_probe_adopter 同构)。两件事:
//   1) **join**: 那条查询协程持有调用方拥有的 KadNetwork&(生命周期只承诺覆盖 run(), 见
//      launch_open_kad_lookup)。取消/文件已下完时先置 abort 促其在一个查询步内收敛, 但无论如何
//      都必须等到它真的退出 —— 这是 run() 可以安全返回的前提。
//   2) 合并: 把它停在 OpenKadLookup 里的源交给既有的 merge_new_sources(去重 + ip_filter +
//      spawn worker), 与服务器 GETSOURCES / SX2 源交换走同一条路径。
// open_kad_active 在 co_spawn 之前由 run() 同步置位, 本协程退出前清位并发一个 done_ch 令牌 ——
// 与两个 supervisor / setup_probe_adopter 完全一致的收尾契约。
static boost::asio::awaitable<void>
open_kad_merger(WorkerContext wc, std::shared_ptr<OpenKadLookup> lookup, SharedState& st,
                std::vector<ed2k::peer::PeerIdentity>& known_sources,
                std::chrono::milliseconds timeout, std::size_t max_retries,
                std::chrono::milliseconds reconnect_backoff, ResultCh& done_ch){
  // 收尾契约说明: open_kad_active 清位 + done_ch 令牌刻意不用 RAII, 理由与 setup_probe_adopter
  // 处的复审结论完全相同(st/done_ch 活在 run() 帧上, io_context 强杀销毁时 guard 析构是 UAF)。
  boost::asio::steady_timer timer(wc.ex);
  while(lookup->running){
    // 已经不需要新源了就喊停 —— 但仍然要等它自己退出(生命周期, 见函数头)。
    if(st.stopped() || st.alloc.complete()) *lookup->abort = true;
    timer.expires_after(kCancellableWaitSlice);
    co_await timer.async_wait(boost::asio::use_awaitable);
  }
  // callback-only 计数无论如何都要记(它属于"迄今见过的全部源", 见 SharedState 的同名成员)。
  for(const auto& id : lookup->callback_only) st.note_callback_only_source(id);
  lookup->callback_only.clear();
  if(!lookup->fresh.empty() && !st.stopped() && !st.alloc.complete()){
    const std::vector<ed2k::peer::PeerIdentity> candidates = std::move(lookup->fresh);
    lookup->fresh.clear();
    const std::size_t merged = merge_new_sources(wc, st, known_sources, candidates, timeout,
                                                 max_retries, reconnect_backoff, done_ch);
    st.diag.info(diag_cat::kad, [&]{
      return fmt::format("opening Kad lookup merged late: {}/{} new source(s) (known now {})",
                         merged, candidates.size(), known_sources.size());
    });
  }
  st.emit_stats(known_sources.size());
  st.open_kad_active = false;
  done_ch.try_send(boost::system::error_code{}, 0);
  co_return;
}

// F4: 排队保活的常驻循环 —— 与任何一条 TCP 连接无关。
//
// 症状(修复前): 排队中的 UDP REASKFILEPING 只在 queue_wait_phase 内部、且只在该 worker 还抱着
// TCP 连接时才发。而 eMule/aMule 对排队中的下载方约 40s 空闲即主动断开 TCP(CONNECTION_TIMEOUT),
// 我们于是立刻以 upload_queued 退出排队循环、转入 max(reconnect_backoff, peer_reask_interval)
// = 600s 的退避 —— 这 600 秒里一个 reask 都不发, 排队位置自生自灭, 表现为"掉槽就归零"。
//
// 正确的形状: 排队位不该依附于任何一条 TCP 连接 —— 连接关掉之后, 队列位置由一个**与连接完全
// 无关**的常驻循环按对端级周期发 UDP REASKFILEPING 维持, 这正是 eMule 设计这个 UDP 包的用途。
//
// 我方取舍: **保留** queue_wait_phase 抱着 TCP 等 ACCEPTUPLOADREQ 的既有路径(对端若不断开,
// 直接在原连接上收 ACCEPTUPLOADREQ 是最快的晋升通道, engine-to-engine 用例正是这条), 只把
// reask 本身提升为本常驻循环。本路径、queue_wait_phase 的 reask、以及 run_source_session 的
// TCP STARTUPLOADREQ 三者共用 SharedState::file_request_log 这**一份** per-peer 相位记账,
// 因此对同一对端的文件请求间隔恒 >= peer_reask_interval(生产 600s), eMule/aMule
// MIN_REQUESTTIME(590s)防封禁节律不会被"多条路径各发一次"击穿。周期用 peer_reask_interval 而
// 非对照的 1300s: 600s 已满足 590s 下限, 且测试可经 run() 形参缩短。
//
// 退出条件: 用户取消 / 整文件已下完 / 已经没有任何 worker 与编排监督在跑(此时 run() 正在收尾,
// 再保活也无人消费)。与 supervisor_active 同一套 done_ch 收尾协议, 见 run() 的等待循环。
static boost::asio::awaitable<void>
queued_reask_supervisor(WorkerContext wc, SharedState& st,
                        std::chrono::milliseconds peer_reask_interval,
                        ResultCh& done_ch){
  for(;;){
    if(st.stopped() || st.alloc.complete()) break;
    // run() 在 spawn 本协程之前已同步递增过 active_workers(spawn_worker 内), 故首轮不会误判。
    if(st.active_workers == 0 && !st.supervisor_active) break;

    // 每轮至多发一个 reask: reask_gate 本来就是串行的(共享单读者 UdpSocket), 一次一个既符合
    // 该约束, 也让取消/完成的响应粒度保持在一个轮询切片内。
    // 到期判定直接问那份唯一的相位记账(file_request_log), 而不是本表自己再存一份 next_reask ——
    // 两份记账正是本轮修复要消灭的东西。
    auto due = std::find_if(st.queued_reask.begin(), st.queued_reask.end(),
                            [&](const SharedState::QueuedSource& q){ return st.file_request_due(q.endpoint); });
    if(due != st.queued_reask.end()){
      const auto endpoint = due->endpoint;          // 先取值: co_await 期间表可能被增删而失效
      const auto reask_ep = due->reask_ep;
      if(st.take_file_request_slot(endpoint, peer_reask_interval)){
        auto guard = co_await reask_gate_acquire(st.reask_gate);
        auto outcome = co_await peer::reask_source(st.reask_sock, reask_ep, st.hash, kReaskCallTimeout);
        (void)guard;   // 仅靠析构释放令牌
        // QUEUEFULL: 对端队列已满, 保活已无意义 —— 注销登记。worker 侧收到同一信号时会自行按
        // upload_queued 放弃该源, 两者不冲突(注销是幂等的)。
        // ReaskRank/ReaskUnavailable: 保持登记, 下一个周期再发(未响应不代表源没了, 见
        // peer_reask.hpp 对三态结果"均为非致命"的说明)。
        // ReaskFileNotFound: 对端明说没有这个文件, 保活更没意义 —— 同样注销, 否则我们会每个周期
        // 空打它一次 UDP 一直打到任务结束。
        if(std::holds_alternative<peer::ReaskQueueFull>(outcome) ||
           std::holds_alternative<peer::ReaskFileNotFound>(outcome)) st.forget_queued_source(endpoint);
      }
    }
    co_await cancellable_wait(st, wc.ex, kCancellableWaitSlice);
  }
  st.queued_reask_active = false;
  done_ch.try_send(boost::system::error_code{}, 0);
}

// 编排监督(Task 6): 下载存活期间周期性重新 get_sources, 合并未知新源 + 重试已弃的 transient 源;
// 直到 st.stopped()(取消/shutdown)或 st.alloc.complete()(整文件已被下完)。只有 run() 探测到
// server_conn 有值(即有办法查更多源)才会启动本协程——没有服务器连接 = 结构性无法重问, 行为与
// Task 6 之前完全一致(见 run() 内的启动条件), 不影响任何未注入 server_conn 的既有调用方/测试。
//
// 复用既有 get_sources 机制(server_conn->get().get_sources, 与 run_task/download_link 现有的
// 首次取源调用完全同一套 API)——本任务不改"问哪个服务器"(Task 7 范围), 只在其结果之上叠加
// 周期重问 + 合并 + 重试的编排框架, Task 7 更换服务器来源后本框架不需要改动。
//
// 去重复用既有 same_source(id+port), 与 run() 开头 Kad 增源分支同一套判定; ip_filter 判定同理。
// known_sources 即 run() 的 self.sources(单网络线程写入, 无并发)。
//
// Kad 周期补源(冷启动修复): 除服务器 GETSOURCES 外, 每轮还向 Kad 重查一次源(wc.kad_network
// 有值且 kad_peers_provider 当轮取到非空 peers 时)。动机: run() 开头那次一次性 find_sources
// 依赖当时的 kad_peers 快照——桌面 Session 刚启动时主路由表常为空, 那次查询整个被跳过, 该
// 下载的 Kad 腿从此永久缺席(实测源数远少于成熟客户端的主因之一); 且 Kad 索引本身是动态的,
// 成熟客户端也是在下载存活期间周期性重查。provider 每轮重新取主路由表"当下"的快照, 路由表
// 被 bootstrap 喂大后自然开始返回非空。
static boost::asio::awaitable<void>
source_reask_supervisor(WorkerContext wc, SharedState& st,
                        std::vector<ed2k::peer::PeerIdentity>& known_sources,
                        std::chrono::milliseconds timeout, std::size_t max_retries,
                        std::chrono::milliseconds reask_interval,
                        std::chrono::milliseconds reconnect_backoff,
                        KadPeersProvider kad_peers_provider,
                        UdpSourceServersProvider udp_source_servers_provider,
                        ResultCh& done_ch){
  std::size_t empty_cycles = 0;   // 连续"无源可用"空转轮数(Task 6 review 修复 Important#1)
  // F1: 每台服务器"上次全局 UDP 取源"的时刻, 用于兑现 kUdpGlobalSourceReaskInterval 的每服务器
  // 节律(发出即记时刻, 到期才允许再问)。表未命中 = 从未问过 = 立即到期, 因此监督的第一轮就会
  // 问遍全表。记账活在本协程帧里: 生命周期恰好等于这次下载 —— 节律本就是 per-file × per-server
  // 的, 挂在别处反而要额外处理清理。
  std::vector<std::pair<std::pair<IPv4,std::uint16_t>, std::chrono::steady_clock::time_point>> udp_last_poll;
  // PS3: TCP GETSOURCES 这条腿的**独立节律记账**(与监督周期解耦 —— 监督周期还要驱动 UDP/Kad/
  // 死源复活三条腿, 不能为了这一条把整轮拉长)。零值 = 从未问过 = 立即到期, 故首轮照问。
  // 取值与理由见 kServerTcpSourceReaskInterval / kServerTcpSourceFreshness 的声明处注释。
  std::chrono::steady_clock::time_point tcp_next_ask{};
  std::optional<std::chrono::steady_clock::time_point> tcp_last_answer;   // 上次真的拿到源的时刻
  // PS4: Kad 取源腿的独立节律记账。kad_queries 是"已经发起过几次查询", 退避按
  // kKadSourceReaskInterval * min(次数, kKadSourceReaskMaxSteps) 递增(1h -> 7h)。
  std::chrono::steady_clock::time_point kad_next_query{};
  std::size_t kad_queries = 0;
  for(;;){
    co_await cancellable_wait(st, wc.ex, reask_interval);
    if(st.stopped() || st.alloc.complete()) break;

    std::size_t spawned_this_cycle = 0;   // 本轮实际增补(新源 + 重试源)的 worker 数
    // F1: 服务器 TCP 重问只在有登录连接时可做; 没有连接时本轮跳过这一腿, 但**不再整个退出监督**
    // ——UDP 全局取源/Kad/死源复活三条腿与 server_conn 无关, 旧的 `if(!wc.server_conn) break;`
    // 会把它们一并掐掉。
    tl::expected<server::FoundSources,std::error_code> found =
        tl::unexpected(make_error_code(errc::connect_failed));
    // PS3: 两道门。(1) 800s 节律: 修复前这里只要 server_conn 有值就每个监督周期(3 分钟)问一次,
    // 即每小时 20 次 / 每文件, 是 800s 节律(每小时 4.5 次)的 4.4 倍频, 多任务还要成倍叠加 ——
    // 典型的 eserver flood 触发形状, 被降权/临时拉黑之后合规的 UDP 取源腿与登录会话会一起遭殃。
    // (2) 300s 新鲜度: 刚拿到过源就说明服务器侧的索引就是这些, 再问只会拿回同一批被去重挡掉的
    // 条目。两道门的取值与"发出即推进 next = now + 800"的记时口径见 download.hpp 常量声明处。
    bool asked_tcp = false;
    if(wc.server_conn){
      const auto now = std::chrono::steady_clock::now();
      const bool due = now >= tcp_next_ask;
      const bool fresh = tcp_last_answer && (now - *tcp_last_answer) < kServerTcpSourceFreshness;
      if(due && !fresh){
        asked_tcp = true;
        tcp_next_ask = now + kServerTcpSourceReaskInterval;   // 发出即推进, 不等应答
        found = co_await wc.server_conn->get().get_sources(
            st.hash, st.size, std::min<std::chrono::milliseconds>(timeout, kKadReaskQueryTimeout));
        if(st.stopped() || st.alloc.complete()) break;
        if(found && !found->sources.empty()) tcp_last_answer = std::chrono::steady_clock::now();
      }
    }
    if(found){
      // 过滤/去重/spawn 统一走 merge_new_sources(与 Kad 补源块、SX2 源交换同一套判定)。
      std::vector<peer::PeerIdentity> candidates;
      candidates.reserve(found->sources.size());
      for(const auto& src : found->sources) candidates.push_back(peer::PeerIdentity{src, std::nullopt});
      const std::size_t merged = merge_new_sources(wc, st, known_sources, candidates,
                                                   timeout, max_retries, reconnect_backoff, done_ch);
      spawned_this_cycle += merged;
      // 埋点(问题 1: "每台服务器 TCP 取源各返回了多少源")。每 source_reask_interval(生产 3 分钟)
      // 一条, info 级 —— "源数一直不涨"到底是服务器不给还是全被去重挡了, 这一行直接分开。
      st.diag.info(diag_cat::server, [&]{
        return fmt::format("reask: server TCP get_sources -> {} returned, {} new (known now {})",
                           found->sources.size(), merged, known_sources.size());
      });
    } else if(asked_tcp){
      st.diag.debug(diag_cat::server, [&]{
        return fmt::format("reask: server TCP get_sources failed (retry next cycle): {}",
                           diag_fmt::ec(found.error()));
      });
    }
    // get_sources 失败(服务器连接问题等)不致命: 忽略本轮合并, 下个周期继续尝试(eMule 惯例——
    // 服务器暂时联系不上也不放弃下载; 是否需要重连服务器本身属于 Task 7 的服务器选择范围)。

    // F1: 全局 UDP 取源(GLOBGETSOURCES2)常驻周期腿。上面那次 get_sources 只问了**登录的那一台**
    // 服务器, 而 eD2k 每台服务器的源索引彼此独立(A 知道 3 个源、B 知道另外 4 个)——这是我方源数
    // 只有成熟客户端零头的最大成因。正确做法是常驻轮询: 对已知服务器列表里的每一台各发一份,
    // 每台各自按 kUdpGlobalSourceReaskInterval 计时, 且**不带**"已有源就跳过"的门 ——
    // 无论当前有多少源都照问, 只受每服务器的节律约束。
    // Session 只在首次取源时问过一轮, 那是一次性的; 没有这条腿, 下载跑起来之后其它服务器新登记
    // 的源永远进不来。
    if(udp_source_servers_provider){
      auto servers = udp_source_servers_provider();
      const auto now = std::chrono::steady_clock::now();
      std::vector<UdpSourceServer> due;
      for(const auto& srv : servers){
        // 记账键 = (ip, port): udp_flags 变化(met 更新补记了能力位)不应重置冷却节律。
        const auto key = std::pair<IPv4,std::uint16_t>{srv.ip, srv.port};
        auto it = std::find_if(udp_last_poll.begin(), udp_last_poll.end(),
                               [&](const auto& kv){ return kv.first == key; });
        if(it != udp_last_poll.end()){
          if(now - it->second < kUdpGlobalSourceReaskInterval) continue;   // 该台还在冷却期
          it->second = now;
        } else {
          udp_last_poll.emplace_back(key, now);   // 从未问过: 立即到期
        }
        due.push_back(srv);
      }
      // 记账表只保留"当前服务器表里还有的"条目: 长时间下载期间 server.met 更新/add_server 会让
      // 服务器集合漂移, 不裁剪的话这张表会随时间单调变大(每轮还要线性扫描它)。
      udp_last_poll.erase(
        std::remove_if(udp_last_poll.begin(), udp_last_poll.end(), [&](const auto& kv){
          return std::none_of(servers.begin(), servers.end(), [&](const UdpSourceServer& s2){
            return s2.ip == kv.first.first && s2.port == kv.first.second;
          });
        }), udp_last_poll.end());
      if(!due.empty()){
        const auto udp_t0 = std::chrono::steady_clock::now();
        const std::size_t asked = due.size();
        auto udp_found = co_await poll_udp_global_sources(
            st, wc.ex, std::move(due), st.hash, st.size,
            std::min<std::chrono::milliseconds>(timeout, kUdpGlobalSourcePollTimeout));
        if(st.stopped() || st.alloc.complete()) break;
        std::vector<peer::PeerIdentity> candidates;
        candidates.reserve(udp_found.size());
        for(const auto& src : udp_found) candidates.push_back(peer::PeerIdentity{src, std::nullopt});
        const std::size_t merged = merge_new_sources(wc, st, known_sources, candidates,
                                                     timeout, max_retries, reconnect_backoff, done_ch);
        spawned_this_cycle += merged;
        // 埋点(问题 1: "UDP 全局取源、哪台超时")。这一步是并行发问 + 等齐全部应答的 barrier,
        // 整步耗时 = 最慢那一台; 把耗时打出来就能一眼看出是不是又撞上了那台恒定烧满超时的服务器
        // (见 kUdpGlobalSourcePollTimeout 注释里的实测数据)。逐台的成败在 poll 内部被吞掉,
        // 这里只能报总数 —— 逐台归因需要改 poll_udp_global_sources 的返回形状, 见报告。
        st.diag.info(diag_cat::server, [&]{
          return fmt::format("reask: UDP global sources asked {} server(s) -> {} returned, {} new "
                             "in {}ms (known now {})", asked, udp_found.size(), merged,
                             diag_fmt::ms_since(udp_t0), known_sources.size());
        });
      }
    }

    // Kad 补源(动机见函数头注释)。并发安全: run() 开头那次 find_sources 在 spawn 本监督之前
    // 已 co_await 到完成; 本循环内每次 find_sources 同样被 co_await 到完成、轮间隔着
    // cancellable_wait——同一 KadNetwork socket 自始至终单读者, 与 B4 的 ephemeral 实例模型
    // (见 session.cpp run_task 注释)兼容。过滤/去重/spawn 与上方服务器补源块同一套逻辑
    // (peer_identity_from_kad_source → ip_filter → known_sources 去重 → spawn_worker)。
    // find_sources 失败(超时/无应答)与 get_sources 失败同理不致命: 忽略本轮, 下个周期再试。
    // PS4: Kad 腿的两道门(修复前这里每个监督周期就完整重跑一次迭代式 find_sources, 即生产
    // 每 3 分钟一次 = 1h 基准频率的 20 倍, 且**没有**源数封顶)。
    //   (1) 源数门: 已知**存活**源 >= kMaxKadSourcesPerFile(50) 就不查 —— eMule 同为 ">50 源
    //       不查"。用存活口径而非累计口径, 理由同 merge_new_sources, 见 live_source_count。
    //   (2) 递增退避: 3600s * min(已查次数, 7), 即 1h -> 7h(eMule 的 KADEMLIAREASKTIME 同为
    //       小时级)。
    // **只有真的发起了一次查询才推进下次到期时刻**: provider 当轮返回空 peers(冷启动时主路由表
    // 还没被 bootstrap 喂大)时一次查询都没发生, 若也推进就等于把这条腿一睡一小时地睡没了 ——
    // 那正是 SupervisorKadRequeryAddsSourceAfterColdStart 要守住的场景。
    if(wc.kad_network && std::chrono::steady_clock::now() >= kad_next_query &&
       st.live_source_count(known_sources.size()) < kMaxKadSourcesPerFile){
      auto kad_peers = kad_peers_provider ? kad_peers_provider() : std::vector<kad::Contact>{};
      if(!kad_peers.empty()){
        ++kad_queries;
        kad_next_query = std::chrono::steady_clock::now() +
            kKadSourceReaskInterval * static_cast<std::chrono::milliseconds::rep>(
                std::min(kad_queries, kKadSourceReaskMaxSteps));
        const auto file_id = kad_id_from_hash(st.hash);
        const auto kad_timeout = std::min(timeout, kKadReaskQueryTimeout);
        const auto kad_t0 = std::chrono::steady_clock::now();
        // abort 谓词: 本监督必须先退出 run() 才能返回, 而一轮 find_sources 最长 20s 且中途不看
        // 任何外部条件 —— 文件在查询进行中被下完(或用户取消)时, 这 20s 就整段挂在 run() 的收尾上,
        // 与 worker 卡在 connect 里是同一个"进度条走完了还显示下载中"的病(见 abortable 的长注释)。
        // 已经拿到的应答不会被丢弃(中断即返回当前结果, 见 find_sources 声明)。
        auto kad_found = co_await wc.kad_network->get().find_sources(
            kad_peers, file_id, st.size, kad_timeout,
            [&st]{ return st.stopped() || st.alloc.complete(); });
        if(st.stopped() || st.alloc.complete()) break;
        if(!kad_found){
          st.diag.debug(diag_cat::kad, [&]{
            return fmt::format("reask: Kad find_sources over {} peer(s) failed after {}ms: {}",
                               kad_peers.size(), diag_fmt::ms_since(kad_t0),
                               diag_fmt::ec(kad_found.error()));
          });
        }
        if(kad_found){
          std::vector<peer::PeerIdentity> candidates;
          candidates.reserve(kad_found->size());
          std::size_t callback_only = 0;
          bool noted_callback_only = false;
          for(const auto& entry : *kad_found){
            // F3: callback-only(type 3/5/6)源不进 worker spawn 路径(会白连), 但要计入已知源数。
            if(kad_source_kind(entry) == KadSourceKind::callback_only){
              ++callback_only;
              noted_callback_only |= st.note_callback_only_source(entry.answer_id);
              continue;
            }
            auto identity = peer_identity_from_kad_source(entry);
            if(identity) candidates.push_back(*identity);
          }
          const std::size_t merged = merge_new_sources(wc, st, known_sources, candidates,
                                                       timeout, max_retries, reconnect_backoff, done_ch);
          spawned_this_cycle += merged;
          // 埋点(问题 1: "Kad 找到多少源")。callback-only 单独计数 —— 它们确实持有该文件, 但本
          // 引擎尚未实现 buddy/direct 回调通道, 连不上。二者混在一起报会让"Kad 找到 20 个源却
          // 一个都用不上"看起来像 bug, 分开报才看得出这是已知能力缺口(见 KadSourceKind)。
          st.diag.info(diag_cat::kad, [&]{
            return fmt::format("reask: Kad find_sources over {} peer(s) -> {} answers "
                               "({} connectable, {} callback-only), {} new in {}ms (known now {})",
                               kad_peers.size(), kad_found->size(), candidates.size(),
                               callback_only, merged, diag_fmt::ms_since(kad_t0),
                               known_sources.size());
          });
          // merge_new_sources 里没有新源时不会触发上报, 但 callback-only 计数也变了, 补一次。
          if(noted_callback_only) st.emit_stats(known_sources.size());
        }
      }
    }

    // F2: 死源表里已经过冷却期的条目重新尝试(全新 peer_worker 调用, 全新重连预算); 尚未到期的
    // 留在表里等下一轮 —— 这就是 aMule CDeadSourceList 的"过期即可重新成为可用源"语义。注意源
    // 本身仍留在 known_sources 中, 故服务器/Kad/SX2 三条补源路径在冷却期内重复返回它时依旧被
    // merge_new_sources 的去重挡住(等价于 aMule 的 IsDeadSource 拦截), 只有本表的到期路径才会
    // 让它重新上场 —— 这也是这里刻意不走 merge_new_sources 的原因(走了会被自己的去重全部跳过)。
    if(!st.retry_pool.empty()){
      const auto now = std::chrono::steady_clock::now();
      std::vector<peer::PeerIdentity> due;
      std::vector<SharedState::DeadSource> still_cooling;
      for(auto& entry : st.retry_pool){
        if(entry.retry_after <= now) due.push_back(std::move(entry.source));
        else still_cooling.push_back(std::move(entry));
      }
      st.retry_pool = std::move(still_cooling);
      if(!due.empty()) st.diag.info(diag_cat::download, [&]{
        return fmt::format("reask: {} dead source(s) revived, {} still cooling", due.size(),
                           st.retry_pool.size());
      });
      for(auto& identity : due){
        spawn_worker(wc, identity, st, known_sources, timeout, max_retries, reconnect_backoff, done_ch,
                     std::nullopt, {}, 0, false);
        ++spawned_this_cycle;
      }
    }

    // Important#1 修复: "无源可用"有界放弃(阈值/理由见 kMaxEmptyReaskCycles 注释)。本轮既没增补
    // 任何 worker、当前也无活跃 worker → 源已耗尽且服务器/重试池都补不上, 记一轮空转; 连续达到
    // 上限即退出监督, 交由 run() 收尾以源耗尽错误返回。任一进展(增补了 worker 或仍有活跃 worker)
    // 清零重来——给晚到的源机会但有界。
    if(spawned_this_cycle == 0 && st.active_workers == 0){
      // 这条是 warn: 一轮补源什么都没补到、且一个 worker 都不在跑 = 下载事实上停摆。连续
      // kMaxEmptyReaskCycles 轮就会放弃整个任务, 所以每一轮都值得被看见(生产至多 3 条)。
      ++empty_cycles;
      st.diag.warn(diag_cat::download, [&]{
        return fmt::format("reask: idle cycle {}/{} (no new source, no active worker, known={})",
                           empty_cycles, kMaxEmptyReaskCycles, known_sources.size());
      });
      if(empty_cycles >= kMaxEmptyReaskCycles) break;
    } else {
      empty_cycles = 0;
    }
  }
  st.supervisor_active = false;
  st.diag.info(diag_cat::download, [&]{
    return fmt::format("source reask supervisor exited (known={} workers={})",
                       known_sources.size(), st.active_workers);
  });
  done_ch.try_send(boost::system::error_code{}, 0);
}

boost::asio::awaitable<tl::expected<void,std::error_code>>
MultiSourceDownload::run(std::chrono::milliseconds total_timeout,
                         std::size_t max_retries,
                         std::chrono::milliseconds source_reask_interval,
                         std::chrono::milliseconds source_reconnect_backoff,
                         std::chrono::milliseconds peer_reask_interval,
                         std::chrono::milliseconds dead_source_cooldown){
  auto& self = *impl_;
  const auto& diag = self.diag;
  // 一次下载的开篇。info 级, 一行, 给整份日志定位上下文(哪个文件、多大、开局有几个源)。
  const auto run_t0 = std::chrono::steady_clock::now();
  diag.info(diag_cat::download, [&]{
    return fmt::format("download start hash={} size={} initial_sources={} max_conn={} "
                       "total_timeout={}ms", self.hash.to_hex(), self.size, self.sources.size(),
                       self.max_peer_connections, diag_fmt::as_ms(total_timeout));
  });
  // F3: 开局 Kad 查询里见到的 callback-only 源(SharedState 此时还不存在, 先攒在这儿, 构造
  // SharedState 时移交给它继续累加)。
  std::vector<kad::KadID> open_callback_only;
  // B4: peers 由调用方显式传入(self.kad_peers), 不再从 kad_network 自己的路由表取——
  // kad_network 常见是调用方新建的 ephemeral 实例(独立 socket, 不与常驻 Kad 读者抢包,
  // 见 Session::run_task 的用法), 其自身路由表从始至终为空, routing_table().closest_to(...)
  // 恒返回空。真正的候选 peers 来自"主"路由表的快照, 由调用方(如 Session::run_task 从
  // self->kad 快照, 或测试直接构造)通过 Builder::kad_peers() 注入。kad_peers 为空时(未启用
  // Kad, 或主路由表当前没有可用联系人)整段跳过, 行为等同"仅服务器源"(不回归既有路径)。
  // 冷启动补偿: 首次快照为空(启动初期主路由表空)导致这里被跳过时, Kad 增源并不就此缺席——
  // source_reask_supervisor 每个周期经 kad_peers_provider 重新取最新快照补查 Kad(见该函数注释)。
  //
  // 修复前这里是 `co_await kad_network.find_sources(...)` —— 一个**完全串行的前置**: 它返回前
  // 一个 worker 都不会 spawn、一个字节都不会落盘, 而 UI 早已显示"正在下载"。实测那 20.0 秒的
  // 空转与它等满写死超时的证据见 OpenKadLookup 上方的长注释。现在它是一条后台腿, 结果由
  // setup 竞速的轮询循环(下面的 drain_open_kad)与 open_kad_merger 两个消费者取走。
  std::shared_ptr<OpenKadLookup> kad_open;
  if(self.kad_network && !self.kad_peers.empty()){
    // 与 source_reask_supervisor 的周期查源同款上限(见 kKadReaskQueryTimeout): 裸传 total_timeout
    // (生产 300s)时 find_sources 的候选表会被应答持续喂大, 健康 Kad 反而更慢, 实测可吃满整整
    // 300s。封顶后不损失源: 监督每 source_reask_interval 还会再查一次 Kad。
    const auto kad_open_timeout = std::min<std::chrono::milliseconds>(total_timeout, kKadReaskQueryTimeout);
    kad_open = std::make_shared<OpenKadLookup>();
    launch_open_kad_lookup(kad_open, self.kad_network->get(), self.ex, self.kad_peers,
                           kad_id_from_hash(self.hash), self.size, kad_open_timeout,
                           self.ip_filter, self.ip_filter_level, diag);
  }
  // 那条后台查询持有调用方拥有的 KadNetwork&(只承诺覆盖 run(), 见 launch_open_kad_lookup 的
  // 生命周期契约), 因此 setup 阶段的**每一个**早退出口都必须先经过这里。setup 成功之后的正常
  // 路径改由 open_kad_merger 承担同一职责(它同时负责合并结果)。
  auto join_open_kad = [&]() -> boost::asio::awaitable<void>{
    if(!kad_open) co_return;
    *kad_open->abort = true;   // 促其在一个 Kad 查询步(500ms)内收敛, 而不是等满 20s
    boost::asio::steady_timer t(self.ex);
    while(kad_open->running){
      t.expires_after(kCancellableWaitSlice);
      co_await t.async_wait(boost::asio::use_awaitable);
    }
    co_return;
  };
  // 异常出口的兜底。析构器里没法 co_await, 所以它只做"喊停", 把窗口从一次完整的查询预算(20s)
  // 压到一个查询步(500ms), 而不是真正的 join。本文件的既有契约本来就是"run() 不以异常退出"
  // ——两个 supervisor 同样持有调用方拥有的引用, 而 SharedState& 在那条路上一并悬垂, 那是个更
  // 大的问题, 不在本次修复范围内。正常路径(含取消/setup 失败)的真正 join 见 join_open_kad 与
  // open_kad_merger; 那两条路上本析构器执行时 running 已为 false, 这里退化为空操作。
  struct OpenKadAbortOnUnwind {
    std::shared_ptr<OpenKadLookup> lookup;
    ~OpenKadAbortOnUnwind(){ if(lookup) *lookup->abort = true; }
  } open_kad_abort_guard{kad_open};

  // 阶段一前置: HighID 源(可直连)优先。setup 竞速只覆盖 HighID 源(理由见下方竞速处的长注释),
  // 本次 stable_partition 把它们排到前面, 于是 [0, high_id_end) 是初始 HighID 集合、
  // [high_id_end, size) 是 LowID 兜底循环的扫描范围。注意这个前缀性质**只对初始源表成立**:
  // 后台 Kad 腿会在竞速进行中往尾部追加源, 竞速的候选因此改由显式队列 hi_candidates 维护
  // (见下), 而不再依赖"HighID 一定在前缀里"。partition 改变 self.sources 顺序, 下面的 raccoon
  // 阶段沿用该顺序 spawn worker(worker 并发, 顺序不影响正确性)。
  partition_high_id_first(self.sources);

  // 阶段一: setup — **并发竞速**从最先应答的源拿 hashset, 连接复用给该源 worker。
  // 每源用 kSetupPerSourceTimeout 短超时上限, 不让单个源吃满整个 total_timeout; setup 整体
  // 仍以 total_timeout 为总预算(setup_deadline)。
  //
  // 修复前这里是严格串行的: 逐个源试, 每个最多 15s, **在某个源成功之前一个 worker 都不会
  // spawn**, 整个下载零活动。源少(2 个)时看不出来, 多服务器取源之后源有 130-180 个, 前面若干个
  // 恰好在排队/不响应就是纯干等。实测(真实 server.met 8 台 + nodes.dat, 3.3MB 文件):
  //   第一次 —— 第一行进度出现在 55.1s(此前零活动), 真正传输只有 13s, 90 秒里 85% 是干等;
  //   第二次 —— 第一行进度出现在 223.9s(≈ 15 个源 × 15s, 与串行假设严丝合缝), 到 600s 被掐断
  //             时一个字节都没下到。
  // 用户侧症状: "很久才开始下载"、"中途出现 0kb"。
  // 共享 reask UdpSocket 提前到 setup 之前创建: 它的真实本地端口要在每条源连接的 mule-info
  // 握手里通告(排队保活 REASKFILEPING 从它发出, 对端按 (IP, 通告端口) 反查排队记录; 通告 0
  // 会被对端答 QUEUEFULL 误导弃源)。之后按值移交给 SharedState, 端口号先行取出。
  // worker 的单次 RPC 预算(见 kPeerOpTimeout): 与 total_timeout(整个下载编排的总预算)解耦。
  // supervisor 增补 worker 时也用它(其 timeout 形参即由此传入)。
  const auto peer_op_timeout = std::min<std::chrono::milliseconds>(total_timeout, kPeerOpTimeout);
  // F1: 块数据流的空闲超时。与 peer_op_timeout("单次 RPC 等待上限")刻意分开: 一次 REQUESTPARTS
  // 最多带回 540KiB, 由对端切成几十个 ~10KiB 子帧陆续送达, 合法耗时可以远超单次 RPC 上限——能判
  // "断了"的唯一信号是"多久没有新数据到达"(aMule DOWNLOADTIMEOUT 同一语义)。与 total_timeout 取
  // min 使测试传入的短预算仍然生效; 生产 total_timeout=task_io_timeout(60s) => 空闲上限 60s。
  const auto block_idle_timeout = std::min<std::chrono::milliseconds>(total_timeout, peer::kBlockStreamIdleTimeout);

  net::UdpSocket reask_sock(self.ex);
  // 调用方注入的身份(client_id/server/tcp_port) + run() 才知道的 reask 端口, 合成完整通告身份
  DownloaderIdentity ident = self.identity;
  ident.announce_udp_port = reask_sock.local_endpoint().port();

  // 反封禁记账: 账本必须先于 setup 存在(见 file_request_ledger.hpp 顶部注释)。setup 的每个探测
  // 在拨号**之前**取一个拨号预留(try_reserve_dial), 结算之后把它交回给该源的 worker(run() 就地
  // 或 adopter 代劳), 于是"一个对端同一时刻只有一次拨号"这条不变量对并发 setup 也成立。
  //
  // 账本的所有权: 调用方注入了就用它(Session 一份, 全部任务 + 全部代次共用, 相位因此跨任务、
  // 跨暂停/恢复存活); 没注入就自建一份 run 级的(app::download_link 这条 CLI 路径, 一个进程只跑
  // 一次下载, 两者在那里等价)。shared_ptr 由本协程帧持有 —— 它保活账本直到收尾等待循环确认
  // 最后一个 worker/监督已退出, 因此下面塞进 SharedState 的裸指针在任何 worker 眼里都有效。
  auto ledger_owner = self.file_request_ledger ? self.file_request_ledger
                                               : std::make_shared<FileRequestLedger>();
  FileRequestLedger& ledger = *ledger_owner;

  // setup 期间取得的拨号预留必须在 run() 的**每一个**出口归还: 账本现在是 Session 级的, 一条
  // 泄漏的预留会让该对端的 due() 永远为 false, 永久挡住后续所有任务。正常路径上归还由下方的
  // spawn 循环(已结算的探测)与 setup_probe_adopter(仍在飞的探测)逐个完成, 完成后 dismiss();
  // 本 guard 只兜底 setup 期间的早退路径(两处 stop 取消 + 无胜出者 + 意外异常)。
  // 早退时仍在飞的探测就此成为孤儿, 它们的预留被提前归还 —— 最坏后果只是别的任务可能对同一
  // 对端并发拨一次号(探测不发文件请求, 不消费配额), 远轻于"永久挡住这个对端"。
  struct SetupDialReservations {
    FileRequestLedger& ledger;
    std::vector<server::SourceEndpoint> held;
    void take(const server::SourceEndpoint& ep){ held.push_back(ep); }
    void dismiss() noexcept { held.clear(); }
    ~SetupDialReservations(){ for(const auto& ep : held) ledger.release_reservation(ep); }
  } setup_reservations{ledger, {}};

  auto race = std::make_shared<SetupRace>();
  // 预留到当下的源数。后台 Kad 腿仍可能在竞速进行中往源表追加候选、于是探测数超出这个预留 ——
  // 那是安全的: 所有访问(探测协程的回写、run() 的收割、adopter 的接管)一律按**下标**寻址且
  // 不跨挂起点持有元素引用(见 SetupRace 注释), 重分配影响不到任何人。预留只是省掉几次拷贝。
  race->probes.reserve(self.sources.size());
  constexpr std::size_t kNoWinner = static_cast<std::size_t>(-1);
  std::size_t winner = kNoWinner;
  std::error_code setup_err = make_error_code(errc::connect_failed);
  const auto setup_deadline = std::chrono::steady_clock::now() + total_timeout;
  const auto setup_remaining = [&]{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        setup_deadline - std::chrono::steady_clock::now());
  };

  // 竞速窗口宽度 K = max_peer_connections(默认 20)。取值理由:
  //  1) 探测就是真实的 TCP 连接, 窗口宽度理应受同一个并发上限约束 —— 用别的常数等于凭空开了
  //     第二套预算。
  //  2) 成熟客户端根本没有"串行 setup"这个阶段: 它们从 t=0 起就按并发上限把"正在连接/正在
  //     传输"的名额填满, hashset 只是每条连接上的一个普通步骤。K = 20 是本引擎在"必须先拿到
  //     hashset 才能建 PartFile"这个约束下能给出的最接近的等价物。
  //  3) 量级校验: 实测那条 224s 的用例是 15 个源串行 × 15s; K=20 时这 15 个源同一批发出,
  //     整批耗时收敛到单个 per-probe 超时(<= 15s), 且只要其中任意一个健康源在几百毫秒内应答
  //     就立刻胜出。
  const std::size_t setup_window = self.max_peer_connections ? self.max_peer_connections : 1;

  // 并发探测**只覆盖 HighID 源**(partition_high_id_first 之后它们是 self.sources 的前缀)。
  // 理由一: LowID 源要走 服务器 CALLBACKREQUEST + InboundListener::accept_peer, 而 accept_peer
  // 既不可取消也无法并发地按源路由(见 setup_source_phase 的 D1 注释), 把它放进竞速只会让一个
  // 注定超时的等待白占一个窗口位。理由二(更硬): 探测协程可能比 run() 活得更久, 而
  // server_conn/listener 是调用方拥有、只承诺覆盖 run() 的引用 —— HighID 路径完全不需要它们,
  // 于是探测可以做到纯值捕获、绝不悬垂(见 launch_setup_probe)。
  const std::size_t high_id_end = static_cast<std::size_t>(
      std::count_if(self.sources.begin(), self.sources.end(),
                    [](const peer::PeerIdentity& s){ return !s.endpoint.low_id(); }));
  // 竞速候选队列。修复前这里是一个 `next_candidate < high_id_end` 的游标, 它默认"HighID 源是
  // self.sources 的固定前缀" —— 而开局 Kad 现在是一条后台腿, 会在竞速**进行中**往源表尾部追加
  // 新源, 前缀假设不再成立。显式队列既容纳后来者, 又保持"每个源只入队一次"。
  std::deque<std::size_t> hi_candidates;
  for(std::size_t i = 0; i < high_id_end; ++i) hi_candidates.push_back(i);
  // 拨号预留一时拿不到(该对端此刻正被**别的任务**的探测/worker 拨着)的候选先放这里, 下一轮
  // 再试, 而不是像修复前那样直接丢弃。丢弃在 run 级账本下无所谓(只可能是源表里的重复端点),
  // 但账本升到 Session 级之后, 跨任务的短暂占用会变成"这个源本次 setup 永久出局" —— 只有一个
  // 源的任务会因此直接 setup 失败。上限仍由 setup_deadline 兜底, 不会无限等。
  std::deque<std::size_t> deferred;
  // 同一源在初始源表里重复出现(GETSOURCES 不保证去重)时只拨一次号: 这条判定过去是靠"第二次
  // try_reserve 会被自己的预留挡下"隐式实现的, 现在预留失败要走 deferred 重试路径, 必须显式
  // 区分"我自己已经在探测它了"(永久跳过)与"别人正占着它"(稍后重试)。
  const auto already_probed = [&](const server::SourceEndpoint& ep){
    return std::any_of(race->probes.begin(), race->probes.end(), [&](const SetupProbe& p){
      return same_source(self.sources[p.source_index].endpoint, ep);
    });
  };
  // 后台 Kad 腿已经到货的源: 并进源表与竞速候选队列。
  // 线程/生命周期: 只在 run() 自己的循环体里调用, 此刻没有任何协程挂在 self.sources 的引用上,
  // 因此 push_back 引发的重分配是安全的(唯一一处跨挂起点按引用用到源表元素的是下面 LowID 兜底
  // 循环里的 fetch_hashset(self.sources[i], ...), 而那段期间 run() 处于挂起态、不会调用本函数)。
  // 已发出的探测按**下标**回写 SetupRace, 同样不受源表增长影响。
  const auto drain_open_kad = [&]{
    if(!kad_open) return;
    if(kad_open->fresh.empty() && kad_open->callback_only.empty()) return;
    auto fresh = std::move(kad_open->fresh);
    kad_open->fresh.clear();
    for(auto& identity : fresh){
      const bool duplicate = std::any_of(self.sources.begin(), self.sources.end(),
                                         [&](const peer::PeerIdentity& current){
                                           return same_source(current.endpoint, identity.endpoint);
                                         });
      if(duplicate) continue;
      const bool high_id = !identity.endpoint.low_id();
      self.sources.push_back(std::move(identity));
      // HighID 才进竞速(理由见上方"只覆盖 HighID"的两条); LowID 由下面的兜底循环覆盖 —— 它按
      // 下标扫到 self.sources.size(), 天然包含后来并进去的这些。
      if(high_id) hi_candidates.push_back(self.sources.size() - 1);
    }
    for(const auto& id : kad_open->callback_only)
      if(std::find(open_callback_only.begin(), open_callback_only.end(), id) == open_callback_only.end())
        open_callback_only.push_back(id);
    kad_open->callback_only.clear();
    // SharedState 尚未存在(setup 之后才构造), 这里直接走 Impl 上的回调。活跃数此刻必然为 0。
    if(self.on_stats)
      self.on_stats(DownloadStats{self.sources.size() + open_callback_only.size(), 0, 0, 0});
  };
  // 开局 Kad 这条腿是否还可能给出新源。竞速的退出条件必须带上它: 实测那次服务器只给了 2 个源,
  // 若在候选耗尽时就地收场, setup 会以 connect_failed 失败、整个任务直接告负 —— 这正是"不能
  // 简单地有源就不等 Kad"的那一半。
  const auto open_kad_pending = [&]{ return kad_open && kad_open->running; };

  // 埋点(setup 竞速, 问题 2 的整段口径)。setup 是"添加任务后很久没动静"的头号嫌疑段 —— 修复前
  // 它是串行的, 实测第一行进度出现在 224s(15 个源 × 15s)。整段耗时与胜出者必须一眼可见。
  diag.info(diag_cat::download, [&]{
    return fmt::format("setup race begin: {} source(s), {} highid candidates, window={}, "
                       "kad_leg={}", self.sources.size(), high_id_end, setup_window,
                       open_kad_pending() ? "running" : "none");
  });
  boost::asio::steady_timer setup_timer(self.ex);
  // 竞速的轮询步长从 2ms 起指数退避到 kCancellableWaitSlice(200ms)。固定 200ms 会给**每一次**
  // 下载凭空加上至少一个 200ms 的起步延迟 —— 健康的本地/近端源往往几毫秒就应答完握手, 那正是
  // 本次修复最想拿回的时间。退避之后: 快源在 2-8ms 内被发现, 慢源的等待仍收敛到 200ms 粗网格,
  // 不会为了等一个 15 秒的黑洞而空转 CPU。
  auto setup_slice = std::chrono::milliseconds{2};
  for(;;){
    if(self.stop && *self.stop){
      co_await join_open_kad();
      co_return tl::unexpected(make_error_code(errc::cancelled));
    }
    const auto remaining = setup_remaining();
    if(remaining <= std::chrono::milliseconds::zero()) break;
    drain_open_kad();   // 后台 Kad 腿到货的源当轮就能进竞速
    // 先收割: 任何一个成功的探测即为胜出者(先到先得, 与"最快应答的源"同义)。
    std::size_t in_flight = 0;
    for(std::size_t i = 0; i < race->probes.size(); ++i){
      const auto& p = race->probes[i];
      if(!p.settled){ ++in_flight; continue; }
      if(p.ok && winner == kNoWinner) winner = i;
      if(!p.ok && p.err) setup_err = p.err;
    }
    if(winner != kNoWinner) break;
    // 再补满窗口(滑动窗口而非固定分批: 一个探测失败就立刻放进下一个源, 不必等最慢的那个)。
    // 每个被推迟的候选在本轮至多重试一次, 否则内层循环会在"拿不到预留 -> 重新入队 -> 再取出"
    // 之间空转。
    std::size_t deferred_budget = deferred.size();
    while(in_flight < setup_window){
      std::size_t idx = 0;
      if(!hi_candidates.empty()){ idx = hi_candidates.front(); hi_candidates.pop_front(); }
      else if(deferred_budget > 0){ idx = deferred.front(); deferred.pop_front(); --deferred_budget; }
      else break;
      const auto& src = self.sources[idx];
      if(already_probed(src.endpoint)) continue;   // 源表里的重复端点: 本次 run 只拨一次号
      // 拨号预留(不看相位): 探测只发握手/SETREQFILEID/HASHSETREQUEST, 一个都不计入 eMule 的
      // AddRequestCount, 因此它不消费防封禁配额; 相位由随后 worker 发 STARTUPLOADREQ 时才消费
      // (见 file_request_ledger.hpp try_reserve_dial 的长注释)。
      if(!ledger.try_reserve_dial(src.endpoint)){ deferred.push_back(idx); continue; }
      setup_reservations.take(src.endpoint);
      race->probes.push_back(SetupProbe{idx, false, false, {}, {}});
      launch_setup_probe(race, race->probes.size() - 1, self.ex, src, self.hash, self.size,
                         std::min<std::chrono::milliseconds>(kSetupPerSourceTimeout, remaining),
                         self.ip_filter, self.ip_filter_level, self.obfuscation_policy,
                         self.local_user_hash, ident, diag);
      ++in_flight;
    }
    // 候选耗尽、全部结算, 且后台 Kad 腿也不可能再给出新源 -> 竞速阶段结束(下面还有 LowID 兜底)。
    if(in_flight == 0 && hi_candidates.empty() && deferred.empty() && !open_kad_pending()) break;
    // 竞速期间也上报一次: 此时 worker 数必然为 0, 但"已经连出去几条"是可见的(见 DownloadStats)。
    if(self.on_stats)
      self.on_stats(DownloadStats{self.sources.size() + open_callback_only.size(), 0, in_flight, 0});
    setup_timer.expires_after(setup_slice);
    co_await setup_timer.async_wait(boost::asio::use_awaitable);
    setup_slice = std::min(kCancellableWaitSlice, setup_slice * 2);
  }

  // LowID 兜底: 一个 HighID 源都没有(或全都失败)时, 仍按修复前的串行方式逐个试 LowID 源 ——
  // 它们需要 server_conn/listener, 只能在 run() 的帧上同步 co_await(见上方"只覆盖 HighID"的
  // 理由二)。结果同样登记进 race->probes(settled=true), 使下面的 spawn 逻辑对两条路径统一。
  // 外层重试: 一整趟下来若"只是因为某些源此刻正被别处拨着"而没能试到, 就等一个切片再来一趟,
  // 而不是就地以 connect_failed 收场。理由与竞速那边的 deferred 队列相同 —— 账本升到 Session
  // 级之后, 拨号预留是**跨任务**的, 两个任务共用同一个 LowID 源时后来者会撞上它。上限仍是
  // setup_deadline。已经试过并失败的源留在 race->probes 里, 由 already_probed 挡住重复尝试,
  // 因此每个源在整个 setup 期间仍然只被拨一次号。
  // 竞速期间后台 Kad 腿最后到货的那批也要并进来(它们里的 HighID 源已被上面的循环覆盖, 只有
  // 竞速结束之后到货的才会落到这里, 由本轮兜底逐个尝试)。
  drain_open_kad();
  while(winner == kNoWinner){
    bool blocked_by_dial = false;
    for(std::size_t i = high_id_end; i < self.sources.size(); ++i){
      if(self.stop && *self.stop){
        co_await join_open_kad();
        co_return tl::unexpected(make_error_code(errc::cancelled));
      }
      const auto remaining = setup_remaining();
      if(remaining <= std::chrono::milliseconds::zero()) break;
      if(already_probed(self.sources[i].endpoint)) continue;
      // 与上面的竞速同一套拨号预留(不看相位, 理由见 try_reserve_dial)。
      if(!ledger.try_reserve_dial(self.sources[i].endpoint)){ blocked_by_dial = true; continue; }
      setup_reservations.take(self.sources[i].endpoint);
      race->probes.push_back(SetupProbe{i, true, false, {}, {}});
      const std::size_t slot = race->probes.size() - 1;
      // 与用户取消竞速: LowID 探测的 callback_request + accept_peer 单源最长
      // kSetupPerSourceTimeout 不可打断, 而本循环在 run() 的帧上同步执行 —— 修复前用户在此
      // 期间点取消, 要等当前源跑满超时才轮到下一次 stop 检查。stop 由切片轮询监视(与本文件
      // cancellable_wait 同一模型); 输家协程(探测)被取消的安全性与 abortable 同一论证 ——
      // 本次探测的连接随尝试一并放弃, 不会被复用。
      auto probe_op = fetch_hashset(self.ex, self.sources[i], self.hash, self.size,
                                    std::min<std::chrono::milliseconds>(kSetupPerSourceTimeout, remaining),
                                    self.server_conn, self.listener, self.ip_filter, self.ip_filter_level,
                                    self.obfuscation_policy, self.local_user_hash, ident);
      auto stop_watch = [](std::shared_ptr<const bool> stop) -> boost::asio::awaitable<void> {
        boost::asio::steady_timer timer(co_await boost::asio::this_coro::executor);
        for(;;){
          if(stop && *stop) co_return;
          timer.expires_after(kCancellableWaitSlice);
          co_await timer.async_wait(boost::asio::use_awaitable);
        }
      };
      tl::expected<FetchResult, std::error_code> r = tl::unexpected(make_error_code(errc::cancelled));
      {
        using namespace boost::asio::experimental::awaitable_operators;
        auto raced = co_await (std::move(probe_op) || stop_watch(self.stop));
        if(raced.index() == 0) r = std::get<0>(std::move(raced));
      }
      auto& p = race->probes[slot];   // 重新按下标取: 本文件统一约定"不跨 co_await 持有元素引用"
      if(r){ p.ok = true; p.result = std::move(*r); winner = slot; break; }
      p.err = r.error();
      setup_err = r.error();
    }
    if(winner != kNoWinner || !blocked_by_dial) break;
    if(self.stop && *self.stop){
      co_await join_open_kad();
      co_return tl::unexpected(make_error_code(errc::cancelled));
    }
    if(setup_remaining() <= std::chrono::milliseconds::zero()) break;
    setup_timer.expires_after(kCancellableWaitSlice);
    co_await setup_timer.async_wait(boost::asio::use_awaitable);
    drain_open_kad();
  }

  // 一个源都没能给出 hashset: 与修复前同一结局。仍在飞的探测就此成为孤儿(安全性见
  // launch_setup_probe); 它们的拨号预留由 setup_reservations 的析构归还(见其注释)。
  if(winner == kNoWinner){
    // 开局 Kad 后台查询持有调用方拥有的 KadNetwork&, 本出口同样必须先 join(见 join_open_kad)。
    co_await join_open_kad();
    // setup 全军覆没 = 这次下载连起跑线都没到。error 级, 带上"试过几个源、最后一个错误是什么",
    // 这两项合起来就是全部可用信息(逐源的失败已由各探测在 debug 级记过)。
    diag.error(diag_cat::download, [&]{
      return fmt::format("setup race failed after {}ms: no source produced a hashset "
                         "({} probe(s) over {} source(s)), last error: {}",
                         diag_fmt::ms_since(run_t0), race->probes.size(), self.sources.size(),
                         diag_fmt::ec(setup_err));
    });
    co_return tl::unexpected(setup_err);
  }
  diag.info(diag_cat::download, [&]{
    return fmt::format("setup race won by {} after {}ms ({} probe(s) launched)",
                       diag_fmt::endpoint(self.sources[race->probes[winner].source_index].endpoint),
                       diag_fmt::ms_since(run_t0), race->probes.size());
  });
  FetchResult fr = std::move(race->probes[winner].result);

  // 共享状态 (仅网络线程访问 → 无锁)。pf 为空 (M1 不接 .part.met); alloc 从 pf 恢复 (全 pending)。
  PartFile pf(self.out, self.size, self.hash, fr.part_hashes);
  // audit A: open_for_write() 此前在生产代码里**一次都没被调用过**(只有单测用)。保存目录不存在/
  // 只读/无权限时 f.open 失败, 而写入路径修复前不检查流状态 —— 每次写都是静默 no-op 却照样记账,
  // 于是要等整个 part 灌满、回读 MD4 失败才暴露, 且被错怪到源头上。这道门把它变成开工前的一次
  // 判定: 一个字节都不下, 直接以 disk_error 收场。
  if(!pf.open_for_write()){
    diag.error(diag_cat::download, [&]{
      return fmt::format("cannot open output for writing: {}", self.out.string());
    });
    co_return tl::unexpected(make_error_code(errc::disk_error));
  }
  BlockAllocator alloc(self.size, fr.part_hashes, self.aich, pf);
  // 每个源都要有一个 worker(见下方 spawn 循环: 竞速的败者不再被丢弃), 故容量按整张源表算。
  const std::size_t n_workers = self.sources.size();
  // 位置初始化只覆盖到 active_workers 为止(它之后的成员——F6 的名额计数、first_err 等——全部
  // 依赖各自的默认成员初始化器/默认构造, 不再在此处按位置给值; 中间插入新成员时位置列表极易
  // 静默错位, 见下方"聚合初始化后补显式赋值"的同一理由)。
  SharedState st{std::move(pf), std::move(alloc), std::nullopt, self.aich, self.hash, self.size,
                 self.disk_ex, std::move(reask_sock), ReaskGate(self.ex, 1),
                 false, /*active_workers=*/0};
  // 聚合初始化后补显式赋值: SharedState 尾部含 NDEBUG 条件成员, 位置初始化脆弱, 显式赋值更安全。
  // active_workers 从 0 开始, 由下面 spawn_worker 逐个递增(Task 6: 与 source_reask_supervisor
  // 动态增补 worker 时递增的方式统一, 不再在此处一次性赋值 n_workers)。
  st.max_peer_connections = self.max_peer_connections ? self.max_peer_connections : 1;   // F6
  st.callback_only_sources = std::move(open_callback_only);   // F3: 承接开局 Kad 查询的计数
  st.on_progress = self.on_progress;
  st.on_stats = self.on_stats;
  st.on_partial_share = self.on_partial_share;   // P1(.part 参与分享), 见 publish_partial_share
  st.wire_meter = self.wire_meter;   // 测速计数器(只喂速度, 不喂进度; 见 SharedState::wire_meter)
  st.credits = self.credits;         // 对端信用记账(见 SharedState::credits); 为空 = 不记账
  st.diag = self.diag;
  st.pf.set_diag(self.diag);   // part 级 MD4 判决只有 PartFile 内部做得出来, 见 part_file.cpp
  st.stop = self.stop;
  // 反封禁账本: SharedState 只借用, 不拥有(见 file_request_ledger.hpp / SharedState::file_requests
  // 的注释)。setup 阶段已经在同一本账上取过拨号预留, worker 与两条 UDP 路径从此共用它。
  st.file_requests = &ledger;
  st.reask_gate.try_send(boost::system::error_code{});   // 初始塞一个令牌: 门闸起始态="空闲可用"
  // F5 断点续传恢复值 + 初始上报(续传时非 0)。口径与本轮之后每一次上报完全相同(都是
  // pf.done_bytes(), 见 SharedState::sync_progress): 块级状态才是 .part.met(E1)真正持久化的
  // 粒度 —— 早先用 pf.gaps() 算是 part 粒度的(整 part 未完成就整段算缺失), 单 part 文件只要
  // 没下完 gap 就覆盖全文件 → 恢复后显示"已传输 0 B", 多 part 文件同理会少算未完成 part 里
  // 已下好的块。
  st.sync_progress();
  if(self.aich) st.checker.emplace(*self.aich, self.size);

  // 阶段二: raccoon — **每个源**一个 worker(竞速胜出者复用它的连接)。Task 6:
  // 之后 source_reask_supervisor 可能动态增补更多 worker, done_ch 容量按上限预留充分余量
  // (GETSOURCES 单次应答受协议 u8 计数上限 255, 加上初始批次与 transient 重试池, 1024 足够宽松;
  // try_send 是非阻塞的 fire-and-forget, 容量不足会静默丢 token 导致 run() 的收尾等待永久挂起,
  // 故宁可预留充分)。
  //
  // 修复前这里是 `for(i = setup_idx; ...)` —— setup 里试过并失败的那些源被**永久丢弃**, 整场
  // 下载再也不会用它们。而 setup 失败在 eD2k 里绝大多数只是"此刻在排队/一时不响应"这种常态,
  // 它们仍然是完全可用的源; 更糟的是它们照样留在 known_sources 里, 于是后续所有 GETSOURCES /
  // Kad / SX2 补源都会被去重挡掉, 源数只减不增。现在一律 spawn, 由 peer_worker 既有的
  // 重连/死源冷却/复活机制去判定它们到底行不行。
  WorkerContext wc{self.ex, self.server_conn, self.listener, self.ip_filter, self.ip_filter_level,
                   self.obfuscation_policy, self.local_user_hash, peer_reask_interval,
                   block_idle_timeout, dead_source_cooldown, ident, self.kad_network, self.diag};
  ResultCh done_ch(self.ex, n_workers + kDoneChannelHeadroom);
  // 每个源当下的状态: 0=从未被探测, 1=探测已结算, 2=探测仍在飞(交给 setup_probe_adopter)。
  std::vector<std::uint8_t> probe_state(self.sources.size(), 0);
  std::vector<std::size_t> probe_slot(self.sources.size(), kNoWinner);
  std::vector<std::size_t> pending_slots;
  for(std::size_t i = 0; i < race->probes.size(); ++i){
    const auto& p = race->probes[i];
    probe_state[p.source_index] = p.settled ? 1 : 2;
    probe_slot[p.source_index] = i;
    if(!p.settled) pending_slots.push_back(i);
  }
  for(std::size_t i = 0; i < self.sources.size(); ++i){
    if(probe_state[i] == 2) continue;             // 探测在飞: 绝不并发拨第二次号, 见 adopter
    const std::size_t slot = probe_slot[i];
    if(slot != kNoWinner){
      // 探测已结算: 归还它占着的拨号预留, 交给该源的 worker 重新申请(单线程, 中间没有挂起点,
      // 也没有第三方能插进来 —— 两条 UDP 路径此刻还没有任何登记在册的排队源)。
      st.release_file_request_reservation(self.sources[i].endpoint);
    }
    // 该对端的文件请求相位此刻是否已到期。**只有到期才复用探测连接**: worker 的第一步就是
    // await_file_request_slot(生产最长 600s), 而对端对空闲连接约 40s 就断 —— 攥着一条注定
    // 会死在等待期里的连接毫无意义, 还会让 worker 白白多做一次 connection_closed 重试。
    // 全新下载/无 Session 账本时这里恒为 true(相位表里没有该对端 = 从未问过), 因此这条判定
    // 对既有路径零影响; 它只在"账本活到上一次任务/上一次运行"时才起作用(暂停恢复、多任务)。
    const bool phase_due = st.file_request_due(self.sources[i].endpoint);
    if(slot == winner && phase_due){
      // 胜出者: 复用竞速里建好的那条连接(已 HELLO+EMULEINFO+SETREQFILEID+HASHSETREQUEST)。
      spawn_worker(wc, self.sources[i], st, self.sources, peer_op_timeout, max_retries,
                  source_reconnect_backoff, done_ch,
                  std::move(fr.conn), std::move(fr.fs_parts), fr.source_udp_port,
                  fr.peer_supports_sx2, fr.peer_supports_aich, fr.peer_user_hash);
    } else if(slot != kNoWinner && phase_due && race->probes[slot].ok){
      // 探测成功但没赢得竞速: 连接同样复用, 理由见 setup_probe_adopter 的长注释 —— 关键不是
      // 省一次拨号, 而是让"每个对端在一个 peer_reask_interval 窗口内只被拨一次号"对全部源成立。
      auto& p = race->probes[slot];
      spawn_worker(wc, self.sources[i], st, self.sources, peer_op_timeout, max_retries,
                  source_reconnect_backoff, done_ch,
                  std::move(p.result.conn), std::move(p.result.fs_parts),
                  p.result.source_udp_port, p.result.peer_supports_sx2,
                  p.result.peer_supports_aich, p.result.peer_user_hash);
    } else {
      spawn_worker(wc, self.sources[i], st, self.sources, peer_op_timeout, max_retries,
                  source_reconnect_backoff, done_ch, std::nullopt, {}, 0, false);
    }
  }

  // 仍在飞的探测交给收尾协程逐个接管(见 setup_probe_adopter)。必须在 co_spawn 之前同步置位,
  // 与两个 supervisor 同一理由(避免收尾循环在它真正开始执行前误判"没人在跑"而提前退出)。
  if(!pending_slots.empty()){
    st.setup_adopt_active = true;
    boost::asio::co_spawn(self.ex,
      setup_probe_adopter(wc, race, std::move(pending_slots), st, self.sources,
                          peer_op_timeout, max_retries, source_reconnect_backoff, done_ch),
      boost::asio::detached);
  }
  // 到这里, setup 期间取得的每一个拨号预留都已经有了明确的归属: 已结算的探测由上面的 spawn
  // 循环归还, 仍在飞的交给了 adopter。guard 的兜底职责就此结束 —— 不 dismiss 的话它会在 run()
  // 返回时(此刻 worker 早已全部退出)去清 reserved 位, 而那时账本是 Session 级的, 该位很可能
  // 属于**另一个任务**正在进行的拨号。
  setup_reservations.dismiss();

  // Task 6: 只有存在服务器连接(有办法查更多源)才启动周期重问监督; 无服务器连接(如多数既有
  // 单测/直接构造场景)时行为与 Task 6 之前完全一致——不启动监督, 下方收尾等待循环退化为原来的
  // "等到 active_workers 归零"。supervisor_active 必须在 co_spawn 之前同步置位(而非等协程自己
  // 跑到才置位), 避免下方收尾循环在监督协程真正开始执行前就误判"没有监督在跑"而提前退出。
  // F4: 排队保活常驻循环。无条件启动 —— 它不依赖服务器连接/Kad/任何补源腿, 只依赖"有源在排队"
  // 这一事实, 而排队随时可能发生。空转成本仅为一个 kCancellableWaitSlice 周期的定时器轮询, 且
  // 在没有 worker 也没有编排监督时会自行退出(见该函数注释)。必须在上面的 spawn_worker 循环之后
  // 启动: 它的退出条件读 active_workers, 需要那些递增已经同步发生。
  st.queued_reask_active = true;
  boost::asio::co_spawn(self.ex,
    queued_reask_supervisor(wc, st, peer_reask_interval, done_ch),
    boost::asio::detached);

  // 开局 Kad 后台查询: 从这里起由 open_kad_merger 承担 join + 合并两件事(见该函数注释)。
  // 无条件启动(只要这条腿存在) —— 即便查询已经结束, 也可能还有一批源停在 OpenKadLookup 里没被
  // 上面最后一次 drain 取走(查询完成与 drain 之间存在窗口)。
  if(kad_open){
    st.open_kad_active = true;
    boost::asio::co_spawn(self.ex,
      open_kad_merger(wc, kad_open, st, self.sources, peer_op_timeout, max_retries,
                      source_reconnect_backoff, done_ch),
      boost::asio::detached);
  }

  // F1: 启动条件从"有服务器连接"放宽到"有任意一条补源腿"——全局 UDP 取源(GLOBGETSOURCES2)
  // 不需要登录连接, 只需要一份已知服务器表; 若仍以 server_conn 为唯一门槛, 这条腿在没有登录
  // 连接的场景下永远不会跑。未注入任何补源腿的调用方/单测行为完全不变(不启动监督)。
  if(self.server_conn || self.udp_source_servers_provider){
    st.supervisor_active = true;
    boost::asio::co_spawn(self.ex,
      source_reask_supervisor(wc, st, self.sources, peer_op_timeout, max_retries,
                              source_reask_interval, source_reconnect_backoff,
                              self.kad_peers_provider, self.udp_source_servers_provider, done_ch),
      boost::asio::detached);
  }

  // 收尾等待: 按状态驱动(而非固定计数), 因为 supervisor 可能动态增补新 worker(active_workers
  // 因此可能回升)。只要还有活跃 worker 或 supervisor 未退出, 就必须继续等待收完成信号——否则
  // 它们持有的 SharedState& 会在本函数返回、st 析构后变成悬垂引用(worker/supervisor 各自退出前
  // 的最后一步都是 try_send 一个 token, 因此每次能让本循环条件变化的状态转移都配对一次 token,
  // 不会永久卡在 async_receive 上; 详见 worker finish()/supervisor 收尾处注释)。
  // 结果判定沿用既有逻辑: complete 优先于 stopped, 其次上报 first_err(worker 里记录的首个错误)。
  // 审计 C2: 成功判定必须用 st.pf.complete()(PartFile 逐 part MD4 校验通过), 不能用
  // st.alloc.complete()(BlockAllocator 仅表示"块已写入", 与 MD4 是否通过无关)。alloc 是
  // run() 私有的调度记账, 只反映"块是否已分配/写过"。
  // F6 之后, 二者在"MD4 失败"这条路径上不再分歧: pull_blocks_phase 收到 block_corrupt 时会调用
  // alloc.reset_part(), 与 PartFile 那侧的整 part 记账清零同步, 该 part 的全部块因此会被真正重下
  // 重验(修复前只有一块被 requeue, alloc 于是很快就宣告"整文件完成", 而 PartFile 里字节没凑够、
  // MD4 再没跑过 —— 任务只能以失败告终)。但本判定仍然只认 pf.complete(): 它才是"这份数据真的
  // 通过 MD4"的唯一可信来源, 而 alloc 终究只是调度侧的记账; 用 alloc.complete() 判成功会在任何
  // 未来的新分歧下把"未校验/损坏"误报为"成功"(对下载器而言是最坏的结果)。pf.complete()==false 时
  // 直落到下面既有的 stopped()/first_err 判定, 不再新增分支。
  // open_kad_active: 除了"它还会 spawn 新 worker"这条与其它三个同构的理由, 它还额外守着一条更硬
  // 的约束 —— 那条后台 Kad 查询持有**调用方拥有**的 KadNetwork&(见 launch_open_kad_lookup),
  // run() 在它退出前返回就是悬垂引用。
  while(st.active_workers > 0 || st.supervisor_active || st.queued_reask_active ||
        st.setup_adopt_active || st.open_kad_active){
    (void)co_await done_ch.async_receive(boost::asio::use_awaitable);
  }
  // E1: st.pf 即将随本函数返回而析构(局部变量) —— 无论下面走成功/暂停(cancelled)/错误哪个分支,
  // 都必须先把当前块级进度显式落盘, 否则 Session::pause()/cancel()(设 st.stop 后由本函数
  // 这个收尾点自然退出, 见 session.cpp pause/cancel/shutdown 均只是置位 stop 标志、由下载协程
  // 协作式退出)会丢失内存态里"未完成 part 已下载的块", resume 时只能整 part(9.28MiB)重下。
  // 选择在此处显式调用而非让 PartFile 析构器顺带做: (1) 本函数三个出口共用同一收尾点, 单点
  // 覆盖 pause/cancel/shutdown 三条路径, 不必在 session.cpp 各处分别打点; (2) 此刻明确身处
  // 网络线程(协程恢复于 self.ex), 若改为析构器里做, 其正确性会隐式绑定"PartFile 恰好总在网络
  // 线程被析构"这一约定——该约定目前成立、但不由类型系统保证, 未来若 PartFile 被移到别处析构
  // (例如非网络线程持有后 drop)容易被无声破坏; 显式调用更不易在演进中被破坏。
  // 完成则丢弃续传记账(.part.met 只服务于未完成时的恢复, 完成后留着就是下载目录里的垃圾
  // 文件); 未完成(暂停/取消/失败)才落盘, 保住块级进度供 resume。
  // F1: 这道门现在还兼做"迟到的校验"——st.pf.complete() 内部会在"记账上已无块可下"时, 把所有
  // 来自 .part.met 的受信但从未 MD4 校验过的 part 回读校验一遍(见 PartFile::complete 注释)。
  // 校验不通过的 part 会被退回"全部块待下载"并立即重写 met, 此处随之落到下面的 save_met()+
  // 错误返回分支: 绝不 discard_met()(续传记账必须保住), 也绝不报成功。恢复(重下该 part)发生在
  // 下一次 resume —— 本轮的 worker 此刻已全部退出, 就地重开一轮需要连 BlockAllocator 一起回滚,
  // 风险远大于收益。
  const bool all_verified = st.pf.complete();
  // audit B: complete() 内部的 verify_unverified_parts() 是**第四条 reset_part 路径** —— 恢复一个
  // .part.met 声称全部完成、但数据文件有洞/损坏的任务时, 它会把校验不过的 part 整个清零并重写
  // met, 于是盘上记账当场少了一个 PART_SIZE, 而在此之前这里没有任何一次上报: 最后一次上报仍是
  // 启动时那个(来自 met 的)100%, 要等下次 resume 才降下来 —— 正是 22ea14b 声称消除的"重启后进度
  // 倒退"。这一行让收尾时刻的上报与 save_met() 落盘的记账口径一致(二者本就是同一张块位图)。
  // 成功路径上它只是把同一个值再报一次(complete ⇒ done_bytes == size), 无害; 下面失败/取消分支
  // 打印的 st.bytes_done 也因此不再是陈旧值(那两行本就是给"下不动"排查用的, 说谎最要命)。
  st.sync_progress();
  if(all_verified){
    st.pf.discard_met();
    diag.info(diag_cat::download, [&]{
      return fmt::format("download complete in {}ms ({} bytes, {} known sources)",
                         diag_fmt::ms_since(run_t0), st.size, self.sources.size());
    });
    co_return tl::expected<void,std::error_code>{};
  }
  st.pf.save_met();
  // audit A: 致命错误(磁盘写入失败)必须判在 stopped() 之前 —— fatal 会让 stopped() 为真(那只是
  // 让 worker 协作式收场的手段), 但对调用方而言这是失败而非取消, 必须如实报出原因, 否则上层
  // 只会看到 cancelled 并当成"用户自己暂停了"。
  if(st.fatal){
    const auto fatal_err = *st.fatal;
    diag.error(diag_cat::download, [&]{
      return fmt::format("download aborted after {}ms: {} ({}/{} bytes kept for resume)",
                         diag_fmt::ms_since(run_t0), diag_fmt::ec(fatal_err), st.bytes_done, st.size);
    });
    co_return tl::unexpected(fatal_err);
  }
  if(st.stopped()){
    diag.info(diag_cat::download, [&]{
      return fmt::format("download cancelled after {}ms ({}/{} bytes kept for resume)",
                         diag_fmt::ms_since(run_t0), st.bytes_done, st.size);
    });
    co_return tl::unexpected(make_error_code(errc::cancelled));
  }
  const auto final_err = st.first_err.value_or(make_error_code(errc::io_error));
  // 收尾的失败判定。这一行是"下不动"排查的落脚点: 它给出最终错误码 + 到底下了多少字节 +
  // 源表最后有多大, 三者足以判断是"源根本不够"还是"源够但一个都供不了块"。
  diag.error(diag_cat::download, [&]{
    return fmt::format("download failed after {}ms: {} ({}/{} bytes, {} known sources)",
                       diag_fmt::ms_since(run_t0), diag_fmt::ec(final_err), st.bytes_done,
                       st.size, self.sources.size());
  });
  co_return tl::unexpected(final_err);
}

} // namespace ed2k::download
