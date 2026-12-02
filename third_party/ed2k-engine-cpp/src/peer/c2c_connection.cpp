#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/net/connection.hpp"
#include "ed2k/net/encrypted_stream_socket.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/hash/aich_hasher.hpp"   // PART_SIZE(C3 修复: compressed_size 上限校验用)
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iterator>
#include <variant>
namespace ed2k::peer {
namespace asio = boost::asio;
using clock_type = std::chrono::steady_clock;

namespace {
std::optional<std::chrono::milliseconds> remaining(clock_type::time_point deadline) {
  auto value = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
  if (value.count() <= 0) return std::nullopt;
  return value;
}

// C1: acceptor 握手不再阻塞等 EMULEINFO 之后, 对端能力改由 HELLO 的 tag 推出。aMule
// SendHelloTypePacket 无条件写入 CT_EMULE_UDPPORTS 与 CT_EMULE_MISCOPTIONS1, decode_hello 已把它们
// 解成 HelloInfo 的对应字段 —— EMULEINFO 只是同一批信息的第二个出口, 不是唯一出口。只映射 HELLO
// 真正携带的字段; 其余(protocol_version/udp_version/features/compatible_client 等)HELLO 里没有,
// 保持 MuleInfo 的默认值, 不臆造。
MuleInfo mule_info_from_hello(const HelloInfo& h) {
  MuleInfo info;
  info.udp_port = h.udp_port;                          // CT_EMULE_UDPPORTS 低 16 位 = C2C reask 端口
  info.compression = h.supports_compression;
  info.source_exchange_version = h.source_exchange_version;
  info.comments = h.supports_comments;
  return info;
}

std::chrono::milliseconds preferred_negotiation_budget(std::chrono::milliseconds available) {
  if (available <= std::chrono::milliseconds{1}) return available;
  const auto minimum_reserve = std::min(std::chrono::milliseconds{50}, available / 2);
  auto reserve = std::max(minimum_reserve, available / 4);
  reserve = std::min(reserve, std::chrono::milliseconds{2000});
  return available - reserve;
}
// 累积 OP_SENDINGPART/OP_COMPRESSEDPART 子帧到 per-range 缓冲, 直到每个活跃区间 [start,end)
// 连续覆盖完成。aMule CreateStandardPackets 把每个请求区间切成 ~10240 字节的子帧(非一帧一块),
// 故不能假定「一区间一帧」——必须按字节偏移拼接。返回每个完成区间一个 Block(整区间数据)。
// 终止: 全部活跃区间覆盖完成 / OP_OUTOFPARTREQS(对端无更多块, 提前结束) / 空闲超时 /
// FILEREQANSNOFIL。子帧按 [b.start,b.end) ⊆ [starts[i],ends[i]) 归属区间 i; 仅接受连续推进
// (next[i] 起始 = start)。
//
// F1 (P0): idle_timeout 是"数据流空闲多久算断", 不是"整批必须在多久内传完"。两者的区别是本
// 引擎"连了一堆 peer 却零吞吐"的首要成因:
//   - 旧行为在函数开头设一次绝对 deadline 就再不前移。一个批次 = 3*AICH_BLOCK_SIZE = 540KiB,
//     预算 30s => 慢于 18.4KB/s 的源永远凑不齐一个完整批次, 且已经收到的几百 KiB 被整批丢弃,
//     下一轮从头再来 —— 对慢源是永久 0 字节, 而不是"慢"。
//   - aMule 对照: DOWNLOADTIMEOUT(src/include/protocol/ed2k/Constants.h) = 100000ms, 判据是
//     `msCur - m_dwLastBlockReceived > DOWNLOADTIMEOUT`(src/DownloadClient.cpp CalculateKBpsDown)
//     —— 即"自上次收到数据以来"的无活动超时; 触发后只把源退回排队(DS_ONQUEUE), 不丢已收数据
//     (每个到达子帧立刻 WriteToBuffer 落盘, src/PartFile.cpp)。
// 与 kPeerOpTimeout(download.cpp, 30s)的语义区分: 后者是"单次 RPC 等待上限"——发出一个请求后
// 多久等不到那个应答就判这次 RPC 失败(握手/FILESTATUS/HASHSETANSWER/AICH proof 这类一问一答)。
// 块传输不是一问一答: 一次 REQUESTPARTS 换回几十个 10240 字节子帧, 合法耗时本就可以远超单次
// RPC 上限, 唯一能判"断了"的信号是"多久没有新数据到达"。两个值因此必须分开, 不可互相复用。
//
// 超时语义: 空闲超时到达时不再整批丢弃 —— 已经完整覆盖的区间照常返回给调用方落盘(调用方对
// 未返回的区间自行 requeue, 见 pull_blocks_phase); 一个区间都没凑齐才以 timed_out 失败(该错误
// 码是 is_transient, 调用方会重连重试该源)。注: 未凑齐区间内已收到的部分字节仍会丢弃 —— 本引擎
// 的落盘/记账单位是一个完整 AICH 块(PartFile::write_block 以块为单位置位 block_done 并累加
// part_filled), 而重新请求时又总是请求整块, 半块字节写下去既无法记账也会被下次整块写覆盖,
// 保留它没有任何收益(要利用它需要 aMule 那样的"按块记录已收偏移、只补请求残余"模型)。
//
// F5 (P0): 数据帧的偏移宽度按**每帧**接受, 不按"整个文件用哪种宽度"锁定。发送端是按每个包的实际
// 偏移选宽的 —— aMule CUploadDiskIOThread::CreateStandardPackets / CreatePackedPackets:
//     bool bLargeBlocks = (startpos > 0xFFFFFFFF) || (endpos > 0xFFFFFFFF);
//     CPacket(data, bLargeBlocks ? OP_EMULEPROT : OP_EDONKEYPROT,
//                   bLargeBlocks ? OP_SENDINGPART_I64 : OP_SENDINGPART);
// 也就是说, 一个 >4GiB 的文件里所有落在前 4GiB 的块会用**窄** opcode(0x46/0x40)回来。修复前本
// 函数只认与请求同宽的那一对 opcode, 于是这些帧在分派处被静默丢弃 -> 空闲超时 -> 该源看起来是
// 死的。反向(小文件收到宽 opcode)同理接受, 不额外设限。
//
// wire_meter(可空): 只服务于测速的线上字节计数器, 语义与纪律见 c2c_connection.hpp 的
// request_blocks 注释。计数点刻意选在"有效数据子帧到达"(即下方重置 idle_deadline 的同两处),
// 而不是 consume_block 内部拼接成功之后 —— 前者是真正的"线上字节"(粒度恒为一个子帧 ~10240,
// 压缩路径同样如此), 后者在压缩路径上要等整段压缩数据攒齐再 inflate 才计一次, 粒度退化回一个
// 块, 恰好丢掉了本次修复要解决的那点分辨率。重复帧/落在间隙里被弃的帧同样计入: 它们确实占用了
// 带宽, 计入后"网卡在忙但进度不动"这一今天完全不可观测的状态才有迹可循。
template <class Stream>
asio::awaitable<tl::expected<std::vector<Block>, std::error_code>>
accumulate_blocks(Stream& conn, const FileHash& h,
                  std::array<std::uint64_t, 3> starts, std::array<std::uint64_t, 3> ends,
                  std::chrono::milliseconds idle_timeout,
                  std::uint64_t* wire_meter) {
  std::array<std::vector<std::byte>, 3> buf;
  std::array<std::uint64_t, 3> next{};
  std::array<bool, 3> active{}, done{};
  struct PendingCompressed {
    FileHash hash;
    std::uint64_t start = 0;
    std::uint32_t compressed_size = 0;
    std::vector<std::byte> data;
  };
  // C2 安全修复: 每个活跃区间至多一条待拼接的压缩流(下标即区间号), 而不是一个无上限的 vector。
  // 旧结构对每个互不相同的 (start, compressed_size) 都 push_back 一条并立刻按声明长度 reserve,
  // 且**分配发生在区间归属检查之前**(归属检查在 inflate 之后的 consume_block 里才做) —— 已连接的
  // 对端只要发一串 start 互异的小帧就能把我方拖进任意大的分配。正确形态: COMPRESSEDPART 的
  // header.begin 必须先映射到本批次请求的某个活跃区间, 映射不到的帧直接丢弃(绝不为它分配);
  // 每个区间只有一个流式 inflater, 且从不按声明的压缩长度预留。
  std::array<std::optional<PendingCompressed>, 3> pending_compressed;
  std::size_t active_cnt = 0;
  for (std::size_t i = 0; i < 3; ++i) {
    if (starts[i] < ends[i]) {                       // 真实请求区间
      active[i] = true; ++active_cnt;
      next[i] = starts[i];
      buf[i].resize(static_cast<std::size_t>(ends[i] - starts[i]));
    } else {
      done[i] = true;                                // 空/占位区间(start==end): 立即视为完成
    }
  }
  auto all_done = [&]() -> bool {
    for (std::size_t i = 0; i < 3; ++i) if (!done[i]) return false;
    return true;
  };
  auto consume_block = [&](Block&& b) {
    if (b.hash != h) return;                                      // 非本文件帧: 丢弃
    if (b.end < b.start) return;                                  // 非法区间: 丢弃(防御)
    for (std::size_t i = 0; i < 3; ++i) {
      if (!active[i] || done[i]) continue;
      if (b.start < starts[i] || b.end > ends[i]) continue;       // 不属此区间: 试下一个
      std::uint64_t cs = std::max<std::uint64_t>(b.start, next[i]);  // 本帧中尚未覆盖的起点
      if (cs > next[i]) break;                                    // 间隙(非连续): 弃帧(aMule 顺序发送不应发生)
      if (b.end <= cs) break;                                     // 已完全覆盖(重叠帧): 忽略
      std::size_t off = static_cast<std::size_t>(cs - starts[i]);        // buf[i] 内偏移
      std::size_t sub_off = static_cast<std::size_t>(cs - b.start);      // 子帧内偏移
      std::size_t n = static_cast<std::size_t>(b.end - cs);
      if (off + n > buf[i].size() || sub_off + n > b.data.size()) break; // 越界/不足: 弃帧(防御)
      std::copy_n(b.data.begin() + sub_off, n, buf[i].begin() + off);
      next[i] = b.end;
      if (next[i] >= ends[i]) done[i] = true;
      break;                                                      // 已归属区间 i: 不再试其他
    }
  };
  // 空闲截止时刻: 每收到一个"本文件的有效数据帧"就整体前移 idle_timeout(见函数头注释)。
  auto idle_deadline = clock_type::now() + idle_timeout;
  bool idle_expired = false;
  while (!all_done()) {
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(idle_deadline - clock_type::now());
    if (rem.count() <= 0) { idle_expired = true; break; }
    auto rp = co_await conn.recv(rem);
    if (!rp) {
      // recv 的预算就是剩余空闲预算, 故其 timed_out 与上面的检查同义: 本轮没有任何新数据到达。
      // 不再直接失败, 走下面的统一收尾(已凑齐的区间照常返回)。其它错误(连接断开/协议错)是硬
      // 错误, 原样上报。
      if (rp.error() == make_error_code(errc::timed_out)) { idle_expired = true; break; }
      co_return tl::unexpected(rp.error());
    }
    auto& pkt = *rp;
    if (pkt.opcode == op::OUTOFPARTREQS) break;                 // 对端不再供块: 提前结束
    if (pkt.opcode == op::FILEREQANSNOFIL) co_return tl::unexpected(make_error_code(errc::file_not_found));
    // P0 架构决策#4: 中途(已被接受、正在传输块的过程中)收到 QUEUERANKING = 源把上传槽回收,
    // 把我方重新打回排队(eD2k 协议允许的正常事件, 不是错误)。旧行为在此静默 continue 忽略,
    // 调用方(pull_blocks_phase)会继续傻等一个不会再来的块直到自己的 per-op timeout——表现为
    // 一次"沉默死亡"。改为显式识别并向上抛出一个调用方能映射回"回到排队等待"的信号——复用
    // errc::upload_queued(与 pump_until 对其余调用方的既有 QUEUERANKING 语义同一个错误码,
    // 同属"遇到了 QUEUERANKING"这一概念, 只是这里发生在块传输过程中)。让 peer_worker 据此
    // 回到 queue_wait_phase 而不是把该源判死。
    // 0x5C 是同一事件的 eDonkey 命名空间形态(见 c2c_opcodes.hpp QUEUERANK), 只发它的对端同样会在
    // 传输中途回收上传槽 —— 两个 opcode 必须落在同一分支上处理。
    if (pkt.opcode == op::QUEUERANKING || pkt.opcode == op::QUEUERANK)
      co_return tl::unexpected(make_error_code(errc::upload_queued));
    // F5: 四个数据 opcode 全部接受, 与本次请求用的是 REQUESTPARTS 还是 REQUESTPARTS_I64 无关。
    const bool is_sending = pkt.opcode == op::SENDINGPART || pkt.opcode == op::SENDINGPART_I64;
    const bool is_compressed = pkt.opcode == op::COMPRESSEDPART || pkt.opcode == op::COMPRESSEDPART_I64;
    if (!is_sending && !is_compressed) continue;                            // 其他帧忽略
    if (is_sending) {
      auto b = pkt.opcode == op::SENDINGPART_I64 ? decode_sending_part_i64(pkt.payload)
                                                 : decode_sending_part(pkt.payload);
      if (!b) co_return tl::unexpected(b.error());
      // F1: 有效数据帧到达 -> 重置空闲计时(aMule SetLastBlockReceived 的等价物)。
      if (b->hash == h) {
        idle_deadline = clock_type::now() + idle_timeout;
        if (wire_meter) *wire_meter += b->data.size();     // 测速计数器: 只喂速度, 见函数头注释
      }
      consume_block(std::move(*b));
      continue;
    }

    auto seg = pkt.opcode == op::COMPRESSEDPART_I64 ? decode_compressed_part_i64_segment(pkt.payload)
                                                    : decode_compressed_part_segment(pkt.payload);
    if (!seg) co_return tl::unexpected(seg.error());
    if (seg->hash != h) continue;
    idle_deadline = clock_type::now() + idle_timeout;   // F1: 同上, 压缩分段也算数据活动
    if (wire_meter) *wire_meter += seg->data.size();     // 测速计数器: 压缩路径按线上(压缩后)长度计
    if (seg->data.size() > seg->compressed_size)
      co_return tl::unexpected(make_error_code(errc::decompress_failed));
    // C3 安全修复: compressed_size 是未认证的线上 u32, 攻击者可用一个 ~24 字节的分段
    // 声明 compressed_size ≈ 4GiB, 诱导下面 pending.data.reserve() 尝试一次巨量分配
    // (远程、未认证、单包 DoS)。真实压缩数据不会超过一个 part 的原始大小(压缩不会让
    // 数据显著膨胀; 发送端 upload_session 也只在 packed_size < 原始大小时才启用压缩),
    // 故用协议原生的 PART_SIZE(单 part 上限, 比实际单块请求的 AICH_BLOCK_SIZE 更宽松但
    // 仍足够保守)作为上限, 必须在 reserve 之前拒绝越界声明, 不能先分配后校验。
    if (seg->compressed_size > PART_SIZE)
      co_return tl::unexpected(make_error_code(errc::packet_too_large));
    // C2 第一道闸: 先把 start 映射到本批次请求的某个活跃区间(判据 range.begin <= begin <
    // range.end), 映射不到的帧在**任何分配之前**就丢掉。我们从未
    // 请求过那个偏移, 它要么是对端串了文件/串了连接, 要么就是冲着这处分配来的。丢帧而不是报错:
    // 单个野帧不足以判定这条连接坏掉(aMule 顺序发送时本就不该出现, 出现了忽略即可)。
    std::size_t ri = 3;
    for (std::size_t i = 0; i < 3; ++i) {
      if (!active[i] || done[i]) continue;
      if (seg->start >= starts[i] && seg->start < ends[i]) { ri = i; break; }
    }
    if (ri == 3) continue;
    // C2 第二道闸: PART_SIZE(9728000) 只是协议上限, 与"这个区间最多可能压出多少字节"差三个数量级。
    // 一个区间的压缩流最终要 inflate 成 <= 区间长度的原始数据, 而 deflate 对不可压数据的最坏膨胀
    // 是千分之几 —— 取 span + span/16 + 1024 已远超任何真实实现, 越界即协议违例, 按 packet_too_large
    // 拒绝(与上面 PART_SIZE 闸同码)。有了这道闸, 下面按 compressed_size 预留才是有界的:
    // 3 个槽 * (AICH 块 184320 + 余量) < 600KiB, 而不是旧代码的"条数 * 9.7MB"。
    const std::uint64_t span = ends[ri] - starts[ri];
    if (seg->compressed_size > span + span / 16 + 1024)
      co_return tl::unexpected(make_error_code(errc::packet_too_large));
    auto& slot = pending_compressed[ri];
    // 同一区间换了 (start, compressed_size): 上一段压缩流被对端放弃了, 直接丢弃重来 —— 每个区间
    // 恒定只持有一段, 不给"同区间反复换描述符"留累积空间。
    if (slot && (slot->start != seg->start || slot->compressed_size != seg->compressed_size))
      slot.reset();
    if (!slot) {
      PendingCompressed pending;
      pending.hash = seg->hash;
      pending.start = seg->start;
      pending.compressed_size = seg->compressed_size;
      pending.data.reserve(seg->compressed_size);
      slot = std::move(pending);
    }
    if (slot->data.size() + seg->data.size() > slot->compressed_size)
      co_return tl::unexpected(make_error_code(errc::decompress_failed));
    slot->data.insert(slot->data.end(), seg->data.begin(), seg->data.end());
    if (slot->data.size() == slot->compressed_size) {
      CompressedPartSegment full;
      full.hash = slot->hash;
      full.start = slot->start;
      full.compressed_size = slot->compressed_size;
      full.data = std::move(slot->data);
      slot.reset();
      auto b = inflate_compressed_part_segment(full);
      if (!b) co_return tl::unexpected(b.error());
      consume_block(std::move(*b));
    }
  }
  std::vector<Block> blocks;
  for (std::size_t i = 0; i < 3; ++i) {
    if (active[i] && done[i]) {
      Block bk; bk.hash = h; bk.start = starts[i]; bk.end = ends[i]; bk.data = std::move(buf[i]);
      blocks.push_back(std::move(bk));
    }
  }
  if (blocks.empty() && active_cnt > 0) {
    // 活跃区间无一覆盖完成。区分两种成因:
    //   - 空闲超时: 源半途沉默/死掉 -> timed_out(is_transient, 调用方重连重试该源)。
    //   - 其它(OUTOFPARTREQS 立即到达等) -> errc::no_needed_parts = "对端此刻没有我要的块"。
    // F2: 这里以前返回 errc::io_error, 而 io_error 在 download.cpp 的 is_transient() 里是
    // terminal —— 于是"对端暂时没有你要的块"这条**完全正常**的协议答复会让该源被永久报废:
    // 既不重连、也不进死源重试池, 而且因为它仍留在 known_sources 里被去重挡住, 后续
    // GETSOURCES/Kad/SX2 再返回它也进不来。这是可用源数只减不增的成因之一。
    // 正确语义: OP_OUTOFPARTREQS 只说明"对端此刻没有我要的块", 断开连接可以, 但该源应归入
    // eMule 的 DS_NONEEDEDPARTS 生命周期 —— 不占并发额度、不算死源、短冷却后仍可复活;
    // aMule 同样只置 DS_ONQUEUE。
    // 注意刻意不放宽 io_error 本身: 真正的磁盘 IO 失败必须继续按 terminal 处理。
    co_return tl::unexpected(make_error_code(idle_expired ? errc::timed_out : errc::no_needed_parts));
  }
  co_return blocks;   // 空闲超时但已凑齐部分区间: 部分成功, 绝不整批丢弃已收数据
}
}  // namespace

struct C2CConnection::Impl {
  using Stream = std::variant<net::Connection, net::EncryptedStreamSocket>;
  explicit Impl(asio::any_io_executor executor)
    : ex(executor), stream(std::in_place_type<net::Connection>, executor) {}
  explicit Impl(asio::ip::tcp::socket&& socket)
    : ex(socket.get_executor()), remote(peer_ip(socket)),
      stream(std::in_place_type<net::Connection>, std::move(socket)) {}
  Impl(net::EncryptedStreamSocket&& socket, std::optional<IPv4> remote_ip)
    : ex(socket.executor()), remote(std::move(remote_ip)),
      stream(std::in_place_type<net::EncryptedStreamSocket>, std::move(socket)) {}

  static std::optional<IPv4> peer_ip(const asio::ip::tcp::socket& socket) {
    boost::system::error_code ec;
    auto endpoint = socket.remote_endpoint(ec);
    if (ec || !endpoint.address().is_v4()) return std::nullopt;
    return IPv4::from_host(endpoint.address().to_v4().to_uint());
  }

  asio::awaitable<tl::expected<void,std::error_code>> send(const net::Packet& packet) {
    co_return co_await std::visit([&](auto& socket) { return socket.send(packet); }, stream);
  }
  asio::awaitable<tl::expected<net::Packet,std::error_code>> recv(std::chrono::milliseconds timeout) {
    // 预读缓存(P1 统一入站分诊, 见 C2CConnection::push_front_packet 注释): 分诊器读走的 HELLO
    // 在这里先于网络吐还给消费方。放在 Impl::recv 是刻意的 —— 它是全部收包路径的唯一汇合点
    // (recv_packet/pump_until*/accumulate_blocks 都以 *impl_ 走到这), 缓存不可能被绕过。
    if (preread) {
      auto pkt = std::move(*preread);
      preread.reset();
      co_return pkt;
    }
    co_return co_await std::visit([&](auto& socket) { return socket.recv(timeout); }, stream);
  }
  void close() noexcept { std::visit([](auto& socket) { socket.close(); }, stream); }
  bool encrypted() const noexcept {
    auto* socket = std::get_if<net::EncryptedStreamSocket>(&stream);
    return socket && socket->encrypted();
  }
  void reset_plain() { stream.emplace<net::Connection>(ex); }
  void reset_encrypted() { stream.emplace<net::EncryptedStreamSocket>(ex); }

  asio::awaitable<tl::expected<ed2k::net::Packet,std::error_code>>
    pump_until(std::uint8_t want, std::chrono::milliseconds budget,
               std::optional<std::uint8_t> protocol = std::nullopt);
  // start_upload 专用等待: 与 pump_until 不同, QUEUERANKING 在此不是致命错误——对端排队时
  // 解出 rank 并作为 UploadQueued{rank} 成功返回, 由调用方决定是否继续等待。仅 start_upload
  // 使用此路径; pump_until 对其余调用方(handshake/hashset 等)的 QUEUERANKING 语义保持不变。
  asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
    pump_until_upload_result(std::chrono::milliseconds budget);
  // C1: 对端 EMULEINFO 到达时的即时应答, 供两个等待循环共用。语义见 pump_until 里的调用点注释。
  asio::awaitable<tl::expected<void,std::error_code>> answer_mule_info();

  asio::any_io_executor ex;
  std::optional<IPv4> remote;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  Stream stream;
  std::optional<net::Packet> preread;   // 分诊器预读的首帧(HELLO), 语义见 recv()
  // C1: 我方要通告给对端的 eMule 扩展信息。由 handshake*_with_mule_info / exchange_mule_info 落定,
  // 之后任何时刻收到对端 EMULEINFO 都用它来应答(answer_mule_info)。默认构造值与上传侧
  // share/upload_session.cpp 应答用的默认 MuleInfo 一致, 未走过握手的连接也能安全应答。
  MuleInfo local_mule;
};

C2CConnection::C2CConnection(asio::any_io_executor ex) : impl_(std::make_unique<Impl>(ex)) {}
C2CConnection::C2CConnection(asio::ip::tcp::socket&& s) : impl_(std::make_unique<Impl>(std::move(s))) {}
C2CConnection::C2CConnection(net::EncryptedStreamSocket&& stream, std::optional<IPv4> remote)
  : impl_(std::make_unique<Impl>(std::move(stream), std::move(remote))) {}
C2CConnection::~C2CConnection() = default;
C2CConnection::C2CConnection(C2CConnection&&) noexcept = default;
C2CConnection& C2CConnection::operator=(C2CConnection&&) noexcept = default;

void C2CConnection::close() noexcept { impl_->close(); }
bool C2CConnection::encrypted() const noexcept { return impl_->encrypted(); }
asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::send_packet(const net::Packet& packet) { co_return co_await impl_->send(packet); }
asio::awaitable<tl::expected<net::Packet,std::error_code>>
C2CConnection::recv_packet(std::chrono::milliseconds timeout) { co_return co_await impl_->recv(timeout); }
void C2CConnection::push_front_packet(net::Packet packet) { impl_->preread = std::move(packet); }
asio::any_io_executor C2CConnection::executor() { return impl_->ex; }
std::optional<IPv4> C2CConnection::remote_ip() const { return impl_->remote; }
void C2CConnection::set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level) {
  impl_->ip_filter = std::move(filter);
  impl_->ip_filter_level = level;
  if (auto* plain = std::get_if<net::Connection>(&impl_->stream))
    plain->set_ip_filter(impl_->ip_filter, level);
}

asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout){
  const auto host = ip.host();
  const auto wire = ((host & 0xFFu) << 24) | ((host & 0xFF00u) << 8) |
                    ((host & 0xFF0000u) >> 8) | ((host & 0xFF000000u) >> 24);
  co_return co_await connect(PeerIdentity{{wire, port}, std::nullopt},
                             ObfuscationPolicy::disabled, timeout);
}

asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::connect(const PeerIdentity& peer, ObfuscationPolicy policy,
                       std::chrono::milliseconds timeout) {
  const auto deadline = clock_type::now() + timeout;
  if (peer.endpoint.low_id())
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  const auto ip = IPv4::from_wire(peer.endpoint.id);
  if (impl_->ip_filter && impl_->ip_filter->blocked(ip, impl_->ip_filter_level))
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  if (policy == ObfuscationPolicy::required && !peer.user_hash)
    co_return tl::unexpected(make_error_code(errc::server_protocol_error));

  impl_->remote = ip;
  if (policy != ObfuscationPolicy::disabled && peer.user_hash) {
    impl_->reset_encrypted();
    auto& encrypted = std::get<net::EncryptedStreamSocket>(impl_->stream);
    auto budget = remaining(deadline);
    if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
    auto connected = co_await encrypted.connect(ip, peer.endpoint.port, *budget);
    if (!connected)
      co_return tl::unexpected(connected.error());
    budget = remaining(deadline);
    if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
    const auto negotiation_budget = policy == ObfuscationPolicy::preferred
        ? preferred_negotiation_budget(*budget) : *budget;
    auto negotiated = co_await encrypted.handshake_initiator(*peer.user_hash, negotiation_budget);
    if (negotiated) co_return tl::expected<void,std::error_code>{};
    encrypted.close();
    if (policy == ObfuscationPolicy::required)
      co_return tl::unexpected(negotiated.error());
  }

  impl_->reset_plain();
  auto& plain = std::get<net::Connection>(impl_->stream);
  plain.set_ip_filter(impl_->ip_filter, impl_->ip_filter_level);
  auto budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  co_return co_await plain.connect(ip, peer.endpoint.port, *budget);
}

asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::Impl::answer_mule_info(){
  ed2k::net::Packet ans;
  ans.protocol = ed2k::net::proto::eMule;
  ans.opcode = ed2k::peer::op::EMULEINFOANSWER;
  ans.payload = encode_mule_info(local_mule);
  co_return co_await send(ans);
}

asio::awaitable<tl::expected<ed2k::net::Packet,std::error_code>>
C2CConnection::Impl::pump_until(std::uint8_t want, std::chrono::milliseconds budget, std::optional<std::uint8_t> protocol){
  auto deadline = clock_type::now() + budget;
  while(true){
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
    if(rem.count() <= 0) co_return tl::unexpected(make_error_code(errc::timed_out));
    auto rp = co_await recv(rem);
    if(!rp) co_return tl::unexpected(rp.error());
    auto pkt = std::move(*rp);
    if(pkt.opcode == want && (!protocol || pkt.protocol == *protocol)) co_return std::move(pkt);
    // C1: 对端的 EMULEINFO 在**任意**等待窗口里到达都当场应答, 而不是靠握手里专门开一个
    // pump_until(EMULEINFO) 的阻塞窗口去接。与我方上传侧 share/upload_session.cpp:237-253(P2c A8)
    // 同一思路: 事件驱动 —— 只在 EMULEINFO 真的到达时才应答, 从不为它专门开等待窗口。
    // 放在这里而不是握手里, 正是因为现代 eMule 系客户端收到带全套 tag 的 HELLOANSWER 之后
    // **根本不会发** EMULEINFO(它把我们标成 IP_EMULEPROTPACK)。
    if(pkt.opcode == ed2k::peer::op::EMULEINFO && pkt.protocol == ed2k::net::proto::eMule){
      auto sr = co_await answer_mule_info();
      if(!sr) co_return tl::unexpected(sr.error());
      continue;
    }
    // 0x5C: 同一排队事件的 eDonkey 命名空间形态, 见 c2c_opcodes.hpp QUEUERANK。
    if(pkt.opcode == ed2k::peer::op::QUEUERANKING || pkt.opcode == ed2k::peer::op::QUEUERANK)
      co_return tl::unexpected(make_error_code(errc::upload_queued));
    if(pkt.opcode == ed2k::peer::op::FILEREQANSNOFIL) co_return tl::unexpected(make_error_code(errc::file_not_found));
    continue;
  }
}

asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
C2CConnection::Impl::pump_until_upload_result(std::chrono::milliseconds budget){
  auto deadline = clock_type::now() + budget;
  while(true){
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
    if(rem.count() <= 0) co_return tl::unexpected(make_error_code(errc::timed_out));
    auto rp = co_await recv(rem);
    if(!rp) co_return tl::unexpected(rp.error());
    auto pkt = std::move(*rp);
    if(pkt.opcode == ed2k::peer::op::ACCEPTUPLOADREQ) co_return UploadOutcome{UploadAccepted{}};
    if(pkt.opcode == ed2k::peer::op::EMULEINFO && pkt.protocol == ed2k::net::proto::eMule){
      auto sr = co_await answer_mule_info();   // C1: 同 pump_until, 见那里的注释
      if(!sr) co_return tl::unexpected(sr.error());
      continue;
    }
    // QUEUERANK(0x5C) 与 QUEUERANKING(0x60) 是同一件事的两种线形态: 只发前者的对端(eDonkey
    // Hybrid / 老 MLDonkey / 部分 mod)此前会一路等到 30s per-op 超时判 timed_out, 被当成瞬时故障
    // 按 600s 退避反复重拨, 既进不了 queue_wait_phase 也登记不了 UDP 保活 —— 该源永远用不上。
    // 故两个 opcode 必须落同一分支, 且载荷解析要同时兼容 2 字节与 4 字节两种形态;
    // decode_queue_ranking 只读首个 u16, 对 0x5C 的 u32 载荷即取其低 16 位(排名 >65535 无实际
    // 意义, 截断不影响可用性)。
    if(pkt.opcode == ed2k::peer::op::QUEUERANKING || pkt.opcode == ed2k::peer::op::QUEUERANK){
      auto rank = decode_queue_ranking(pkt.payload);
      if(!rank) co_return tl::unexpected(rank.error());
      co_return UploadOutcome{UploadQueued{*rank}};
    }
    // 这里**刻意不识别** TCP 上的 0x93。eMule 的 TCP 命名空间里 OP_EMULEPROT+0x93 是
    // OP_MULTIPACKETANSWER, 没有 OP_QUEUEFULL 这个报文 —— 队列满在 eMule 里只经 UDP reask 应答
    // 表达(见 session.cpp::udp_reask_loop)。此前把它当 UploadQueueFull 是与本引擎上传侧的自造
    // 用法配对的; upload_session 已改回按标准发 QUEUERANKING(见该处注释), 若这里继续识别, 真实
    // eMule/aMule 对端在我们发 MULTIPACKET 后回的 MULTIPACKETANSWER 就会被读成"队列满"而被弃源。
    // UDP 侧的 QUEUEFULL 语义不受影响, 由 peer_reask.cpp 单独解析。
    if(pkt.opcode == ed2k::peer::op::FILEREQANSNOFIL) co_return tl::unexpected(make_error_code(errc::file_not_found));
    continue;
  }
}

asio::awaitable<tl::expected<HelloInfo,std::error_code>>
C2CConnection::handshake(const HelloInfo& mine, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::HELLO; req.payload=encode_hello_packet(mine);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::HELLOANSWER, timeout, ed2k::net::proto::eDonkey);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_hello_answer(rp->payload);
}
asio::awaitable<tl::expected<C2CHandshakeResult,std::error_code>>
C2CConnection::handshake_with_mule_info(const HelloInfo& mine, const MuleInfo& mule_info, std::chrono::milliseconds timeout){
  impl_->local_mule = mule_info;      // C1: 之后任何时刻收到对端 EMULEINFO 都用它应答
  auto hello = co_await handshake(mine, timeout);
  if(!hello) co_return tl::unexpected(hello.error());
  // eMule 扩展信息交换是可选的: 纯 eDonkey 对端不支持 EMULEINFO/EMULEINFOANSWER, 交换会超时
  // 或失败——这不应使已经成功的 HELLO 握手失败, 仅 mule_info 退化为默认值(udp_port 见下面的
  // 回退; 确实拿不到端口时下载侧退化为纯 TCP 被动等 ACCEPTUPLOADREQ, 不发 UDP reask)。
  // P0 架构决策#2: 该子步只等 min(timeout, kMuleHandshakeTimeout), 不占用调用方传入的完整
  // per-op 预算——把"纯 eDonkey 税"控制在小范围内 (调用方本就传入更短 timeout 时不受影响)。
  auto mule = co_await exchange_mule_info(mule_info, std::min(timeout, kMuleHandshakeTimeout));
  MuleInfo peer_mule = mule ? std::move(*mule) : MuleInfo{};
  // udp_port 回退到 HELLO 通告的值。**同一个端口有两个通告口**: HELLO/HELLOANSWER 的
  // CT_EMULE_UDPPORTS(aMule SendHelloTypePacket 无条件写入)与 EMULEINFO 的 ET_UDPPORT, 后者只是
  // 前者的第二个出口。上面这一子步失败(对端不应答已废弃的 EMULEINFO / 超时 / 解码失败)时若不
  // 回退, 我方就把一个明明已经在 HELLO 里告诉了我们 reask 端口的对端记成 udp_port=0 —— 排队保活
  // 退化成纯 TCP 被动等待, 对端约 40s 断开空闲连接之后我方一个 REASKFILEPING 都发不出去, 队列
  // 名次自生自灭。回退放在这一层而不是各消费点(download.cpp 有四处读 mule_info.udp_port), 是为
  // 了让"取源侧只认 mule_info.udp_port"这条约定继续成立; acceptor 那半边同理, 它由
  // mule_info_from_hello 承担同一件事。
  // 只在 mule 侧为 0 时回退: 对端真的答了 ET_UDPPORT 就以它为准(它是对端此刻的权威值)。
  if(peer_mule.udp_port == 0) peer_mule.udp_port = hello->udp_port;
  co_return C2CHandshakeResult{std::move(*hello), std::move(peer_mule)};
}
asio::awaitable<tl::expected<HelloInfo,std::error_code>>
C2CConnection::handshake_acceptor(const HelloInfo& mine, std::chrono::milliseconds timeout){
  // acceptor: peer (TCP initiator) sends HELLO first; we decode it then reply HELLOANSWER.
  // HELLO 与 HELLOANSWER 不对称: HELLO 前导 0x10 hashsize 字节, HELLOANSWER 无前导(aMule BaseClient.cpp)。
  // 故对端 HELLO 用 decode_hello(校验并跳过 0x10);我方 HELLOANSWER 用 encode_hello(无前导)。
  auto rp = co_await impl_->pump_until(op::HELLO, timeout, ed2k::net::proto::eDonkey);
  if(!rp) co_return tl::unexpected(rp.error());
  auto peer = decode_hello(rp->payload);
  if(!peer) co_return tl::unexpected(peer.error());
  ed2k::net::Packet ans; ans.protocol=ed2k::net::proto::eDonkey; ans.opcode=op::HELLOANSWER; ans.payload=encode_hello(mine);
  auto sr = co_await impl_->send(ans);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return std::move(*peer);
}
asio::awaitable<tl::expected<C2CHandshakeResult,std::error_code>>
C2CConnection::handshake_acceptor_with_mule_info(const HelloInfo& mine, const MuleInfo& mule_info, std::chrono::milliseconds timeout){
  // 先于任何一次 recv 落定: 对端可能在 HELLO 之前/之后随时发 EMULEINFO, 而下面的 pump_until 会
  // 就地应答(answer_mule_info), 那时必须已经拿到调用方给的真实 UDP 端口, 不能用默认值 0 去答。
  impl_->local_mule = mule_info;
  auto rp = co_await impl_->pump_until(op::HELLO, timeout, ed2k::net::proto::eDonkey);
  if(!rp) co_return tl::unexpected(rp.error());
  auto peer = decode_hello(rp->payload);
  if(!peer) co_return tl::unexpected(peer.error());
  ed2k::net::Packet ans; ans.protocol=ed2k::net::proto::eDonkey; ans.opcode=op::HELLOANSWER; ans.payload=encode_hello(mine);
  auto sr = co_await impl_->send(ans);
  if(!sr) co_return tl::unexpected(sr.error());
  // C1: 握手到此为止, **不再**同步等 EMULEINFO。
  // 旧行为在这里 pump_until(EMULEINFO, min(timeout, kMuleHandshakeTimeout)) 同步阻塞, 两处都错:
  //   1) 现代 eMule 系客户端在收到带全套 eMule tag 的 HELLOANSWER 后根本不发 EMULEINFO(它据此把
  //      我们标成 IP_EMULEPROTPACK), 于是每一次 LowID 回调握手都白等满 5s;
  //   2) 更糟的是这 5s 窗口里 pump_until 对非目标 opcode 一律丢弃 —— 而 aMule 给 LowID 源发槽的
  //      正常路径恰恰是握手后立刻推 OP_ACCEPTUPLOADREQ, 那个包会被**静默吞掉**, 授槽信号就此丢失,
  //      调用方接着傻等一个不会再来的应答。
  // 正确做法: 收到 HELLO 立即答 HELLOANSWER 并接着排该源的文件请求, 不等任何 EMULEINFO;
  // EMULEINFO 只在真的到达时才应答。我方上传侧已按同一方案改过(share/upload_session.cpp:
  // 237-253 的 A8), 这里是下载 acceptor 侧的对称落地:
  // 应答逻辑搬进 Impl::pump_until / pump_until_upload_result 的普通分支(answer_mule_info)。
  // 返回的 mule_info 因此改由 HELLO 的 tag 推出(mule_info_from_hello) —— 真实客户端的
  // CT_EMULE_UDPPORTS/CT_EMULE_MISCOPTIONS1 本来就在 HELLO 里, EMULEINFO 只是同一批信息的第二个
  // 出口, 下载侧唯一实际消费的 udp_port(download.cpp source_udp_port) 不会因此丢失。
  co_return C2CHandshakeResult{*peer, mule_info_from_hello(*peer)};
}
asio::awaitable<tl::expected<MuleInfo,std::error_code>>
C2CConnection::exchange_mule_info(const MuleInfo& mine, std::chrono::milliseconds timeout){
  impl_->local_mule = mine;           // C1: 交叉到达的对端 EMULEINFO 用同一份信息应答
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eMule; req.opcode=op::EMULEINFO; req.payload=encode_mule_info(mine);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::EMULEINFOANSWER, timeout, ed2k::net::proto::eMule);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_mule_info(rp->payload);
}
asio::awaitable<tl::expected<FileStatus,std::error_code>>
C2CConnection::request_file(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::SETREQFILEID; req.payload=encode_set_req_file(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::FILESTATUS, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  auto fs = decode_file_status(rp->payload);
  if(!fs) co_return tl::unexpected(fs.error());
  // 回显的 file hash 必须与本次 SETREQFILEID 的 hash 一致, 不一致就当场判失败。一条 TCP 连接上
  // 可以就多个文件来回切换(multipacket / 对端复用连接), 拿别的文件的 part 位图当本文件的可服务位图,
  // 结果是我方持续向它请求它根本没有的 part: 每批都要等满空闲超时才发现, 有效吞吐归零, 而该源
  // 在统计上还一直是"健康的"。作恶者用它就能白占我方一个下载槽。
  if(fs->hash != h) co_return tl::unexpected(make_error_code(errc::hash_mismatch));
  co_return std::move(*fs);
}
asio::awaitable<tl::expected<std::vector<PartHash>,std::error_code>>
C2CConnection::request_hashset(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::HASHSETREQUEST; req.payload=encode_hashset_request(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::HASHSETANSWER, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_hashset_answer(h, rp->payload);
}
asio::awaitable<tl::expected<std::string,std::error_code>>
C2CConnection::request_filename(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::REQUESTFILENAME; req.payload=encode_request_filename(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::REQFILENAMEANSWER, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  auto a = decode_req_filename_answer(rp->payload);
  if(!a) co_return tl::unexpected(a.error());
  co_return std::move(a->name);
}
asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
C2CConnection::start_upload(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::STARTUPLOADREQ; req.payload=encode_start_upload(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return co_await impl_->pump_until_upload_result(timeout);
}
asio::awaitable<tl::expected<UploadOutcome,std::error_code>>
C2CConnection::wait_upload_outcome(std::chrono::milliseconds timeout){
  co_return co_await impl_->pump_until_upload_result(timeout);
}
asio::awaitable<tl::expected<std::vector<Block>,std::error_code>>
C2CConnection::request_blocks(const FileHash& h, std::array<std::uint32_t,3> starts, std::array<std::uint32_t,3> ends, std::chrono::milliseconds idle_timeout, std::uint64_t* wire_meter){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::REQUESTPARTS; req.payload=encode_request_parts(h, starts, ends);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return co_await accumulate_blocks(*impl_, h,
    std::array<std::uint64_t,3>{starts[0], starts[1], starts[2]},
    std::array<std::uint64_t,3>{ends[0], ends[1], ends[2]},
    idle_timeout, wire_meter);
}

asio::awaitable<tl::expected<std::vector<Block>,std::error_code>>
C2CConnection::request_blocks_i64(const FileHash& h, std::array<std::uint64_t,3> starts, std::array<std::uint64_t,3> ends, std::chrono::milliseconds idle_timeout, std::uint64_t* wire_meter){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eMule; req.opcode=op::REQUESTPARTS_I64; req.payload=encode_request_parts_i64(h, starts, ends);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  co_return co_await accumulate_blocks(*impl_, h, starts, ends, idle_timeout, wire_meter);
}

asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::cancel_transfer(){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eDonkey; req.opcode=op::CANCELTRANSFER;
  req.payload=encode_cancel_transfer();
  co_return co_await impl_->send(req);
}

asio::awaitable<tl::expected<AICHHash,std::error_code>>
C2CConnection::request_aich_master_hash(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eMule; req.opcode=op::AICHFILEHASHREQ;
  req.payload=encode_aich_file_hash_req(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::AICHFILEHASHANS, timeout, ed2k::net::proto::eMule);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_aich_file_hash_ans(rp->payload);
}

asio::awaitable<tl::expected<SourceExchangeAnswer,std::error_code>>
C2CConnection::request_sources2(const FileHash& h, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eMule; req.opcode=op::MULTIPACKET;
  req.payload=encode_multipacket_request_sources2(h);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::ANSWERSOURCES2, timeout, ed2k::net::proto::eMule);
  if(!rp) co_return tl::unexpected(rp.error());
  auto ans = decode_answer_sources2(rp->payload);
  if(!ans) co_return tl::unexpected(ans.error());
  if(ans->hash != h) co_return tl::unexpected(make_error_code(errc::hash_mismatch));
  co_return std::move(*ans);
}

asio::awaitable<tl::expected<void,std::error_code>>
C2CConnection::send_file_desc(std::uint8_t rating, std::string_view comment){
  ed2k::net::Packet req;
  req.protocol = ed2k::net::proto::eMule;
  req.opcode = op::FILEDESC;
  req.payload = encode_file_desc(rating, comment);
  co_return co_await impl_->send(req);
}

asio::awaitable<tl::expected<AICHRecoveryData,std::error_code>>
C2CConnection::request_aich_proof(const FileHash& h, const AICHHash& master, std::uint16_t part_index, std::chrono::milliseconds timeout){
  ed2k::net::Packet req; req.protocol=ed2k::net::proto::eMule; req.opcode=op::AICHREQUEST;
  req.payload=encode_aich_request(h, master, part_index);
  auto sr = co_await impl_->send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::AICHANSWER, timeout, ed2k::net::proto::eMule);
  if(!rp) co_return tl::unexpected(rp.error());
  // 校验回显的 master_hash 与请求一致 (aMule DownloadClient.cpp:1634 ahMasterHash == GetMasterHash):
  // 帧 = file_hash(16) + part_index(2) + master_hash(20) + V2 data,master_hash 在偏移 18..38。
  //
  // 恰 16 字节的载荷要**跳过**这段前置校验: 那是 eMule 生成不出 recovery data 时的标准拒绝应答
  // (只回 file_hash), decode_aich_answer 对它返回 AICHRecoveryData{failed=true}(见 c2c_messages.cpp)。
  // 此前无条件先读 20 字节 master_hash, 16 字节载荷必然 r.ok()==false → 一律返回 hash_mismatch,
  // failed 语义永远到不了调用方 —— 一次**正常的拒绝**被
  // 上报成校验失败, 计入 max_retries, 三次之后 block_corrupt 把一个健康源整个丢弃。
  if(rp->payload.size() != 16){
    codec::ByteReader r(rp->payload);
    (void)r.hash16();                    // file_hash(16)
    (void)r.u16();                       // part_index(2)
    auto echoed = AICHHash::from_bytes(r.hash20());
    if(!r.ok() || echoed != master) co_return tl::unexpected(make_error_code(errc::hash_mismatch));
  }
  co_return decode_aich_answer(rp->payload);
}
}
