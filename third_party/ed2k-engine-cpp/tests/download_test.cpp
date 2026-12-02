#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>
#include <utility>
#include <vector>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/thread_pool.hpp>
#include "ed2k/download/download.hpp"
#include "ed2k/download/part_file.hpp"
#include "ed2k/download/block_allocator.hpp"
#include "ed2k/metfile/known_part_met.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/server/connection.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/share/client_credits.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/hash/aich_hasher.hpp"
#include "crypto/md4.hpp"
#include "crypto/sha1.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/server/udp_connection.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"
#include "mock_udp_server.hpp"
using namespace ed2k; using namespace ed2k::net; using namespace ed2k::peer;
using namespace ed2k::download;
using ed2k::server::SourceEndpoint;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;
static constexpr std::uint64_t PART = 9728000;
template <class F> static void run_coro(IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart(); EXPECT_TRUE(done);
}
static std::vector<std::byte> bytes(std::initializer_list<int> xs){
  std::vector<std::byte> v; for(int x:xs) v.push_back(std::byte(x)); return v;
}
// IDCHANGE payload = u32 client_id + u32 flags（对照 server_connection_test 同名 helper）
static std::vector<std::byte> idchange_payload(std::uint32_t id, std::uint32_t flags){
  codec::ByteWriter w; w.u32(id); w.u32(flags); return w.take();
}
static asio::awaitable<void> send_pkt(tcp::socket& s, std::uint8_t op, std::span<const std::byte> pl, std::uint8_t proto_val = proto::eDonkey){
  Packet p; p.protocol=proto_val; p.opcode=op; p.payload.assign(pl.begin(),pl.end());
  auto fr=encode_frame(p); auto [e,n]=co_await asio::async_write(s,asio::buffer(fr),asio::as_tuple(asio::use_awaitable)); (void)e;(void)n; co_return;
}
static asio::awaitable<std::vector<std::byte>> read_frame(tcp::socket& s){
  std::array<std::byte,5> hdr; auto [e1,n1]=co_await asio::async_read(s,asio::buffer(hdr),asio::as_tuple(asio::use_awaitable)); (void)n1;
  if(e1) co_return std::vector<std::byte>{};
  auto h=parse_header(hdr); if(!h) co_return std::vector<std::byte>{};
  std::vector<std::byte> body(h->size); auto [e2,n2]=co_await asio::async_read(s,asio::buffer(body),asio::as_tuple(asio::use_awaitable)); (void)n2;
  if(e2) co_return std::vector<std::byte>{};
  co_return body;
}
// read_frame 丢弃 5 字节头但保留 opcode 作为 body 首字节; read_pkt 进一步拆出
// (opcode, payload) 便于 MockServer 按 opcode 分派(如 CALLBACKREQUEST)。空帧(EOF/错)→ {0,{}}。
static asio::awaitable<std::pair<std::uint8_t,std::vector<std::byte>>> read_pkt(tcp::socket& s){
  auto body = co_await read_frame(s);
  if(body.empty()) co_return std::pair<std::uint8_t,std::vector<std::byte>>{0u, std::vector<std::byte>{}};
  std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
  std::vector<std::byte> rest(body.begin()+1, body.end());
  co_return std::pair<std::uint8_t,std::vector<std::byte>>{opcode, std::move(rest)};
}
using ed2k::test::keep_alive;   // 统一实现(EOF 安全), 见 tests/mock_server.hpp
// SX2 源交换: 下载侧在 setup 完成之后、STARTUPLOADREQ 之前, 会向"通告支持源交换"的对端发一个
// OP_REQUESTSOURCES2(包在 OP_MULTIPACKET 里, 见 download.cpp exchange_sources_phase)。所有
// serve_* mock peer 的 HELLOANSWER 都由 encode_hello 生成, 而 misc-options 位域里 SX1 版本(3)
// 与 SX2 支持位恒为真(与 aMule BaseClient.cpp:1086,1120 的通告一致), 因此每个 mock 对端都会被
// 问一次——mock 必须消费该帧并应答, 否则这一帧会被当成 STARTUPLOADREQ 吃掉, 之后整个会话错位。
// 返回"跳过 SX2 请求之后"的下一个真实帧; sources 为要回给下载方的源列表(默认空 = 我没有别的源)。
// counter 非空时统计"实际收到过几次 SX2 请求"(频率下限用例的断言口径)。
static asio::awaitable<std::vector<std::byte>>
read_frame_answering_sx2(tcp::socket& s, const FileHash& fhash,
                         std::vector<PeerSource> sources = {},
                         std::atomic<int>* counter = nullptr){
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()) co_return body;                          // EOF/读错: 原样交给调用方
    if(std::to_integer<std::uint8_t>(body[0]) != op::MULTIPACKET) co_return body;
    // MULTIPACKET 载荷 = <hash16><子 opcode 序列>; 下载侧目前只会放一个 REQUESTSOURCES2。
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::uint8_t requested_version = 4;
    if(r.u8() == op::REQUESTSOURCES2){ requested_version = r.u8(); (void)r.u16(); }
    if(counter) ++*counter;
    co_await send_pkt(s, op::ANSWERSOURCES2,
                      encode_answer_sources2(fhash, sources, std::min<std::uint8_t>(requested_version, 4)),
                      proto::eMule);
  }
}
// serve_full_peer 的取块循环(REQUESTPARTS → 逐槽 SENDINGPART)抽出复用: SX2 用例里 mock 对端
// 的握手序列与既有 serve_full_peer 不同(要分连接次数区别对待), 但供块行为完全一致。
static asio::awaitable<void> serve_parts_loop(tcp::socket& s, const std::vector<std::byte>& full,
                                              const FileHash& fhash){
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}
// Task 2: 下载侧握手现无条件跟进 eMule 扩展信息交换 (handshake_with_mule_info /
// handshake_acceptor_with_mule_info), 故所有 serve_* mock peer 必须在 HELLO 之后正确消费并
// 应答 EMULEINFO, 否则 pump_until 会把后续真实协议帧 (FILESTATUS 等) 当噪声悄悄吞掉, 导致
// 整个会话错位。方向与 HELLO 一致: send_hello_first=true 的一方 (主动发 HELLO 的一方, 如
// LowID 回调源) 也主动发 EMULEINFO 并等应答; 反之被动方等对端 EMULEINFO 再应答。
static asio::awaitable<void> exchange_mule_mock(tcp::socket& s, bool send_hello_first,
                                                std::uint16_t udp_port_answer = 4672){
  using namespace ed2k::peer;
  MuleInfo mine; mine.udp_port = udp_port_answer;
  if(send_hello_first){
    co_await send_pkt(s, op::EMULEINFO, encode_mule_info(mine), proto::eMule);
    (void)co_await read_frame(s);                        // EMULEINFOANSWER (内容不校验)
  } else {
    (void)co_await read_frame(s);                        // EMULEINFO
    co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mine), proto::eMule);
  }
  co_return;
}
// mock peer 提供一个 2-part 文件,part 数据由 fill 决定
struct MockFile { std::vector<std::byte> d0, d1; PartHash h0, h1; FileHash fhash; };
static MockFile make_mock_file(std::uint8_t f0, std::uint8_t f1){
  MockFile mf;
  mf.d0.assign(PART, std::byte(f0)); mf.d1.assign(PART, std::byte(f1));
  crypto::MD4 m; m.update(mf.d0); mf.h0 = PartHash::from_bytes(m.finish());
  m = {}; m.update(mf.d1); mf.h1 = PartHash::from_bytes(m.finish());
  // file hash = MD4(h0 || h1)
  m = {}; m.update(mf.h0.bytes()); m.update(mf.h1.bytes()); mf.fhash = FileHash::from_bytes(m.finish());
  return mf;
}
// === V2 两级 AICH 恢复数据生成 (对照 aMule SHAHashSet::CreatePartRecoveryData) ===
// 标识符: 根=1(不出现在 proof); 左子=(ident<<1)|1, 右子=ident<<1。左偏 split
//   nLeft=((is_left?nBlocks+1:nBlocks)/2)*base; 子 base=(nSide<=PART)?AICH_BLOCK_SIZE:PART。
// recovery_for(full, part) = (nLevel-1) 兄弟 part-root + 该 part 全部 L 叶, 各带标识符。
namespace {
using Digest = std::array<std::byte, 20>;
struct Split { std::uint64_t n_left, n_right, base_left, base_right; };
Split split_children(std::uint64_t n, std::uint64_t base, bool is_left) {
  std::uint64_t nBlocks = n / base + ((n % base) != 0 ? 1 : 0);
  std::uint64_t nLeft  = ((is_left ? nBlocks + 1 : nBlocks) / 2) * base;
  std::uint64_t nRight = n - nLeft;
  std::uint64_t bl = (nLeft  <= PART) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART;
  std::uint64_t br = (nRight <= PART) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART;
  return {nLeft, nRight, bl, br};
}
Digest sha1_cat(const Digest& l, const Digest& r) {
  crypto::SHA1 h; h.update(l); h.update(r); return h.finish();
}
// 子树根 (aich_hasher build_subtree 的独立复刻; 亦用于兄弟 part-root hash)。
Digest subtree_root(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left) {
  if (n <= base) return crypto::sha1(d.first(static_cast<std::size_t>(n)));
  auto s = split_children(n, base, is_left);
  return sha1_cat(subtree_root(d.first(static_cast<std::size_t>(s.n_left)),  s.n_left,  s.base_left,  true),
                  subtree_root(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false));
}
// WriteLowestLevelHashs 对偶: 收集子树所有叶 (ident, SHA1(叶数据)), 左→右序。
void collect_leaves(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left,
                    std::uint32_t ident, std::vector<AICHProofHash>& out) {
  if (n <= base) {
    AICHProofHash p; p.identifier = ident; p.hash = crypto::sha1(d.first(static_cast<std::size_t>(n)));
    out.push_back(p); return;
  }
  auto s = split_children(n, base, is_left);
  collect_leaves(d.first(static_cast<std::size_t>(s.n_left)),  s.n_left,  s.base_left,  true,  (ident << 1) | 1, out);
  collect_leaves(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false, ident << 1,       out);
}
// CreatePartRecoveryData 对偶: part_off/part_size = part 在当前节点数据内的 [偏移, 大小)。
void collect_recovery(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left,
                      std::uint32_t ident, std::uint64_t part_off, std::uint64_t part_size,
                      std::vector<AICHProofHash>& out) {
  if (part_off == 0 && part_size == n) { collect_leaves(d, n, base, is_left, ident, out); return; }
  auto s = split_children(n, base, is_left);
  std::uint32_t left_ident = (ident << 1) | 1, right_ident = ident << 1;
  if (part_off < s.n_left) {
    AICHProofHash p; p.identifier = right_ident;
    p.hash = subtree_root(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false);
    out.push_back(p);
    collect_recovery(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true,
                     left_ident, part_off, part_size, out);
  } else {
    AICHProofHash p; p.identifier = left_ident;
    p.hash = subtree_root(d.first(static_cast<std::size_t>(s.n_left)), s.n_left, s.base_left, true);
    out.push_back(p);
    collect_recovery(d.subspan(static_cast<std::size_t>(s.n_left)), s.n_right, s.base_right, false,
                     right_ident, part_off - s.n_left, part_size, out);
  }
}
std::vector<AICHProofHash> recovery_for(const std::vector<std::byte>& full, std::size_t part_index) {
  std::uint64_t n = full.size();
  std::uint64_t root_base = (n <= PART) ? static_cast<std::uint64_t>(AICH_BLOCK_SIZE) : PART;
  std::uint64_t pstart = static_cast<std::uint64_t>(part_index) * PART;
  std::uint64_t psize = std::min(PART, n - pstart);
  std::vector<AICHProofHash> out;
  collect_recovery(std::span<const std::byte>(full), n, root_base, true, 1, pstart, psize, out);
  return out;
}
}  // namespace
// peer 响应 Download 的请求序列:HELLO→FILESTATUS→HASHSET→FILENAME→ACCEPT→
// 循环处理 REQUESTPARTS:解析请求范围,回送对应字节切片 + OUTOFPARTREQS 终止多响应循环。
// 请求范围 [s0,e0) 是 flat 整文件块, 可能跨越 part 边界: 从 full=d0||d1 切片即可。
static asio::awaitable<void> serve_full_peer(tcp::socket s, const MockFile& mf, std::uint16_t udp_port_answer = 4672){
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, udp_port_answer);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);  // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    // 审计 C6: 单次 REQUESTPARTS 最多携带 3 个真实区间(流水线), 逐槽解出后各自回 SENDINGPART
    // (占位槽位 start==end==0 跳过), 而非只读槽0/忽略槽1-2(否则生产侧新的 3-block 批量请求会
    // 卡在等永远不会到来的槽1/槽2 数据, 直到超时)。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      // flat 切片: [rs[i],re[i]) 可能跨 part 边界, 直接从 full 取
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}
// Task 2 graceful-degrade fixture: 纯 eDonkey 对端——回 HELLOANSWER 后收到 EMULEINFO 但不
// 应答 (不支持 eMule 扩展, 也不认识该 opcode), 其余握手后流程与 serve_full_peer 完全一致。
// 用于验证下载侧在 exchange_mule_info 超时/失败时仍能正常完成整个下载 (不影响握手/下载成功)。
// hello_udp_port: HELLOANSWER 的 CT_EMULE_UDPPORTS 通告值。0 = 对端连 HELLO 里都没给端口
// (source_udp_port() 退化为 0); 非 0 用于 W2-2 的回退用例。
static asio::awaitable<void> serve_full_peer_no_mule_ext(tcp::socket s, const MockFile& mf,
                                                         std::uint16_t hello_udp_port = 0){
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    h.udp_port = hello_udp_port;
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  (void)co_await read_frame(s);                          // EMULEINFO — 消费但不应答 (刻意不支持)
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);  // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自回 SENDINGPART。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}
// 参数化重载: 服务指定 full 数据 + hashset(M3 LowID 回调路径与多源测试复用)。
// 分派与 serve_full_peer(MockFile) 同款: HELLOANSWER/FILESTATUS/HASHSETANSWER/
// FILENAMEANSWER/ACCEPTUPLOADREQ/SENDINGPART + OUTOFPARTREQS 终止多响应循环。
// send_hello_first: 模拟 TCP 主动方(LowID 回调里拨入 listener 的源)——先发 HELLO 再等
// HELLOANSWER;默认 false = acceptor 模式(读 HELLO 回 HELLOANSWER),保持既有 HighID 调用不变。
static asio::awaitable<void> serve_full_peer(tcp::socket s, const std::vector<std::byte>& full,
                                             const FileHash& fhash, const std::vector<PartHash>& parts,
                                             bool send_hello_first = false){
  using namespace ed2k::peer;
  HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
  // 回连方(LowID 回调场景)如实携带自己的服务器 id —— 本文件全部 LowID 用例的源 id 统一是
  // 0x100(FOUNDSOURCES/CALLBACKREQUEST 用的同一个), 分诊器按它把回连精确路由给等待的 worker。
  if(send_hello_first) h.client_id = 0x100;
  if(send_hello_first){
    // initiator: 先发 HELLO,再等对端(acceptor)回 HELLOANSWER。复用同一 HelloInfo。
    co_await send_pkt(s, op::HELLO, encode_hello_packet(h));
    (void)co_await read_frame(s);                        // HELLOANSWER
  } else {
    (void)co_await read_frame(s);                        // HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
  }
  co_await exchange_mule_mock(s, send_hello_first);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash);
    w.u16(static_cast<std::uint16_t>(parts.size()));
    std::size_t nbytes = (parts.size() + 7) / 8;
    for(std::size_t i=0;i<nbytes;++i) w.u8(0xFF);        // 所有 part 均可用
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(fhash); w.u16(static_cast<std::uint16_t>(parts.size()));
    for(const auto& p : parts) w.hash16(p);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer(MockFile) 同款注释), 各自回 SENDINGPART。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}
// 审计 C7 TDD: 首次 REQUESTPARTS 只服务槽 0, 随即 OUTOFPARTREQS 拒绝槽 1/2(模拟真实 eMule 对端
// 上传槽在批次中途被抢占/提前 OUTOFPARTREQS); 此后每次 REQUESTPARTS 一律正常全服务。用于验证
// dispatch_blocks_phase 会重新请求被拒绝的区间, 而不是让游标越过它们、永久静默丢弃(见 C6
// 遗留在 dispatch_blocks_phase 里的 concern 注释)。
static asio::awaitable<void> serve_full_peer_refuse_once(tcp::socket s, const MockFile& mf){
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);  // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  bool first_batch = true;
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    if(first_batch){
      first_batch = false;
      // 只服务槽 0, 立即 OUTOFPARTREQS 拒绝槽 1/2(即便它们是真实区间)。
      std::size_t off = static_cast<std::size_t>(rs[0]);
      std::size_t len = static_cast<std::size_t>(re[0]-rs[0]);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[0]); w.u32(re[0]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
      co_await send_pkt(s, op::OUTOFPARTREQS, {});
      continue;
    }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}
// 审计 C7 TDD(有界重试的 bound-test): 极小单 part 文件(2 块, 免 hashset 往返), 对每次
// REQUESTPARTS 一律立即 OUTOFPARTREQS(零服务), 模拟"永久拒绝"的源。requests_seen 供调用方
// 断言重试确有发生且有界——而不是修复前"第一次就硬失败、从不重试", 也不是修复有 bug 时的
// "对着永久拒绝的源无限重试挂起"。
static asio::awaitable<void> serve_refuse_forever_peer(tcp::socket s, const FileHash& fhash,
                                                        std::size_t& requests_seen){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);       // 单 part 完整共享文件的既有约定(count=0)
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    ++requests_seen;
    co_await send_pkt(s, op::OUTOFPARTREQS, {});          // 永远零服务, 立即拒绝
  }
  co_await keep_alive(s); co_return;
}
// AICH-aware mock peer (两级 V2): 回 OP_AICHFILEHASHANS(真实两级 master) + 对任意 part 回
// OP_AICHANSWER(V2 恢复数据 = 兄弟 part-root + 该 part 全部叶, 带标识符)。数据损坏
// (corrupt_block_n) 只影响 SENDINGPART —— proof 恒取自 clean full, 故 verify_block 对
// 篡改数据失败而对干净数据通过。
// aich_request_counts (审计 C8 TDD 用): 非空时按 part_index 统计收到的 AICHREQUEST 次数,供调用方
// 断言 proof 是否按 part 缓存(而非逐块重新拉取)。默认 nullptr,不影响既有调用方。
static asio::awaitable<void> serve_aich_peer(tcp::socket s, const MockFile& mf, bool corrupt_block_n = false, std::size_t corrupt_idx = 0,
                                              std::array<int,2>* aich_request_counts = nullptr){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);   // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);   // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);   // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ

  // 两级 AICH root 取自 clean full (aich_hash_bytes); 损坏只作用于 SENDINGPART。
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  AICHHash master = aich_hash_bytes(full);
  // 预计算每 part 的 V2 恢复数据 (recovery_for 重算 53 叶 SHA1, 逐块重算会拖慢测试 ~50×);
  // peer 按 part_index 回送缓存, 与生产端 "part 级 proof" 语义一致 (一 part 一份恢复数据)。
  std::array<std::vector<AICHProofHash>, 2> rec_cache;
  rec_cache[0] = recovery_for(full, 0);
  rec_cache[1] = recovery_for(full, 1);

  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()){ co_await keep_alive(s); co_return; }
    std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
    std::span<const std::byte> pl(body.data()+1, body.size()-1);
    if(opcode == op::AICHFILEHASHREQ){
      // OP_AICHFILEHASHANS = file_hash(16) + master_hash(20)
      codec::ByteWriter w; w.hash16(mf.fhash); w.hash20(master.bytes());
      co_await send_pkt(s, op::AICHFILEHASHANS, w.take(), proto::eMule);
      continue;
    }
    if(opcode == op::AICHREQUEST){
      // 请求帧 = file_hash(16) + part_index(u16) + master_hash(20); 回显请求方 master_hash
      // (客户端 request_aich_proof 校验 echoed==requested)。V2 data = count16 + [ident16+hash]
      // + count32(=0, 非大文件路径)。
      codec::ByteReader r(pl); (void)r.hash16();
      std::uint16_t part_index = r.u16();
      auto echoed_master = r.hash20();
      if(part_index >= rec_cache.size()){ co_await keep_alive(s); co_return; }
      if(aich_request_counts && part_index < aich_request_counts->size()) ++(*aich_request_counts)[part_index];
      const auto& rec = rec_cache[part_index];
      codec::ByteWriter w; w.hash16(mf.fhash); w.u16(part_index); w.hash20(echoed_master);
      w.u16(static_cast<std::uint16_t>(rec.size()));
      for(const auto& p : rec){ w.u16(static_cast<std::uint16_t>(p.identifier)); w.hash20(p.hash); }
      w.u16(0);   // count32
      co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
      continue;
    }
    if(opcode == op::REQUESTPARTS){
      codec::ByteReader r(pl); (void)r.hash16();
      // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自按自己的 blkidx
      // 判断是否命中 corrupt_idx 并回 SENDINGPART(不能只用槽0 的判定套用到其它槽位的数据)。
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
      for(std::size_t i=0;i<3;++i){
        if(rs[i]==0 && re[i]==0) continue;
        std::size_t off = rs[i];
        std::size_t len = re[i] - rs[i];
        std::vector<std::byte> d(full.begin()+off, full.begin()+off+len);
        if(corrupt_block_n){
          // corrupt_idx 为 part 内块号; part0 起始偏移 0 → s0/AICH_BLOCK_SIZE == part0 块号。
          // part1 块号 = (s0-PART)/AICH_BLOCK_SIZE, 不会等于 part0 的 corrupt_idx。
          std::size_t blkidx = rs[i] / AICH_BLOCK_SIZE;
          if(blkidx == corrupt_idx) std::fill(d.begin(), d.end(), std::byte(0xFF));
        }
        codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[i]); w.u32(re[i]); w.blob(std::span<const std::byte>(d));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
      continue;
    }
    // other opcodes ignored
  }
  co_await keep_alive(s); co_return;
}
TEST(Download, EndToEndSingleSource){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_e2e"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    // 校验文件
    { PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1}); EXPECT_TRUE(pf.complete()); }
    co_return;
  });
  std::filesystem::remove_all(dir);
}
// Task 2 (a): 源在 mule-info 握手中通告 udp_port=X (EMULEINFOANSWER), 下载侧应捕获该值并
// 通过 Download::source_udp_port() 暴露, 供未来 UDP reask 排队保活寻址 (Task 4)。
TEST(Download, CapturesSourceUdpPortViaMuleInfoHandshake){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_udp_port"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  constexpr std::uint16_t kSourceUdpPort = 5678;   // 刻意不同于其它测试用的默认 4672, 证明确实捕获了该值
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), mf, kSourceUdpPort); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(dl.source_udp_port(), kSourceUdpPort);
    co_return;
  });
  std::filesystem::remove_all(dir);
}
// Task 2 (b): 对端不支持 eMule 扩展 (纯 eDonkey, 不回 EMULEINFOANSWER) 时, exchange_mule_info
// 超时/失败必须优雅降级——不使整个握手/下载失败, 只是 source_udp_port() 退化为 0。
// 使用较短超时(300ms)以避免真等满 exchange_mule_info 的完整超时窗口拖慢测试。
TEST(Download, GracefullyDegradesWhenPeerLacksEmuleExtension){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_no_mule_ext"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer_no_mule_ext(std::move(s), mf); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(300ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(dl.source_udp_port(), 0u);
    { PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1}); EXPECT_TRUE(pf.complete()); }
    co_return;
  });
  std::filesystem::remove_all(dir);
}
// W2-2 (生产路径断言): 对端不应答 EMULEINFO, 但 HELLOANSWER 的 CT_EMULE_UDPPORTS 里已经通告了
// reask 端口。下载侧读的是 mule_info.udp_port(download.cpp 四处), 若不在握手层回退到 HELLO 的
// 值, 这样的对端就被记成 udp_port=0 —— 排队保活从此退化成纯 TCP 被动等待, 而这正是排队保活那条
// 修复想解决的问题。断言口径与 CapturesSourceUdpPortViaMuleInfoHandshake 一致: source_udp_port()
// 就是 UDP reask 真正寻址用的那个值。
TEST(Download, PeerWithoutEmuleInfoStillUsesHelloAdvertisedUdpPort){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_hello_udp_fallback";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x11, 0x22);
  constexpr std::uint16_t kHelloUdpPort = 5679;   // 刻意不同于各处默认的 4672
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer_no_mule_ext(std::move(s), mf, kHelloUdpPort); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(300ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(dl.source_udp_port(), kHelloUdpPort)
        << "EMULEINFO 子步失败不代表对端没有 UDP 端口 —— HELLO 的 CT_EMULE_UDPPORTS 已经给了";
    co_return;
  });
  std::filesystem::remove_all(dir);
}
TEST(Download, ResumeSkipsCompletedParts){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_resume"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  // 预写 part0
  { std::ofstream f(path, std::ios::binary); f.write(reinterpret_cast<const char*>(mf.d0.data()), mf.d0.size()); }
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value());                          // part0 已校验跳过,只下 part1
    co_return;
  });
  std::filesystem::remove_all(dir);
}
TEST(Download, BlockCorruptFails){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_corrupt"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  // peer 发坏 part0 数据(填充 0xFF,但 hashset 用正确 h0)
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto bad = mf; bad.d0.assign(PART, std::byte(0xFF));  // 坏数据
    co_await serve_full_peer(std::move(s), bad); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::block_corrupt));
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 审计 C7 (被 C6 3-block 流水线暴露): dispatch_blocks_phase(单源 legacy 路径) 没有
// BlockAllocator 式的重排队列——若源在批次中途 OUTOFPARTREQS(只服务槽 0, 拒绝槽 1/2), 修复前
// 会让游标越过被拒绝的区间、永久静默跳过。下载本可以完成(源在下一次请求时会正常服务这些
// 区间), 却因为从未重新请求而以 pf.complete()==false(io_error)失败。断言下载最终 COMPLETES,
// 证明重试确实发生。
TEST(Download, DispatchRetriesUnservedRangeAfterOutOfPartReqsThenCompletes){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_retry_refuse_once";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer_refuse_once(std::move(s), mf); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 审计 C7 有界重试(bound-test): 源对每次 REQUESTPARTS 都立即 OUTOFPARTREQS(永久拒绝, 零服务)。
// 下载必须以失败告终(pf.complete() 兜底门, 与修复前同样保守, 不误报成功), 且重试必须有界——
// requests_seen 断言确有重试发生(>1, 与"修复前第一次就硬失败、从未重试"区分)且不会对着永久
// 拒绝的源无限重试挂起(<= 宽松上限, 不绑定具体实现常量)。
TEST(Download, DispatchGivesUpBoundedWhenSourcePermanentlyRefuses){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_retry_refuse_forever";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(static_cast<std::size_t>(AICH_BLOCK_SIZE)*2, std::byte(0x5A));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  std::size_t requests_seen = 0;

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_refuse_forever_peer(std::move(s), fhash, requests_seen); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, fhash, static_cast<std::uint64_t>(AICH_BLOCK_SIZE)*2,
                          SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_FALSE(r.has_value()) << "source that never serves any block must not report success";
    co_return;
  });
  EXPECT_GT(requests_seen, 1u)
      << "must retry the unserved range at least once, not fail on the very first refusal";
  EXPECT_LE(requests_seen, 20u)
      << "retry budget must be bounded, not infinite (would hang against a permanently-refusing source)";
  std::filesystem::remove_all(dir);
}

// audit C5: 恶意源伪造一份"自洽"的假 hashset —— HASHSETANSWER 前导 file_hash 字段如实回显请求的
// mf.fhash(能通过 decode_hashset_answer 现有的 wire 级 file_hash 校验), 但两个 part hash 是攻击者
// 就着自己伪造的数据(fake.d0/d1, 与真实内容 mf.d0/d1 完全不同)算出来的——彼此"自洽"(per-block
// MD4 校验会通过, 因为实际服务的数据确实等于这两个 hash), 唯独拼接后的 MD4 不等于 mf.fhash(攻击
// 者算不出第二原像)。修复前, 这份垃圾 hashset 会被直接采纳进 PartFile, 后续全部块校验都按这份
// 错误基准走, 下载"成功"落地的其实是攻击者的伪造内容——这正是 C5 描述的完整性绕过(可用于污染
// 诚实源的数据或为伪造内容洗白)。修复后应在 fetch_hashset_phase 里即被拒绝为 hash_mismatch,
// 不采纳该 hashset。
TEST(Download, FakeSelfConsistentHashsetRejected){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_hashset_fake"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  MockFile fake;
  fake.d0.assign(PART, std::byte(0xAA));
  fake.d1.assign(PART, std::byte(0xBB));
  crypto::MD4 m; m.update(fake.d0); fake.h0 = PartHash::from_bytes(m.finish());
  m = {}; m.update(fake.d1); fake.h1 = PartHash::from_bytes(m.finish());
  fake.fhash = mf.fhash;   // 伪装成同一个"真实"文件: 前导字段回显请求 hash, 骗过既有 wire 级校验
  ASSERT_NE(fake.h0, mf.h0); ASSERT_NE(fake.h1, mf.h1);   // 确认这确实是一份与真实 part hash 不同的伪造

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), fake); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), path, mf.fhash, PART*2, SourceEndpoint{0x0100007Fu, peer.port()});
    auto r = co_await dl.run(5s);
    EXPECT_FALSE(r.has_value()) << "fake self-consistent hashset must not be silently accepted";
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::hash_mismatch));
    co_return;
  });
  std::filesystem::remove_all(dir);
}

TEST(Download, BlockLevelSingleSource){
  // download 2-part file with block-level allocation (no AICH)
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_block"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 审计 C6: 捕获每次收到的 REQUESTPARTS 的全部 3 个 (start,end) 槽位(不像其它 mock 那样只读
// 槽0/丢弃槽1-2), 按批次对每个非零槽位各回一个 SENDINGPART —— 既能验证生产侧真正发出的槽位
// 内容, 也对新旧两版生产代码都能正确供块(旧: 1 真 2 占位; 新: 最多 3 真)。
struct CapturedBatchRequest { std::array<std::uint32_t,3> starts; std::array<std::uint32_t,3> ends; };
static asio::awaitable<void> serve_full_peer_capturing_batches(
    tcp::socket s, const MockFile& mf, std::vector<CapturedBatchRequest>& captured) {
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);  // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));  // 跳过 opcode
    (void)r.hash16();                                    // 文件 hash
    std::array<std::uint32_t,3> starts{}, ends{};
    for(auto& v : starts) v = r.u32();
    for(auto& v : ends) v = r.u32();
    if(starts[0]==0 && ends[0]==0){ co_await keep_alive(s); co_return; }
    captured.push_back({starts, ends});
    for(std::size_t i=0;i<3;++i){
      if(starts[i]==0 && ends[i]==0) continue;           // 占位槽位: 跳过
      std::size_t off = static_cast<std::size_t>(starts[i]);
      std::size_t len = static_cast<std::size_t>(ends[i]-starts[i]);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(starts[i]); w.u32(ends[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// 审计 C6 (3-block 请求流水线, TDD RED/GREEN 核心测试): 单源、无 AICH、2-part(每 part 53 块,
// 远多于 3) —— 断言首次 REQUESTPARTS 携带 3 个真实块区间(而非 1 真 2 占位), 且这 3 块完成后
// 紧接着的下一次请求携带紧随其后的 3 块(块序单调、无重复/无跳过), 证明流水线保持 3 块在途。
// 对当前(修复前)1-block-per-request 代码, count_real(captured[0]) 恒为 1, 本测试确定性 RED。
TEST(Download, PullBlocksPhasePipelinesThreeBlocksPerRequestParts){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_pipeline3"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<CapturedBatchRequest> captured;
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer_capturing_batches(std::move(s), mf, captured); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });
  auto count_real = [](const CapturedBatchRequest& req){
    std::size_t n=0;
    for(std::size_t i=0;i<3;++i) if(!(req.starts[i]==0 && req.ends[i]==0)) ++n;
    return n;
  };
  ASSERT_GE(captured.size(), 2u) << "expected at least 2 REQUESTPARTS batches for a 106-block file";
  EXPECT_EQ(count_real(captured[0]), 3u)
      << "single REQUESTPARTS must carry 3 real block ranges when >=3 blocks are available "
         "(eMule-standard pipelining), not 1 real + 2 zero-padding";
  EXPECT_EQ(captured[0].starts[0], 0u);
  EXPECT_EQ(captured[0].ends[2], 3u*AICH_BLOCK_SIZE);
  EXPECT_EQ(count_real(captured[1]), 3u);
  EXPECT_EQ(captured[1].starts[0], 3u*AICH_BLOCK_SIZE)
      << "second batch must continue from where the first left off (blocks 3,4,5), not repeat/skip";
  std::filesystem::remove_all(dir);
}

// === Task 5: peer_worker 排队等待集成 (P0) ===
// 单 block/单 part 极简文件(1000 字节, 远小于 AICH_BLOCK_SIZE/PART_SIZE), 跳过 hashset(size<=
// PART_SIZE)。EMULEINFO 故意不应答 -> source_udp_port()==0, 使排队等待循环走"纯 TCP 被动"分支
// (架构决策#3 else 分支), 无需搭建共享 UdpSocket 场景。
static constexpr std::uint64_t kQueueTestFileSize = 1000;

TEST(Download, WaitsInUploadQueueThenAcceptsAndDownloads){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_queue_accept"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kQueueTestFileSize, std::byte(0x7A));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  bool premature_request_seen = false;   // 排队期间(收到 QUEUERANKING 之后, ACCEPTUPLOADREQ 之前)
                                          // 是否提前收到了 REQUESTPARTS —— 若有, 说明客户端没有真的
                                          // 在队列里等待(旧行为: 忽略 UploadQueued 直冲 block-dispatch)。
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);              // 应答 udp_port=0 -> 排队等待走纯 TCP 被动分支
    (void)co_await read_frame(s);                          // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);       // count=0: 对完整共享单 part 文件的既有约定
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                          // STARTUPLOADREQ
    co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(3), proto::eMule);

    // 观察窗口: 短超时探测客户端在 ACCEPTUPLOADREQ 之前是否提前发来 REQUESTPARTS。無論是否命中都
    // 照常处理该帧(供块), 避免旧(有 bug)实现让本协程卡在等一个不会再来的 REQUESTPARTS 上——
    // RED 阶段要能干净失败, 而不是超时挂起。
    std::optional<std::vector<std::byte>> pending;
    {
      std::array<std::byte,5> hdr;
      auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr),
          asio::cancel_after(100ms, asio::as_tuple(asio::use_awaitable)));
      (void)n1;
      if(!e1){
        auto h = parse_header(hdr);
        if(h){
          std::vector<std::byte> body(h->size);
          auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
          (void)n2;
          if(!e2){ premature_request_seen = true; pending = std::move(body); }
        }
      }
    }
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});

    auto serve_one = [&](const std::vector<std::byte>& body) -> asio::awaitable<void> {
      if(body.empty()) co_return;
      codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
      (void)r.hash16();
      // 审计 C6: 逐槽解出最多 3 个真实区间(本测试文件仅 1 块, 恒只有槽0非零, 但保持与其它
      // mock 一致的通用处理, 不假设"只有槽0"这一现已过时的前提)。
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      if(rs[0]==0 && re[0]==0) co_return;
      for(std::size_t i=0;i<3;++i){
        if(rs[i]==0 && re[i]==0) continue;
        std::size_t off = rs[i], len = re[i] - rs[i];
        codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
        w.blob(std::span<const std::byte>(data).subspan(off, len));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
    };
    if(pending) co_await serve_one(*pending);   // 若确实提前收到(旧 bug 路径), 仍照常回块避免卡死
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()){ co_await keep_alive(s); co_return; }
      co_await serve_one(body);
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kQueueTestFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(5s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, kQueueTestFileSize, fhash, {});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  EXPECT_FALSE(premature_request_seen)
      << "client must hold off REQUESTPARTS until actually accepted (ACCEPTUPLOADREQ), not proceed while still queued";
  std::filesystem::remove_all(dir);
}

// === P0-5: 排队轮到我们时对端的"回连"必须被接住 ===
// 单块小文件的 REQUESTPARTS 供块循环(kQueueTestFileSize 用例专用)。返回是否至少供出过一个块 ——
// 这正是"对端给的槽真的被我方消费了"的判据。
// mark(可选): 供出第一个块的**那一刻**就置位。断言口径必须是这一刻而不是本协程返回时 ——
// run_coro 在下载协程结束后立刻 rt.stop(), 此后 mock 侧的任何收尾都不再被调度。
static asio::awaitable<bool> serve_small_file_parts(tcp::socket& s, const FileHash& fhash,
                                                    const std::vector<std::byte>& data,
                                                    std::atomic<bool>* mark = nullptr){
  bool served = false;
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()) co_return served;
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));   // 跳过 opcode
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0) co_return served;
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      const std::size_t off = rs[i], len = re[i] - rs[i];
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(data).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
      served = true;
      if(mark) *mark = true;
    }
  }
}

// 模拟 eMule 上传方"轮到排队者时主动回连"的那一步: CUpDownClient::ConnectionEstablished 的
// US_CONNECTING/US_WAITCALLBACK 分支在连接建立(收到我方 HELLOANSWER)之后立刻推 OP_ACCEPTUPLOADREQ,
// 不再重来一遍文件请求。下载方收到该包即认定"槽已到手", 当场转去请求块。
// 重试若干次而不是"连一次就算": 下载方要先察觉 TCP 断开、退出排队循环, 才会在退避入口登记
// waiter, 早到的回连会被分诊器按"无人认领"当场关掉。真实网络里对端本来就会重试(它的上传队列
// 会反复挑选下一个), 这里用短间隔重试把测试从调度时序里解耦出来。
static asio::awaitable<bool> dial_back_and_grant_slot(asio::io_context& ctx, std::uint16_t port,
                                                      FileHash fhash,
                                                      const std::vector<std::byte>& data,
                                                      std::atomic<bool>& granted_mark){
  for(int attempt = 0; attempt < 12; ++attempt){
    tcp::socket back(ctx);
    auto [cec] = co_await back.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), port),
        asio::as_tuple(asio::use_awaitable));
    if(!cec){
      HelloInfo h;
      h.nickname = "slot-granter"; h.version = 0x3c; h.port = 4662;
      // HighID 对端的 client_id 恒等于自身 IP 的网络序, 与我方源表里的 endpoint.id 相同 ——
      // 这正是 P0-5 用的强身份判据(route 的第 1 步)。
      h.client_id = 0x0100007Fu;
      h.user_hash = *UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(back, op::HELLO, encode_hello_packet(h));
      // 能读到 HELLOANSWER = 这条回连被某个 waiter 接住了(无人认领的连接会被分诊器直接关闭)。
      std::array<std::byte,5> hdr;
      auto [hec, hn] = co_await asio::async_read(back, asio::buffer(hdr),
          asio::cancel_after(1000ms, asio::as_tuple(asio::use_awaitable)));
      (void)hn;
      if(!hec){
        auto parsed = parse_header(hdr);
        if(parsed){
          std::vector<std::byte> body(parsed->size);
          auto [bec, bn] = co_await asio::async_read(back, asio::buffer(body),
                                                     asio::as_tuple(asio::use_awaitable));
          (void)bn;
          if(!bec){
            co_await send_pkt(back, op::ACCEPTUPLOADREQ, {});
            const bool served = co_await serve_small_file_parts(back, fhash, data, &granted_mark);
            if(served){
              co_await keep_alive(back);
              co_return true;
            }
          }
        }
      }
    }
    back.close();
    asio::steady_timer gap(ctx);
    gap.expires_after(150ms);
    co_await gap.async_wait(asio::use_awaitable);
  }
  co_return false;
}

// P0-5(本条修复的核心回归): 对端把我方排进队列并断开 TCP 之后, 轮到我们时它**主动回连**并发
// OP_ACCEPTUPLOADREQ —— 我方必须当场接住并开始请求块, 而不是干等满整个退避周期。
//
// 症状(修复前): accept_peer 的 waiter 在全仓库只有 setup_source_phase / fetch_hashset 的 LowID
// 分支登记过, worker 在排队退避期(max(reconnect_backoff, peer_reask_interval), 生产 600s)里
// **没有登记任何 waiter**。那条回连于是在 InboundListener::route() 里落到第 3 步被分享上传 sink
// 吞掉(无 sink 时第 5 步直接丢弃), ACCEPTUPLOADREQ 无人消费; 对端等不到 REQUESTPARTS 就收回槽
// 并把我们移出队列 —— 排几小时的队系统性作废, 只有恰好在我方 600s 周期重拨的那次会话里被当场
// 接受才拿得到槽。这正是真网实测"能下但像卡死"最贴合的一条。
// 正确形状: 被动 accept 进来的连接必须先按 (对端, 文件) 认领到对应的活跃下载上, 随后收到
// OP_ACCEPTUPLOADREQ 即当场认定拿到槽并请求块 —— 与 eMule 上传方回连的语义一一对应。
//
// 用例形状(裸 acceptor 而非 MockPeer: 需要接受不止一次连接):
//   会话 1(对端 accept 我方拨号): 正常握手 → QUEUERANKING → **立刻断开**(eMule 对排队中的下载方
//     约 40s 空闲即断, 这里压缩成立即断);
//   随后对端**主动回连**我方 InboundListener: HELLO → 等 HELLOANSWER → ACCEPTUPLOADREQ → 供块;
//   会话 2+(兜底): 若回连没被接住(缺陷路径), worker 会在退避到期后重连, 此时照常供完整个文件
//     —— 让缺陷路径也能终止而不是把测试挂死, 由 elapsed 上界 + served_via_callback 两条断言戳穿。
TEST(Download, PeerCallbackAfterQueueDropGrantsTheSlotWithoutWaitingOutTheBackoff){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_slot_callback";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kQueueTestFileSize, std::byte(0x5C));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());

  // 退避 = max(reconnect_backoff, peer_reask_interval) = 5s。回连路径应在几百毫秒内完成下载;
  // 缺陷路径只能等满这 5s 再重连, 由下面的 elapsed 上界区分(取 5s 的一半, 对慢速 CI 仍有余量)。
  constexpr auto kSlotCallbackReask = 5000ms;

  IoRuntime rt;
  auto lst = ed2k::peer::InboundListener::create(rt.executor(), 0);   // 回连的落点
  const std::uint16_t listen_port = lst->local_port();
  std::atomic<bool> served_via_callback{false};
  std::atomic<int> outbound_sessions{0};

  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      const int seq = ++outbound_sessions;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), seq, fhash, listen_port, &rt, &data,
         &served_via_callback]() mutable -> asio::awaitable<void>{
          (void)co_await read_frame(sock);                       // HELLO
          { HelloInfo h; h.nickname="q";
            h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
            co_await send_pkt(sock, op::HELLOANSWER, encode_hello(h)); }
          co_await exchange_mule_mock(sock, false, 0);           // udp_port=0 -> 纯 TCP 被动排队
          (void)co_await read_frame(sock);                       // SETREQFILEID
          { codec::ByteWriter w; w.hash16(fhash); w.u16(0);      // count=0: 完整共享的单 part 文件
            co_await send_pkt(sock, op::FILESTATUS, w.take()); }
          (void)co_await read_frame_answering_sx2(sock, fhash);  // SX2(如被问) + REQUESTFILENAME
          { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
            co_await send_pkt(sock, op::REQFILENAMEANSWER, w.take()); }
          (void)co_await read_frame(sock);                       // STARTUPLOADREQ
          if(seq != 1){
            // 兜底会话(只有缺陷路径才会走到): 直接给槽并供完文件, 让测试能终止。
            co_await send_pkt(sock, op::ACCEPTUPLOADREQ, {});
            (void)co_await serve_small_file_parts(sock, fhash, data);
            co_await keep_alive(sock);
            co_return;
          }
          co_await send_pkt(sock, op::QUEUERANKING, encode_queue_ranking(4), proto::eMule);
          sock.close();                                          // eMule: 排队方不保连接
          (void)co_await dial_back_and_grant_slot(rt.context(), listen_port, fhash, data,
                                                  served_via_callback);
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  std::chrono::steady_clock::duration elapsed{};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 不注入 DownloaderIdentity: 生产里 Session 会把 identity.tcp_port 设成 listener 的端口,
    // 本用例的对端直接知道该端口, 不依赖 HELLO 里的通告。
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kQueueTestFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer_port}})
                .listener(*lst)
                .build();
    const auto started = std::chrono::steady_clock::now();
    // 第 4 参 reconnect_backoff=100ms, 第 5 参 peer_reask_interval=5s => 排队类失败的退避 = 5s。
    auto r = co_await dl.run(20s, 3, 3000ms, 100ms, kSlotCallbackReask);
    elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, kQueueTestFileSize, fhash, {});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  EXPECT_TRUE(served_via_callback.load())
      << "the peer's inbound callback (OP_ACCEPTUPLOADREQ) must be routed to the queued worker "
         "and consumed there; before this fix it was swallowed by the upload sink / dropped";
  EXPECT_LT(elapsed, kSlotCallbackReask / 2)
      << "the worker must pick up the slot as soon as the peer calls back, not sit out the whole "
         "max(reconnect_backoff, peer_reask_interval) backoff";
  EXPECT_EQ(outbound_sessions.load(), 1)
      << "the slot must be taken over the peer's callback connection, not by re-dialling the peer";
  std::filesystem::remove_all(dir);
}

TEST(Download, CancelWhileQueuedExitsPromptlyAsCancelledNotTimedOut){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_queue_cancel"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kQueueTestFileSize, std::byte(0x7A));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  auto stop = std::make_shared<bool>(false);

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);              // 应答 udp_port=0 -> 排队等待走纯 TCP 被动分支
    (void)co_await read_frame(s);                          // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                          // STARTUPLOADREQ
    co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(3), proto::eMule);

    // 关键: 用与"queue-then-accept"测试同款的观察窗口先判定客户端是否提前发了 REQUESTPARTS
    // (旧/有 bug 实现的特征)。这一步是让本测试在两种实现下都"确定性"而非"侥幸"通过/失败的核心——
    // 若只是简单地紧跟着发第二条 QUEUERANKING 再置位 stop, 旧实现恰好也可能在
    // pull_blocks_phase(既有代码, 循环顶部检查 st.stopped())第一次检查时就侥幸看到 stop 已置位而
    // "凑巧"快速退出, 使这条测试对本任务要实现的排队等待循环失去区分力。
    // 正确处理: 若确实提前收到(旧 bug 路径), 故意不回块——让客户端困在 accumulate_blocks 的阻塞
    // recv 里, 直到该请求自身的 per-op timeout(3s)才会因超时被动退出, 从而让下面的 elapsed 断言
    // 可靠地抓到这条旧路径(不看运气)。若没提前收到(新实现的排队等待, 纯 TCP 被动不会发送任何
    // 东西), 则走"发 stop 后再发一条 QUEUERANKING"的 happens-before 论证(见下)促使排队等待循环
    // 尽快检测到 stop。
    std::optional<std::vector<std::byte>> pending;
    {
      std::array<std::byte,5> hdr;
      auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr),
          asio::cancel_after(100ms, asio::as_tuple(asio::use_awaitable)));
      (void)n1;
      if(!e1){
        auto h = parse_header(hdr);
        if(h){
          std::vector<std::byte> body(h->size);
          auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
          (void)n2;
          if(!e2) pending = std::move(body);
        }
      }
    }
    *stop = true;
    if(pending){
      // 旧 bug 路径: 客户端已经卡在等这条 REQUESTPARTS 的回应——故意不回块, 让它只能靠自身
      // per-op timeout 退出, elapsed 断言据此戳穿。
      co_await keep_alive(s); co_return;
    }
    // 新实现路径: 客户端仍在排队等待循环里被动监听 TCP, 再发一条 QUEUERANKING 促使它下一轮循环时
    // 检查到 stop(单线程协作式调度下的 happens-before: 客户端只可能在处理完这条帧、循环回排队等待
    // 顶部检查 stop 时看到它, 而这必然发生在 *stop=true 已执行之后)。
    co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(2), proto::eMule);
    co_await keep_alive(s); co_return;                     // 从不接受
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kQueueTestFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .stop_flag(stop)
                .build();
    const auto started = std::chrono::steady_clock::now();
    auto r = co_await dl.run(3s, 3);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::cancelled));
    // 关键区分点: 正确实现应在排队等待循环边界很快发现 stop 并退出(毫秒级), 而不是像旧行为那样
    // 忽略 UploadQueued 直冲 block-dispatch, 靠该请求自身的 per-op timeout(3s)才"凑巧"报 cancelled
    // (MultiSourceDownload::run 末尾的 st.stopped() 兜底会掩盖真实原因, 见 run_task 同款收尾逻辑)。
    // 用耗时上界戳穿这种"凑巧过"。
    EXPECT_LT(elapsed, 1s);
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// === Task 5 review fix #1 (Important, 架构决策#4 完整性): AICH proof 等待期间的 QUEUERANKING ===
// 之前只有 accumulate_blocks(块传输阶段)识别中途 QUEUERANKING 并映射为 errc::upload_queued 走回
// queue_wait_phase; pull_blocks_phase 的 AICH 分支只看 request_aich_proof 返回值真假, 从不检查
// rd.error(), 于是 QUEUERANKING(经 pump_until 早已映射为同一 errc::upload_queued)落进"校验失败"
// 分支, 被当成数据损坏计入 max_retries, 耗尽后误判为 block_corrupt 放弃源。
//
// 本测试模拟"已被接受、正在传输中途"的降级(区别于 WaitsInUploadQueueThenAcceptsAndDownloads 测的
// 初始排队): STARTUPLOADREQ 后立即 ACCEPTUPLOADREQ → AICHFILEHASHREQ 正常协商 → 首块
// REQUESTPARTS/SENDINGPART 正常 → 该块的 AICHREQUEST 首次故意回 QUEUERANKING(模拟源把上传槽中途
// 收回排队)。用与既有排队测试同款 100ms 观察窗口区分两种实现:
//   - 有 bug 实现: AICH 分支不识别 upload_queued, 不等 ACCEPTUPLOADREQ 就立即用同一连接重下同一
//     块——观察窗口命中, mock 判定为旧路径, 不再服务并断开连接, 使下载确定性失败(RED)。
//   - 修复后实现: 原样传播 upload_queued, peer_worker 回 queue_wait_phase 被动等 TCP(纯被动分支
//     不会主动发任何帧)——观察窗口静默, mock 送 ACCEPTUPLOADREQ 促其恢复, 之后 AICHREQUEST 正常
//     应答, 下载完整完成(GREEN)。
//
// 文件大小取 AICH_BLOCK_SIZE+kQueueTestFileSize(单 part 两块): 若用单块文件, 该块叶标识符按
// AICHChecker::verify_block 的 leaf_ident 规则恒为 1(根), 而 proof map 显式排除 identifier==1,
// 永远验证不过——无法驱动"修复后应完整下载成功"这一路径, 故取两块规避此边界情形。
TEST(Download, MidTransferQueueRankingDuringAichProofWaitReentersQueueWait){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_queue_mid"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  constexpr std::uint64_t kMidQueueFileSize = AICH_BLOCK_SIZE + kQueueTestFileSize;   // 单 part 双块
  std::vector<std::byte> data(kMidQueueFileSize, std::byte(0x7A));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  AICHHash root = aich_hash_bytes(data);
  auto part0_recovery = recovery_for(data, 0);   // part 级 proof(两叶), 与 serve_aich_peer 同款按 part 缓存

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  bool premature_retry_seen = false;   // 旧 bug 特征: 不等 ACCEPTUPLOADREQ 就立即重下同一块
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);              // 应答 udp_port=0 -> 排队等待走纯 TCP 被动分支
    (void)co_await read_frame(s);                          // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);       // count=0: 对完整共享单 part 文件的既有约定
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                          // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});          // 立即接受: 测的是接受后的中途降级

    bool degraded_once = false;
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()){ co_await keep_alive(s); co_return; }
      std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
      std::span<const std::byte> pl(body.data()+1, body.size()-1);
      if(opcode == op::AICHFILEHASHREQ){
        codec::ByteWriter w; w.hash16(fhash); w.hash20(root.bytes());
        co_await send_pkt(s, op::AICHFILEHASHANS, w.take(), proto::eMule);
        continue;
      }
      if(opcode == op::AICHREQUEST){
        codec::ByteReader r(pl); (void)r.hash16();
        std::uint16_t part_index = r.u16();
        auto echoed_master = r.hash20();
        if(!degraded_once){
          degraded_once = true;
          // 模拟源中途把该连接的上传槽收回排队(而非数据损坏): 回 QUEUERANKING 代替 AICHANSWER。
          co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(5), proto::eMule);
          // 观察窗口: 探测客户端是否不等 ACCEPTUPLOADREQ 就抢先发新请求(旧 bug 特征)。
          std::array<std::byte,5> hdr;
          auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr),
              asio::cancel_after(100ms, asio::as_tuple(asio::use_awaitable)));
          (void)n1;
          if(!e1){
            // 窗口内收到新帧 = 旧 bug 路径(未等 ACCEPTUPLOADREQ 就抢先重下该块)。不再服务,
            // 断开连接让本次下载确定性失败, 而不是侥幸靠本地重试蒙混过关。
            premature_retry_seen = true;
            co_return;
          }
          co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});   // 确认静默等待后促其从排队等待恢复
          continue;
        }
        const auto& proof = part0_recovery;
        codec::ByteWriter w; w.hash16(fhash); w.u16(part_index); w.hash20(echoed_master);
        w.u16(static_cast<std::uint16_t>(proof.size()));
        for(const auto& p : proof){ w.u16(static_cast<std::uint16_t>(p.identifier)); w.hash20(p.hash); }
        w.u16(0);   // count32(非大文件路径)
        co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
        continue;
      }
      if(opcode == op::REQUESTPARTS){
        codec::ByteReader r(pl); (void)r.hash16();
        // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自回 SENDINGPART。
        std::array<std::uint32_t,3> rs{}, re{};
        for(auto& v : rs) v = r.u32();
        for(auto& v : re) v = r.u32();
        if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
        for(std::size_t i=0;i<3;++i){
          if(rs[i]==0 && re[i]==0) continue;
          std::size_t off = rs[i], len = re[i] - rs[i];
          codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
          w.blob(std::span<const std::byte>(data).subspan(off, len));
          co_await send_pkt(s, op::SENDINGPART, w.take());
        }
        continue;
      }
      // 其它 opcode 忽略
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kMidQueueFileSize).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(5s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, kMidQueueFileSize, fhash, {});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  EXPECT_FALSE(premature_retry_seen)
      << "peer_worker must re-enter queue_wait_phase on mid-transfer QUEUERANKING during AICH-proof "
         "wait, not treat it as a corrupt-block retry (Decision #4 must also cover the AICH-proof path)";
  std::filesystem::remove_all(dir);
}

TEST(Download, RequiredObfuscationWithoutPeerHashFailsBeforeTcpDial) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const auto out = std::filesystem::temp_directory_path() / "ed2k_required_missing_hash";
  std::filesystem::remove(out);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    Download download(rt.executor(), out, FileHash{}, 1,
                      PeerIdentity{{0x0100007Fu, acceptor.local_endpoint().port()}, std::nullopt},
                      ObfuscationPolicy::required,
                      *UserHash::from_hex("00112233445566778899aabbccddeeff"));
    auto result = co_await download.run(200ms);
    EXPECT_FALSE(result.has_value());
    auto [ec, socket] = co_await acceptor.async_accept(
        asio::cancel_after(50ms, asio::as_tuple(asio::use_awaitable)));
    EXPECT_EQ(ec, asio::error::operation_aborted);
    EXPECT_FALSE(socket.is_open());
    co_return;
  });
  std::filesystem::remove(out);
}

TEST(Download, ResumesFromAmulePartMetSibling){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_amule_resume"; std::filesystem::create_directories(dir);
  auto path = dir/"001.part";
  auto met = path; met += ".met";
  auto wrong_met = path; wrong_met += ".part.met";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());

  {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(mf.d0.data()), static_cast<std::streamsize>(mf.d0.size()));
  }
  {
    PartFileState st;
    st.hash = mf.fhash;
    st.part_hashes = {mf.h0, mf.h1};
    st.size = PART * 2;
    st.gaps = {{PART, PART * 2}};
    auto bytes = write_part_met(st);
    std::ofstream m(met, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1});
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  EXPECT_TRUE(std::filesystem::exists(met));
  EXPECT_FALSE(std::filesystem::exists(wrong_met)) << "aMule .part output must not create 001.part.part.met";
  EXPECT_EQ(std::filesystem::file_size(path), PART * 2);
  std::filesystem::remove_all(dir);
}

// M4c 两级 per-part AICH 损坏恢复。client 可信根 = aich_hash_bytes(full); peer A 回匹配
// master(取自 clean full)但 SENDINGPART 对 part0 块5 供 0xFF → verify_block 叶校验失败 →
// 同源重试耗尽 → block_corrupt; peer B(clean) 续传完成。C2 先验证后写入: 块5 坏数据从未落盘。
TEST(Download, AICHCorruptionRecovers){
  // Block-level AICH recovery: peer A always serves a corrupted part0 block 5;
  // peer_worker exhausts same-peer retries -> block_corrupt. Then peer B (clean)
  // resumes from the on-disk PartFile and completes the file.
  //
  // C2 isolation: peer A and peer B run as two separate single-source downloads
  // against the SAME on-disk path so the disk can be inspected between peers.
  // After peer A fails, the corrupted block 5 region (uniform 0xFF from
  // serve_aich_peer) must NOT be on disk — verify-before-write (C2) prevented the
  // bad data from being persisted. After peer B completes, that region must equal
  // the correct file bytes — proving the corrupt data never survived.
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path);   // 从干净盘开始(隔离上次运行残留)
  auto mf = make_mock_file(0x11, 0x22);
  // C1: root 来自生产 hasher aich_hash_bytes(整文件) —— 两级 Merkle 根, 与
  // AICHChecker::verify_block 的 rebuild==root 完全一致。
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  AICHHash root = aich_hash_bytes(full);

  // 被损坏的 part0 块5: 字节区 [5*AICH_BLOCK_SIZE, 6*AICH_BLOCK_SIZE)。
  constexpr std::size_t corrupt_blk = 5;
  const std::size_t corrupt_off = corrupt_blk * AICH_BLOCK_SIZE;

  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_aich_peer(std::move(s), mf, true, corrupt_blk); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_aich_peer(std::move(s), mf, false); co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    // Phase 1: peer A 单源 —— 块5 持续供坏数据 -> 同源重试耗尽 -> block_corrupt。
    auto dlA = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}}).build();
    auto rA = co_await dlA.run(15s, 3);
    EXPECT_FALSE(rA.has_value());
    if(rA.has_value()) co_return;
    EXPECT_EQ(rA.error(), make_error_code(errc::block_corrupt));

    // C2 (between peers): peer A 的坏块5 (uniform 0xFF) 必须从未落盘 —— 先验证后写入生效。
    // PartFile 不预分配(按 write_block 增长): 块5 未写 → 该区在 EOF(短读) → 绝非 0xFF;
    // 若 C2 失效(先写后校验) → 块5 = 全 0xFF (满读命中) -> is_corrupt=true -> 暴露 C2 回归。
    {
      std::ifstream f(path, std::ios::binary);
      EXPECT_TRUE(f.is_open());
      if(!f.is_open()) co_return;
      std::vector<std::byte> buf(AICH_BLOCK_SIZE, std::byte(0));
      f.seekg(static_cast<std::streamoff>(corrupt_off));
      f.read(reinterpret_cast<char*>(buf.data()), AICH_BLOCK_SIZE);
      auto got = static_cast<std::size_t>(f.gcount());
      std::vector<std::byte> corrupt_fill(AICH_BLOCK_SIZE, std::byte(0xFF));
      bool is_corrupt = (got == AICH_BLOCK_SIZE) && std::equal(buf.begin(), buf.end(), corrupt_fill.begin());
      EXPECT_FALSE(is_corrupt) << "peer A persisted corrupt 0xFF block 5 before AICH verify (C2 broken)";
    }

    // Phase 2: peer B (clean) —— 从盘上 PartFile 恢复, 补齐块5 及其余, 完成文件。
    auto dlB = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerB.port()}}).build();
    auto rB = co_await dlB.run(15s, 3);
    EXPECT_TRUE(rB.has_value()); if(!rB) co_return;

    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());

    // C2 (after completion): 块5 区间最终等于正确文件数据 -> 坏数据从未存活。
    {
      std::ifstream f(path, std::ios::binary);
      EXPECT_TRUE(f.is_open());
      if(!f.is_open()) co_return;
      std::vector<std::byte> buf(AICH_BLOCK_SIZE);
      f.seekg(static_cast<std::streamoff>(corrupt_off));
      f.read(reinterpret_cast<char*>(buf.data()), AICH_BLOCK_SIZE);
      EXPECT_EQ(static_cast<std::size_t>(f.gcount()), AICH_BLOCK_SIZE);
      if(static_cast<std::size_t>(f.gcount()) != AICH_BLOCK_SIZE) co_return;
      auto expect = std::span<const std::byte>(full).subspan(corrupt_off, AICH_BLOCK_SIZE);
      EXPECT_TRUE(std::equal(buf.begin(), buf.end(), expect.begin()))
        << "final block 5 bytes do not match the correct file data";
    }
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// M4c 两级 per-part AICH 单源下载: client 可信根 = aich_hash_bytes(full), peer 回匹配
// master + 正确 V2 恢复数据 → master 协商通过 → AICH 启用 → 逐块 verify 通过 → 完成。
TEST(Download, BlockLevelAICHSingleSource){
  // AICH-enabled block-level download, single clean source -> file completes and verifies.
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_ok"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  AICHHash root = aich_hash_bytes(full);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_aich_peer(std::move(s), mf, false); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// M4c master-hash 协商降级: client 可信根为错误 root(bad_root), peer 回正确 master(good_root)
// → 不匹配 → 降级为无 AICH 下载 → peer 供正确数据 → 完成。成功即证明降级生效: 若未降级
// (AICH 仍以 bad_root 启用), verify_block 对每块 rebuild!=bad_root 失败 → block_corrupt → 失败。
// (verify_block 真校验本身由 AICHCorruptionRecovers 覆盖: 匹配 master + 坏数据 → 失败。)
TEST(Download, AICHMasterMismatchDegrades){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_badroot"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  AICHHash good_root = aich_hash_bytes(full);
  auto bad_bytes = good_root.bytes(); bad_bytes[0] = bad_bytes[0] ^ std::byte(0x01);
  AICHHash bad_root = AICHHash::from_bytes(bad_bytes);
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_aich_peer(std::move(s), mf, false); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::optional<AICHHash>(bad_root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value());   // master 不匹配 → 降级 → 无 AICH 下载 → 成功
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 审计 C8 TDD: pull_blocks_phase 的 AICH 分支曾对批次里每个块各自调用一次 request_aich_proof——
// 一个满 part 最多 53 块, 同一 part 的 proof 因此被重复拉取多达 53 次(纯浪费的往返; AICH proof
// 按定义是 part 级的, 同 part 内任意块的 proof 完全相同, eMule 语义是一 part 只拉一次)。本测试
// 统计 mock peer 按 part_index 收到的 AICHREQUEST 次数, 断言每个 part 恰好 1 次(首块拉取并缓存,
// 同 part 后续块复用缓存), 而不是块数次。单源、单 worker、无 QUEUERANKING 中断 —— pull_blocks_phase
// 整个下载只被调用一次, 缓存的调用作用域生命周期覆盖全部 106 块(53×2 part)。
TEST(Download, AICHProofCachedOncePerPart){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_cache"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path);
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  AICHHash root = aich_hash_bytes(full);
  std::array<int,2> aich_request_counts{0, 0};
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_aich_peer(std::move(s), mf, false, 0, &aich_request_counts); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}}).build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  // part0/part1 各 53 块(ceil(PART_SIZE/AICH_BLOCK_SIZE)); 修复前 = 53(逐块拉取), 修复后 = 1。
  EXPECT_EQ(aich_request_counts[0], 1) << "part 0 AICH proof requested " << aich_request_counts[0]
      << " times -- expected exactly 1 (per-part cache, not per-block)";
  EXPECT_EQ(aich_request_counts[1], 1) << "part 1 AICH proof requested " << aich_request_counts[1]
      << " times -- expected exactly 1 (per-part cache, not per-block)";
  std::filesystem::remove_all(dir);
}

// === P4c-3 raccoon 多源并发 e2e (S4) ===
// serve_subset_peer: 报告 have_parts 位图 (FILESTATUS 只标己有 part), 服务任意请求块
// (worker 经 next_block_for_parts 只请求对端有该 part 的块, 故仅会请求己有 part 的块)。
// 复用 serve_full_peer(full,...) 的握手/分派序列, 仅 FILESTATUS 位图按 have_parts 编码。
// sx2_counter(F5): 非空时统计该对端收到的 REQUESTSOURCES2 次数, 供"源交换节流是否过严"的用例
// 断言到底有多少个对端真的被问过。默认 nullptr, 既有调用方行为不变。
static asio::awaitable<void> serve_subset_peer(tcp::socket s, const std::vector<std::byte>& full,
                                               const FileHash& fhash, const std::vector<PartHash>& parts,
                                               const std::vector<bool>& have_parts,
                                               bool send_hello_first = false,
                                               std::atomic<int>* sx2_counter = nullptr,
                                               // 每个 REQUESTPARTS 批次前的人为延迟。用于把"两个源
                                               // 谁先把自己那部分供完"这件事变成确定的(慢的那个还在
                                               // 供块时, 快的那个已经无块可分配)。默认 0 = 既有行为。
                                               std::chrono::milliseconds per_batch_delay = {}){
  using namespace ed2k::peer;
  HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
  if(send_hello_first) h.client_id = 0x100;   // 理由见 serve_full_peer 同名注释
  if(send_hello_first){
    co_await send_pkt(s, op::HELLO, encode_hello_packet(h));
    (void)co_await read_frame(s);
  } else {
    (void)co_await read_frame(s);
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
  }
  co_await exchange_mule_mock(s, send_hello_first);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash);
    w.u16(static_cast<std::uint16_t>(parts.size()));
    std::size_t nbytes = (parts.size() + 7) / 8;
    for(std::size_t i=0;i<nbytes;++i){
      std::uint8_t b=0;
      for(std::size_t bit=0; bit<8 && i*8+bit < have_parts.size(); ++bit)
        if(have_parts[i*8+bit]) b |= static_cast<std::uint8_t>(1u << bit);
      w.u8(b);
    }
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(fhash); w.u16(static_cast<std::uint16_t>(parts.size()));
    for(const auto& p : parts) w.hash16(p);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash, {}, sx2_counter);  // SX2 (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自回 SENDINGPART
    // (worker 经 next_blocks_for_parts 只请求对端有该 part 的块, 故仅会请求己有 part 的块)。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    if(per_batch_delay > std::chrono::milliseconds::zero()){
      asio::steady_timer slow(s.get_executor());
      slow.expires_after(per_batch_delay);
      co_await slow.async_wait(asio::use_awaitable);
    }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}

// raccoon 多源带宽聚合: 两个满文件源并发, 块来自 ≥2 源 (无块丢失/重复)。
// 单源也能完成, 故此测试主要验证 2 worker 并发共享 alloc 的正确性 (竞态安全网)。
TEST(Download, MultiSourceBothFull){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_full"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}, SourceEndpoint{0x0100007Fu, peerB.port()}})
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// raccoon 多源 per-part 聚合: A 持 part0, B 持 part1 (互补 per-part 子集)。双源并发完成
// 整文件 → 证 per-part 块模型下多源聚合语义正确。单源 (A 或 B) 各缺一半 part →
// next_block_for_parts 源耗尽退出 + active_workers<=1 → io_error, 必然失败; 双源成功即证聚合。
TEST(Download, MultiSourceAggregates){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_agg"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });   // B: part1
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}, SourceEndpoint{0x0100007Fu, peerB.port()}})
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 诊断埋点的端到端验证: 两个互补 part 的 mock 源跑完一次真实下载, 把引擎产生的**全部**诊断
// 事件收下来, 断言它覆盖了排查"下不动"所必需的那几类信息, 并把整份日志打到 stdout 作为样例。
//
// 为什么断言的是"类别 + 关键子串"而不是逐行精确匹配: 埋点文本是给人读的, 未来必然会被改措辞;
// 把测试钉死在字面量上只会让每次改一行注释就红一片。这里守住的是**不变量** —— 这几件事必须
// 可观测: 下载起止、setup 竞速的胜出者、每个 peer worker 的起止、上传槽的应答类型、块会话的
// 结果、part 级 MD4 判决。任何一项将来被误删, 这个测试就会失败。
TEST(Download, DiagnosticsCoverTheWholeDownloadPath){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_diag_e2e"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });

  struct Event { ed2k::DiagLevel level; std::string category, message; };
  std::vector<Event> events;
  // debug 级: 这正是排查"下不动"时该用的级别(trace 是每块一行, 一次真实下载几千行)。
  ed2k::DiagSink sink([&](ed2k::DiagLevel l, std::string_view c, std::string m){
                        events.push_back(Event{l, std::string(c), std::move(m)});
                      }, ed2k::DiagLevel::debug);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}, SourceEndpoint{0x0100007Fu, peerB.port()}})
                .diag(sink)
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });

  const auto has = [&](std::string_view category, std::string_view needle){
    return std::any_of(events.begin(), events.end(), [&](const Event& e){
      return e.category == category && e.message.find(needle) != std::string::npos;
    });
  };

  // 整份日志作为样例输出(gtest 默认捕获 stdout 到测试输出, 用 --gtest_filter 单跑即可看到)。
  std::printf("--- %zu diagnostic events ---\n", events.size());
  for(const auto& e : events)
    std::printf("%-5s [%s] %s\n", ed2k::to_string(e.level), e.category.c_str(), e.message.c_str());

  EXPECT_FALSE(events.empty());
  // 编排层: 开局 / setup 竞速 / 收尾。
  EXPECT_TRUE(has("download", "download start"));
  EXPECT_TRUE(has("download", "setup race begin"));
  EXPECT_TRUE(has("download", "setup race won by"));
  EXPECT_TRUE(has("download", "download complete"));
  // peer 生命周期: 两个源各自的 worker 起止都必须可见。
  EXPECT_TRUE(has("peer", "worker start"));
  EXPECT_TRUE(has("peer", "worker exit"));
  EXPECT_TRUE(has("peer", "setup"));
  // 上传槽的应答类型 —— "多连接 0 速度" 的定性靠这一行。
  EXPECT_TRUE(has("peer", "start_upload ->"));
  // 块会话结果 + part 级 MD4 判决。
  EXPECT_TRUE(has("download", "block session done"));
  EXPECT_TRUE(has("download", "MD4 verified"));
  // debug 级下不该出现 trace 级的逐块噪声。
  EXPECT_FALSE(has("download", "REQUESTPARTS ["));
  EXPECT_TRUE(std::none_of(events.begin(), events.end(),
                           [](const Event& e){ return e.level == ed2k::DiagLevel::trace; }));

  std::filesystem::remove_all(dir);
}

// 同一条下载路径, 未配置 diag 时不得有任何事件产生, 也不得影响下载结果 —— 零开销契约在
// 集成层面的对照组(单元层面的验证见 tests/diag_test.cpp)。
TEST(Download, DiagnosticsAreSilentAndHarmlessWhenUnset){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_diag_off"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x33, 0x44);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 刻意**不**调用 .diag(...): Builder 里 DiagSink 是默认构造的关闭态。
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    // PartFile 必须在 remove_all 之前析构(它持有输出文件的句柄), 故限定在本作用域内。
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 反证: 单源 (A, 仅 part0) 无法完成 → io_error。补强 MultiSourceAggregates 的聚合断言
// (单源必然失败, 双源才成功)。
TEST(Download, MultiSourceSingleSubsetFails){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_subset_fail"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}}).build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_FALSE(r.has_value());   // 单源仅 part0 → part1 永远缺 → 源耗尽 → io_error
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// audit C5 mock: 恶意源——FILESTATUS/HASHSETANSWER 前导 file_hash 字段如实回显请求的 fhash(能过
// decode_hashset_answer 现有的 wire 级校验), 但 HASHSETANSWER 里的两个 part hash 是攻击者随意
// 伪造的值。fetch_hashset() 只走到 HASHSETANSWER 就返回(不会再发 REQUESTFILENAME/STARTUPLOADREQ),
// 故这里发完 HASHSETANSWER 后 keep_alive 等客户端因 hash_mismatch 主动断开即可, 无需服务后续帧。
static asio::awaitable<void> serve_fake_hashset_peer(tcp::socket s, const FileHash& fhash,
                                                     const PartHash& fake_h0, const PartHash& fake_h1) {
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);  // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(fhash); w.u16(2); w.hash16(fake_h0); w.hash16(fake_h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  co_await keep_alive(s); co_return;
}
// audit C5 (多源场景): 首个源(A)提供伪造的 hashset(fhash 如实回显, part hash 伪造), 第二个源(B)
// 提供真实 hashset + 完整数据。fetch_hashset() 的 setup 阶段应在 A 处因 hash_mismatch 被拒绝
// (is_transient 判定其为 terminal, 不重连 A)、顺次尝试 B——B 合法, 下载改用 B 的 hashset 完成,
// 证明"拒绝该源"不等于"拒绝整个下载"(还有其它源时应继续尝试), 且最终落盘内容必须是真实内容
// (用真实 h0/h1 重新构造 PartFile 独立校验 complete())。
TEST(Download, MultiSourceFakeHashsetSourceSkippedFallsBackToLegit){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_hashset_fake"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  auto fake_h0 = *PartHash::from_hex("11111111111111111111111111111111");
  auto fake_h1 = *PartHash::from_hex("22222222222222222222222222222222");
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());   // A: 伪造 hashset
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_fake_hashset_peer(std::move(s), mf.fhash, fake_h0, fake_h1); co_return; });
  ed2k::test::MockPeer peerB(rt.context());   // B: 真实 hashset + 完整数据
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}, SourceEndpoint{0x0100007Fu, peerB.port()}})
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// === Task 6: 源重试/重连 + 编排周期重问 (P0) ===
// 单 block/单 part 极简文件(与 Task 5 的 kQueueTestFileSize 同款), 跳过 hashset。
static constexpr std::uint64_t kReconnectTestFileSize = 1000;

// mock peer: fetch_hashset 阶段(HELLO..FILESTATUS)如实应答成功, 随后不响应任何后续帧就直接
// 断开(协程返回, socket 析构关闭)——模拟 run_source_session(start_upload_phase)阶段的瞬时
// 连接丢失(对客户端而言是 connection_closed/timed_out, 均属 is_transient)。
static asio::awaitable<void> serve_drop_after_filestatus(tcp::socket s, const FileHash& fhash){
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  co_return;                                              // 故意不再响应, 直接断开
}
// mock peer: 正常完整握手 + 供整个文件(与 Task 5 WaitsInUploadQueueThenAcceptsAndDownloads 同款
// 单 part 小文件手写服务端, 跳过 hashset)。
static asio::awaitable<void> serve_small_file_full(tcp::socket s, const FileHash& fhash,
                                                    const std::vector<std::byte>& data){
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                          // STARTUPLOADREQ
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自回 SENDINGPART。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = rs[i], len = re[i] - rs[i];
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(data).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// transient 断开一次后重连恢复: 唯一源的第一次连接在 fetch_hashset 阶段正常应答, 但之后
// (run_source_session 阶段)不告而断; 若 peer_worker 没有重连逻辑, 整个源在此彻底放弃,
// dl.run() 必然失败; 若有(本任务实现), 应对同一源发起全新 TCP 连接重试, 第二次连接完整
// 供文件, 下载最终成功。
//
// 关键实现细节: ed2k::test::MockPeer::serve() 每次调用各自独立 co_await acceptor_.async_accept(),
// 若提前注册两个 handler 再等连接到达, asio 不保证"先注册的 handler 拿到先到达的连接"(实测确实
// 会反过来, 见 RED 阶段记录于 task-6-report.md)——与 session_test.cpp PauseResumeCancelLifecycle
// 里 "MockPeer/MockServer 的 serve() 只 accept 一次" 那条注释描述的是同一类限制。本测试改用该
// 测试同款手写单一 acceptor + accept 循环: 循环体在拿到一个连接后才决定"这是第几次连接"再派发
// 对应行为, 从而按连接到达的真实顺序(而非注册顺序)确定性地区分"第一次(丢弃)"与"第二次
// (完整服务, 即重连)"。
TEST(Download, TransientDropThenReconnectCompletes){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_reconnect"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kReconnectTestFileSize, std::byte(0x5B));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());

  IoRuntime rt;
  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = acceptor.local_endpoint().port();
  int connection_count = 0;
  bool second_connection_served = false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      ++connection_count;
      const bool is_first = (connection_count == 1);
      if(!is_first) second_connection_served = true;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), is_first, &fhash, &data]() mutable -> asio::awaitable<void>{
          try {
            if(is_first) co_await serve_drop_after_filestatus(std::move(sock), fhash);
            else co_await serve_small_file_full(std::move(sock), fhash, data);
          } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kReconnectTestFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer_port}}).build();
    // source_reask_interval 对本测试无意义(未注入 .server(), 监督不会启动); 用一个较短的
    // source_reconnect_backoff 让重连退避不拖慢测试。
    // 第 5 参 peer_reask_interval 同样必须传短值(与 SupervisorSpawnedSourceReconnectsAfterTransientDrop
    // 同款理由): 生产默认 peer::kReaskInterval = 600s, 那是 eMule MIN_REQUESTTIME(590s)的防封禁
    // 节律——两次文件请求间隔短于它会被对端 CheckForAggressive 累计计分直至 Ban, 所以生产值不能
    // 调小。而 peer_worker 对"已经发出过文件请求之后"的失败(本测试制造的正是 connection_closed)
    // 取 max(reconnect_backoff, peer_reask_interval) 作退避, 不传这一参就要真等满一整个生产周期:
    // 本用例因此曾独自耗时 600s, 占整套 666 条测试总时长的八成。本测试只验证"transient 断线后
    // 能对同一源重连并续完下载"这一条逻辑, 与防封禁节律无关, 传短值不削弱任何断言。
    auto r = co_await dl.run(5s, 3, kSourceReaskInterval, 50ms, 50ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, kReconnectTestFileSize, fhash, {});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  EXPECT_EQ(connection_count, 2)
      << "expected exactly one drop + one reconnect (not zero, not more)";
  EXPECT_TRUE(second_connection_served)
      << "peer_worker must reconnect to the same source after a transient drop, not give up permanently";
  std::filesystem::remove_all(dir);
}

// 周期重问返回新源→加入并联合完成下载。初始只给 A(仅 part0, 与 MultiSourceSingleSubsetFails
// 完全同一 fixture——那条测试证明"仅 A 必然 io_error"), 但本测试额外注入一个真实
// server::ServerConnection + MockServer: 监督的首次周期重问(source_reask_interval 覆盖为
// 很短)会调用 get_sources, mock 服务器返回 B(仅 part1)的端点。若监督正确合并新源并为其
// 启动新 worker, B 加入后与 A 互补完成整文件, dl.run() 成功——与 MultiSourceSingleSubsetFails
// 的失败结果形成直接对照, 证明"周期重问确实让此前会失败的下载改为成功"。
TEST(Download, PeriodicRequeryAddsNewSourceAndCompletes){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_requery_add"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only
  ed2k::test::MockPeer peerB(rt.context());
  bool peer_b_connected = false;
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });   // B: part1 only

  // mock 搜索服务器: 登录后对每一次 GETSOURCES 都回一个仅含 B 的 FOUNDSOURCES(循环应答, 因为
  // supervisor 存活期间会反复重问; 已知源 B 在第二次起会被 known_sources 去重, 不会重复 spawn)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;           // 连接已断(下载已结束)
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_requery_add_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, 无 B
                .server(sc)
                .build();
    // source_reask_interval 覆盖为 50ms(生产默认 3 分钟), 使监督的首次周期重问尽快发生;
    // source_reconnect_backoff 本测试用不到, 用默认值。
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(peer_b_connected)
      << "source_reask_supervisor must dial the newly-merged source returned by a later get_sources";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
  std::filesystem::remove_all(dir);
}

// F4: 排队保活必须脱离 TCP 连接。
// 症状(修复前): UDP REASKFILEPING 只在 queue_wait_phase 内部、且只在该 worker 还抱着 TCP 连接时
// 才发。eMule/aMule 对排队中的下载方约 40s 空闲就主动断开 TCP, 我们于是立刻以 upload_queued 退出
// 排队循环、转入 max(reconnect_backoff, peer_reask_interval)=600s 的退避 —— 这 600 秒里一个 reask
// 都不发, 排队位置自生自灭("掉槽就归零")。
// 正确形状: 收到 OP_QUEUERANKING 后大方放掉 TCP, 排队位改由一条与连接无关的常驻 UDP 循环维持
// —— 也就是 eMule 对排队中下载方所做的 OP_REASKFILEPING 保活, 周期取 peer_reask_interval
// (生产默认 600s, 必须 >= eMule/aMule 的 MIN_REQUESTTIME 590s), 既续得住排队位又不会被对端
// 按 aggressive 请求封禁。
// 用例: 对端每次连接都在 QUEUERANKING 之后立刻关闭 TCP(精确复刻 eMule 的行为), 并通告一个由
// MockUdpServer 监听的 reask 端口。断言在整个下载存活期间该端口持续收到 REASKFILEPING, 且相邻
// 两次的间隔 >= peer_reask_interval(防封禁节律未被击穿)。修复前该端口一个包都收不到。
TEST(Download, QueueKeepAliveReasksSurviveTheTcpConnectionBeingDropped){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_queue_keepalive"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x71, 0x72);
  IoRuntime rt;

  constexpr auto kReask = 400ms;   // 生产是 600s(>= eMule MIN_REQUESTTIME 590s), 测试缩短
  // 到达时刻的容差, 理由与取值同 AllFileRequestEmissionPointsShareOnePerPeerSchedule 里的
  // kArrivalSlack(见那里的长注释): 断言点在 mock 侧(报文到达)而闸门在引擎侧(发出前一刻消费配额),
  // 两次测量各自的调度偏移不同, 相邻两点的差因此可能比引擎侧真实间隔略小。ctest -j4 满载时实测
  // 出现过 399.9931ms vs 400ms(差 6.9us)的失败, 而单独重跑 6 次全过 —— 是观测抖动, 不是节律被击穿。
  // 50ms 远大于回环抖动, 又远小于本用例要防的那类缺陷(修复前 TCP 断开会让保活整整静默一个退避周期,
  // 量级是百毫秒到秒), 不会掩盖真正的越界。
  constexpr auto kArrivalSlack = 50ms;
  // 对端在 QUEUERANKING 之后再保持一小段才断(生产里 eMule 对排队中的下载方约 40s 空闲才断)。
  // 原先这里是收到 QUEUERANKING 就**立刻** close, 于是 worker 的重连退避(max(50ms, kReask))与
  // 常驻 reask 周期起点完全同相, worker 每次都恰好在到期的那一瞬醒来。三个文件请求发出点共用
  // 一份相位记账之后(反封禁修复), 这意味着每一轮配额都被 TCP 重连吃掉、常驻 UDP 一发也轮不上
  // —— 断言的 ping 数于是掉到 1。那是**测试夹具**的退化(零 linger)造成的相位巧合, 不是保活
  // 回归: 生产里对端要过几十秒才断, 两条路径天然错相、交替使用配额。加一段 linger 把夹具改回
  // 生产的形状; 合并时间线上"任意两次文件请求间隔 >= kReask"的完整断言见
  // FileRequestsToOnePeerNeverBreachTheAntiBanInterval。
  // 取 150ms 而非 kReask 的小整数分之一附近: 2 核 CI runner(linux-release, 30206341701)上
  // 调度延迟会把过小的错相重新漂回同相, 常驻腿整窗只抢到一次配额, ping 恰好停在 1。
  const auto kLingerBeforeDrop = 150ms;
  std::atomic<int> pings{0};
  std::vector<std::chrono::steady_clock::time_point> ping_times;
  ed2k::test::MockUdpServer udp_srv(rt.context());
  udp_srv.serve([&](asio::ip::udp::socket& s, const ed2k::net::Packet& request,
                    const asio::ip::udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != op::REASKFILEPING) co_return;
    ++pings;
    ping_times.push_back(std::chrono::steady_clock::now());
    // REASKACK 走 OP_EMULEPROT; 2 字节裸排名 = decode_reask_ack 的 v<=3 分支。协议标记写错会被
    // reask_source 静默忽略并一直等到 kReaskCallTimeout, 保活节律就观察不到了。
    codec::ByteWriter w; w.u16(5);
    co_await ed2k::test::send_packet_to(s, from, op::REASKACK, w.take(), proto::eMule);
    co_return;
  });

  // 每次连接都: 握手 -> hashset -> 对 STARTUPLOADREQ 答 QUEUERANKING -> **立刻关闭 TCP**。
  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = acceptor.local_endpoint().port();
  const std::uint16_t udp_port = udp_srv.port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf, udp_port, linger_for = kLingerBeforeDrop]() mutable -> asio::awaitable<void>{
          (void)co_await read_frame(sock);                       // HELLO
          { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
            co_await send_pkt(sock, op::HELLOANSWER, encode_hello(h)); }
          co_await exchange_mule_mock(sock, false, udp_port);     // 通告 reask 端口
          (void)co_await read_frame(sock);                       // SETREQFILEID
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
            co_await send_pkt(sock, op::FILESTATUS, w.take()); }
          (void)co_await read_frame(sock);                       // HASHSETREQUEST
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
            co_await send_pkt(sock, op::HASHSETANSWER, w.take()); }
          (void)co_await read_frame_answering_sx2(sock, mf.fhash);
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
            co_await send_pkt(sock, op::REQFILENAMEANSWER, w.take()); }
          (void)co_await read_frame(sock);                       // STARTUPLOADREQ
          co_await send_pkt(sock, op::QUEUERANKING, encode_queue_ranking(5), proto::eMule);
          asio::steady_timer linger(sock.get_executor());
          linger.expires_after(linger_for);                      // 见 kLingerBeforeDrop 注释
          co_await linger.async_wait(asio::use_awaitable);
          sock.close();                                          // eMule 行为: 排队方不保连接
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  // 只回空 FOUNDSOURCES 的服务器: 让 source_reask_supervisor 跑起来, 使这个"永远排队"的下载像
  // 生产环境那样持续存活(死源冷却到期后复活该源), 而不是在 worker 用尽重连预算后立刻收摊。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      // 覆盖多个 kReask 周期后收工。窗口按 10 个周期取(原 2500ms ≈ 6 个): 慢速 2 核 CI runner
      // 上 setup/排队各阶段的调度延迟会吃掉前面一两个周期, 且每轮配额还可能被 TCP 重连抢走一半,
      // 6 个周期的窗口在 linux-release runner 上实测只凑出 1 个 ping(run 30206341701)。
      bail.expires_after(4000ms);
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer_port}})
                .server(sc)
                .stop_flag(stop)
                .build();
    // 第 5 参 peer_reask_interval = 保活周期(也是重连退避下限); 第 6 参 dead_source_cooldown 取短
    // 值, 让该源在监督的下一轮就复活。下载注定不会完成(对端永远只排队), 结局是 cancelled ——
    // 本用例断言的是保活行为, 不是完成。
    auto r = co_await dl.run(20s, 3, 300ms, 50ms, kReask, 50ms);
    EXPECT_FALSE(r.has_value());
    co_return;
  });
  EXPECT_GE(pings.load(), 2)
      << "queue keep-alive must be driven by a connection-independent resident timer; "
         "before this fix the peer dropping TCP silenced reasks for a whole backoff period";
  for(std::size_t i = 1; i < ping_times.size(); ++i){
    const auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(
        ping_times[i] - ping_times[i-1]);
    EXPECT_GE(gap + kArrivalSlack, kReask)
        << "consecutive reasks to the same peer are only " << gap.count() << "ms apart; they must "
           "stay at or above the anti-ban interval (eMule MIN_REQUESTTIME); both the TCP-side and "
           "the resident path share one schedule";
  }
  std::filesystem::remove_all(dir);
}

// 反封禁(critical): **所有**文件请求发出点必须共用同一份 per-peer 相位记账。
// eMule/aMule 的 CheckForAggressiveRequests(AddRequestCount)对同一对端两次文件请求间隔 <
// MIN_REQUESTTIME(590s)累计计分, 累计到阈值就静默 Ban 2 小时; 而"文件请求"同时包含 TCP
// OP_STARTUPLOADREQ 与 UDP OP_REASKFILEPING 两种报文。
// 症状(修复前): 只有两个 UDP 发出点(queue_wait_phase / queued_reask_supervisor)共用一份
// next_reask; 第三个发出点 start_upload_phase 既不查这道闸也不推进相位, 而 peer_worker 的退避
// max(reconnect_backoff, peer_reask_interval) 是从"上一次连接结束"起算, 与 reask 相位无关。
// 两套时钟必然错位, 且偏差不会自愈(note_queued_source 对已存在条目直接 return)。
// 上面的 QueueKeepAliveReasksSurviveTheTcpConnectionBeingDropped 抓不到这条, 原因有二:
//   (a) 它只采样 UDP ping 的到达时刻, 从不记录 STARTUPLOADREQ 何时到达;
//   (b) 它的对端收到 QUEUERANKING 后**立刻**断开, 于是退避与 reask 周期恰好同相。
// 本用例针对性地补上这两点: 合并记录两种请求的到达时刻, 并让对端等一小段再断(生产里 eMule
// 对排队中的下载方约 40s 才断), 把 TCP 侧退避相位与 UDP 侧 reask 相位错开。
TEST(Download, FileRequestsToOnePeerNeverBreachTheAntiBanInterval){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_antiban_phase";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x73, 0x74);
  IoRuntime rt;

  constexpr auto kReask = 400ms;      // 生产是 600s(>= eMule MIN_REQUESTTIME 590s), 测试缩短
  // 对端在 QUEUERANKING 之后再保持一小段才断 -> 相位错开(刻意不用 constexpr: 它要被两层嵌套
  // lambda 的 init-capture 取值, MSVC 对 constexpr 局部量的隐式捕获在这种嵌套下会报错)。
  const auto kLinger = 120ms;
  // 到达时刻的容差: 断言点在 mock 侧(报文到达), 而闸门在引擎侧(发出前一刻消费配额), 中间隔着
  // 本地回环的往返(TCP 侧还多一个可选的 REQUESTFILENAME 往返)。两次测量各自的偏移量不同, 合并
  // 时间线上相邻两点的差因此可能比引擎侧真实的间隔略小几毫秒。50ms 远大于回环抖动, 又远小于
  // 修复前 100~300ms 量级的越界, 不会掩盖真正的缺陷。
  constexpr auto kArrivalSlack = 50ms;

  // 合并时间线: 记录**两种**文件请求的到达时刻。tcp=true 表示 STARTUPLOADREQ。
  std::vector<std::pair<std::chrono::steady_clock::time_point,bool>> requests;

  ed2k::test::MockUdpServer udp_srv(rt.context());
  udp_srv.serve([&](asio::ip::udp::socket& s, const ed2k::net::Packet& request,
                    const asio::ip::udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != op::REASKFILEPING) co_return;
    requests.emplace_back(std::chrono::steady_clock::now(), false);
    codec::ByteWriter w; w.u16(5);   // REASKACK: 2 字节裸排名(decode_reask_ack 的 v<=3 分支)
    co_await ed2k::test::send_packet_to(s, from, op::REASKACK, w.take(), proto::eMule);
    co_return;
  });

  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = acceptor.local_endpoint().port();
  const std::uint16_t udp_port = udp_srv.port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf, &requests, udp_port, linger_for = kLinger]() mutable -> asio::awaitable<void>{
          (void)co_await read_frame(sock);                       // HELLO
          { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
            co_await send_pkt(sock, op::HELLOANSWER, encode_hello(h)); }
          co_await exchange_mule_mock(sock, false, udp_port);     // 通告 reask 端口
          (void)co_await read_frame(sock);                       // SETREQFILEID
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
            co_await send_pkt(sock, op::FILESTATUS, w.take()); }
          (void)co_await read_frame(sock);                       // HASHSETREQUEST
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
            co_await send_pkt(sock, op::HASHSETANSWER, w.take()); }
          (void)co_await read_frame_answering_sx2(sock, mf.fhash);
          { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
            co_await send_pkt(sock, op::REQFILENAMEANSWER, w.take()); }
          auto req = co_await read_frame(sock);                  // STARTUPLOADREQ
          if(req.empty()) co_return;
          requests.emplace_back(std::chrono::steady_clock::now(), true);
          co_await send_pkt(sock, op::QUEUERANKING, encode_queue_ranking(5), proto::eMule);
          // eMule 不会在收到 QUEUERANKING 的同一瞬间断开(实测约 40s 空闲才断)。这里保留一小段
          // linger, 好让 worker 的重连退避相位与常驻 reask 相位错开 —— 那正是生产的失败推演。
          asio::steady_timer linger(sock.get_executor());
          linger.expires_after(linger_for);
          co_await linger.async_wait(asio::use_awaitable);
          sock.close();
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  // 只回空 FOUNDSOURCES 的服务器: 让 source_reask_supervisor 跑起来, 使这个"永远排队"的下载像
  // 生产那样持续存活(死源冷却到期后复活该源, 即那条 retry_pool 复活路径)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(2600ms);   // 覆盖 ~6 个 kReask 周期后收工
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer_port}})
                .server(sc)
                .stop_flag(stop)
                .build();
    // 第 3 参 source_reask_interval 取短值, 让死源表到期复活(冷却 0)也真的跑起来 —— 那是
    // 第三条会重发 STARTUPLOADREQ 的路径, 同样必须受相位闸约束。
    auto r = co_await dl.run(20s, 3, 300ms, 50ms, kReask, 50ms);
    EXPECT_FALSE(r.has_value());   // 对端永远只排队, 结局是 cancelled; 本用例断言的是节律
    co_return;
  });

  // 前提: 两种请求都真的发生过, 否则这个用例什么也没在测。
  const std::size_t tcp_count = static_cast<std::size_t>(
      std::count_if(requests.begin(), requests.end(), [](const auto& e){ return e.second; }));
  EXPECT_GE(tcp_count, 2u) << "test setup requires the worker to re-send STARTUPLOADREQ at least once";
  EXPECT_GE(requests.size() - tcp_count, 1u) << "test setup requires at least one UDP REASKFILEPING";

  // 核心断言: 合并后的时间线上, 任意相邻两次文件请求的间隔都不得低于 peer_reask_interval。
  std::sort(requests.begin(), requests.end(),
            [](const auto& a, const auto& b){ return a.first < b.first; });
  for(std::size_t i = 1; i < requests.size(); ++i){
    const auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(
        requests[i].first - requests[i-1].first);
    EXPECT_GE(gap + kArrivalSlack, kReask)
        << "file requests #" << (i-1) << "(" << (requests[i-1].second ? "STARTUPLOADREQ" : "REASKFILEPING")
        << ") and #" << i << "(" << (requests[i].second ? "STARTUPLOADREQ" : "REASKFILEPING")
        << ") are only " << gap.count() << "ms apart; eMule counts BOTH as file requests and bans "
           "on three breaches of MIN_REQUESTTIME - every emission point must share one per-peer schedule";
  }
  std::filesystem::remove_all(dir);
}

// 排队但永不放行的 mock 对端: 握手/hashset 正常, 对 STARTUPLOADREQ 只回 QUEUERANKING, 之后
// 保持 TCP 静默且不断开(worker 因此长期停在 queue_wait_phase)。
// udp_port_answer = 它在 mule 扩展握手里通告的 reask 端口(0 = 不通告, 迫使纯 TCP 被动等待)。
// send_hello_first 供 LowID 回调场景(对端主动连我方 InboundListener, 由它先发 HELLO)。
static asio::awaitable<void> serve_queued_peer(tcp::socket s, const MockFile& mf,
                                               std::uint16_t udp_port_answer,
                                               bool send_hello_first = false){
  using namespace ed2k::peer;
  HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
  if(send_hello_first) h.client_id = 0x100;   // 理由见 serve_full_peer 同名注释
  if(send_hello_first){
    co_await send_pkt(s, op::HELLO, encode_hello_packet(h));
    (void)co_await read_frame(s);                        // HELLOANSWER
  } else {
    (void)co_await read_frame(s);                        // HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
  }
  co_await exchange_mule_mock(s, send_hello_first, udp_port_answer);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);   // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, mf.fhash);  // SX2(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                          // STARTUPLOADREQ
  co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(7), proto::eMule);
  co_await keep_alive(s);                                // 之后永远沉默, 但连接保持
  co_return;
}

// F6: LowID 回调等待期间**不占**并发名额。
// 症状(修复前): peer_worker 在 setup_source_phase 之前就取名额, 于是名额覆盖了 LowID 分支的
// callback_request + accept_peer 全程, 而 accept_peer 的超时是裸 peer_op_timeout(生产 30s,
// GDownload 桌面端配到 300s)。我方在 NAT 后时那个回调根本不会到达 —— max_peer_connections 个
// LowID worker 就能把整个并发预算顶满一整个超时, 退避结束的 HighID 源、监督新补进来的源全部卡
// 在 acquire_peer_connection 的轮询里, 表象正是"已知源几十个、活跃连接接近 0、速度 0"。
// 正确形状: 并发额度只该覆盖"正在连接 / 正在传输"这两种真正占着一条 TCP 连接的状态; 等 LowID
// 回调(eMule 的 DS_WAITCALLBACK)手上一条连接都没有, 纯粹是等待, 不该占额度。
// 用例(上限 1, 三个源, 时序刻意排成"LowID 先抢到唯一名额"):
//   D  HighID 捐赠源, 供完 hashset 后永远排队 —— 进排队时交还名额(F6 既有行为), 让给下一个等待者;
//   L  LowID 源, 服务器收下 CALLBACKREQUEST 但**永不回连**(模拟 NAT 后回调到不了);
//   G  真正能供整个文件的源, 由监督在首个 GETSOURCES 周期(700ms)才补进来, 那时 L 已经占着名额。
// 只有 L 在等回调期间交还名额, G 才拿得到名额、文件才下得完。修复前 L 会占满 peer_op_timeout,
// 用 stop 兜底让失败快速可见而不是干等。
TEST(Download, LowIdCallbackWaitDoesNotHoldTheConnectionBudget){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_lowid_budget";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x51, 0x52);
  IoRuntime rt;
  auto lst = ed2k::peer::InboundListener::create(rt.executor(), 0);   // LowID 回调的回连落点

  ed2k::test::MockPeer donor(rt.context());
  donor.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_queued_peer(std::move(s), mf, /*udp_port_answer=*/0); co_return; });
  ed2k::test::MockPeer good(rt.context());
  good.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), mf); co_return; });

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto [opcode, payload] = co_await read_pkt(s);
      (void)payload;
      if(opcode == 0) co_return;                              // EOF
      if(opcode == server::op::CALLBACKREQUEST) continue;     // 收下但永不回连
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);       // GETSOURCES -> 回 G
      w.u32(0x0100007Fu); w.u16(good.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=lst->local_port();
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      // 回归兜底: 修复前 L 会把唯一的名额占满 peer_op_timeout(本用例 = total_timeout = 15s),
      // 用它快速失败并给出可读的错误, 而不是干等到 run() 的总预算耗尽。修复后整个下载约 2s
      // 即完成, 8s 给到约 4 倍余量, 同时明显小于 15s, 兜底的快速失败语义不变。
      bail.expires_after(8s);
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                // 顺序无关: partition_high_id_first 会把 HighID 的 D 排到前面做 setup 源。
                .sources(std::vector{SourceEndpoint{0x0100007Fu, donor.port()},
                                     SourceEndpoint{0x100u, 0}})          // LowID: id 是服务器编号
                .server(sc)
                .listener(*lst)
                .max_peer_connections(1)
                .stop_flag(stop)
                .build();
    // 第 3 参 source_reask_interval = 700ms: 刻意晚于 acquire_peer_connection 的 200ms 轮询,
    // 保证 L 先拿到那唯一的名额, G 才是"后到的、必须等名额"的那一个 —— 缺陷的形状正是如此。
    // 本用例整体耗时被 total_timeout 支配(约 15s): 文件早在 ~2s 就下完了, 但 L 的 accept_peer
    // 不可取消(只受 timeout 约束), run() 必须等它退出才能收尾。这是既有实现的性质, 不是挂死。
    auto r = co_await dl.run(15s, 3, 700ms, 50ms);
    EXPECT_TRUE(r.has_value())
        << "a LowID source waiting for a server callback must not hold a connection slot: "
        << (r ? "" : r.error().message());
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// P3: OP_CALLBACK_FAIL(0x36) 一到就放弃该 LowID 源, 不再白等满 accept 超时。
// 症状(修复前): callback_request 之后无条件 co_await accept_peer(timeout), 唯一的退出手段是等满
// 超时(setup 路径 kSetupPerSourceTimeout=15s, worker 路径 peer_op_timeout 生产 30s / GDownload
// 侧 300s)。而服务器在那个 LowID 客户端已离线时**立刻**回 0x36(载荷 = 我们请求的 client_id),
// 明确告诉我们别等了 —— 这一帧被解码、被 dispatch, 然后掉在地上没有任何消费者。源表里陈旧
// LowID 源一多(服务器索引里这类源占比很高), worker 轮转就被成倍拖慢。
// 正确形状: 收到 0x36 就按载荷里的 client_id 把该源从"等回调"集合里摘掉, 当场判连接失败,
// 不再把剩下的超时白等完。
//
// 用例: 唯一的源是 LowID, 服务器收下 CALLBACKREQUEST 后立刻回 0x36 + 同一个 client_id, 且永远
// 不安排任何回连。两个互相独立的断言各自固化"提前放弃": (a) 错误码是 connect_failed(放弃腿的
// 结论)而不是 timed_out(accept 等满的结论); (b) 整个 run() 的耗时远小于那一档超时。
//
// 【为什么要自己起一个 receive_events 泵】ServerConnection 是单读者模型(见 session.cpp"方案 C"
// 的长注释): 没有协程在读时, 服务器推来的帧只是躺在 socket 缓冲里。生产上这个泵该由 Session
// 提供, 那是本批次范围外的接线(见返回值 CROSS-FILE), 单测里就地起一个等价物。
TEST(Download, LowIdCallbackFailureAbandonsTheSourceImmediately){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_cbfail";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x71, 0x72);
  IoRuntime rt;
  auto lst = ed2k::peer::InboundListener::create(rt.executor(), 0);
  constexpr std::uint32_t kLowId = 0x100u;
  constexpr std::uint8_t kOpCallbackFail = 0x36;

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto [opcode, payload] = co_await read_pkt(s);
      (void)payload;
      if(opcode == 0) co_return;                       // EOF
      if(opcode == server::op::CALLBACKREQUEST){
        codec::ByteWriter w; w.u32(kLowId);            // "那个客户端联系不上了"
        co_await send_pkt(s, kOpCallbackFail, w.take());
        continue;
      }
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);   // GETSOURCES: 不补任何源
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    // shared_ptr 而非局部量: 下面那个泵协程是 detached 的, 它对连接的引用必须比本协程帧长寿
    // (帧在 run_coro 的完成回调 rt.stop() **之前**就已销毁)。
    auto sc = std::make_shared<server::ServerConnection>(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=lst->local_port();
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc->connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto pumping = std::make_shared<bool>(true);
    asio::co_spawn(rt.executor(), [sc, pumping]() -> asio::awaitable<void>{
      // 100ms 切片: 与 callback_request/get_sources 共用同一把请求门闸(容量 1 的 channel, FIFO),
      // 切片短才不会把它们挡住太久。
      while(*pumping) (void)co_await sc->receive_events(100ms);
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{kLowId, 0}})   // LowID: id 是服务器编号
                .server(*sc)
                .listener(*lst)
                .build();
    const auto t0 = std::chrono::steady_clock::now();
    // total_timeout 12s => setup 单源预算 min(kSetupPerSourceTimeout=15s, 剩余) 即 12s。
    auto r = co_await dl.run(12s, 3, 700ms, 50ms);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    *pumping = false;
    EXPECT_FALSE(r.has_value()) << "唯一的源联系不上, 下载不可能成功";
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::connect_failed))
        << "必须是'服务器说他联系不上'(connect_failed, 瞬时可复活), 而不是 accept 等满的 timed_out";
    EXPECT_LT(elapsed, 4s)
        << "CALLBACK_FAIL 到达即放弃, 不得等满 accept 超时; 实测 "
        << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count() << "ms";
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// F4: 排队保活对 LowID 源结构性不可用, 且绝不能把 UDP 打到无关第三方。
// 症状(修复前): note_queued_source 用的 source_ip = IPv4::from_wire(source.endpoint.id)。对 LowID
// 源这个 id 是**服务器分配的编号**而不是地址(见 server/messages.hpp low_id()), from_wire 出来是
// 一个可路由但毫不相干的公网地址。把它登记进那张整场下载常驻的表之后, queued_reask_supervisor
// 会每 peer_reask_interval 往那儿发一次 OP_REASKFILEPING: 真正的 LowID 对端一个包也收不到, 而
// 我们对一台无辜主机产生持续整场下载的非请求流量。表项还不会被清理(forget_queued_source 只在
// "被接受"或"terminal 放弃"时调用, 这条源走的是 transient/retry_pool 分支)。
//
// 断言口径: 直接观测"包被打到了哪里"在单测里做不到 —— LowID 的 id 高位字节恒为 0, 推导出的地址
// 必然形如 a.b.c.0, 本机绑不到这种地址。改为观测这条错投的**次生伤害**: reask_gate 是全下载共用
// 的单令牌(共享单读者 UdpSocket), 那条注定石沉大海的 reask 会占满它整整 kReaskCallTimeout(3s),
// 把同一下载里**真正有效**的 HighID 保活一并饿死。于是"HighID 对端在窗口内收到几个 ping"就是一个
// 干净的红/绿信号。LowID 的地址取 192.0.2.0(RFC 5737 TEST-NET-1, 保证永远不会到达任何真实主机)。
TEST(Download, LowIdQueuedSourceIsNotKeptAliveByMisdirectedUdpReasks){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_lowid_reask";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x55, 0x56);
  IoRuntime rt;
  auto lst = ed2k::peer::InboundListener::create(rt.executor(), 0);

  constexpr auto kReask = 300ms;          // 生产 600s, 测试缩短
  // IPv4::from_wire(0x000200C0) == 192.0.2.0 (LSB 即首个八位组), 且 0x000200C0 < 0x1000000 => LowID。
  constexpr std::uint32_t kLowId = 0x000200C0u;

  std::atomic<int> high_pings{0};
  ed2k::test::MockUdpServer udp_high(rt.context());
  udp_high.serve([&](asio::ip::udp::socket& s, const ed2k::net::Packet& request,
                     const asio::ip::udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != op::REASKFILEPING) co_return;
    ++high_pings;
    codec::ByteWriter w; w.u16(5);
    co_await ed2k::test::send_packet_to(s, from, op::REASKACK, w.take(), proto::eMule);
    co_return;
  });

  ed2k::test::MockPeer high(rt.context());
  const std::uint16_t high_udp = udp_high.port();
  high.serve([&, high_udp](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_queued_peer(std::move(s), mf, high_udp); co_return; });

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto [opcode, payload] = co_await read_pkt(s);
      (void)payload;
      if(opcode == 0) co_return;
      if(opcode != server::op::CALLBACKREQUEST) continue;   // 本用例不走周期重问
      // LowID 回调: 对端主动连我方 InboundListener, 通告一个非 0 的 reask 端口后进入排队态。
      asio::co_spawn(s.get_executor(), [&, kk = lst->local_port()]() -> asio::awaitable<void>{
        tcp::socket c(s.get_executor());
        tcp::endpoint ep(asio::ip::make_address_v4("127.0.0.1"), kk);
        auto [ec] = co_await c.async_connect(ep, asio::as_tuple(asio::use_awaitable));
        if(ec) co_return;
        co_await serve_queued_peer(std::move(c), mf, /*udp_port_answer=*/4672,
                                   /*send_hello_first=*/true);
        co_return;
      }, asio::detached);
    }
  });

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=lst->local_port();
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(3200ms);   // 约 10 个 kReask 周期
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, high.port()},
                                     SourceEndpoint{kLowId, 0}})
                .server(sc)
                .listener(*lst)
                .stop_flag(stop)
                .build();
    // source_reask_interval 用生产默认(3 分钟): 本用例窗口内不触发周期重问, 只留排队保活这条腿。
    auto r = co_await dl.run(20s, 3, kSourceReaskInterval, 50ms, kReask, 50ms);
    EXPECT_FALSE(r.has_value());   // 两个源都永远排队, 结局是 cancelled
    co_return;
  });
  EXPECT_GE(high_pings.load(), 4)
      << "a LowID peer must never be entered into the connection-independent UDP keep-alive table: "
         "its endpoint.id is a server-assigned number, not an address, so the reask goes to an "
         "unrelated host, never answers, and holds the single reask gate for kReaskCallTimeout - "
         "starving the keep-alive of the HighID peer that actually works (observed pings: "
      << high_pings.load() << ")";
  std::filesystem::remove_all(dir);
}

// F1 随行修复: 监督的全局 UDP 取源腿必须(a)单台超时受限, (b)等待可被取消打断。
// 症状(修复前): 单台超时取 min(timeout, kKadReaskQueryTimeout) = 20s, 而这一步是"收满全部完成
// 令牌才返回"的硬 barrier —— 函数签名里连 SharedState& 都没有, 父协程的 async_receive 与子协程的
// get_sources 都不检查 stopped()。用户 server.met 里实测存在恒定烧满超时的服务器
// (213.141.198.207, sources-udp 标定见 commit fe29d92), 所以这 20s 必然走满。若用户在窗口内点
// 关闭/暂停/取消: st.stop 置位后监督仍停在收令牌上, supervisor_active 保持 true 且不发 done_ch
// 令牌 -> run() 收尾循环无法收敛 -> 宿主 3s drain 到期强制 io_context::stop() -> run() 走不到
// st.pf.save_met(), 自上次节流落盘以来的块级进度全部丢失。
// session 侧同一函数早已被压到 2s 并写了标定注释(session.cpp udp_source_poll_timeout, commit
// be3d217), download 侧缺这道保护。
// 用例: 一台只收不回的黑洞 UDP 服务器 + 一个只有 part0 的源(文件永远下不完, 监督持续在跑),
// 700ms 时置 stop, 断言 run() 在 stop 之后很快返回。
TEST(Download, SupervisorUdpSourcePollIsBoundedAndInterruptibleByCancel){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_udp_poll_cancel";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x21, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false});
    co_return; });

  std::atomic<int> polls{0};
  ed2k::test::MockUdpServer blackhole(rt.context());
  blackhole.serve([&](asio::ip::udp::socket& s, const ed2k::net::Packet& request,
                      const asio::ip::udp::endpoint& from) -> asio::awaitable<void>{
    (void)s; (void)from;
    if(request.opcode == ed2k::server::udpop::GLOBGETSOURCES2 ||
       request.opcode == ed2k::server::udpop::GLOBGETSOURCES) ++polls;
    co_return;   // 故意不应答: 模拟那台恒定烧满超时的服务器
  });

  auto stop = std::make_shared<bool>(false);
  std::chrono::steady_clock::time_point stopped_at{};
  std::chrono::milliseconds shutdown_latency{0};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(700ms);   // 落在监督那一轮 UDP 取源的等待窗口之内
      co_await bail.async_wait(asio::use_awaitable);
      stopped_at = std::chrono::steady_clock::now();
      *stop = true;
      co_return;
    }, asio::detached);

    const std::uint16_t bh_port = blackhole.port();
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})
                .udp_source_servers_provider([bh_port]{
                  return std::vector<download::UdpSourceServer>{
                      {*IPv4::from_dotted("127.0.0.1"), bh_port}};
                })
                .stop_flag(stop)
                .build();
    auto r = co_await dl.run(20s, 3, 50ms, kSourceReconnectBackoff);
    shutdown_latency = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - stopped_at);
    EXPECT_FALSE(r.has_value());   // 只有 part0, 又被取消 -> cancelled
    co_return;
  });
  EXPECT_GE(polls.load(), 1)
      << "test setup requires the supervisor to actually issue a GLOBGETSOURCES2 poll";
  EXPECT_LT(shutdown_latency, 2500ms)
      << "cancel must not have to wait out the UDP source poll: it is a barrier that blocks the "
         "supervisor from ever signalling done_ch, so run() cannot converge and the host's drain "
         "timeout kills the io_context before save_met() runs - losing block-level progress "
         "(observed latency: " << shutdown_latency.count() << "ms)";
  std::filesystem::remove_all(dir);
}

// F5: 源交换的文件级(跨对端)节流门过严, 把"迅速向每个新连上的对端各问一次源"这件最需要做的事
// 按分钟级掐死。修复前的门是 aMule 的 SOURCECLIENTREASKF: 已知源数一旦越过"极稀有"阈值(10),
// 每收到一次源交换应答就把整个文件的源交换关闸 5 分钟(不稀有文件 20 分钟), 于是一次下载里
// 事实上只有第一个对端会被问到。
// 正确形状: 源交换的节流单位是**每条连接一次**(每个新握上手的对端各问一次), 而不是按文件挂一个
// 分钟级的全局关闸。前者的上行成本随对端数线性增长且每条只有几十字节, 后者等于把功能整个废掉。
// 用例: 13 个对端(12 个只有 part0 + 1 个只有 part1), 已知源数 13 > 10 从而越过极稀有豁免。
// 每个对端都统计自己收到的 REQUESTSOURCES2 次数。修复前总数恒为 1(第一个对端答完就关闸),
// 修复后每个完成握手的对端各被问一次。
TEST(Download, SourceExchangeIsNotThrottledToOnePeerPerFile){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_sx2_throttle"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x61, 0x62);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  constexpr int kPart0Peers = 12;   // > kSourceExchangeRareFile/5 == 10, 故不享受"极稀有"豁免
  std::atomic<int> sx2_asks{0};
  std::vector<std::unique_ptr<ed2k::test::MockPeer>> peers;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < kPart0Peers; ++i){
    peers.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
    peers.back()->serve([&](tcp::socket s) -> asio::awaitable<void>{
      co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false},
                                 false, &sx2_asks);
      co_return; });
    sources.push_back(SourceEndpoint{0x0100007Fu, peers.back()->port()});
  }
  ed2k::test::MockPeer part1_peer(rt.context());
  part1_peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true},
                               false, &sx2_asks);
    co_return; });
  sources.push_back(SourceEndpoint{0x0100007Fu, part1_peer.port()});

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(sources)
                .build();
    auto r = co_await dl.run(25s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GT(sx2_asks.load(), 1)
      << "the per-file source-exchange gate must not stop us after the very first peer answers; "
         "the reference asks once per connection with no time throttle at all";
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// F2: 对端答 OP_OUTOFPARTREQS("我此刻没有你要的块")不得让该源本次下载**永久报废**。
// 症状(修复前): accumulate_blocks 把这条完全正常的协议答复映射成 errc::io_error; io_error 不在
// is_transient 名单里 -> can_retry=false -> 既不重连、也不进死源重试池; 而该源仍留在
// known_sources 里被去重挡住, 于是后续 GETSOURCES/Kad/SX2 再返回它也进不来 —— 一次
// OUTOFPARTREQS 就等于把这个源从本次下载里彻底删除。这是可用源数只减不增的成因之一。
// 对照 eMule 的 DS_NONEEDEDPARTS 生命周期: 收到 OP_OUTOFPARTREQS 就断开该连接, 但该源既不占
// 额度、也不算死源, 短冷却后照常被调度重新选中; aMule 同样只置 DS_ONQUEUE。
// 用例: 唯一的源 B 在第一次连接里对每个 REQUESTPARTS 都立即 OUTOFPARTREQS(零服务), 第二次连接
// 才正常供全文件。只有该源真的被放进重试池并在冷却到期后被监督复活, 文件才下得完。
// 注: 监督的复活腿需要一条补源通道才会启动, 这里注入一个只会回空 FOUNDSOURCES 的 mock 服务器
// (它不提供任何新源, 所以完成与否只取决于 B 有没有被复活)。
TEST(Download, OutOfPartReqsRetiresSourceOnlyTemporarily){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_no_needed_parts"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x51, 0x52);
  IoRuntime rt;

  // 手写 acceptor 以区分第一次/第二次连接(理由同 SupervisorSpawnedSourceReconnectsAfterTransientDrop:
  // MockPeer 只接受一条连接, 且 asio 不保证注册顺序 = 到达顺序)。
  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = acceptor.local_endpoint().port();
  std::atomic<int> connections{0};
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      const bool refuse = (++connections == 1);
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), refuse, &mf]() mutable -> asio::awaitable<void>{
          if(refuse){
            // 握手/hashset 一切正常, 只是对每个 REQUESTPARTS 立即 OUTOFPARTREQS。
            (void)co_await read_frame(sock);                       // HELLO
            { HelloInfo h; h.nickname="p"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
              co_await send_pkt(sock, op::HELLOANSWER, encode_hello(h)); }
            co_await exchange_mule_mock(sock, false, 0);
            (void)co_await read_frame(sock);                       // SETREQFILEID
            { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
              co_await send_pkt(sock, op::FILESTATUS, w.take()); }
            (void)co_await read_frame(sock);                       // HASHSETREQUEST
            { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
              co_await send_pkt(sock, op::HASHSETANSWER, w.take()); }
            (void)co_await read_frame_answering_sx2(sock, mf.fhash);
            { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
              co_await send_pkt(sock, op::REQFILENAMEANSWER, w.take()); }
            (void)co_await read_frame(sock);                       // STARTUPLOADREQ
            co_await send_pkt(sock, op::ACCEPTUPLOADREQ, {});
            for(;;){
              auto body = co_await read_frame(sock);
              if(body.empty()) co_return;
              co_await send_pkt(sock, op::OUTOFPARTREQS, {});
            }
          }
          co_await serve_full_peer(std::move(sock), mf);
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  // 只回空 FOUNDSOURCES 的服务器: 存在的唯一目的是让 source_reask_supervisor 跑起来(死源复活腿)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer_port}})
                .server(sc)
                .build();
    // source_reask_interval=100ms 让复活腿尽快跑。no_needed_parts 的复活冷却是
    // max(min(dead_source_cooldown, 3min), peer_reask_interval) —— 后者是 eMule MIN_REQUESTTIME
    // 防封禁下限(复活 = 一次全新的文件请求), 因此**两个**都必须传短值才能在测试内到期。
    auto r = co_await dl.run(25s, 3, 100ms, kSourceReconnectBackoff, 100ms, 100ms);
    EXPECT_TRUE(r.has_value())
        << "OUTOFPARTREQS must retire the source only temporarily, not for the whole download: "
        << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(connections.load(), 2)
      << "the source that answered OUTOFPARTREQS must be revived and dialed again";
  EXPECT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// F6: 并发对端连接数上限。此前本引擎**根本没有**上限 —— run() 对源表里每个源直接 co_spawn 一个
// worker, 编排监督/SX2 合并进来的新源同样来一个 spawn 一个, 唯一天花板是 kSourceExchangeMaxSources
// (500)。实测单台服务器一次 GETSOURCES 就回 26 个源, 全部同时开连既放大握手风暴, 也让坏源与
// 好源争抢同一份调度。正确形状: 每个文件同时活跃的对端连接数有一个二十上下的硬上限, 越出的源
// 留在源表里等名额, 而不是一并开连。
// 用例: 6 个都能供全文件的源, 上限设为 2, 每个源在应答前先停 300ms 好让连接有机会堆叠。
// 断言同时在线的对端连接数峰值受上限约束(允许 +1: setup 阶段那条连接先于其 worker 申请名额
// 就已建立, 见 run() 的 pre_conn 移交), 且明显小于源总数。
TEST(Download, PeerConnectionsAreCappedAtTheConfiguredLimit){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_conn_cap"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x31, 0x32);
  IoRuntime rt;

  constexpr std::size_t kCap = 2;
  constexpr int kPeers = 6;
  std::atomic<int> live{0}, peak{0};
  std::vector<std::unique_ptr<ed2k::test::MockPeer>> peers;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < kPeers; ++i){
    peers.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
    peers.back()->serve([&](tcp::socket s) -> asio::awaitable<void>{
      const int now_live = ++live;
      int seen = peak.load();
      while(now_live > seen && !peak.compare_exchange_weak(seen, now_live)) {}
      asio::steady_timer hold(s.get_executor());
      hold.expires_after(300ms);
      co_await hold.async_wait(asio::use_awaitable);
      co_await serve_full_peer(std::move(s), mf);
      --live;
      co_return;
    });
    sources.push_back(SourceEndpoint{0x0100007Fu, peers.back()->port()});
  }

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(sources)
                .max_peer_connections(kCap)
                .build();
    auto r = co_await dl.run(20s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_LE(peak.load(), static_cast<int>(kCap) + 1)
      << "concurrent peer connections must respect max_peer_connections";
  EXPECT_LT(peak.load(), kPeers)
      << "without a cap every source dials at once - that is exactly what this pins";
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// F6/F4: 排队中的对端**不占**并发额度 —— 只有"正在连接 / 正在传输"才算占用名额, 排队
// (eMule 的 DS_ONQUEUE)不计。
// 排队是 eD2k 的常态(热门源几乎必然先排队); 若排队占额度, 一批"只是在排队"的源会把全部名额
// 占死, 真正能立刻供块的源反而连不上 —— 这正是"多连接、0 速度"的成因之一。
// 用例: 上限 2, 三个源 —— 前两个握手正常但对 STARTUPLOADREQ 只回 QUEUERANKING 之后长期沉默
// (worker 停在 queue_wait_phase), 第三个能供全文件。只有排队的两个交还了名额, 第三个才拿得到
// 名额、文件才下得完。回归时(去掉 run_source_session 里的 slot->release())两个名额会被排队
// worker 一直占到 kQueueWaitMax(30 分钟), 故用 stop 标志做 6s 兜底, 让失败快速可见而不是挂死。
TEST(Download, QueuedPeersDoNotConsumeTheConnectionBudget){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_queued_budget"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x41, 0x42);
  IoRuntime rt;

  // 握手/hashset 正常, 但 STARTUPLOADREQ 只答 QUEUERANKING 后就一直沉默 —— 对端 udp_port 通告 0,
  // 迫使 queue_wait_phase 走纯 TCP 被动等待分支, 该 worker 会一直停在排队态。
  auto serve_forever_queued = [&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // HELLO
    { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);              // udp_port=0
    (void)co_await read_frame(s);                          // SETREQFILEID
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);   // 两 part 都有
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame(s);                          // HASHSETREQUEST
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
      co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
    (void)co_await read_frame_answering_sx2(s, mf.fhash);  // REQUESTFILENAME (+ 可能的 SX2)
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                          // STARTUPLOADREQ
    co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(7), proto::eMule);
    co_await keep_alive(s);                                // 之后永远沉默, 但连接保持
    co_return;
  };

  ed2k::test::MockPeer q1(rt.context()), q2(rt.context());
  q1.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_forever_queued(std::move(s)); co_return; });
  q2.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_forever_queued(std::move(s)); co_return; });
  ed2k::test::MockPeer good(rt.context());
  good.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      // 回归兜底(见函数头注释): 没有 F6 的槽位归还时两个排队 peer 会永久占住全部名额, 用它
      // 快速失败并给出可读的错误, 而不是干等 run() 的 20s 超时。
      // 15s 而非 6s: 本用例单独跑约 2.0-2.6s, 6s 只有 2.3 倍余量 —— 在 ctest -j4 叠加其它并发
      // 负载时实测会先于下载完成触发, 表现为"全量随机失败、单独跑必过"。15s 给到约 6 倍余量,
      // 同时仍然小于 run() 的 20s 超时, 兜底的快速失败语义不变。
      bail.expires_after(15s);
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, q1.port()},
                                     SourceEndpoint{0x0100007Fu, q2.port()},
                                     SourceEndpoint{0x0100007Fu, good.port()}})
                .max_peer_connections(2)
                .stop_flag(stop)
                .build();
    auto r = co_await dl.run(20s, 3);
    EXPECT_TRUE(r.has_value())
        << "queued peers must hand their connection slot back so a servable source can be dialed: "
        << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// F1: 全局 UDP 取源(GLOBGETSOURCES2)必须是下载存活期间的**常驻周期腿**, 而不是 Session 在
// run() 之前问过的那一次性查询。正确形状: 每台已知服务器各自维持一条周期性 UDP 取源腿, 在整个
// 下载存活期间反复发起, 周期取二十分钟量级以避开服务器的洪水防护。
// 症状(修复前): source_reask_supervisor 只有服务器 TCP 重问 + Kad 两条腿, UDP 全局取源在
// download 层完全不存在; 而且监督本身以 `if(!wc.server_conn) break;` 为前置, 没有登录连接时
// 连 Kad/死源复活都一并停摆。
// 用例: 起始只给 A(仅 part0), **不注入任何 server_conn**; 一台已知服务器的 UDP 端点由 provider
// 提供, 它对 GLOBGETSOURCES2 回一个 B(仅 part1)。只有监督真的发起了周期 UDP 取源, B 才会被
// 发现、文件才凑得齐两个 part。
TEST(Download, SupervisorUdpGlobalSourcePollAddsSourceWithoutServerConnection){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_udp_poll"; std::filesystem::create_directories(dir);
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  std::atomic<bool> peer_b_connected{false};
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });

  std::atomic<int> udp_polls{0};
  ed2k::test::MockUdpServer udp_srv(rt.context());
  udp_srv.serve([&](asio::ip::udp::socket& s, const ed2k::net::Packet& request,
                    const asio::ip::udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != ed2k::server::udpop::GLOBGETSOURCES2 &&
       request.opcode != ed2k::server::udpop::GLOBGETSOURCES) co_return;
    ++udp_polls;
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
    w.u32(0x0100007Fu); w.u16(peerB.port());
    co_await ed2k::test::send_packet_to(s, from, ed2k::server::udpop::GLOBFOUNDSOURCES2, w.take());
    co_return;
  });

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_udp_poll_out"; std::filesystem::remove(tmp);
  std::filesystem::remove(tmp.string()+".part.met");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    const std::uint16_t udp_port = udp_srv.port();
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, 无 B
                // provider 已经完成 TCP->UDP 端口换算(见 UdpSourceServersProvider 契约), 这里
                // 直接给出 mock 的 UDP 端点。注意刻意**不**调用 .server(...): 这条腿必须独立于
                // 登录连接存在。
                .udp_source_servers_provider([udp_port]{
                  return std::vector<download::UdpSourceServer>{
                      {*IPv4::from_dotted("127.0.0.1"), udp_port}};
                })
                .build();
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(udp_polls.load(), 1)
      << "supervisor must run a periodic GLOBGETSOURCES2 poll, not rely on a one-shot pre-run query";
  EXPECT_TRUE(peer_b_connected.load())
      << "sources discovered by the UDP global poll must be dialed like any other source";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
  std::filesystem::remove_all(dir);
}

// 源统计回调: run() 启动之后合并进来的源必须让调用方看得见。
// 症状(修复前): 调用方(Session -> GUI)唯一的源计数来自 run() **之前**那次 GETSOURCES, run() 内部
// 由 source_reask_supervisor / Kad 周期查源 / SX2 源交换合并的新源全都写在 run() 的局部 self.sources
// 里, 从不回传 —— UI 的"连接数"于是整场下载冻结在启动前那一刻(实测 77MB 文件全程显示 2)。
// fixture 直接沿用 PeriodicRequeryAddsNewSourceAndCompletes: 起始只有 A(仅 part0), 服务器每次
// GETSOURCES 都回一个 B(仅 part1), 监督在 50ms 后的首个周期把 B 合并进来。断言的是回调看到的
// known 从 1 增长到 2、active 峰值到过 2、收尾归零。
TEST(Download, StatsCallbackReportsSourcesMergedAfterRunStarted){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_stats_cb"; std::filesystem::create_directories(dir);
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });   // B: part1 only

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  // 回调在网络线程触发, 而 run_coro 的 io_context 就跑在本测试线程上 -> 无并发, 普通 vector 即可。
  std::vector<std::pair<std::size_t, std::size_t>> samples;
  auto tmp = std::filesystem::temp_directory_path()/"ed2k_stats_cb_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, 无 B
                .server(sc)
                .on_stats([&](const download::DownloadStats& s){ samples.emplace_back(s.known_sources, s.workers); })
                .build();
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  ASSERT_FALSE(samples.empty()) << "on_stats must fire at least once (initial worker spawn)";
  // setup 并发竞速引入后, **最早**的几次上报来自竞速阶段本身(worker 数必然为 0, 但"已经连出去
  // 几条"是可见的) —— 那是刻意的: 修复前 setup 期间一个字节都没有、也一条统计都不上报, 用户与
  // 排查者面对的是一片空白。这里因此改断言"第一条有 worker 的上报", 语义仍是原来那句:
  // 初始批次 spawn A 时, 已知源只有 A 且它已经在跑。
  const auto first_active = std::find_if(samples.begin(), samples.end(),
                                         [](const auto& s){ return s.second > 0; });
  ASSERT_NE(first_active, samples.end()) << "at least one worker must have been reported";
  EXPECT_EQ(first_active->first, 1u);
  EXPECT_EQ(first_active->second, 1u);
  std::size_t max_known = 0;
  for(const auto& [known, active] : samples) max_known = std::max(max_known, known);
  // 核心断言: 监督在 run() 开跑之后合并的 B 必须体现在上报的已知源数里(修复前恒为 1)。
  EXPECT_EQ(max_known, 2u) << "the source merged by source_reask_supervisor after run() started must be reported";
  // A 与 B 是否同时活跃取决于 A 传完 part0 的耗时与 50ms 重问周期的相对快慢, 不做时序断言;
  // 活跃计数本身"能升能降"由首尾两条即可确证。
  EXPECT_EQ(samples.back().second, 0u) << "the last worker to finish must report zero active sources";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
  std::filesystem::remove_all(dir);
}

// === F2 (P0): 连接失败的源不再被永久剔除 ===
// 症状: is_transient 旧分类把 errc::connect_failed 归为 terminal, 于是一个源只要有一次 TCP 连不上
// 就被 worker 永久放弃; 而它仍留在 known_sources 里, 后续所有 GETSOURCES/Kad 补源都会被去重挡掉
// —— 既无死源列表也无过期, 源数只减不增。aMule 对照: 连不上的源进 CDeadSourceList
// (src/DeadSourceList.cpp), 有分级过期(HighID 45min / LowID 60min 的每文件档), 过期后可重新尝试。
//
// fixture: 先绑一个 acceptor 拿到端口号后立刻关掉 —— 该端口此刻无人监听, 连上去会被拒绝
// (errc::connect_failed); 到点后再在同一端口重新监听并正常供块。
static asio::awaitable<void> serve_on_port_after(asio::io_context& ctx, std::uint16_t port,
                                                 std::chrono::milliseconds delay,
                                                 std::function<asio::awaitable<void>(tcp::socket)> handler){
  asio::steady_timer timer(ctx);
  timer.expires_after(delay);
  co_await timer.async_wait(asio::use_awaitable);
  auto acceptor = std::make_shared<tcp::acceptor>(ctx);
  boost::system::error_code ec;
  acceptor->open(tcp::v4(), ec);
  acceptor->set_option(tcp::acceptor::reuse_address(true), ec);
  acceptor->bind(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), port), ec);
  acceptor->listen(tcp::socket::max_listen_connections, ec);
  if(ec) co_return;
  for(;;){
    auto [aec, sock] = co_await acceptor->async_accept(asio::as_tuple(asio::use_awaitable));
    if(aec) co_return;
    asio::co_spawn(ctx,
      [sock = std::move(sock), handler]() mutable -> asio::awaitable<void>{
        try { co_await handler(std::move(sock)); } catch(...) {}
        co_return;
      }, asio::detached);
  }
}

// 取一个当前无人监听的本地端口(绑定后立刻释放)。
static std::uint16_t reserve_closed_port(asio::io_context& ctx){
  tcp::acceptor probe(ctx, tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const auto port = probe.local_endpoint().port();
  probe.close();
  return port;
}

// A(仅 part0)承担 setup, B(仅 part1)的端口一开始关着。未注入 .server(), 监督不会启动 —— 唯一能把
// B 拉进来的只有 peer_worker 自己对 connect_failed 的退避重连。修复前 connect_failed 判 terminal,
// B 的 worker 一次失败即永久放弃, part1 永远缺失 => dl.run() 以 io_error 失败(直接对照
// MultiSourceSingleSubsetFails 那条"仅 A 必然失败"的测试)。
//
// 时序取值(两个平台都留足余量): 端口在 2500ms 开门, 重连退避 1500ms, 故 B 的 4 次尝试落在
//   - Windows(向 loopback 关闭端口发起的 connect 要 ~2.0s 才报 WSAECONNREFUSED, 实测): 第 1 次
//     ~2.0s 失败, 第 2 次 ~3.5s —— 端口已开, 连上。
//   - Linux/macOS(立即 ECONNREFUSED): 0ms / 1.5s 失败, 3.0s —— 端口已开, 连上。
// 两种平台都在 kMaxSourceReconnect(3) 次重连预算之内。
TEST(Download, ConnectRefusalIsRetriedInsteadOfDroppingTheSource){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_connect_retry"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0

  const std::uint16_t late_port = reserve_closed_port(rt.context());
  bool late_peer_connected = false;
  asio::co_spawn(rt.context(),
    serve_on_port_after(rt.context(), late_port, 2500ms,
      [&](tcp::socket s) -> asio::awaitable<void>{
        late_peer_connected = true;
        co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true});   // B: part1
        co_return;
      }), asio::detached);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()},
                                     SourceEndpoint{0x0100007Fu, late_port}})
                .build();
    auto r = co_await dl.run(20s, 3, kSourceReaskInterval, 1500ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(late_peer_connected)
      << "peer_worker must retry a source that refused the first TCP connect, not drop it permanently";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), PART*2);
  std::filesystem::remove_all(dir);
}

// Task 6 review 修复 Critical#1 覆盖: source_reask_supervisor 动态加入的源, 若首次连接 transient
// 掉线需要重连, peer_worker 必须仍持有有效的 source。修复前 source 是引用参数, 指向 supervisor
// 循环体里早已析构的 loop-local identity, 第二次(重连)读取即悬垂 UB(可能连错端口/间歇失败);
// 修复(按值参数)后协程帧独立持有该源, 重连稳定。本测试正是那条"supervisor-spawned 源 + 需重连"
// 路径: 初始仅 A(part0), 服务器周期重问返回 B(part1); B 第一次连接在 hashset 阶段前不告而断
// (transient), peer_worker 对同一 B 发起重连, 第二次完整供 part1, 下载成功。
TEST(Download, SupervisorSpawnedSourceReconnectsAfterTransientDrop){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_super_reconnect"; std::filesystem::create_directories(dir);
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only

  // B: 手写 acceptor 区分第一次(掉线, transient)与第二次(完整供 part1)连接 —— 理由同
  // TransientDropThenReconnectCompletes 的注释(asio 不保证注册顺序=到达顺序)。
  tcp::acceptor acceptorB(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peerB_port = acceptorB.local_endpoint().port();
  int b_connection_count = 0;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptorB.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      ++b_connection_count;
      const bool is_first = (b_connection_count == 1);
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), is_first, &mf, &full]() mutable -> asio::awaitable<void>{
          try {
            if(is_first) co_await serve_drop_after_filestatus(std::move(sock), mf.fhash);
            else co_await serve_subset_peer(std::move(sock), full, mf.fhash, {mf.h0, mf.h1}, {false, true});
          } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  // mock 搜索服务器: 每次 GETSOURCES 回仅含 B 的 FOUNDSOURCES(循环应答; B 会被 known_sources 去重,
  // 只 spawn 一次 B worker, 该 worker 内部自行重连)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB_port);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_super_reconnect_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, B 靠周期重问加入
                .server(sc)
                .build();
    // reask 周期短(尽快加入 B); 重连退避短(尽快重连)。第 5 参 peer_reask_interval 也必须传短值:
    // 生产默认 600s(eMule MIN_REQUESTTIME 节律), 而"已发出文件请求后的失败"(connection_closed
    // 等)重连退避取 max(reconnect_backoff, peer_reask_interval), 不传就会等满 600s 超出本测试预算。
    auto r = co_await dl.run(15s, 3, 50ms, 50ms, 50ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(b_connection_count, 2)
      << "supervisor-spawned source B must reconnect after its first (transient) drop, not read a dangling source";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
  std::filesystem::remove_all(dir);
}

// Task 6 review 修复 Important#1 覆盖: 源真正耗尽(文件无法补齐)且服务器也提供不了新源时,
// source_reask_supervisor 必须有界放弃, 让 run() 及时以源耗尽错误返回, 而不是永久挂在
// downloading/0B/s。初始仅 A(part0, 与 MultiSourceSingleSubsetFails 同 fixture, part1 永缺),
// 注入的 mock 服务器每次 GETSOURCES 都回空源集 —— 连续 kMaxEmptyReaskCycles 轮空转后监督放弃,
// dl.run() 返回失败(而非一直挂到总超时才结束)。
TEST(Download, SupervisorGivesUpWhenSourcesExhausted){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_super_giveup"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only

  // mock 服务器: 每次 GETSOURCES 都回空(u8=0 无源)——服务器帮不上忙, 迫使监督走"无源可用"放弃路径。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);   // 0 个源
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})
                .server(sc)
                .build();
    // reask 周期短: 让 kMaxEmptyReaskCycles 轮空转迅速累积, 无需等真实分钟级。总超时给足 —— 断言的是
    // "有界返回失败"而非"超时挂起": 若监督未实现有界放弃, 本 run 会一直挂到 15s 都不返回。
    auto r = co_await dl.run(15s, 3, 30ms, kSourceReconnectBackoff);
    EXPECT_FALSE(r.has_value())
        << "sources exhausted + server offers nothing → supervisor must give up bounded, run returns error not hang";
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// === Kad 周期补源(冷启动)测试的辅助(对照 app_download_test.cpp 的同名 helpers) ===
static ed2k::kad::KadID kad_test_id(const char* hex){ return *ed2k::kad::KadID::from_hex(hex); }
static codec::Tag kad_int_tag(std::uint8_t name_id, std::uint64_t value){
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = value;
  return tag;
}
static ed2k::kad::KadSearchEntry kad_source_entry(const char* source_hex,
                                                  std::uint16_t tcp_port,
                                                  std::uint16_t udp_port,
                                                  std::uint64_t size){
  return ed2k::kad::KadSearchEntry{
    .answer_id = kad_test_id(source_hex),
    .tags = {
      kad_int_tag(ed2k::kad::tag::source_type, 1),
      kad_int_tag(ed2k::kad::tag::source_port, tcp_port),
      kad_int_tag(ed2k::kad::tag::source_udp_port, udp_port),
      kad_int_tag(ed2k::kad::tag::file_size, size),
    },
  };
}
static asio::awaitable<void> serve_kad_n(ed2k::kad::KadNetwork& network, int count){
  for(int i=0;i<count;++i) (void)co_await network.serve_once(500ms);
  co_return;
}

// Kad 周期补源(冷启动修复)覆盖: 初始 kad_peers 快照为空(桌面 Session 刚启动、主路由表尚未被
// bootstrap 喂大的场景)——run() 开头那次一次性 Kad 查询整个被跳过; 修复前该下载的 Kad 增源腿
// 从此永久缺席。注入 kad_peers_provider(首轮返回空, 模拟路由表当时仍空; 之后返回 indexer,
// 模拟 bootstrap 之后的主路由表), 且 mock 服务器每次 GETSOURCES 都回空源集——新源只可能来自
// source_reask_supervisor 的周期性 Kad 补查。初始仅源 A(仅 part0, 单独必然 io_error, 见
// MultiSourceSingleSubsetFails), Kad 索引(indexer)里种了 B(仅 part1)的 source 记录: 监督在
// provider 变非空的轮次 find_sources 发现 B 并 spawn worker, A+B 互补完成整文件——直接证明
// "冷启动错过首查的下载, 后续周期仍能拿到 Kad 源"。Kad 一侧的三节点摆位(publisher 种记录 /
// indexer 应答查询 / query_node 作 ephemeral 查询实例)对照 app_download_test.cpp 的
// EphemeralKadNodeUsesInjectedPeersToFindSource。
TEST(Download, SupervisorKadRequeryAddsSourceAfterColdStart){
  auto mf = make_mock_file(0x33, 0x44);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });   // A: part0 only
  ed2k::test::MockPeer peerB(rt.context());
  bool peer_b_connected = false;
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });   // B: part1 only

  // mock 搜索服务器: 每次 GETSOURCES 都回空源集——服务器腿帮不上忙, 新源只可能来自 Kad 腿。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);   // 0 个源
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  // publisher: 仅用于把 B 的 source 记录种到 indexer 上; tcp_port 与记录里的 source_port 一致。
  ed2k::kad::KadNetwork publisher(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = kad_test_id("00000000000000000000000000000001"),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .tcp_port = peerB.port(),
    .version = ed2k::kad::kad2_version,
  });
  // indexer: 存有该文件 source 记录的 Kad 节点; id 落在 file_id 上, 满足 XOR 距离容差过滤。
  ed2k::kad::KadNetwork indexer(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = ed2k::kad::KadID::from_bytes(mf.fhash.bytes()),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .tcp_port = 4662,
    .version = ed2k::kad::kad2_version,
  });
  // query_node: 模拟 Session::run_task(冷启动修复后)无条件新建的 ephemeral 查询实例——
  // udp_port=0 独立 socket, 自身路由表始终为空(peers 只来自 provider)。
  ed2k::kad::KadNetwork query_node(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = kad_test_id("00000000000000000000000000000003"),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .udp_port = 0,
    .tcp_port = 4663,
    .version = ed2k::kad::kad2_version,
  });

  int provider_calls = 0;
  auto tmp = std::filesystem::temp_directory_path()/"ed2k_super_kad_requery_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto source = kad_source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", peerB.port(), 0, PART*2);
    asio::co_spawn(rt.context(), serve_kad_n(indexer, 1), asio::detached);
    auto published = co_await publisher.publish_source(indexer.self_contact(),
                                                       ed2k::kad::KadID::from_bytes(mf.fhash.bytes()), source, 1s);
    EXPECT_TRUE(published.has_value()) << (published ? "" : published.error().message());
    if(!published) co_return;

    // 监督每轮 find_sources 最多消耗 indexer 的 2 次 serve_once(KADEMLIA2_REQ + SEARCH_SOURCE_REQ);
    // 下载存活期间会反复补查(B 自第二次起被 known_sources 去重), 预算给足避免后续轮次静默超时。
    asio::co_spawn(rt.context(), serve_kad_n(indexer, 60), asio::detached);

    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, B 靠 Kad 补查加入
                .server(sc)
                .kad_network(query_node)
                // 关键: 不调用 .kad_peers()——初始快照为空正是被测的冷启动场景, run() 开头的
                // 一次性 Kad 查询必须整个跳过, B 只能由监督经 provider 的后续轮次发现。
                .kad_peers_provider([&]() -> std::vector<ed2k::kad::Contact>{
                   ++provider_calls;
                   if(provider_calls == 1) return {};              // 首轮: 路由表仍空
                   return { indexer.self_contact() };              // 之后: 路由表已被喂大
                 })
                .build();
    // reask 周期覆盖为 50ms(生产默认 3 分钟), 让监督的周期补查尽快发生。
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(provider_calls, 2)
      << "supervisor must re-ask the provider every cycle, not just once";
  EXPECT_TRUE(peer_b_connected)
      << "supervisor must dial the source discovered via periodic Kad find_sources once the provider turns non-empty";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
}

// P1 Task 3(审计 C2)回归: 构造 alloc.complete()==true 而 pf.complete()==false 的真实分歧,
// 证明 run() 改用 pf.complete() 判定成功后, 不会在这种情况下误报"下载成功"。
//
// 构造原理: 单 part、恰 3 块的文件(每块整好 AICH_BLOCK_SIZE, 无 AICH 协商 → 直通
// write_block_async, 只靠 part 级 MD4 兜底)。源 A/B 对块2 全程只供坏数据(从未有人供出正确
// 内容), 对其余块供正确数据。首次凑满整 part 触发 MD4 校验 → 必然失败 → C1 重置该 part 全部
// 记账(block_done/part_filled/part_done 归零), 对应那次写入返回 block_corrupt(非
// is_transient, 该源终止放弃)。BlockAllocator::done_ 是 run() 私有的独立记账, 不受 C1 重置
// 影响——先前已成功写入的块在 alloc 里仍标 done, 只有触发失败的那一块被 requeue。
//
// 周期重问(50ms)注入第二个源, 对(仅剩的)那一块再次写入: write_block_async 这次只把这一块的
// 字节数累加进 part_filled(reset 后从 0 起, 远小于整 part 大小), 永远追不上"part 已填满"的
// 判定阈值——该 part 的 MD4 校验从此再也不会被触发, 这次写入无条件"成功"返回。于是
// alloc.mark_block_done 被调用, alloc 认为整个(单 part)文件 complete()==true; 但
// PartFile::part_done[0] 仍是 false(该 part 从未真正通过 MD4), 磁盘上块2 的字节其实一直是
// 坏数据, 从未被验证。旧实现(run() 末尾用 st.alloc.complete() 判成功)会在此刻误报成功。
// === F6 (P0): 坏 part 之后 BlockAllocator 必须整 part 复位, 否则整个任务失败 ===
// 与上面 MultiSourceAllocCompleteButPartFileIncompleteIsNotSuccess 同一 fixture(单 part、3 整块),
// 唯一区别: 后补入的 B 供的是**正确**的块2。于是这条测试问的是"坏 part 能不能自愈", 而那条问的是
// "自愈不了时会不会误报成功", 两者互补。
// 症状: A 供出坏块2 -> part 凑满 -> MD4 失败 -> PartFile 把整个 part 的记账清零(audit C1), 但
// BlockAllocator 里只有块2 被 requeue, 块0/块1 仍是 done。B 加入后只会重下块2, PartFile 那边
// part_filled 只有一块的量, 永远凑不满、MD4 再也不会跑; 而 alloc 一旦 mark_block_done(块2) 就
// 认为整文件完成, worker 全部退出, run() 末尾 pf.complete()==false -> 任务失败(必须重启任务靠
// 续传才能恢复)。修复后 reset_part 让三块全部重下, B 的正确数据通过 MD4, 下载成功。
TEST(Download, CorruptPartIsFullyRedownloadedAfterMd4Failure){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_bad_part_recovery";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");

  constexpr std::uint64_t kBlk = AICH_BLOCK_SIZE;
  constexpr std::uint64_t kFileSize = 3 * kBlk;            // 单 part, 恰 3 整块
  constexpr std::uint64_t kCorruptOff = 2 * kBlk;          // A 对块2 供坏数据, B 供正确数据
  std::vector<std::byte> data(kFileSize, std::byte(0x11));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  std::vector<std::byte> corrupt_block(kBlk, std::byte(0xEE));

  // 单 part 上传流程(跳过排队, 立即 accept); corrupt=true 时对块2 回坏数据。
  auto serve = [&](tcp::socket s, bool corrupt) -> asio::awaitable<void> {
    (void)co_await read_frame(s);                            // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);
    (void)co_await read_frame(s);                            // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);         // count=0: 完整共享单 part 文件
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame_answering_sx2(s, fhash);        // SX2 exchange (if asked) + REQUESTFILENAME
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                            // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
    for(;;){
      auto body = co_await read_frame(s);                    // REQUESTPARTS
      if(body.empty()){ co_await keep_alive(s); co_return; }
      codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
      (void)r.hash16();
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
      for(std::size_t i=0;i<3;++i){
        if(rs[i]==0 && re[i]==0) continue;
        std::size_t off = rs[i], len = re[i] - rs[i];
        codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
        if(corrupt && static_cast<std::uint64_t>(off) == kCorruptOff)
          w.blob(std::span<const std::byte>(corrupt_block).subspan(0, len));
        else
          w.blob(std::span<const std::byte>(data).subspan(off, len));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
    }
  };

  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve(std::move(s), true); co_return; });   // A: 坏块2
  ed2k::test::MockPeer peerB(rt.context());
  bool peer_b_connected = false;
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve(std::move(s), false); co_return; });                                                          // B: 全部正确

  // mock 搜索服务器: 每次 GETSOURCES 都回仅含 B 的 FOUNDSOURCES, 让周期重问在 A 因 block_corrupt
  // 终止后把 B 补进来(与 PeriodicRequeryAddsNewSourceAndCompletes 同款机制)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                            // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);                    // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, B 靠周期重问加入
                .server(sc)
                .build();
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value())
        << "after an MD4 failure the whole part must go back to pending so a good source can redo it; "
        << (r ? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, kFileSize, fhash, {});
    EXPECT_TRUE(pf.complete());
    co_return;
  });

  EXPECT_TRUE(peer_b_connected) << "test setup requires B to actually rejoin via periodic requery";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), kFileSize);
  std::filesystem::remove_all(dir);
}

TEST(Download, MultiSourceAllocCompleteButPartFileIncompleteIsNotSuccess){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_alloc_pf_divergence";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");

  constexpr std::uint64_t kBlk = AICH_BLOCK_SIZE;
  constexpr std::uint64_t kFileSize = 3 * kBlk;            // 单 part, 恰 3 整块, 无部分块边界
  constexpr std::uint64_t kCorruptOff = 2 * kBlk;          // 块2: 全程无人供出其正确数据
  std::vector<std::byte> data(kFileSize, std::byte(0x11));     // "真相"内容(仅块0/块1 及算 hash 用)
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  std::vector<std::byte> corrupt_block(kBlk, std::byte(0xEE));  // A/B 对块2 蓄意供的坏数据

  // 单 part 简单上传流程(跳过排队, 立即 accept); 对块2 的 REQUESTPARTS 恒回坏数据,
  // 其余块回正确数据。A/B 共用同一份逻辑(参数通过闭包捕获)。
  auto serve_with_bad_block2 = [&](tcp::socket s) -> asio::awaitable<void> {
    (void)co_await read_frame(s);                            // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);
    (void)co_await read_frame(s);                            // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);         // count=0: 完整共享单 part 文件
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                            // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
    for(;;){
      auto body = co_await read_frame(s);                    // REQUESTPARTS
      if(body.empty()){ co_await keep_alive(s); co_return; }
      codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
      (void)r.hash16();
      // 审计 C6: 逐槽解出最多 3 个真实区间(见 serve_full_peer 同款注释), 各自按自己的偏移判断
      // 是否命中 kCorruptOff(不能只用槽0 的判定套用到其它槽位)。
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
      for(std::size_t i=0;i<3;++i){
        if(rs[i]==0 && re[i]==0) continue;
        std::size_t off = rs[i], len = re[i] - rs[i];
        codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
        if(static_cast<std::uint64_t>(off) == kCorruptOff) w.blob(std::span<const std::byte>(corrupt_block).subspan(0, len));
        else w.blob(std::span<const std::byte>(data).subspan(off, len));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
    }
  };

  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_with_bad_block2(std::move(s)); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  bool peer_b_connected = false;
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve_with_bad_block2(std::move(s)); co_return; });

  // mock 搜索服务器: 每次 GETSOURCES 都回一个仅含 B 的 FOUNDSOURCES, 驱动周期重问在 A 终止后
  // 补入 B(与 PeriodicRequeryAddsNewSourceAndCompletes 同款机制)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                            // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);                    // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, B 靠周期重问加入
                .server(sc)
                .build();
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_FALSE(r.has_value())
        << "block 2 was never verified by any source -- run() must not report success just because "
           "BlockAllocator's private bookkeeping considers every block written";
    if(r.has_value()) co_return;
    EXPECT_EQ(r.error(), make_error_code(errc::block_corrupt));
    co_return;
  });

  EXPECT_TRUE(peer_b_connected) << "test setup requires B to actually rejoin via periodic requery";

  // 直接证据: 磁盘上块2 仍是坏数据(全程无人供出正确内容), 从头重建的 PartFile 也判定未完成——
  // 与 run() 的失败结果一致; 而 alloc 的私有记账会认为"全部块已写"——这正是本测试要暴露的分歧。
  {
    std::ifstream f(path, std::ios::binary);
    ASSERT_TRUE(f.is_open());
    std::vector<std::byte> buf(kBlk);
    f.seekg(static_cast<std::streamoff>(kCorruptOff));
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(kBlk));
    ASSERT_EQ(static_cast<std::size_t>(f.gcount()), static_cast<std::size_t>(kBlk));
    EXPECT_TRUE(std::equal(buf.begin(), buf.end(), corrupt_block.begin()))
        << "block 2 on disk should still be the corrupt bytes -- no source ever supplied the real data";
  }
  {
    download::PartFile pf(path, kFileSize, fhash, {});
    EXPECT_FALSE(pf.complete())
        << "a freshly reconstructed PartFile must also see this file as incomplete/unverified";
  }   // 显式收窄作用域: pf 析构关闭文件句柄, 否则下面 remove_all 在 Windows 上会因文件占用而抛异常

  std::filesystem::remove_all(dir);
}

// === P4c-3 M3 验收 (异步磁盘 I/O) ===
// 功能: Builder.disk_executor 注入真实 disk 线程池 → write_block_async 走卸载路径 (状态/I/O 分离)。
// 断言多源并发 + 异步磁盘路径下文件完整 + part-MD4 通过 (无竞态/腐败)。
TEST(Download, MultiSourceAsyncDiskOffload){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_async_disk"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}, SourceEndpoint{0x0100007Fu, peerB.port()}})
                .disk_executor(rt.disk_executor())
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}
// === C9 (audit): PartFile 磁盘操作经 strand 序列化, 正确性不依赖 disk 线程池单线程契约 ===
// 结构: 不经 IoRuntime(其 disk_pool 固定单线程, 见 DiskPoolIsSingleThreadByContract 契约断言),
// 而是直接构造一个真正多线程(8 线程)的 boost::asio::thread_pool 作为 disk 执行器传给
// Builder.disk_executor —— Builder/write_block_async 只接受泛型 any_io_executor, 并不要求
// 该执行器必须来自 IoRuntime, 故这样构造不违反上述契约, 却能验证纵使 disk 池未来被配置为
// 多线程, write_block_async 内部对同一 PartFile 的所有磁盘跳转(seekp/write/readback)仍严格
// 互斥。6 源并发下载同一 2-part 文件(106 个块 + 2 次 part 满 readback, 共 108 次磁盘跳转),
// 相比 MultiSourceAsyncDiskOffload(2 源 + 单线程 disk 池, 天然无竞态窗口)更充分地对 C9 修复
// 要保证的并发场景加压。断言用两层: pf.complete()(每 part MD4 通过)+ 逐字节比对盘上内容与
// 期望内容(更强 oracle —— 纵使某次竞态巧合未触发 MD4 失配, 错位写入仍会被字节比对捕获)。
TEST(Download, MultiSourceAsyncDiskOffloadSerializedUnderMultiThreadDiskPool){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_ms_async_disk_mt"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  constexpr int kSources = 6;
  std::vector<std::unique_ptr<ed2k::test::MockPeer>> peers;
  for(int i=0;i<kSources;++i) peers.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
  for(auto& p : peers){
    p->serve([&full, &mf](tcp::socket s) -> asio::awaitable<void>{
      co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return;
    });
  }
  asio::thread_pool stress_disk_pool(8);   // 真正多线程 disk 执行器, 独立于 IoRuntime
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<SourceEndpoint> eps;
    for(auto& p : peers) eps.push_back(SourceEndpoint{0x0100007Fu, p->port()});
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(eps)
                .disk_executor(stress_disk_pool.get_executor())
                .build();
    auto r = co_await dl.run(15s, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  // dl.run() 的协程只在全部磁盘跳转的 co_await 均已 resume 后才继续/返回 —— 此刻 stress_disk_pool
  // 上不应再有在制品; join() 应立即返回, 顺带作为额外的跨线程可见性屏障。
  stress_disk_pool.join();
  {
    std::ifstream check(path, std::ios::binary);
    std::vector<char> on_disk((std::istreambuf_iterator<char>(check)), std::istreambuf_iterator<char>());
    EXPECT_EQ(on_disk.size(), full.size());
    bool identical = on_disk.size() == full.size() &&
      std::equal(on_disk.begin(), on_disk.end(), full.begin(), [](char c, std::byte b){
        return static_cast<unsigned char>(c) == std::to_integer<unsigned char>(b);
      });
    EXPECT_TRUE(identical) << "多线程 disk 池下并发写入的盘上内容必须与期望内容逐字节一致(无竞态错位)";
  }
  std::filesystem::remove_all(dir);
}
// 结构: disk_executor 运行于独立线程 (≠ io_context::run 网络线程) → 磁盘 I/O/MD4 不阻塞网络线程。
// spec §5.6 心跳断言的更稳健替代 (非时序, 不 flaky): 证 disk 卸载架构成立。
TEST(Download, DiskExecutorRunsOnSeparateThread){
  IoRuntime rt;
  std::thread::id net_id, disk_id;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    net_id = std::this_thread::get_id();                              // io_context::run (网络) 线程
    co_await asio::post(rt.disk_executor(), asio::bind_executor(rt.disk_executor(), asio::use_awaitable));
    disk_id = std::this_thread::get_id();                             // disk_pool 线程
    co_return;
  });
  EXPECT_NE(net_id, disk_id) << "disk_executor 必须运行于独立线程 (M3 卸载前提)";
}

// audit C9 后: PartFile::f_ 的互斥不再仅靠"disk 线程池恒为单线程"这一契约来保证 —— write_block_async
// 内部现经本 PartFile 专属的 strand 序列化全部磁盘跳转(见 part_file.cpp disk_strand 成员声明处注释 +
// MultiSourceAsyncDiskOffloadSerializedUnderMultiThreadDiskPool 用例, 该用例直接以 8 线程 disk 池验证
// 了这点)。IoRuntime 的 disk_pool 目前仍保持单线程, 但这只是简单性/性能上的选择(避免无谓的线程数),
// 而非正确性前提; 该常量此后即便调大, PartFile 一侧也不会因此产生竞态。断言仍保留(记录当前选择的
// 线程数 + 防止无意改动此常量本身导致行为变化), 但注释不再声称"改 >1 必须先加 strand"(已经加了)。
TEST(Download, DiskPoolIsSingleThreadByContract){
  static_assert(IoRuntime::disk_pool_thread_count == 1);
  EXPECT_EQ(IoRuntime::disk_pool_thread_count, 1u)
    << "disk 池当前保持单线程(简单性/性能选择); PartFile::f_ 的互斥现由其自身 disk_strand 保证, "
       "不再是该值必须恒为 1 的正确性前提(见 MultiSourceAsyncDiskOffloadSerializedUnderMultiThreadDiskPool)";
}

// audit C1 (async 路径): write_block_async 是 MultiSourceDownload 生产主路径实际调用的写入,
// 其 MD4 失败分支必须与 sync write_block 一样重置该 part 记账, 否则生产路径下载的损坏 part 永不可
// 重验。镜像 PartFile.MD4MismatchResetsPartStateForRedownload 的场景, 但走 disk_executor 卸载路径。
TEST(Download, AsyncWriteBlockMD4MismatchResetsPartState){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_async_md4_reset"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  std::vector<std::byte> correct(PART, std::byte(0x11));
  std::vector<std::byte> corrupt(PART, std::byte(0xFF));   // 内容不同 -> 组装后 MD4 与期望不符
  crypto::MD4 m; m.update(correct);
  auto h0 = PartHash::from_bytes(m.finish());              // part 真实期望 hash (仅 correct 能通过)
  IoRuntime rt;
  {
  PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
  const std::size_t nb = static_cast<std::size_t>((PART + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 1) async 写入损坏数据全部块: 末块攒满触发 disk 线程 readback+MD4, 应失败并重置。
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLOCK_SIZE, e = std::min(s+AICH_BLOCK_SIZE, PART);
      auto w = co_await pf.write_block_async(s, e,
                     std::span(corrupt).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)),
                     rt.disk_executor());
      if(b+1 == nb) EXPECT_FALSE(w.has_value()) << "async 末块应触发 MD4 校验并因内容损坏失败";
    }
    EXPECT_FALSE(pf.complete());
    // 2) 状态应被重置: 该 part 全部块重新变为未完成。
    for(std::size_t b=0; b<nb; ++b)
      EXPECT_FALSE(pf.is_block_done(0, b)) << "async: block " << b << " 应在 MD4 失败后被重置";
    EXPECT_EQ(pf.pending_blocks().size(), nb) << "async: MD4 失败后该 part 全部块应重新待下载";
    // 3) async 重下正确数据: 若 part_filled 未归零(bug), 累计永不再等于整 part, MD4 不再触发,
    //    complete() 永久 false —— 本用例捕获的正是生产路径(write_block_async)的该回归。
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLOCK_SIZE, e = std::min(s+AICH_BLOCK_SIZE, PART);
      auto w = co_await pf.write_block_async(s, e,
                     std::span(correct).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)),
                     rt.disk_executor());
      EXPECT_TRUE(w.has_value()) << "async: block " << b << " 重下正确数据应成功";
    }
    EXPECT_TRUE(pf.complete()) << "async 重下正确数据后该 part 应重新通过 MD4 并整体完成";
    co_return;
  });
  }
  std::filesystem::remove_all(dir);
}

TEST(Download, LowIdSourceViaCallback){
  // M3 capstone: LowID source via server callback. MockServer 登录后读到客户端发来的
  // CALLBACKREQUEST(source.id=0x100), 即刻 spawn 一个 MockPeer 主动连 InboundListener
  // 端口并供文件; peer_worker LowID 分支:
  //   callback_request -> listener.accept -> C2CConnection(tcp::socket&&) -> handshake/下载。
  // HighID 直连路径不动, 此测试只覆盖 LowID 回调分支。
  auto mf = make_mock_file(0x33, 0x44);   // 2-part
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  auto lst = ed2k::peer::InboundListener::create(rt.executor(), 0);   // 临时端口
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    // 读到 CALLBACKREQUEST 一帧即触发回调 peer 主动连 listener(修正说明 #2: 用 read_pkt 保留 opcode)
    auto [opcode, payload] = co_await read_pkt(s);
    (void)payload;
    if(opcode != server::op::CALLBACKREQUEST){ co_return; }
    asio::co_spawn(s.get_executor(), [&,kk=lst->local_port()]() -> asio::awaitable<void>{
      tcp::socket c(s.get_executor());
      tcp::endpoint ep(asio::ip::make_address_v4("127.0.0.1"), kk);
      auto [ec] = co_await c.async_connect(ep, asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      co_await serve_full_peer(std::move(c), full, mf.fhash, {mf.h0, mf.h1}, /*send_hello_first=*/true);
      co_return;
    }, asio::detached);
    co_await keep_alive(s); co_return;
  });
  auto tmp = std::filesystem::temp_directory_path()/"ed2k_lowid_cb"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 用真实 ServerConnection 登录到 mock srv, 取得 server_conn(LowID 回调路径需要)
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=lst->local_port();
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;
    // LowID 源: id=0x100(<0x1000000), port=0(回调路径不用 port)
    std::vector<server::SourceEndpoint> srcs = { {0x100u, 0} };
    auto dl = MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::move(srcs))
                .server(sc)
                .listener(*lst)
                .build();
    auto r = co_await dl.run(20000ms, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
}

// P4c-3 M4: >4GiB 边界集成测试。file_size = 4GiB + 2*PART → part 442 整个位于 4GiB 之外
// (442*PART = 4301952000 > 4294967296)。验证 u64 偏移在 BlockAllocator→encode_request_parts_i64
// →PartFile.seekp/write/readback/MD4 全路径不发生 u32 窄化 (D3 根因, P4c-3 spec §3.1)。
// 仅下载 part 442 (满 part 53 块, ~9.7MB); PartFile 稀疏创建 (空文件 rehash_all 快速失败),
// 不实际写 4.3GiB 数据。替代原 RequestPartsI64RoundTrip skip (i64 round-trip 在此真实执行)。
TEST(Download, Beyond4GiBBoundaryRoundTrip){
  constexpr std::uint64_t GIB = std::uint64_t(4)*1024*1024*1024;          // 4 GiB = 4294967296
  std::uint64_t size = GIB + 2*PART;                                       // ~4.31 GiB → 444 parts
  std::size_t boundary_part = static_cast<std::size_t>(GIB / PART) + 1;    // 442, 起点 > 4GiB
  ASSERT_GT(static_cast<std::uint64_t>(boundary_part) * PART, GIB);        // 该 part 起点已超 4GiB
  std::size_t nparts = static_cast<std::size_t>((size + PART - 1) / PART); // 444

  // part 442 真实内容 (满 PART 字节) → MD4 即其 part hash; 其余 part hash 占位 (本测试不下载)。
  std::vector<std::byte> content(PART, std::byte{0x5A});
  crypto::MD4 m; m.update(content); PartHash boundary_hash = PartHash::from_bytes(m.finish());
  std::vector<PartHash> part_hashes(nparts, boundary_hash);
  // file_hash = MD4(所有 part hash 串联) — eD2k 规范; 仅 PartFile 构造需要, 不参与本测试校验。
  m = {}; for(auto& h : part_hashes) m.update(h.bytes());
  FileHash fhash = FileHash::from_bytes(m.finish());

  auto tmp = std::filesystem::temp_directory_path() / "ed2k_beyond4gib";
  auto met_path = std::filesystem::path(tmp.string() + ".part.met");
  std::filesystem::remove(tmp);
  std::filesystem::remove(met_path);
  // 预写 .part.met: 全文件为 gap → try_load_met 成功跳过 rehash_all (否则 444 part × 9.7MB
  // 分配开销 ~18s); 各 part 仍标未完成 (整文件 gap 覆盖每个 part) → 不影响下载/校验路径。
  {
    ed2k::PartFileState st; st.hash = fhash; st.part_hashes = part_hashes;
    st.gaps = {{0, size}};
    auto met_bytes = ed2k::write_part_met(st);
    std::ofstream m(met_path, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(met_bytes.data()), static_cast<std::streamsize>(met_bytes.size()));
  }

  std::size_t blocks = 0;
  std::uint64_t last_end = boundary_part * PART;
  bool boundary_in_gaps = true;   // 默认假设未完成, 循环内由 gaps() 判定
  {
    PartFile pf(tmp, size, fhash, part_hashes);
    ASSERT_TRUE(pf.open_for_write());
    BlockAllocator alloc(size, part_hashes, std::nullopt, pf);
    std::vector<bool> has_part(nparts, false);
    has_part[boundary_part] = true;

    while(auto b = alloc.next_block_for_parts(has_part)){
      auto [part, bip, start, end] = *b;
      EXPECT_EQ(part, boundary_part);
      EXPECT_GT(start, GIB) << "块起始偏移必须 > 4GiB (u32 会溢出为低 32 位)";
      EXPECT_LT(start, end);
      EXPECT_LE(end, (boundary_part + 1) * PART);   // 块绝不跨 part 边界
      EXPECT_GE(start, last_end);                   // 块序单调不减
      last_end = end;

      // 1) I64 编解码 round-trip (原 skip 的承诺): u64 偏移不窄化。
      //    wire 布局 = file_hash(16) + 3×u64 starts(LE) + 3×u64 ends(LE)。
      auto wire = encode_request_parts_i64(fhash, {start,0,0}, {end,0,0});
      ASSERT_GE(wire.size(), 16u + 48u);
      auto rd = [&](std::size_t off){
        std::uint64_t v = 0;
        for(int i=0;i<8;++i) v |= std::uint64_t(std::to_integer<std::uint8_t>(wire[off+i])) << (8*i);
        return v;
      };
      EXPECT_EQ(rd(16), start);        // 第一个 start 原样 (>4GiB 高位非零)
      EXPECT_EQ(rd(16 + 24), end);     // 第一个 end 原样

      // 2) 切片 + 同步写盘 (seekp >4GiB, 稀疏); 内容正确 → part 满时 MD4 通过。
      std::uint64_t off_in_part = start - boundary_part * PART;
      std::vector<std::byte> slice(content.begin() + off_in_part,
                                   content.begin() + off_in_part + (end - start));
      auto wr = pf.write_block(start, end, slice);
      EXPECT_TRUE(wr.has_value()) << (wr ? "" : wr.error().message());
      blocks++;
    }

    // part 442 (>4GiB) 完成 → 不在 gaps() (write_block part 满时 MD4 通过即置 part_done_)。
    auto g = pf.gaps();
    boundary_in_gaps = false;
    std::uint64_t bp_start = boundary_part * PART, bp_end = (boundary_part + 1) * PART;
    for(auto& [gs, ge] : g) if(gs < bp_end && ge > bp_start) boundary_in_gaps = true;
  }  // pf/alloc 析构 → f_ 关闭落盘 (Windows 下 remove 前必须关闭)

  std::size_t expected_blocks = (PART + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE;  // 满 part = 53
  EXPECT_EQ(blocks, expected_blocks);
  EXPECT_FALSE(boundary_in_gaps) << "part 442 (>4GiB) 必须已完成且 MD4 通过";
  EXPECT_GT(std::filesystem::file_size(tmp), GIB) << "文件必须已扩展到 4GiB 之外 (稀疏)";

  std::filesystem::remove(tmp);
  std::filesystem::remove(met_path);
}

// P1 Task 5 (审计 C4): 单源 Download::dispatch_blocks_phase 请求 mock peer —— FILESTATUS 仅
// 声明一个指定 part(boundary_part)可用, 其余全部声明不可用; dispatch_blocks_phase 的
// missing_parts_peer_has 因此只会为这一个 part 发起块请求, 无需为其余 part 准备/传输数据
// (技巧与 Beyond4GiBBoundaryRoundTrip 一致, 但那里绕开了 C2CConnection, 直接摆弄
// BlockAllocator/PartFile; 这里要验证 dispatch_blocks_phase 实际发出的线上请求, 必须经真实
// C2CConnection 往返)。
// 捕获每次收到的 REQUESTPARTS(0x47, 32-bit)/REQUESTPARTS_I64(0xA3, 64-bit)请求的
// (opcode, 解码后按 u64 保留的 start/end)供测试断言。offset 若落在 boundary part 真实内容
// 范围之外(32-bit 回绕会回绕到 <4GiB 的错误位置, 落在其它 part), 只回一段等长占位数据,
// 不越界索引 content —— 该分支纯粹是防御性的, 断言直接读 captured, 不依赖响应数据本身。
struct CapturedPartsRequest { std::uint8_t opcode; std::uint64_t start; std::uint64_t end; };
static asio::awaitable<void> serve_boundary_part_peer(
    tcp::socket s, const FileHash& fhash, const std::vector<PartHash>& part_hashes,
    std::size_t boundary_part, const std::vector<std::byte>& content,
    std::vector<CapturedPartsRequest>& captured) {
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  {
    // FILESTATUS: 仅 boundary_part 一位为 1, 其余为 0 (decode_file_status: bit i = byte[i/8]
    // 的 bit (i%8), LSB-first, 见 c2c_messages.cpp decode_file_status)。其余 443 part 因而
    // 永远不会进入 dispatch_blocks_phase 的 missing 集合, 不需要真实数据。
    codec::ByteWriter w; w.hash16(fhash);
    w.u16(static_cast<std::uint16_t>(part_hashes.size()));
    std::size_t nbytes = (part_hashes.size() + 7) / 8;
    std::vector<std::uint8_t> bits(nbytes, 0);
    bits[boundary_part/8] |= static_cast<std::uint8_t>(1u << (boundary_part%8));
    for(auto b : bits) w.u8(b);
    co_await send_pkt(s, op::FILESTATUS, w.take());
  }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(fhash); w.u16(static_cast<std::uint16_t>(part_hashes.size()));
    for(const auto& p : part_hashes) w.hash16(p);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});  // STARTUPLOADREQ

  const std::uint64_t bstart = static_cast<std::uint64_t>(boundary_part) * PART;
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS 或 REQUESTPARTS_I64
    if(body.empty()) co_return;
    std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
    std::span<const std::byte> pl(body.data()+1, body.size()-1);
    std::array<std::uint64_t,3> starts{}, ends{};
    if(opcode == op::REQUESTPARTS){
      codec::ByteReader r(pl); (void)r.hash16();
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      for(std::size_t i=0;i<3;++i){ starts[i] = rs[i]; ends[i] = re[i]; }
    } else if(opcode == op::REQUESTPARTS_I64){
      codec::ByteReader r(pl); (void)r.hash16();
      for(auto& v : starts) v = r.u64();
      for(auto& v : ends) v = r.u64();
    } else {
      continue;                                          // 其它 opcode 忽略
    }
    // 审计 C6: 单次 REQUESTPARTS(_I64) 最多携带 3 个真实区间(流水线批量请求)——逐个非占位槽位
    // 各捕获一条 CapturedPartsRequest 并各回一个 SENDINGPART(_I64), 使既有断言
    // captured.size()==expected_blocks(53, 一 part 满块数) 不受批量打包影响: 无论生产侧一次
    // REQUESTPARTS 里塞了 1 个还是 3 个真实区间, 这里统计的始终是"总共请求到的块数"。
    for(std::size_t i=0;i<3;++i){
      if(starts[i]==0 && ends[i]==0) continue;
      std::uint64_t s0 = starts[i], e0 = ends[i];
      captured.push_back({opcode, s0, e0});
      std::size_t len = static_cast<std::size_t>(e0 - s0);
      std::vector<std::byte> d;
      if(s0 >= bstart && e0 <= bstart + content.size()){
        std::size_t off = static_cast<std::size_t>(s0 - bstart);
        d.assign(content.begin()+off, content.begin()+off+len);
      } else {
        d.assign(len, std::byte{0});                        // 落在 content 范围外: 安全占位, 不越界
      }
      if(opcode == op::REQUESTPARTS_I64){
        codec::ByteWriter w; w.hash16(fhash); w.u64(s0); w.u64(e0); w.blob(std::span<const std::byte>(d));
        co_await send_pkt(s, op::SENDINGPART_I64, w.take(), proto::eMule);
      } else {
        codec::ByteWriter w; w.hash16(fhash);
        w.u32(static_cast<std::uint32_t>(s0)); w.u32(static_cast<std::uint32_t>(e0));
        w.blob(std::span<const std::byte>(d));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
    }
  }
}

// P1 Task 5 (审计 C4): 单源 Download::dispatch_blocks_phase 对 >4GiB 文件必须使用 64-bit
// REQUESTPARTS_I64 分支(修复前恒用 32-bit REQUESTPARTS —— offset 转 u32 时静默回绕, 落在
// 错误 part 触发静默数据损坏; 修复后与 MultiSourceDownload::pull_blocks_phase 的 large_file
// 分支一致, 按 size>4GiB 选择 64-bit 请求)。
// 构造 4GiB+2*PART 文件(与 Beyond4GiBBoundaryRoundTrip 同一构造), FILESTATUS 仅声明
// boundary_part(起点 4,299,776,000 > 4GiB)可用 —— 其余 443 part 因而被
// missing_parts_peer_has 跳过, 无需真实传输 4.3GiB 数据; 预写 .part.met(gaps=全文件)跳过
// PartFile 构造时的 rehash_all 全量扫描(同一技巧, 见 Beyond4GiBBoundaryRoundTrip 注释)。
// 断言两层:
//   1) 线路层——mock peer 捕获到的每次请求必须是 REQUESTPARTS_I64, 且解码后的 u64 offset
//      必须 >= 4GiB(32-bit 回绕会产生 <4GiB 的错误值, 直接证伪回绕)。
//   2) 落盘层(round-trip)——boundary part 必须真正 MD4 校验通过、从 gaps() 消失: 回绕 bug 会
//      把请求/写入错误地路由到 part 0/1 的中段(既不触发那两个 part 的 MD4, 也永远碰不到
//      boundary_part), 该 part 会永远停留在 gaps() 里。
TEST(Download, SingleSourceBeyond4GiBUsesI64Requests){
  constexpr std::uint64_t GIB = std::uint64_t(4)*1024*1024*1024;          // 4 GiB = 4294967296
  std::uint64_t size = GIB + 2*PART;                                       // ~4.31 GiB → 444 parts
  std::size_t boundary_part = static_cast<std::size_t>(GIB / PART) + 1;    // 442, 起点 > 4GiB
  ASSERT_GT(static_cast<std::uint64_t>(boundary_part) * PART, GIB);
  std::size_t nparts = static_cast<std::size_t>((size + PART - 1) / PART); // 444
  const std::uint64_t bstart = static_cast<std::uint64_t>(boundary_part) * PART;

  std::vector<std::byte> content(PART, std::byte{0x5A});
  crypto::MD4 m; m.update(content); PartHash boundary_hash = PartHash::from_bytes(m.finish());
  std::vector<PartHash> part_hashes(nparts, boundary_hash);   // 其余 part hash 占位(本测试不下载)
  m = {}; for(auto& h : part_hashes) m.update(h.bytes());
  FileHash fhash = FileHash::from_bytes(m.finish());

  auto tmp = std::filesystem::temp_directory_path() / "ed2k_dl_i64_single";
  auto met_path = std::filesystem::path(tmp.string() + ".part.met");
  std::filesystem::remove(tmp);
  std::filesystem::remove(met_path);
  {
    ed2k::PartFileState st; st.hash = fhash; st.part_hashes = part_hashes;
    st.gaps = {{0, size}};
    auto met_bytes = ed2k::write_part_met(st);
    std::ofstream mm(met_path, std::ios::binary | std::ios::trunc);
    mm.write(reinterpret_cast<const char*>(met_bytes.data()), static_cast<std::streamsize>(met_bytes.size()));
  }

  std::vector<CapturedPartsRequest> captured;
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_boundary_part_peer(std::move(s), fhash, part_hashes, boundary_part, content, captured);
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), tmp, fhash, size, SourceEndpoint{0x0100007Fu, peer.port()});
    // 全文件仅 1/444 part 对 peer 可用, pf.complete() 恒为 false —— 不能作为本测试的判据
    // (与 dispatch_blocks_phase 的 32-bit/64-bit 分支是否正确无关), 结果本身仅忽略。
    (void)co_await dl.run(5s);
    co_return;
  });

  std::size_t expected_blocks = (PART + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE;  // 满 part = 53
  ASSERT_FALSE(captured.empty()) << "mock peer 从未收到任何 REQUESTPARTS(_I64) 请求";
  EXPECT_EQ(captured.size(), expected_blocks);
  for(const auto& req : captured){
    EXPECT_EQ(req.opcode, ed2k::peer::op::REQUESTPARTS_I64)
        << "size>4GiB 时必须使用 64-bit REQUESTPARTS_I64, 而非 32-bit REQUESTPARTS(offset 会静默回绕)";
    EXPECT_GE(req.start, GIB) << "解码后的请求偏移已回绕到 4GiB 以下(32-bit narrowing 的典型症状)";
    EXPECT_GE(req.end, GIB);
  }

  {
    PartFile pf(tmp, size, fhash, part_hashes);
    auto g = pf.gaps();
    bool boundary_in_gaps = false;
    for(auto& [gs, ge] : g) if(gs < bstart + PART && ge > bstart) boundary_in_gaps = true;
    EXPECT_FALSE(boundary_in_gaps) << "boundary part (>4GiB) 必须下载完成且 MD4 校验通过 (round-trip)";
  }

  std::filesystem::remove(tmp);
  std::filesystem::remove(met_path);
}

TEST(Download, PartitionHighIdFirstKeepsStableOrder){
  // 服务器 GETSOURCES 顺序不保证 —— LowID 源可能排在 HighID 前, 触发 setup 串行卡死主因。
  // partition 把可直连的 HighID 全部提前, 且同类保持原相对顺序(stable)。
  std::vector<PeerIdentity> v{
    {SourceEndpoint{0x000000FFu, 11}, std::nullopt},  // LowID  (id < 0x1000000)
    {SourceEndpoint{0x0100007Fu, 22}, std::nullopt},  // HighID
    {SourceEndpoint{0x0000026Bu, 33}, std::nullopt},  // LowID
    {SourceEndpoint{0x02000001u, 44}, std::nullopt},  // HighID
  };
  partition_high_id_first(v);
  ASSERT_EQ(v.size(), 4u);
  EXPECT_FALSE(v[0].endpoint.low_id()); EXPECT_EQ(v[0].endpoint.port, 22);  // 第 1 个 HighID
  EXPECT_FALSE(v[1].endpoint.low_id()); EXPECT_EQ(v[1].endpoint.port, 44);  // 第 2 个 HighID
  EXPECT_TRUE(v[2].endpoint.low_id());  EXPECT_EQ(v[2].endpoint.port, 11);  // 第 1 个 LowID
  EXPECT_TRUE(v[3].endpoint.low_id());  EXPECT_EQ(v[3].endpoint.port, 33);  // 第 2 个 LowID
}

// === SX2 源交换(下载方)验收 ===
// 背景: 实测本引擎同一文件只拿到 5 个源, 对照客户端 MotrixNext 有 42 个并能下完 —— 差距的
// 主因之一是本引擎此前只实现了源交换的应答侧(upload_session 会回答别人的 OP_REQUESTSOURCES2),
// 下载侧从不主动问, 源只能来自服务器 GETSOURCES + Kad 两条腿。以下两个用例分别验收"问到的新源
// 真的会被合并并投入下载"与"频率下限确实生效(不会反复追问同一对端)"。

// 只做引荐、自己不供块的 mock 对端: 完成 setup 序列(HELLO/EMULEINFO/FILESTATUS/HASHSET)后,
// 在 SX2 应答里给出 referred 里的源, 随后直接断开(不回 ACCEPTUPLOADREQ, 也不供任何块)。
// 于是整个文件只可能从被引荐的那个对端下完 —— 成为"源交换确实起作用"的强 oracle。
static asio::awaitable<void> serve_sx2_referrer(tcp::socket s, const MockFile& mf,
                                                std::vector<PeerSource> referred){
  HelloInfo h; h.nickname="referrer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
  (void)co_await read_frame(s);                          // HELLO
  co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
  co_await exchange_mule_mock(s, false);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                          // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  // 此刻下载侧发来 SX2 源交换请求: 回一个它还不认识的新源(read_frame_answering_sx2 应答后
  // 返回的就是紧随其后的 REQUESTFILENAME)。
  (void)co_await read_frame_answering_sx2(s, mf.fhash, std::move(referred));
  // 随后对文件请求与上传请求都回 FILEREQANSNOFIL —— 让本对端以 file_not_found 收场。这是
  // is_transient() 判定的 terminal 错误, worker 会立刻彻底放弃本源而不进入退避重连循环。
  // (若改成直接断开, 得到的是 transient 的 connection_closed, worker 会重连 3 次; 而
  // MockPeer::serve 只 accept 一次, 多注册几个处理器又会与首个 accept 竞争、导致握手期就被
  // 空处理器抢走连接。用 terminal 错误收场最干净, 全程只需要一条连接。)
  co_await send_pkt(s, op::FILEREQANSNOFIL, {});       // 应 REQUESTFILENAME
  (void)co_await read_frame(s);                        // STARTUPLOADREQ
  co_await send_pkt(s, op::FILEREQANSNOFIL, {});       // 应 STARTUPLOADREQ
  co_await keep_alive(s);
  co_return;
}

// 验收 1: 唯一的初始源不供块, 只在 SX2 应答里引荐 peerB → 下载必须发现 peerB 并从它下完整个
// 文件。改动前(下载侧从不发 OP_REQUESTSOURCES2)本用例必然失败: 没有任何途径得知 peerB 存在。
TEST(Download, SourceExchangeMergesDiscoveredSourceAndCompletes){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_sx2_merge"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  auto mf = make_mock_file(0x5A, 0xA5);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}); co_return; });
  std::vector<PeerSource> referred{
    PeerSource{0x0100007Fu, peerB.port(), 0, 0, *UserHash::from_hex("22222222222222222222222222222222"), 0}};
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_sx2_referrer(std::move(s), mf, referred); co_return; });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})
                .build();
    // 末两个实参(source_reconnect_backoff / peer_reask_interval)取短值: peerA 断开后其 worker
    // 会走 transient 重连退避, 默认 10 分钟会把用例拖长(功能上不影响, 整文件由 peerB 下完即可
    // 提前唤醒), 短值让用例收敛得干净。
    auto r = co_await dl.run(20s, 3, 3min, 200ms, 200ms);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    download::PartFile pf(path, PART*2, mf.fhash, {mf.h0, mf.h1});
    EXPECT_TRUE(pf.complete());
    co_return;
  });
  std::filesystem::remove_all(dir);
}

// 验收 2: 频率下限。同一对端被重连多次, 但 SX2 只能被问到一次 —— 对照 aMule
// SOURCECLIENTREASKS(src/include/protocol/ed2k/Constants.h:38, 40 分钟)的同端最小重问间隔,
// 我方在 SharedState::sx2_take_slot 里按同一节律限流, 且记账活在 SharedState 而非 worker 协程帧,
// 因此"断线重连拿到全新协程帧"不会重置配额。这正是最容易写错的地方: 若记在帧里, 每次重连都会
// 重新问一遍, 落进 aMule 判定为滥用的高频区间。
TEST(Download, SourceExchangeAsksEachPeerOnlyOnceAcrossReconnects){
  // 目录名必须与 SourceExchangeIsNotThrottledToOnePeerPerFile 不同: 两个用例都写 dir/"out",
  // 而 ctest 默认并行(-j4)会把它们排到同时跑, 于是各自的 part/part.met 互相覆盖 —— 表现为
  // 两个用例随机失败而单独跑都过, 极易被误判为产品代码的竞态。
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_sx2_reconnect"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  // 清掉上一轮的残留: 本用例与上面那个用的 mock 文件内容不同(hash 不同), 留下的 .part.met
  // 会被当成本文件的续传记账读进来。
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  auto mf = make_mock_file(0x31, 0x32);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  std::atomic<int> sx2_requests{0};
  std::atomic<int> connections{0};
  ed2k::test::MockPeer peer(rt.context());
  auto handler = [&](tcp::socket s) -> asio::awaitable<void>{
    const int nth = ++connections;
    HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    (void)co_await read_frame(s);                        // HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
    co_await exchange_mule_mock(s, false);
    (void)co_await read_frame(s);                        // SETREQFILEID
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame(s);                        // HASHSETREQUEST
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u16(2); w.hash16(mf.h0); w.hash16(mf.h1);
      co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
    // 第 1 次连接: 这一步应当先收到 SX2 请求(回空源表)再收到 REQUESTFILENAME, 随后立即断开,
    //              逼 worker 走 transient 重连。
    // 第 2 次连接: 不应再收到任何 SX2 请求 —— 该读点必须直接就是 REQUESTFILENAME; 若引擎违规
    //              重问, read_frame_answering_sx2 会把它计入 sx2_requests, 末尾断言随即失败。
    auto next = co_await read_frame_answering_sx2(s, mf.fhash, {}, &sx2_requests);
    if(nth == 1) co_return;                              // 断开: worker 走 transient 重连
    if(next.empty()) co_return;
    { codec::ByteWriter w; w.hash16(mf.fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    (void)co_await read_frame(s);                        // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});       // 第 2 次连接起正常供块直到下完
    co_await serve_parts_loop(s, full, mf.fhash);
    co_return;
  };
  peer.serve(handler);    // MockPeer::serve 只 accept 一次, 故按预期的连接次数登记两次
  peer.serve(handler);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(20s, 3, 3min, 200ms, 200ms);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(connections.load(), 2) << "用例前提: 至少发生一次重连";
  EXPECT_EQ(sx2_requests.load(), 1) << "同一对端在 40 分钟内只允许被问一次源交换";
  std::filesystem::remove_all(dir);
}

// ============================================================================
// === setup 阶段并发竞速 (P0) ===
// ============================================================================
// 修复前的 setup 是**严格串行**的: 逐个源试 fetch_hashset, 每个最多 kSetupPerSourceTimeout(15s),
// 在某个源成功之前一个 worker 都不会 spawn —— 整个下载零活动, 而 UI 已经显示"正在下载"。
// 源少(2 个)时看不出来; 多服务器取源之后源有 130-180 个, 前面若干个恰好在排队/不响应就是纯干等。
// 实测(vcpkg Release 的 ed2k-tool download, 真实 server.met 8 台 + nodes.dat, 3.3MB 文件):
//   第一次 —— 第一行进度出现在 55.1s(此前零活动), 真正传输只有 13s, 90 秒里 85% 是干等;
//   第二次 —— 第一行进度出现在 223.9s(约等于 15 个源 x 15s, 与串行假设严丝合缝), 到 600s 被掐断
//             时一个字节都没下到。
// 用户侧症状: "很久才开始下载"、"中途出现 0kb"。
//
// 本组用例统一用单 part 极简文件(1000 字节, 跳过 hashset —— size <= PART_SIZE), 让断言只针对
// setup 的调度行为, 不被 19MB 块传输的耗时掩盖。
static constexpr std::uint64_t kSetupRaceFileSize = 1000;

// 供整个极简文件的对端: 握手 -> FILESTATUS(count=0, 单 part 完整源的既有约定) -> 文件名 ->
// ACCEPTUPLOADREQ -> 按 REQUESTPARTS 回块。on_start_upload 在收到 STARTUPLOADREQ 时回调,
// 供反封禁类断言统计"该对端到底收到过几次文件请求"。
// serve_delay: 收到 STARTUPLOADREQ 之后先拖一会儿再放行 —— 用来撑开一个"下载尚未完成"的窗口,
// 好让其它源的 worker 真的走到拨号那一步(否则 1000 字节的单块文件会在几毫秒内被第一个 worker
// 下完, 其余 worker 一进 alloc.complete() 就和平退出, 什么也验不到)。
static asio::awaitable<void> serve_tiny_full_peer(tcp::socket s, FileHash fhash,
                                                  std::vector<std::byte> data,
                                                  std::function<void()> on_start_upload = {},
                                                  std::chrono::milliseconds serve_delay = std::chrono::milliseconds{0}){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);              // udp_port=0: 排队走纯 TCP 被动分支
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  // EOF 必须提前返回, 不能当成"收到了一个空帧": on_start_upload 是反封禁类断言的计数点, 把
  // "对端把 setup 连接关掉了"错记成一次文件请求会凭空制造出根本不存在的越界。
  if((co_await read_frame_answering_sx2(s, fhash)).empty()) co_return;   // SX2(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  if((co_await read_frame(s)).empty()) co_return;        // STARTUPLOADREQ
  if(on_start_upload) on_start_upload();
  if(serve_delay > std::chrono::milliseconds{0}){
    asio::steady_timer hold(s.get_executor());
    hold.expires_after(serve_delay);
    co_await hold.async_wait(asio::use_awaitable);
  }
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for(;;){
    auto body = co_await read_frame(s);                  // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      const std::size_t off = rs[i], len = re[i] - rs[i];
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(data).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// 同上, 但对 STARTUPLOADREQ 永远只回 QUEUERANKING 之后保持沉默(worker 长期停在排队态)。
// 生产里这是 eD2k 的常态: 热门源几乎必然先让你排队。
static asio::awaitable<void> serve_tiny_queued_peer(tcp::socket s, FileHash fhash){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);     // SX2(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                          // STARTUPLOADREQ
  co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(9), proto::eMule);
  co_await keep_alive(s);                                // 之后永远沉默, 但连接保持
  co_return;
}

// TCP 连得上、此后永不应答的"黑洞"对端。socket 由本协程帧持有, 定时器到期前不会关闭, 引擎侧
// 只能靠超时判死 —— 这正是生产里"排在前面的若干个源恰好在排队/半死"的样子。
static asio::awaitable<void> serve_black_hole_peer(tcp::socket s, std::chrono::milliseconds hold){
  asio::steady_timer t(s.get_executor());
  t.expires_after(hold);
  co_await t.async_wait(asio::use_awaitable);
  co_return;
}

// A: setup 必须并发竞速, 不能让排在前面的源吃光整个预算。
// 三个黑洞源排在唯一健康源前面, total_timeout 只给"一个源"的量。
//   串行(修复前): 第一个黑洞就吃满 min(15s, total_timeout) -> setup 预算耗尽 -> 全部失败,
//                 run() 直接报错, 一个字节都没下到。
//   并发(修复后): 四个源同一批探测, 健康源几毫秒就应答并胜出。
TEST(Download, SetupRacesSourcesConcurrentlyInsteadOfBurningTheBudgetOnTheFirstSource){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_setup_race"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x5A));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  constexpr auto kSetupBudget = 1500ms;   // 恰好一个源的量: 串行时第一个黑洞就把它吃光
  std::vector<std::unique_ptr<ed2k::test::MockPeer>> holes;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < 3; ++i){
    holes.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
    holes.back()->serve([](tcp::socket s) -> asio::awaitable<void>{
      co_await serve_black_hole_peer(std::move(s), 30s); co_return; });
    sources.push_back(SourceEndpoint{0x0100007Fu, holes.back()->port()});
  }
  ed2k::test::MockPeer good(rt.context());
  good.serve([fhash, data](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_full_peer(std::move(s), fhash, data); co_return; });
  sources.push_back(SourceEndpoint{0x0100007Fu, good.port()});

  std::chrono::milliseconds elapsed{0};
  bool ok = false;
  const auto t0 = std::chrono::steady_clock::now();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources).build();
    auto r = co_await dl.run(kSetupBudget, 3);
    elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
    ok = r.has_value();
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(ok) << "a healthy source sitting behind three black holes must still win the setup race";
  EXPECT_LT(elapsed, kSetupBudget)
      << "setup must not spend the whole budget probing sources one at a time (took "
      << elapsed.count() << "ms)";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// B: 竞速的败者不得被永久丢弃。
// 修复前 for(i = setup_idx; ...) 只给"胜出者及其之后"的源 spawn worker —— 在 setup 里失败过的
// 源整场下载再也不会被用到, 而 setup 失败在 eD2k 里绝大多数只是"此刻在排队/一时不响应"这种常态;
// 更糟的是它们照样留在 known_sources 里, 后续 GETSOURCES/Kad/SX2 补源全被去重挡掉, 源数只减不增。
// 用例: P0 第一次连接立刻断开(探测快速失败), 第二次起能供整个文件; P1 握手正常(因此赢得 setup)
// 但对 STARTUPLOADREQ 永远只回 QUEUERANKING。只有 P0 也拿到 worker, 文件才下得完。
TEST(Download, SetupRaceLosersStillGetWorkers){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_setup_losers"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x6B));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  // P0: 第 1 次连接立刻断开(setup 探测因此以 connection_closed 快速失败), 第 2 次起正常供块。
  std::atomic<int> p0_conns{0};
  tcp::acceptor a0(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t p0_port = a0.local_endpoint().port();
  asio::co_spawn(rt.context(), [&a0, &p0_conns, fhash, data, &rt]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await a0.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code n; sock.set_option(tcp::no_delay(true), n); }
      const int nth = ++p0_conns;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), nth, fhash, data]() mutable -> asio::awaitable<void>{
          if(nth == 1){ boost::system::error_code ig; sock.close(ig); co_return; }
          co_await serve_tiny_full_peer(std::move(sock), fhash, data);
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  ed2k::test::MockPeer p1(rt.context());
  p1.serve([fhash](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_queued_peer(std::move(s), fhash); co_return; });

  auto stop = std::make_shared<bool>(false);
  bool ok = false;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 兜底: 回归时 P1 会在 kQueueWaitMax(30 分钟)里一直排队, 用 stop 让失败快速可见。
    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(4000ms);
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, p0_port},
                                     SourceEndpoint{0x0100007Fu, p1.port()}})
                .stop_flag(stop)
                .build();
    auto r = co_await dl.run(3000ms, 3);
    ok = r.has_value();
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(ok) << "the source that lost/failed the setup race must still get a worker";
  EXPECT_GE(p0_conns.load(), 2)
      << "the setup loser was never dialled again - it was dropped for the whole download";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}


// C: 并发竞速不得击穿防封禁记账 —— 同一个对端在竞速里只许被拨一次号、只许收到一次文件请求。
// 竞速让 K 个源同时进 fetch_hashset(握手 + OP_SETREQFILEID [+ OP_HASHSETREQUEST]), 其中只有一个
// 能赢。落选者的连接**必须**交给它们各自的 worker 复用(pre_conn), 而不是关掉再重拨: 重拨等于
// 同一对端在几毫秒内收到第二遍握手 + SETREQFILEID, 紧接着还有 STARTUPLOADREQ —— 全落在 eMule
// AddRequestCount 的 MIN_REQUESTTIME(590s)判定窗口里。
// 记账侧的接力: run() 在启动每个探测**之前**就在 FileRequestLedger 里预留该对端的配额(与
// peer_worker 拨号前的 try_reserve 同一协议), 探测结算后才把预留交回给该源的 worker, worker
// 真正发出 STARTUPLOADREQ 时 commit 推进相位。于是 setup 与 worker 走的是同一条时间线。
// 断言: 每个对端整场下载只被 accept 过一次, 且只收到过一次 STARTUPLOADREQ。
TEST(Download, SetupRaceDialsEachPeerOnlyOnceAndAsksForTheFileOnlyOnce){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_setup_onedial"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x4D));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  // MockPeer 只 accept 一次, 数不出"第二次拨号"; 这里用常驻 acceptor 循环逐次计数。
  constexpr int kPeers = 4;
  std::vector<std::shared_ptr<std::atomic<int>>> accepts, file_requests;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < kPeers; ++i){
    accepts.push_back(std::make_shared<std::atomic<int>>(0));
    file_requests.push_back(std::make_shared<std::atomic<int>>(0));
    auto acc = accepts.back();
    auto req = file_requests.back();
    auto a = std::make_shared<tcp::acceptor>(rt.context(),
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    sources.push_back(SourceEndpoint{0x0100007Fu, a->local_endpoint().port()});
    asio::co_spawn(rt.context(), [a, acc, req, fhash, data, &rt]() -> asio::awaitable<void>{
      for(;;){
        auto [ec, sock] = co_await a->async_accept(asio::as_tuple(asio::use_awaitable));
        if(ec) co_return;
        { boost::system::error_code n; sock.set_option(tcp::no_delay(true), n); }
        ++*acc;
        asio::co_spawn(rt.context(),
          [sock = std::move(sock), req, fhash, data]() mutable -> asio::awaitable<void>{
            // 800ms 的放行延迟: 撑开一个足够宽的"尚未完成"窗口, 让落选源的 worker 一定会走到
            // 拨号那一步 —— 复用连接与重新拨号的差别只有在这个窗口里才观测得到。
            co_await serve_tiny_full_peer(std::move(sock), fhash, data, [req]{ ++*req; }, 800ms);
            co_return;
          }, asio::detached);
      }
    }, asio::detached);
  }

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources).build();
    auto r = co_await dl.run(5000ms, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  int total_accepts = 0;
  for(int i = 0; i < kPeers; ++i){
    EXPECT_LE(accepts[i]->load(), 1)
        << "peer #" << i << " was dialled " << accepts[i]->load()
        << " times - a setup probe that loses the race must hand its live connection to that "
           "source's worker, not close it and redial (two handshakes + two OP_SETREQFILEID "
           "milliseconds apart is exactly what eMule's MIN_REQUESTTIME accounting punishes)";
    EXPECT_LE(file_requests[i]->load(), 1)
        << "peer #" << i << " received " << file_requests[i]->load()
        << " OP_STARTUPLOADREQ within one peer_reask_interval";
    total_accepts += accepts[i]->load();
  }
  // 前提: 竞速确实并发探测了全部 4 个源(否则上面的断言是空的)。
  EXPECT_EQ(total_accepts, kPeers)
      << "the setup race must probe every HighID source concurrently, not one at a time";
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// D: 统计口径 —— "worker 数"不是"连接数", 二者必须分别上报。
// 修复前 StatsFn 只有 (known, active_workers) 两个数, 而 UI 把第二个显示成 "Connections"。
// 实际持有 TCP 连接的对端数是 used_peer_connections, 被 max_peer_connections(默认 20)钳住;
// worker 可以有一两百个, 其余全堵在等名额/排队/退避上。用户看到的"180 连接却 0 速度"就是这么来的
// —— 这个数字同时误导了用户和排查者。
// 用例: 6 个"永远排队"的源 + 1 个能供文件的源, 上限 2。排队的源交还名额(F6), 于是
// workers 会到 7 而 connections 始终 <= 2, queued 会明显 > 0。三个数字必须各说各的。
TEST(Download, StatsReportWorkersConnectionsAndQueuedSeparately){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_stats_split"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x7C));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;
  constexpr std::size_t kCap = 2;
  constexpr int kQueuedPeers = 6;

  std::vector<std::unique_ptr<ed2k::test::MockPeer>> qs;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < kQueuedPeers; ++i){
    qs.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
    qs.back()->serve([fhash](tcp::socket s) -> asio::awaitable<void>{
      co_await serve_tiny_queued_peer(std::move(s), fhash); co_return; });
    sources.push_back(SourceEndpoint{0x0100007Fu, qs.back()->port()});
  }
  ed2k::test::MockPeer good(rt.context());
  good.serve([fhash, data](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_full_peer(std::move(s), fhash, data); co_return; });
  sources.push_back(SourceEndpoint{0x0100007Fu, good.port()});

  // 回调在网络线程触发, io_context 就跑在本测试线程上 -> 无并发。
  std::vector<download::DownloadStats> samples;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources)
                .max_peer_connections(kCap)
                .on_stats([&](const download::DownloadStats& s){ samples.push_back(s); })
                .build();
    auto r = co_await dl.run(5000ms, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  ASSERT_FALSE(samples.empty());
  std::size_t max_known = 0, max_workers = 0, max_conn = 0, max_queued = 0;
  for(const auto& s : samples){
    max_known = std::max(max_known, s.known_sources);
    max_workers = std::max(max_workers, s.workers);
    max_conn = std::max(max_conn, s.connections);
    max_queued = std::max(max_queued, s.queued);
  }
  EXPECT_EQ(max_known, static_cast<std::size_t>(kQueuedPeers + 1));
  EXPECT_GE(max_workers, static_cast<std::size_t>(kQueuedPeers))
      << "every source gets a worker";
  // 核心: 真正的连接数受上限约束, 与 worker 数根本不是一回事。允许 +1 的瞬时超出 ——
  // 被 ACCEPTUPLOADREQ 接受的对端是无条件重取名额的(见 kDefaultMaxPeerConnections 注释)。
  EXPECT_LE(max_conn, kCap + 1)
      << "\"connections\" must be the real TCP connection count (capped at max_peer_connections), "
         "not the worker count";
  EXPECT_LT(max_conn, max_workers)
      << "if these two numbers were equal the split would be pointless - this is the very "
         "conflation that made the UI show \"180 connections\" at 0 B/s";
  EXPECT_GE(max_queued, 1u)
      << "sources parked in the peer's upload queue must be visible as such";
  EXPECT_EQ(samples.back().workers, 0u);
  EXPECT_EQ(samples.back().connections, 0u);
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// === 反封禁账本的单元契约 ===
// 账本升到 Session 级(跨任务、跨暂停/恢复存活, 见 file_request_ledger.hpp)之后, 两条性质从
// "无所谓"变成"必须成立":
//   1) "拨号互斥"与"文件请求相位"是两道**不同**的闸。探测(fetch_hashset)只发握手/SETREQFILEID/
//      HASHSETREQUEST, 一个都不进 eMule 的 AddRequestCount, 因此它不该被相位挡住 —— 否则恢复
//      一个刚暂停的任务时, setup 竞速会因为全部源都在冷却期而一个候选都拿不到, 下载直接以
//      connect_failed 失败, 而不是"等相位到期再问"。
//   2) 表必须能自我裁剪。run 级账本活几分钟就随帧消亡, Session 级的要活几天, 每见过一个对端
//      就多一条, 而 due/wait 都是线性扫描。
TEST(Download, FileRequestLedgerSeparatesDialExclusionFromThePhaseGate){
  ed2k::download::FileRequestLedger led;
  const SourceEndpoint a{0x0100007Fu, 1001};
  const SourceEndpoint b{0x0100007Fu, 1002};

  // 没见过的对端 = 从未对它发过文件请求 -> 立即放行。
  EXPECT_TRUE(led.due(a));
  EXPECT_EQ(led.wait(a), 0ms);

  // 发过一次文件请求之后进入冷却, 两条 UDP 路径与 TCP 路径都被挡住。
  EXPECT_TRUE(led.take_slot(a, 10s));
  EXPECT_FALSE(led.due(a));
  EXPECT_GT(led.wait(a), 0ms);
  EXPECT_FALSE(led.take_slot(a, 10s));
  EXPECT_FALSE(led.try_reserve(a));

  // 但拨号照样允许(性质 1), 且同一时刻只许一次(跨任务的拨号互斥)。
  EXPECT_TRUE(led.try_reserve_dial(a));
  EXPECT_FALSE(led.try_reserve_dial(a));
  EXPECT_FALSE(led.due(a));                  // 预留期间相位闸仍关着
  EXPECT_GT(led.wait(a), 0ms);               // 剩余冷却没有被拨号预留重置/延长
  led.release_reservation(a);
  EXPECT_TRUE(led.try_reserve_dial(a));
  led.release_reservation(a);

  // 对一个从未问过的对端拨号: 预留期间别人碰不得, 释放之后相位仍是"立即可发"(拨号不推进相位)。
  EXPECT_TRUE(led.try_reserve_dial(b));
  EXPECT_FALSE(led.due(b));
  led.release_reservation(b);
  EXPECT_TRUE(led.due(b));
}

TEST(Download, FileRequestLedgerPrunesExpiredEntriesButKeepsLiveOnes){
  ed2k::download::FileRequestLedger led;
  const SourceEndpoint expired{0x0100007Fu, 2001};
  const SourceEndpoint live{0x0100007Fu, 2002};
  const SourceEndpoint reserved{0x0100007Fu, 2003};

  EXPECT_TRUE(led.take_slot(expired, 1ms));
  EXPECT_TRUE(led.take_slot(live, 60s));
  EXPECT_TRUE(led.try_reserve_dial(reserved));
  EXPECT_EQ(led.size(), 3u);
  std::this_thread::sleep_for(20ms);

  EXPECT_EQ(led.prune(), 1u);                // 只有已到期且无人预留的那条被丢掉
  EXPECT_EQ(led.size(), 2u);
  // 关键: 被裁掉的条目与"表里从来没有过它"在语义上完全等价。
  EXPECT_TRUE(led.due(expired));
  EXPECT_EQ(led.wait(expired), 0ms);
  EXPECT_FALSE(led.due(live));               // 仍在冷却
  EXPECT_GT(led.wait(live), 0ms);
  EXPECT_FALSE(led.due(reserved));           // 有人正拨号
}

// === 收尾延迟与开局 Kad 阻塞 (实测基线见各用例注释) ===

// 第一次连上就把连接关掉、之后接受连接却永远沉默的对端。
// 用途: 让 setup 探测**快速失败**(于是该源一定拿得到 worker), 而 worker 随后重新拨号时卡死在
// 握手里 —— 这正是生产日志里 "setup failed at connect after 21051ms" 那类源的行为。
static asio::awaitable<void> serve_close_then_hang_acceptor(std::shared_ptr<tcp::acceptor> a,
                                                            std::shared_ptr<std::atomic<int>> conns){
  for(;;){
    auto [ec, sock] = co_await a->async_accept(asio::as_tuple(asio::use_awaitable));
    if(ec) co_return;
    { boost::system::error_code n; sock.set_option(tcp::no_delay(true), n); }
    const int nth = ++*conns;
    asio::co_spawn(a->get_executor(),
      [sock = std::move(sock), nth]() mutable -> asio::awaitable<void>{
        if(nth == 1){ boost::system::error_code ig; sock.close(ig); co_return; }
        co_await serve_black_hole_peer(std::move(sock), 120s);   // 之后永远不回话
        co_return;
      }, asio::detached);
  }
}

// 缺陷 2: 数据下完之后 run() 还要等在飞的对端操作跑满超时才返回。
// 实测(真实 eD2k 网络, 3.3MB 单 part 文件): 34.1s 数据已全部落盘且逐 part MD4 通过, 而
// "download complete" 到 59.8s 才打出 —— 25.7 秒里进度条已满格、任务仍显示"下载中"。
// 机理: run() 的收尾等待要等每一个 worker 退出, 而 worker 卡在**不可打断**的 setup_source_phase
// (connect / handshake / request_file)里, 只能等它自己跑满 peer_op_timeout(生产 30s; Windows 的
// TCP connect 光是 SYN 重传就能吃掉 21s, 日志里那条 21051ms 即是)。
// 用例: 一个健康源几十毫秒下完整个文件, 三个"重连即挂死"的源把 worker 钉在握手上。
// 断言: 从"进度到达 100%"到 run() 返回的间隔必须很小, 而不是一个 peer_op_timeout。
TEST(Download, RunReturnsPromptlyOnceTheFileIsComplete){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_tail_latency"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x3E));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  // peer_op_timeout = min(total_timeout, 30s) —— 挂死的 worker 正是要等满它。
  constexpr auto kBudget = 4000ms;
  constexpr int kHangPeers = 3;
  std::vector<SourceEndpoint> sources;
  std::vector<std::shared_ptr<std::atomic<int>>> conns;
  for(int i = 0; i < kHangPeers; ++i){
    conns.push_back(std::make_shared<std::atomic<int>>(0));
    auto a = std::make_shared<tcp::acceptor>(rt.context(),
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    sources.push_back(SourceEndpoint{0x0100007Fu, a->local_endpoint().port()});
    asio::co_spawn(rt.context(), serve_close_then_hang_acceptor(a, conns.back()), asio::detached);
  }
  ed2k::test::MockPeer good(rt.context());
  good.serve([fhash, data](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_full_peer(std::move(s), fhash, data); co_return; });
  sources.push_back(SourceEndpoint{0x0100007Fu, good.port()});

  const auto t0 = std::chrono::steady_clock::now();
  std::chrono::milliseconds t_complete{-1}, t_return{-1};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources)
                .on_progress([&](std::uint64_t done, std::uint64_t total){
                   if(done >= total && t_complete.count() < 0)
                     t_complete = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - t0);
                 })
                .build();
    auto r = co_await dl.run(kBudget, 3);
    t_return = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  ASSERT_GE(t_complete.count(), 0) << "the file never completed - fixture broken";
  // 前提: 那三个源确实重新拨过号并挂在握手上(否则本用例什么也没测)。
  for(int i = 0; i < kHangPeers; ++i)
    EXPECT_GE(conns[i]->load(), 2) << "hang peer #" << i << " was never redialled by its worker";
  EXPECT_LT((t_return - t_complete).count(), 800)
      << "run() returned " << (t_return - t_complete).count() << "ms after the last byte was "
         "verified (complete at " << t_complete.count() << "ms, returned at " << t_return.count()
      << "ms). Once the file is done nothing in flight can still matter - this is the "
         "progress-bar-full-but-still-downloading report.";
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// 缺陷 2 的第二面(f9b8ae7 点名的新失败模式): 下载完成时仍在飞的 setup 探测成为孤儿, 它们在
// **Session 级**账本里占着的拨号预留必须被归还。漏一条 reserved=true 就是永久的:
// due() 对该对端从此恒为 false, 后续所有任务都再也拨不动它。
// 用例: 三个"连得上但永不应答"的黑洞源(探测一直在飞) + 一个几十毫秒下完整个文件的健康源。
// 文件完成时 setup_probe_adopter 提前退出, 那三条预留就此无人认领。
TEST(Download, OrphanedSetupProbesDoNotLeakDialReservations){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_orphan_reserve"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x2D));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  constexpr int kHoles = 3;
  std::vector<std::unique_ptr<ed2k::test::MockPeer>> holes;
  std::vector<SourceEndpoint> hole_eps;
  std::vector<SourceEndpoint> sources;
  for(int i = 0; i < kHoles; ++i){
    holes.push_back(std::make_unique<ed2k::test::MockPeer>(rt.context()));
    holes.back()->serve([](tcp::socket s) -> asio::awaitable<void>{
      co_await serve_black_hole_peer(std::move(s), 120s); co_return; });
    hole_eps.push_back(SourceEndpoint{0x0100007Fu, holes.back()->port()});
    sources.push_back(hole_eps.back());
  }
  ed2k::test::MockPeer good(rt.context());
  good.serve([fhash, data](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_full_peer(std::move(s), fhash, data); co_return; });
  sources.push_back(SourceEndpoint{0x0100007Fu, good.port()});

  // Session 级账本: 由调用方持有, 活得比这次 run() 长。
  auto ledger = std::make_shared<ed2k::download::FileRequestLedger>();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources)
                .file_request_ledger(ledger)
                .build();
    auto r = co_await dl.run(8000ms, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  for(int i = 0; i < kHoles; ++i){
    EXPECT_TRUE(ledger->due(hole_eps[i]))
        << "black-hole peer #" << i << " is still marked reserved in the session-wide ledger: "
           "its setup probe was orphaned when the file completed and nobody gave the dial "
           "reservation back. reserved=true never expires - this peer is now permanently "
           "unreachable for every future task in this session.";
    EXPECT_EQ(ledger->wait(hole_eps[i]), 0ms)
        << "a probe never sends a file request, so it must not advance the anti-ban phase either";
  }
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// 缺陷 1: 开局那次 Kad find_sources 挡在 setup 竞速之前, 期间一个源都不拨。
// 实测: 4121ms "download start (initial_sources=2)" -> 24124ms "opening Kad lookup ... in 20002ms"
// -> 24124ms "setup race begin"。整整 20.0 秒零活动, 而它等满的是写死的 kKadReaskQueryTimeout,
// 不是"拿够了就返回"(那一轮已经收到 116 个应答)。
// 用例: 一个几十毫秒就能供完整个文件的健康源, 外加一批"不存在的 Kad 联系人"——find_sources 会
// 对每个候选各等满一个 k_search_step_timeout(500ms), 总共约 kDeadKadPeers * 500ms。
// 断言: 进度到达 100% 的时刻必须远早于 Kad 查询自己结束的时刻。
TEST(Download, OpeningKadLookupDoesNotBlockTheSetupRace){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_kad_nonblocking"; std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x1C));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  ed2k::test::MockPeer good(rt.context());
  good.serve([fhash, data](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_tiny_full_peer(std::move(s), fhash, data); co_return; });

  // query_node: 与 Session::run_task 一样是 ephemeral 实例(独立 socket, 自身路由表为空)。
  ed2k::kad::KadNetwork query_node(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = kad_test_id("00000000000000000000000000000009"),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .udp_port = 0,
    .tcp_port = 4665,
    .version = ed2k::kad::kad2_version,
  });
  // 一批没人监听的 UDP 端点: 每个候选让 find_sources 等满一个查询步。
  constexpr int kDeadKadPeers = 8;
  std::vector<ed2k::kad::Contact> peers;
  for(int i = 0; i < kDeadKadPeers; ++i){
    char hex[33];
    std::snprintf(hex, sizeof(hex), "%032x", 0x51000000 + i);
    peers.push_back(ed2k::kad::Contact{
      .id = kad_test_id(hex),
      .ip = *IPv4::from_dotted("127.0.0.1"),
      .udp_port = static_cast<std::uint16_t>(28000 + i),
      .tcp_port = static_cast<std::uint16_t>(28100 + i),
      .version = ed2k::kad::kad2_version,
    });
  }

  const auto t0 = std::chrono::steady_clock::now();
  std::chrono::milliseconds t_complete{-1}, t_return{-1};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, good.port()}})
                .kad_network(query_node)
                .kad_peers(peers)
                .on_progress([&](std::uint64_t done, std::uint64_t total){
                   if(done >= total && t_complete.count() < 0)
                     t_complete = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - t0);
                 })
                .build();
    auto r = co_await dl.run(20s, 3);
    t_return = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  ASSERT_GE(t_complete.count(), 0) << "the file never completed - fixture broken";
  EXPECT_LT(t_complete.count(), 1200)
      << "the first (and only) source was not dialled until the opening Kad lookup finished: "
         "100% progress at " << t_complete.count() << "ms while the lookup alone costs about "
      << (kDeadKadPeers * 500) << "ms (run() returned at " << t_return.count() << "ms). "
         "Kad source discovery must be a background leg, never a gate in front of the setup race.";
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// === wire meter 守卫的支撑 mock(见 WireMeterNeverReachesProgressOrThePartMet) ===
// 单 part 小文件(FILESTATUS part 数写 0 = "整文件都有", 与 serve_small_file_full 同款, 免 hashset),
// 但对**第一批** REQUESTPARTS 的每个区间按 10240 字节子帧下发, 且除该区间最后一个子帧外, 每个
// 子帧都紧接着原样再发一遍。重发帧完全落在已覆盖区间内, consume_block 按"重叠帧"丢弃(见
// c2c_connection.cpp), 但它确实占用了带宽 —— wire meter 正是按线上口径把它一并计入。于是"线上
// 字节"必然显著大于"落盘字节", 这正是检验二者有没有被混为一谈所需要的场景。
// 只重发"非末尾"子帧: 区间的最后一个子帧一到该区间即凑齐, 全部区间齐了 accumulate_blocks 就地
// 结束循环, 尾随的重发帧会不会被读到取决于时序——不重发它, 线上字节才是确定值。
// 第一批之后不再供任何数据: 客户端发来第二批 REQUESTPARTS(这本身就证明第一批已全部写盘并上报过
// 进度)时置位 stop, 让 run() 走取消收尾——那条路径会 save_met(), 从而留下一份可解析的 .part.met。
static asio::awaitable<void> serve_first_batch_with_duplicate_subframes(
    tcp::socket s, const FileHash& fhash, const std::vector<std::byte>& data,
    std::uint64_t& sent_payload_bytes, std::shared_ptr<bool> stop){
  constexpr std::uint32_t kSubFrame = 10240;               // aMule CreateStandardPackets 的标准子帧
  (void)co_await read_frame(s);                            // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);
  (void)co_await read_frame(s);                            // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);        // 单 part: part 数 0 = 整文件都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);       // SX2 交换(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                            // STARTUPLOADREQ
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  bool first_batch = true;
  for(;;){
    auto body = co_await read_frame(s);                    // REQUESTPARTS
    if(body.empty()) co_return;
    if(!first_batch){
      *stop = true;                                        // 第一批已全部落盘 -> 收工
      co_await keep_alive(s); co_return;
    }
    first_batch = false;
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      for(std::uint32_t off = rs[i]; off < re[i]; off += kSubFrame){
        const std::uint32_t end = std::min<std::uint32_t>(off + kSubFrame, re[i]);
        const int copies = (end < re[i]) ? 2 : 1;          // 末尾子帧不重发, 理由见函数头注释
        for(int c=0;c<copies;++c){
          codec::ByteWriter w; w.hash16(fhash); w.u32(off); w.u32(end);
          w.blob(std::span<const std::byte>(data).subspan(off, end - off));
          sent_payload_bytes += (end - off);
          co_await send_pkt(s, op::SENDINGPART, w.take());
        }
      }
    }
  }
}

// === 红线守卫: wire meter 只喂速率表, 绝不进进度、绝不进 .part.met ===
// wire meter(线上字节计数器)按线上口径计数, 因此**可以**大于真正落盘的字节 —— 空闲超时丢弃未
// 凑齐的区间、重叠/间隙帧被弃、AICH 校验失败、整 part MD4 重置, 都会让线上字节白流。正因为它
// 允许虚高, 它一旦渗进进度或续传记账就是灾难: 进度虚高只是难看, 而 .part.met 若声称下过其实
// 没下过的块, 续传时会按块位图跳过它们 —— 数据文件里留下永久空洞, 最后 MD4 判失败, 用户得整个
// 重下。
// 本用例把这条纪律做成断言。场景: 对端把每个(非末尾)子帧多发一遍, 重发帧被 consume_block 当
// 重叠帧丢弃, 于是线上字节接近落盘字节的两倍; 第一批三个块正常落盘后取消, 留下 .part.met。
//   (1) 上报的进度只按整块(184320)前进, 终值 = 真正落盘的三块, 与线上字节无关;
//   (2) 取消收尾写下的 .part.met 记的完成量同样等于那三块, 而不是线上字节。
// 两条一起把"线上字节 -> 进度 -> 持久化"这条路堵死: 任何把 wire meter 引进进度上报点
// (SharedState::sync_progress)或引进块位图(PartFile::block_done)的改动都会被抓住。
TEST(Download, WireMeterNeverReachesProgressOrThePartMet){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_wire_meter_guard";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  // 四个 AICH 块的单 part 文件: 一批 REQUESTPARTS 最多带三个块(见
  // PullBlocksPhasePipelinesThreeBlocksPerRequestParts), 故第一批 = 块 0..2, 第四块永远缺 ->
  // part 凑不满 -> 不做 MD4 -> 记账停在"块级"上, 正是 .part.met 里能被检验的形态。
  constexpr std::uint64_t kSize = static_cast<std::uint64_t>(AICH_BLOCK_SIZE) * 4;
  constexpr std::uint64_t kLanded = static_cast<std::uint64_t>(AICH_BLOCK_SIZE) * 3;
  std::vector<std::byte> data(static_cast<std::size_t>(kSize), std::byte(0x3C));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());

  IoRuntime rt;
  auto stop = std::make_shared<bool>(false);
  std::uint64_t sent_payload_bytes = 0;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_first_batch_with_duplicate_subframes(std::move(s), fhash, data,
                                                        sent_payload_bytes, stop);
    co_return; });

  auto wire = std::make_shared<std::uint64_t>(0);
  std::vector<std::uint64_t> progress;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .stop_flag(stop)
                .wire_meter(wire)
                .on_progress([&](std::uint64_t done, std::uint64_t){ progress.push_back(done); })
                .build();
    auto r = co_await dl.run(20s, 3);
    EXPECT_FALSE(r.has_value()) << "the fourth block is never served, the run cannot succeed";
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::cancelled));
    co_return;
  });

  // 场景前提: 线上字节确实大于落盘字节(否则下面两条断言没有分辨力)。
  EXPECT_EQ(*wire, sent_payload_bytes)
      << "the wire meter must count every data subframe that arrived, duplicates included";
  EXPECT_GT(*wire, kLanded)
      << "fixture broken: the duplicated subframes did not make the wire exceed the disk";

  // (1) 进度: 只按整块前进, 终值 = 真正落盘的三块。
  ASSERT_FALSE(progress.empty()) << "no block was ever written - fixture broken";
  std::uint64_t prev = 0;
  for(std::uint64_t v : progress){
    EXPECT_EQ(v % AICH_BLOCK_SIZE, 0u)
        << "progress advanced by a non-block amount (" << v << "): the only progress accumulator "
           "is a whole 184320-byte block written to disk, so anything at the ~10240-byte wire "
           "granularity means the speed counter leaked into the progress path";
    EXPECT_GE(v, prev) << "progress went backwards";
    prev = v;
  }
  EXPECT_EQ(progress.back(), kLanded)
      << "reported progress must equal the bytes that actually landed, not the " << *wire
      << " bytes that crossed the wire";

  // (2) .part.met: 记的完成量同样是落盘真值。
  const auto met_path = std::filesystem::path(path.string() + ".part.met");
  ASSERT_TRUE(std::filesystem::exists(met_path)) << "the cancel path must persist resume state";
  std::vector<char> raw;
  {   // 读完立刻关闭: 句柄留到函数末尾会让下面的 remove_all 撞上 Windows 的共享冲突。
    std::ifstream mf(met_path, std::ios::binary);
    raw.assign((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());
  }
  auto st = ed2k::parse_part_met(std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
  ASSERT_TRUE(st.has_value());
  EXPECT_EQ(st->size, kSize);
  EXPECT_EQ(st->hash, fhash);
  // met 记录的"已完成字节" = 整 part 完成的部分(size 减去 gaps 覆盖的长度) + 未完成 part 的块
  // 位图(E1)。本文件恰好 4 个整块, 故每个置位的块就是一整块。
  std::uint64_t gap_bytes = 0;
  for(const auto& g : st->gaps) gap_bytes += g.second - g.first;
  std::uint64_t met_done = kSize - gap_bytes;
  for(const auto& pb : st->partial_blocks)
    for(std::uint8_t b : pb.second) if(b) met_done += AICH_BLOCK_SIZE;
  EXPECT_EQ(met_done, kLanded)
      << ".part.met must record what landed on disk (" << kLanded << " bytes), not what crossed "
         "the wire (" << *wire << " bytes) - a met that claims more than was written makes resume "
         "skip blocks that were never downloaded";
  EXPECT_LT(met_done, *wire) << "fixture broken: the met cannot be checked against an equal wire";
  std::filesystem::remove_all(dir);
}

// === 进度真值守卫的支撑 mock: 单 part 文件, 可对某个块偏移恒供毒数据 ===
// 与 serve_full_peer 的差别只有两点: FILESTATUS 的 part 数写 0(= 整文件都有, 单 part 免 hashset),
// 以及 poison_off 命中的那个区间回毒字节而非真实内容(于是该 part 凑满时 MD4 必然不符)。
// poison_off < 0 = 全程供真实内容。
static asio::awaitable<void> serve_single_part_maybe_poisoned(
    tcp::socket s, const FileHash& fhash, const std::vector<std::byte>& data,
    std::int64_t poison_off, const std::vector<std::byte>& poison){
  (void)co_await read_frame(s);                            // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  co_await exchange_mule_mock(s, false, 0);
  (void)co_await read_frame(s);                            // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);        // count=0: 完整共享单 part 文件
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);       // SX2 交换(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                            // STARTUPLOADREQ
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for(;;){
    auto body = co_await read_frame(s);                    // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      const std::size_t off = static_cast<std::size_t>(rs[i]);
      const std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      if(poison_off >= 0 && static_cast<std::int64_t>(off) == poison_off)
        w.blob(std::span<const std::byte>(poison).subspan(0, len));
      else
        w.blob(std::span<const std::byte>(data).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// === 红线守卫(1/2): 进度只报"盘上已认可的字节", 整 part 被 MD4 判坏后必须如实回落 ===
// 背景: PartFile 在整 part 的 MD4 不符时 reset_part —— 该 part 已落盘的字节全部作废、全部块退回
// 待下载(见 part_file.cpp audit C1), 盘上那些字节从此不再被任何记账认可。修复前 bytes_done 只有
// 一个入口(每写成功一块就 += 块长), 重置时没有任何抵扣, 于是同一批字节被重下时**再累加一次**:
// 一次 run 内只要坏过一个 part, 进度就比真实落盘量高出约一个 PART_SIZE 且本轮永不自愈; 逼近结尾
// 时 bytes_done >= total_size, 消费方据此算出的百分比/ETA 全错, 而且"进度还在涨 => 没卡住"的停滞
// 判据也会被这段重下期间平稳上涨的假进度骗过 —— 偏偏那正是最需要报警的时刻。
// 本用例的口径: 整个 run 期间任何一次上报都不得超过 total_size, 且重置之后必须真的**回落**
// (回落是真话: 那些字节确实不再算数; 绝不能为了"进度条不倒退"而夹取)。
// 场景与 CorruptPartIsFullyRedownloadedAfterMd4Failure 同一 fixture(单 part、恰 3 整块): A 对块2
// 恒供毒数据 -> 整 part MD4 失败 -> 重置(此刻真值 = 0 字节) -> A 以 block_corrupt 退出; 周期重问
// 把干净的 B 补进来重下整个 part -> 成功。
TEST(Download, ProgressFallsBackToDiskTruthAfterPartReset){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_progress_after_reset";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");

  constexpr std::uint64_t kBlk = AICH_BLOCK_SIZE;
  constexpr std::uint64_t kFileSize = 3 * kBlk;            // 单 part, 恰 3 整块
  constexpr std::int64_t kPoisonOff = static_cast<std::int64_t>(2 * kBlk);
  std::vector<std::byte> data(static_cast<std::size_t>(kFileSize), std::byte(0x11));
  crypto::MD4 m; m.update(data);
  auto fhash = FileHash::from_bytes(m.finish());
  std::vector<std::byte> poison(static_cast<std::size_t>(kBlk), std::byte(0xEE));

  IoRuntime rt;
  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_single_part_maybe_poisoned(std::move(s), fhash, data, kPoisonOff, poison);
    co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_single_part_maybe_poisoned(std::move(s), fhash, data, -1, poison);
    co_return; });
  // mock 搜索服务器: 每次 GETSOURCES 都只回 B, 让周期重问在 A 因 block_corrupt 终止后把 B 补进来。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);                  // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  std::vector<std::uint64_t> progress;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kFileSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerA.port()}})   // 仅 A, B 靠周期重问加入
                .server(sc)
                .on_progress([&](std::uint64_t done, std::uint64_t){ progress.push_back(done); })
                .build();
    auto r = co_await dl.run(15s, 3, 50ms, kSourceReconnectBackoff);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  ASSERT_FALSE(progress.empty()) << "no progress was ever reported - fixture broken";
  for(std::uint64_t v : progress)
    EXPECT_LE(v, kFileSize)
        << "reported progress (" << v << ") exceeded the file size (" << kFileSize << "): the bytes "
           "of the reset part were counted twice - once before the MD4 verdict and once when they "
           "were redownloaded";
  EXPECT_EQ(progress.back(), kFileSize) << "the finished download must end on the full size";
  bool fell_back = false;
  for(std::size_t i = 1; i < progress.size(); ++i)
    if(progress[i] < progress[i-1]){ fell_back = true; break; }
  EXPECT_TRUE(fell_back)
      << "after the whole part was reset not a single byte of it is still accounted for, so the "
         "reported progress must drop back - progress going backwards is the truth here, not a "
         "glitch to be smoothed over";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), kFileSize);
  std::filesystem::remove_all(dir);
}

// === 红线守卫(2/2): 重置之后, 上报的进度必须与 .part.met 记的完成量一致 ===
// bytes_done 声称的语义是"已落盘、能持久化、下次 run 由 pf 的块级记账重算得对得上的真值"
// (见 download.cpp SharedState::bytes_done 注释)。累加式记账让它在整 part 被重置后与 .part.met
// 发散: met 立刻被 reset_part 改写成"该 part 一块没下", 而 bytes_done 仍记着那 9.28MiB。用户看到
// 的就是"暂停/恢复之后进度凭空退了一大截"——退的那一下才是真值, 退之前的才是谎。
// 场景: 2-part 文件, 对端把 part1 的字节全部换成毒数据(part0 供真实内容)。part0 正常通过 MD4;
// part1 凑满即 MD4 失败 -> 整 part 重置 -> 该源以 block_corrupt 终止 -> 无其它源, run 以失败收尾
// (收尾处 save_met)。此刻两边的真值都只有 part0 的 PART 字节。
TEST(Download, ProgressAgreesWithThePartMetAfterPartReset){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_progress_met_agreement";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");

  auto mf = make_mock_file(0x11, 0x22);                    // 2-part, hashset = {h0, h1}
  std::vector<std::byte> served;                           // 对端供出的字节: part0 真实, part1 全毒
  served.insert(served.end(), mf.d0.begin(), mf.d0.end());
  served.insert(served.end(), static_cast<std::size_t>(PART), std::byte(0xEE));   // 与 mf.h1 不符
  const std::uint64_t kSize = 2 * PART;

  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_full_peer(std::move(s), served, mf.fhash, std::vector<PartHash>{mf.h0, mf.h1});
    co_return; });

  std::vector<std::uint64_t> progress;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(mf.fhash).size(kSize).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .on_progress([&](std::uint64_t done, std::uint64_t){ progress.push_back(done); })
                .build();
    auto r = co_await dl.run(60s, 3);
    EXPECT_FALSE(r.has_value()) << "part 1 is never served correctly, the run cannot succeed";
    co_return;
  });

  ASSERT_FALSE(progress.empty()) << "no progress was ever reported - fixture broken";
  for(std::uint64_t v : progress) EXPECT_LE(v, kSize) << "reported progress exceeded the file size";

  const auto met_path = std::filesystem::path(path.string() + ".part.met");
  ASSERT_TRUE(std::filesystem::exists(met_path)) << "the failure path must persist resume state";
  std::vector<char> raw;
  {   // 读完立刻关闭: 句柄留到函数末尾会让下面的 remove_all 撞上 Windows 的共享冲突。
    std::ifstream mfile(met_path, std::ios::binary);
    raw.assign((std::istreambuf_iterator<char>(mfile)), std::istreambuf_iterator<char>());
  }
  auto st = ed2k::parse_part_met(std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
  ASSERT_TRUE(st.has_value());
  // met 记录的"已完成字节" = 整 part 完成的部分(size 减去 gaps 覆盖的长度) + 未完成 part 的块位图。
  std::uint64_t gap_bytes = 0;
  for(const auto& g : st->gaps) gap_bytes += g.second - g.first;
  std::uint64_t met_done = kSize - gap_bytes;
  for(const auto& pb : st->partial_blocks)
    for(std::uint8_t b : pb.second) if(b) met_done += AICH_BLOCK_SIZE;
  EXPECT_EQ(met_done, PART)
      << "fixture broken: part 0 must be the only thing the met still credits";
  EXPECT_EQ(progress.back(), met_done)
      << "the last reported progress (" << progress.back() << ") must equal what .part.met credits ("
      << met_done << "): they are two views of the same block-level accounting, and a resume that "
         "disagrees with the running task is exactly the progress-jumped-backwards bug users see";
  std::filesystem::remove_all(dir);
}

// === A (async 路径): 磁盘写失败必须被检测到 ===
// write_block_async 是 MultiSourceDownload 生产主路径实际调用的写入 —— sync write_block 修好而
// 这条不修, 等于该 bug 在生产上依然存在。镜像 PartFile.WriteFailureIsReportedAndDoesNotMarkBlockDone,
// 但走 disk_executor 卸载路径(写盘发生在 disk 线程, 记账发生在网络线程, 二者之间隔着两次 post)。
TEST(Download, AsyncWriteFailureIsReportedAndDoesNotMarkBlockDone){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_async_disk_fail";
  std::filesystem::remove_all(dir);                       // 刻意**不**创建: 父目录必须不存在
  auto path = dir/"missing_parent"/"f";
  std::vector<std::byte> data(PART, std::byte(0x11));
  crypto::MD4 m; m.update(data);
  auto h0 = PartHash::from_bytes(m.finish());
  IoRuntime rt;
  {
  PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
  ASSERT_FALSE(pf.open_for_write()) << "用例前提: 该路径必须打不开, 否则测的不是磁盘失败";
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto w = co_await pf.write_block_async(0, AICH_BLOCK_SIZE,
                 std::span(data).subspan(0, static_cast<std::size_t>(AICH_BLOCK_SIZE)),
                 rt.disk_executor());
    EXPECT_FALSE(w.has_value()) << "async 写盘失败必须如实返回错误, 不得静默当成功";
    if(!w) EXPECT_EQ(w.error(), make_error_code(errc::disk_error))
        << "必须与 block_corrupt 区分开: 磁盘故障不该归咎于源";
    EXPECT_FALSE(pf.is_block_done(0, 0)) << "async: 写盘没成功却把块记为已完成";
    EXPECT_EQ(pf.done_bytes(), 0u) << "async: 一个字节都没落盘, 进度不得上涨";
    co_return;
  });
  }
  std::filesystem::remove_all(dir);
}

// ============================================================================
// 按 opcode 分派的 mock 对端(本节新用例共用)
// ----------------------------------------------------------------------------
// 既有的 serve_* 系列都写死了帧序列(HELLO -> FILESTATUS -> HASHSET -> FILENAME -> ...)。对
// "下载方到底问没问某一帧"这类判据, 写死序列是致命的: 被测行为一旦少问/多问一帧, mock 就会把
// 下一帧当成它正在等的那一帧去应答, 整个会话错位, 于是测出来的失败原因与被测缺陷毫无关系。
// 本 helper 按 opcode 分派, 少问多问都不错位, 并如实统计"某类请求被问了几次"。
struct DispatchingPeerOptions {
  std::vector<PartHash> hashset;          // 非空 = 应答 HASHSETREQUEST; 空 = 收到也不答
  std::optional<AICHHash> aich_master;    // 有值 = 应答 AICHFILEHASHREQ + AICHREQUEST
  bool aich_answer_failed = false;        // AICHREQUEST 回 eMule "生成不出恢复数据"的 16 字节形态
  bool plain_edonkey_hello = false;       // HELLOANSWER 不带任何 eMule 能力标签(纯 eDonkey 老客户端)
  std::atomic<int>* hashset_requests = nullptr;
  std::atomic<int>* aich_master_requests = nullptr;
};
// 纯 eDonkey 客户端的 HELLOANSWER: user_hash + client_id + port + tagcount=0。
// 没有 CT_EMULE_MISCOPTIONS1 就没有 AICH 版本位 -> decode_hello_answer 给出 supports_aich=false,
// 这正是 C4 要覆盖的对端形态(而 encode_hello 恒通告 aich=1, 用它构造不出这种对端)。
static std::vector<std::byte> plain_edonkey_hello_answer(const UserHash& uh, std::uint16_t port){
  codec::ByteWriter w; w.hash16(uh); w.u32(1); w.u16(port); w.u32(0);
  return w.take();
}
static asio::awaitable<void> serve_dispatching_peer(tcp::socket s, std::vector<std::byte> full,
                                                    FileHash fhash, DispatchingPeerOptions opt){
  using namespace ed2k::peer;
  const auto uh = *UserHash::from_hex("00112233445566778899aabbccddeeff");
  (void)co_await read_frame(s);                          // HELLO
  if(opt.plain_edonkey_hello){
    co_await send_pkt(s, op::HELLOANSWER, plain_edonkey_hello_answer(uh, 4662));
  } else {
    HelloInfo h; h.nickname="peer"; h.user_hash=uh;
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
  }
  co_await exchange_mule_mock(s, false);
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()){ co_await keep_alive(s); co_return; }
    const std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
    std::span<const std::byte> pl(body.data()+1, body.size()-1);
    if(opcode == op::SETREQFILEID){
      // count=0 = 对端拥有整文件(aMule 对完整共享文件的写法, 见 normalize_file_status_parts)。
      codec::ByteWriter w; w.hash16(fhash); w.u16(0);
      co_await send_pkt(s, op::FILESTATUS, w.take());
      continue;
    }
    if(opcode == op::HASHSETREQUEST){
      if(opt.hashset_requests) ++*opt.hashset_requests;
      if(opt.hashset.empty()) continue;                  // 不该被问到: 如实沉默, 让判据落在计数上
      codec::ByteWriter w; w.hash16(fhash);
      w.u16(static_cast<std::uint16_t>(opt.hashset.size()));
      for(const auto& p : opt.hashset) w.hash16(p);
      co_await send_pkt(s, op::HASHSETANSWER, w.take());
      continue;
    }
    if(opcode == op::MULTIPACKET){                       // SX2 源交换: 回空源集
      codec::ByteReader r(pl);
      (void)r.hash16();
      std::uint8_t requested_version = 4;
      if(r.u8() == op::REQUESTSOURCES2){ requested_version = r.u8(); (void)r.u16(); }
      co_await send_pkt(s, op::ANSWERSOURCES2,
                        encode_answer_sources2(fhash, {}, std::min<std::uint8_t>(requested_version, 4)),
                        proto::eMule);
      continue;
    }
    if(opcode == op::REQUESTFILENAME){
      codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take());
      continue;
    }
    if(opcode == op::STARTUPLOADREQ){
      co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
      continue;
    }
    if(opcode == op::AICHFILEHASHREQ){
      if(opt.aich_master_requests) ++*opt.aich_master_requests;
      if(!opt.aich_master) continue;
      codec::ByteWriter w; w.hash16(fhash); w.hash20(opt.aich_master->bytes());
      co_await send_pkt(s, op::AICHFILEHASHANS, w.take(), proto::eMule);
      continue;
    }
    if(opcode == op::AICHREQUEST){
      if(!opt.aich_master) continue;
      codec::ByteReader r(pl); (void)r.hash16();
      std::uint16_t part_index = r.u16();
      auto echoed_master = r.hash20();
      if(opt.aich_answer_failed){
        // eMule 生成不出 recovery data 时的标准应答: **只含 file_hash 的 16 字节**。
        codec::ByteWriter w; w.hash16(fhash);
        co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
        continue;
      }
      const auto proof = recovery_for(full, part_index);
      codec::ByteWriter w; w.hash16(fhash); w.u16(part_index); w.hash20(echoed_master);
      w.u16(static_cast<std::uint16_t>(proof.size()));
      for(const auto& p : proof){ w.u16(static_cast<std::uint16_t>(p.identifier)); w.hash20(p.hash); }
      w.u16(0);
      co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
      continue;
    }
    if(opcode == op::REQUESTPARTS){
      codec::ByteReader r(pl); (void)r.hash16();
      std::array<std::uint32_t,3> rs{}, re{};
      for(auto& v : rs) v = r.u32();
      for(auto& v : re) v = r.u32();
      if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
      for(std::size_t i=0;i<3;++i){
        if(rs[i]==0 && re[i]==0) continue;
        codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
        w.blob(std::span<const std::byte>(full).subspan(rs[i], re[i]-rs[i]));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
      continue;
    }
    // 其它 opcode 忽略
  }
}
// Red 变体(aMule/eMule 的 eD2k 哈希)对**恰为 PART_SIZE 整数倍**的文件在末尾追加一个空尾 part
// MD4(""), 于是 file_hash = MD4(全部 part MD4 拼接 || MD4("")) —— 与 part 0 的 MD4 不相等。
// 见 hash/ed2k_hasher.cpp:16-23 与 aMule ED2KPartHashCount(size/PARTSIZE + 1)。
struct RedHashset { std::vector<PartHash> hashes; FileHash file_hash; };
static RedHashset red_hashset_for(const std::vector<std::byte>& full){
  RedHashset out;
  crypto::MD4 concat;
  for(std::uint64_t off = 0; off < full.size(); off += PART){
    const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(PART, full.size() - off));
    crypto::MD4 m; m.update(std::span<const std::byte>(full).subspan(static_cast<std::size_t>(off), take));
    out.hashes.push_back(PartHash::from_bytes(m.finish()));
  }
  { crypto::MD4 empty; out.hashes.push_back(PartHash::from_bytes(empty.finish())); }   // Red 空尾 part
  for(const auto& h : out.hashes) concat.update(h.bytes());
  out.file_hash = FileHash::from_bytes(concat.finish());
  return out;
}

// === P0-2 (P0/wrong): 文件大小恰为 PART_SIZE 整数倍时必须请求 hashset ===
// 修复前 fetch 路径的守卫是 `size > PART_SIZE`, 于是恰整数倍的文件被当成单 part 文件跳过
// hashset, PartFile 自合成 {file_hash} 当 part 0 的期望值 —— 而 file_hash 是 Red 变体的两级
// MD4, 与 part 0 的 MD4 不等: part 0 一凑满就"校验失败" -> reset_part -> 整 part 重下,
// 每轮烧 9.28MB 的无限循环, 文件永远下不完。
// 判据: 对端确实收到了 HASHSETREQUEST, 且下载正常完成、盘上长度与源数据一致。
static void run_exact_multiple_case(std::uint64_t size, const char* tag){
  auto dir = std::filesystem::temp_directory_path()/(std::string("ed2k_dl_exact_")+tag);
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x5C));
  for(std::size_t i=0;i<full.size();i+=4096) full[i] = std::byte(i & 0xFF);   // 避免全同字节
  const auto red = red_hashset_for(full);
  ASSERT_FALSE(red.file_hash == red.hashes[0])
      << tag << ": 用例前提 —— 整数倍文件的 file_hash 必须不等于 part 0 的 MD4";

  std::atomic<int> hashset_requests{0};
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    DispatchingPeerOptions opt;
    opt.hashset = red.hashes;
    opt.hashset_requests = &hashset_requests;
    co_await serve_dispatching_peer(std::move(s), full, red.file_hash, opt);
    co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(red.file_hash).size(size).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(30s, 3);
    EXPECT_TRUE(r.has_value()) << tag << ": " << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(hashset_requests.load(), 1)
      << tag << ": size 恰为 PART_SIZE 整数倍的文件**有** hashset(aMule ED2KPartHashCount = "
                "size/PARTSIZE + 1 >= 2), 必须请求它 —— 不请求就只能拿 file_hash 当 part 0 的期望值";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), size);
  std::filesystem::remove_all(dir);
}
TEST(Download, ExactOnePartSizeMultipleRequestsHashsetAndCompletes){
  run_exact_multiple_case(PART, "1x");
}
TEST(Download, ExactTwoPartSizeMultipleRequestsHashsetAndCompletes){
  run_exact_multiple_case(PART*2, "2x");
}

// === P0-3 的下载侧: <=AICH_BLOCK_SIZE 的文件必须整段跳过 AICH ===
// 这类文件的 AICH 树退化成"只有根", 唯一的叶就是根本身(ident==1), 而 recovery data 按协议
// 从不携带 ident==1 -> AICHChecker::verify_block 对它们**结构性恒假**(见 aich_checker.hpp
// applicable())。不门住的话每个源的首块都"校验失败", 重试耗尽后按 block_corrupt 弃源, 轮完
// 所有源整场下载失败 —— 即"<=180KB 且链接带 h= 的文件必然下载失败"。
// 判据: 一个 AICHFILEHASHREQ 都不该发出(对端**会**如实应答, 所以这条判据只可能被实现改变),
// 且下载正常完成(降级到 part-hash MD4 兜底)。
TEST(Download, FileSmallerThanOneAichBlockSkipsAichNegotiationEntirely){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_single_block";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = AICH_BLOCK_SIZE - 4320;      // 单 part 单块
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x3B));
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());    // 单 part 文件: file_hash 即 part hash
  const AICHHash root = aich_hash_bytes(full);

  std::atomic<int> aich_master_requests{0};
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    DispatchingPeerOptions opt;
    opt.aich_master = root;                               // 对端完全支持 AICH 并会如实应答
    opt.aich_master_requests = &aich_master_requests;
    co_await serve_dispatching_peer(std::move(s), full, fhash, opt);
    co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(10s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_EQ(aich_master_requests.load(), 0)
      << "file_size <= AICH_BLOCK_SIZE 时 AICHChecker::applicable() 为假, 整个 AICH 流程(协商 + "
         "逐块 verify)必须在协商这一步就被门住 —— 否则每个源的首块都会'校验失败'并被当成坏源丢弃";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), size);
  std::filesystem::remove_all(dir);
}

// === C4: 对端没通告 AICH 能力时不得发 AICHFILEHASHREQ ===
// 修复前只要链接带 h= 就对**每个**源发一遍并 pump 满 timeout, 而调用点在拿到上传槽**之后**——
// 纯 eDonkey/旧客户端源于是"槽已授予却 30 秒不发第一个块请求", 对端多半先把槽收回去了。
// HELLO 里解析出来的 supports_aich 此前全仓库无任何使用点。
// 本用例的对端 HELLOANSWER 不带任何 eMule 能力标签(supports_aich=false), 文件大于一个 AICH
// 块(applicable() 为真), 所以唯一能解释"没发 AICHFILEHASHREQ"的就是这条能力判据。
TEST(Download, PeerWithoutAichCapabilityIsNotAskedForMasterHash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_no_capability";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = AICH_BLOCK_SIZE * 2;         // > 一个 AICH 块 -> applicable() 为真
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x71));
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());
  const AICHHash root = aich_hash_bytes(full);

  std::atomic<int> aich_master_requests{0};
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    DispatchingPeerOptions opt;
    opt.plain_edonkey_hello = true;                       // 不通告 AICH(也不通告 SX2)
    opt.aich_master = root;                               // 真被问到也会答 -> 判据只可能来自实现
    opt.aich_master_requests = &aich_master_requests;
    co_await serve_dispatching_peer(std::move(s), full, fhash, opt);
    co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(10s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_EQ(aich_master_requests.load(), 0)
      << "对端 HELLO 的 misc-options1 里 AICH 版本位为 0 = 它不支持 AICH; 仍然发 AICHFILEHASHREQ "
         "只会让已经拿到的上传槽白等一整个 per-op 超时";
  EXPECT_EQ(std::filesystem::file_size(path), size);
  std::filesystem::remove_all(dir);
}

// === C3: 对端答"生成不出恢复数据"必须降级为不做 AICH, 而不是把该源判死 ===
// eMule 对这种情况的标准应答是**只含 file_hash 的 16 字节** OP_AICHANSWER —— 一次正常的拒绝。
// 修复前它在下载侧落进"校验失败"分支: requeue + ++retry, 三次之后 block_corrupt 把一个完全
// 健康的源整个丢弃(单源场景下就是整场下载失败)。
// 判据: 下载照常完成(降级到 part-hash MD4 兜底), 盘上字节逐字节一致。
TEST(Download, AichRecoveryUnavailableDowngradesSourceInsteadOfDroppingIt){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_aich_failed_answer";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = AICH_BLOCK_SIZE * 3;         // 多块单 part: AICH 适用, 且会拉 proof
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x2D));
  for(std::size_t i=0;i<full.size();i+=1024) full[i] = std::byte((i/1024) & 0xFF);
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());
  const AICHHash root = aich_hash_bytes(full);

  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    DispatchingPeerOptions opt;
    opt.aich_master = root;              // master 协商正常通过 -> aich_active 为真
    opt.aich_answer_failed = true;       // 但 AICHREQUEST 一律回 16 字节的"生成不出"形态
    co_await serve_dispatching_peer(std::move(s), full, fhash, opt);
    co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::optional<AICHHash>(root))
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .build();
    auto r = co_await dl.run(10s, 3);
    EXPECT_TRUE(r.has_value())
        << "对端只是生成不出 recovery data(一次正常的拒绝), 不是坏源, 更不是数据损坏: "
        << (r ? "" : r.error().message());
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), size);
  std::vector<char> on_disk;
  { std::ifstream f(path, std::ios::binary);
    on_disk.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); }
  EXPECT_TRUE(on_disk.size() == full.size() &&
              std::equal(on_disk.begin(), on_disk.end(), reinterpret_cast<const char*>(full.data())))
      << "降级为 part-hash MD4 兜底之后, 盘上字节仍必须与源数据逐字节一致";
  std::filesystem::remove_all(dir);
}

// === (P1) 下载侧必须给对端记 credits ===
// ClientCredits::add_downloaded 在生产代码里此前**从未被调用**。而 eMule 的排队优先级
// score_ratio = (我们从该对端下载到的字节 x 2) / (我们上传给它的字节) —— 分子恰恰就是这个从没
// 记过的量, 不接线的话所有对端的比值恒退化成 1.0, 我方上传队列的互惠排序形同虚设。
// 正确形状: 每收下一帧 OP_SENDINGPART/OP_COMPRESSEDPART 的净荷, 就按对端 user hash 记一次下载量。
TEST(Download, BytesReceivedAreCreditedToThePeerUserHash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_credits";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = AICH_BLOCK_SIZE * 2 + 1000;
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x64));
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());
  const auto peer_hash = *UserHash::from_hex("00112233445566778899aabbccddeeff");

  ed2k::share::ClientCredits credits;
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_dispatching_peer(std::move(s), full, fhash, DispatchingPeerOptions{});
    co_return; });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .client_credits(&credits)
                .build();
    auto r = co_await dl.run(10s, 3);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_EQ(credits.downloaded(peer_hash), size)
      << "下载侧收到的每一个块都必须计到该对端名下(键 = 握手里对端给出的 user hash), "
         "否则 score_ratio 的分子恒为 0";
  std::filesystem::remove_all(dir);
}

// === PS1 (P1/wrong): 源表 500 上限必须按"存活源"计, 而不是"累计见过" ===
// known_sources 只增不删(它同时是 aMule IsDeadSource 那层去重表), 而 merge_new_sources 此前
// 直接拿 known_sources.size() 与 kSourceExchangeMaxSources(500) 比 —— terminal 死源、冷却中的
// 源全部占坑。热门文件几小时内就见满 500, 此后服务器/Kad/SX2 的每一轮补源**全部被 break 掉**,
// 而存量源随对端下线只减不增: 下载越久速度越低直至归零, UI 上 known=500 还掩盖了补源已停摆。
// 对照 aMule GetMaxSourcePerFile 比的是**当前**源数(死源已从源列表移除)。
//
// fixture: 500 个落在被 ip_filter 屏蔽网段里的源(每个都在 connect 之前就以 ip_filtered 收场,
// 属 terminal, 一次尝试即永久放弃, 不占网络时间) + 真实源 A(仅 part0)。B(仅 part1)由服务器的
// 周期重问返回 —— 它必须能被吸收进来, 下载才可能完成。修复前 known=501 >= 500, merge 一进循环
// 就 break, B 永远进不来, 下载以源耗尽失败。
TEST(Download, SourceQuotaCountsLiveSourcesNotEveryPeerEverSeen){
  auto mf = make_mock_file(0x11, 0x22);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  ed2k::test::MockPeer peerA(rt.context());
  peerA.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false}); co_return; });
  ed2k::test::MockPeer peerB(rt.context());
  bool peer_b_connected = false;
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    peer_b_connected = true;
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true}); co_return; });

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peerB.port());
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  // 10.0.x.y 整段屏蔽 —— 落在这里的源在 C2CConnection::connect 的第一行就以 ip_filtered 返回
  // (terminal, 不重试), 于是它们迅速且确定地变成"见过但已永久放弃"的源。
  auto filter = std::make_shared<infra::IPFilter>();
  // level 180: IPFilter::blocked 的判据是 range.level > threshold, Builder 默认 threshold=127。
  filter->add(infra::IPRange{.start = *IPv4::from_dotted("10.0.0.0"),
                             .end = *IPv4::from_dotted("10.0.255.255"),
                             .level = 180, .name = "ps1-dead-range"});
  // 500 = download.cpp 的 kSourceExchangeMaxSources(aMule MAX_SOURCES_FILE_SOFT)。它是 .cpp 内部
  // 常量, 测试看不见, 故在此写死并注明出处 —— 这条用例的意义就在于"恰好把配额填满"。
  constexpr std::size_t kSoftSourceCap = 500;
  std::vector<SourceEndpoint> sources{SourceEndpoint{0x0100007Fu, peerA.port()}};
  for(std::size_t i = 0; i < kSoftSourceCap; ++i){
    // wire 序 = 点分四段的字节序: 10.0.<x>.<y>; 末段 y>=1 保证不是 LowID(id >= 0x01000000)。
    const auto x = static_cast<std::uint32_t>(i % 250);
    const auto y = static_cast<std::uint32_t>(1 + i / 250);
    sources.push_back(SourceEndpoint{10u | (x << 16) | (y << 24), 4662});
  }
  ASSERT_EQ(sources.size(), kSoftSourceCap + 1);

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_ps1_live_quota_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(sources)
                .server(sc)
                .ip_filter(filter)
                // 500 个注定失败的源不该在"等并发名额"上排队(20 名额 x 200ms 轮询会把本用例拖成
                // 十几秒), 抬高上限让它们一次性全部失败 —— 被测的是配额口径, 不是并发上限。
                .max_peer_connections(sources.size() + 8)
                .build();
    auto r = co_await dl.run(60s, 3, 400ms, 50ms, 50ms, 50ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(peer_b_connected)
      << "500 个源全部已经 terminal 死亡, 存活源只有 1 个 —— 新源必须还能被吸收进来。"
         "按 known_sources.size() 计配额时, 补源在见满 500 的那一刻就整体停摆了";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
}

// === W2-1: 源交换(SX2)这条腿的配额同样必须按存活口径 ===
// 上一批把 merge_new_sources 的配额改成了 live_source_count, SX2 腿却漏了: sx2_take_slot 直接拿
// known_sources.size()(只增不删的去重表)去比软上限 500。于是一个文件累计见过 500 个端点之后,
// 哪怕存活源只剩个位数, 下载侧也**永久**不再发 OP_REQUESTSOURCES2 —— 而"正在下的这个文件"恰恰
// 是对端源知识最丰富的地方, 源交换在这里的价值最高, 越缺源越问不动。
// fixture 与上面那条用例同款: 500 个落在被屏蔽网段的源(connect 第一行就 ip_filtered, terminal
// 不重试, 于是迅速且确定地变成"见过但已永久放弃"), 外加一个健康源。健康源的第 1 条连接在 SX2
// 读点之后立刻断开, 逼 worker 走一次 transient 重连 —— 重连那一轮 500 个必死源早已结算完毕,
// 存活源只有 1 个, 闸门必须放行。计数跨两条连接累加, 因此断言不依赖"到底是哪一轮问的"这种调度
// 细节(按累计口径则两轮都不问, 计数恒为 0)。
TEST(Download, SourceExchangeQuotaCountsLiveSourcesNotEveryPeerEverSeen){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_sx2_live_quota";
  std::filesystem::create_directories(dir);
  auto path = dir/"out";
  std::filesystem::remove(path); std::filesystem::remove(path.string()+".part.met");
  // 单 part 极简文件(size < PART_SIZE 跳过 hashset): 被测的是配额口径, 不该被 18MB 块传输掩盖。
  std::vector<std::byte> data(kSetupRaceFileSize, std::byte(0x77));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  std::atomic<int> sx2_requests{0};
  std::atomic<int> conns{0};
  ed2k::test::MockPeer peer(rt.context());
  auto handler = [&](tcp::socket s) -> asio::awaitable<void>{
    const int nth = ++conns;
    (void)co_await read_frame(s);                          // HELLO
    { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);              // udp_port=0: 排队走纯 TCP 被动分支
    (void)co_await read_frame(s);                          // SETREQFILEID
    { codec::ByteWriter w; w.hash16(fhash); w.u16(0);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    // 第 1 次连接: 此刻 500 个必死源多半还没结算完, 问不问 SX2 都算合规 —— 问了就记账, 随后
    // 立刻断开, 逼 worker 走 transient 重连。
    auto next = co_await read_frame_answering_sx2(s, fhash, {}, &sx2_requests);
    if(nth == 1) co_return;
    if(next.empty()) co_return;
    { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
      co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
    if((co_await read_frame(s)).empty()) co_return;        // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
    co_await serve_parts_loop(s, data, fhash);
    co_return;
  };
  peer.serve(handler); peer.serve(handler);                // MockPeer::serve 只 accept 一次

  // 10.0.x.y 整段屏蔽: 落在这里的源在 C2CConnection::connect 的第一行就以 ip_filtered 返回。
  auto filter = std::make_shared<infra::IPFilter>();
  filter->add(infra::IPRange{.start = *IPv4::from_dotted("10.0.0.0"),
                             .end = *IPv4::from_dotted("10.0.255.255"),
                             .level = 180, .name = "w2-1-dead-range"});
  // 500 = download.cpp 的 kSourceExchangeMaxSources(aMule MAX_SOURCES_FILE_SOFT), .cpp 内部常量,
  // 测试看不见, 故写死并注明出处 —— 这条用例的意义就在于"恰好把累计口径的配额填满"。
  constexpr std::size_t kSoftSourceCap = 500;
  std::vector<SourceEndpoint> sources{SourceEndpoint{0x0100007Fu, peer.port()}};
  for(std::size_t i = 0; i < kSoftSourceCap; ++i){
    const auto x = static_cast<std::uint32_t>(i % 250);
    const auto y = static_cast<std::uint32_t>(1 + i / 250);
    sources.push_back(SourceEndpoint{10u | (x << 16) | (y << 24), 4662});   // 10.0.<x>.<y>
  }
  ASSERT_EQ(sources.size(), kSoftSourceCap + 1);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(kSetupRaceFileSize).aich(std::nullopt)
                .sources(sources)
                .ip_filter(filter)
                // 500 个注定失败的源不该在"等并发名额"上排队(理由同上一条用例)。
                .max_peer_connections(sources.size() + 8)
                .build();
    // 末两个实参: 重连退避 / 反封禁相位都取短值, 让"断开 -> 重连"落在用例的时间尺度内。
    auto r = co_await dl.run(20s, 3, 3min, 200ms, 200ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(conns.load(), 2) << "用例前提: 健康源至少被连过两次(第一次在 SX2 读点后被断开)";
  EXPECT_GE(sx2_requests.load(), 1)
      << "累计见过 500 个端点、存活源只剩 1 个时, 源交换必须照常发起。"
         "按 known_sources.size() 计配额时 sx2_take_slot 永远返回 false, 这条腿彻底停摆";
  ASSERT_TRUE(std::filesystem::exists(path));
  EXPECT_EQ(std::filesystem::file_size(path), kSetupRaceFileSize);
  std::filesystem::remove_all(dir);
}

// === PS2 (P1/wrong): 待下块暂空时 worker 不得以成功态永久退休 ===
// pull_blocks_phase 分不出块(块都在别的 worker 手上, 或剩下的 part 本源没有)时, 修复前按**成功**
// 和平退出; peer_worker 对成功结果 finish 后 co_return —— 该源既不进 retry_pool, 又被
// known_sources 的去重永久挡住, 整场下载再也不会用它。收尾阶段最后几块被慢源占着时, 好源就是
// 这样一个个"和平退休"的, 而慢源一旦 terminal 失败, 任务就在 >99% 处以失败收场。
// 对照 eMule 的 DS_NONEEDEDPARTS 生命周期: 无块可请求的对端**留在源表**里, 短冷却后调度器照常
// 再把它选中 —— "此刻没有我要的块"不等于坏源。
//
// fixture: A(仅 part0, 秒下完) + B(仅 part1, 每批次故意慢 25ms)。A 供完 part0 之后 B 还在传,
// A 于是撞上"无块可分配"。判据 = A 被重新拨号过(死源池到期复活), 而不是从此消失。
TEST(Download, WorkerWithNothingLeftToDoIsParkedForRetryInsteadOfRetiringForever){
  auto mf = make_mock_file(0x55, 0x66);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;

  // A 要能被连多次 —— MockPeer 只 accept 一次, 故手写 acceptor 循环(与本文件既有的多连接用例同款)。
  tcp::acceptor acceptorA(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t portA = acceptorA.local_endpoint().port();
  std::atomic<int> a_connections{0};
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptorA.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      ++a_connections;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &full, &mf]() mutable -> asio::awaitable<void>{
          try { co_await serve_subset_peer(std::move(sock), full, mf.fhash, {mf.h0, mf.h1},
                                           {true, false}); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  ed2k::test::MockPeer peerB(rt.context());
  peerB.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {false, true},
                               false, nullptr, 40ms);   // 慢源: 每批次前多等 40ms(共 18 批 ≈ 0.7s)
    co_return; });

  // 只回空源集的服务器: 存在的唯一目的是让 source_reask_supervisor 跑起来(死源复活腿)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_ps2_no_needed_parts_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, portA},
                                     SourceEndpoint{0x0100007Fu, peerB.port()}})
                .server(sc)
                .build();
    // 监督周期 / 死源冷却 / 防封禁相位全部取 50ms: 让"park -> 复活"在本用例的时间尺度内发生。
    auto r = co_await dl.run(60s, 3, 50ms, 50ms, 50ms, 50ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_GE(a_connections.load(), 2)
      << "A 供完自己那半个文件之后无块可分配, 此时 B 仍在传 —— A 必须进短冷却重试池等待复活, "
         "而不是以成功态永久退休(退休之后它连被重新选中的资格都没有了)";
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
}

// === PS3/PS4 (P1/flaw): 服务器 TCP 取源与 Kad 取源必须各有自己的节律 ===
// 修复前两条腿都挂在监督周期上: 只要 server_conn 有值就每轮 get_sources(生产 3 分钟一次 =
// 每小时 20 次 = 对照 800s 的 4.4 倍频, 多任务翻倍, 典型的 eserver flood 触发形状), Kad 也是
// 每轮完整重跑一次迭代式 find_sources(对照是 1h 起步、按已查次数递增到 7h, 且 >=50 源就不查)。
// 判据: 在一个覆盖十几个监督周期的窗口里, 两条腿各自**只发生一次**。
// 目标节律: 服务器 TCP 重问 800s 一次 + 300s 的新鲜度门; Kad 取源 3600s x min(已查次数, 7),
//           已知源 >= 50 时整条 Kad 腿停查。
TEST(Download, ServerAndKadSourceLegsKeepTheirOwnRhythm){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_leg_rhythm";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = 4096;                    // 单 part 单块: 不涉及 hashset
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x19));
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  // 唯一的源永远只排队不放行 -> worker 长期存活 -> 监督一直转(不会因"无源可用"提前放弃)。
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                     // HELLO
    { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);         // udp_port=0 -> 排队走纯 TCP 被动分支
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()){ co_await keep_alive(s); co_return; }
      const std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
      std::span<const std::byte> pl(body.data()+1, body.size()-1);
      if(opcode == op::SETREQFILEID){
        codec::ByteWriter w; w.hash16(fhash); w.u16(0);
        co_await send_pkt(s, op::FILESTATUS, w.take());
        continue;
      }
      if(opcode == op::MULTIPACKET){
        codec::ByteReader r(pl); (void)r.hash16();
        std::uint8_t v = 4;
        if(r.u8() == op::REQUESTSOURCES2){ v = r.u8(); (void)r.u16(); }
        co_await send_pkt(s, op::ANSWERSOURCES2,
                          encode_answer_sources2(fhash, {}, std::min<std::uint8_t>(v, 4)), proto::eMule);
        continue;
      }
      if(opcode == op::REQUESTFILENAME){
        codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
        co_await send_pkt(s, op::REQFILENAMEANSWER, w.take());
        continue;
      }
      if(opcode == op::STARTUPLOADREQ){
        co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(7), proto::eMule);
        continue;
      }
    }
  });

  std::atomic<int> getsources{0};
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES
      if(body.empty()) co_return;
      ++getsources;
      codec::ByteWriter w; w.hash16(fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  // query_node 发查询; sink 只是一个**绑着端口但从不应答**的 Kad 节点 —— 让每轮 find_sources
  // 以一个确定的查询步超时收场(既不会秒回, 也不会拖满整个预算)。
  ed2k::kad::KadNetwork query_node(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = kad_test_id("00000000000000000000000000000011"),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .udp_port = 0, .tcp_port = 4663, .version = ed2k::kad::kad2_version,
  });
  ed2k::kad::KadNetwork sink(rt.executor(), ed2k::kad::KadNetworkOptions{
    .id = kad_test_id("00000000000000000000000000000012"),
    .ip = IPv4::from_dotted("127.0.0.1").value(),
    .udp_port = 0, .tcp_port = 4664, .version = ed2k::kad::kad2_version,
  });
  std::atomic<int> provider_calls{0};

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(2000ms);   // 覆盖 ~40 个 50ms 监督周期
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peer.port()}})
                .server(sc)
                .kad_network(query_node)
                .kad_peers_provider([&]() -> std::vector<ed2k::kad::Contact>{
                   ++provider_calls;
                   return { sink.self_contact() };
                 })
                .stop_flag(stop)
                .build();
    auto r = co_await dl.run(3s, 3, 50ms, 50ms, 5s, 45min);
    EXPECT_FALSE(r.has_value());   // 对端永远只排队 -> 结局是 cancelled, 本用例断言的是节律
    co_return;
  });
  EXPECT_EQ(getsources.load(), 1)
      << "TCP GETSOURCES 必须有自己的 800s 节律 + 300s 新鲜度门, 与监督周期解耦; "
         "挂在监督周期上就是每小时 20 次/文件, 正是 eserver flood 保护的触发形状";
  EXPECT_EQ(provider_calls.load(), 1)
      << "Kad 取源必须按 3600s * min(已查次数,7) 递增退避; 每个监督周期重跑一次完整的迭代式 "
         "find_sources 是对照实现的 20 倍频";
  std::filesystem::remove_all(dir);
}

// === (P2/flaw): FILEREQANSNOFIL 不是永久判决, 45min 到期后必须复活 ===
// 一个此刻恰巧没在共享该文件的对端稍后开始下同一文件是**常态**(它自己也在下, 下完一个 part 就
// 开始共享)。修复前 file_not_found 被判 terminal: 该源不进 retry_pool, 却仍留在 known_sources
// 里被去重永久挡住 —— 服务器/Kad/SX2 再返回它也进不来, 源只减不增。
// 对照 aMule CDeadSourceList 的 45min 语义: FILEREQANSNOFIL 只把该源压进死源表并开始计时,
// 到期清除后照常复活重拨, 而不是把它从本次下载里永久抹掉。
TEST(Download, FileNotFoundSourceRevivesAfterCooldown){
  auto mf = make_mock_file(0x77, 0x88);
  std::vector<std::byte> full; full.insert(full.end(), mf.d0.begin(), mf.d0.end()); full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  IoRuntime rt;
  const auto t0 = std::chrono::steady_clock::now();
  constexpr auto kNoFileWindow = 300ms;   // 这段时间内 A 一律答 FILEREQANSNOFIL

  // W: 仅 part0, 每批次慢 25ms —— 它的 worker 因此在整个 NOFIL 窗口里都活着, 监督的
  // "无源可用"空转计数不会被触发(那会让下载在 A 复活之前就被放弃, 测的就不是本缺陷了)。
  ed2k::test::MockPeer peerW(rt.context());
  peerW.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subset_peer(std::move(s), full, mf.fhash, {mf.h0, mf.h1}, {true, false},
                               false, nullptr, 30ms);   // 18 批 x 30ms ≈ 0.54s > NOFIL 窗口
    co_return; });

  // A: 多连接。窗口内答 FILEREQANSNOFIL(= errc::file_not_found), 窗口后正常供 part1。
  tcp::acceptor acceptorA(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t portA = acceptorA.local_endpoint().port();
  std::atomic<int> a_connections{0};
  bool a_served_part1 = false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptorA.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      ++a_connections;
      const bool refuse = (std::chrono::steady_clock::now() - t0) < kNoFileWindow;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), refuse, &full, &mf, &a_served_part1]() mutable -> asio::awaitable<void>{
          try {
            if(refuse){
              (void)co_await read_frame(sock);          // HELLO
              { HelloInfo h; h.nickname="nofile";
                h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
                co_await send_pkt(sock, op::HELLOANSWER, encode_hello(h)); }
              co_await exchange_mule_mock(sock, false, 0);
              (void)co_await read_frame(sock);          // SETREQFILEID
              { codec::ByteWriter w; w.hash16(mf.fhash);
                co_await send_pkt(sock, op::FILEREQANSNOFIL, w.take()); }
              co_await keep_alive(sock);
            } else {
              a_served_part1 = true;
              co_await serve_subset_peer(std::move(sock), full, mf.fhash, {mf.h0, mf.h1}, {false, true});
            }
          } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    co_await send_pkt(s, server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);
      co_await send_pkt(s, server::op::FOUNDSOURCES, w.take());
    }
  });

  auto tmp = std::filesystem::temp_directory_path()/"ed2k_p2_nofile_revive_out"; std::filesystem::remove(tmp);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    server::ServerConnection sc(rt.executor());
    server::LoginParams p; p.nickname="u"; p.client_port=0;
    p.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
    auto lr = co_await sc.connect_and_login(*IPv4::from_dotted("127.0.0.1"), srv.port(), p, 3000ms);
    EXPECT_TRUE(lr.has_value()); if(!lr) co_return;

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(tmp).hash(mf.fhash).size(PART*2).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerW.port()},
                                     SourceEndpoint{0x0100007Fu, portA}})
                .server(sc)
                .build();
    // 第 6 参 dead_source_cooldown 取 50ms: file_not_found 与 connect_failed 同走该档
    // (生产 45min), 测试用短值让复活在本用例的时间尺度内发生。
    auto r = co_await dl.run(60s, 3, 50ms, 50ms, 50ms, 50ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(a_served_part1)
      << "答过 FILEREQANSNOFIL 的源必须在冷却到期后被重新拨号 —— 判 terminal 就等于把一个"
         "'现在还没共享、马上就会共享'的常态对端永久除名, 而它还占着 known_sources 的去重位";
  EXPECT_GE(a_connections.load(), 2);
  ASSERT_TRUE(std::filesystem::exists(tmp));
  EXPECT_EQ(std::filesystem::file_size(tmp), PART*2);
  std::filesystem::remove(tmp);
}

// === (P3/flaw): 握手阶段就超时的失败不该吃 600s 反封禁退避 ===
// asked_for_file 此前只看错误码, 不看失败发生在文件请求之前还是之后 —— 连 HELLO 都没应答上来的
// 超时(一个文件请求都没发过, eMule 的 AddRequestCount 从未被触发, 账本里的预留也已按"未发出"
// 原样归还)照样退避 peer_reask_interval(生产 600s), 白白把一个可能只是一时抖动的源冻上十分钟。
// fixture: S 接受 TCP 但从不应答 HELLO(每次尝试恒定吃满一个 per-op 超时), W 永远排队(让下载
// 保持存活)。判据 = 在窗口内 S 被拨号 >= 3 次: 探测 1 次 + worker 首次 + 短退避后的重试。
// 反封禁退避档(2000ms)远大于窗口余量, 走那一档的话第三次拨号落在窗口之外。
TEST(Download, HandshakeTimeoutBeforeAnyFileRequestUsesTheShortBackoff){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_dl_handshake_backoff";
  std::filesystem::remove_all(dir); std::filesystem::create_directories(dir);
  auto path = dir/"out";
  const std::uint64_t size = 4096;
  std::vector<std::byte> full(static_cast<std::size_t>(size), std::byte(0x42));
  crypto::MD4 m; m.update(full);
  const auto fhash = FileHash::from_bytes(m.finish());
  IoRuntime rt;

  // W: 永远排队, 只为让下载在整个窗口里保持存活。
  ed2k::test::MockPeer peerW(rt.context());
  peerW.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);
    { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
      co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
    co_await exchange_mule_mock(s, false, 0);
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()){ co_await keep_alive(s); co_return; }
      const std::uint8_t opcode = std::to_integer<std::uint8_t>(body[0]);
      std::span<const std::byte> pl(body.data()+1, body.size()-1);
      if(opcode == op::SETREQFILEID){
        codec::ByteWriter w; w.hash16(fhash); w.u16(0);
        co_await send_pkt(s, op::FILESTATUS, w.take());
        continue;
      }
      if(opcode == op::MULTIPACKET){
        codec::ByteReader r(pl); (void)r.hash16();
        std::uint8_t v = 4;
        if(r.u8() == op::REQUESTSOURCES2){ v = r.u8(); (void)r.u16(); }
        co_await send_pkt(s, op::ANSWERSOURCES2,
                          encode_answer_sources2(fhash, {}, std::min<std::uint8_t>(v, 4)), proto::eMule);
        continue;
      }
      if(opcode == op::REQUESTFILENAME){
        codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
        co_await send_pkt(s, op::REQFILENAMEANSWER, w.take());
        continue;
      }
      if(opcode == op::STARTUPLOADREQ){
        co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(9), proto::eMule);
        continue;
      }
    }
  });

  // S: accept 之后彻底沉默 —— 连 HELLOANSWER 都不发, 一个文件请求都不可能发生。
  tcp::acceptor acceptorS(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t portS = acceptorS.local_endpoint().port();
  std::atomic<int> s_connections{0};
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    std::vector<std::shared_ptr<tcp::socket>> held;   // 持住连接: 关掉会变成 connection_closed
    for(;;){
      auto [ec, sock] = co_await acceptorS.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      ++s_connections;
      held.push_back(std::make_shared<tcp::socket>(std::move(sock)));
    }
  }, asio::detached);

  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::co_spawn(rt.executor(), [&]() -> asio::awaitable<void>{
      asio::steady_timer bail(co_await asio::this_coro::executor);
      bail.expires_after(3000ms);
      co_await bail.async_wait(asio::use_awaitable);
      *stop = true;
      co_return;
    }, asio::detached);

    auto dl = download::MultiSourceDownload::Builder(rt.executor())
                .out(path).hash(fhash).size(size).aich(std::nullopt)
                .sources(std::vector{SourceEndpoint{0x0100007Fu, peerW.port()},
                                     SourceEndpoint{0x0100007Fu, portS}})
                .stop_flag(stop)
                .build();
    // total_timeout=1s => 单次 RPC(含握手)上限 1s; 第 4 参 = 短退避 50ms;
    // 第 5 参 peer_reask_interval=2000ms 就是"发过文件请求"那一档的退避值。
    auto r = co_await dl.run(1000ms, 3, 3min, 50ms, 2000ms);
    EXPECT_FALSE(r.has_value());
    co_return;
  });
  EXPECT_GE(s_connections.load(), 3)
      << "握手就超时 = 一个文件请求都没发过, eMule 的 MIN_REQUESTTIME 节律根本不适用; "
         "用 600s 档退避等于把只是一时不响应的源冻死";
  std::filesystem::remove_all(dir);
}
