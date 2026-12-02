#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <vector>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#endif
#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
#include "ed2k/app/server_session.hpp"
#include "ed2k/download/download.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/hash/aich_hasher.hpp"   // AICH_BLOCK_SIZE(测速粒度用例的文件大小口径)
#include "ed2k/kad/messages.hpp"       // W1-2: Kad opcode / BOOTSTRAP_RES 编码
#include "ed2k/kad/nodes_dat.hpp"      // W1-2: 用 mock 节点做种子文件
#include "ed2k/net/udp_framing.hpp"    // W1-2: 明文 Kad 数据报封装
#include "ed2k/server/opcodes.hpp"
#include "ed2k/server/messages.hpp"
#include "ed2k/server/udp_connection.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/session/session.hpp"
#include "ed2k/util/error.hpp"
#include "crypto/md4.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"
#include "mock_udp_server.hpp"
using namespace ed2k; using namespace ed2k::net; using namespace ed2k::app;
using ed2k::server::SourceEndpoint;
using ed2k::session::Session;
using ed2k::session::SessionConfig;
using ed2k::session::TaskState;
using ed2k::session::TaskStateEvent;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using udp = asio::ip::udp;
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
using ed2k::test::keep_alive;   // 统一实现(EOF 安全), 见 tests/mock_server.hpp

// SX2 源交换: 下载侧在 setup 完成之后、STARTUPLOADREQ 之前, 会向"通告支持源交换"的对端发一个
// OP_REQUESTSOURCES2(包在 OP_MULTIPACKET 里, 见 download.cpp exchange_sources_phase)。mock 对端
// 的 HELLOANSWER 由 encode_hello 生成, misc-options 里 SX1 版本(3)与 SX2 支持位恒为真, 故必定
// 会被问一次——必须消费该帧并应答, 否则它会被当成 STARTUPLOADREQ 吃掉, 之后整个会话错位。
// 返回"跳过 SX2 请求之后"的下一个真实帧; 这里一律回空源表(mock 不需要提供额外源)。
static asio::awaitable<std::vector<std::byte>>
read_frame_answering_sx2(tcp::socket& s, const FileHash& fhash){
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()) co_return body;                          // EOF/读错: 原样交给调用方
    if(std::to_integer<std::uint8_t>(body[0]) != peer::op::MULTIPACKET) co_return body;
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::uint8_t requested_version = 4;
    if(r.u8() == peer::op::REQUESTSOURCES2){ requested_version = r.u8(); (void)r.u16(); }
    co_await send_pkt(s, peer::op::ANSWERSOURCES2,
                      peer::encode_answer_sources2(fhash, {}, std::min<std::uint8_t>(requested_version, 4)),
                      proto::eMule);
  }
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

// peer 响应 Download 的请求序列:HELLO→FILESTATUS→HASHSET→FILENAME→ACCEPT→
// 循环处理 REQUESTPARTS:解析请求范围,回送对应字节切片 + OUTOFPARTREQS 终止多响应循环。
// (Verbatim pattern from tests/download_test.cpp::serve_full_peer, copied via app_download_test.cpp.)
static asio::awaitable<void> serve_full_peer(tcp::socket s, const MockFile& mf){
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  // Task 2: 下载侧握手现无条件跟进 EMULEINFO/EMULEINFOANSWER 交换, mock 必须正确应答,
  // 否则后续真实协议帧会被 pump_until 当噪声吞掉导致会话错位。
  (void)co_await read_frame(s);                          // EMULEINFO
  { MuleInfo mi; mi.udp_port = 4672; co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), proto::eMule); }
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

// serve_full_peer 的慢速版: 每次回送 SENDINGPART 前先 sleep 10ms(约 106 块 * 10ms ≈ 1.1s),
// 为 pause 测试留出足够的"downloading 且有进度"观察窗口。
static asio::awaitable<void> serve_full_peer_slow(tcp::socket s, const MockFile& mf){
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  // Task 2: 下载侧握手现无条件跟进 EMULEINFO/EMULEINFOANSWER 交换, mock 必须正确应答,
  // 否则后续真实协议帧会被 pump_until 当噪声吞掉导致会话错位。
  (void)co_await read_frame(s);                          // EMULEINFO
  { MuleInfo mi; mi.udp_port = 4672; co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), proto::eMule); }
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
    // 审计 C6: 单次 REQUESTPARTS 最多携带 3 个真实区间(流水线), 逐槽解出后各自延迟 10ms 再回
    // SENDINGPART(占位槽位 start==end==0 跳过), 保持"逐块限速"这一测试语义不变(只是现在一次
    // 请求最多含 3 块, 而非每块单独一次请求)。
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      // flat 切片: [rs[i],re[i]) 可能跨 part 边界, 直接从 full 取
      std::size_t off = static_cast<std::size_t>(rs[i]);
      std::size_t len = static_cast<std::size_t>(re[i]-rs[i]);
      asio::steady_timer d(s.get_executor());
      d.expires_after(10ms);
      co_await d.async_wait(asio::use_awaitable);
      codec::ByteWriter w; w.hash16(mf.fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  co_await keep_alive(s); co_return;
}

// mock server 应答: LOGIN→IDCHANGE(HighID), GETSOURCES→FOUNDSOURCES(1 个 127.0.0.1 HighID 源)
static asio::awaitable<void> serve_login_and_one_source(tcp::socket s, const MockFile& mf, std::uint16_t peer_port){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);
  codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
  w.u32(0x0100007Fu); w.u16(peer_port);
  co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  co_await keep_alive(s);
  co_return;
}

// B6: mock server 应答 LOGIN→IDCHANGE(HighID), GETSOURCES→FOUNDSOURCES(0 个源)——模拟"服务器
// 对这个稀有文件查无结果", 用于驱动 B6a(链接源提示)/B6b(UDP 全局兜底)测试。
static asio::awaitable<void> serve_login_zero_sources(tcp::socket s, const MockFile& mf){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);
  codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);          // count=0, 无条目
  co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  co_await keep_alive(s);
  co_return;
}

// === 测速粒度回归的支撑 mock(见 ReportsDownloadSpeedWhileTheFirstBlockIsStillInFlight) ===
// 单 part 小文件(FILESTATUS part 数写 0 = "整文件都有", 与 download_test.cpp serve_small_file_full
// 同款, 因此不需要 hashset 往返), 但**按 ~10240 字节的子帧节流下发** —— 这正是 aMule
// CUploadDiskIOThread::CreateStandardPackets 的真实上行口径(见 c2c_connection.cpp 顶部注释)。
// gap 控制每个子帧之间的间隔, 从而把"一个完整 AICH 块(184320 字节)要多久才凑齐"拉长到跨越
// 多个 1 秒采样窗口。
static asio::awaitable<void> serve_small_file_subframed(tcp::socket s, const FileHash& fhash,
                                                        const std::vector<std::byte>& data,
                                                        std::chrono::milliseconds gap){
  using namespace ed2k::peer;
  constexpr std::uint32_t kSubFrame = 10240;             // aMule 标准子帧大小
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  (void)co_await read_frame(s);                          // EMULEINFO
  { MuleInfo mi; mi.udp_port = 4672; co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), proto::eMule); }
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);      // 单 part: part 数 0 = 整文件都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);     // SX2 交换(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});   // STARTUPLOADREQ
  asio::steady_timer d(s.get_executor());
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
      for(std::uint32_t off = rs[i]; off < re[i]; off += kSubFrame){
        const std::uint32_t end = std::min<std::uint32_t>(off + kSubFrame, re[i]);
        d.expires_after(gap);
        co_await d.async_wait(asio::use_awaitable);
        codec::ByteWriter w; w.hash16(fhash); w.u32(off); w.u32(end);
        w.blob(std::span<const std::byte>(data).subspan(off, end - off));
        co_await send_pkt(s, op::SENDINGPART, w.take());
      }
    }
  }
}

// serve_login_and_one_source 的 FileHash 版(上面那个只接受两 part 的 MockFile)。
static asio::awaitable<void> serve_login_and_one_source_for_hash(tcp::socket s, const FileHash& fhash,
                                                                 std::uint16_t peer_port){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);
  codec::ByteWriter w; w.hash16(fhash); w.u8(1);
  w.u32(0x0100007Fu); w.u16(peer_port);
  co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  co_await keep_alive(s);
  co_return;
}

// 读整个文件算 MD4(仅供本文件里的小文件用例)。用途见测速用例末尾: "任务报告已完成"这句话
// 只有当磁盘上真的躺着一份内容正确的文件时才算数。
static FileHash md4_of_file(const std::filesystem::path& p){
  std::ifstream f(p, std::ios::binary);
  std::string raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  crypto::MD4 m;
  m.update(std::span<const std::byte>(reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
  return FileHash::from_bytes(m.finish());
}

// === 回归: "速度频繁显示 0 B, 但数据一直在收" ===
// 引擎此前唯一的进度推进点是"一个完整 AICH 块(184320 字节)写盘成功"(download.cpp sync_progress),
// 而 Session 的速度是对 bytes_done 做 1 秒差分(session.cpp sampler)。于是只要某一秒窗口内没有
// 任何整块凑齐, 速度就精确地读成 0 —— 而数据其实一直在以 ~10240 字节的子帧到达。真实 eD2k 单源
// 常在 5-50KiB/s, 一个块要 4-37 秒才凑得齐, 于是 90% 以上的采样窗口必然读成 0(测算见任务背景)。
//
// 本用例把这一情形做成确定性场景: 文件恰好一个 AICH 块, 对端按 10240 字节子帧、每帧间隔 200ms
// 下发(≈50KB/s), 于是第一个块要 ~3.6s 才凑齐 —— 期间跨过三次 1 秒采样, 而 bytes_done 全程为 0。
// 断言: 在 bytes_done 仍为 0 的这段时间里, 至少有一次采样报出了非零速度。
// 修复前必然失败(速度只由 bytes_done 差分而来, 差分恒为 0)。
TEST(Session, ReportsDownloadSpeedWhileTheFirstBlockIsStillInFlight){
  constexpr std::uint64_t kSize = AICH_BLOCK_SIZE;        // 恰好一个块
  std::vector<std::byte> data(static_cast<std::size_t>(kSize), std::byte(0x7E));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());

  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_small_file_subframed(std::move(s), fhash, data, 200ms); co_return; });
  ed2k::test::MockServer srv(rt.context());
  const std::uint16_t peer_port = peer.port();
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source_for_hash(std::move(s), fhash, peer_port); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_speed_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="slow.bin"; link.size=kSize; link.hash=fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    std::uint64_t max_speed_while_no_block_done = 0;
    int samples_with_zero_progress = 0;
    bool left_zero_progress = false;
    // === 进度真值的守卫 ===
    // 进度的唯一推进点是"一个完整 AICH 块(184320 字节)写盘成功"(download.cpp sync_progress),
    // 所以在任务走到终态之前, 每一次采样读到的 bytes_done 都必须是整块的整数倍且单调不减。
    // 线上字节的粒度是 ~10240, 因此这两条恰好是"测速计数器有没有渗进进度路径"的判据: 一旦有人
    // 把 wire meter 接进进度(哪怕只是为了让进度条更顺滑), 这里立刻会看到非整块的值。
    // 单调不减这一条是**本 fixture 的性质**而非普适不变量: 本用例的对端全程供正确数据, 没有任何
    // part 会被 MD4 判坏; 真发生整 part 重置时进度会如实回落(见 download_test.cpp
    // ProgressFallsBackToDiskTruthAfterPartReset 与 ProgressFn 的口径说明)。
    // 完成态刻意排除在观察之外: session.cpp 的收尾无条件把 bytes_done 钉成 link.size, 那一步不
    // 由 sync_progress 产生。
    constexpr std::uint64_t kNoSample = ~static_cast<std::uint64_t>(0);
    std::uint64_t prev_progress = 0;
    std::uint64_t max_progress_before_terminal = 0;
    bool progress_monotonic = true;
    std::uint64_t first_non_block_aligned = kNoSample;
    auto note_progress = [&](const ed2k::session::TaskSnapshot& s){
      if(s.state == TaskState::completed || s.state == TaskState::failed) return;
      if(s.bytes_done < prev_progress) progress_monotonic = false;
      if(s.bytes_done % AICH_BLOCK_SIZE != 0 && first_non_block_aligned == kNoSample)
        first_non_block_aligned = s.bytes_done;
      prev_progress = s.bytes_done;
      // 显式模板实参: winsock2.h 的 max 宏只在标识符后紧跟 "(" 时展开, 带模板实参可绕开。
      max_progress_before_terminal = std::max<std::uint64_t>(max_progress_before_terminal, s.bytes_done);
    };
    for(int i=0;i<400;++i){                                 // 上限 20s
      auto s = session.query(id);
      if(!s) break;
      note_progress(*s);
      if(s->bytes_done > 0 || s->state == TaskState::completed || s->state == TaskState::failed){
        left_zero_progress = true; break;
      }
      if(s->state == TaskState::downloading){
        ++samples_with_zero_progress;
        max_speed_while_no_block_done = std::max<std::uint64_t>(max_speed_while_no_block_done, s->speed_bps);
      }
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(left_zero_progress) << "the first block never completed within the budget";
    EXPECT_GT(samples_with_zero_progress, 20)
        << "the scenario lost its discriminating power: the first block completed too fast";
    EXPECT_GT(max_speed_while_no_block_done, 0u)
        << "speed read 0 for the whole time the first block was in flight, "
           "even though data kept arriving in ~10240-byte subframes";

    // 收尾: 等任务真正结束再让 run_coro 退出, 否则下载协程仍持有 .part 句柄, 末尾的
    // remove_all 会在 Windows 上撞共享冲突(与 AntiBan 用例同款理由)。
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(!s) break;
      note_progress(*s);
      if(s->state == TaskState::completed || s->state == TaskState::failed) break;
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto done = session.query(id);
    EXPECT_TRUE(done.has_value());
    if(!done) co_return;
    EXPECT_EQ(done->state, TaskState::completed) << done->error.message();
    // 不变量: 测速计数器绝不能污染 bytes_done。
    // 注意 EXPECT_EQ(done->bytes_done, kSize) 这一条**单独拿出来什么也守不住**: session.cpp
    // 的 run_task 收尾在 set_state(completed) 之前无条件执行 t->bytes_done = link.size, 所以
    // 无论此前累加过什么它都会通过。真正守得住的是下面三条:
    //   (a) 终态之前的每一次采样都是整块的整数倍且单调不减(线上字节的粒度是 ~10240);
    //   (b) 进度从未超过文件大小;
    //   (c) 磁盘上真的躺着一份长度与 MD4 都对得上的完整文件(见 run_coro 之后)。
    EXPECT_TRUE(progress_monotonic) << "progress went backwards";
    EXPECT_EQ(first_non_block_aligned, kNoSample)
        << "progress advanced by a non-block amount (" << first_non_block_aligned << " bytes): the "
           "only progress accumulator is a whole 184320-byte block written to disk, so a value at "
           "the ~10240-byte wire granularity means the speed counter leaked into the progress path";
    EXPECT_LE(max_progress_before_terminal, kSize) << "progress overshot the file size";
    EXPECT_EQ(done->bytes_done, kSize);
    EXPECT_EQ(done->total_size, kSize);
    co_return;
  });
  const auto out = tmp_dir / "slow.bin";
  EXPECT_TRUE(std::filesystem::exists(out));
  if(std::filesystem::exists(out)){
    EXPECT_EQ(std::filesystem::file_size(out), kSize);
    // "已完成"这句话的真值在磁盘上, 不在计数器里。
    EXPECT_EQ(md4_of_file(out), fhash) << "the completed file must hash to the link's hash";
  }
  std::filesystem::remove_all(tmp_dir);
}

// === 测速"归零"守卫的支撑 mock(见 SpeedReturnsToZeroWhenTheWireGoesIdle) ===
// 与 serve_small_file_subframed 同款的单 part 小文件, 但只按子帧发 subframes 帧就**彻底沉默**:
// 不再发任何数据, 也**不关闭连接**(继续把对端后续帧读掉丢弃)。客户端此刻仍卡在 accumulate_blocks
// 的 recv 上等一个不会再来的子帧(空闲预算 = min(task_io_timeout, kBlockStreamIdleTimeout)), 任务
// 因此停留在 downloading 态 —— 这正是"线上真的停了"该有的样子。went_silent 供测试精确对齐时间轴。
static asio::awaitable<void> serve_subframes_then_silence(tcp::socket s, const FileHash& fhash,
                                                          const std::vector<std::byte>& data,
                                                          std::chrono::milliseconds gap,
                                                          std::uint32_t subframes,
                                                          bool& went_silent){
  using namespace ed2k::peer;
  constexpr std::uint32_t kSubFrame = 10240;             // aMule 标准子帧大小
  (void)co_await read_frame(s);                          // HELLO
  { HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  (void)co_await read_frame(s);                          // EMULEINFO
  { MuleInfo mi; mi.udp_port = 4672; co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), proto::eMule); }
  (void)co_await read_frame(s);                          // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);      // 单 part: part 数 0 = 整文件都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);     // SX2 交换(如被问) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});   // STARTUPLOADREQ
  auto body = co_await read_frame(s);                    // REQUESTPARTS
  if(!body.empty()){
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    asio::steady_timer d(s.get_executor());
    std::uint32_t sent = 0;
    for(std::uint32_t off = rs[0]; off < re[0] && sent < subframes; off += kSubFrame, ++sent){
      const std::uint32_t end = std::min<std::uint32_t>(off + kSubFrame, re[0]);
      d.expires_after(gap);
      co_await d.async_wait(asio::use_awaitable);
      codec::ByteWriter w; w.hash16(fhash); w.u32(off); w.u32(end);
      w.blob(std::span<const std::byte>(data).subspan(off, end - off));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
  went_silent = true;
  for(;;){                                               // 沉默但保持连接: 读掉对端帧直到它断开
    auto b = co_await read_frame(s);
    if(b.empty()) co_return;
  }
}

// === 红线守卫: 线上真的停了, 速度必须回到 0 ===
// 改用线上字节测速之后有一种"好看但撒谎"的退化必须被挡死: 平滑/保持上一次读数, 于是一个真卡住
// 的任务在 UI 上永远显示着几十 KB/s 和一个每秒重算、永不收敛的 ETA。那比修复前的
// "Speed 0 B + ETA Unknown"更糟——后者至少是诚实的。
// 本用例把"线上真的停了"做成确定性场景: 对端按子帧送 12 帧(122880 字节, 不足一个 AICH 块, 因此
// 进度全程为 0)之后彻底沉默但不断开连接, 客户端仍卡在 accumulate_blocks 的 recv 上, 任务停留在
// downloading 态, 1 秒采样器每轮照常算一次速度。
// 断言: 沉默之前必须出现过非零速度(否则这条守卫毫无分辨力), 沉默之后跨过若干个采样窗口, 每一次
// 读到的 speed_bps 都必须精确为 0。
TEST(Session, SpeedReturnsToZeroWhenTheWireGoesIdle){
  constexpr std::uint64_t kSize = AICH_BLOCK_SIZE;         // 恰好一个块: 12 帧凑不满, 永不完成
  constexpr std::uint32_t kSubFrames = 12;
  constexpr auto kGap = 200ms;                            // 12 x 200ms = 约 2.4s 的持续活动
  std::vector<std::byte> data(static_cast<std::size_t>(kSize), std::byte(0x6D));
  crypto::MD4 m; m.update(data);
  const auto fhash = FileHash::from_bytes(m.finish());

  IoRuntime rt;
  bool went_silent = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_subframes_then_silence(std::move(s), fhash, data, kGap, kSubFrames, went_silent);
    co_return; });
  ed2k::test::MockServer srv(rt.context());
  const std::uint16_t peer_port = peer.port();
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source_for_hash(std::move(s), fhash, peer_port); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_idle_speed_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  // 30s: 块数据流的空闲预算 = min(它, 100s), 必须远大于本用例的观察窗口, 否则对端沉默期间
  // 客户端会超时重试(换一条新连接、重新有数据), 场景就散了。
  cfg.task_io_timeout = 30000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="idle.bin"; link.size=kSize; link.hash=fhash;
  const auto out = tmp_dir / "idle.bin";
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    // 阶段 1: 数据在流的这段时间里, 至少有一次采样必须报出非零速度。
    std::uint64_t max_speed_while_flowing = 0;
    for(int i=0;i<200 && !went_silent;++i){                 // 上限 10s
      auto s = session.query(id);
      if(!s) break;
      max_speed_while_flowing = std::max<std::uint64_t>(max_speed_while_flowing, s->speed_bps);
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(went_silent) << "fixture broken: the peer never finished its subframe burst";
    EXPECT_GT(max_speed_while_flowing, 0u)
        << "no sample saw the data that was arriving - this guard would be vacuous";

    // 阶段 2: 沉默之后先跨过 2.3s。跨过的第一个采样窗口可能仍横跨最后一个子帧(合法的非零),
    // 之后的每一个窗口里线上字节的差分都恒为 0。
    timer.expires_after(2300ms); co_await timer.async_wait(asio::use_awaitable);

    // 阶段 3: 再观察 2.2s(至少两个完整采样窗口), 每一次读到的速度都必须精确为 0。
    std::uint64_t max_speed_after_idle = 0;
    int idle_samples = 0;
    bool stayed_downloading = true;
    for(int i=0;i<22;++i){
      auto s = session.query(id);
      if(!s) break;
      if(s->state != TaskState::downloading){ stayed_downloading = false; break; }
      ++idle_samples;
      max_speed_after_idle = std::max<std::uint64_t>(max_speed_after_idle, s->speed_bps);
      EXPECT_EQ(s->bytes_done, 0u) << "no whole block could have completed in this scenario";
      timer.expires_after(100ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(stayed_downloading)
        << "the task left the downloading state, so the samples above prove nothing";
    EXPECT_GT(idle_samples, 15) << "the idle window was not actually observed";
    EXPECT_EQ(max_speed_after_idle, 0u)
        << "speed still read " << max_speed_after_idle << " B/s while nothing at all arrived on "
           "the wire: a stalled task must look stalled, smoothing a real stall away is worse than "
           "the zero-speed bug this counter was introduced to fix";

    // 收尾: 本用例刻意让下载停在"对端沉默"上, 它不会自己走到终态。cancel(remove_files=true)
    // 的删除动作被 Session 延后到该 id 最后一个在途协程退出之后执行, 因此"数据文件消失"是一个
    // 精确、无竞态的排空信号(与文件尾部 cancel_and_drain 同款理由)。
    session.cancel(id, true);
    for(int i=0;i<400;++i){
      if(!std::filesystem::exists(out)) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(std::filesystem::exists(out)) << "the download coroutine never drained";
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

TEST(Session, AddDownloadCompletesWithProgressAndEvents){
  auto mf = make_mock_file(0x55, 0x66);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_test";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  std::vector<TaskState> event_states;
  std::uint64_t completed_bytes_done = 0, completed_total = 0;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(auto* e = std::get_if<TaskStateEvent>(&ev)){
      event_states.push_back(e->state);
      // P1 终态真值: 终态事件必须自带字节数快照, 宿主不再靠上一次周期采样的缓存值显示"已传输"。
      if(e->state == TaskState::completed){ completed_bytes_done = e->bytes_done; completed_total = e->total_size; }
    }
  });

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    // 轮询直到 completed / failed / 超时
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      EXPECT_TRUE(snap.has_value());
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed) << snap->error.message();
    EXPECT_EQ(snap->bytes_done, PART*2);
    EXPECT_EQ(snap->total_size, PART*2);
    EXPECT_EQ(snap->known_sources, 1u);
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(out));
  EXPECT_EQ(std::filesystem::file_size(out), PART*2);
  // 事件序列包含 connecting → downloading → completed
  EXPECT_NE(std::find(event_states.begin(), event_states.end(), TaskState::connecting), event_states.end());
  EXPECT_NE(std::find(event_states.begin(), event_states.end(), TaskState::downloading), event_states.end());
  EXPECT_EQ(event_states.back(), TaskState::completed);
  EXPECT_EQ(completed_bytes_done, PART*2);   // 终态事件自带字节数真值(不靠采样缓存)
  EXPECT_EQ(completed_total, PART*2);
  // credits 接线(第二批做好了记账, 生产路径缺注入): run_task 的 Builder 必须把 Session 那一份
  // ClientCredits 传给 MultiSourceDownload, 否则 add_downloaded 在生产上一次都不会被调用 ——
  // score_ratio() 的分子恒为 0, 所有对端退化成 1.0, 上传队列的互惠排序形同虚设。
  // 这里的 mock 对端在 HELLOANSWER 里给了 user hash, 因此分账键存在, 计数必须 > 0。
  EXPECT_GT(session.upload_stats().total_downloaded, 0u);
  std::filesystem::remove_all(tmp_dir);
}

// B3 (Task 7): mock server 登录返回 LowID(我方 id<0x1000000) + FOUNDSOURCES 全是 LowID 源。
static asio::awaitable<void> serve_login_lowid_with_lowid_source(tcp::socket s, const MockFile& mf){
  (void)co_await read_frame(s);   // LOGINREQUEST
  { codec::ByteWriter w; w.u32(0x00000119u); w.u32(0x0119u);   // IDCHANGE: id=0x119 < 0x1000000 → 我方 LowID
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);   // GETSOURCES
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
    w.u32(0x00000200u); w.u16(4662);   // 源 id=0x200 < 0x1000000 → LowID 源
    co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take()); }
  co_await keep_alive(s);
  co_return;
}

// B3: 我方 LowID + 所有源都是 LowID。此刻确实无法开工(LowID<->LowID 无法直连, 服务器回调也需要
// HighID 中介), 但"此刻不行"不等于"永远不行": LowID 源重连服务器后会变成 HighID, 下一轮重查也
// 可能返回 HighID 源。成熟客户端(eMule/aMule/Motrix)对这种情况保持任务存活并持续重查, 由用户
// 决定去留; 早期实现在这里直接以 errc::both_lowid 快速失败, 表现为"别的客户端还在等着最终下到,
// 我们却秒报失败"。本用例断言的正是这个被有意变更的语义: 不再快速失败, 而是保持任务存活重查。
// 任务未 connect_server, 走 run_task 的轮换登录回退路径, self_high_id 取自 IDCHANGE(此处 LowID)。
TEST(Session, LowIdSelfAndAllLowIdSourcesKeepsWaitingInsteadOfFailing){
  auto mf = make_mock_file(0x55, 0x66);
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_lowid_with_lowid_source(std::move(s), mf); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_both_lowid";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 500ms;
  cfg.task_io_timeout = 20000ms;
  // 缩短重查节律, 让等待循环在用例的观察窗口内真的转上几轮(mock server 不再应答第二次
  // GETSOURCES, 重查会超时——这不致命, 等待循环应当继续等下一轮, 而不是把它升级为失败)。
  cfg.source_reask_interval = 500ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    // 观察 ~3s: 既远超原先"10s 内必失败"的快速失败窗口所需的判定时间, 也覆盖数轮
    // source_reask_interval。期间任何时刻转入 failed 都说明旧的"快速判死"语义仍在。
    bool ever_failed = false;
    std::error_code failed_ec;
    for(int i=0;i<60;++i){
      auto snap = session.query(task_id);
      if(snap && snap->state == TaskState::failed){ ever_failed = true; failed_ec = snap->error; break; }
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(ever_failed)
        << "no usable source right now must not be a verdict; task failed with: " << failed_ec.message();
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_NE(snap->state, TaskState::completed) << "must not report success without any usable source";
    EXPECT_NE(snap->state, TaskState::cancelled) << "only pause/cancel or shutdown may end the wait";
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// S6: run_task 的**独立轮换登录**分支(未 connect_server 时的回退, owned_login)此前没有任何常驻
// 读者 —— 上一批只给 connect_server 建立的那条共享连接(self->login)挂了空闲期读协程。后果精确:
// src/download/download.cpp 的 await_lowid_callback 在等 accept 期间没有协程读这条 socket, 服务器
// 早已回过来的 OP_CALLBACK_FAIL(0x36, "你要回调的那个 LowID 客户端联系不上")只是躺在内核缓冲区
// 里, 那条"收到即当场放弃该源"的失败腿于是**恒不触发**, 每个死 LowID 源照旧白等满整个 setup
// 预算 —— 上一批的修复只在"已连接搜索服务器"那半条路上生效。
//
// 用例形状(刻意不调用 connect_server, 强制走 owned_login 分支): 我方 HighID(回调通道成立) +
// 唯一一个 LowID 源; mock 服务器收下 CALLBACKREQUEST 后立刻回 0x36 + 同一个 client_id, 并且
// 永远不安排任何回连。两条互相独立的断言各自固化"提前放弃":
//   (a) 任务终态错误是 connect_failed(放弃腿的结论), 而不是 timed_out(等满 accept 的结论);
//   (b) 从 add_download 到终态的耗时远小于 task_io_timeout(= setup 的整体预算)。
// 没有常驻读者时两条都会翻: 帧读不出来 → 等满 12s → timed_out。
TEST(Session, RotationLoginPathAlsoConsumesCallbackFail){
  constexpr std::uint16_t kTestPort = 48195;   // 测试专用固定端口, 与其它用例(48173-48191)不同
  constexpr std::uint32_t kLowId = 0x201u;
  constexpr std::uint8_t kOpCallbackFail = 0x36;
  auto mf = make_mock_file(0x31, 0x32);
  IoRuntime rt;
  int callback_requests = 0;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);   // IDCHANGE: 我方 HighID
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    bool gave_source = false;
    for(;;){
      auto body = co_await read_frame(s);
      if(body.empty()) co_return;                                  // EOF: 会话结束
      const auto opcode = std::to_integer<std::uint8_t>(body[0]);
      if(opcode == ed2k::server::op::CALLBACKREQUEST){
        ++callback_requests;
        codec::ByteWriter w; w.u32(kLowId);                        // "那个客户端联系不上了"
        co_await send_pkt(s, kOpCallbackFail, w.take());
        continue;
      }
      if(opcode == ed2k::server::op::GETSOURCES){
        // 首次给出唯一那个 LowID 源(port 在回调路径上用不到), 之后一律零源: 本用例只关心
        // "这一个源被放弃得有多快", 不希望周期重问再补进新的候选把 setup 拖长。
        codec::ByteWriter w; w.hash16(mf.fhash);
        if(!gave_source){ w.u8(1); w.u32(kLowId); w.u16(0); gave_source = true; }
        else              w.u8(0);
        co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
        continue;
      }
    }
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_owned_login_cbfail";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.tcp_port = kTestPort;
  cfg.per_server_timeout = 1000ms;
  cfg.task_io_timeout = 12000ms;   // = setup 整体预算; 等满它就是"没读到 0x36"的形状
  cfg.source_reask_interval = 30000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="cbfail.bin"; link.size=PART*2; link.hash=mf.fhash;
  std::chrono::steady_clock::duration elapsed{};
  std::optional<ed2k::session::TaskSnapshot> final_snap;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 关键: **不** connect_server —— self->login 为空, run_task 因此走 login_with_rotation 回退,
    // 用的是 cfg.server_override 指向的这台 mock(该连接就是 owned_login)。
    const auto t0 = std::chrono::steady_clock::now();
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 400; ++i){
      auto snap = session.query(task_id);
      if(snap && (snap->state == TaskState::failed || snap->state == TaskState::completed)){
        final_snap = snap; break;
      }
      timer.expires_after(25ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    elapsed = std::chrono::steady_clock::now() - t0;
    co_return;
  });
  ASSERT_TRUE(final_snap.has_value()) << "the task never reached a terminal state";
  EXPECT_EQ(final_snap->state, TaskState::failed);
  EXPECT_EQ(final_snap->error, make_error_code(errc::connect_failed))
      << "must be the give-up leg's verdict (server said it cannot reach him), not a spent accept "
         "timeout; got: " << final_snap->error.message();
  EXPECT_LT(elapsed, 6s)
      << "OP_CALLBACK_FAIL must be read on the rotation-login connection too; measured "
      << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count() << "ms";
  EXPECT_GE(callback_requests, 1) << "the LowID callback path was never exercised";
  std::filesystem::remove_all(tmp_dir);
}

// D3(下载 TASK 间端口互斥): 修复前, 两个并发 LowID 下载任务在 run_task 里各自独立 emplace 一个
// InboundListener 绑定 cfg.tcp_port(见修复前 Impl::download_listener_count 注释: "各自独立的
// InboundListener 实例, 靠 SO_REUSEADDR 共存")。这是 D1(单任务内多 worker 回调 crossing)的 TASK
// 级类比: InboundListener 构造设置了 SO_REUSEADDR, Windows 上第二个 acceptor 对同一端口的 bind
// 会静默成功而不是报错, 之后入站连接(源的回拨)被 OS 任意路由给其中一个 acceptor, 另一个任务的
// worker 只能一直等到 task_io_timeout 才失败——本用例复现并证明这个场景已被修复。
//
// 用两个不同的单 part 小文件(内容不同、因而 file_hash 也不同)分别驱动两个并发下载任务, 共享
// 同一个 Session(同一个 cfg.tcp_port)。服务器 mock 按 GETSOURCES 帧里携带的 file hash 区分是
// 哪个任务的连接(而非依赖连接到达顺序——MockServer::serve() 每次调用只 accept 一次, 这里对同一
// acceptor 调用两次 serve(), 两次哪个先接到哪个客户端连接不保证, 见 download_test.cpp
// TransientDropThenReconnectCompletes 的同款说明), 各自应答一个 LowID 源; 收到 CALLBACKREQUEST
// 后从一个独立于 InboundListener 的本地地址真实拨回 cfg.tcp_port(dial-back 地址仅为了两条连接
// 在日志里可辨识, 不参与路由——真实 LowID 回调协议层面拿不到源真实 IP, accept_peer 的
// expected_ip 恒为 nullopt, 见 download.cpp::fetch_hashset 与 inbound_listener.hpp 注释), 用
// serve_lowid_callback_small_file 完整供出"这个任务自己的"文件内容。
//
// 黑盒断言(不新增 Impl 私有访问器, 立场同 session_share_test.cpp 反向门控用例——"listener 是否
// 被二次 bind"本身在 Windows 上不可靠地黑盒探测, 见该用例注释——因此换一个可黑盒观察、确定性的
// 角度证明同一件事):
//  (a) 两个任务都必须收敛到 completed, 而非其中一个 failed(卡到 task_io_timeout)——若端口没有
//      被正确互斥, 至少一个任务的 listener 会因为连接被 OS 路由给另一个 acceptor 而永远等不到
//      回拨连接;
//  (b) 每个任务落盘的文件内容必须与"自己的"源内容逐字节一致——两个源内容不同, 若连接被错配给了
//      另一个任务的 worker, 下载出的内容会是另一个源的字节, 直接比对即可发现。
static asio::awaitable<void> serve_lowid_callback_small_file(tcp::socket s, const FileHash& fhash,
                                                              const std::vector<std::byte>& data,
                                                              std::uint32_t client_id){
  using namespace ed2k::peer;
  // initiator 角色: 本连接方向是"LowID 源回拨"(源主动连我方 InboundListener), 我方在
  // accept_peer 里以 acceptor 身份握手(先读 HELLO 再回 HELLOANSWER, 见 download.cpp::
  // fetch_hashset 的 accepted=true 分支), 因此这里(模拟源端)反过来先发 HELLO/EMULEINFO, 再等
  // 对端应答(与 download_test.cpp 里 send_hello_first=true 的 serve_full_peer 重载同构)。
  // client_id 如实携带(真实 eMule 回连亦然): P1 统一分诊后由它把回连精确路由给等待该源的
  // waiter, 两个并发任务的回连不再依赖"登记顺序恰好等于到达顺序"的 FIFO 巧合。
  HelloInfo h; h.nickname="peer"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
  h.client_id = client_id;
  co_await send_pkt(s, op::HELLO, encode_hello_packet(h));
  (void)co_await read_frame(s);                          // HELLOANSWER
  { MuleInfo mi; mi.udp_port = 0;
    co_await send_pkt(s, op::EMULEINFO, encode_mule_info(mi), proto::eMule);
    (void)co_await read_frame(s); }                       // EMULEINFOANSWER
  (void)co_await read_frame(s);                           // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(0);        // 单 part 文件: 不发 hashset(见 fetch_hashset)
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);  // SX2 exchange (if asked) + REQUESTFILENAME
  { codec::ByteWriter w; w.hash16(fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  (void)co_await read_frame(s);                           // STARTUPLOADREQ
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for(;;){
    auto body = co_await read_frame(s);                   // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0]==0 && re[0]==0){ co_await keep_alive(s); co_return; }
    for(std::size_t i=0;i<3;++i){
      if(rs[i]==0 && re[i]==0) continue;
      std::size_t off = rs[i], len = re[i]-rs[i];
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(data).subspan(off, len));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

TEST(Session, ConcurrentLowIdDownloadsDoNotCrossOverSharedPort){
  constexpr std::uint16_t kTestPort = 48191;   // 测试专用固定端口, 与其它用例(48173-48177)不同
  const std::vector<std::byte> data_a(1000, std::byte(0xAA));
  const std::vector<std::byte> data_b(1000, std::byte(0xBB));
  crypto::MD4 ma; ma.update(data_a); const auto fhash_a = FileHash::from_bytes(ma.finish());
  crypto::MD4 mb; mb.update(data_b); const auto fhash_b = FileHash::from_bytes(mb.finish());

  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  auto login_handler = [&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);   // IDCHANGE: HighID(我方), 避免 both_lowid 短路
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    auto gs_body = co_await read_frame(s);                  // GETSOURCES: opcode(1)+hash16(16)+size32(4)
    if(gs_body.size() < 17) co_return;
    codec::ByteReader gr(std::span<const std::byte>(gs_body).subspan(1));
    const auto requested_hash = gr.hash16();
    const bool is_a = (requested_hash == fhash_a);
    // 两个任务的源用**不同的** LowID id(0x101/0x102), 回连 HELLO 里如实携带 —— 分诊器据此
    // 精确配对, 这也是真实网络的形状(同服务器上不同源的 id 必然不同)。
    const std::uint32_t src_id = is_a ? 0x101u : 0x102u;
    { codec::ByteWriter w; w.hash16(requested_hash); w.u8(1);
      w.u32(src_id); w.u16(0);                              // 单个 LowID 源(port 回调路径不用)
      co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take()); }
    auto cb_body = co_await read_frame(s);                  // CALLBACKREQUEST
    const bool got_callback = !cb_body.empty() &&
      std::to_integer<std::uint8_t>(cb_body[0]) == ed2k::server::op::CALLBACKREQUEST;
    if(got_callback){
      asio::co_spawn(s.get_executor(),
        [ex = s.get_executor(), is_a, src_id, &fhash_a, &fhash_b, &data_a, &data_b]() -> asio::awaitable<void>{
          tcp::socket c(ex);
          c.open(tcp::v4());
          // bind 到独立于 InboundListener 的本地地址只为了两条连接在日志/抓包里可辨识, 不参与
          // 路由(路由由 HELLO 的 client_id 完成, 见 serve_lowid_callback_small_file 注释)。
          // macOS 默认无 127.0.0.0/8 别名(EADDRNOTAVAIL): 辨识性 bind 失败就跳过, 直连即可。
          boost::system::error_code bind_ec;
          c.bind(tcp::endpoint(asio::ip::make_address_v4(is_a ? "127.0.0.41" : "127.0.0.42"), 0), bind_ec);
          tcp::endpoint ep(asio::ip::make_address_v4("127.0.0.1"), kTestPort);
          auto [ec] = co_await c.async_connect(ep, asio::as_tuple(asio::use_awaitable));
          if(ec) co_return;
          if(is_a) co_await serve_lowid_callback_small_file(std::move(c), fhash_a, data_a, src_id);
          else     co_await serve_lowid_callback_small_file(std::move(c), fhash_b, data_b, src_id);
          co_return;
        }, asio::detached);
    }
    co_await keep_alive(s);
    co_return;
  };
  srv.serve(login_handler);   // 服务任务 A 的登录连接
  srv.serve(login_handler);   // 服务任务 B 的登录连接(同一 acceptor 上第二次 serve, 各自 accept 一次)

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_concurrent_lowid_ports";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.tcp_port = kTestPort;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 4000ms;
  // 本用例的两个任务被 mock 服务器指向**同一个**源端点(id=0x100, port=0), 而反封禁账本现在是
  // Session 级的 —— 于是两个任务对该对端的文件请求会被串行到 peer_reask_interval 之外(这正是
  // FileRequestPhaseIsSharedAcrossConcurrentTasks 钉住的语义: 对端只有一个, 它看到的是合并后
  // 的请求流)。生产默认 600s 会让后到的那个任务等十分钟; 缩短到 200ms, 保留串行语义又不撑爆
  // 用例时长。本用例真正的关注点是 LowID 回调不跨任务串线, 与节律无关。
  cfg.peer_reask_interval = 200ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link_a; link_a.name = "a.bin"; link_a.size = data_a.size(); link_a.hash = fhash_a;
  Ed2kFileLink link_b; link_b.name = "b.bin"; link_b.size = data_b.size(); link_b.hash = fhash_b;

  std::uint64_t id_a = 0, id_b = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    id_a = session.add_download(link_a, tmp_dir);
    id_b = session.add_download(link_b, tmp_dir);
    EXPECT_NE(id_a, 0u); EXPECT_NE(id_b, 0u);
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 300; ++i){
      auto sa = session.query(id_a);
      auto sb = session.query(id_b);
      const bool a_done = sa && (sa->state == TaskState::completed || sa->state == TaskState::failed);
      const bool b_done = sb && (sb->state == TaskState::completed || sb->state == TaskState::failed);
      if(a_done && b_done) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    co_return;
  });

  auto snap_a = session.query(id_a);
  auto snap_b = session.query(id_b);
  ASSERT_TRUE(snap_a.has_value());
  ASSERT_TRUE(snap_b.has_value());
  EXPECT_EQ(snap_a->state, TaskState::completed)
      << "task A did not complete: " << snap_a->error.message();
  EXPECT_EQ(snap_b->state, TaskState::completed)
      << "task B did not complete: " << snap_b->error.message();

  if(snap_a->state == TaskState::completed){
    std::ifstream f(tmp_dir / "a.bin", std::ios::binary);
    std::vector<char> got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    ASSERT_EQ(got.size(), data_a.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(), reinterpret_cast<const char*>(data_a.data())))
        << "task A's downloaded bytes do not match its own source — crossed with task B's connection";
  }
  if(snap_b->state == TaskState::completed){
    std::ifstream f(tmp_dir / "b.bin", std::ios::binary);
    std::vector<char> got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    ASSERT_EQ(got.size(), data_b.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(), reinterpret_cast<const char*>(data_b.data())))
        << "task B's downloaded bytes do not match its own source — crossed with task A's connection";
  }

  std::filesystem::remove_all(tmp_dir);
}

// B2 (Task 7): 单连接依次处理 connect_server 的登录与随后 run_task 在同一连接上发来的 GETSOURCES
// (复用 self->login), 应答含一个 HighID 源的 FOUNDSOURCES。连接空闲窗口(方案 C 快照)期间双方各自
// recv, 靠 connect_server 的快照超时(<=per_server_timeout)打破, 之后 run_task 才发 GETSOURCES。
static asio::awaitable<void> serve_login_then_reused_getsources(tcp::socket s, const MockFile& mf, std::uint16_t peer_port){
  (void)co_await read_frame(s);   // LOGINREQUEST (connect_server)
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);   // IDCHANGE: HighID(我方)
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);   // GETSOURCES (run_task, 复用 self->login 连接)
  { codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
    w.u32(0x0100007Fu); w.u16(peer_port);   // HighID 源
    co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take()); }
  co_await keep_alive(s);
  co_return;
}

// B2: run_task 必须用已连接的搜索服务器(self->login)取源, 而不是新登录一个轮换服务器。让 MockServer
// 只 serve 一个连接: connect_server 建立它; 若 run_task 复用该连接则下载成功, 若另起轮换登录则需要
// 第二个连接(mock 不提供)→ 下载失败。下载成功即证明复用了已连服务器。
TEST(Session, DownloadUsesConnectedSearchServerForSources){
  auto mf = make_mock_file(0x55, 0x66);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_then_reused_getsources(std::move(s), mf, peer.port()); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_use_connected";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out); std::filesystem::remove(out.string()+".part.met");
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 2000ms;   // 快照窗口上限, 尽快进入空闲让 run_task 取源
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto cr = co_await session.connect_server(std::nullopt);   // 建立 self->login = 唯一的 mock 连接
    EXPECT_TRUE(cr.has_value()) << (cr ? "" : cr.error().message());
    if(!cr) co_return;
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      if(snap && (snap->state==TaskState::completed || snap->state==TaskState::failed)) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed) << snap->error.message()
        << " (run_task must reuse the connected self->login server for get_sources)";
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(out));
  EXPECT_EQ(std::filesystem::file_size(out), PART*2);
  std::filesystem::remove_all(tmp_dir);
}

// 终审 C2 回归: 活动下载期间 disconnect_server 必须不 UAF。run_task/supervisor 持 self->login 的
// shared 副本, disconnect 的 login.reset() 只脱开 Session 的引用, 连接对象由下载副本保活直到下载
// 结束。用慢速 peer(~1.1s 供完整文件)保证下载在 disconnect 时仍活跃; server 每次 GETSOURCES 都应答
// (supervisor 周期重问), disconnect 后 supervisor 会对已 close 的 server 连接反复 get_sources——
// 修复前那是对已析构 ServerConnection 的 UAF, 修复后连接对象仍存活、只是 I/O 失败(优雅)。断言进程
// 不崩且任务收敛到终态。
TEST(Session, DisconnectDuringActiveDownloadDoesNotUseAfterFree){
  auto mf = make_mock_file(0x55, 0x66);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer_slow(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    for(;;){
      auto body = co_await read_frame(s);   // GETSOURCES (或连接被 disconnect 关闭 → 空帧)
      if(body.empty()) co_return;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(peer.port());
      co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
    }
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_disconnect_mid_dl";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out); std::filesystem::remove(out.string()+".part.met");
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 2000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.source_reask_interval = 100ms;   // 强制短周期: disconnect 后 supervisor 迅速对已 close 的 conn 发起
                                       // get_sources(真正触发被测的 C2 seam), 而非默认 3 分钟内永不重问
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto cr = co_await session.connect_server(std::nullopt);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<200;++i){   // 等进入 downloading(慢速 peer 保证此时下载仍在进行)
      auto snap = session.query(task_id);
      if(snap && snap->state == TaskState::downloading) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    session.disconnect_server();   // 活动下载期间 reset self->login —— 不得 UAF
    for(int i=0;i<600;++i){        // 等收敛(peer 供完 → completed; 或失败), 只要不崩溃/不挂起
      auto snap = session.query(task_id);
      if(snap && (snap->state==TaskState::completed || snap->state==TaskState::failed)) break;
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_TRUE(snap->state==TaskState::completed || snap->state==TaskState::failed)
        << "task must converge to a terminal state after mid-download disconnect, not hang or UAF-crash";
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

TEST(Session, QueryAllListsTasksAndUnknownIdReturnsNullopt){
  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = std::filesystem::temp_directory_path();
  Session session(rt, cfg);
  EXPECT_FALSE(session.query(42).has_value());
  EXPECT_TRUE(session.query_all().empty());
}

TEST(Session, PauseResumeCancelLifecycle){
  auto mf = make_mock_file(0x77, 0x88);
  IoRuntime rt;
  // MockPeer/MockServer 的 serve() 只 accept 一次; resume 会触发第二次登录+连接,
  // 这里改用手工 tcp::acceptor 循环 accept(先例见 app_download_test.cpp:196-206)。
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await peer_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf]() mutable -> asio::awaitable<void>{
          try { co_await serve_full_peer_slow(std::move(sock), mf); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await srv_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf, peer_port]() mutable -> asio::awaitable<void>{
          try { co_await serve_login_and_one_source(std::move(sock), mf, peer_port); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_prc_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  // 反封禁账本升到 Session 级之后, resume 必须继承暂停前的 per-peer 相位(见
  // FileRequestPhaseSurvivesPauseAndResume): 恢复后的第一发 STARTUPLOADREQ 要等满
  // peer_reask_interval。生产默认 600s 会让本用例(它断言 resume 之后能跑完)等上十分钟 ——
  // 这不是回归, 而是本用例的关注点(pause/resume/cancel 生命周期 + 删文件)与新的防封禁节律
  // 无关。缩短到 200ms, 让那段等待存在但不主导用例时长。
  cfg.peer_reask_interval = 200ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv_acceptor.local_endpoint().port()};
  Session session(rt, cfg);
  Ed2kFileLink link; link.name="p.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    // 等到 downloading 且已有进度
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    // 协程体内不能用 ASSERT_*(裸 return 非法), 改用 EXPECT_* + co_return 守卫
    bool paused_ok = session.pause(id);
    EXPECT_TRUE(paused_ok);
    if(!paused_ok) co_return;
    EXPECT_EQ(session.query(id)->state, TaskState::paused);
    // 等运行协程退出(active 槽释放): 状态保持 paused 不被覆盖
    timer.expires_after(500ms); co_await timer.async_wait(asio::use_awaitable);
    EXPECT_EQ(session.query(id)->state, TaskState::paused);
    // resume 后重新入队并最终完成(第二连接由手工 acceptor 再次 accept)
    bool resumed_ok = session.resume(id);
    EXPECT_TRUE(resumed_ok);
    if(!resumed_ok) co_return;
    for(int i=0;i<1200;++i){
      auto s = session.query(id);
      if(s && (s->state == TaskState::completed || s->state == TaskState::failed)) break;
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_EQ(session.query(id)->state, TaskState::completed) << session.query(id)->error.message();
    // cancel(remove_files) 移除任务并删文件
    bool cancelled_ok = session.cancel(id, true);
    EXPECT_TRUE(cancelled_ok);
    if(!cancelled_ok) co_return;
    EXPECT_FALSE(session.query(id).has_value());
    for(int i=0;i<100 && std::filesystem::exists(tmp_dir / "p.bin");++i){
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(std::filesystem::exists(tmp_dir / "p.bin"));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 可观测性回归: 用户暂停再恢复之后, 反封禁账本(Session 级)会把对"暂停前刚问过的对端"的第一次
// 文件请求挡满剩余的 peer_reask_interval。这段等待期间的画面是 0 连接 / 0 排队 / 0 速度 ——
// 与"源全都连不上"完全同形, 用户无从判断到底是刻意等待还是真的卡死。
// 本用例钉住那段等待在 TaskSnapshot 上是**可观测**的三件事:
//   1) request_gated_sources > 0        —— 确实有 worker 停在闸门里(不是重连退避);
//   2) error == errc::request_throttled —— 非终态的等待原因(state 仍是 connecting/downloading);
//   3) request_gate_remaining 是**活的**倒计时 —— 两次采样之间必须减少, 而不是冻在进入闸门
//      那一刻的数值(闸门期间引擎没有任何事件可挂, 只靠上报的话它就是一个死数)。
// 反向断言(闸门解除后原因被清掉)由末尾的 completed + error 为空覆盖。
TEST(Session, AntiBanPhaseGateIsObservableAsWaitingReasonWithLiveCountdown){
  auto mf = make_mock_file(0x5A, 0xA5);
  IoRuntime rt;
  // 与 PauseResumeCancelLifecycle 同构: resume 会触发第二次登录+连接, MockPeer/MockServer 的
  // serve() 只 accept 一次, 故用手工 acceptor 循环。
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await peer_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf]() mutable -> asio::awaitable<void>{
          try { co_await serve_full_peer_slow(std::move(sock), mf); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await srv_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf, peer_port]() mutable -> asio::awaitable<void>{
          try { co_await serve_login_and_one_source(std::move(sock), mf, peer_port); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_gate_observable_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  // 生产是 600s。这里取 3s: 既要长到"恢复之后确实被挡住"能被稳定采样到(留出登录/取源/setup
  // 竞速的时间), 又要短到用例总时长可接受。
  constexpr auto kReask = 3000ms;
  cfg.peer_reask_interval = kReask;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(),
                                                srv_acceptor.local_endpoint().port()};
  Session session(rt, cfg);
  Ed2kFileLink link; link.name="gate.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    // 等到真的传起来: 此刻 STARTUPLOADREQ 已经发出去过, 账本里该对端的相位被推到 now+kReask。
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto before = session.query(id);
    EXPECT_TRUE(before.has_value());
    if(!before) co_return;
    EXPECT_GT(before->bytes_done, 0u) << "the first file request must have gone out before pausing";
    EXPECT_EQ(before->request_gated_sources, 0u) << "nothing may be gated while data is flowing";

    // resume grace(见 FileRequestLedger::grant_resume_grace)让单次暂停恢复立即重问 —— 闸门在
    // 那条路径上按设计**观察不到**。要把 worker 逼进闸门, 得先用两轮"暂停恢复+等重问真的发出"
    // 把该对端的影子分消费到 6(每次宽限后的早问 +3), 第三次恢复的宽限被分数护栏拒绝, worker
    // 才会真的停在闸门里 —— 这同时也是护栏回落行为在 Session 层的验证。
    // "重问已发出"的判据 = 新一代 worker 建立了连接(connected_peers > 0)再加一小段缓冲:
    // mock 本地建连后 STARTUPLOADREQ 的 commit 是毫秒级。**不能**用 bytes_done 增长当判据 ——
    // pause 后 worker 排空期间在途块仍会落盘, resume 后毫秒级就能看到"增长", 那是暂停前的
    // 残余而非重问的证据; 被它骗过会在宽限尚未消费时就进入下一轮, 影子分根本没涨。
    for(int round = 0; round < 2; ++round){
      bool p = session.pause(id);
      EXPECT_TRUE(p) << "grace round " << round;
      if(!p) co_return;
      timer.expires_after(400ms); co_await timer.async_wait(asio::use_awaitable);
      bool r = session.resume(id);
      EXPECT_TRUE(r) << "grace round " << round;
      if(!r) co_return;
      bool reconnected = false;
      for(int i=0;i<300;++i){
        auto s = session.query(id);
        if(s && s->state == TaskState::downloading && s->connected_peers > 0){ reconnected = true; break; }
        timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
      }
      EXPECT_TRUE(reconnected) << "resume grace round " << round
                               << " must reconnect immediately (grace lets the re-ask go out)";
      if(!reconnected) break;
      timer.expires_after(250ms); co_await timer.async_wait(asio::use_awaitable);   // commit 落账缓冲
    }

    bool paused_ok = session.pause(id);
    EXPECT_TRUE(paused_ok);
    if(!paused_ok) co_return;
    // 等旧代协程真正退出, 否则 resume 只会把任务留在 queued 由 pump 接力(见 Session::resume)。
    timer.expires_after(400ms); co_await timer.async_wait(asio::use_awaitable);
    bool resumed_ok = session.resume(id);
    EXPECT_TRUE(resumed_ok);
    if(!resumed_ok) co_return;

    // 恢复之后轮询到"被闸门挡住"的那一刻。上限 2.5s(< kReask, 闸门必然还没解除)。
    std::optional<ed2k::session::TaskSnapshot> gated;
    for(int i=0;i<125;++i){
      auto s = session.query(id);
      if(s && s->request_gated_sources > 0){ gated = s; break; }
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(gated.has_value())
        << "resuming must park at least one worker in the anti-ban file-request gate";
    // 断言失败时也**不能**提前 co_return: 下载协程仍在途、.part 句柄仍打开, 直接退出会让
    // 末尾的 remove_all 撞上 Windows 的共享冲突, 把一条清晰的断言失败变成一次挂起。
    if(gated){
      EXPECT_EQ(gated->connected_peers, 0u) << "a gated worker holds no connection";
      EXPECT_EQ(gated->error, make_error_code(errc::request_throttled))
          << "actual: " << gated->error.message();
      EXPECT_NE(gated->state, TaskState::failed) << "the gate is a wait, not a failure";
      EXPECT_GT(gated->request_gate_remaining, 0ms) << "a live gate must report a positive countdown";
      EXPECT_LE(gated->request_gate_remaining, kReask) << "the countdown cannot exceed one full interval";

      // 倒计时必须是活的: 闸门期间没有任何引擎事件, 若 Session 直接存下上报的那个剩余值,
      // 这里两次读到的会是同一个数。
      timer.expires_after(300ms); co_await timer.async_wait(asio::use_awaitable);
      auto later = session.query(id);
      EXPECT_TRUE(later.has_value());
      if(later && later->request_gated_sources > 0){
        EXPECT_LT(later->request_gate_remaining, gated->request_gate_remaining)
            << "countdown froze at " << gated->request_gate_remaining.count() << "ms";
      }
    }

    // 闸门解除后任务照常跑完, 且那条等待原因被清掉(不残留在 completed 上)。
    for(int i=0;i<1200;++i){
      auto s = session.query(id);
      if(s && (s->state == TaskState::completed || s->state == TaskState::failed)) break;
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto done = session.query(id);
    EXPECT_TRUE(done.has_value());
    if(!done) co_return;
    EXPECT_EQ(done->state, TaskState::completed) << done->error.message();
    EXPECT_FALSE(done->error) << "waiting reason must not survive the gate: " << done->error.message();
    EXPECT_EQ(done->request_gated_sources, 0u);
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 回归: cancel(remove_files=true) 在下载进行中(协程仍在途, 文件句柄未释放)直接调用时,
// 不能走"立即删除"(Windows 上文件被打开会因 ERROR_SHARING_VIOLATION 静默失败并泄漏),
// 必须走 pending_remove 延迟删除, 待 run_task 协程真正退出(句柄释放)后再删。
// (对比 PauseResumeCancelLifecycle: 那里的 cancel 发生在 completed 之后, 走的是立即删除
//  分支, 未覆盖此延迟删除路径。)
TEST(Session, CancelDownloadingRemovesFilesAfterCoroutineExits){
  auto mf = make_mock_file(0x99, 0xAA);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer_slow(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_cancel_inflight_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  Ed2kFileLink link; link.name="q.bin"; link.size=PART*2; link.hash=mf.fhash;
  auto out = tmp_dir / "q.bin";
  auto met = std::filesystem::path(out.string() + ".part.met");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    // 等到 downloading 且已有进度(此时协程仍在途, 文件句柄仍打开)
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::downloading);
    EXPECT_GT(snap->bytes_done, 0u);
    bool cancelled_ok = session.cancel(id, true);
    EXPECT_TRUE(cancelled_ok);
    if(!cancelled_ok) co_return;
    EXPECT_FALSE(session.query(id).has_value());   // 任务立即从注册表移除
    // 轮询等待协程真正退出(句柄释放)后文件被删除
    for(int i=0;i<150 && (std::filesystem::exists(out) || std::filesystem::exists(met));++i){
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(std::filesystem::exists(out));
    EXPECT_FALSE(std::filesystem::exists(met));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 回归(原始缺陷的真实触发路径): pause() 只是同步改 state=paused, 并不等旧协程真正退出——
// 旧协程此刻可能仍卡在 co_await dl.run() 里、PartFile 句柄未释放。若 cancel(id,true) 在
// pause 后立即调用(不等旧协程排空), 早期实现会因误判"paused == 已停"走立即删除, 在 Windows
// 上因 ERROR_SHARING_VIOLATION 静默失败并泄漏 .part/.part.met。现改为按 Impl 级在途协程计数
// 判断, 应正确走延迟删除(等最后一个持句柄的协程退出后再删)。
TEST(Session, CancelPausedRemovesFilesAfterCoroutineExits){
  auto mf = make_mock_file(0xBB, 0xCC);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer_slow(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_cancel_paused_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  Ed2kFileLink link; link.name="r.bin"; link.size=PART*2; link.hash=mf.fhash;
  auto out = tmp_dir / "r.bin";
  auto met = std::filesystem::path(out.string() + ".part.met");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    // 等到 downloading 且已有进度(此时协程仍在途, 文件句柄仍打开)
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::downloading);
    EXPECT_GT(snap->bytes_done, 0u);
    bool paused_ok = session.pause(id);
    EXPECT_TRUE(paused_ok);
    if(!paused_ok) co_return;
    // 关键: 不等待(不 sleep), 立即 cancel — 复现"旧协程尚未排空即 cancel"的竞态窗口
    bool cancelled_ok = session.cancel(id, true);
    EXPECT_TRUE(cancelled_ok);
    if(!cancelled_ok) co_return;
    EXPECT_FALSE(session.query(id).has_value());
    for(int i=0;i<200 && (std::filesystem::exists(out) || std::filesystem::exists(met));++i){
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(std::filesystem::exists(out));
    EXPECT_FALSE(std::filesystem::exists(met));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 回归: pause 后立即(不等旧协程退出) resume, 随后 cancel(id, true) —— 文件必须在所有协程
// 都释放句柄之后被删掉, 而不是在仍有协程在途时就"立即删"(Windows 上会因
// ERROR_SHARING_VIOLATION 静默失败并泄漏 .part/.part.met)。
// F4 之后这条路径的时序变了: resume() 不再当场 pump 起新一代 —— 只要该 id 仍有在途协程,
// 任务就留在 queued, 由最后一个在途协程退出时的 on_task_coroutine_exit → finish_slot →
// pump() 接力启动(理由见 session.cpp pump() 内注释: 两代并存会各写各的 PartFile/.part.met
// 并互相覆盖)。因此本用例现在覆盖的是"pause→立即 resume→排队重启→cancel"这条链路,
// 而不再是修复前那个"新旧两代同时在途"的窗口; Impl 级在途计数作为纵深防御保留。
TEST(Session, PauseResumeCancelRemovesFiles){
  auto mf = make_mock_file(0xDD, 0xEE);
  IoRuntime rt;
  // resume 会触发第二次登录+连接, 手工 tcp::acceptor 循环 accept(先例见 app_download_test.cpp:196-206)。
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await peer_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf]() mutable -> asio::awaitable<void>{
          try { co_await serve_full_peer_slow(std::move(sock), mf); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await srv_acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &mf, peer_port]() mutable -> asio::awaitable<void>{
          try { co_await serve_login_and_one_source(std::move(sock), mf, peer_port); } catch(...) {}
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_pause_resume_cancel_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv_acceptor.local_endpoint().port()};
  Session session(rt, cfg);
  Ed2kFileLink link; link.name="s.bin"; link.size=PART*2; link.hash=mf.fhash;
  auto out = tmp_dir / "s.bin";
  auto met = std::filesystem::path(out.string() + ".part.met");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::downloading);
    EXPECT_GT(snap->bytes_done, 0u);
    bool paused_ok = session.pause(id);
    EXPECT_TRUE(paused_ok);
    if(!paused_ok) co_return;
    // 关键: 不等待旧协程排空, 立即 resume — 制造新旧两代协程同时在途的竞态窗口
    bool resumed_ok = session.resume(id);
    EXPECT_TRUE(resumed_ok);
    if(!resumed_ok) co_return;
    // 等新一代重新进入 downloading(第二次连接由手工 acceptor 再次 accept)
    for(int i=0;i<600;++i){
      auto s = session.query(id);
      if(s && s->state == TaskState::downloading && s->bytes_done > 0) break;
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    snap = session.query(id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::downloading);
    bool cancelled_ok = session.cancel(id, true);
    EXPECT_TRUE(cancelled_ok);
    if(!cancelled_ok) co_return;
    EXPECT_FALSE(session.query(id).has_value());
    for(int i=0;i<300 && (std::filesystem::exists(out) || std::filesystem::exists(met));++i){
      timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(std::filesystem::exists(out));
    EXPECT_FALSE(std::filesystem::exists(met));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// B6a: 搜索服务器 GETSOURCES 查无结果(serve_login_zero_sources), 链接自带 "s=127.0.0.1:<peer_port>"
// 源提示、且 self->servers 为空(不触发 B6b UDP 兜底)——下载能否完成只取决于 run_task 是否真的把
// 链接内嵌的源提示并入了初始源集合并据此连了那个 peer。
TEST(Session, LinkEmbeddedSourceHintUsedWhenServerReturnsNoSources){
  auto mf = make_mock_file(0x77, 0x88);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_zero_sources(std::move(s), mf); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_link_hint";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  link.sources.push_back("127.0.0.1:" + std::to_string(peer.port()));   // B6a: 链接内嵌源提示
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      EXPECT_TRUE(snap.has_value());
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed)
        << snap->error.message() << " (run_task must seed the link-embedded s= source hint)";
    EXPECT_EQ(snap->bytes_done, PART*2);
    EXPECT_EQ(snap->known_sources, 1u);   // 唯一已知源来自链接提示, 而非服务器(服务器回了 0 个)
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(out));
  EXPECT_EQ(std::filesystem::file_size(out), PART*2);
  std::filesystem::remove_all(tmp_dir);
}

// B6a 的另一半: eMule "复制含源的 ED2K 链接" 产出的直连源在 "|sources,ip:port|" 段里, 解析后落
// 在 link.peer_sources(与 "s=" 那批 HTTP 备用源 URL 是两个不同的字段, 见 ed2k_link.hpp:18-25)。
// 上一批只加了解析, run_task 的链接源循环仍然只遍历 link.sources —— peer_sources 被解出来后原地
// 丢弃, 修复不生效。本用例刻意让 link.sources 为空、只放 peer_sources, 且服务器回零源、
// self->servers 为空(不触发 B6b UDP 兜底): 下载能否完成完全取决于 peer_sources 是否被消费。
TEST(Session, LinkEmbeddedPeerSourcesUsedWhenServerReturnsNoSources){
  auto mf = make_mock_file(0x5A, 0xA5);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_zero_sources(std::move(s), mf); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_link_peer_sources";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  // 只填 peer_sources("sources," 段), 不填 sources("s=" 段)。
  link.peer_sources.push_back("127.0.0.1:" + std::to_string(peer.port()));
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      EXPECT_TRUE(snap.has_value());
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed)
        << snap->error.message() << " (run_task must also seed link.peer_sources, not just link.sources)";
    EXPECT_EQ(snap->bytes_done, PART*2);
    EXPECT_EQ(snap->known_sources, 1u);   // 唯一已知源来自链接的 "sources," 段
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(out));
  EXPECT_EQ(std::filesystem::file_size(out), PART*2);
  std::filesystem::remove_all(tmp_dir);
}

// B6b: 搜索服务器 GETSOURCES 查无结果(serve_login_zero_sources), 链接不带任何 "s=" 提示(B6a 不
// 参与), 但 self->servers 里有一台已知服务器(经 add_server 注册, 指向下面的 MockUdpServer)——
// 下载能否完成只取决于 run_task 是否真的对该服务器发起了 UDP GLOBGETSOURCES2 并把结果并入源集合。
TEST(Session, UdpGlobalSourcesFallbackUsedWhenServerReturnsNoSources){
  auto mf = make_mock_file(0x99, 0xAA);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_zero_sources(std::move(s), mf); co_return; });

  ed2k::test::MockUdpServer udp_srv(rt.context());
  bool saw_glob_get_sources2 = false;
  udp_srv.serve([&](udp::socket& s, const Packet& request, const udp::endpoint& from) -> asio::awaitable<void>{
    // P1 opcode 分流后: add_server 注册的服务器 udp_flags 未知(0), 引擎按老版 GLOBGETSOURCES
    // 发问 —— 两种取源 opcode 都算"确实问过"。
    saw_glob_get_sources2 = (request.opcode == ed2k::server::udpop::GLOBGETSOURCES2 ||
                             request.opcode == ed2k::server::udpop::GLOBGETSOURCES);
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
    w.u32(0x0100007Fu); w.u16(peer.port());               // 唯一源: 127.0.0.1:<peer_port> HighID
    co_await ed2k::test::send_packet_to(s, from, ed2k::server::udpop::GLOBFOUNDSOURCES2, w.take());
    co_return;
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_udp_global";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  // F1: server.met 里存的是 **TCP** 端口, eD2k 约定服务器 UDP 端口 = TCP 端口 + 4。因此这里要按
  // mock UDP 端口 - 4 登记, 才能让引擎的换算落到 udp_srv 上。修复前引擎直接把登记端口当 UDP
  // 端口用, 对真实服务器永远打空。
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_srv.port() - 4), "udp-fallback-test");

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;   // 无 s= 提示: 只测 B6b
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      EXPECT_TRUE(snap.has_value());
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed)
        << snap->error.message() << " (run_task must fall back to UDP GLOBGETSOURCES2 when the server has zero sources)";
    EXPECT_EQ(snap->bytes_done, PART*2);
    EXPECT_EQ(snap->known_sources, 1u);   // 唯一已知源来自 UDP 全局兜底
    EXPECT_TRUE(saw_glob_get_sources2);
    co_return;
  });
  ASSERT_TRUE(std::filesystem::exists(out));
  EXPECT_EQ(std::filesystem::file_size(out), PART*2);
  std::filesystem::remove_all(tmp_dir);
}

// F1: 全局 UDP 取源的**广度**。eD2k 每台服务器的源索引彼此独立(A 服务器登记 3 个源, B 服务器
// 登记的是另外 4 个, 没有任何同步), 因此必须问遍已知服务器表并取并集。本用例是三重阉割的
// 回归门, 逐条对照"逐服务器轮询全局源"应有的行为:
//   (a) 登录的那台服务器**已经**回了一个源(serve_login_and_one_source) —— 旧代码的
//       `if(gs->sources.empty())` 门会因此整段跳过 UDP 取源; 正确形状里没有这道门, "已经有源"
//       恰恰是最需要补广度的时刻。
//   (b) 两台已知服务器各自登记**不同**的源 —— 旧代码 `if(!gs->sources.empty()) break;` 拿到
//       第一台的源就停; 正确形状是遍历整张已知服务器表, 对每一台都发。
//   (c) server.met 存的是 TCP 端口, 服务器 UDP 端口 = TCP 端口 + 4 —— 旧代码直接拿 TCP 端口当
//       UDP 端口用, 对真实服务器整条路径永远打空。
// 断言: 两台 UDP 服务器都收到了 GLOBGETSOURCES2, 且 known_sources = 1(TCP) + 2(UDP 并集) = 3。
TEST(Session, UdpGlobalSourcesQueriesEveryServerEvenWhenSourcesAlreadyKnown){
  auto mf = make_mock_file(0xC1, 0xC2);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  // 关键差异: 服务器**有**源(不是 zero_sources), 于是"零源才兜底"的旧门槛会整段跳过 UDP。
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  // 两台 UDP 服务器各自只知道一个(彼此不同的)源。用不可连的占位端口作为源地址: 它们只需要被
  // 计入源集合即可, 真正供块的仍是上面那个 peer(下载完成不依赖它们)。
  std::atomic<int> udp_hits_a{0}, udp_hits_b{0};
  auto answer_with = [&](std::uint16_t src_port, std::atomic<int>& counter){
    return [&counter, src_port, &mf](udp::socket& s, const Packet& request,
                                     const udp::endpoint& from) -> asio::awaitable<void>{
      if(request.opcode != ed2k::server::udpop::GLOBGETSOURCES2 &&
         request.opcode != ed2k::server::udpop::GLOBGETSOURCES) co_return;
      ++counter;
      codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
      w.u32(0x0100007Fu); w.u16(src_port);
      co_await ed2k::test::send_packet_to(s, from, ed2k::server::udpop::GLOBFOUNDSOURCES2, w.take());
      co_return;
    };
  };
  ed2k::test::MockUdpServer udp_a(rt.context());
  ed2k::test::MockUdpServer udp_b(rt.context());
  udp_a.serve(answer_with(9001, udp_hits_a));
  udp_b.serve(answer_with(9002, udp_hits_b));

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_udp_breadth";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  // 登记的是 TCP 端口, 引擎按 +4 换算到 mock 的 UDP 端口(见上面 (c))。
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_a.port() - 4), "udp-a");
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_b.port() - 4), "udp-b");

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<600;++i){
      auto snap = session.query(task_id);
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed) << snap->error.message();
    EXPECT_EQ(snap->known_sources, 3u)
        << "every known server must be polled and their (independent) source indexes unioned";
    co_return;
  });
  EXPECT_GE(udp_hits_a.load(), 1) << "first known server must receive GLOBGETSOURCES2";
  EXPECT_GE(udp_hits_b.load(), 1)
      << "second known server must be polled too - no early break once the first one answered";
  std::filesystem::remove_all(tmp_dir);
}

// F1 随行修复: 全局 UDP 取源是个 barrier(收满全部子查询才返回)且跑在 dl.run() **之前**, 所以
// 整步耗时等于最慢那一台的超时。它此前用的是 cfg.per_server_timeout(默认 30s), 于是服务器表里
// 只要有一台不响应, 每次开始下载都要先干等满 30 秒 —— 而实测用户机器上的 8 台里恰好就有一台
// 常年不应答(有应答的 7 台全部在 400ms 内返回, 见 udp_source_poll_timeout 注释里的标定数据)。
// 本用例把这条钉住: 一台死的 UDP 服务器不得把下载启动拖满 per_server_timeout。
// RED(把 udp_source_poll_timeout 换回 cfg.per_server_timeout 验证): 耗时约 20s, 本用例的
// 时间断言失败。GREEN: 约 2s(等满 clamp)+ 下载时间。
TEST(Session, UnresponsiveUdpServerDoesNotStallDownloadStartForTheWholeServerTimeout){
  auto mf = make_mock_file(0xD1, 0xD2);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  // 一台正常应答的 UDP 服务器 + 一台**收到但永不回**的。用 mock 而非"空端口": 空端口会收到 ICMP
  // port unreachable 从而立刻报错, 根本走不到超时路径, 测不出这个缺陷。
  std::atomic<int> live_hits{0}, dead_hits{0};
  ed2k::test::MockUdpServer udp_live(rt.context());
  ed2k::test::MockUdpServer udp_dead(rt.context());
  udp_live.serve([&](udp::socket& s, const Packet& request,
                     const udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != ed2k::server::udpop::GLOBGETSOURCES2 &&
       request.opcode != ed2k::server::udpop::GLOBGETSOURCES) co_return;
    ++live_hits;
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(1);
    w.u32(0x0100007Fu); w.u16(9101);
    co_await ed2k::test::send_packet_to(s, from, ed2k::server::udpop::GLOBFOUNDSOURCES2, w.take());
    co_return;
  });
  udp_dead.serve([&](udp::socket&, const Packet& request,
                     const udp::endpoint&) -> asio::awaitable<void>{
    if(request.opcode == ed2k::server::udpop::GLOBGETSOURCES2 ||
       request.opcode == ed2k::server::udpop::GLOBGETSOURCES) ++dead_hits;
    co_return;   // 刻意不应答
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_udp_deadline";
  std::filesystem::create_directories(tmp_dir);
  auto out = tmp_dir / "t.bin";
  std::filesystem::remove(out);
  std::filesystem::remove(out.string() + ".part.met");

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  // 关键: 远大于 udp_source_poll_timeout 的 2s clamp。登录/TCP 取源都打在立即应答的 mock 上,
  // 因此这个大值只可能在 UDP barrier 这一处被真正等满。
  cfg.per_server_timeout = 20000ms;
  cfg.task_io_timeout = 60000ms;   // 足够大, 好让"没修"的情况也能跑完 —— 断言纯粹关于耗时
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_live.port() - 4), "udp-live");
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_dead.port() - 4), "udp-dead");

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  std::uint64_t task_id = 0;
  std::chrono::steady_clock::duration elapsed{};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    const auto t0 = std::chrono::steady_clock::now();
    task_id = session.add_download(link, tmp_dir);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<1200;++i){
      auto snap = session.query(task_id);
      if(!snap) break;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    elapsed = std::chrono::steady_clock::now() - t0;
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed) << snap->error.message();
    co_return;
  });
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
  EXPECT_LT(ms, 10000)
      << "an unresponsive UDP server must not hold download start for the whole "
         "per_server_timeout (20s); took " << ms << "ms";
  EXPECT_GE(dead_hits.load(), 1) << "the unresponsive server must still have been asked";
  EXPECT_GE(live_hits.load(), 1) << "the responsive server must still be collected from";
  std::filesystem::remove_all(tmp_dir);
}

// mock server: LOGIN→IDCHANGE(HighID), 之后**反复**对每一次 GETSOURCES 都回 0 个源。
// serve_login_zero_sources 只应答第一次(第二次开始靠超时), 而下面这个用例需要等待循环以
// source_reask_interval 的真实节拍连转数轮, 不能每轮都被 per_server_timeout 拖住。
static asio::awaitable<void> serve_login_zero_sources_repeating(tcp::socket s, const MockFile& mf){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()) co_return;                              // 连接关闭
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);        // count=0: 该服务器对这个文件查无结果
    co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  }
}

// F1 节流: "没有可用源"的等待循环里那条全局 UDP 取源腿必须按**每(文件, 服务器)**的
// kUdpGlobalSourceReaskInterval(1300s: 同一文件对同一台服务器的全局 UDP 取源冷却)节流, 而不是
// 跟着循环体本身的 source_reask_interval(默认 180s)节拍每轮把整张服务器表轰一遍。
// 【为什么要紧】源枯竭/全 LowID 的任务会永远留在这个循环里, 于是每台已知服务器每 180 秒收到一个
// GLOBGETSOURCES2(每小时 20 次/台), N 个这样的任务各自计时就是 N 倍。eserver/lugdunum 的 UDP
// flood 保护会开始丢包并临时拉黑该 IP —— 连正常下载任务那条合规的 1300s 腿也一起哑掉。
// 本用例: 服务器恒回 0 源(任务永远卡在等待循环), source_reask_interval 压到 400ms, 观察 4 秒。
// 断言 UDP 服务器收到的 GLOBGETSOURCES2 只有"任务刚创建时那一次"(1 次), 循环里的重复发问全部
// 被冷却期挡住。
TEST(Session, WaitLoopUdpGlobalSourcePollsAreThrottledPerServer){
  auto mf = make_mock_file(0xE1, 0xE2);
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_zero_sources_repeating(std::move(s), mf); co_return; });

  std::atomic<int> udp_hits{0};
  ed2k::test::MockUdpServer udp_srv(rt.context());
  udp_srv.serve([&](udp::socket& s, const Packet& request,
                    const udp::endpoint& from) -> asio::awaitable<void>{
    if(request.opcode != ed2k::server::udpop::GLOBGETSOURCES2 &&
       request.opcode != ed2k::server::udpop::GLOBGETSOURCES) co_return;
    ++udp_hits;
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);        // 同样查无结果: 任务留在等待循环里
    co_await ed2k::test::send_packet_to(s, from, ed2k::server::udpop::GLOBFOUNDSOURCES2, w.take());
    co_return;
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_udp_throttle";
  std::filesystem::create_directories(tmp_dir);

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 1000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.source_reask_interval = 400ms;   // 等待循环的节拍(生产 180s); 压短以便在几秒内转上数轮
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  session.add_server(IPv4::from_dotted("127.0.0.1").value(),
                     static_cast<std::uint16_t>(udp_srv.port() - 4), "udp-throttle");

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  // 观察窗口 4s / 每轮约 400ms(等待) + TCP 重问(mock 立即应答) => 循环至少转了这么多轮。
  // 修复前实测 10 个包(1 次首轮询问 + 9 轮循环重发), 修复后应当只剩首轮那 1 个。
  const int min_loop_rounds = 5;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<80;++i){                                   // 80 * 50ms = 4s
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(snap) EXPECT_EQ(snap->state, TaskState::connecting)
        << "the task must still be waiting for a usable source for this test to mean anything";
    co_return;
  });
  EXPECT_GE(udp_hits.load(), 1)
      << "the one-shot poll issued right after the task is added must not be throttled away";
  EXPECT_LE(udp_hits.load(), 1)
      << "the wait loop must not re-poll the same server before kUdpGlobalSourceReaskInterval "
         "elapses; observed " << udp_hits.load() << " packets in ~4s (>= " << min_loop_rounds
      << " wait-loop rounds)";
  std::filesystem::remove_all(tmp_dir);
}

// P2c(Task 9): engine-to-engine 队列/reask 全链路。两个真实 Session: U 分享(max_upload_slots=1,
// 逼迫排队)+ D 下载(极短 peer_reask_interval, 逼真走 UDP reask 保活而非等生产默认 60s)。用一个
// 原始 TCP 客户端(occupier)预占 U 的唯一上传槽位, D 随后连接必然排队而非直接被接受; D 的短
// reask 间隔驱使其在 TCP 静默后发 REASKFILEPING, U 的 UDP 应答器(A8)回 REASKACK(当前排名);
// occupier 断开释放槽位后, U 的 UploadSession 在下一次排队短轮询(A8 的自我提升机制, 见
// upload_session.cpp::run() 实现注释)里发现槽位已空、主动下发 ACCEPTUPLOADREQ, D 的
// queue_wait_phase 据此转入下载、完整拉取多块文件并按内容逐字节比对。
// RED(改动前): U 从不应答 REASKFILEPING(A8 缺失), 也没有任何机制在槽位释放后把排队中的 D
// 晋升为 active(UploadQueue::tick() 生产代码从未调用)——D 会一直排队直到 kQueueWaitMax(30min)
// 才超时放弃, 本用例的完成断言会失败(经 git stash 验证, 见 report)。
TEST(Session, EngineToEngineQueuedDownloadCompletesAfterReaskAndSlotRelease){
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_e2e_share";
  auto data_dir_u = std::filesystem::temp_directory_path() / "ed2k_e2e_data_u";
  auto data_dir_d = std::filesystem::temp_directory_path() / "ed2k_e2e_data_d";
  std::filesystem::remove_all(share_dir);
  std::filesystem::remove_all(data_dir_u);
  std::filesystem::remove_all(data_dir_d);
  std::filesystem::create_directories(share_dir);
  std::filesystem::create_directories(data_dir_u);
  std::filesystem::create_directories(data_dir_d);

  // ~3.5 个 AICH block(184320B/块, 单 part, 远小于 PART_SIZE): 真正走多次 REQUESTPARTS/
  // SENDINGPART 拉取, 而不是 1 字节文件, 但仍保持测试在 loopback 上快速完成。
  const auto data_size = static_cast<std::size_t>(3 * 184320 + 777);
  std::vector<std::byte> data(data_size);
  { std::uint32_t x = 0xE2E00001u;
    for(std::size_t i = 0; i < data_size; ++i){
      x ^= x << 13; x ^= x >> 17; x ^= x << 5;
      data[i] = std::byte(x & 0xFFu);
    }
  }
  const auto shared_path = share_dir / "e2e_payload.bin";
  { std::ofstream f(shared_path, std::ios::binary|std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size())); }

  IoRuntime rt;

  // Session U: 上传方。max_upload_slots=1 强制排队场景; UDP reask 应答由本任务(A8)提供。
  constexpr std::uint16_t kSessionUPort = 48192;   // 与既有用例(48173-48177, 48191)不同的专用端口
  SessionConfig cfg_u;
  cfg_u.data_dir = data_dir_u;
  cfg_u.tcp_port = kSessionUPort;
  cfg_u.max_upload_slots = 1;
  Session session_u(rt, cfg_u);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session_u.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto shared = session_u.shared_files();
  ASSERT_EQ(shared.size(), 1u);
  const auto hash = shared[0].hash;
  const auto size = shared[0].size;
  EXPECT_EQ(size, data.size());

  // Session D: 下载方。极短 peer_reask_interval 逼真走 UDP reask 保活(而非等生产默认 60s)。
  // mock 服务器只登录并回 0 源(满足 run_task 的登录前提, 避免误连真实互联网服务器); 真源来自
  // 下面的链接内嵌 s=IP 源提示(B6a, 本 phase Task 6 已落地)。
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // GETSOURCES
    { codec::ByteWriter w; w.hash16(hash); w.u8(0);
      co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take()); }
    co_await keep_alive(s);
    co_return;
  });

  SessionConfig cfg_d;
  cfg_d.data_dir = data_dir_d;
  cfg_d.per_server_timeout = 3000ms;
  cfg_d.task_io_timeout = 20000ms;
  cfg_d.peer_reask_interval = 200ms;   // 生产默认 60s; 缩短到 200ms 让排队保活在测试时间尺度内发生
  cfg_d.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session_d(rt, cfg_d);

  Ed2kFileLink link;
  link.name = "e2e_payload.bin"; link.size = size; link.hash = hash;
  link.sources.push_back("127.0.0.1:" + std::to_string(kSessionUPort));   // B6a: 链接内嵌源提示

  auto out_path = data_dir_d / "e2e_payload.bin";
  std::uint64_t task_id = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // occupier: 原始 TCP 客户端预占 Session U 的唯一上传槽位(HELLO→STARTUPLOADREQ→
    // ACCEPTUPLOADREQ), 之后长时间静默持有连接不放, 逼迫随后而来的 Session D 真正排队而非
    // 直接被接受。
    tcp::socket occupier(rt.context());
    {
      auto [ec] = co_await occupier.async_connect(
          tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), kSessionUPort), asio::as_tuple(asio::use_awaitable));
      EXPECT_FALSE(ec); if(ec) co_return;
      ed2k::peer::HelloInfo h; h.nickname = "occupier";
      h.user_hash = *UserHash::from_hex("ffffffffffffffffffffffffffffffff");
      co_await send_pkt(occupier, ed2k::peer::op::HELLO, ed2k::peer::encode_hello_packet(h));
      auto hello_ans = co_await read_frame(occupier);
      EXPECT_FALSE(hello_ans.empty()); if(hello_ans.empty()) co_return;
      EXPECT_EQ(std::to_integer<std::uint8_t>(hello_ans[0]), ed2k::peer::op::HELLOANSWER);
      co_await send_pkt(occupier, ed2k::peer::op::STARTUPLOADREQ, ed2k::peer::encode_start_upload(hash));
      auto ans = co_await read_frame(occupier);
      EXPECT_FALSE(ans.empty()); if(ans.empty()) co_return;
      EXPECT_EQ(std::to_integer<std::uint8_t>(ans[0]), ed2k::peer::op::ACCEPTUPLOADREQ);
    }

    task_id = session_d.add_download(link, data_dir_d);
    EXPECT_NE(task_id, 0u);

    // 持有槽位一段时间(>= 2 个 peer_reask_interval 周期), 确保 Session D 真的排队并至少完成
    // 一次真实的 UDP REASKFILEPING/REASKACK 往返(A8), 而不是侥幸抢在它排队之前就释放槽位。
    asio::steady_timer hold(rt.context());
    hold.expires_after(500ms);
    co_await hold.async_wait(asio::use_awaitable);
    occupier.close();   // 释放槽位: 驱动 Session U 的排队短轮询(A8 的自我提升机制)晋升 Session D

    for(int i = 0; i < 600; ++i){
      auto snap = session_d.query(task_id);
      EXPECT_TRUE(snap.has_value());
      if(!snap) co_return;
      if(snap->state == TaskState::completed || snap->state == TaskState::failed) break;
      asio::steady_timer poll(rt.context());
      poll.expires_after(50ms);
      co_await poll.async_wait(asio::use_awaitable);
    }
    auto snap = session_d.query(task_id);
    EXPECT_TRUE(snap.has_value()); if(!snap) co_return;
    EXPECT_EQ(snap->state, TaskState::completed)
        << snap->error.message()
        << " (engine-to-engine queued download must complete via A8 reask-answer + slot-release promotion)";
    EXPECT_EQ(snap->bytes_done, data.size());
    co_return;
  });

  ASSERT_TRUE(std::filesystem::exists(out_path));
  ASSERT_EQ(std::filesystem::file_size(out_path), data.size());
  {
    std::ifstream f(out_path, std::ios::binary);
    std::vector<char> downloaded((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    ASSERT_EQ(downloaded.size(), data.size());
    EXPECT_TRUE(std::equal(downloaded.begin(), downloaded.end(), reinterpret_cast<const char*>(data.data())))
        << "downloaded bytes do not match the shared source file";
  }
  std::filesystem::remove_all(share_dir);
  std::filesystem::remove_all(data_dir_u);
  std::filesystem::remove_all(data_dir_d);
}

// === 反封禁账本的生命周期必须是 Session 级(而不是"一次 MultiSourceDownload::run()") ===
//
// eMule/aMule 的 AddRequestCount 对同一对端两次**文件请求**(TCP OP_STARTUPLOADREQ /
// UDP OP_REASKFILEPING)间隔 < MIN_REQUESTTIME(590s)累计计分, 累计到阈值静默 Ban 2 小时。
// 账本若只活一次 run(), 下面两条路径直接绕过它:
//   (1) 暂停/恢复: pause() 让任务协程退出、resume() 重新 run_task, 账本从零开始 —— 用户点一下
//       "暂停"再点"继续", 就对同一批对端立刻重发一遍 STARTUPLOADREQ。
//   (2) 多任务共用对端: 同一个 Session 里两个下载任务若有共同的源, 各自持一份账本各算各的账,
//       而对端看到的是**合并**后的请求流, 间隔可以被压到任意小。
// 下面两个用例分别钉住这两条。

// 排队但永不放行的 mock 对端, 记录每一次 STARTUPLOADREQ 的到达时刻与它索取的文件。
// files: 本对端"持有"的文件集合(按 SETREQFILEID 里的 hash 选中其一)——多任务用例里同一个对端
// 会先后被问到两个不同的文件。
// 刻意在 EMULEINFOANSWER 里通告 udp_port = 0: note_queued_source 对 0 端口直接跳过登记, 于是
// 本组用例里"文件请求"只剩 TCP STARTUPLOADREQ 一条发出路径, 时间线不被 UDP 保活搅动。
static asio::awaitable<void>
serve_queued_peer_recording(tcp::socket s, const std::vector<const MockFile*>& files,
                            std::vector<std::pair<std::chrono::steady_clock::time_point, FileHash>>& hits){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                            // HELLO
  { HelloInfo h; h.nickname="q"; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  (void)co_await read_frame(s);                            // EMULEINFO
  { MuleInfo mi; mi.udp_port = 0;
    co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), proto::eMule); }
  auto req = co_await read_frame(s);                       // SETREQFILEID
  if(req.size() < 17) co_return;
  const MockFile* mf = nullptr;
  { codec::ByteReader r(std::span<const std::byte>(req).subspan(1));
    const auto want = r.hash16();
    for(const auto* f : files) if(f->fhash.bytes() == want.bytes()) mf = f;
  }
  if(!mf) co_return;
  { codec::ByteWriter w; w.hash16(mf->fhash); w.u16(2); w.u8(0xFF); w.u8(0x03);   // 两 part 都有
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                            // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(mf->fhash); w.u16(2); w.hash16(mf->h0); w.hash16(mf->h1);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  // 相位未到期时引擎不会复用这条探测连接(见 download.cpp spawn 循环的 phase_due 判定), 于是
  // 这里会读到 EOF —— 那是正常路径, 不是失败。
  auto next = co_await read_frame_answering_sx2(s, mf->fhash);   // SX2(如被问) + REQUESTFILENAME
  if(next.empty()) co_return;
  { codec::ByteWriter w; w.hash16(mf->fhash); w.u32(4); w.blob(bytes({'n','a','m','e'}));
    co_await send_pkt(s, op::REQFILENAMEANSWER, w.take()); }
  auto up = co_await read_frame(s);                        // STARTUPLOADREQ
  if(up.empty()) co_return;
  hits.emplace_back(std::chrono::steady_clock::now(), mf->fhash);
  co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(7), proto::eMule);
  co_await keep_alive(s);                                  // 之后永远排队, 连接保持
  co_return;
}

// mock server: 登录 → IDCHANGE(HighID), 之后每次 GETSOURCES 都回"该 hash 有一个 127.0.0.1 源"。
// 回声式地按请求里的 hash 作答, 以便同一台 mock 服务同时服务多个不同文件的任务。
static asio::awaitable<void> serve_login_echo_one_source(tcp::socket s, std::uint16_t peer_port){
  (void)co_await read_frame(s);   // LOGINREQUEST
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  for(;;){
    auto body = co_await read_frame(s);   // GETSOURCES
    if(body.size() < 17) co_return;
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    const auto want = r.hash16();
    codec::ByteWriter w; w.hash16(want); w.u8(1); w.u32(0x0100007Fu); w.u16(peer_port);
    co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  }
}

// 排空并收工: 本组用例刻意让下载停在"永远排队"上, 不会自己走到终态, 因此必须在 run_coro 返回
// 之前把在途协程排干净——否则 rt.stop() 会把它们冻在挂起点上, 随后由 IoRuntime/Session 的析构
// 在别的线程上展开协程帧, 触发 SharedState::assert_owner。
// cancel(remove_files=true) 的删除动作被 Session 延迟到"该 id 最后一个在途协程退出"之后执行
// (见 session.cpp on_task_coroutine_exit), 因此"数据文件消失"正是一个精确、无竞态的排空信号。
static asio::awaitable<void> cancel_and_drain(Session& session, boost::asio::io_context& ctx,
                                              std::uint64_t id, const std::filesystem::path& out){
  session.cancel(id, true);
  asio::steady_timer poll(ctx);
  for(int i=0;i<200;++i){
    if(!std::filesystem::exists(out)) co_return;
    poll.expires_after(20ms);
    co_await poll.async_wait(asio::use_awaitable);
  }
  co_return;
}

// 反复 accept 的监听循环(MockPeer/MockServer 只接一条连接, 这里要接多条: 暂停/恢复会重新拨号,
// 相位未到期时探测连接也会被丢弃后重连)。
static void accept_loop(asio::io_context& ctx, tcp::acceptor& acc,
                        std::function<asio::awaitable<void>(tcp::socket)> handler){
  asio::co_spawn(ctx, [&ctx, &acc, handler]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acc.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(ctx, [sock = std::move(sock), handler]() mutable -> asio::awaitable<void>{
        try { co_await handler(std::move(sock)); } catch(...) {}
        co_return;
      }, asio::detached);
    }
  }, asio::detached);
}

// (1) 暂停 → 立刻恢复: 账本继承相位, 但**经影子计分授予宽限**, 恢复后的第一轮请求立即可发。
// 语义演进史: 最早 resume 起的新一代 run() 建全新空账本 -> 恢复即重轰(每次都吃对端 +3 恶意分);
// 第一次修复把账本升到 Session 级、任何早问都被硬挡 -> 冷门资源(全部源都在冷却中)恢复后要
// 干等满整个剩余相位(最长 600s), 比对端的真实容忍度(aMule CheckForAggressive: 早问 +3/礼貌
// -1/Ban@10, 即容忍连续 3 次早问)严格 4 倍; 现在按影子分授予恢复宽限 -- 单次暂停恢复秒重问
// (影子分 +3, 安全区内), 连续暴力暂停恢复自第三次起自动回落到硬等待(分数护栏见
// file_request_ledger_test.cpp)。本用例断言用户最常见的单次操作: 恢复后的重问**不再**被迫
// 等满一个 kReask 周期。
TEST(Session, ResumeGraceReasksPromptlyAfterPause){
  auto mf = make_mock_file(0x81, 0x82);
  IoRuntime rt;
  std::vector<std::pair<std::chrono::steady_clock::time_point, FileHash>> hits;
  const std::vector<const MockFile*> files{&mf};

  tcp::acceptor peer_acc(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acc.local_endpoint().port();
  accept_loop(rt.context(), peer_acc, [&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_queued_peer_recording(std::move(s), files, hits); co_return; });

  tcp::acceptor srv_acc(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t srv_port = srv_acc.local_endpoint().port();
  accept_loop(rt.context(), srv_acc, [peer_port](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_echo_one_source(std::move(s), peer_port); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_antiban_pause";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  constexpr auto kReask = 2000ms;        // 生产 600s(>= eMule MIN_REQUESTTIME 590s), 测试缩短
  constexpr auto kArrivalSlack = 50ms;   // 断言点在 mock 侧(到达), 闸门在引擎侧(发出前), 差回环抖动
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.peer_reask_interval = kReask;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv_port};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="pause.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    const auto id = session.add_download(link, tmp_dir);
    EXPECT_NE(id, 0u);
    asio::steady_timer poll(rt.context());
    for(int i=0;i<300 && hits.empty();++i){
      poll.expires_after(20ms); co_await poll.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(hits.empty()) << "peer never received the first STARTUPLOADREQ";
    if(hits.empty()){ co_await cancel_and_drain(session, rt.context(), id, tmp_dir/link.name); co_return; }
    EXPECT_TRUE(session.pause(id));
    EXPECT_TRUE(session.resume(id));   // 立刻恢复: 用户最常见的操作序列
    for(int i=0;i<500 && hits.size()<2;++i){
      poll.expires_after(20ms); co_await poll.async_wait(asio::use_awaitable);
    }
    co_await cancel_and_drain(session, rt.context(), id, tmp_dir/link.name);
    co_return;
  });

  ASSERT_GE(hits.size(), 2u)
      << "resume must re-ask the peer (test needs both requests to observe the gap)";
  const auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(hits[1].first - hits[0].first);
  // 宽限生效的证据: 恢复后的重问明显早于一个完整的 kReask 周期(修复前恰好相反, 断言
  // gap >= kReask)。上限取 kReask 的一半: 真实间隔 = pause/resume 的协程排空 + 重连握手,
  // 亚秒级; 一半周期(1s)留足慢机器余量, 又与"干等满周期"(2s)清晰分得开。
  EXPECT_LT(gap, kReask / 2)
      << "STARTUPLOADREQ after resume took " << gap.count() << "ms; the resume grace must let the "
         "first re-ask go out immediately (shadow score is in the safe zone for a single pause/resume)";
  std::filesystem::remove_all(tmp_dir);
}

// (2) 同一 Session 里两个任务共用一个对端时, 合并后的请求流仍受同一份账本约束。
// 修复前每个任务各持一份 run 级账本, 对端却只有一个 —— 它看到的是两股请求流的并集, 间隔可以
// 被压到毫秒级。eMule 的账更是 per-client 的(一个 CUpDownClient 同时只能为一个文件排队),
// 因此这里刻意用"每对端一条相位", 不按文件再分。
TEST(Session, FileRequestPhaseIsSharedAcrossConcurrentTasks){
  auto mf_a = make_mock_file(0x83, 0x84);
  auto mf_b = make_mock_file(0x85, 0x86);
  ASSERT_NE(mf_a.fhash.bytes(), mf_b.fhash.bytes());
  IoRuntime rt;
  std::vector<std::pair<std::chrono::steady_clock::time_point, FileHash>> hits;
  const std::vector<const MockFile*> files{&mf_a, &mf_b};

  tcp::acceptor peer_acc(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acc.local_endpoint().port();
  accept_loop(rt.context(), peer_acc, [&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_queued_peer_recording(std::move(s), files, hits); co_return; });

  tcp::acceptor srv_acc(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t srv_port = srv_acc.local_endpoint().port();
  accept_loop(rt.context(), srv_acc, [peer_port](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_echo_one_source(std::move(s), peer_port); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_antiban_tasks";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  constexpr auto kReask = 2000ms;
  constexpr auto kArrivalSlack = 50ms;
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 3000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.peer_reask_interval = kReask;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv_port};
  Session session(rt, cfg);

  Ed2kFileLink link_a; link_a.name="task_a.bin"; link_a.size=PART*2; link_a.hash=mf_a.fhash;
  Ed2kFileLink link_b; link_b.name="task_b.bin"; link_b.size=PART*2; link_b.hash=mf_b.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    const auto id_a = session.add_download(link_a, tmp_dir);
    const auto id_b = session.add_download(link_b, tmp_dir);
    EXPECT_NE(id_a, 0u); EXPECT_NE(id_b, 0u);
    asio::steady_timer poll(rt.context());
    for(int i=0;i<500 && hits.size()<2;++i){
      poll.expires_after(20ms); co_await poll.async_wait(asio::use_awaitable);
    }
    co_await cancel_and_drain(session, rt.context(), id_a, tmp_dir/link_a.name);
    co_await cancel_and_drain(session, rt.context(), id_b, tmp_dir/link_b.name);
    co_return;
  });

  ASSERT_GE(hits.size(), 2u) << "both tasks must ask the shared peer for their own file";
  EXPECT_NE(hits[0].second.bytes(), hits[1].second.bytes())
      << "test setup requires the two requests to come from the two different tasks";
  const auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(hits[1].first - hits[0].first);
  EXPECT_GE(gap + kArrivalSlack, kReask)
      << "two tasks asked the same peer only " << gap.count() << "ms apart; the peer sees the merged "
         "stream and counts BOTH against MIN_REQUESTTIME - the ledger must be shared by all tasks";
  std::filesystem::remove_all(tmp_dir);
}

// === A (Session 层契约): 磁盘写入失败必须原样到达调用方 ===
// 消费方(桌面 UI)只能看到 TaskStatus::error —— 若磁盘故障在这里退化成 io_error/block_corrupt,
// UI 只能显示含混的"下载失败", 用户会去换服务器/等更多源, 而真因是自己的盘写不进去。
// 场景: save_dir 不存在(Session::add_download 只做 save_dir/link.name 拼接, 不建目录), 与
// "保存目录被删/介质被拔出"在流状态上完全同形。
TEST(Session, DiskWriteFailureSurfacesAsDiskErrorOnTheTask){
  auto mf = make_mock_file(0x31, 0x32);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_source(std::move(s), mf, peer.port()); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_disk_fail";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);           // data_dir 存在
  auto save_dir = tmp_dir / "missing_save_dir";           // 但保存目录不存在 → 写不进去
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 2000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::uint64_t task_id = session.add_download(link, save_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    std::uint64_t max_reported = 0;
    std::optional<ed2k::session::TaskSnapshot> terminal;
    for(int i=0;i<400;++i){                                // 上限 20s
      auto s = session.query(task_id);
      if(!s) break;
      if(s->state != TaskState::completed) max_reported = std::max<std::uint64_t>(max_reported, s->bytes_done);
      if(s->state == TaskState::completed || s->state == TaskState::failed){ terminal = *s; break; }
      timer.expires_after(50ms); co_await timer.async_wait(asio::use_awaitable);
    }
    // 收尾守卫: 任务没收敛就主动取消并让协程排空, 否则下载协程会永远活着(源被判 terminal 丢弃后
    // 监督仍在无限重问), run_coro 的 rt.stop() 之后 Session 析构要等一个永不退出的协程。
    if(!terminal){
      session.cancel(task_id, true);
      for(int i=0;i<100;++i){
        auto s = session.query(task_id);
        if(!s || s->state == TaskState::cancelled) break;
        timer.expires_after(20ms); co_await timer.async_wait(asio::use_awaitable);
      }
    }
    // 协程体内不可用 ASSERT_*(宏内含裸 return, C++20 协程不允许) —— 用 EXPECT + 条件守卫。
    EXPECT_TRUE(terminal.has_value())
        << "任务未在预算内收敛到终态: 磁盘写不进去时, 源被逐个判死而任务本身永远不结束";
    if(!terminal) co_return;
    EXPECT_EQ(terminal->state, TaskState::failed) << "写不进盘的任务绝不能报完成";
    EXPECT_EQ(terminal->error, ed2k::make_error_code(ed2k::errc::disk_error))
        << "上层拿到的必须是可区分的磁盘错误, 否则 UI 只能说'下载失败'(实际: "
        << terminal->error.message() << ")";
    EXPECT_EQ(max_reported, 0u)
        << "一个字节都没落盘却上报了 " << max_reported << " 字节的进度";
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// K5 第二块: Kad UDP 混淆密钥必须随 data_dir 持久化。
// 【为什么】第一批把写死的常量 0x4b414432 改成"传 0 则随机生成"(常量 = 全网共用同一把钥匙,
// 任何第三方都能为任意 IP 伪造 verify key)。但不落盘的话每次重启都换一把: 重启前的对端手里
// 那份 verify key 是用旧 key 算的, 它们发来的包我方一律校验不过 —— 刚重启的一段时间里旧邻居
// 全部失联, 正好抵消随机化想要的收益。
// 落点刻意是**独立的小文件**(data_dir/kad_key.dat), 不塞进 nodes.dat: 后者是有 eMule/aMule
// 兼容版式的联系人表, 而这把 key 是纯本机私有身份, 混进去既破坏互换性, 也会在用户拿别处的
// nodes.dat 覆盖过来时连带把身份换掉。
TEST(Session, KadUdpKeyPersistsAcrossRestartsInDataDir){
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_kadkey_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  std::uint32_t first_key = 0;
  {
    IoRuntime rt;
    SessionConfig cfg;
    cfg.data_dir = tmp_dir;
    cfg.enable_kad = true;
    cfg.kad_udp_port = 0;   // 0 = 系统分配, 避免测试并发跑时端口冲突
    Session session(rt, cfg);
    auto status = session.kad_status();
    EXPECT_TRUE(status.running);
    first_key = status.udp_key;
    EXPECT_NE(first_key, 0u);   // 0 在线协议里表示"本包没带 key", 生成器不得产出它
  }
  EXPECT_TRUE(std::filesystem::exists(tmp_dir / "kad_key.dat"));

  std::uint32_t second_key = 0;
  {
    IoRuntime rt;
    SessionConfig cfg;
    cfg.data_dir = tmp_dir;
    cfg.enable_kad = true;
    cfg.kad_udp_port = 0;
    Session session(rt, cfg);
    auto status = session.kad_status();
    EXPECT_TRUE(status.running);
    second_key = status.udp_key;
  }
  EXPECT_EQ(second_key, first_key) << "重启后换了一把 key: 旧对端用上一把 key 加密的包会全部解不开";

  std::filesystem::remove_all(tmp_dir);
}

// W1-1 的 mock 服务器: LOGIN→IDCHANGE(HighID), 之后对每一次 GETSOURCES 都回 0 个源, 并把
// GETSOURCES 的次数记进计数器。与 serve_login_zero_sources_repeating 的唯一差别就是这个计数器
// (以及只对 GETSOURCES 应答, 免得把别的帧也当成取源请求答一遍)。
static asio::awaitable<void> serve_login_counting_getsources(tcp::socket s, const MockFile& mf,
                                                             std::atomic<int>& getsources_hits){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()) co_return;                              // 连接关闭
    if(std::to_integer<std::uint8_t>(body[0]) != ed2k::server::op::GETSOURCES) continue;
    ++getsources_hits;
    codec::ByteWriter w; w.hash16(mf.fhash); w.u8(0);        // count=0: 该服务器对这个文件查无结果
    co_await send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  }
}

// W1-1: "没有可用源"的等待循环里那条 TCP GETSOURCES 腿必须按 per-(文件, 服务器) 的
// download::kServerTcpSourceReaskInterval(800s)节流 —— 而不是跟着循环体自己的
// cfg.source_reask_interval(生产 180s)每轮无条件重发。
// 【为什么要紧】源枯竭的任务会在这个循环里停留数小时(产品实际走的正是这条路径), 于是同一台
// 服务器每小时收到 20 次同一文件的 GETSOURCES, 是 eMule/aMule 社区节律的 4.4 倍, 多任务再翻倍。
// 踩中 eserver/lugdunum 的按文件查询防洪泛之后我方被降权/临时拉黑, 合规的 UDP 取源腿与登录
// 会话会一起受损。dl.run() 里的 source_reask_supervisor 早已按这两道门记账, 本用例锁住等待
// 循环这条**产品真正会长期停留**的路径也照同一套走。
// 本用例: 服务器恒回 0 源(任务永远卡在等待循环), source_reask_interval 压到 400ms, 观察 4 秒。
// 断言服务器收到的 GETSOURCES 只有"任务刚创建时那一次"(1 次)。修复前应为 ~10 次。
TEST(Session, WaitLoopTcpSourceReaskIsThrottledPerServer){
  auto mf = make_mock_file(0xC1, 0xC2);
  IoRuntime rt;
  std::atomic<int> getsources_hits{0};
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_counting_getsources(std::move(s), mf, getsources_hits); co_return; });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_tcp_reask_throttle";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 1000ms;
  cfg.task_io_timeout = 20000ms;
  cfg.source_reask_interval = 400ms;   // 等待循环的节拍(生产 180s); 压短以便在几秒内转上数轮
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);
  // 刻意不 add_server: server.met 为空 => 等待循环里的 UDP 全局取源腿整条跳过, 本用例只观察 TCP 腿。

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  const int min_loop_rounds = 5;   // 4s / 400ms 的下界(每轮还要加上 mock 立即应答的 TCP 往返)
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<80;++i){                                   // 80 * 50ms = 4s
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(snap) EXPECT_EQ(snap->state, TaskState::connecting)
        << "the task must still be waiting for a usable source for this test to mean anything";
    co_return;
  });
  EXPECT_GE(getsources_hits.load(), 1)
      << "the one-shot GETSOURCES issued right after the task is added must not be throttled away";
  EXPECT_LE(getsources_hits.load(), 1)
      << "the wait loop must not re-ask the same server before kServerTcpSourceReaskInterval "
         "elapses; observed " << getsources_hits.load() << " GETSOURCES in ~4s (>= "
      << min_loop_rounds << " wait-loop rounds)";
  std::filesystem::remove_all(tmp_dir);
}

// W1-2: 等待循环里的 Kad 取源腿必须按 download::kKadSourceReaskInterval(1h)* 已查次数递增退避,
// 而不是跟着循环节拍每轮把迭代式 find_sources 完整重跑一遍。
// 【为什么要紧】一轮 find_sources 是全网可见的迭代查找(向候选各发 KADEMLIA2_REQ, 再对应答者发
// SEARCH_SOURCE), 跟着 180s 的循环节拍重跑就是 eMule KADEMLIAREASKTIME(小时级)的几十倍且永不
// 退避; supervisor 侧早已按同一组常量记账, 这里锁住等待循环这条产品真正会长期停留的路径。
// 本用例用一个**裸 UDP mock 节点**冒充 Kad 邻居: nodes.dat 把它写成种子(version 刻意 < 6, 使
// 我方发出的包走明文分支, 便于 mock 按 opcode 分流), 它只应答 KADEMLIA2_BOOTSTRAP_REQ(把路由表
// 喂成非空), 对 KADEMLIA2_REQ 只计数不应答。服务器侧恒回 0 源, 任务因此永远停在等待循环里。
// 断言: 观察窗口内 KADEMLIA2_REQ 恰好 1 个(修复前是每轮一个)。
TEST(Session, WaitLoopKadSourceQueryBacksOffInsteadOfRerunningEveryRound){
  auto mf = make_mock_file(0xD1, 0xD2);
  IoRuntime rt;
  std::atomic<int> getsources_hits{0};
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_counting_getsources(std::move(s), mf, getsources_hits); co_return; });

  // 裸 UDP "Kad 邻居"。version=2(< 6)是关键: KadNetwork::send_kad_packet 只对 version>=6 的
  // 联系人套 target-id 混淆外衣, 明文分支下 mock 才能直接按 [protocol][opcode] 两个字节分流。
  udp::socket kad_mock(rt.context(), udp::endpoint(udp::v4(), 0));
  kad::Contact mock_contact;
  mock_contact.id = *kad::KadID::from_hex("00112233445566778899aabbccddeeff");
  mock_contact.ip = IPv4::from_dotted("127.0.0.1").value();
  mock_contact.udp_port = kad_mock.local_endpoint().port();
  mock_contact.tcp_port = 4662;
  mock_contact.version = 2;

  std::atomic<int> kad_req_hits{0};
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    std::array<std::byte, 4096> buf;
    udp::endpoint from;
    for(;;){
      auto [ec, n] = co_await kad_mock.async_receive_from(asio::buffer(buf), from,
                                                          asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      if(n < 2) continue;
      if(std::to_integer<std::uint8_t>(buf[0]) != kad::kad_protocol) continue;
      const auto op = std::to_integer<std::uint8_t>(buf[1]);
      if(op == kad::opcode::kad2_bootstrap_req){
        // 只把"自己"交回去: 我方 bootstrap 收到 BOOTSTRAP_RES 即把发送方记为 confirmed 联系人,
        // 路由表随即非空, 等待循环的 Kad 腿才有 peers 可查。
        std::vector<kad::Contact> none;
        auto pkt = kad::encode_kad2_bootstrap_res(mock_contact, none);
        auto dg = ed2k::net::encode_udp_packet(pkt);
        co_await kad_mock.async_send_to(asio::buffer(dg), from, asio::as_tuple(asio::use_awaitable));
      } else if(op == kad::opcode::kad2_req){
        ++kad_req_hits;   // 刻意不应答: 本用例只关心"这条腿被发起了几次"
      }
    }
  }, asio::detached);

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_kad_reask_throttle";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  {
    std::vector<kad::Contact> seeds{mock_contact};
    auto nodes = kad::write_nodes_dat(seeds);
    std::ofstream f(tmp_dir / "nodes.dat", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(nodes.data()), static_cast<std::streamsize>(nodes.size()));
  }

  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 600ms;      // find_sources 的整轮预算(mock 不应答 => 每轮烧满)
  cfg.task_io_timeout = 20000ms;
  cfg.source_reask_interval = 400ms;   // 等待循环的节拍(生产 180s)
  cfg.enable_kad = true;
  cfg.kad_udp_port = 0;                // 系统分配, 避免并发跑测试时端口冲突
  cfg.server_override = ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name="t.bin"; link.size=PART*2; link.hash=mf.fhash;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::uint64_t task_id = session.add_download(link, tmp_dir);
    EXPECT_NE(task_id, 0u);
    asio::steady_timer timer(rt.context());
    for(int i=0;i<160;++i){                                  // 160 * 50ms = 8s
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(snap) EXPECT_EQ(snap->state, TaskState::connecting)
        << "the task must still be waiting for a usable source for this test to mean anything";
    co_return;
  });
  kad_mock.close();
  EXPECT_GE(kad_req_hits.load(), 1)
      << "the wait loop must still query Kad once (routing table was seeded via BOOTSTRAP_RES)";
  EXPECT_LE(kad_req_hits.load(), 1)
      << "the wait loop must back off after the first Kad source lookup instead of re-running it "
         "every source_reask_interval; observed " << kad_req_hits.load() << " KADEMLIA2_REQ in ~8s";
  std::filesystem::remove_all(tmp_dir);
}
