#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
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
#include "ed2k/app/server_session.hpp"
#include "ed2k/download/download.hpp"
#include "ed2k/download/part_file.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/server/messages.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/metfile/known_part_met.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/util/error.hpp"
#include "crypto/md4.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"
using namespace ed2k; using namespace ed2k::net; using namespace ed2k::app;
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
// 请求范围 [s0,e0) 是 flat 整文件块, 可能跨越 part 边界: 从 full=d0||d1 切片即可。
// (Verbatim pattern from tests/download_test.cpp::serve_full_peer — authoritative per task brief.)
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

TEST(DownloadProgress, ReportsMonotonicProgressToCompletion){
  auto mf = make_mock_file(0x11, 0x22);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  auto tmp = std::filesystem::temp_directory_path() / "ed2k_progress_test.bin";
  std::filesystem::remove(tmp);
  std::filesystem::remove(tmp.string() + ".part.met");
  std::vector<std::pair<std::uint64_t,std::uint64_t>> calls;   // (done,total) 序列
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = ed2k::download::MultiSourceDownload::Builder(rt.executor())
      .out(tmp).hash(mf.fhash).size(PART*2)
      .sources(std::vector<SourceEndpoint>{{0x0100007Fu, peer.port()}})
      .on_progress([&](std::uint64_t d, std::uint64_t t){ calls.emplace_back(d,t); })
      .build();
    auto r = co_await dl.run(20000ms, 3);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });
  ASSERT_GE(calls.size(), 2u);                      // 初始一次 + 每块一次
  EXPECT_EQ(calls.front().first, 0u);               // 全新下载初始 done=0
  for(std::size_t i=1;i<calls.size();++i)
    EXPECT_GE(calls[i].first, calls[i-1].first);    // 单调不减
  EXPECT_EQ(calls.back().first, PART*2);            // 完成时 done == total
  EXPECT_EQ(calls.back().second, PART*2);
  std::filesystem::remove(tmp);
  std::filesystem::remove(tmp.string() + ".part.met");
}

TEST(DownloadProgress, StopFlagCancelsRun){
  auto mf = make_mock_file(0x33, 0x44);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  auto tmp = std::filesystem::temp_directory_path() / "ed2k_stop_test.bin";
  std::filesystem::remove(tmp);
  std::filesystem::remove(tmp.string() + ".part.met");
  auto stop = std::make_shared<bool>(false);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = ed2k::download::MultiSourceDownload::Builder(rt.executor())
      .out(tmp).hash(mf.fhash).size(PART*2)
      .sources(std::vector<SourceEndpoint>{{0x0100007Fu, peer.port()}})
      .on_progress([&](std::uint64_t d, std::uint64_t){ if(d > 0) *stop = true; })  // 首块后请求停止
      .stop_flag(stop)
      .build();
    auto r = co_await dl.run(20000ms, 3);
    // 注: 协程体内不可用裸 return (C++20 规则, ASSERT_* 宏内含 return 无法编译),
    // 故以 EXPECT_FALSE + 条件守卫替代 ASSERT_FALSE, 避免在 r 意外持有值时访问 r.error() 触发 UB。
    EXPECT_FALSE(r.has_value());
    if(!r.has_value()) EXPECT_EQ(r.error(), ed2k::make_error_code(ed2k::errc::cancelled));
    co_return;
  });
  std::filesystem::remove(tmp);
  std::filesystem::remove(tmp.string() + ".part.met");
}

// === A (任务级): 保存目录写不进去时的整体行为 ===
// 修复前: PartFile 打不开(open_for_write() 在生产代码里一次都没被调用过), 每次写盘都是静默
// no-op 却照样置位 block_done ⇒ bytes_done 以完整线上速率上涨 ⇒ 消费方算出正的进度速率、ETA
// 正常收敛、停滞告警被关掉, UI 全程显示一次健康的下载; 直到整个 part(9.28MB)灌满、回读 MD4
// 失败才回落, 而那时的错误码是 io_error(terminal) ⇒ **该源被永久丢弃**, 换下一个源再演一遍。
// 断言三件事: (a) 任务以可区分的 disk_error 失败(而不是 io_error/block_corrupt 这类"怪到源头上"
// 的码); (b) 全程一个字节的假进度都不许上报; (c) 失败要快(不必先灌满一个 part 才发现)。
TEST(DownloadProgress, DiskWriteFailureFailsTaskWithDiskErrorAndNoFakeProgress){
  auto mf = make_mock_file(0x55, 0x66);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  auto dir = std::filesystem::temp_directory_path() / "ed2k_progress_disk_fail";
  std::filesystem::remove_all(dir);                        // 刻意**不**创建: 父目录必须不存在
  auto tmp = dir / "missing_parent" / "out.bin";
  std::uint64_t max_reported = 0;
  auto t0 = std::chrono::steady_clock::now();
  std::chrono::milliseconds elapsed{0};
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = ed2k::download::MultiSourceDownload::Builder(rt.executor())
      .out(tmp).hash(mf.fhash).size(PART*2)
      .sources(std::vector<SourceEndpoint>{{0x0100007Fu, peer.port()}})
      // 显式模板实参: winsock2.h 的 max 宏只在标识符后紧跟 "(" 时展开, 带模板实参可绕开。
      .on_progress([&](std::uint64_t d, std::uint64_t){ max_reported = std::max<std::uint64_t>(max_reported, d); })
      .build();
    auto r = co_await dl.run(20000ms, 3);
    elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
    EXPECT_FALSE(r.has_value()) << "写不进盘的下载绝不能报成功";
    if(!r) EXPECT_EQ(r.error(), ed2k::make_error_code(ed2k::errc::disk_error))
        << "磁盘故障不该归咎于源: 必须是可区分的磁盘错误, 而不是 io_error/block_corrupt "
           "(实际: " << r.error().message() << ")";
    co_return;
  });
  EXPECT_EQ(max_reported, 0u)
      << "一个字节都没落盘, 却上报了 " << max_reported << " 字节的进度 —— 消费方据此算出正的"
         "进度速率、ETA 正常收敛、停滞告警被关掉, 用户看到的是一次完全健康的假下载";
  EXPECT_LT(elapsed, 5000ms)
      << "磁盘写不进去应当立刻收场, 而不是先灌满一个 part(9.28MB)再靠回读 MD4 失败才发现";
  std::filesystem::remove_all(dir);
}

// === B: complete() 里的第四条 reset_part 路径没有同步进度 ===
// PartFile::complete() → verify_unverified_parts() 也会 reset_part(), 而 run() 尾部在
// st.pf.complete() 之后没有 sync_progress()。复现: 恢复一个 .part.met 声称全部 part 完成、
// 但数据文件损坏的任务 —— try_load_met 把 part_done/block_done 全置 1(但不置 part_verified),
// run 启动的 sync_progress 报 100%; complete() 回读 MD4 失败 ⇒ reset_part 清掉那个 part ⇒
// save_met 重写出一个 PART_SIZE 的缺口 ⇒ 但**没有任何进度上报**。最后一次上报仍是 100%,
// 下次恢复才降下来 = 用户看到的"重启后进度倒退", 正是 22ea14b 声称消除的症状。
TEST(DownloadProgress, ResumeVerificationFailureReportsProgressRollback){
  auto mf = make_mock_file(0x77, 0x78);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  auto dir = std::filesystem::temp_directory_path() / "ed2k_progress_resume_verify_fail";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  auto tmp = dir / "out.bin";
  auto met = std::filesystem::path(tmp.string() + ".part.met");
  // 数据文件: part0 正确, part1 是垃圾(长度仍为全长 —— try_load_met 的防截断判据只看文件长度)。
  {
    std::vector<std::byte> junk(static_cast<std::size_t>(PART), std::byte(0xEE));
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(mf.d0.data()), static_cast<std::streamsize>(mf.d0.size()));
    f.write(reinterpret_cast<const char*>(junk.data()), static_cast<std::streamsize>(junk.size()));
  }
  // met: 无 gap = 声称两个 part 全部完成(但 part_verified 不会被它置位)。
  {
    ed2k::PartFileState st;
    st.hash = mf.fhash; st.part_hashes = {mf.h0, mf.h1}; st.size = PART*2; st.gaps = {};
    auto met_bytes = ed2k::write_part_met(st);
    std::ofstream m(met, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(met_bytes.data()), static_cast<std::streamsize>(met_bytes.size()));
  }
  std::vector<std::uint64_t> progress;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = ed2k::download::MultiSourceDownload::Builder(rt.executor())
      .out(tmp).hash(mf.fhash).size(PART*2)
      .sources(std::vector<SourceEndpoint>{{0x0100007Fu, peer.port()}})
      .on_progress([&](std::uint64_t d, std::uint64_t){ progress.push_back(d); })
      .build();
    auto r = co_await dl.run(20000ms, 3);
    EXPECT_FALSE(r.has_value()) << "part1 的 MD4 过不了, 绝不能报成功";
    co_return;
  });
  ASSERT_FALSE(progress.empty());
  EXPECT_EQ(progress.front(), PART*2)
      << "fixture broken: met 声称全部完成, 启动时的初始上报就该是 100%";
  EXPECT_EQ(progress.back(), PART)
      << "part1 被回读校验判坏并 reset_part 之后, 最后一次上报仍停在 " << progress.back()
      << " —— 它与 .part.met 落盘的记账(只剩 part0 = " << PART << ")分歧, 下次 resume 才降下来, "
         "用户看到的就是'重启后进度倒退'";
  std::filesystem::remove_all(dir);
}

// === A(任务级, 中途故障形状): 文件已成功打开、若干块健康落盘之后写盘开始失败 ===
// 与上面 DiskWriteFailureFailsTaskWithDiskErrorAndNoFakeProgress 互补: 那条走的是 run() 开工前
// 的 open_for_write() 闸门(构造时就打不开, 一个字节都不下就收场); 而生产上更常见的是下载进行中
// 盘满/介质被拔 —— write_block_async 深处的 write_at 中途失败 → disk_error → pull_blocks_phase
// 调 st.abort_fatal 终止**整个任务**(download.cpp; 盘坏与源无关, 换源只会把每个源白白报废一遍),
// run() 收尾把 fatal 判在 stopped 之前, 如实返回 disk_error。这条链路此前只有"构造时就打不开"
// 一个入口覆盖, "写着写着失败"的入口零覆盖。
// 断言三件事: (a) 任务以 disk_error 终止(不是把源标坏换源的 io_error/block_corrupt);
// (b) 故障前有过真实的非零进度(证明文件确实打开过、健康写入过 —— 与开工闸门用例的区分点);
// (c) 失败发生在灌满一个 part 之前(abort_fatal 立刻收场, 不必等回读 MD4 兜底)。
TEST(DownloadProgress, MidDownloadDiskFaultAbortsWholeTaskWithDiskError){
  using PF = ed2k::download::PartFile;
  auto mf = make_mock_file(0x9A, 0x9B);
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{ co_await serve_full_peer(std::move(s), mf); co_return; });
  auto dir = std::filesystem::temp_directory_path() / "ed2k_progress_midway_disk_fault";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);        // 与"父目录不存在"用例相反: 目录健在, 文件能打开
  auto tmp = dir / "out.bin";
  // 前 3 次数据写放行(证明写路径确实健康工作过), 之后每次都在 write 阶段失败 —— "下载中途盘满"
  // 的形状。钩子在 disk 执行器上被调用(本用例未注入 disk 池, 退化为网络线程同步等效), 计数仍用
  // atomic: 不依赖"disk_ex 恰好是网络线程"这一测试配置。用完必须复位(RAII), 否则污染后续用例。
  std::atomic<std::size_t> write_calls{0};
  struct HookGuard { ~HookGuard(){ PF::write_fault_hook = nullptr; } } hook_guard;
  PF::write_fault_hook = [&](PF::WriteFaultStage s, std::uint64_t, std::size_t){
    if(s != PF::WriteFaultStage::write) return false;
    return write_calls.fetch_add(1) >= 3;
  };
  std::uint64_t max_reported = 0;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto dl = ed2k::download::MultiSourceDownload::Builder(rt.executor())
      .out(tmp).hash(mf.fhash).size(PART*2)
      .sources(std::vector<SourceEndpoint>{{0x0100007Fu, peer.port()}})
      .on_progress([&](std::uint64_t d, std::uint64_t){ max_reported = std::max<std::uint64_t>(max_reported, d); })
      .build();
    auto r = co_await dl.run(20000ms, 3);
    // 协程体内不可用 ASSERT_*: EXPECT_* + 条件守卫(项目惯例, 见 StopFlagCancelsRun 注释)。
    EXPECT_FALSE(r.has_value()) << "中途写盘失败的下载绝不能报成功";
    if(!r.has_value()) EXPECT_EQ(r.error(), ed2k::make_error_code(ed2k::errc::disk_error))
        << "必须终止整个任务并如实报 disk_error —— 不是把源标坏换源的 io_error/block_corrupt "
           "(实际: " << r.error().message() << ")";
    co_return;
  });
  EXPECT_GE(write_calls.load(), 4u)
      << "注入面必须真的命中过(前 3 次放行 + 至少 1 次失败), 否则测的是别的失败路径";
  EXPECT_GT(max_reported, 0u)
      << "故障发生前有 3 块健康落盘, 进度必须上报过非零值 —— 否则说明走的是开工前的 "
         "open_for_write 闸门, 而不是本用例要覆盖的中途失败链路";
  EXPECT_LT(max_reported, PART)
      << "第 4 次写就该失败并 abort_fatal 立刻收场, 绝不该灌满整个 part(9.28MB)后才靠回读 MD4 兜底";
  std::filesystem::remove_all(dir);
}
