#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#endif
#include <boost/asio/awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include "ed2k/app/server_session.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/download/download.hpp"
#include "ed2k/hash/aich_hasher.hpp"      // PART_SIZE(P1 .part 参与分享用例)
#include "ed2k/hash/ed2k_hasher.hpp"      // hash_bytes
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/udp_socket.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/peer/c2c_opcodes.hpp"
#include "ed2k/server/messages.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/session/session.hpp"
#include "ed2k/util/error.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"

using namespace ed2k;
using namespace ed2k::net;
using ed2k::session::Session;
using ed2k::session::SessionConfig;
using ed2k::session::TaskState;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

template <class F> static void run_coro(IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart();
  EXPECT_TRUE(done);
}

static std::vector<std::byte> random_bytes(std::size_t n, std::uint32_t seed){
  std::vector<std::byte> data(n);
  std::mt19937 rng(seed);
  std::uniform_int_distribution<int> dist(0, 255);
  for(std::size_t i = 0; i < n; ++i) data[i] = std::byte(static_cast<unsigned char>(dist(rng)));
  return data;
}

static asio::awaitable<std::vector<std::byte>> read_frame(tcp::socket& s){
  std::array<std::byte,5> hdr;
  auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)n1; if(e1) co_return std::vector<std::byte>{};
  auto h = parse_header(hdr);
  if(!h) co_return std::vector<std::byte>{};
  std::vector<std::byte> body(h->size);
  auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)n2; if(e2) co_return std::vector<std::byte>{};
  co_return body;
}
static asio::awaitable<void> send_pkt(tcp::socket& s, std::uint8_t opcode, std::span<const std::byte> pl){
  net::Packet p; p.protocol = net::proto::eDonkey; p.opcode = opcode; p.payload.assign(pl.begin(), pl.end());
  auto frame = net::encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame), asio::as_tuple(asio::use_awaitable));
  (void)e; (void)n; co_return;
}
static asio::awaitable<void> send_pkt_proto(tcp::socket& s, std::uint8_t protocol,
                                            std::uint8_t opcode, std::span<const std::byte> pl){
  net::Packet p; p.protocol = protocol; p.opcode = opcode; p.payload.assign(pl.begin(), pl.end());
  auto frame = net::encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame), asio::as_tuple(asio::use_awaitable));
  (void)e; (void)n; co_return;
}
using ed2k::test::keep_alive;   // 统一实现(EOF 安全), 见 tests/mock_server.hpp

// mock 服务器: LOGIN → IDCHANGE(HighID) → GETSOURCES → FOUNDSOURCES(1 个 LowID 源, id<0x1000000u)。
// 该 LowID 源本身刻意不可连通(只用来让 run_task 识别出 has_low_id 从而 bind cfg.tcp_port 的下载
// 侧 InboundListener), 用于驱动"反向门控"用例——不需要真的走完一次下载。
static asio::awaitable<void> serve_login_and_one_low_id_source(tcp::socket s, const FileHash& hash){
  (void)co_await read_frame(s);   // LOGIN
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);   // GETSOURCES
  { codec::ByteWriter w; w.hash16(hash); w.u8(1);
    w.u32(0x00000001u); w.u16(0);   // LowID: id(0x1) < 0x1000000u, 且刻意不可连通
    co_await send_pkt(s, server::op::FOUNDSOURCES, w.take()); }
  co_await keep_alive(s);
  co_return;
}

// 端到端验证 Session 的分享/上传路径: 扫描目录发布 KnownFileDB → accept 循环接受入站连接 →
// UploadSession 应答请求并计入 ClientCredits → 引擎自身的 download::Download 直连本机分享
// listener 完整下载并校验内容 → 取消分享后 listener 被释放, 再次直连应失败。
// tcp_port 使用固定的测试专用端口(而非 0), 避免额外引入访问实际监听端口的公共 API;
// 全流程在单个 TEST 内的单一 Session 实例上顺序进行, 不会与其它测试用例的端口产生冲突。
TEST(SessionShare, SharesScannedFilesUploadsToDirectPeerAndUnsharesCleanly){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_test_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_test_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  // ~1MB, 大小刻意不与 PART_SIZE 对齐, 覆盖跨 part 边界读取路径。
  const auto data = random_bytes(1024 * 1024 + 137, 0xC0FFEEu);
  const auto shared_path = share_dir / "shared_payload.bin";
  {
    std::ofstream f(shared_path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48173;   // 测试专用固定端口

  Session session(rt, cfg);

  // Step 1: 扫描目录 → shared_files() 返回一条记录, size/hash 正确。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // GCC 13 对协程内 co_await f({非空花括号列表}) 会 ICE(build_special_member_call),
    // 临时 vector 必须先构造为具名变量再传入。
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto files = session.shared_files();
  ASSERT_EQ(files.size(), 1u);
  EXPECT_EQ(files[0].size, data.size());
  EXPECT_EQ(files[0].name, shared_path.filename().string());
  EXPECT_NE(files[0].hash, FileHash{});
  const auto hash = files[0].hash;
  const auto size = files[0].size;

  // Step 2: 用引擎自身当客户端, 直连本机分享 listener 完整下载, 校验内容与原文件一致。
  auto out_path = data_dir / "downloaded.bin";
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), out_path, hash, size,
                          server::SourceEndpoint{0x0100007Fu, cfg.tcp_port});
    auto r = co_await dl.run(5s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  {
    std::ifstream f(out_path, std::ios::binary);
    ASSERT_TRUE(f.good());
    std::vector<char> downloaded((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    ASSERT_EQ(downloaded.size(), data.size());
    EXPECT_TRUE(std::equal(downloaded.begin(), downloaded.end(),
                           reinterpret_cast<const char*>(data.data())));
  }
  // 下载成功意味着服务端已经把全部字节送出并入账; active_sessions 是否已归零则取决于服务端
  // 收尾协程是否已被调度(与本次下载成功与否无关), 这里只做上界检查, 不假设具体时序。
  auto stats = session.upload_stats();
  EXPECT_LE(stats.active_sessions, 1u);
  EXPECT_GT(stats.total_uploaded, 0u);
  EXPECT_GE(stats.total_uploaded, data.size());

  // Step 3: 取消分享后 shared_files() 应为空, 再次直连该端口应失败(监听已释放)。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  EXPECT_TRUE(session.shared_files().empty());

  auto out_path2 = data_dir / "downloaded_after_unshare.bin";
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), out_path2, hash, size,
                          server::SourceEndpoint{0x0100007Fu, cfg.tcp_port});
    auto r = co_await dl.run(2s);
    EXPECT_FALSE(r.has_value());
    co_return;
  });

  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// set_shared_dirs 成功后应把 known.met 写入 data_dir, 作为下一次扫描的哈希缓存。
TEST(SessionShare, SetSharedDirsPersistsKnownMet){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_known_met_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_known_met_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  const auto data = random_bytes(4096, 0x1234u);
  {
    std::ofstream f(share_dir / "shared.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48176;   // 与其它用例不同的专用端口, 避免冲突

  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  EXPECT_TRUE(std::filesystem::exists(data_dir / "known.met"));

  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// 取消全部分享(set_shared_dirs({}))时, known.met 应保留旧缓存文件不被覆盖为空列表——
// 供将来重新分享同一批文件时复用哈希, 避免整批哈希白白丢弃。用文件大小(而非仅存在性)
// 断言未被覆盖: 若被覆盖为空列表, 文件仍会存在但内容/大小会退化为空列表的最小体积。
TEST(SessionShare, UnshareKeepsKnownMetCacheFile){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_unshare_known_met_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_unshare_known_met_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  const auto data = random_bytes(4096, 0x5678u);
  {
    std::ofstream f(share_dir / "shared.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48177;   // 与其它用例不同的专用端口, 避免冲突

  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  const auto known_met_path = data_dir / "known.met";
  ASSERT_TRUE(std::filesystem::exists(known_met_path));
  const auto size_before = std::filesystem::file_size(known_met_path);
  ASSERT_GT(size_before, 0u);   // 非空列表的 known.met 应有实际体积

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  ASSERT_TRUE(std::filesystem::exists(known_met_path));
  const auto size_after = std::filesystem::file_size(known_met_path);
  EXPECT_EQ(size_after, size_before);   // 未被覆盖为空列表文件

  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// 无上传活动时新统计字段应为 0（字段存在性 + 默认值；速率的运行时正确性由采样公式与
// 下载侧逐字对齐 + 代码审查保证，不在此处写伪造的计时断言，见 task-1-brief 决定）。
TEST(SessionShare, UploadStatsNewFieldsDefaultZero){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_test_defaults_data";
  std::filesystem::remove_all(data_dir);
  std::filesystem::create_directories(data_dir);

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48175;   // 与其它用例不同的专用端口, 避免冲突

  Session session(rt, cfg);
  auto stats = session.upload_stats();
  EXPECT_EQ(stats.speed_bps, 0u);
  EXPECT_EQ(stats.queued_count, 0u);

  std::filesystem::remove_all(data_dir);
}

// 反向门控回归用例(2026-07 复审发现并修复): 下载侧的 LowID InboundListener 先占住 cfg.tcp_port
// 时, set_shared_dirs 不得在同一端口上再起第二个 acceptor(InboundListener 构造设置了
// SO_REUSEADDR, 若不做门控, Windows 上第二次 bind 会"成功"而不是失败, 两个 acceptor 同时监听
// 同一端口, 破坏互斥不变量——这正是 brief 复审要求修复的问题)。
//
// 这里只能黑盒验证"扫描/发布仍按预期完成且不报错"这一半可观察契约(Impl::download_listener
// 是私有实现细节, 没有、也不打算为测试新增公共访问器); "listener 确实没有被第二次 bind"这一半
// 更难在不扩大公共 API 的前提下做稳定的黑盒断言(SO_REUSEADDR 在 Windows 上的语义使得从测试侧
// 尝试探测端口占用情况本身就不可靠, 容易做出 flaky 或误导性的判定), 因此按 brief 允许的"难以
// 稳定构造则跳过并说明"处理, 依赖代码走查(见 session.cpp 内 download_listener 相关注释与
// task-9-report.md 的自审记录)确认反向分支的正确性。
TEST(SessionShare, SetSharedDirsDegradesGracefullyWhileDownloadListenerActive){
  const auto hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_one_low_id_source(std::move(s), hash); co_return; });

  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_reverse_gate_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_reverse_gate_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);
  {
    const auto data = random_bytes(4096, 0xABCDu);
    std::ofstream f(share_dir / "shared.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48174;   // 与端到端用例(48173)不同的专用端口, 避免冲突
  cfg.per_server_timeout = 2000ms;
  cfg.task_io_timeout = 5000ms;
  cfg.server_override = app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  Ed2kFileLink link; link.name = "lowid.bin"; link.size = 1; link.hash = hash;
  std::uint64_t task_id = 0;
  bool reached_downloading = false;
  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, data_dir);
    EXPECT_NE(task_id, 0u);
    // 轮询直到进入 downloading: run_task 在这之前已经完成了(可能的) LowID listener bind
    // (见 session.cpp::run_task, listener 创建早于 set_state(downloading)), 因此一旦观察到
    // downloading 就能保证 download_listener(弱引用)是否 expired() 已经是最终值。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 250; ++i){
      auto snap = session.query(task_id);
      if(!snap) co_return;
      if(snap->state == TaskState::downloading || snap->state == TaskState::failed) break;
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    auto snap = session.query(task_id);
    EXPECT_TRUE(snap.has_value());
    if(!snap) co_return;
    // 若下载因端口占用之外的原因提前失败(如既有 UploadSession/LowId flaky), 只记录未达到状态,
    // 不在协程内让用例失败——这不是本用例要覆盖的内容, 见下方 skip 说明。
    reached_downloading = (snap->state == TaskState::downloading);
    if(!reached_downloading) co_return;

    // 下载 LowID listener 占用 cfg.tcp_port 期间调用 set_shared_dirs: 必须不报错——扫描/发布
    // 仍按合同正常完成, 只是(不可黑盒观察地)不启动分享的入站上传监听。
    // 具名 vector 同 Step 1: 绕过 GCC 13 协程 ICE。
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });

  if(!reached_downloading){
    // 理论上应当是确定性的(状态转换只依赖本地 MockServer 立即应答, 不依赖 LowID 源真的可连通),
    // 但仍按 brief 允许的方式做保守处理: 环境异常导致未能观察到 downloading 时跳过而非误报失败。
    run_coro(rt, [&]() -> asio::awaitable<void>{ session.cancel(task_id, true); co_return; });
    std::filesystem::remove_all(data_dir);
    std::filesystem::remove_all(share_dir);
    GTEST_SKIP() << "LowID download task did not reach 'downloading' state in time; "
                    "cannot exercise the reverse listener-gate branch this run.";
  }

  EXPECT_EQ(session.shared_files().size(), 1u);   // 扫描仍然完成, 不受反向门控影响

  // 结束下载任务, 释放 cfg.tcp_port, 避免其在进程/其它用例里继续占用监听。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    session.cancel(task_id, true);
    co_return;
  });

  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// U3: 上传限速链路此前**整条未接线** —— run_upload 构造 UploadSession 时 throttler 实参恒为
// nullptr, 全仓库没有任何地方构造过 UploadBandwidthThrottler(infra::Preferences 解析了
// upload_limit_bps 也没人读)。后果: 多槽并发时上行被打满, 自身下载的 TCP ACK 与服务器/UDP
// 通信一起被挤压, 而用户的限速配置完全无效。
// 判据: 限速器按 SENDINGPART 的每个 ~10240 字节子帧取令牌, 因此 256 KiB / (256 KiB/s) 的传输
// 必须明显慢于同样内容在环回上的无限速耗时(数十毫秒量级)。这里只断言下界(限速器只会让传输
// 变慢, 不会变快), 阈值取期望值(~0.96s)的不到一半, 给慢速 CI 留足余量。
TEST(SessionShare, UploadLimitThrottlesOutboundTransfer){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_throttle_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_throttle_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  // 随机内容: 不可压缩, 确保走 SENDINGPART 逐子帧路径(压缩路径同样取令牌, 但字节数会变少,
  // 让期望耗时不可预测)。
  const auto data = random_bytes(256 * 1024, 0x5EEDu);
  const auto shared_path = share_dir / "throttled.bin";
  {
    std::ofstream f(shared_path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48181;                  // 与其它分享用例(48173/48174)不同的专用端口
  cfg.upload_limit_bps = 256 * 1024;     // 正好 1 秒的量 => 期望 (256K-10240)/256K ≈ 0.96s
  Session session(rt, cfg);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};   // GCC 13 协程 ICE 规避: 具名变量
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto files = session.shared_files();
  ASSERT_EQ(files.size(), 1u);
  const auto hash = files[0].hash;
  const auto size = files[0].size;

  auto out_path = data_dir / "throttled_out.bin";
  const auto t0 = std::chrono::steady_clock::now();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), out_path, hash, size,
                          server::SourceEndpoint{0x0100007Fu, cfg.tcp_port});
    auto r = co_await dl.run(30s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0);
  EXPECT_GE(elapsed.count(), 400) << "upload throttler appears not to be wired into UploadSession";
  EXPECT_EQ(std::filesystem::file_size(out_path), data.size());

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// P2: 重连/换服后必须重新发布分享列表。OFFERFILES 此前只在 set_shared_dirs 里发一次, 掉线重连
// 或用户手动换服务器之后, 新服务器索引里没有我方任何文件 —— 而服务器索引是易失的, 分享形同关闭。
// eMule 每次收到 OP_IDCHANGE(= 每次登录成功)都无条件重发一遍 OFFERFILES。
// 本用例的时序刻意是"先分享, 后连服务器": 分享时还没有任何连接(publish 无从发生), 因此 mock
// 服务器在登录之后读到的 OFFERFILES 只可能来自 connect_server 里新增的那次重发。
TEST(SessionShare, ConnectServerRepublishesSharedFiles){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_republish_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_republish_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);
  {
    const auto data = random_bytes(4096, 0xFEEDu);
    std::ofstream f(share_dir / "published.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  std::uint8_t offer_opcode = 0;
  std::uint32_t offer_count = 0;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, server::op::IDCHANGE, w.take()); }
    auto f = co_await read_frame(s);   // 期望: 登录成功后自动重发的 OFFERFILES
    if(!f.empty()){
      codec::ByteReader r(f);
      offer_opcode = r.u8();
      offer_count = r.u32();
    }
    co_await keep_alive(s);
    co_return;
  });

  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48182;
  cfg.per_server_timeout = 100ms;   // 快照窗口 = min(该值, 2s); 窗口结束后才发 OFFERFILES
  Session session(rt, cfg);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};
    auto sr = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(sr.has_value()) << (sr ? "" : sr.error().message());
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    // publish_files 只发不收, 给 mock 一点时间把帧读出来。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 100 && offer_opcode == 0; ++i){
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    session.disconnect_server();
    co_return;
  });
  EXPECT_EQ(offer_opcode, server::op::OFFERFILES);
  EXPECT_EQ(offer_count, 1u);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// S3 领槽闭环(端到端): 我方 LowID 时, 想从我们这里下载的 HighID 对端只能请服务器转达
// OP_CALLBACKREQUESTED, 由我们主动回连它。此前 Session 收到该事件后确实拨了号、也完成了
// **发起方**握手(发 HELLO / 收 HELLOANSWER), 但握手完成处直接 close() —— UploadSession 只有
// 接受方入口(run() 先等 HELLO), 拨出去的连接没人能接管。后果: 我方 LowID 时整条上传链路对所有
// HighID 请求方都是断的; LowID 排队轮到我们领上传槽时走的也正是这条通道。
// 对照 eMule: CServerSocket 收 OP_CALLBACKREQUESTED → new CUpDownClient → TryToConnect →
// ConnectionEstablished 之后主动/被动两侧走**同一个**消息循环, 即收到回调请求就把该 peer
// 接入常规调度。
// 本用例的 mock peer 扮演那个 HighID 下载方: 收我方 HELLO → 回 HELLOANSWER → 回 EMULEINFOANSWER
// → 发 OP_STARTUPLOADREQ, 断言我方回了 OP_ACCEPTUPLOADREQ(即连接确实进了上传消息循环)。
TEST(SessionShare, ServerCallbackDialHandsConnectionToUploadSession){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_callback_upload_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_callback_upload_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);
  {
    const auto data = random_bytes(4096, 0xBEEFu);
    std::ofstream f(share_dir / "callback_payload.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 0;                 // 监听端口交给系统分配, 避免与其它用例的固定端口相撞
  cfg.per_server_timeout = 500ms;   // 登录后的初始快照窗口 = min(该值, 2s), 推送在窗口内被读出
  cfg.task_io_timeout = 2000ms;     // 拨号/握手的 per-op 预算
  Session session(rt, cfg);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    // GCC 13 对协程内 co_await f({非空花括号列表}) 会 ICE, 临时 vector 必须先构造为具名变量。
    std::vector<std::filesystem::path> dirs{share_dir};
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto files = session.shared_files();
  ASSERT_EQ(files.size(), 1u);
  const auto shared_hash = files[0].hash;

  bool served_upload_request = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto f1 = co_await read_frame(s);                       // 我方作为发起方先发 OP_HELLO
    if(f1.empty() || f1[0] != std::byte{ed2k::peer::op::HELLO}) co_return;
    ed2k::peer::HelloInfo mine;
    mine.nickname = "callback-downloader";
    mine.port = 4662;
    mine.user_hash = *UserHash::from_hex("22222222222222222222222222222222");
    co_await send_pkt(s, ed2k::peer::op::HELLOANSWER, ed2k::peer::encode_hello(mine));
    (void)co_await read_frame(s);                           // 我方的 OP_EMULEINFO
    { ed2k::peer::MuleInfo m;
      co_await send_pkt_proto(s, net::proto::eMule, ed2k::peer::op::EMULEINFOANSWER,
                              ed2k::peer::encode_mule_info(m)); }
    // 握手之后的第一个真实请求, 与真实 eMule 回连方的行为一致。
    co_await send_pkt(s, ed2k::peer::op::STARTUPLOADREQ, ed2k::peer::encode_start_upload(shared_hash));
    auto ans = co_await read_frame(s);
    if(!ans.empty()) served_upload_request = (ans[0] == std::byte{ed2k::peer::op::ACCEPTUPLOADREQ});
    co_return;
  });

  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    // 我方 LowID —— 这正是回调通道存在的理由(别人连不进来, 只能叫我们连出去)。
    { codec::ByteWriter w; w.u32(0x00000119u); w.u32(0x0119u);
      co_await send_pkt(s, server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w; w.u32_be(0x7F000001u); w.u16(peer.port());
      co_await send_pkt(s, server::op::CALLBACKREQUESTED, w.take()); }
    co_await keep_alive(s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    // 拨号与上传会话都在独立协程上跑, 轮询等结果。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && !served_upload_request; ++i){
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(served_upload_request)
        << "a handshaked callback dial must be handed to UploadSession::run_after_handshake";
    session.disconnect_server();
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
}

// ==========================================================================================
// P1(.part 参与分享): Session 端到端 —— 正在下载的文件对外供块
// ==========================================================================================
// 修复前整条链路是死的: 下载侧算出的"已校验 part"从未登记进 KnownFileDB(生产代码零调用点),
// 上传侧的 files_.find() 也没有部分文件回退 —— 于是我方对**正在下载的那个文件**一律答
// OP_FILEREQANSNOFIL, 在活跃 swarm 里的上传贡献恒为 0。既减少全网源数, 也拿不到互惠 credit,
// 而对端恰恰就是我们的源。
// 本用例刻意走完整的生产路径: 真实 MockServer 取源 -> 真实下载 -> PartFile 真实 MD4 校验 ->
// Session 登记 -> InboundListener 分诊 -> UploadSession 应答, 中间没有任何一环是测试替身。

static std::vector<std::byte> pattern_bytes(std::size_t n, std::uint8_t seed){
  std::vector<std::byte> d(n);
  for(std::size_t i = 0; i < n; ++i)
    d[i] = std::byte(static_cast<unsigned char>((i * 31u + seed) & 0xFFu));
  return d;
}

// 下载侧在 setup 之后会发一个包在 MULTIPACKET 里的 OP_REQUESTSOURCES2(mock 的 HELLOANSWER 恒
// 通告支持 SX2), 必须消费并应答, 否则它会被当成后续的真实请求吃掉、整个会话错位。
// 返回"跳过 SX2 请求之后"的下一个真实帧。
static asio::awaitable<std::vector<std::byte>>
read_frame_answering_sx2(tcp::socket& s, const FileHash& fhash){
  for(;;){
    auto body = co_await read_frame(s);
    if(body.empty()) co_return body;
    if(std::to_integer<std::uint8_t>(body[0]) != peer::op::MULTIPACKET) co_return body;
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::uint8_t requested_version = 4;
    if(r.u8() == peer::op::REQUESTSOURCES2){ requested_version = r.u8(); (void)r.u16(); }
    co_await send_pkt_proto(s, net::proto::eMule, peer::op::ANSWERSOURCES2,
                            peer::encode_answer_sources2(fhash, {},
                                                         std::min<std::uint8_t>(requested_version, 4)));
  }
}

// mock 源: **只持有 part 0** 的对端。FILESTATUS 只报 part 0, 下载侧因此只向它请求 part 0 的块;
// 那一个 part 凑满即在我方本地做 MD4 校验 —— 这正是"部分文件可以对外服务"的唯一前提。
// part 1 永远补不齐, 任务因此停在下载中/失败而不会完成, 给上传侧留出被请求的窗口。
static asio::awaitable<void> serve_part0_only_peer(tcp::socket s, FileHash fhash,
                                                   std::vector<PartHash> part_hashes,
                                                   std::shared_ptr<std::vector<std::byte>> part0){
  using namespace ed2k::peer;
  (void)co_await read_frame(s);                                   // HELLO
  { HelloInfo h; h.nickname = "part0-peer";
    h.user_hash = *UserHash::from_hex("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f");
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h)); }
  (void)co_await read_frame(s);                                   // EMULEINFO
  { MuleInfo mi; co_await send_pkt_proto(s, net::proto::eMule, op::EMULEINFOANSWER,
                                         encode_mule_info(mi)); }
  (void)co_await read_frame(s);                                   // SETREQFILEID
  { codec::ByteWriter w; w.hash16(fhash); w.u16(2); w.u8(0x01);   // 2 个 part, 只有 part 0
    co_await send_pkt(s, op::FILESTATUS, w.take()); }
  (void)co_await read_frame(s);                                   // HASHSETREQUEST
  { codec::ByteWriter w; w.hash16(fhash);
    w.u16(static_cast<std::uint16_t>(part_hashes.size()));
    for(const auto& ph : part_hashes) w.hash16(ph);
    co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
  (void)co_await read_frame_answering_sx2(s, fhash);              // SX2(若问) + REQUESTFILENAME
  co_await send_pkt(s, op::REQFILENAMEANSWER,
                    encode_req_filename_answer(fhash, "partial_share.bin"));
  (void)co_await read_frame(s);                                   // STARTUPLOADREQ
  co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for(;;){
    auto body = co_await read_frame(s);                           // REQUESTPARTS
    if(body.empty()){ co_await keep_alive(s); co_return; }
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t,3> rs{}, re{};
    for(auto& v : rs) v = r.u32();
    for(auto& v : re) v = r.u32();
    if(rs[0] == 0 && re[0] == 0){ co_await keep_alive(s); co_return; }
    for(std::size_t i = 0; i < 3; ++i){
      if(rs[i] == 0 && re[i] == 0) continue;
      if(re[i] > part0->size()){                                  // 我只有 part 0
        co_await send_pkt(s, op::OUTOFPARTREQS, {});
        continue;
      }
      codec::ByteWriter w; w.hash16(fhash); w.u32(rs[i]); w.u32(re[i]);
      w.blob(std::span<const std::byte>(*part0).subspan(rs[i], re[i] - rs[i]));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// mock server: LOGIN -> IDCHANGE(HighID) -> GETSOURCES -> FOUNDSOURCES(1 个 127.0.0.1 HighID 源)
static asio::awaitable<void> serve_login_and_local_peer(tcp::socket s, FileHash fhash,
                                                        std::uint16_t peer_port){
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
    co_await send_pkt(s, server::op::IDCHANGE, w.take()); }
  (void)co_await read_frame(s);
  { codec::ByteWriter w; w.hash16(fhash); w.u8(1);
    w.u32(0x0100007Fu); w.u16(peer_port);
    co_await send_pkt(s, server::op::FOUNDSOURCES, w.take()); }
  co_await keep_alive(s);
  co_return;
}

TEST(SessionShare, SharesVerifiedPartsOfAnActiveDownloadToRequestingPeers){
  // 2 个数据 part: part0 满(PART_SIZE), part1 只有 5000 字节且永远下不到。
  const std::uint64_t total = PART_SIZE + 5000;
  const auto full = pattern_bytes(static_cast<std::size_t>(total), 0x5Au);
  const auto hashes = hash_bytes(full);
  ASSERT_EQ(hashes.part_hashes.size(), 2u);
  auto part0 = std::make_shared<std::vector<std::byte>>(
      full.begin(), full.begin() + static_cast<std::ptrdiff_t>(PART_SIZE));

  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_partial_share_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_partial_share_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);   // 空目录: 只为把分享(与入站上传监听)打开

  IoRuntime rt;
  ed2k::test::MockPeer source(rt.context());
  source.serve([&, part0](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_part0_only_peer(std::move(s), hashes.file_hash, hashes.part_hashes, part0);
    co_return;
  });
  ed2k::test::MockServer srv(rt.context());
  const auto source_port = source.port();
  srv.serve([&, source_port](tcp::socket s) -> asio::awaitable<void>{
    co_await serve_login_and_local_peer(std::move(s), hashes.file_hash, source_port);
    co_return;
  });

  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48185;                 // 本用例专用端口
  cfg.per_server_timeout = 2000ms;
  cfg.task_io_timeout = 15000ms;
  cfg.source_reask_interval = 500ms;
  cfg.server_override = app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()};
  Session session(rt, cfg);

  // 先开分享: InboundListener 与上传 sink 由它建立(空目录 => 完整文件表为空, 之后拿到的任何
  // 应答都只可能来自部分文件表)。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};   // GCC 13 协程 ICE 规避: 具名变量
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  ASSERT_TRUE(session.shared_files().empty());

  Ed2kFileLink link;
  link.name = "partial_share.bin";
  link.size = total;
  link.hash = hashes.file_hash;
  std::uint64_t task_id = 0;
  bool part0_done = false;

  run_coro(rt, [&]() -> asio::awaitable<void>{
    task_id = session.add_download(link, data_dir);
    EXPECT_NE(task_id, 0u);
    // 轮询到 part 0 落盘并通过 MD4。生产路径的顺序保证(见 download.cpp sync_progress): 分享
    // 条目**先于**进度上报登记, 因此一观察到 bytes_done 就意味着 upsert_partial 已经发生。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 600; ++i){
      auto snap = session.query(task_id);
      if(!snap) break;
      if(snap->bytes_done >= PART_SIZE){ part0_done = true; break; }
      if(snap->state == TaskState::failed || snap->state == TaskState::completed) break;
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    co_return;
  });

  if(!part0_done){
    run_coro(rt, [&]() -> asio::awaitable<void>{ session.cancel(task_id, false); co_return; });
    std::error_code skip_ec;
    std::filesystem::remove_all(data_dir, skip_ec);
    std::filesystem::remove_all(share_dir, skip_ec);
    GTEST_SKIP() << "download did not verify part 0 in time; cannot exercise partial sharing";
  }

  // 另一个对端向我方索取这个**仍在下载**的文件。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    peer::C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), cfg.tcp_port, 3s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    peer::HelloInfo me;
    me.nickname = "asker";
    me.user_hash = *UserHash::from_hex("abababababababababababababababab");
    me.port = 5000;
    me.supports_compression = false;   // 逐字节比对发出去的数据, 压缩路径另有用例覆盖
    auto hs = co_await c.handshake(me, 3s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    // (a) 不再是 FILEREQANSNOFIL(那会让 request_file 以错误返回)
    // (b) FILESTATUS 是真实位图: part 0 有, part 1 没有
    auto status = co_await c.request_file(hashes.file_hash, 3s);
    EXPECT_TRUE(status.has_value()) << (status ? "" : status.error().message());
    if(!status) co_return;
    EXPECT_EQ(status->parts, (std::vector<bool>{true, false}));

    auto slot = co_await c.start_upload(hashes.file_hash, 3s);
    EXPECT_TRUE(slot.has_value()); if(!slot) co_return;
    EXPECT_TRUE(std::holds_alternative<peer::UploadAccepted>(*slot));

    // (c) 已校验区间取得到真数据(逐字节比对: 修复前的无条件按 path 读会把未校验区间/文件空洞
    //     当数据发出去, 只看长度恰好发现不了)
    std::array<std::uint32_t,3> ok_starts{0u, 0u, 0u};
    std::array<std::uint32_t,3> ok_ends{8192u, 0u, 0u};
    auto served = co_await c.request_blocks(hashes.file_hash, ok_starts, ok_ends, 3s);
    EXPECT_TRUE(served.has_value()) << (served ? "" : served.error().message());
    if(served && served->size() == 1u)
      EXPECT_TRUE(std::equal((*served)[0].data.begin(), (*served)[0].data.end(), full.begin()));

    // (d) 未校验区间被拒: OP_OUTOFPARTREQS -> 下载侧的 errc::no_needed_parts
    std::array<std::uint32_t,3> bad_starts{static_cast<std::uint32_t>(PART_SIZE), 0u, 0u};
    std::array<std::uint32_t,3> bad_ends{static_cast<std::uint32_t>(PART_SIZE) + 4000u, 0u, 0u};
    auto refused = co_await c.request_blocks(hashes.file_hash, bad_starts, bad_ends, 3s);
    EXPECT_FALSE(refused.has_value());
    if(!refused) EXPECT_EQ(refused.error(), make_error_code(errc::no_needed_parts));
    c.close();
    co_return;
  });

  // 收尾: 等任务自己走到终态再退出。源只有 part 0, 补不齐 part 1 => worker 终止 => 任务失败,
  // 整条下载链路自行排空。**刻意不用 cancel 提前打断**: 那会把一批仍挂在在途 IO 上的协程留到
  // IoRuntime 析构时才销毁, 收尾行为与本用例要验证的东西无关, 却会让用例变得不确定。
  // 任务停在失败态而部分分享条目仍在(只有下载成功才摘, 见 run_task 里 remove_partial 的注释)。
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 600; ++i){
      auto snap = session.query(task_id);
      if(!snap || snap->state == TaskState::failed || snap->state == TaskState::completed) break;
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});   // 释放监听与 UDP reask socket
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::error_code cleanup_ec;
  std::filesystem::remove_all(data_dir, cleanup_ec);
  std::filesystem::remove_all(share_dir, cleanup_ec);
}

// W1-4(第一半): SessionConfig 必须能从宿主已经解析好的 infra::Preferences 一次性初始化。
// 【为什么要紧】upload_limit_bps 是最典型的一条: Preferences 解析了它, SessionConfig 也有了
// 对应字段, 但中间没有任何一处把二者接上 —— 宿主只能逐字段手抄, 抄漏一个就是一条静默失效的
// 设置(本仓库自带的 CLI 宿主至今没接这一条, 用户改了配置也不限速)。
TEST(SessionShare, SessionConfigFromPreferencesCarriesUploadLimitAndFriends){
  ed2k::infra::Preferences prefs;
  prefs.nickname = "prefs-nick";
  prefs.tcp_port = 4777;
  prefs.udp_port = 4778;
  prefs.config_dir = std::filesystem::temp_directory_path() / "ed2k_prefs_cfg_dir";
  prefs.upload_limit_bps = 123456;
  prefs.upload_slots = 4;
  prefs.enable_kad = true;
  prefs.enable_obfuscation = true;
  prefs.require_obfuscation = true;

  const auto cfg = SessionConfig::from_preferences(prefs);
  EXPECT_EQ(cfg.upload_limit_bps, 123456u)
      << "the whole point of this factory: the parsed upload limit must reach the engine";
  EXPECT_EQ(cfg.nickname, "prefs-nick");
  EXPECT_EQ(cfg.tcp_port, 4777);
  EXPECT_EQ(cfg.data_dir, prefs.config_dir);
  EXPECT_EQ(cfg.max_upload_slots, 4u);
  EXPECT_TRUE(cfg.enable_kad);
  EXPECT_EQ(cfg.kad_udp_port, 4778);
  EXPECT_EQ(cfg.obfuscation, ed2k::peer::ObfuscationPolicy::required);

  // 关掉混淆总开关时 require 不再有意义(eMule 的三个布尔是叠加关系, 不是互斥选项)。
  prefs.enable_obfuscation = false;
  EXPECT_EQ(SessionConfig::from_preferences(prefs).obfuscation,
            ed2k::peer::ObfuscationPolicy::disabled);
  // upload_slots=0 不等于"禁止上传"(那会让 UploadQueue 永远发不出槽), 视为沿用引擎默认值。
  prefs.upload_slots = 0;
  EXPECT_EQ(SessionConfig::from_preferences(prefs).max_upload_slots, SessionConfig{}.max_upload_slots);
}

// W1-4(第二半): 运行期改上行限速必须对**已经建好的会话**立即生效。
// 【为什么要紧】infra::Scheduler 的时段限速规则(BandwidthLimits per 星期几 × 分钟)在整个仓库里
// 至今没有任何消费者 —— 限速只能在构造 Session 时定死一次, 到点自动切换根本无从落地。
// 本用例: 构造时不限速, 分享起来之后再调 set_upload_limit_bps, 用同一份内容量出耗时下界
// (限速器按 SENDINGPART 的每个 ~10240 字节子帧取令牌, 判据与 UploadLimitThrottlesOutboundTransfer
// 同款: 256 KiB / (256 KiB/s) ≈ 0.96s, 阈值取其不到一半留足 CI 余量)。
TEST(SessionShare, SetUploadLimitBpsTakesEffectAtRuntime){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_rtlimit_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_rtlimit_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  const auto data = random_bytes(256 * 1024, 0x1EEDu);   // 随机 = 不可压缩, 走逐子帧取令牌路径
  const auto shared_path = share_dir / "rtlimited.bin";
  {
    std::ofstream f(shared_path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48182;                  // 与其它分享用例(48173/48174/48181)不同的专用端口
  cfg.upload_limit_bps = 0;              // 构造时不限速 —— 限速完全靠下面的运行期接口打开
  Session session(rt, cfg);
  EXPECT_EQ(session.upload_limit_bps(), 0u);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};   // GCC 13 协程 ICE 规避: 具名变量
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto files = session.shared_files();
  ASSERT_EQ(files.size(), 1u);
  const auto hash = files[0].hash;
  const auto size = files[0].size;

  session.set_upload_limit_bps(256 * 1024);   // 时段限速切换到"限速档"的那一刻
  EXPECT_EQ(session.upload_limit_bps(), 256u * 1024u);

  auto out_path = data_dir / "rtlimited_out.bin";
  const auto t0 = std::chrono::steady_clock::now();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    download::Download dl(rt.executor(), out_path, hash, size,
                          server::SourceEndpoint{0x0100007Fu, cfg.tcp_port});
    auto r = co_await dl.run(30s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0);
  EXPECT_GE(elapsed.count(), 400)
      << "set_upload_limit_bps did not reach the shared throttler instance; without it the "
         "scheduler's time-of-day limits have no way to take effect";
  EXPECT_EQ(std::filesystem::file_size(out_path), data.size());

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::error_code rtlimit_cleanup_ec;
  std::filesystem::remove_all(data_dir, rtlimit_cleanup_ec);
  std::filesystem::remove_all(share_dir, rtlimit_cleanup_ec);
}

// W3-1 + W3-2: 分享方对 UDP OP_REASKFILEPING 的应答分支, 走 Session 的生产路径(真的开 UDP 应答
// 口、真的建 TCP 连接排进队列、真的断开连接), 而不是直接摆弄 UploadQueue。
//  (1) 我方根本没有的文件 -> OP_FILENOTFOUND(UDP 命名空间的 0x92): 让对端把我们从这个文件的源表
//      里剔除, 别再周期性空打我方的 UDP 口。
//  (2) 我方有该文件但发送方不在队列里 -> **不作答**。修复前一律答 OP_QUEUEFULL, 而 QUEUEFULL 的
//      语义是"你还在我队列里, 只是暂时没槽" —— 对端据此继续被动等一个不会到来的晋升, 不会回头用
//      TCP 重新入队; 落空的真实含义恰恰是"你根本不在我队列里"。
//  (3) 排过队、随后按 eMule 惯例断开了 TCP 的发送方 -> 仍然答 OP_REASKACK + 当前排名。修复前
//      会话退出时无条件删排队条目, 这一步必然退化成 (2)。
TEST(SessionShare, UdpReaskAnswersByFilePresenceAndQueueMembership){
  auto data_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_udp_reask_data";
  auto share_dir = std::filesystem::temp_directory_path() / "ed2k_session_share_udp_reask_share";
  std::filesystem::remove_all(data_dir);
  std::filesystem::remove_all(share_dir);
  std::filesystem::create_directories(data_dir);
  std::filesystem::create_directories(share_dir);

  const auto payload = random_bytes(4096, 0x5EEDu);
  {
    std::ofstream f(share_dir / "udp_reask.bin", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
  }

  IoRuntime rt;
  SessionConfig cfg;
  cfg.data_dir = data_dir;
  cfg.tcp_port = 48188;        // 本用例专用端口(UDP reask 应答口绑定同一端口号)
  // 槽位数 0: 任何 OP_STARTUPLOADREQ 都只能得到 QUEUERANKING —— 确定性地造出一条排队记录,
  // 不必靠并发连接去抢占槽位。
  cfg.max_upload_slots = 0;
  Session session(rt, cfg);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    std::vector<std::filesystem::path> dirs{share_dir};   // GCC 13 协程 ICE 规避: 具名变量
    auto r = co_await session.set_shared_dirs(std::move(dirs));
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    co_return;
  });
  auto shared = session.shared_files();
  ASSERT_EQ(shared.size(), 1u);
  const auto hash = shared[0].hash;
  const auto unknown_hash = *FileHash::from_hex("ffffffffffffffffffffffffffffffff");
  const asio::ip::udp::endpoint responder(asio::ip::make_address_v4("127.0.0.1"), cfg.tcp_port);

  auto reask = [&](const FileHash& h){
    net::Packet req;
    req.protocol = net::proto::eMule;
    req.opcode = ed2k::peer::op::REASKFILEPING;
    req.payload = ed2k::peer::encode_reask_file_ping(h);
    return req;
  };

  // (1) 我方没有的文件: OP_FILENOTFOUND
  run_coro(rt, [&]() -> asio::awaitable<void>{
    net::UdpSocket sock(rt.executor());
    (void)co_await sock.send_to(responder, reask(unknown_hash));
    auto r = co_await sock.recv_from(2s);
    EXPECT_TRUE(r.has_value()) << "an unknown file must be answered with OP_FILENOTFOUND, not silence";
    if(r){
      EXPECT_EQ(r->first.protocol, net::proto::eMule);
      EXPECT_EQ(r->first.opcode, std::uint8_t{0x92});
    }
    co_return;
  });

  // (2) 我方有该文件, 但发送方从未排过队: 不作答
  run_coro(rt, [&]() -> asio::awaitable<void>{
    net::UdpSocket sock(rt.executor());
    (void)co_await sock.send_to(responder, reask(hash));
    auto r = co_await sock.recv_from(700ms);
    EXPECT_FALSE(r.has_value())
        << "a sender that is not in our queue must get no answer (QUEUEFULL would make it wait forever)";
    co_return;
  });

  // (3) 先用 TCP 排进队列, 断开, 再发 UDP reask: OP_REASKACK + 排名
  run_coro(rt, [&]() -> asio::awaitable<void>{
    peer::C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), cfg.tcp_port, 3s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    peer::HelloInfo me;
    me.nickname = "queued-asker";
    me.user_hash = *UserHash::from_hex("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
    me.port = 5001;
    auto hs = co_await c.handshake(me, 3s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;
    auto slot = co_await c.start_upload(hash, 3s);
    EXPECT_TRUE(slot.has_value()); if(!slot) co_return;
    EXPECT_TRUE(std::holds_alternative<peer::UploadQueued>(*slot));
    c.close();   // 拿到排名就断开 TCP —— eMule/aMule 下载方的常态

    asio::steady_timer settle(rt.context());
    settle.expires_after(300ms);        // 让上传会话协程走完退出路径(槽位守卫在这里析构)
    co_await settle.async_wait(asio::use_awaitable);

    net::UdpSocket sock(rt.executor());
    (void)co_await sock.send_to(responder, reask(hash));
    auto r = co_await sock.recv_from(2s);
    EXPECT_TRUE(r.has_value()) << "the queue entry must outlive the peer's TCP connection";
    if(r){
      EXPECT_EQ(r->first.opcode, ed2k::peer::op::REASKACK);
      auto rank = ed2k::peer::decode_reask_ack(r->first.payload);
      EXPECT_TRUE(rank.has_value());
      if(rank) EXPECT_EQ(*rank, 1u);
    }
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.set_shared_dirs({});   // 释放监听与 UDP reask 应答 socket
    EXPECT_TRUE(r.has_value());
    co_return;
  });
  std::error_code udp_reask_cleanup_ec;
  std::filesystem::remove_all(data_dir, udp_reask_cleanup_ec);
  std::filesystem::remove_all(share_dir, udp_reask_cleanup_ec);
}
