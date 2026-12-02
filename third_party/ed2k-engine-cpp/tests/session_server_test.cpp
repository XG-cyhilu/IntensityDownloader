#include <gtest/gtest.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <span>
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
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/peer/c2c_messages.hpp"   // W1-3: decode_hello
#include "ed2k/peer/c2c_connection.hpp" // W1-3: ObfuscationPolicy
#include "ed2k/peer/c2c_opcodes.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/server/messages.hpp"
#include "ed2k/server/search_query.hpp"
#include "ed2k/session/session.hpp"
#include "ed2k/util/error.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"
using namespace ed2k; using namespace ed2k::net;
using ed2k::session::Session;
using ed2k::session::SessionConfig;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

template <class F> static void run_coro(IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart(); EXPECT_TRUE(done);
}
static asio::awaitable<void> send_pkt(tcp::socket& s, std::uint8_t op, std::span<const std::byte> pl){
  Packet p; p.protocol=proto::eDonkey; p.opcode=op; p.payload.assign(pl.begin(),pl.end());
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

TEST(SessionServer, ConnectEmitsStateAndDisconnectClears){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srv_test";
  std::filesystem::create_directories(tmp_dir);
  // 方案 C: connect_server 在 login 后会同步读一个 min(per_server_timeout, 2s) 的初始快照窗口
  // (mock 在此用例里发完 IDCHANGE 后不再推送任何内容); 把 per_server_timeout 设小, 让不关心
  // 快照内容的用例快速跑完窗口, 而不是每次都白等到 2s 上限。
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 100ms;
  Session session(rt, cfg);
  std::vector<ed2k::session::ServerStateEvent> events;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(auto* e = std::get_if<ed2k::session::ServerStateEvent>(&ev)) events.push_back(*e);
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;                     // 协程体内禁用 ASSERT_*; 失败时守卫式提前返回
    EXPECT_TRUE(r->high_id);
    EXPECT_TRUE(session.server_connected());
    session.disconnect_server();
    EXPECT_FALSE(session.server_connected());
    co_return;
  });
  ASSERT_GE(events.size(), 2u);
  EXPECT_TRUE(events.front().connected);
  EXPECT_FALSE(events.back().connected);
  std::filesystem::remove_all(tmp_dir);
}

TEST(SessionServer, AddRemovePersistsServerMet){
  IoRuntime rt;
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_met_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir;
  {
    Session session(rt, cfg);
    EXPECT_TRUE(session.add_server(IPv4::from_dotted("10.0.0.1").value(), 4661, "alpha"));
    EXPECT_FALSE(session.add_server(IPv4::from_dotted("10.0.0.1").value(), 4661, "alpha"));  // 去重
    EXPECT_EQ(session.server_list().size(), 1u);
  }
  {
    Session session2(rt, cfg);                       // 重新加载 server.met
    auto list = session2.server_list();
    ASSERT_EQ(list.size(), 1u);
    EXPECT_EQ(list[0].port, 4661);
    EXPECT_TRUE(session2.remove_server(list[0].ip, list[0].port));
    EXPECT_TRUE(session2.server_list().empty());
  }
  std::filesystem::remove_all(tmp_dir);
}

// 方案 C(替代原 C1 回归用例): connect_server 不再启动常驻 receive_loop——仅在 login 后同步读一个
// min(per_server_timeout, 2s) 的初始快照窗口, 窗口结束后连接转入空闲, 不再有任何协程持续读取
// (消除了它与前台请求 search()/get_sources() 并发读同一 socket 的根源)。这是有意接受的降级:
// Session 不再主动检测服务器掉线, 只会在下一次前台请求因连接已失效而失败时才发现。
// mock server 发完 IDCHANGE 后只保持连接打开、不再推送/不关闭(快照窗口读满 per_server_timeout
// 后自然结束); 之后连接空闲一段时间(跨越好几个 per_server_timeout 周期), 由于没有任何主动检测
// 机制, server_connected() 必须恒为 true, 且不应该产生任何 spurious disconnected 事件。
TEST(SessionServer, RemainsConnectedWhileIdleWithNoActiveReader){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    co_await keep_alive(s);         // 保持连接打开、不再推送、不关闭
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srv_idle_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 300ms;
  Session session(rt, cfg);
  std::vector<ed2k::session::ServerStateEvent> events;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(auto* e = std::get_if<ed2k::session::ServerStateEvent>(&ev)) events.push_back(*e);
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;                     // 协程体内禁用 ASSERT_*; 失败时守卫式提前返回
    EXPECT_TRUE(session.server_connected());
    // 跨越约 3 个 per_server_timeout 周期静默等待, 期间连接完全空闲(无任何协程读取该 socket)。
    asio::steady_timer timer(rt.context());
    timer.expires_after(cfg.per_server_timeout * 3);
    co_await timer.async_wait(asio::use_awaitable);
    // 方案 C: 没有常驻读者主动检测断线, 纯本地状态位在空闲期间恒为 true。
    EXPECT_TRUE(session.server_connected());
    session.disconnect_server();
    co_return;
  });
  // 期望恰好两条事件: connect 时的 connected=true, 以及测试末尾主动 disconnect 的 connected=false。
  // 空闲期间不应产生任何额外事件(既没有常驻读者, 也就不会有 spurious disconnected)。
  ASSERT_EQ(events.size(), 2u);
  EXPECT_TRUE(events.front().connected);
  EXPECT_FALSE(events.back().connected);
  std::filesystem::remove_all(tmp_dir);
}

// 回归(C2): connect_server 收到的 ServerIdentEvent 除 name 外还带着服务器自报的 ip/port——
// login_with_rotation 可能故障转移到 target 之外的服务器, 因此最终 server_state 的 ip/port
// 必须以 ServerIdentEvent 的值为准, 而不是停留在最初连接请求的 target 占位值上。
// 方案 C: mock server 在 IDCHANGE 后紧接着发 SERVERIDENT, 落在 connect_server 的初始快照窗口
// 内, 会在 connect_server 返回前同步处理完毕(收到 Ident 后窗口提前结束), 不再需要额外等待。
TEST(SessionServer, IdentUpdatesServerAddress){
  IoRuntime rt;
  const auto ident_ip = IPv4::from_dotted("203.0.113.7").value();   // 刻意不同于 target(127.0.0.1)
  const std::uint16_t ident_port = 5555;                            // 刻意不同于 target 的 srv.port()
  const std::string ident_name = "real-server";
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w;
      w.hash16(MD4Hash{});
      w.u32_be(ident_ip.host());
      w.u16(ident_port);
      codec::Tag name_tag; name_tag.name_id = ed2k::server::tag::ST_SERVERNAME; name_tag.value = ident_name;
      std::vector<codec::Tag> tags{name_tag};
      w.u32(static_cast<std::uint32_t>(tags.size()));
      codec::write_taglist(w, tags);
      co_await send_pkt(s, ed2k::server::op::SERVERIDENT, w.take());
    }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srv_ident_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 3000ms;
  Session session(rt, cfg);
  std::vector<ed2k::session::ServerStateEvent> events;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(auto* e = std::get_if<ed2k::session::ServerStateEvent>(&ev)) events.push_back(*e);
  });
  const auto target_ip = IPv4::from_dotted("127.0.0.1").value();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(ed2k::app::ServerTarget{target_ip, srv.port()});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;                     // 协程体内禁用 ASSERT_*; 失败时守卫式提前返回
    // 方案 C: SERVERIDENT 已在 connect_server 的初始快照窗口内同步处理完毕, 无需额外等待。
    co_return;
  });
  ASSERT_EQ(events.size(), 2u);           // connect 时的初始占位事件 + ident 更新后的事件
  EXPECT_TRUE(events.front().connected);
  EXPECT_EQ(events.front().ip, target_ip);          // 初始事件仍是占位的 target 地址
  const auto& last = events.back();
  EXPECT_TRUE(last.connected);
  EXPECT_EQ(last.ip, ident_ip);            // 修复前: 停留在 target_ip, 不会被 ident 覆盖
  EXPECT_EQ(last.port, ident_port);
  EXPECT_EQ(last.name, ident_name);
  std::filesystem::remove_all(tmp_dir);
}

// search() 前置条件: 必须已 connect_server, 否则直接返回 errc::connect_failed, 不发任何请求。
TEST(SessionSearch, NotConnectedReturnsError){
  IoRuntime rt;
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_noconn_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.search("foo", {});
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::connect_failed));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// connect_server 成功后 search() 转发 SEARCHREQUEST 并解析 mock 应答的 SEARCHRESULT;
// SEARCHRESULT 载荷构造逐字复用 tests/server_connection_test.cpp 中 ServerConnection.SearchRoundTrip
// 用例的写法(count=1 + hash16 + client_id + port + tag_count), 额外补一个 FT_FILESIZE tag 以便断言 size。
TEST(SessionSearch, ReturnsFilteredResults){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // SEARCHREQUEST
    { codec::ByteWriter w; w.u32(1);
      auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
      w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(2);
      w.u8(0x82); w.u8(ed2k::server::tag::FT_FILENAME); w.string16("plain");
      w.u8(0x83); w.u8(ed2k::server::tag::FT_FILESIZE); w.u32(123456u);
      co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take());
    }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_test";
  std::filesystem::create_directories(tmp_dir);
  // 方案 C: mock 在 IDCHANGE 后不发任何快照推送(直接等 SEARCHREQUEST), connect_server 的初始
  // 快照窗口会读满 per_server_timeout 才结束; 设小一些让测试快速跑完, 不影响 search() 本身的
  // 独占读取(窗口结束后连接已空闲, search() 按需单独占用, 无并发)。
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 100ms;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(lr.has_value()) << (lr? "" : lr.error().message());
    if(!lr) co_return;                    // 协程体内禁用 ASSERT_*; 失败时守卫式提前返回
    ed2k::session::SearchFilters filters;
    filters.min_size = 100;               // 触发 SizeAtLeast 组合分支
    auto r = co_await session.search("foo", filters);
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u);
    if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].name, "plain");
    EXPECT_EQ((*r)[0].size, 123456u);
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 多服务器搜索: search() 返回已登录那台的结果, server.met 里其余服务器由后台腿各搜一遍, 新增
// 条目经 SearchResultsEvent 追加, 全部收尾后发一个 final 批。
// 回归的是一条实测缺陷: eD2k 每台服务器的文件名索引互相独立, 只搜登录到的那一台会系统性漏结果
// (真实 met 8 台实测: 已登录那台 52 条, 并集 724 条)。这里用两台 mock 把"第二台独有的条目必须
// 被追加出来"与"两台都有的条目不能重复发"同时钉住。
TEST(SessionSearch, OtherServersAreSearchedAndDeduped){
  IoRuntime rt;
  const auto shared_hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const auto only_b_hash = *FileHash::from_hex("ffeeddccbbaa99887766554433221100");
  // 两台 mock 的应答只差在结果集: A 只有 shared, B 有 shared + 独有的那条。
  auto serve_login_then_results =
    [&](std::vector<std::pair<FileHash,std::string>> items){
      return [items](tcp::socket s) -> asio::awaitable<void>{
        (void)co_await read_frame(s);   // LOGINREQUEST
        { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
          co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
        (void)co_await read_frame(s);   // SEARCHREQUEST
        { codec::ByteWriter w; w.u32(static_cast<std::uint32_t>(items.size()));
          for(const auto& [h, name] : items){
            w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(2);
            w.u8(0x82); w.u8(ed2k::server::tag::FT_FILENAME); w.string16(name);
            w.u8(0x83); w.u8(ed2k::server::tag::FT_FILESIZE); w.u32(123456u);
          }
          co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take());
        }
        co_await keep_alive(s);
        co_return;
      };
    };
  ed2k::test::MockServer srv_a(rt.context());
  ed2k::test::MockServer srv_b(rt.context());
  // 各服务 2 条连接: connect_server 的并行竞速会先对两台都建一次连接(见 MockServer::serve 注释),
  // 第 2 条才是本用例真正要测的 —— A 上是 search() 复用的那条(竞速胜者), B 上是后台腿新建的那条。
  srv_a.serve(serve_login_then_results({{shared_hash, "shared"}}), 2);
  srv_b.serve(serve_login_then_results({{shared_hash, "shared"}, {only_b_hash, "only-on-b"}}), 2);

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_multi_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 200ms;
  Session session(rt, cfg);
  std::vector<ed2k::session::SearchResultsEvent> batches;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(const auto* s = std::get_if<ed2k::session::SearchResultsEvent>(&ev)) batches.push_back(*s);
  });
  const auto local = IPv4::from_dotted("127.0.0.1").value();
  // 两台都进 server.met —— 后台腿的候选来源就是这张表(A 会因为等于已登录那台而被剔除)。
  session.add_server(local, srv_a.port(), "A");
  session.add_server(local, srv_b.port(), "B");

  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(ed2k::app::ServerTarget{local, srv_a.port()});
    EXPECT_TRUE(lr.has_value()) << (lr? "" : lr.error().message());
    if(!lr) co_return;
    auto r = co_await session.search("foo", {});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;
    // 首屏 = 已登录那台(A), 时机与单服务器时代一致。
    EXPECT_EQ(r->size(), 1u);
    if(r->size() == 1u) EXPECT_EQ((*r)[0].name, "shared");
    // 等后台腿收尾(发出 final)。run_coro 在本协程结束时就 rt.stop(), 所以必须在这里等。
    asio::steady_timer timer(co_await asio::this_coro::executor);
    for(int i = 0; i < 100; ++i){
      if(!batches.empty() && batches.back().final) break;
      timer.expires_after(50ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    co_return;
  });

  ASSERT_FALSE(batches.empty());
  EXPECT_TRUE(batches.back().final);
  // B 独有的那条必须被追加出来, 且 shared 不能重复发(A 已经在 search() 的返回值里给过了)。
  std::vector<std::string> appended;
  for(const auto& b : batches) for(const auto& it : b.items) appended.push_back(it.name);
  EXPECT_EQ(appended, (std::vector<std::string>{"only-on-b"}));
  std::filesystem::remove_all(tmp_dir);
}

// final 的契约: multi_server_search 开着且 search() 成功返回时, 即使 server.met 里**没有别的
// 服务器可问**, 也必须收到恰好一个 final 事件。宿主用它复位"搜索中"状态 —— 少了这条保证,
// 只有一台服务器的用户会看到界面一直转圈到自己的超时兜底才报错。
TEST(SessionSearch, FinalBatchIsEmittedEvenWithNoOtherServers){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // SEARCHREQUEST
    { codec::ByteWriter w; w.u32(0); co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take()); }
    co_await keep_alive(s);
    co_return;
  }, 2);   // connect_server 的竞速先用掉一条(见 MockServer::serve 注释)
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_final_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 200ms;
  Session session(rt, cfg);
  std::vector<ed2k::session::SearchResultsEvent> batches;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(const auto* s = std::get_if<ed2k::session::SearchResultsEvent>(&ev)) batches.push_back(*s);
  });
  const auto local = IPv4::from_dotted("127.0.0.1").value();
  session.add_server(local, srv.port(), "only");   // 表里就这一台 = 登录的那台, 无其它可问
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(ed2k::app::ServerTarget{local, srv.port()});
    EXPECT_TRUE(lr.has_value()) << (lr? "" : lr.error().message());
    if(!lr) co_return;
    auto r = co_await session.search("foo", {});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    co_return;
  });
  ASSERT_EQ(batches.size(), 1u);   // 恰好一个, 且是 final
  EXPECT_TRUE(batches[0].final);
  EXPECT_TRUE(batches[0].items.empty());
  std::filesystem::remove_all(tmp_dir);
}

// 关掉 multi_server_search 时后台腿不启动: 既不发任何 SearchResultsEvent, 也不去连其余服务器。
TEST(SessionSearch, MultiServerSearchCanBeDisabled){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // SEARCHREQUEST
    { codec::ByteWriter w; w.u32(0); co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take()); }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_single_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 200ms;
  cfg.multi_server_search = false;
  Session session(rt, cfg);
  bool saw_search_event = false;
  session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
    if(std::holds_alternative<ed2k::session::SearchResultsEvent>(ev)) saw_search_event = true;
  });
  const auto local = IPv4::from_dotted("127.0.0.1").value();
  session.add_server(local, srv.port(), "A");
  // 一台**不存在**的服务器: 开关若失效, 后台腿会去连它并烧掉一个超时, 关掉时应完全不碰。
  session.add_server(local, 1u, "dead");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(ed2k::app::ServerTarget{local, srv.port()});
    EXPECT_TRUE(lr.has_value()) << (lr? "" : lr.error().message());
    if(!lr) co_return;
    auto r = co_await session.search("foo", {});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    asio::steady_timer timer(co_await asio::this_coro::executor);
    timer.expires_after(300ms);
    co_await timer.async_wait(asio::use_awaitable);
    co_return;
  });
  EXPECT_FALSE(saw_search_event);
  std::filesystem::remove_all(tmp_dir);
}

// 搜索结果的源数/完整源数应从 FT_SOURCES(0x15)/FT_COMPLETE_SOURCES(0x30) tag 直读为字段
TEST(SessionSearch, ExtractsSourcesAndCompleteSources){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // SEARCHREQUEST
    { codec::ByteWriter w; w.u32(1);
      auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
      w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(4);
      w.u8(0x82); w.u8(ed2k::server::tag::FT_FILENAME); w.string16("plain");
      w.u8(0x83); w.u8(ed2k::server::tag::FT_FILESIZE); w.u32(123456u);
      w.u8(0x83); w.u8(ed2k::server::tag::FT_SOURCES); w.u32(56u);
      w.u8(0x83); w.u8(ed2k::server::tag::FT_COMPLETE_SOURCES); w.u32(41u);
      co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take());
    }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srcs_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 100ms;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(lr.has_value());
    if(!lr) co_return;
    auto r = co_await session.search("foo", {});
    EXPECT_TRUE(r.has_value());
    if(!r || r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].sources, 56u);
    EXPECT_EQ((*r)[0].complete_sources, 41u);
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// UAF 回归: connect_server()/search() 跨多次 co_await 访问 Impl 必须走 weak_ptr(与
// run_task/sampler 同构), 而不是隐式捕获 this——否则 Session 在协程挂起期间被销毁(如调用方
// quit/切账号)会导致挂起协程恢复后访问已悬垂的 this->impl_。
// 构造确定性场景: mock server 在 login 后立即回一个最小 SERVERIDENT(让 connect_server 的初始
// 快照窗口秒结束, 不必等满 2s 上限), 随后读到 SEARCHREQUEST 后故意不回复(让 search() 底层
// conn.recv() 一直挂起等待响应)。另起一个协程在明显早于 search() 自身 per_server_timeout(特意
// 设得很长, 5s)的时间点(300ms)主动销毁 Session——其析构会 close() 掉同一条连接, 促使 search()
// 挂起的 recv() 在下一个 io_context tick 以错误唤醒。断言: 进程不崩溃(UAF 会在此处崩溃或数据
// 损坏)、search 协程能安全收尾并返回错误(而非死等或崩溃)。
TEST(SessionSearch, SearchSurvivesSessionDestructionWhileAwaitingReply){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  bool saw_search = false;          // mock 读到 SEARCHREQUEST 后置位; 销毁时机以它为准, 见下
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w;   // 立即发最小 SERVERIDENT(0 个 tag), 让快照窗口尽快结束
      w.hash16(MD4Hash{});
      w.u32_be(IPv4::from_dotted("127.0.0.1").value().host());
      w.u16(0);
      w.u32(0);
      co_await send_pkt(s, ed2k::server::op::SERVERIDENT, w.take());
    }
    (void)co_await read_frame(s);   // SEARCHREQUEST — 故意不回复, 让 search() 的 recv 一直挂起
    saw_search = true;              // 通知下面的销毁协程: 请求确实已经发出, 现在销毁才落在挂起窗口里
    co_await keep_alive(s);         // 保持连接打开, 直到客户端 close(Session 析构触发)
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_search_uaf_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 5000ms;   // 远大于下面销毁 Session 前的等待时长, 确保销毁时 search 仍挂起中
  std::optional<Session> session;
  session.emplace(rt, cfg);
  bool search_completed = false;
  bool search_had_error = false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    auto lr = co_await session->connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    if(!lr){ search_completed = true; co_return; }   // 守卫: 不应发生, 连接失败就不必继续
    auto r = co_await session->search("foo", {});
    // 走到这里说明 search() 协程即便在 Session 已被销毁的情况下也安全收尾(没有 UAF 崩溃)。
    search_completed = true;
    search_had_error = !r.has_value();
    co_return;
  }, asio::detached);
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    asio::steady_timer timer(rt.context());
    // 等 SEARCHREQUEST 真的到达 mock 之后再销毁, 而不是固定 sleep 一段: connect_server 结尾
    // co_spawn 的常驻读者是**内联派发**的(co_spawn 用 dispatch 而非 post), 它会先抢到那把共用
    // 门闸并握满一个 kServerIdleReadSlice(500ms) 切片, search() 得排队等门闸 —— 固定 300ms 时
    // 请求根本还没发出, 那样这个用例测到的只是"销毁时 search 卡在门闸上", 而不是它声称的
    // "销毁时 search 挂在等应答的 recv 上", 回归价值被悄悄掏空。
    for(int i = 0; i < 300 && !saw_search; ++i){
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    // 请求已到服务端, 再让一个 tick 过去, 确保 search() 已经从"刚 send 完"进到挂起的 recv 上。
    timer.expires_after(50ms);
    co_await timer.async_wait(asio::use_awaitable);
    session.reset();                // 触发 ~Session -> shutdown() -> conn.close()
    co_return;
  }, asio::detached);
  rt.run(); rt.restart();
  EXPECT_TRUE(search_completed);
  EXPECT_TRUE(search_had_error);    // 连接被关闭, search 应以错误收尾, 而非死等或崩溃
  std::filesystem::remove_all(tmp_dir);
}

// search_more 应复用同一连接取回下一批结果
TEST(SessionSearch, SearchMoreReturnsNextBatch){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    (void)co_await read_frame(s);   // SEARCHREQUEST
    { codec::ByteWriter w; w.u32(1);
      auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
      w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(1);
      w.u8(0x82); w.u8(ed2k::server::tag::FT_FILENAME); w.string16("first");
      co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take());
    }
    // 本文件的 read_frame() 返回原始 body(首字节为 opcode, 见 FrameHeader.size 注释), 而非
    // Packet; QUERYMORERESULTS 无 payload, 故 body 应恰为 1 字节且等于该 opcode。
    auto more = co_await read_frame(s);   // QUERYMORERESULTS(无 payload)
    EXPECT_FALSE(more.empty());
    if(!more.empty()) EXPECT_EQ(static_cast<std::uint8_t>(more[0]), ed2k::server::op::QUERYMORERESULTS);
    { codec::ByteWriter w; w.u32(1);
      auto h = *FileHash::from_hex("ffeeddccbbaa99887766554433221100");
      w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(1);
      w.u8(0x82); w.u8(ed2k::server::tag::FT_FILENAME); w.string16("second");
      co_await send_pkt(s, ed2k::server::op::SEARCHRESULT, w.take());
    }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_more_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 100ms;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto lr = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(lr.has_value());
    if(!lr) co_return;
    auto r1 = co_await session.search("foo", {});
    EXPECT_TRUE(r1.has_value());
    if(!r1 || r1->size()!=1u) co_return;
    EXPECT_EQ((*r1)[0].name, "first");
    auto r2 = co_await session.search_more();
    EXPECT_TRUE(r2.has_value());
    if(!r2 || r2->size()!=1u) co_return;
    EXPECT_EQ((*r2)[0].name, "second");
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 未连接时 search_more 与 search 同语义返回 connect_failed
TEST(SessionSearch, SearchMoreNotConnectedReturnsError){
  IoRuntime rt;
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_more_nc_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.search_more();
    EXPECT_FALSE(r.has_value());
    if(r) co_return;
    EXPECT_EQ(r.error(), make_error_code(ed2k::errc::connect_failed));
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// server_list() 应回填 ServerEntry 的 users/files/max_users; 未连接的静态记录三者均取
// ServerEntry 静态值。max_users 有对应的 server.met 标签(ST_MAXUSERS), 走真实
// parse_server_met 即可驱动非零值, 因此本用例经真实 server.met 编解码路径注入一条带非零
// max_users 的 ServerEntry, 断言 server_list() 非连接行的 max_users 等于该静态值——这条
// 断言锁定 session.cpp 中 info.max_users=e.max_users 这一行回填赋值(删掉它, 断言从 789 变为
// 默认值 0, 用例 FAIL)。users/files 在真实 eD2k 协议里没有对应的静态标签(在线人数只能来自
// 已连接服务器的 SERVERSTATUS 实时推送, files 目前的编解码器也未接入 SoftFiles/HardFiles
// 标签), 生产加载路径下恒为 0, 因此这里按 brief 原始设计断言默认值 0。
TEST(SessionServer, ServerListCarriesUsersAndFiles){
  IoRuntime rt;
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srvinfo_test";
  std::filesystem::create_directories(tmp_dir);
  ServerList met;
  ServerEntry e; e.ip = IPv4::from_dotted("10.0.0.1").value(); e.port = 4661; e.name = "static";
  e.max_users = 789u;
  met.servers = { e };
  {
    auto bytes = write_server_met(met);
    std::ofstream ofs(tmp_dir / "server.met", std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  SessionConfig cfg; cfg.data_dir = tmp_dir;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto list = session.server_list();
    EXPECT_EQ(list.size(), 1u);
    if(list.size()!=1u) co_return;
    EXPECT_EQ(list[0].users, 0u);
    EXPECT_EQ(list[0].files, 0u);
    EXPECT_EQ(list[0].max_users, 789u);
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// 已连接行的 users/files 应以 SERVERSTATUS 推送的实时值为准, 覆盖 server.met 里的静态值。
TEST(SessionServer, ConnectedRowUsesLiveServerStatus){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w; w.u32(42u); w.u32(7u);
      co_await send_pkt(s, ed2k::server::op::SERVERSTATUS, w.take());
    }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_srvstatus_test";
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 3000ms;
  Session session(rt, cfg);
  const auto target_ip = IPv4::from_dotted("127.0.0.1").value();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    session.add_server(target_ip, srv.port(), "target");   // 让静态记录与连接目标地址一致, 才能匹配到 connected 行
    auto r = co_await session.connect_server(ed2k::app::ServerTarget{target_ip, srv.port()});
    EXPECT_TRUE(r.has_value()) << (r? "" : r.error().message());
    if(!r) co_return;                     // 协程体内禁用 ASSERT_*; 失败时守卫式提前返回
    auto list = session.server_list();
    // 已连接行应携带 SERVERSTATUS 推送的实时 users/files
    bool found_connected = false;
    for(const auto& info : list){
      if(info.connected){ found_connected = true;
        EXPECT_EQ(info.users, 42u);
        EXPECT_EQ(info.files, 7u); }
    }
    EXPECT_TRUE(found_connected);
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// S3 实时性: 登录快照窗口结束**之后**服务器才推来的 OP_CALLBACKREQUESTED 也必须被读出来。
// 方案 C 让连接在快照窗口(<= min(per_server_timeout, 2s))之后转入空闲、无人读取, 于是这类推送
// 一直躺在内核缓冲区里, 要等下一次前台请求(search/get_sources)偶然把它顺带泵出 —— 我方 LowID 时
// 整条"别人叫我们回连去上传/领槽"的通路因此被推迟到用户下一次点搜索。
// 本用例与 CallbackRequestedTriggersOutboundDialWithHello 的唯一区别就是推送时机: mock 服务器先
// 等一段明显超过快照窗口的时间再推, 且全程**不发起任何前台请求**。
TEST(SessionServer, CallbackRequestedAfterSnapshotWindowStillTriggersDial){
  IoRuntime rt;
  bool got_hello = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto f = co_await read_frame(s);
    if(!f.empty()){
      codec::ByteReader r(f);
      got_hello = (r.u8() == ed2k::peer::op::HELLO);
    }
    co_return;
  });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x00000119u); w.u32(0x0119u);   // LowID
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    // 明显长于快照窗口(下面 per_server_timeout=200ms): 推送发生在"连接已转入空闲"之后。
    { asio::steady_timer t(s.get_executor());
      t.expires_after(700ms);
      co_await t.async_wait(asio::use_awaitable); }
    { codec::ByteWriter w; w.u32_be(0x7F000001u); w.u16(peer.port());
      co_await send_pkt(s, ed2k::server::op::CALLBACKREQUESTED, w.take()); }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_idle_push_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 200ms;   // 快照窗口 = min(该值, 2s), 远早于上面那次推送
  cfg.task_io_timeout = 2000ms;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    // 刻意不发起任何前台请求: 唯一能把这帧读出来的只有空闲期常驻读协程。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && !got_hello; ++i){
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(got_hello)
        << "server pushes arriving after the login snapshot window must still be read";
    session.disconnect_server();
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// server.met 的 ST_DYNIP(0x85): 动态 IP 服务器的 IP 字段恒为 0.0.0.0, 真实地址只有域名。上一批
// 加了 ServerEntry::dyn_host 的解析/写回, 但连接前没有任何人解析这个域名 —— 这类服务器一律以
// 0.0.0.0 进登录候选表(app::build_targets), 白占一个并发竞速名额且永远连不上, 修复不生效。
// 断言两件事: (1) 解析结果真的进了候选表 —— mock 服务器收到了 LOGINREQUEST;
// (2) 活表(server_list)里那条仍是 0.0.0.0 —— 解析结果只进 server_met_bytes, 不回写活表
//     (理由见 Impl::resolve_dynamic_servers 末尾; 落盘后果由下一个用例钉住)。
// 用 "localhost" 当域名: 它在所有目标平台上都可解析, 且解析结果落在 mock 监听的回环地址上。
TEST(SessionServer, ResolvesDynIpServerBeforeLogin){
  IoRuntime rt;
  bool got_login = false;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    got_login = true;
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    co_await keep_alive(s);
    co_return;
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_dynip_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  {
    // 手工构造一条"动态 IP 服务器"记录: ip=0.0.0.0 + DynIp="localhost" + 端口指向 mock。
    ServerList list;
    ServerEntry e;
    e.ip = IPv4::from_dotted("0.0.0.0").value();
    e.port = srv.port();
    e.name = "dynip-server";
    e.dyn_host = "localhost";
    list.servers.push_back(e);
    auto bytes = write_server_met(list);
    std::ofstream f(tmp_dir / "server.met", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 500ms;
  Session session(rt, cfg);
  {
    auto before = session.server_list();
    ASSERT_EQ(before.size(), 1u);
    EXPECT_EQ(before[0].ip.host(), 0u) << "the met entry must start out as 0.0.0.0";
  }
  run_coro(rt, [&]() -> asio::awaitable<void>{
    // 不传 target/override: 候选表完全来自 server.met(外加内建 fallback), 这正是要验证的路径。
    (void)co_await session.connect_server(std::nullopt);
    co_return;
  });
  auto after = session.server_list();
  ASSERT_EQ(after.size(), 1u);
  EXPECT_TRUE(got_login)
      << "the resolved address must actually enter the login candidate list";
  EXPECT_EQ(after[0].ip.host(), 0u)
      << "the live table must keep the met's 0.0.0.0 — a resolved address in it would be written "
         "back to disk by the next persist and permanently disable re-resolution";
  session.disconnect_server();
  std::filesystem::remove_all(tmp_dir);
}

// S7: 上一条用例证明了解析结果进候选表, 这一条钉住它**不进磁盘**。
// 修复前 resolve_dynamic_servers 把解析结果就地写回活表 servers, 而 add_server/remove_server/
// update_server_met 都会触发 persist_server_met() 的全量重写(write_server_met(servers)), 且
// metfile/server_met.cpp 会把 DynIp 标签原样写回 —— 于是磁盘上的条目变成
// "ip=<上次的解析结果> + DynIp=<域名>", 下次启动时 resolve_dynamic_servers 的 "ip 非 0 就跳过"
// 那道门永久跳过重解析。动态地址一变(这类服务器存在的全部理由)就再也连不上, 与 eMule 每次连接
// 前重新解析 GetDynIP 的口径完全相反。
// 用例形状: 先走一次真实解析(connect_server), 再触发一次真实持久化(add_server), 然后把磁盘上的
// server.met 重新读回来 —— DynIp 条目的 ip 必须仍是 0, 且域名标签仍在。
TEST(SessionServer, ResolvedDynIpIsNeverPersistedIntoServerMet){
  IoRuntime rt;
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(0x01000000u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    co_await keep_alive(s);
    co_return;
  });

  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_dynip_persist_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  {
    ServerList list;
    ServerEntry e;
    e.ip = IPv4::from_dotted("0.0.0.0").value();
    e.port = srv.port();
    e.name = "dynip-server";
    e.dyn_host = "localhost";
    list.servers.push_back(e);
    auto bytes = write_server_met(list);
    std::ofstream f(tmp_dir / "server.met", std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

  SessionConfig cfg; cfg.data_dir = tmp_dir; cfg.per_server_timeout = 500ms;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    (void)co_await session.connect_server(std::nullopt);   // 这一步会真的解析 "localhost"
    co_return;
  });
  session.disconnect_server();
  // 生产上最常见的持久化触发点(另两个是 remove_server / update_server_met, 同一个
  // persist_server_met() 出口)。
  EXPECT_TRUE(session.add_server(IPv4::from_dotted("10.0.0.1").value(), 4661, "alpha"));

  std::vector<char> raw;
  {   // 作用域收紧: Windows 上 remove_all 遇到仍被打开的文件会抛 "another process is using it"
    std::ifstream f(tmp_dir / "server.met", std::ios::binary);
    ASSERT_TRUE(f.good());
    raw.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  }
  auto reloaded = parse_server_met(
      std::span<const std::byte>(reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
  ASSERT_TRUE(reloaded.has_value());
  const ServerEntry* dyn = nullptr;
  for(const auto& e : reloaded->servers) if(!e.dyn_host.empty()) dyn = &e;
  ASSERT_NE(dyn, nullptr) << "the DynIp entry must survive the rewrite";
  EXPECT_EQ(dyn->dyn_host, "localhost");
  EXPECT_EQ(dyn->ip.host(), 0u)
      << "persisting a resolved dynamic address would make the next startup skip re-resolution "
         "forever; server.met must keep 0.0.0.0 + DynIp verbatim";
  std::filesystem::remove_all(tmp_dir);
}

// S3: 入站 OP_CALLBACKREQUESTED 此前**全仓库没有任何消费者** —— ServerConnection 解码出
// CallbackRequestedEvent 并 dispatch, 而 Session 的唯一订阅者只认 ServerStatus/ServerIdent,
// 事件掉在地上。后果: 我方 LowID 时, 任何 HighID 对端(要下我们分享的文件, 或是排队轮到我们
// 领上传槽的那一方)请求回调都石沉大海。
// eMule 语义: 服务器转达"有人要你回连 ip:port", 客户端**立即主动 TCP 连出**并发 OP_HELLO
// (CServerSocket 收 OP_CALLBACKREQUESTED → new CUpDownClient → TryToConnect →
// ConnectionEstablished 里发 HELLO)。
// 本用例断言的正是这一步: 收到事件后我方真的向给出的端点拨号并先发 HELLO(我们是发起方)。
TEST(SessionServer, CallbackRequestedTriggersOutboundDialWithHello){
  IoRuntime rt;
  bool got_hello = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    // 我方作为 TCP 发起方必须先发 OP_HELLO(而不是等对端先说话)。读到即收工:
    // 随后 socket 析构关闭, 我方 handshake 以 connection_closed 快速结束, 不拖测试。
    auto f = co_await read_frame(s);
    if(!f.empty()){
      codec::ByteReader r(f);
      got_hello = (r.u8() == ed2k::peer::op::HELLO);
    }
    co_return;
  });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    // 我方 LowID —— 这正是回调通道存在的理由(别人连不进来, 只能叫我们连出去)。
    { codec::ByteWriter w; w.u32(0x00000119u); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w; w.u32_be(0x7F000001u); w.u16(peer.port());
      co_await send_pkt(s, ed2k::server::op::CALLBACKREQUESTED, w.take()); }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_callback_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 500ms;   // 登录后的初始快照窗口 = min(该值, 2s), 推送在窗口内被读出
  cfg.task_io_timeout = 2000ms;     // 拨号/握手的 per-op 预算
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    // 拨号跑在独立协程上(回调本身在网络线程的 dispatch 里, 不能阻塞), 轮询等它发出 HELLO。
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 100 && !got_hello; ++i){
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(got_hello);
    session.disconnect_server();
    co_return;
  });
  std::filesystem::remove_all(tmp_dir);
}

// W1-3: Session 自报身份的那份 HelloInfo(入站上传会话与 S3 回调拨号共用同一个 Impl::hello_info())
// 此前只填了 user_hash/nickname/port/udp_port —— client_id、登录服务器端点、以及 misc_options2
// 推出的混淆三位全都停在 HelloInfo 的默认值上。
// 【后果】(a) client_id=0: aMule/eMule 的 ProcessHelloTypePacket 会把 0 当成"来源 IP 就是它的
// HighID", 我方真是 LowID 时对端的回连必然打不通, 我们被静默移出上传队列且等待时间清零;
// (b) server_ip/port 缺失: 对端替我们走服务器回调(OP_CALLBACKREQUEST)的唯一线索没了, LowID
// 通道整条建不起来; (c) crypt 三位恒 0: obfuscation=required 的会话里对端读到"不支持混淆"就用
// 明文回连, 而我方 triage 按 required 把明文入站一律拒掉 —— 该对端从此永久失联, 经 SX2 传播
// 出去的我方条目也全带 crypt=0。下载侧的 default_hello 一直填得是对的, 这里照它对齐。
// 本用例走 S3 回调拨号这条最短路径把那份 HelloInfo 送上线并逐字段解回来。
TEST(SessionServer, OutboundHelloCarriesClientIdServerEndpointAndCryptBits){
  IoRuntime rt;
  constexpr std::uint32_t kLowId = 0x0119u;   // < 0x1000000 => LowID, 正是回调通道存在的理由
  std::optional<ed2k::peer::HelloInfo> seen_hello;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto f = co_await read_frame(s);
    if(!f.empty() && std::to_integer<std::uint8_t>(f[0]) == ed2k::peer::op::HELLO){
      auto h = ed2k::peer::decode_hello(std::span<const std::byte>(f).subspan(1));
      if(h) seen_hello = *h;
    }
    co_return;
  });
  ed2k::test::MockServer srv(rt.context());
  srv.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);   // LOGINREQUEST
    { codec::ByteWriter w; w.u32(kLowId); w.u32(0x0119u);
      co_await send_pkt(s, ed2k::server::op::IDCHANGE, w.take()); }
    { codec::ByteWriter w; w.u32_be(0x7F000001u); w.u16(peer.port());
      co_await send_pkt(s, ed2k::server::op::CALLBACKREQUESTED, w.take()); }
    co_await keep_alive(s);
    co_return;
  });
  auto tmp_dir = std::filesystem::temp_directory_path() / "ed2k_session_hello_identity_test";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  SessionConfig cfg;
  cfg.data_dir = tmp_dir;
  cfg.per_server_timeout = 500ms;
  cfg.task_io_timeout = 2000ms;
  // required 是最能暴露问题的一档: 我方 triage 会拒绝一切明文入站, 因此**必须**把三位都通告出去。
  cfg.obfuscation = ed2k::peer::ObfuscationPolicy::required;
  Session session(rt, cfg);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto r = co_await session.connect_server(
      ed2k::app::ServerTarget{IPv4::from_dotted("127.0.0.1").value(), srv.port()});
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 100 && !seen_hello; ++i){
      timer.expires_after(20ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    session.disconnect_server();
    co_return;
  });
  ASSERT_TRUE(seen_hello.has_value()) << "no OP_HELLO reached the peer";
  EXPECT_EQ(seen_hello->client_id, kLowId)
      << "client_id=0 makes the peer treat us as a connectable HighID; its callback then fails "
         "and we are silently dropped from its upload queue";
  ASSERT_TRUE(seen_hello->server_ip.has_value())
      << "without server_ip/server_port the peer cannot route a callback request back to us";
  EXPECT_EQ(seen_hello->server_ip->to_dotted(), "127.0.0.1");
  ASSERT_TRUE(seen_hello->server_port.has_value());
  EXPECT_EQ(*seen_hello->server_port, srv.port());
  EXPECT_TRUE(seen_hello->supports_obfuscation);
  EXPECT_TRUE(seen_hello->requests_obfuscation);
  EXPECT_TRUE(seen_hello->requires_obfuscation)
      << "obfuscation=required must reach the wire as misc_options2 bit9; announcing 0 makes the "
         "peer answer in plaintext, which our own triage then rejects";
  std::filesystem::remove_all(tmp_dir);
}
