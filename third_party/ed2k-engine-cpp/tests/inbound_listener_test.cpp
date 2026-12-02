#include <gtest/gtest.h>
#include <chrono>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/buffer.hpp>
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/encrypted_stream_socket.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/util/error.hpp"
using namespace ed2k; using namespace ed2k::peer;
namespace asio = boost::asio; using tcp = asio::ip::tcp;
using namespace std::chrono_literals;
template <class F> static void run_coro(ed2k::net::IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart(); EXPECT_TRUE(done);
}

static UserHash listener_hash() {
  return *UserHash::from_hex("0123456789abcdeffedcba9876543210");
}
static HelloInfo listener_hello(std::string nickname, std::uint32_t client_id = 0) {
  HelloInfo hello;
  hello.nickname = std::move(nickname);
  hello.version = 0x3c;
  hello.port = 4662;
  hello.client_id = client_id;
  hello.user_hash = listener_hash();
  return hello;
}
// 模拟一次入站回连: connect + 发 HELLO(带指定 client_id/昵称), 之后阻塞读保持连接存活到对端
// 收完 HELLO 并回 HELLOANSWER(或被对端关闭)。connected 信号在 HELLO 发出后触发(可为空)。
static asio::awaitable<void> dial_in(ed2k::net::IoRuntime& rt, std::uint16_t port,
                                     std::string nickname, std::uint32_t client_id,
                                     std::shared_ptr<asio::experimental::channel<void(boost::system::error_code)>> connected){
  tcp::socket client(rt.executor());
  auto [cec] = co_await client.async_connect(
      tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), port),
      asio::as_tuple(asio::use_awaitable));
  if (cec) { if(connected) connected->try_send(cec); co_return; }
  ed2k::net::Packet hello_packet;
  hello_packet.protocol = ed2k::net::proto::eDonkey;
  hello_packet.opcode = op::HELLO;
  hello_packet.payload = encode_hello_packet(listener_hello(std::move(nickname), client_id));
  auto frame = ed2k::net::encode_frame(hello_packet);
  co_await asio::async_write(client, asio::buffer(frame), asio::use_awaitable);
  if(connected) connected->try_send(boost::system::error_code{});
  std::byte trash{};
  co_await client.async_receive(asio::buffer(&trash, 1), asio::as_tuple(asio::use_awaitable));
  co_return;
}

TEST(InboundListener, DeliversPlainConnectionToFifoWaiter){
  ed2k::net::IoRuntime rt;
  auto lst = InboundListener::create(rt.executor(), 0);   // ephemeral port
  EXPECT_NE(lst->local_port(), 0u);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::co_spawn(rt.context(), dial_in(rt, lst->local_port(), "fifo-client", 0, nullptr),
                   asio::detached);
    // HELLO client_id=0(未知身份) + 无 sink -> 宽容 FIFO 给最早登记的等待者。
    auto acc = co_await lst->accept_peer(2000ms, std::nullopt);
    EXPECT_TRUE(acc.has_value()) << (acc? "" : acc.error().message());
    if(!acc) co_return;
    auto hello = co_await acc->handshake_acceptor(listener_hello("server"), 500ms);
    EXPECT_TRUE(hello.has_value()) << (hello ? "" : hello.error().message());
    if (hello) EXPECT_EQ(hello->nickname, "fifo-client");
    co_return;
  });
}
TEST(InboundListener, AcceptPeerTimesOut){
  ed2k::net::IoRuntime rt;
  auto lst = InboundListener::create(rt.executor(), 0);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    auto acc = co_await lst->accept_peer(200ms, std::nullopt);
    EXPECT_FALSE(acc.has_value());
    if(!acc) EXPECT_EQ(acc.error(), make_error_code(errc::timed_out));
    co_return;
  });
}
TEST(InboundListener, CloseWakesPendingWaiterImmediately){
  ed2k::net::IoRuntime rt;
  auto lst = InboundListener::create(rt.executor(), 0);
  run_coro(rt, [&]() -> asio::awaitable<void>{
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      asio::steady_timer t(rt.executor(), 50ms);
      co_await t.async_wait(asio::as_tuple(asio::use_awaitable));
      lst->close();
    }, asio::detached);
    const auto t0 = std::chrono::steady_clock::now();
    auto acc = co_await lst->accept_peer(10s, std::nullopt);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    EXPECT_FALSE(acc.has_value());
    if(!acc) EXPECT_EQ(acc.error(), make_error_code(errc::connection_closed));
    EXPECT_LT(elapsed, 5s) << "close() 应立即唤醒 waiter, 而不是等满 10s 超时";
    co_return;
  });
}

TEST(InboundListener, RequiredObfuscationRejectsPlainMarker) {
  ed2k::net::IoRuntime rt;
  TriageConfig tc; tc.local_hash = listener_hash(); tc.policy = ObfuscationPolicy::required;
  auto listener = InboundListener::create(rt.executor(), 0, std::move(tc));
  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket client(rt.executor());
    co_await client.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), listener->local_port()),
        asio::use_awaitable);
    const std::byte marker{ed2k::net::proto::eDonkey};
    co_await asio::async_write(client, asio::buffer(&marker, 1), asio::use_awaitable);
    // 分诊器在读 marker 时就地拒绝并关闭连接, waiter 一侧表现为等待超时。
    auto accepted = co_await listener->accept_peer(500ms, std::nullopt);
    EXPECT_FALSE(accepted.has_value());
    co_return;
  });
}

TEST(InboundListener, RejectsFilteredPeerBeforeReadingMarker) {
  ed2k::net::IoRuntime rt;
  auto filter = std::make_shared<ed2k::infra::IPFilter>();
  filter->add(ed2k::infra::IPRange{
      .start = *IPv4::from_dotted("127.0.0.1"),
      .end = *IPv4::from_dotted("127.0.0.1"),
      .level = 200,
      .name = "loopback",
  });
  TriageConfig tc; tc.ip_filter = filter; tc.ip_filter_level = 127;
  auto listener = InboundListener::create(rt.executor(), 0, std::move(tc));
  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket client(rt.executor());
    co_await client.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), listener->local_port()),
        asio::use_awaitable);
    // 被过滤的连接由分诊器静默关闭(读 marker 之前), waiter 一侧表现为等待超时。
    auto accepted = co_await listener->accept_peer(500ms, std::nullopt);
    EXPECT_FALSE(accepted.has_value());
    if (!accepted) EXPECT_EQ(accepted.error(), make_error_code(errc::timed_out));
    co_return;
  });
}

TEST(InboundListener, PreferredObfuscationAcceptsPlainAndPreservesHello) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "plain-client", 0, nullptr),
                   asio::detached);
    auto accepted = co_await listener->accept_peer(2000ms, std::nullopt);
    EXPECT_TRUE(accepted.has_value()) << (accepted ? "" : accepted.error().message());
    if (!accepted) co_return;
    EXPECT_FALSE(accepted->encrypted());
    // 分诊器读走的 HELLO 已塞回预读缓存: handshake_acceptor 照常消费, 协议时序无感。
    auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
    EXPECT_TRUE(hello.has_value()) << (hello ? "" : hello.error().message());
    if (hello) EXPECT_EQ(hello->nickname, "plain-client");
    co_return;
  });
}

TEST(InboundListener, PreferredObfuscationAcceptsEncryptedStream) {
  ed2k::net::IoRuntime rt;
  TriageConfig tc; tc.local_hash = listener_hash();
  auto listener = InboundListener::create(rt.executor(), 0, std::move(tc));
  boost::asio::experimental::channel<void(boost::system::error_code, bool)> completed(rt.executor(), 1);
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    ed2k::net::EncryptedStreamSocket client(rt.executor());
    auto connected = co_await client.connect(*IPv4::from_dotted("127.0.0.1"),
                                             listener->local_port(), 500ms);
    if (!connected) co_return;
    auto negotiated = co_await client.handshake_initiator(listener_hash(), 500ms);
    if (!negotiated) co_return;
    ed2k::net::Packet hello_packet;
    hello_packet.protocol = ed2k::net::proto::eDonkey;
    hello_packet.opcode = op::HELLO;
    hello_packet.payload = encode_hello_packet(listener_hello("encrypted-client"));
    if (!(co_await client.send(hello_packet))) co_return;
    auto answer = co_await client.recv(500ms);
    completed.try_send(boost::system::error_code{}, answer && answer->opcode == op::HELLOANSWER);
    co_return;
  }, asio::detached);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    auto accepted = co_await listener->accept_peer(2000ms, std::nullopt);
    EXPECT_TRUE(accepted.has_value()) << (accepted ? "" : accepted.error().message());
    if (!accepted) co_return;
    EXPECT_TRUE(accepted->encrypted());
    auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
    EXPECT_TRUE(hello.has_value()) << (hello ? "" : hello.error().message());
    if (hello) EXPECT_EQ(hello->nickname, "encrypted-client");
    EXPECT_TRUE(co_await completed.async_receive(asio::use_awaitable));
    co_return;
  });
}

// P1 分诊核心: 两个 worker 各自等待各自 LowID 源(expected_client_id), 两个"源"以相反顺序回连,
// 分诊器按 HELLO 里的 client_id 正确配对 —— 与到达顺序/登记顺序无关。这是 D1(按 IP 路由)在
// 协议现实(eD2k GETSOURCES 对 LowID 源拿不到真实 IP, 只有 id)下的强化版。
TEST(InboundListener, TriageRoutesCallbacksByClientId) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  struct Outcome { bool ok = false; std::string nickname; };
  using ResultCh = asio::experimental::channel<void(boost::system::error_code, Outcome)>;
  using ConnectedCh = asio::experimental::channel<void(boost::system::error_code)>;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    auto wait_and_identify = [&](std::uint32_t expected_id) -> asio::awaitable<Outcome> {
      auto accepted = co_await listener->accept_peer(2000ms, expected_id);
      if (!accepted) co_return Outcome{};
      auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
      if (!hello) co_return Outcome{};
      co_return Outcome{true, hello->nickname};
    };
    // 阶段一: 两个 worker 先开始等待(alice 等 4501, bob 等 4502)。
    ResultCh alice_result(rt.executor(), 1), bob_result(rt.executor(), 1);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      auto r = co_await wait_and_identify(4501);
      co_await alice_result.async_send(boost::system::error_code{}, r, asio::use_awaitable);
    }, asio::detached);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      auto r = co_await wait_and_identify(4502);
      co_await bob_result.async_send(boost::system::error_code{}, r, asio::use_awaitable);
    }, asio::detached);
    // 阶段二: 两条回连以与登记相反的顺序到达(bob 的源先连), 各自带自己的 client_id。
    auto bob_connected = std::make_shared<ConnectedCh>(rt.executor(), 1);
    auto alice_connected = std::make_shared<ConnectedCh>(rt.executor(), 1);
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "bob", 4502, bob_connected), asio::detached);
    co_await bob_connected->async_receive(asio::use_awaitable);
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "alice", 4501, alice_connected), asio::detached);
    co_await alice_connected->async_receive(asio::use_awaitable);

    auto [aec, aout] = co_await alice_result.async_receive(asio::as_tuple(asio::use_awaitable));
    auto [bec, bout] = co_await bob_result.async_receive(asio::as_tuple(asio::use_awaitable));
    (void)aec; (void)bec;
    EXPECT_TRUE(aout.ok);
    EXPECT_TRUE(bout.ok);
    if (!aout.ok || !bout.ok) co_return;
    EXPECT_EQ(aout.nickname, "alice") << "等 4501 的 worker 拿到了错误的对端";
    EXPECT_EQ(bout.nickname, "bob") << "等 4502 的 worker 拿到了错误的对端";
    co_return;
  });
}

// P1 修复的根治场景: 下载 waiter(等特定 client_id 的回调)与上传 sink(分享)共存于同一端口 ——
// 回调按 id 进 waiter, 陌生连接进 sink, 互不劫持。修复前分享开启时回调必然被上传循环吃掉。
TEST(InboundListener, TriageSinkAndWaiterCoexist) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  struct SinkGot { std::optional<C2CConnection> conn; HelloInfo hello; };
  auto sink_got = std::make_shared<SinkGot>();
  auto sink_ch = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(rt.executor(), 1);
  listener->set_upload_sink([sink_got, sink_ch](C2CConnection&& conn, HelloInfo hello){
    sink_got->conn.emplace(std::move(conn));
    sink_got->hello = std::move(hello);
    sink_ch->try_send(boost::system::error_code{});
  });
  run_coro(rt, [&]() -> asio::awaitable<void> {
    struct Outcome { bool ok = false; std::string nickname; };
    asio::experimental::channel<void(boost::system::error_code, Outcome)> waiter_result(rt.executor(), 1);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      Outcome out;
      auto accepted = co_await listener->accept_peer(2000ms, 4501);
      if (accepted) {
        auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
        if (hello) out = Outcome{true, hello->nickname};
      }
      co_await waiter_result.async_send(boost::system::error_code{}, out, asio::use_awaitable);
    }, asio::detached);
    // 先来一条陌生连接(client_id=777, 想下载我们分享的文件) -> 应进 sink 而不是劫走 waiter。
    auto stranger_connected = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(rt.executor(), 1);
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "stranger", 777, stranger_connected), asio::detached);
    co_await stranger_connected->async_receive(asio::use_awaitable);
    co_await sink_ch->async_receive(asio::use_awaitable);
    EXPECT_EQ(sink_got->hello.nickname, "stranger");
    EXPECT_EQ(sink_got->hello.client_id, 777u);
    EXPECT_TRUE(sink_got->conn.has_value());
    // 再来回调回连(client_id=4501) -> 应进 waiter。
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "callback-source", 4501, nullptr), asio::detached);
    auto [wec, wout] = co_await waiter_result.async_receive(asio::as_tuple(asio::use_awaitable));
    (void)wec;
    EXPECT_TRUE(wout.ok);
    if (wout.ok) EXPECT_EQ(wout.nickname, "callback-source");
    co_return;
  });
}

// sink 收到的连接: 预读缓存里的 HELLO 完好, 消费方照常 recv 到它(UploadSession::handshake 的
// 等价最小验证 —— 不拉起完整 UploadSession, 直接断言首帧就是那条 HELLO)。
TEST(InboundListener, SinkConnectionRetainsHelloInPrereadBuffer) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  struct SinkGot { std::optional<C2CConnection> conn; };
  auto sink_got = std::make_shared<SinkGot>();
  auto sink_ch = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(rt.executor(), 1);
  listener->set_upload_sink([sink_got, sink_ch](C2CConnection&& conn, HelloInfo){
    sink_got->conn.emplace(std::move(conn));
    sink_ch->try_send(boost::system::error_code{});
  });
  run_coro(rt, [&]() -> asio::awaitable<void> {
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "uploader-peer", 12345, nullptr), asio::detached);
    co_await sink_ch->async_receive(asio::use_awaitable);
    EXPECT_TRUE(sink_got->conn.has_value());
    if (!sink_got->conn) co_return;
    auto hello = co_await sink_got->conn->handshake_acceptor(listener_hello("server"), 500ms);
    EXPECT_TRUE(hello.has_value()) << (hello ? "" : hello.error().message());
    if (hello) {
      EXPECT_EQ(hello->nickname, "uploader-peer");
      EXPECT_EQ(hello->client_id, 12345u);
    }
    co_return;
  });
}

// 无 waiter 无 sink: 连接被分诊器关闭丢弃(客户端读到 EOF/RST), 不无限挂持。
TEST(InboundListener, TriageClosesUnclaimedConnection) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket client(rt.executor());
    co_await client.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), listener->local_port()),
        asio::use_awaitable);
    ed2k::net::Packet hello_packet;
    hello_packet.protocol = ed2k::net::proto::eDonkey;
    hello_packet.opcode = op::HELLO;
    hello_packet.payload = encode_hello_packet(listener_hello("nobody-wants-me", 999));
    auto frame = ed2k::net::encode_frame(hello_packet);
    co_await asio::async_write(client, asio::buffer(frame), asio::use_awaitable);
    std::byte trash{};
    auto [rec, rn] = co_await client.async_receive(
        asio::buffer(&trash, 1),
        asio::cancel_after(3000ms, asio::as_tuple(asio::use_awaitable)));
    (void)rn;
    EXPECT_TRUE(rec) << "无人认领的连接应被关闭, 客户端读应失败而不是拿到数据";
    EXPECT_NE(rec, asio::error::operation_aborted) << "3s 内应观察到对端关闭, 而不是本地超时";
    co_return;
  });
}

// P0-5 的路由契约: **expected_ip waiter 必须优先于 upload_sink_**(route 的第 2 步先于第 3 步)。
//
// 为什么这条顺序值得单独锁死: eMule/aMule 对排队中的下载方约 40s 就断 TCP, 轮到我们时它以
// **回连**方式连过来并发 OP_ACCEPTUPLOADREQ。下载侧的 worker 正是靠在退避期间登记一个
// expected_ip = 该源 IP 的 waiter 来接住这条回连(见 download.cpp await_upload_slot_callback)。
// 若哪天有人把 sink 挪到 IP 匹配之前"图省事", 分享一开启, 所有回连都会被上传 sink 吞掉、
// ACCEPTUPLOADREQ 无人消费, 对端等不到 REQUESTPARTS 就收回槽并把我们移出队列 —— 排几小时的队
// 系统性作废, 而表象只是"能下但像卡死", 没有任何单测会红。
//
// 用例形状: sink 已注册(模拟分享开着) + 一个 expected_ip=127.0.0.1 的 waiter。第一条来自该 IP
// 的入站必须进 waiter; waiter 被消费之后, 第二条同 IP 的入站才落到 sink(证明本用例不是靠
// "sink 根本没生效"侥幸通过)。两条 HELLO 的 client_id 都取 0, 迫使路由必须走 IP 分支。
TEST(InboundListener, IpWaiterOutranksUploadSink) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  struct SinkGot { std::optional<C2CConnection> conn; HelloInfo hello; };
  auto sink_got = std::make_shared<SinkGot>();
  auto sink_ch = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(rt.executor(), 1);
  listener->set_upload_sink([sink_got, sink_ch](C2CConnection&& conn, HelloInfo hello){
    sink_got->conn.emplace(std::move(conn));
    sink_got->hello = std::move(hello);
    sink_ch->try_send(boost::system::error_code{});
  });
  run_coro(rt, [&]() -> asio::awaitable<void> {
    struct Outcome { bool ok = false; std::string nickname; };
    asio::experimental::channel<void(boost::system::error_code, Outcome)> waiter_result(rt.executor(), 1);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      Outcome out;
      auto accepted = co_await listener->accept_peer(2000ms, std::nullopt,
                                                     *IPv4::from_dotted("127.0.0.1"));
      if (accepted) {
        auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
        if (hello) out = Outcome{true, hello->nickname};
      }
      co_await waiter_result.async_send(boost::system::error_code{}, out, asio::use_awaitable);
    }, asio::detached);

    // 第一条: 必须被 IP waiter 接走, 即便 sink 已经注册。
    auto first_connected = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(rt.executor(), 1);
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "slot-callback", 0, first_connected),
                   asio::detached);
    co_await first_connected->async_receive(asio::use_awaitable);
    auto [wec, wout] = co_await waiter_result.async_receive(asio::as_tuple(asio::use_awaitable));
    (void)wec;
    EXPECT_TRUE(wout.ok) << "来自 expected_ip 的入站必须投给 waiter, 而不是被 upload sink 吞掉";
    if (wout.ok) EXPECT_EQ(wout.nickname, "slot-callback");
    EXPECT_FALSE(sink_got->conn.has_value())
        << "route() 第 2 步(expected_ip)必须先于第 3 步(upload sink)";

    // 第二条: waiter 已被消费, 同一 IP 的入站这才应当落到 sink —— 证明 sink 确实是活的。
    asio::co_spawn(rt.context(), dial_in(rt, listener->local_port(), "sharer", 0, nullptr), asio::detached);
    co_await sink_ch->async_receive(asio::use_awaitable);
    EXPECT_TRUE(sink_got->conn.has_value());
    EXPECT_EQ(sink_got->hello.nickname, "sharer");
    co_return;
  });
}

// D1 既有能力保留: 调用方已知回连来源 IP 时按 expected_ip 精确路由(HELLO client_id=0 时的
// 次选信号)。两条连接从不同 loopback 别名地址拨入, 以相反顺序注册/到达, 各自配对正确。
TEST(InboundListener, RoutesConcurrentLowIdCallbacksByExpectedIp) {
  ed2k::net::IoRuntime rt;
  auto listener = InboundListener::create(rt.executor(), 0);
  const auto alice_ip = *IPv4::from_dotted("127.0.0.21");
  const auto bob_ip = *IPv4::from_dotted("127.0.0.22");

  // 本测试依赖按"源 IP"路由,需要 127.0.0.0/8 的多个 loopback 地址:Linux 整段默认可用,
  // macOS 默认只配置 127.0.0.1(bind 其余地址 EADDRNOTAVAIL),未配置别名时跳过而非挂死。
  {
    asio::io_context probe_ctx;
    tcp::socket probe(probe_ctx);
    boost::system::error_code pec;
    probe.open(tcp::v4(), pec);
    if (!pec) probe.bind(tcp::endpoint(asio::ip::make_address_v4(alice_ip.host()), 0), pec);
    if (pec) GTEST_SKIP() << "loopback alias 127.0.0.21 unavailable: " << pec.message();
  }

  struct Outcome { bool ok = false; std::string nickname; };
  using ResultCh = asio::experimental::channel<void(boost::system::error_code, Outcome)>;
  using ConnectedCh = asio::experimental::channel<void(boost::system::error_code)>;

  run_coro(rt, [&]() -> asio::awaitable<void> {
    // 与 dial_in 同构, 但把源端本地地址显式 bind 到 from_ip(模拟"从该 IP 回拨"); HELLO 的
    // client_id 恒为 0 —— 迫使路由走 expected_ip 分支而不是 client_id 分支。
    auto dial_back = [&](IPv4 from_ip, std::string nickname,
                         std::shared_ptr<ConnectedCh> connected) -> asio::awaitable<void> {
      tcp::socket client(rt.executor());
      client.open(tcp::v4());
      // bind 失败必须走 channel 通知:异常会被 detached 吞掉,主协程将永远等不到信号而挂死
      boost::system::error_code bec;
      client.bind(tcp::endpoint(asio::ip::make_address_v4(from_ip.host()), 0), bec);
      if (bec) { connected->try_send(bec); co_return; }
      auto [cec] = co_await client.async_connect(
          tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), listener->local_port()),
          asio::as_tuple(asio::use_awaitable));
      if (cec) { connected->try_send(cec); co_return; }
      ed2k::net::Packet hello_packet;
      hello_packet.protocol = ed2k::net::proto::eDonkey;
      hello_packet.opcode = op::HELLO;
      hello_packet.payload = encode_hello_packet(listener_hello(nickname));
      auto frame = ed2k::net::encode_frame(hello_packet);
      co_await asio::async_write(client, asio::buffer(frame), asio::use_awaitable);
      connected->try_send(boost::system::error_code{});
      std::byte trash{};
      co_await client.async_receive(asio::buffer(&trash, 1), asio::as_tuple(asio::use_awaitable));
      co_return;
    };
    auto wait_and_identify = [&](IPv4 expected) -> asio::awaitable<Outcome> {
      auto accepted = co_await listener->accept_peer(2000ms, std::nullopt, expected);
      if (!accepted) co_return Outcome{};
      auto hello = co_await accepted->handshake_acceptor(listener_hello("server"), 500ms);
      if (!hello) co_return Outcome{};
      co_return Outcome{true, hello->nickname};
    };

    // 阶段一: 两个 worker 先开始等待——注册顺序 alice 先、bob 后。
    ResultCh alice_result(rt.executor(), 1), bob_result(rt.executor(), 1);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      auto r = co_await wait_and_identify(alice_ip);
      co_await alice_result.async_send(boost::system::error_code{}, r, asio::use_awaitable);
    }, asio::detached);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      auto r = co_await wait_and_identify(bob_ip);
      co_await bob_result.async_send(boost::system::error_code{}, r, asio::use_awaitable);
    }, asio::detached);

    // 阶段二: 两条连接以与注册相反的顺序到达(bob 先, alice 后)。
    auto bob_connected = std::make_shared<ConnectedCh>(rt.executor(), 1);
    auto alice_connected = std::make_shared<ConnectedCh>(rt.executor(), 1);
    asio::co_spawn(rt.context(), dial_back(bob_ip, "bob", bob_connected), asio::detached);
    co_await bob_connected->async_receive(asio::use_awaitable);
    asio::co_spawn(rt.context(), dial_back(alice_ip, "alice", alice_connected), asio::detached);
    co_await alice_connected->async_receive(asio::use_awaitable);

    auto [aec, aout] = co_await alice_result.async_receive(asio::as_tuple(asio::use_awaitable));
    auto [bec, bout] = co_await bob_result.async_receive(asio::as_tuple(asio::use_awaitable));
    (void)aec; (void)bec;

    // 注意: 协程体内不能用 ASSERT_*(宏内含裸 return, 与 co_await 函数的协程约束冲突,
    // 见本文件其它测试的既有写法), 改用 EXPECT_* + 手动 guard。
    EXPECT_TRUE(aout.ok);
    EXPECT_TRUE(bout.ok);
    if (!aout.ok || !bout.ok) co_return;
    EXPECT_EQ(aout.nickname, "alice") << "alice-worker(expected_ip=127.0.0.21) 拿到了错误的对端";
    EXPECT_EQ(bout.nickname, "bob") << "bob-worker(expected_ip=127.0.0.22) 拿到了错误的对端";
    co_return;
  });
}
