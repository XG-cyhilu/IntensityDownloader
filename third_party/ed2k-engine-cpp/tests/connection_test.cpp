#include <gtest/gtest.h>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <vector>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
#include "ed2k/net/connection.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/util/error.hpp"
#include "mock_peer.hpp"
using namespace ed2k; using namespace ed2k::net;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

// 把测试协程跑到完成；完成即 stop() 让 peer 的挂起操作收场；异常上抛为测试失败。
// 注意：协程体内只能用 EXPECT_*，不能用 ASSERT_*（其 return; 在协程里非法）。
template <class F> static void run_coro(IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(),
    [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart();
  EXPECT_TRUE(done);
}

TEST(Connection, ConnectSendRecvRoundTrip){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    std::array<std::byte,5> hdr;
    auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
    if(e1) co_return;
    auto h = parse_header(hdr); if(!h) co_return;
    std::vector<std::byte> body(h->size);
    auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
    if(e2) co_return;
    Packet reply; reply.protocol=proto::eMule; reply.opcode=0x42; reply.payload={std::byte{9},std::byte{9}};
    auto out = encode_frame(reply);
    co_await asio::async_write(s, asio::buffer(out), asio::as_tuple(asio::use_awaitable));
    co_return;
  });
  std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto ip = *IPv4::from_dotted("127.0.0.1");
    auto cr = co_await c.connect(ip, port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    Packet req; req.protocol=proto::eMule; req.opcode=0x01; req.payload={std::byte{1}};
    auto sr = co_await c.send(req);
    EXPECT_TRUE(sr.has_value()); if(!sr) co_return;
    auto rr = co_await c.recv(std::chrono::seconds(2));
    EXPECT_TRUE(rr.has_value()); if(!rr) co_return;
    EXPECT_EQ(rr->protocol, proto::eMule);
    EXPECT_EQ(rr->opcode, 0x42);
    EXPECT_EQ(rr->payload.size(), 2u);
    c.close();
    co_return;
  });
}

TEST(Connection, RecvTimesOut){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    std::array<std::byte,5> hdr;                 // 等客户端发数据，但客户端不发 → 直到 close 才 eof
    auto [e,n] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
    (void)e; (void)n; co_return;
  });
  std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto rr = co_await c.recv(std::chrono::milliseconds(100));
    EXPECT_FALSE(rr.has_value());
    if(!rr) EXPECT_EQ(rr.error(), make_error_code(errc::timed_out));
    c.close();
    co_return;
  });
}

TEST(Connection, RecvOnPeerCloseFails){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    boost::system::error_code ig; s.close(ig); co_return;          // 立刻关闭
  });
  std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto rr = co_await c.recv(std::chrono::seconds(2));
    EXPECT_FALSE(rr.has_value());
    if(!rr) EXPECT_EQ(rr.error(), make_error_code(errc::connection_closed));
    c.close();
    co_return;
  });
}

TEST(Connection, ConnectToDeadPortFails){
  IoRuntime rt;
  std::uint16_t dead;
  { tcp::acceptor a(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    dead = a.local_endpoint().port(); boost::system::error_code ig; a.close(ig); }
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), dead, std::chrono::milliseconds(500));
    EXPECT_FALSE(cr.has_value());        // 无论 OS 是 RST 拒绝还是丢包超时，都不应成功
    if(!cr) EXPECT_TRUE(cr.error()==make_error_code(errc::connect_failed) ||
                        cr.error()==make_error_code(errc::timed_out));
    co_return;
  });
}

TEST(Connection, OversizeHeaderRejected){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    std::array<std::byte,5> hdr{ std::byte{0xE3}, std::byte{0xFF},std::byte{0xFF},std::byte{0xFF},std::byte{0xFF} };
    auto [e1,n1] = co_await asio::async_write(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
    if(e1) co_return;
    std::array<std::byte,1> tmp;                                   // 保持连接直到客户端关闭
    auto [e2,n2] = co_await asio::async_read(s, asio::buffer(tmp), asio::as_tuple(asio::use_awaitable));
    (void)e2; (void)n2; co_return;
  });
  std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto rr = co_await c.recv(std::chrono::seconds(2));
    EXPECT_FALSE(rr.has_value());
    if(!rr) EXPECT_EQ(rr.error(), make_error_code(errc::packet_too_large));
    c.close();
    co_return;
  });
}

TEST(Connection, TruncatedBodyOnCloseFails){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    Packet p; p.protocol=proto::eMule; p.opcode=0x01; p.payload.resize(64, std::byte{0});
    auto full = encode_frame(p);
    auto [e,n] = co_await asio::async_write(s, asio::buffer(full.data(), 8),  // 只发 8 字节（头全+部分体）
                                            asio::as_tuple(asio::use_awaitable));
    if(e) co_return;
    boost::system::error_code ig; s.close(ig);                    // 中途关闭
    co_return;
  });
  std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto rr = co_await c.recv(std::chrono::seconds(2));
    EXPECT_FALSE(rr.has_value());                                 // 体读到一半 eof → connection_closed
    if(!rr) EXPECT_EQ(rr.error(), make_error_code(errc::connection_closed));
    c.close();
    co_return;
  });
}

// 回归(Linux 永久挂起): 对端关闭之后连发多帧, 每一次 send 都必须**当场**返回失败, 绝不能挂住。
//
// 修复前的现场(strace, Ubuntu 24.04 / GCC 13 / Boost.Asio epoll reactor):
//   sendto(fd, ..., MSG_NOSIGNAL) = -1 EPIPE      <- 第一次写, 立刻失败
//   (此后同一 fd 上再没有任何 sendto 系统调用)     <- 第二次写永远不会完成
// 成因是 asio 的 epoll reactor 走边沿触发: 第一次 send 因为 bytes_transferred(0) 小于请求长度
// 被判为 done_and_exhausted, 该描述符的 try_speculative_[write_op] 就被关掉; 于是下一个
// async_write 不再先试一次 sendto, 而是直接排队等一个 EPOLLOUT 边沿 —— 对端已 RST, 内核不会
// 再产生新边沿, 这个写操作就永久挂起。而 Connection::send 此前既没有截止时间也不可取消。
// Windows(IOCP)每次 WSASend 都当场失败、macOS(kqueue)每次重新 EV_ADD 且 RST 会带 EV_EOF,
// 两个平台都看不到这个缺陷 —— 它把 Download.TransientDropThenReconnectCompletes 之类"对端中途
// 断开后重连"的用例在 Linux CI 上挂到 ctest 超时为止。
//
// 断言只看"是否及时返回", 不钉具体错误码: 第一发在不同平台上可能成功(数据进了发送缓冲区)也
// 可能 EPIPE, 但后续几发必须失败而不是挂起。一个 3 秒看门狗把"挂起"变成可判定的失败, 而不是
// 让用例一直挂到 ctest 超时。
TEST(Connection, SendsAfterPeerCloseFailPromptlyInsteadOfHanging){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    // 收下第一帧再关闭: 让对端的关闭发生在我方已经写过数据之后(Linux 下这会回 RST,
    // 正是复现所需的状态), 而不是一个干净的半关闭。
    std::array<std::byte,5> hdr;
    auto [e,n] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
    (void)e; (void)n;
    boost::system::error_code ig; s.close(ig);
    co_return;
  });
  const std::uint16_t port = peer.port();
  bool finished = false;
  // 看门狗: 缺陷复现时 send 永不返回, run_coro 里的 rt.run() 也就永远不回来 —— 没有它,
  // 这条用例在 Linux 上会一直挂到 ctest 超时, 而不是给出一个可读的失败。
  asio::steady_timer watchdog(rt.executor());
  watchdog.expires_after(std::chrono::seconds(3));
  watchdog.async_wait([&](const boost::system::error_code& ec){ if(!ec) rt.stop(); });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    Packet p; p.protocol=proto::eMule; p.opcode=0x01; p.payload={std::byte{1}};
    // 第一发把对端唤醒并促使它关闭; 之后连发若干次。
    (void)co_await c.send(p);
    // 对端关闭需要一个来回, 给它一小段时间, 期间不阻塞 io_context。
    asio::steady_timer settle(rt.executor());
    settle.expires_after(std::chrono::milliseconds(200));
    co_await settle.async_wait(asio::use_awaitable);
    bool any_failed = false;
    for(int i = 0; i < 3; ++i){
      auto sr = co_await c.send(p);
      if(!sr) any_failed = true;
    }
    EXPECT_TRUE(any_failed) << "对端已关闭, 连发三帧必须至少失败一次";
    finished = true;
    c.close();
    co_return;
  });
  watchdog.cancel();
  EXPECT_TRUE(finished) << "send 在对端关闭后挂住了 —— 参见本用例注释里的 epoll 边沿触发成因";
}

// 回归(跨流残字节): 同一个 Connection 对象重连之后, 绝不能拿上一条流的半帧去拼新流的第一帧。
//
// PartialFrame 的清理原本只挂在 Connection::close() 上, 而 close() 不是这条流的唯一出路:
//   ① send() 写失败时直接 socket.close() 自救(见那里的 epoll 边沿注释), 不走 Connection::close();
//   ② recv() 拿到 connection_closed 时干脆什么都不关。
// 于是残字节能活过一整条流的死亡。本用例把两条旁路串起来复现: 先让 ② 留下三个字节, 再用 ①
// 把 socket 关掉(它是唯一能让本对象重新 connect 的路径 —— socket 不关, async_connect 直接
// EISCONN 失败), 然后连到第二个对端读第一帧。
//
// 修复前: 残留的 E3 FF FF 会吃掉新帧头的前三格, 新帧头只补进两字节, 拼出来的 size 高达 ~63MiB,
// recv 直接以 packet_too_large 失败 —— 也就是一条刚建好的连接当场报废。
TEST(Connection, ReconnectDropsStalePartialFrameFromPreviousStream){
  IoRuntime rt;
  ed2k::test::MockPeer first(rt.context());
  ed2k::test::MockPeer second(rt.context());

  // 第一条流: 只发半个帧头就关闭 -> 客户端 recv 收下 3 字节后撞 eof, 走 connection_closed 返回。
  first.serve([](tcp::socket s) -> asio::awaitable<void>{
    std::array<std::byte,3> half{ std::byte{0xE3}, std::byte{0xFF}, std::byte{0xFF} };
    auto [e,n] = co_await asio::async_write(s, asio::buffer(half), asio::as_tuple(asio::use_awaitable));
    (void)e; (void)n;
    boost::system::error_code ig; s.close(ig);
    co_return;
  });

  Packet fresh; fresh.protocol=proto::eMule; fresh.opcode=0x44;
  fresh.payload={std::byte{0xAA}, std::byte{0xBB}};
  const auto wire = encode_frame(fresh);
  second.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [e1,n1] = co_await asio::async_write(s, asio::buffer(wire), asio::as_tuple(asio::use_awaitable));
    if(e1) co_return;
    std::array<std::byte,1> tmp;                                   // 保持连接直到客户端关闭
    auto [e2,n2] = co_await asio::async_read(s, asio::buffer(tmp), asio::as_tuple(asio::use_awaitable));
    (void)e2; (void)n2; co_return;
  });

  const std::uint16_t port1 = first.port(), port2 = second.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    const auto ip = *IPv4::from_dotted("127.0.0.1");
    auto cr1 = co_await c.connect(ip, port1, std::chrono::seconds(2));
    EXPECT_TRUE(cr1.has_value()); if(!cr1) co_return;

    auto r1 = co_await c.recv(std::chrono::seconds(2));
    EXPECT_FALSE(r1.has_value());                                  // 半个帧头 + eof
    if(!r1) EXPECT_EQ(r1.error(), make_error_code(errc::connection_closed));

    // 旁路 ①: 对端已关闭, 连发直到某一发失败 —— 那一发会在 Connection::send 内部把 socket 关掉,
    // 而**不**清理 PartialFrame。对端是全关(不是半关), 所以我方的数据必然招来 RST。
    Packet ping; ping.protocol=proto::eMule; ping.opcode=0x01; ping.payload={std::byte{1}};
    for(int i = 0; i < 20 && c.is_open(); ++i){
      auto sr = co_await c.send(ping);
      if(sr){
        asio::steady_timer settle(rt.executor());
        settle.expires_after(std::chrono::milliseconds(20));       // 等 RST 回来, 期间不阻塞 io_context
        co_await settle.async_wait(asio::use_awaitable);
      }
    }
    EXPECT_FALSE(c.is_open()) << "对端已关闭却连发 20 次都没失败, 用例前提不成立";
    if(c.is_open()) co_return;

    auto cr2 = co_await c.connect(ip, port2, std::chrono::seconds(2));
    EXPECT_TRUE(cr2.has_value()); if(!cr2) co_return;
    auto r2 = co_await c.recv(std::chrono::seconds(2));
    EXPECT_TRUE(r2.has_value()) << "重连后的第一帧被上一条流的残字节污染了";
    if(r2){
      EXPECT_EQ(r2->protocol, proto::eMule);
      EXPECT_EQ(r2->opcode, 0x44);
      EXPECT_TRUE(r2->payload == fresh.payload);
    }
    c.close();
    co_return;
  });
}

// 回归(TCP 流永久错位): recv 超时不得吞掉已读进来的半帧, 下一次 recv 必须从断点续读。
//
// 修复前: header/body 各自是 recv 栈上的一个 async_read + cancel_after。超时时 asio 的确把
// "已经搬进缓冲区的 n 个字节"报回来了, 但缓冲区是局部变量, co_return 就没了 —— 而这 n 个字节
// 已经从内核 socket 缓冲区取走, 对端不会重发。于是下一次 recv 拿上一帧的残体当帧头, 解出垃圾
// size 再照它吞后面的字节, 这条流从此一路错到底, 双方都察觉不到。
//
// 本用例把断点故意放在两个最毒的位置各一次:
//   ① 5 字节帧头的中间(错位后连"下一帧从哪开始"都算不出来);
//   ② 包体中间(经典的 TCP 分段边界)。
// 每一片都由客户端"确认这一轮真的超时了"之后才放行(gate), 不靠 sleep 猜时序。最后一帧
// (第二个完整帧)是"连接仍然可用、没被永久错位"的判据 —— 修复前它必然读成垃圾或超时。
//
// 放行用 expires_after(0) 而不是 cancel(): cancel 只对**已经挂起**的 async_wait 有效, 若对端
// 此刻还没走到那一句就是个空操作, 对端随后会挂满一小时把用例吊死。expires_after 是把闸门
// 本身置为已过期, 先到后到都能放行。
TEST(Connection, RecvTimeoutResumesPartialFrame){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  asio::steady_timer gate1(rt.context()), gate2(rt.context());
  gate1.expires_after(std::chrono::hours(1));
  gate2.expires_after(std::chrono::hours(1));

  Packet f1; f1.protocol = proto::eMule; f1.opcode = 0x33;
  f1.payload.resize(40);
  for(std::size_t i = 0; i < f1.payload.size(); ++i)
    f1.payload[i] = static_cast<std::byte>(i + 1);
  Packet f2; f2.protocol = proto::eDonkey; f2.opcode = 0x44;
  f2.payload = {std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}};
  const auto w1 = encode_frame(f1);            // 5(帧头) + 1(opcode) + 40 = 46
  const auto w2 = encode_frame(f2);

  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [e1,n1] = co_await asio::async_write(s, asio::buffer(w1.data(), 3),   // 帧头只发 3/5
                                              asio::as_tuple(asio::use_awaitable));
    if(e1) co_return;
    co_await gate1.async_wait(asio::as_tuple(asio::use_awaitable));
    auto [e2,n2] = co_await asio::async_write(s, asio::buffer(w1.data() + 3, 20),  // 补齐帧头 + 部分体
                                              asio::as_tuple(asio::use_awaitable));
    if(e2) co_return;
    co_await gate2.async_wait(asio::as_tuple(asio::use_awaitable));
    std::vector<std::byte> rest(w1.begin() + 23, w1.end());   // 第一帧剩余 + 完整第二帧
    rest.insert(rest.end(), w2.begin(), w2.end());
    co_await asio::async_write(s, asio::buffer(rest), asio::as_tuple(asio::use_awaitable));
    co_return;
  });
  const std::uint16_t port = peer.port();
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), port, std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;

    auto r1 = co_await c.recv(std::chrono::milliseconds(150));   // 断点在帧头中间
    EXPECT_FALSE(r1.has_value());
    if(!r1) EXPECT_EQ(r1.error(), make_error_code(errc::timed_out));
    gate1.expires_after(std::chrono::milliseconds(0));

    auto r2 = co_await c.recv(std::chrono::milliseconds(150));   // 断点在包体中间
    EXPECT_FALSE(r2.has_value());
    if(!r2) EXPECT_EQ(r2.error(), make_error_code(errc::timed_out));
    gate2.expires_after(std::chrono::milliseconds(0));

    auto r3 = co_await c.recv(std::chrono::seconds(2));
    EXPECT_TRUE(r3.has_value()) << "两次超时之后第一帧应当被完整续读出来";
    if(r3){
      EXPECT_EQ(r3->protocol, proto::eMule);
      EXPECT_EQ(r3->opcode, 0x33);
      EXPECT_EQ(r3->payload.size(), f1.payload.size());
      EXPECT_TRUE(r3->payload == f1.payload) << "续读拼出的载荷与对端发出的不一致";
    }

    auto r4 = co_await c.recv(std::chrono::seconds(2));
    EXPECT_TRUE(r4.has_value()) << "超时之后连接仍须可用, 而不是永久错位";
    if(r4){
      EXPECT_EQ(r4->protocol, proto::eDonkey);
      EXPECT_EQ(r4->opcode, 0x44);
      EXPECT_TRUE(r4->payload == f2.payload);
    }
    c.close();
    co_return;
  });
}

// close() 取消挂起的 recv 时, 必须报 connection_closed 而不是 timed_out。
//
// 【为什么这条值得单独锁】asio 对"cancel_after 到点取消"与"close() 取消挂起操作"报的是**同一个**
// 错误码 operation_aborted。此前 recv 把它一律映射成 timed_out, 于是"连接没了"和"本轮没数据"
// 在调用方眼里长得一模一样 —— 而这两者的正确处置正好相反(前者必须退出, 后者应该重试)。
// 后果是 Session 的常驻空闲读者(按固定切片反复 recv 收服务器推送)在连接关闭后会继续重试, 而在
// 已关闭的 socket 上 async_read 立即返回、不挂起, 循环退化成零耗时忙等自旋: io_context 永远排不干,
// 测试进程不退出。该问题在 Windows/macOS 上不复现(那里关闭后的读落在别的错误码上), 只在 Linux CI
// 上以整个测试进程超时的形式暴露, 排查成本极高 —— 所以要有确定性的回归锁。
TEST(Connection, CloseWhileRecvPendingReportsConnectionClosedNotTimeout){
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    // 一个字节都不发, 只把连接挂着, 让客户端的 recv 真正处于挂起态。
    asio::steady_timer hold(co_await asio::this_coro::executor);
    hold.expires_after(std::chrono::seconds(5));
    auto [ig] = co_await hold.async_wait(asio::as_tuple(asio::use_awaitable));
    (void)ig; (void)s;
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    Connection c(co_await asio::this_coro::executor);
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(),
                                 std::chrono::seconds(2));
    EXPECT_TRUE(cr.has_value());
    if(!cr) co_return;
    // 在 recv 挂起期间从另一个协程 close(), 复现"关闭打断挂起读"这一真实时序。
    asio::co_spawn(co_await asio::this_coro::executor, [&]() -> asio::awaitable<void>{
      asio::steady_timer t(co_await asio::this_coro::executor);
      t.expires_after(std::chrono::milliseconds(100));
      co_await t.async_wait(asio::use_awaitable);
      c.close();
      co_return;
    }, asio::detached);
    // 超时预算远大于上面的 100ms, 所以真超时不可能发生: 唯一能唤醒它的就是 close()。
    auto r = co_await c.recv(std::chrono::seconds(3));
    EXPECT_FALSE(r.has_value());
    if(r) co_return;
    EXPECT_EQ(r.error(), make_error_code(errc::connection_closed))
        << "close() 打断挂起的 recv 必须报 connection_closed; 报 timed_out 会让按\"超时=重试\""
           "写的调用方在死 socket 上无限自旋";
    co_return;
  });
}
