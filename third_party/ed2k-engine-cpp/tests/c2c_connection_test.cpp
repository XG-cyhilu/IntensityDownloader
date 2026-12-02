#include <gtest/gtest.h>
#include "mock_server.hpp"   // keep_alive: 统一的 EOF 安全实现
#include <array>
#include <chrono>
#include <exception>
#include <initializer_list>
#include <memory>
#include <utility>
#include <variant>
#include <vector>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/steady_timer.hpp>
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/hash/aich_hasher.hpp"   // PART_SIZE (C2 放大攻击用例里对端声明的压缩长度)
#include "mock_peer.hpp"   // P2 ed2k::test::MockPeer
using namespace ed2k; using namespace ed2k::peer; using namespace ed2k::net;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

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

TEST(C2CConnection, IpFilterRejectsConnectBeforeTcpDial) {
  IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    auto filter = std::make_shared<ed2k::infra::IPFilter>();
    filter->add(ed2k::infra::IPRange{
        .start = *IPv4::from_dotted("127.0.0.1"),
        .end = *IPv4::from_dotted("127.0.0.1"),
        .level = 200,
        .name = "loopback",
    });
    C2CConnection c(rt.executor());
    c.set_ip_filter(filter, 127);

    auto r = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), 9, 50ms);
    EXPECT_FALSE(r.has_value());
    if (!r) {
      EXPECT_EQ(r.error(), make_error_code(errc::ip_filtered));
    }
    co_return;
  });
}

static PeerIdentity loopback_identity(std::uint16_t port, std::optional<UserHash> hash = std::nullopt) {
  return PeerIdentity{{0x0100007Fu, port}, std::move(hash)};
}
static UserHash obfuscation_test_hash() {
  return *UserHash::from_hex("00112233445566778899aabbccddeeff");
}

TEST(PeerIdentity, SourceExchangePreservesUserHash) {
  PeerSource source;
  source.client_id = 0x0100007Fu;
  source.port = 4662;
  source.user_hash = obfuscation_test_hash();
  auto identity = peer_identity(source);
  EXPECT_EQ(identity.endpoint.id, source.client_id);
  EXPECT_EQ(identity.endpoint.port, source.port);
  ASSERT_TRUE(identity.user_hash.has_value());
  EXPECT_EQ(*identity.user_hash, source.user_hash);
}

TEST(C2CConnection, RequiredObfuscationWithoutTargetHashFailsBeforeTcpDial) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  run_coro(rt, [&]() -> asio::awaitable<void> {
    C2CConnection c(rt.executor());
    auto r = co_await c.connect(loopback_identity(acceptor.local_endpoint().port()),
                                ObfuscationPolicy::required, 200ms);
    EXPECT_FALSE(r.has_value());
    auto [ec, socket] = co_await acceptor.async_accept(
        asio::cancel_after(50ms, asio::as_tuple(asio::use_awaitable)));
    EXPECT_EQ(ec, asio::error::operation_aborted);
    EXPECT_FALSE(socket.is_open());
    co_return;
  });
}

TEST(C2CConnection, PreferredHashlessSourceUsesObservablePlaintext) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  std::byte marker{};
  peer.serve([&](tcp::socket socket) -> asio::awaitable<void> {
    auto [ec, n] = co_await asio::async_read(socket, asio::buffer(&marker, 1),
                                             asio::as_tuple(asio::use_awaitable));
    (void)ec; (void)n;
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void> {
    C2CConnection c(rt.executor());
    auto connected = co_await c.connect(loopback_identity(peer.port()),
                                        ObfuscationPolicy::preferred, 500ms);
    EXPECT_TRUE(connected.has_value());
    EXPECT_FALSE(c.encrypted());
    if (!connected) co_return;
    HelloInfo mine;
    mine.nickname = "client";
    mine.version = 0x3c;
    mine.user_hash = obfuscation_test_hash();
    auto handshake = co_await c.handshake(mine, 100ms);
    EXPECT_FALSE(handshake.has_value());
    EXPECT_EQ(marker, std::byte{proto::eDonkey});
    co_return;
  });
}

TEST(C2CConnection, PreferredObfuscationReconnectsPlaintextAfterNegotiationFailure) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  std::size_t accepts = 0;
  std::byte first_marker{};
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    auto first = co_await acceptor.async_accept(asio::use_awaitable);
    ++accepts;
    auto [read_ec, n] = co_await asio::async_read(first, asio::buffer(&first_marker, 1),
                                                  asio::as_tuple(asio::use_awaitable));
    (void)read_ec; (void)n;
    first.close();
    auto second = co_await acceptor.async_accept(asio::use_awaitable);
    ++accepts;
    std::array<std::byte, 1> hold{};
    (void)co_await second.async_read_some(asio::buffer(hold), asio::as_tuple(asio::use_awaitable));
  }, asio::detached);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    C2CConnection c(rt.executor());
    auto r = co_await c.connect(loopback_identity(
        acceptor.local_endpoint().port(), obfuscation_test_hash()),
        ObfuscationPolicy::preferred, 500ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    EXPECT_EQ(accepts, 2u);
    EXPECT_NE(first_marker, std::byte{proto::eDonkey});
    EXPECT_NE(first_marker, std::byte{proto::eMule});
    EXPECT_NE(first_marker, std::byte{proto::zlib});
    EXPECT_FALSE(c.encrypted());
    c.close();
    co_return;
  });
}

TEST(C2CConnection, PreferredSilentEncryptedAttemptFallsBackPlainWithinBudget) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  std::size_t accepts = 0;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    auto encrypted = co_await acceptor.async_accept(asio::use_awaitable);
    ++accepts;
    std::array<std::byte, 1> marker{};
    (void)co_await asio::async_read(encrypted, asio::buffer(marker), asio::as_tuple(asio::use_awaitable));
    auto plain = co_await acceptor.async_accept(asio::use_awaitable);
    ++accepts;
    std::array<std::byte, 1> hold{};
    (void)co_await plain.async_read_some(asio::buffer(hold), asio::as_tuple(asio::use_awaitable));
  }, asio::detached);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    const auto start = std::chrono::steady_clock::now();
    C2CConnection c(rt.executor());
    // 预算 600ms: 本机实测全程 ~227ms(静默期 150ms + 回退), 300ms 预算在 CI 虚拟 runner
    // 的调度抖动下会越界(arm64 macos runner 实际翻车过), 放宽到 4 倍裕量仍能证明
    // "预算内快速回退"而非挂到任意长。
    auto r = co_await c.connect(loopback_identity(
        acceptor.local_endpoint().port(), obfuscation_test_hash()),
        ObfuscationPolicy::preferred, 600ms);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    EXPECT_EQ(accepts, 2u);
    EXPECT_FALSE(c.encrypted());
    EXPECT_LT(elapsed, 600ms);
    c.close();
    co_return;
  });
}

TEST(C2CConnection, RequiredObfuscationNeverDowngrades) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  std::size_t accepts = 0;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    auto first = co_await acceptor.async_accept(asio::use_awaitable);
    ++accepts;
    std::array<std::byte, 1> marker{};
    (void)co_await asio::async_read(first, asio::buffer(marker), asio::as_tuple(asio::use_awaitable));
    first.close();
    auto [ec, second] = co_await acceptor.async_accept(
        asio::cancel_after(100ms, asio::as_tuple(asio::use_awaitable)));
    if (!ec) ++accepts;
  }, asio::detached);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    C2CConnection c(rt.executor());
    auto r = co_await c.connect(loopback_identity(
        acceptor.local_endpoint().port(), obfuscation_test_hash()),
        ObfuscationPolicy::required, 500ms);
    EXPECT_FALSE(r.has_value());
    EXPECT_EQ(accepts, 1u);
    EXPECT_FALSE(c.encrypted());
    co_return;
  });
}

TEST(C2CConnection, PreferredNegotiationStaysWithinSingleTimeoutBudget) {
  IoRuntime rt;
  tcp::acceptor acceptor(rt.executor(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    auto socket = co_await acceptor.async_accept(asio::use_awaitable);
    std::array<std::byte, 1> marker{};
    (void)co_await asio::async_read(socket, asio::buffer(marker), asio::as_tuple(asio::use_awaitable));
    asio::steady_timer hold(rt.executor(), 1s);
    (void)co_await hold.async_wait(asio::as_tuple(asio::use_awaitable));
  }, asio::detached);
  run_coro(rt, [&]() -> asio::awaitable<void> {
    const auto start = std::chrono::steady_clock::now();
    C2CConnection c(rt.executor());
    auto r = co_await c.connect(loopback_identity(
        acceptor.local_endpoint().port(), obfuscation_test_hash()),
        ObfuscationPolicy::preferred, 80ms);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    if (r) EXPECT_FALSE(c.encrypted());
    EXPECT_LT(elapsed, 160ms);
    co_return;
  });
}
static std::vector<std::byte> bytes(std::initializer_list<int> xs){
  std::vector<std::byte> v; for(int x:xs) v.push_back(std::byte(x)); return v;
}
static asio::awaitable<void> send_pkt(tcp::socket& s, std::uint8_t opcode, std::span<const std::byte> payload, std::uint8_t proto_val = proto::eDonkey){
  Packet p; p.protocol=proto_val; p.opcode=opcode; p.payload.assign(payload.begin(), payload.end());
  auto frame = encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame), asio::as_tuple(asio::use_awaitable));
  (void)e;(void)n; co_return;
}
static asio::awaitable<std::vector<std::byte>> read_frame(tcp::socket& s){
  std::array<std::byte,5> hdr;
  auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)n1; if(e1) co_return std::vector<std::byte>{};
  auto h = parse_header(hdr); if(!h) co_return std::vector<std::byte>{};
  std::vector<std::byte> body(h->size);
  auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)n2; if(e2) co_return std::vector<std::byte>{};
  co_return body;
}
using ed2k::test::keep_alive;   // 统一实现(EOF 安全), 见 tests/mock_server.hpp
static HelloInfo peer_hello(){ HelloInfo h; h.nickname="peer"; h.version=0x3C; h.user_hash=*UserHash::from_hex("00112233445566778899aabbccddeeff"); return h; }
static int hexval(char c){ return c<='9'? c-'0' : (c|0x20)-'a'+10; }
static std::array<std::byte,20> sha1_from_hex(std::string_view h){
  std::array<std::byte,20> out{};
  for(std::size_t b=0;b<20 && 2*b+1<h.size();++b) out[b]=std::byte(hexval(h[2*b])*16+hexval(h[2*b+1]));
  return out;
}
static AICHHash aich_from_hex(std::string_view h){ return AICHHash::from_bytes(sha1_from_hex(h)); }
// 读一帧并返回 [proto(1)][body=opcode+payload]; 供 AICH 测试断言协议层字节(OP_EMULEPROT 0xC5)。
static asio::awaitable<std::pair<std::uint8_t,std::vector<std::byte>>> read_frame_proto(tcp::socket& s){
  using R = std::pair<std::uint8_t,std::vector<std::byte>>;
  std::array<std::byte,5> hdr;
  auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)n1; if(e1) co_return R{0, {}};
  std::uint8_t proto_byte = std::to_integer<std::uint8_t>(hdr[0]);
  auto h = parse_header(hdr); if(!h) co_return R{0, {}};
  std::vector<std::byte> body(h->size);
  auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)n2; if(e2) co_return R{0, {}};
  co_return R{proto_byte, std::move(body)};
}

TEST(C2CConnection, HandshakeRoundTrip){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // 收 HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.handshake(peer_hello(), 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->nickname, "peer");
    c.close(); co_return;
  });
}
TEST(C2CConnection, HandshakeWithMuleInfoUsesEmuleProtocolForOpcodeCollision){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  std::uint8_t captured_proto = 0;
  std::uint8_t captured_opcode = 0;
  std::optional<MuleInfo> captured_info;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // HELLO under OP_EDONKEYPROT
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));

    auto [proto_byte, body] = co_await read_frame_proto(s);
    captured_proto = proto_byte;
    if(!body.empty()){
      captured_opcode = std::to_integer<std::uint8_t>(body[0]);
      auto decoded = decode_mule_info(std::span<const std::byte>(body).subspan(1));
      EXPECT_TRUE(decoded.has_value());
      if(decoded) captured_info = *decoded;
    }

    MuleInfo answer;
    answer.version = 0x3C;
    answer.udp_port = 4672;
    answer.features = 0x03;
    answer.mod_version = "remote";
    co_await send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(answer), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine;
    mine.version = 0x3C;
    mine.udp_port = 4672;
    mine.mod_version = "local";
    auto r = co_await c.handshake_with_mule_info(peer_hello(), mine, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hello.nickname, "peer");
    EXPECT_EQ(r->mule_info.mod_version, "remote");
    c.close(); co_return;
  });
  EXPECT_EQ(captured_proto, proto::eMule);
  EXPECT_EQ(captured_opcode, op::EMULEINFO);
  ASSERT_TRUE(captured_info.has_value());
  EXPECT_EQ(captured_info->mod_version, "local");
}
// Task 2 graceful degrade (active/dial 侧): 纯 eDonkey 对端回 HELLOANSWER 后不发
// EMULEINFOANSWER (不认识该扩展)。exchange_mule_info 超时不应使已成功的 HELLO 握手失败——
// 只是 mule_info 退化为默认值; 对端连 HELLO 里都没通告 UDP 端口(peer_hello().udp_port==0)时,
// 下载侧据此退化为纯 TCP 被动等 (Task 5)。
TEST(C2CConnection, HandshakeWithMuleInfoDegradesToZeroPortWhenPeerLacksEmuleExtension){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // 收 HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    co_await keep_alive(s); co_return;                  // 刻意不回 EMULEINFOANSWER
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto r = co_await c.handshake_with_mule_info(peer_hello(), mine, 150ms);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hello.nickname, "peer");
    EXPECT_EQ(r->mule_info.udp_port, 0u);
    c.close(); co_return;
  });
}
// W2-2 (出站/dial 侧): 对端在 HELLOANSWER 的 CT_EMULE_UDPPORTS 里已经通告了 reask 端口, 但不
// 应答早已废弃的 EMULEINFO(现代 eMule 系客户端收到带全套 tag 的 HELLO 后本就不再发它)。同一个
// 端口有两个通告口, 少了一个不等于对端没有 —— 必须回退到 HELLO 的值, 否则我方把它记成
// udp_port=0: 排队保活退化成纯 TCP 被动等待, 对端约 40s 断开空闲连接之后一个 REASKFILEPING
// 都发不出去, 队列名次自生自灭。acceptor 那半边由 mule_info_from_hello 承担同一件事。
TEST(C2CConnection, HandshakeWithMuleInfoFallsBackToHelloAdvertisedUdpPort){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // 收 HELLO
    HelloInfo h = peer_hello(); h.udp_port = 4661;      // HELLOANSWER 里就带着 reask 端口
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(h));
    co_await keep_alive(s); co_return;                  // 刻意不回 EMULEINFOANSWER
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto r = co_await c.handshake_with_mule_info(peer_hello(), mine, 150ms);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hello.udp_port, 4661u);
    EXPECT_EQ(r->mule_info.udp_port, 4661u)
        << "EMULEINFO 交换失败不代表对端没有 UDP 端口 —— HELLO 的 CT_EMULE_UDPPORTS 已经给了";
    c.close(); co_return;
  });
}
// Task 2 graceful degrade (acceptor 侧, 对称于上例): 对端(如 LowID 回调源)主动发 HELLO 后
// 不发 EMULEINFO (纯 eDonkey)。结果不变 —— mule_info 退化为默认值(udp_port=0), 已成功的 HELLO
// 握手不受影响。C1 之后成因变了: 不是"等 EMULEINFO 等超时才降级", 而是压根不等(见下一个用例)。
TEST(C2CConnection, HandshakeAcceptorWithMuleInfoDegradesToZeroPortWhenPeerLacksEmuleExtension){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    co_await send_pkt(s, op::HELLO, encode_hello_packet(peer_hello()));   // 主动发 HELLO(含前导0x10)
    (void)co_await read_frame(s);                                        // 收 HELLOANSWER
    co_await keep_alive(s); co_return;                                   // 刻意不发 EMULEINFO
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto r = co_await c.handshake_acceptor_with_mule_info(peer_hello(), mine, 150ms);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hello.nickname, "peer");
    EXPECT_EQ(r->mule_info.udp_port, 0u);
    c.close(); co_return;
  });
}
// P0 排队等待重构架构决策#2(Task 2 carry-forward): mule 扩展信息交换子步必须用独立短超时
// kMuleHandshakeTimeout, 不占用调用方传入的更大 per-op 预算——纯 eDonkey 对端(收到 EMULEINFO
// 但从不应答)应在约 kMuleHandshakeTimeout 内降级, 而不是拖到调用方允许的完整超时才降级。这里
// 故意传一个远大于 kMuleHandshakeTimeout 的 timeout(20s), 用耗时上界证明确实是子步自己的短超时
// 在生效, 而不是恰好复用了调用方传入的值。
TEST(C2CConnection, HandshakeWithMuleInfoCapsMuleSubStepIndependentlyOfLargerCallerTimeout){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                        // EMULEINFO — 收到但刻意不应答
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    const auto started = std::chrono::steady_clock::now();
    auto r = co_await c.handshake_with_mule_info(peer_hello(), mine, 20s);   // 调用方允许 20s
    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->mule_info.udp_port, 0u);
    // 应在 kMuleHandshakeTimeout 附近降级, 远小于调用方传入的 20s——留充裕余量避免对精确调度延迟
    // 做脆弱的紧公差断言, 但足以证明确实被子步自己的短超时截断, 而非等满调用方的 20s。
    EXPECT_LT(elapsed, 10s);
    c.close(); co_return;
  });
}
// === C1 (P1): acceptor 握手不得为 EMULEINFO 阻塞 ===
// 本用例的前身是 HandshakeAcceptorWithMuleInfoCapsMuleSubStepIndependentlyOfLargerCallerTimeout,
// 它断言的是"acceptor 侧 mule 子步在 kMuleHandshakeTimeout(5s)附近降级, 而不是等满调用方的 20s"
// —— 那条期望本身就是错的: 现代 eMule 系客户端在收到带全套 eMule tag 的 HELLOANSWER 后**根本
// 不会发** EMULEINFO(它据此把我们标成 IP_EMULEPROTPACK), 所以那 5s 是每一次 LowID 回调握手都要
// 白付的固定成本, "把它封到 5s"只是把一个不该存在的等待封小一点。正确形状: 收到 HELLO 立即答
// HELLOANSWER 并继续走文件请求, 从不为 EMULEINFO 停下。
// 因此期望改为: 握手**立即**返回(远小于 kMuleHandshakeTimeout), mule_info 由 HELLO 的 tag 推出。
TEST(C2CConnection, HandshakeAcceptorDoesNotBlockWaitingForEmuleInfo){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    co_await send_pkt(s, op::HELLO, encode_hello_packet(peer_hello()));   // 主动发 HELLO(含前导0x10)
    (void)co_await read_frame(s);                                        // 收 HELLOANSWER
    co_await keep_alive(s); co_return;                                   // 刻意不发 EMULEINFO
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    const auto started = std::chrono::steady_clock::now();
    auto r = co_await c.handshake_acceptor_with_mule_info(peer_hello(), mine, 20s);   // 调用方允许 20s
    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hello.nickname, "peer");
    EXPECT_EQ(r->mule_info.udp_port, 0u);                 // peer_hello() 不通告 UDP 端口
    // 上界取 kMuleHandshakeTimeout 的一半: 只要还存在那个 5s 等待窗口就必然越界, 同时对 CI 虚拟
    // runner 的调度抖动留足余量(实测该握手是两次 loopback 往返, 亚毫秒级)。
    EXPECT_LT(elapsed, kMuleHandshakeTimeout / 2);
    c.close(); co_return;
  });
}
// C1: 对端能力改由 HELLO 的 tag 推出, 不能因为不等 EMULEINFO 就把信息丢了。aMule
// SendHelloTypePacket 无条件在 HELLO 里写 CT_EMULE_UDPPORTS, 那才是 UDP reask 端口的第一手来源
// (download.cpp 唯一实际消费的 mule_info 字段就是它)。
TEST(C2CConnection, HandshakeAcceptorTakesPeerUdpPortFromHelloTag){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    HelloInfo ph = peer_hello(); ph.udp_port = 4672;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(ph));
    (void)co_await read_frame(s);                                        // 收 HELLOANSWER
    co_await keep_alive(s); co_return;                                   // 同样不发 EMULEINFO
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto r = co_await c.handshake_acceptor_with_mule_info(peer_hello(), mine, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->mule_info.udp_port, 4672u);
    c.close(); co_return;
  });
}
// C1 的另一半, 也是这个缺陷真正致命的地方: aMule 给 LowID 源发槽的正常路径是握手后立刻推
// OP_ACCEPTUPLOADREQ。旧实现此刻正停在 pump_until(EMULEINFO) 里, 而 pump_until 对非目标 opcode
// 一律 continue 丢弃 —— 授槽信号被**静默吞掉**, 调用方随后 wait_upload_outcome 只能等到超时,
// 一个已经把槽给了我们的源就这么被判死。
TEST(C2CConnection, HandshakeAcceptorDoesNotSwallowAcceptUploadReqSentRightAfterHelloAnswer){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    co_await send_pkt(s, op::HELLO, encode_hello_packet(peer_hello()));
    (void)co_await read_frame(s);                                        // 收 HELLOANSWER
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});                       // 立刻授槽, 不发 EMULEINFO
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto hr = co_await c.handshake_acceptor_with_mule_info(peer_hello(), mine, 20s);
    EXPECT_TRUE(hr.has_value()); if(!hr) co_return;
    auto r = co_await c.wait_upload_outcome(500ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_TRUE(std::holds_alternative<UploadAccepted>(*r))
        << "the slot grant that arrived during the old EMULEINFO wait window must survive";
    c.close(); co_return;
  });
}
// C1: EMULEINFO 若之后真的到达, 由既有的消息循环(Impl::pump_until)就地应答, 不再需要握手里的
// 专用窗口。注意帧序: 我方握手后**先**发出下一个真实请求(SETREQFILEID), 收到 EMULEINFO 才回
// EMULEINFOANSWER —— 这正是"不为它停下"的可观测形态(对照 upload_session.cpp:237-253 的 A8)。
TEST(C2CConnection, AnswersEmuleInfoArrivingAfterAcceptorHandshake){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::uint8_t first_op = 0, second_op = 0, second_proto = 0;
  std::optional<MuleInfo> answered;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    co_await send_pkt(s, op::HELLO, encode_hello_packet(peer_hello()));
    (void)co_await read_frame(s);                                        // 收 HELLOANSWER
    MuleInfo peer_mule; peer_mule.udp_port = 5000;
    co_await send_pkt(s, op::EMULEINFO, encode_mule_info(peer_mule), proto::eMule);
    {
      auto [p1, b1] = co_await read_frame_proto(s);
      (void)p1; if(!b1.empty()) first_op = std::to_integer<std::uint8_t>(b1[0]);
    }
    {
      auto [p2, b2] = co_await read_frame_proto(s);
      second_proto = p2;
      if(!b2.empty()){
        second_op = std::to_integer<std::uint8_t>(b2[0]);
        auto decoded = decode_mule_info(std::span<const std::byte>(b2).subspan(1));
        if(decoded) answered = *decoded;
      }
    }
    { codec::ByteWriter w; w.hash16(h); w.u16(1); w.u8(0x01);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    MuleInfo mine; mine.udp_port = 4662;
    auto hr = co_await c.handshake_acceptor_with_mule_info(peer_hello(), mine, 20s);
    EXPECT_TRUE(hr.has_value()); if(!hr) co_return;
    auto fs = co_await c.request_file(h, 2s);
    EXPECT_TRUE(fs.has_value()) << (fs ? "" : fs.error().message());
    c.close(); co_return;
  });
  EXPECT_EQ(first_op, op::SETREQFILEID);      // 握手后立即发下一个请求, 没有为 EMULEINFO 停下
  EXPECT_EQ(second_op, op::EMULEINFOANSWER);  // EMULEINFO 仍被应答, 只是发生在消息循环里
  EXPECT_EQ(second_proto, proto::eMule);
  ASSERT_TRUE(answered.has_value());
  EXPECT_EQ(answered->udp_port, 4662u);       // 应答里带的是调用方给的真实 UDP 端口, 不是默认 0
}
TEST(C2CConnection, RequestFileStatus){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // 收 HELLO
    co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // 收 SETREQFILEID
    codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(2); w.u8(0x01); w.u8(0x00);
    co_await send_pkt(s, op::FILESTATUS, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto r = co_await c.request_file(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->parts.size(), 2u); if(r->parts.size()!=2u) co_return;
    EXPECT_TRUE(r->parts[0]); EXPECT_FALSE(r->parts[1]);
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestHashset){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);
    codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
    co_await send_pkt(s, op::HASHSETANSWER, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto r = co_await c.request_hashset(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    c.close(); co_return;
  });
}
TEST(C2CConnection, StartUploadAccepted){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // SETREQFILEID
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.u8(0x01);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame(s);                       // HASHSETREQUEST
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
      co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
    (void)co_await read_frame(s);                       // STARTUPLOADREQ
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
    (void)co_await c.request_file(h, 2s);
    (void)co_await c.request_hashset(h, 2s);
    auto r = co_await c.start_upload(h, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_TRUE(std::holds_alternative<UploadAccepted>(*r));
    c.close(); co_return;
  });
}
TEST(C2CConnection, StartUploadQueued){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // SETREQFILEID
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.u8(0x01);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame(s);                       // HASHSETREQUEST
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
      co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
    (void)co_await read_frame(s);                       // STARTUPLOADREQ
    // F3: 按 aMule 的真实线格式发 —— OP_EMULEPROT 标记 + 12 字节载荷(见 encode_queue_ranking)。
    co_await send_pkt(s, op::QUEUERANKING, encode_queue_ranking(5), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
    (void)co_await c.request_file(h, 2s); (void)co_await c.request_hashset(h, 2s);
    auto r = co_await c.start_upload(h, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    auto* queued = std::get_if<UploadQueued>(&*r);
    EXPECT_NE(queued, nullptr); if(!queued) co_return;
    EXPECT_EQ(queued->rank, 5u);
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestBlocksRoundTrip){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // SETREQFILEID
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.u8(0x01);
      co_await send_pkt(s, op::FILESTATUS, w.take()); }
    (void)co_await read_frame(s);                       // HASHSETREQUEST
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u16(1); w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
      co_await send_pkt(s, op::HASHSETANSWER, w.take()); }
    (void)co_await read_frame(s); co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});   // STARTUPLOADREQ + ACCEPT
    (void)co_await read_frame(s);                       // REQUESTPARTS
    { codec::ByteWriter w; w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff")); w.u32(0); w.u32(10); w.blob(bytes({1,2,3,4,5,6,7,8,9,10}));
      co_await send_pkt(s, op::SENDINGPART, w.take()); }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
    (void)co_await c.request_file(h, 2s); (void)co_await c.request_hashset(h, 2s); (void)co_await c.start_upload(h, 2s);
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), 10u);
    c.close(); co_return;
  });
}
// === F1 (P0): 块批次用"空闲超时"而非"整批总时长" ===
// 症状: accumulate_blocks 旧实现在开头设一次绝对 deadline 就不再前移。一个批次 = 3*184320 =
// 540KiB, 预算 30s => 慢于 18.4KB/s 的源永远凑不齐一个完整批次, 且已收字节被整批丢弃 —— 对慢源
// 是永久 0 字节而不是"慢"。aMule 对照: DOWNLOADTIMEOUT(100s) 判的是"自上次收到数据以来"的无活动
// 时长(DownloadClient.cpp CalculateKBpsDown), 触发后只把源退回排队且不丢已收数据。
//
// 本测试: 对端把一个 5000 字节区间切成 5 个 1000 字节子帧, 每个之间隔 120ms(总耗时 ~600ms),
// 客户端给的预算是 250ms。
//   旧行为(整批总时长): 250ms 到点即 timed_out, 5000 字节全部丢弃。
//   新行为(空闲超时):   每个子帧到达都把计时归零, 120ms < 250ms => 从不触发, 完整拿到 5000 字节。
TEST(C2CConnection, RequestBlocksUsesIdleTimeoutNotWholeBatchBudget){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  constexpr std::size_t kChunk = 1000, kChunks = 5;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    asio::steady_timer timer(s.get_executor());
    for(std::size_t i=0;i<kChunks;++i){
      timer.expires_after(120ms);
      co_await timer.async_wait(asio::use_awaitable);
      std::vector<std::byte> chunk(kChunk, std::byte(0x5A));
      codec::ByteWriter w;
      w.hash16(h);
      w.u32(static_cast<std::uint32_t>(i*kChunk));
      w.u32(static_cast<std::uint32_t>((i+1)*kChunk));
      w.blob(chunk);
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    const auto started = std::chrono::steady_clock::now();
    auto r = co_await c.request_blocks(h, {0,0,0}, {kChunk*kChunks,0,0}, 250ms);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), kChunk*kChunks);
    // 断言这确实是"总耗时超预算但仍成功"的场景(否则测试会因对端太快而失去区分力)。
    EXPECT_GT(elapsed, 250ms);
    c.close(); co_return;
  });
}

// F1 第二半: 空闲超时触发时, 已经完整覆盖的区间必须照常交给调用方落盘, 不能整批丢弃。
// 对端只服务批次里的第一个区间就彻底沉默; 旧行为返回 timed_out(第一个区间的字节一并丢弃),
// 新行为返回该区间的 Block(未服务的区间由调用方 requeue, 见 pull_blocks_phase)。
TEST(C2CConnection, RequestBlocksKeepsCompletedRangesWhenStreamGoesIdle){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    codec::ByteWriter w; w.hash16(h); w.u32(0); w.u32(10);
    w.blob(bytes({1,2,3,4,5,6,7,8,9,10}));
    co_await send_pkt(s, op::SENDINGPART, w.take());
    co_await keep_alive(s);                             // 第二个区间永不服务, 就此沉默
    co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,20,0}, {10,30,0}, 300ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].start, 0u);
    EXPECT_EQ((*r)[0].end, 10u);
    c.close(); co_return;
  });
}

// F1 边界: 一个区间都没凑齐 + 空闲超时 => 仍必须以 timed_out 失败(该错误码是 is_transient,
// 调用方据此重连重试该源), 而不是被上面的"部分成功"改动误变成成功/其它错误码。
TEST(C2CConnection, RequestBlocksTimesOutWhenNothingArrives){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS, 之后一言不发
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 200ms);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::timed_out));
    c.close(); co_return;
  });
}

// === 测速计数器(wire meter): 一个区间都没凑齐时它就必须已经在涨 ===
// 本引擎的进度记账单位是一个完整 AICH 块(184320 字节, download.cpp sync_progress), 而对端是按
// ~10240 字节的子帧交付的。于是"块尚未凑齐"的整段时间里进度恒为 0, Session 的 1 秒差分测速
// 因此精确地读成 0 —— 用户看到的"速度频繁显示 0 B, 但数据一直在收"就是这么来的。
// 修法是把"线上到达的字节"单独计一个数, 只喂速度、绝不喂进度(它可以大于 bytes_done: 空闲超时
// 未凑齐的区间会被丢弃, AICH 校验失败/整 part MD4 重置也会让线上字节白流)。
// 本用例把那个盲区做成断言: 对端只发了半个区间就沉默, request_blocks 以 timed_out 失败、一个
// Block 都不返回, 但计数器必须如实等于线上真实到达的字节数。
TEST(C2CConnection, RequestBlocksCountsWireBytesBeforeAnyRangeCompletes){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  constexpr std::uint32_t kSub = 3000, kSubs = 2, kRange = 10000;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    for(std::uint32_t i=0;i<kSubs;++i){
      std::vector<std::byte> chunk(kSub, std::byte(0x5A));
      codec::ByteWriter w; w.hash16(h); w.u32(i*kSub); w.u32((i+1)*kSub); w.blob(chunk);
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
    co_await keep_alive(s); co_return;                  // 剩下的 4000 字节永不到达
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    std::uint64_t wire = 0;
    auto r = co_await c.request_blocks(h, {0,0,0}, {kRange,0,0}, 300ms, &wire);
    EXPECT_FALSE(r.has_value()) << "the only range was never completed";
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::timed_out));
    EXPECT_EQ(wire, static_cast<std::uint64_t>(kSub) * kSubs)
        << "the wire meter must count every data subframe that actually arrived, "
           "even when not one range ever completed";
    c.close(); co_return;
  });
}

// wire meter 的另一半: 区间正常凑齐时它同样如实计数(且不重复计), 并且不影响返回的 Block 内容。
TEST(C2CConnection, RequestBlocksWireMeterMatchesDeliveredBytesOnSuccess){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    for(std::uint32_t i=0;i<2;++i){                     // 一个区间切成两个子帧
      codec::ByteWriter w; w.hash16(h); w.u32(i*5); w.u32((i+1)*5);
      w.blob(bytes({1,2,3,4,5}));
      co_await send_pkt(s, op::SENDINGPART, w.take());
    }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    std::uint64_t wire = 0;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 2s, &wire);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), 10u);
    EXPECT_EQ(wire, 10u);
    c.close(); co_return;
  });
}

// === F5 (P0): 数据帧宽度按每帧接受, 不按文件大小锁定 ===
// aMule 的上传端是按**每个包的实际偏移**选宽的(CUploadDiskIOThread::CreateStandardPackets:
// bLargeBlocks = startpos>0xFFFFFFFF || endpos>0xFFFFFFFF), 所以一个 >4GiB 文件里落在前 4GiB
// 的块会用窄 opcode(0x46/0x40)回来。修复前 accumulate_blocks 只认与请求同宽的 opcode, 这些帧在
// 分派处被静默丢弃 -> 超时 -> 源看起来是死的。
TEST(C2CConnection, RequestBlocksI64AcceptsNarrowSendingPartFrames){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS_I64
    codec::ByteWriter w; w.hash16(h); w.u32(0); w.u32(10);   // 窄 opcode = u32 偏移
    w.blob(bytes({1,2,3,4,5,6,7,8,9,10}));
    co_await send_pkt(s, op::SENDINGPART, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks_i64(h, {0,0,0}, {10,0,0}, 400ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), 10u);
    c.close(); co_return;
  });
}
// 反向: 用窄请求(REQUESTPARTS)时收到宽 opcode 的数据帧也必须接受 —— 同一个"逐帧判宽"规则。
TEST(C2CConnection, RequestBlocksAcceptsWideSendingPartFrames){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    codec::ByteWriter w; w.hash16(h); w.u64(0); w.u64(10);   // 宽 opcode = u64 偏移
    w.blob(bytes({1,2,3,4,5,6,7,8,9,10}));
    co_await send_pkt(s, op::SENDINGPART_I64, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 400ms);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), 10u);
    c.close(); co_return;
  });
}

TEST(C2CConnection, RequestBlocksReassemblesSplitCompressedPart){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> plain(25000, std::byte{0x2A});
  auto packed = encode_compressed_part(h, 0, plain);
  auto segment = decode_compressed_part_segment(packed);
  ASSERT_TRUE(segment.has_value());
  ASSERT_GT(segment->data.size(), 2u);
  const auto split = segment->data.size() / 2;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    {
      codec::ByteWriter w;
      w.hash16(h);
      w.u32(0);
      w.u32(segment->compressed_size);
      w.blob(std::span<const std::byte>(segment->data).first(split));
      co_await send_pkt(s, op::COMPRESSEDPART, w.take(), proto::eMule);
    }
    {
      codec::ByteWriter w;
      w.hash16(h);
      w.u32(0);
      w.u32(segment->compressed_size);
      w.blob(std::span<const std::byte>(segment->data).subspan(split));
      co_await send_pkt(s, op::COMPRESSEDPART, w.take(), proto::eMule);
    }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {static_cast<std::uint32_t>(plain.size()),0,0}, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].start, 0u);
    EXPECT_EQ((*r)[0].end, plain.size());
    EXPECT_EQ((*r)[0].data, plain);
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestBlocksRejectsOversizedCompressedSize){
  // C3 安全修复回归测试: compressed_size 是未认证的线上 u32——恶意对端可在一个
  // ~24 字节的 COMPRESSEDPART 分段里声明 compressed_size ≈ 4GiB(实际只带极少载荷),
  // 诱导旧代码在 accumulate_blocks 里对 pending.data 执行一次 reserve(0xFFFFFFFF)
  // (单包、未认证、远程 DoS)。修复后必须在 reserve 之前就以 packet_too_large 拒绝该分段。
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    {
      codec::ByteWriter w;
      w.hash16(h);
      w.u32(0);
      w.u32(0xFFFFFFFFu);                                // 恶意声明的 compressed_size(~4GiB)
      w.blob(bytes({1,2,3,4}));                          // 实际载荷仅 4 字节
      co_await send_pkt(s, op::COMPRESSEDPART, w.take(), proto::eMule);
    }
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 300ms);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::packet_too_large));
    c.close(); co_return;
  });
}
// === C2 (P1): COMPRESSEDPART 分段缓冲的远程放大 ===
// 旧实现对每个 (hash,start,compressed_size) 三元组都 push_back 一条 PendingCompressed 并立刻
// reserve(compressed_size), 而**区间归属检查发生在 inflate 之后的 consume_block 里** —— 也就是
// 分配先于校验。pending 列表又没有条数上限, 于是任何一个我们主动拨号的对端只要发一串 start 互异
// 的小帧(每帧 ~30 字节, compressed_size 顶到 PART_SIZE)就能换到我方"帧数 × 9.7MB"的立即分配:
// 30KB 上行 → 约 9.7GB 堆分配 → OOM。
// 正确形状: COMPRESSEDPART 必须先把 header.begin 映射到该对端当前已请求的某个区间上, 映射不到
// 就当场丢帧(校验先于分配); 每个区间只挂一个流式 inflater, 输出上限取 min(块长, 区间剩余字节),
// 从不按对端自称的压缩长度预留内存。
// 本用例发 256 个 start 互异且**全部落在请求区间外**、各声明 PART_SIZE 压缩长度的帧(旧代码在此
// 会尝试预留约 2.4GB), 随后照常服务真实区间: 断言那些帧只是被丢弃, 连接与拼接状态机均未受损。
TEST(C2CConnection, RequestBlocksDropsCompressedSegmentsOutsideRequestedRanges){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  constexpr int kFloodFrames = 256;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    for(int i=0;i<kFloodFrames;++i){
      codec::ByteWriter w;
      w.hash16(h);
      w.u32(static_cast<std::uint32_t>(1000000 + i*100000));   // 互异, 且全在 [0,10) 之外
      w.u32(static_cast<std::uint32_t>(PART_SIZE));            // 声明 ~9.7MB 压缩数据
      w.blob(bytes({1,2,3,4,5,6,7,8}));                        // 实际只带 8 字节
      co_await send_pkt(s, op::COMPRESSEDPART, w.take(), proto::eMule);
    }
    codec::ByteWriter w; w.hash16(h); w.u32(0); w.u32(10);
    w.blob(bytes({1,2,3,4,5,6,7,8,9,10}));
    co_await send_pkt(s, op::SENDINGPART, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 2s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    EXPECT_EQ(r->size(), 1u); if(r->size()!=1u) co_return;
    EXPECT_EQ((*r)[0].data.size(), 10u);
    c.close(); co_return;
  });
}
// C2 的第二道闸: start **落在**请求区间内, 但声明的压缩长度远超该区间可能的原始长度(区间 10 字节,
// 却声称 5MB 压缩数据)。PART_SIZE(9728000)那道闸放行它 —— 若只有那一道, 每个区间仍可被诱导按
// 9.7MB 预留。压缩流最终要 inflate 成 <= 区间长度的数据, 故上限必须按区间长度算。
TEST(C2CConnection, RequestBlocksRejectsCompressedSizeBeyondRequestedRangeLength){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    codec::ByteWriter w;
    w.hash16(h);
    w.u32(0);                                           // start 命中请求区间 [0,10)
    w.u32(5000000u);                                    // 但声明 5MB 压缩长度: 不可能
    w.blob(bytes({1,2,3,4}));
    co_await send_pkt(s, op::COMPRESSEDPART, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 300ms);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::packet_too_large));
    c.close(); co_return;
  });
}
TEST(C2CConnection, FileNotFound){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // SETREQFILEID
    co_await send_pkt(s, op::FILEREQANSNOFIL, encode_set_req_file(*FileHash::from_hex("00112233445566778899aabbccddeeff")));
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto r = co_await c.request_file(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 2s);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::file_not_found));
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestAichProofRoundTrip){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  FileHash fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = aich_from_hex("00112233445566778899aabbccddeeff00112233");
  std::array<std::byte,20> proof_hash = sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    // request_aich_proof 只发 AICHREQUEST 收 AICHANSWER, 不需握手;协议层必须 OP_EMULEPROT(0xC5)。
    auto [proto_byte, body] = co_await read_frame_proto(s);
    EXPECT_EQ(proto_byte, proto::eMule);                  // interop-critical: AICH under OP_EMULEPROT
    EXPECT_FALSE(body.empty()); if(body.empty()) co_return;
    // body = [opcode(1)][file_hash(16)][part_index(2)][master_hash(20)] = 39B
    EXPECT_EQ(body.size(), 1u + 38u); if(body.size() != 39u) co_return;
    EXPECT_EQ(body[0], std::byte(op::AICHREQUEST));
    EXPECT_EQ(std::to_integer<std::uint8_t>(body[17]), 7u);   // part_index LE low (偏移 1+16)
    EXPECT_EQ(std::to_integer<std::uint8_t>(body[18]), 0u);
    std::array<std::byte,20> got_master{}; for(int i=0;i<20;++i) got_master[i]=body[19+i];
    EXPECT_EQ(got_master, master.bytes());                    // master_hash 偏移 19..39
    // answer: file_hash(16)+part_index(2)+master_hash(20)+V2(count16=1,ident=0,hash; count32=0)
    codec::ByteWriter w; w.hash16(fh); w.u16(7); w.hash20(master.bytes());
    w.u16(1); w.u16(0); w.hash20(proof_hash); w.u16(0);
    co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_aich_proof(fh, master, 7, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hashes.size(), 1u); if(r->hashes.size()!=1u) co_return;
    EXPECT_EQ(r->hashes[0].identifier, 0u);
    EXPECT_EQ(r->hashes[0].hash, proof_hash);
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestAichMasterHashRoundTrip){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  FileHash fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = aich_from_hex("00112233445566778899aabbccddeeff00112233");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [proto_byte, body] = co_await read_frame_proto(s);
    EXPECT_EQ(proto_byte, proto::eMule);
    EXPECT_FALSE(body.empty()); if(body.empty()) co_return;
    EXPECT_EQ(body.size(), 1u + 16u); if(body.size() != 17u) co_return;   // opcode+file_hash
    EXPECT_EQ(body[0], std::byte(op::AICHFILEHASHREQ));
    // answer: file_hash(16) + aich_master_hash(20)
    codec::ByteWriter w; w.hash16(fh); w.hash20(master.bytes());
    co_await send_pkt(s, op::AICHFILEHASHANS, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_aich_master_hash(fh, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->bytes(), master.bytes());
    c.close(); co_return;
  });
}

TEST(C2CConnection, RequestSources2RoundTrip){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  FileHash fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  PeerSource src{0x0100007Fu, 4662, 0, 0, *UserHash::from_hex("11111111111111111111111111111111"), 0};
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [proto_byte, body] = co_await read_frame_proto(s);
    EXPECT_EQ(proto_byte, proto::eMule);
    EXPECT_FALSE(body.empty()); if(body.empty()) co_return;
    EXPECT_EQ(body[0], std::byte{0x92}); // OP_MULTIPACKET
    codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    EXPECT_EQ(r.hash16(), fh);
    EXPECT_EQ(r.u8(), op::REQUESTSOURCES2);
    EXPECT_EQ(r.u8(), 4u);
    EXPECT_EQ(r.u16(), 0u);
    EXPECT_TRUE(r.ok());
    co_await send_pkt(s, op::ANSWERSOURCES2, encode_answer_sources2(fh, std::array{src}), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_sources2(fh, 2s);
    EXPECT_TRUE(r.has_value()); if(!r) co_return;
    EXPECT_EQ(r->hash, fh);
    EXPECT_EQ(r->sources.size(), 1u); if(r->sources.size() != 1u) co_return;
    EXPECT_EQ(r->sources[0].client_id, src.client_id);
    EXPECT_EQ(r->sources[0].port, src.port);
    c.close(); co_return;
  });
}

TEST(C2CConnection, SendsFileDesc){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [proto_byte, body] = co_await read_frame_proto(s);
    EXPECT_EQ(proto_byte, proto::eMule);
    EXPECT_FALSE(body.empty()); if(body.empty()) co_return;
    EXPECT_EQ(body[0], std::byte(op::FILEDESC));
    auto desc = decode_file_desc(std::span<const std::byte>(body).subspan(1));
    EXPECT_TRUE(desc.has_value()); if(!desc) co_return;
    EXPECT_EQ(desc->rating, 5u);
    EXPECT_EQ(desc->comment, "solid release");
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.send_file_desc(5, "solid release");
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    c.close(); co_return;
  });
}
TEST(C2CConnection, RequestAichProofMasterMismatch){
  // 回显的 master_hash 与请求不一致 → hash_mismatch (aMule DownloadClient.cpp:1634 守卫)
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  FileHash fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = aich_from_hex("00112233445566778899aabbccddeeff00112233");
  AICHHash wrong = aich_from_hex("ff112233445566778899aabbccddeeff00112233");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // 丢弃 AICHREQUEST
    codec::ByteWriter w; w.hash16(fh); w.u16(7); w.hash20(wrong.bytes());   // 回显错误 master
    w.u16(0); w.u16(0);                                    // V2: count16=0, count32=0
    co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_aich_proof(fh, master, 7, 2s);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::hash_mismatch));
    c.close(); co_return;
  });
}
// === (P2) OP_QUEUERANK(0x5C): 经典 eDonkey 命名空间的排队通知 ===
// 只发 0x5C 的对端(eDonkey Hybrid / 老 MLDonkey / 部分 mod)此前完全不被识别: STARTUPLOADREQ 之后
// 我方等满 per-op 超时判 timed_out, 被当成瞬时故障按 600s 退避反复重拨, 既进不了排队等待也登记
// 不了 UDP 保活 —— 该源永远用不上。0x5C 与我方已识别的 OP_QUEUERANKING 语义相同, 必须并列进
// 同一条分支。载荷是 u32(线上 2/4 字节两种写法都要兼容), decode_queue_ranking 读首个 u16 即
// 取到低 16 位的排名。
TEST(C2CConnection, StartUploadQueuedViaLegacyQueueRankOpcode){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // STARTUPLOADREQ
    codec::ByteWriter w; w.u32(9);                      // 0x5C 的 u32 排名载荷
    co_await send_pkt(s, op::QUEUERANK, w.take());      // eDonkey 命名空间
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.start_upload(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 2s);
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    if(!r) co_return;
    auto* queued = std::get_if<UploadQueued>(&*r);
    EXPECT_NE(queued, nullptr); if(!queued) co_return;
    EXPECT_EQ(queued->rank, 9u);
    c.close(); co_return;
  });
}
// 传输途中收到 0x5C 与收到 0x60 同义: 源把上传槽收回, 我方被打回排队。accumulate_blocks 必须像
// 对 QUEUERANKING 那样映射为 errc::upload_queued(调用方据此回 queue_wait_phase), 而不是当噪声
// 忽略后傻等一个不会再来的块直到空闲超时。
TEST(C2CConnection, RequestBlocksTreatsLegacyQueueRankAsRequeueSignal){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // REQUESTPARTS
    codec::ByteWriter w; w.u32(3);
    co_await send_pkt(s, op::QUEUERANK, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_blocks(h, {0,0,0}, {10,0,0}, 2s);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::upload_queued));
    c.close(); co_return;
  });
}
// === (P2) FILESTATUS 必须校验回显的 file hash ===
// 一条 TCP 连接上可以就多个文件来回切换(multipacket / 对端复用连接), 对端(或作恶者)把另一个
// 文件的 part 位图回给我们时, 旧实现会把它当成本文件的可服务位图: 我方持续向它请求它根本没有的
// part, 每批都等满空闲超时才发现, 有效吞吐归零, 而该源在统计上一直是"健康的"。
// 正确形状: FILESTATUS 载荷里回显的 hash 与本次请求的 file hash 不符, 该应答即整体作废。
TEST(C2CConnection, RequestFileRejectsFileStatusEchoingAnotherFileHash){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                       // SETREQFILEID
    codec::ByteWriter w;
    w.hash16(*FileHash::from_hex("ffeeddccbbaa99887766554433221100"));   // 另一个文件的 hash
    w.u16(2); w.u8(0x03);
    co_await send_pkt(s, op::FILESTATUS, w.take());
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_file(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 2s);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::hash_mismatch));
    c.close(); co_return;
  });
}
// === C3 调用侧: 16 字节的 OP_AICHANSWER 是"我生成不出 recovery data"的正常拒绝, 不是坏包 ===
// decode_aich_answer 已对该形态返回 AICHRecoveryData{failed=true}(failed 的含义是"静默跳过本次
// AICH 校验", 连接与该源照常保留), 但本层在调用它之前就先读回显的 master_hash 做校验,
// 16 字节载荷在 r.hash20() 处 r.ok()==false,
// 于是一律返回 hash_mismatch —— failed 语义永远到不了调用方, 一次正常拒绝被上报成校验失败并计入
// max_retries, 三次之后 block_corrupt 把一个健康源整个丢弃。前置校验因此改为只在长度 != 16 时做。
TEST(C2CConnection, RequestAichProofReportsPeerRefusalAsFailedNotHashMismatch){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  FileHash fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = aich_from_hex("00112233445566778899aabbccddeeff00112233");
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s);                          // 丢弃 AICHREQUEST
    codec::ByteWriter w; w.hash16(fh);                     // 恰 16 字节 = 拒绝形态
    co_await send_pkt(s, op::AICHANSWER, w.take(), proto::eMule);
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.request_aich_proof(fh, master, 7, 2s);
    EXPECT_TRUE(r.has_value()) << "a peer that cannot produce recovery data is not a protocol error";
    if(!r) co_return;
    EXPECT_TRUE(r->failed);          // 调用方据此降级(跳过 AICH), 而不是把该源当坏源
    EXPECT_TRUE(r->hashes.empty());
    c.close(); co_return;
  });
}
// === (P3) 放弃一个正在传输的源时发 OP_CANCELTRANSFER ===
// 只 close() socket 不够: 对端已经把最多三个区间(~360KiB)排进发送队列并把上传槽记在我方名下,
// TCP 断开对它只是一次写失败。正确形状: 放弃前先发 OP_CANCELTRANSFER 让对端立刻回收槽与发送
// 队列, 之后才关连接。线格式 = eDonkey(0xE3) + 0x56 + 空载荷。
TEST(C2CConnection, CancelTransferSendsEmptyEdonkeyPacket){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  std::uint8_t got_proto = 0; std::size_t got_size = 0; std::uint8_t got_op = 0;
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    auto [proto_byte, body] = co_await read_frame_proto(s);
    got_proto = proto_byte; got_size = body.size();
    if(!body.empty()) got_op = std::to_integer<std::uint8_t>(body[0]);
    // 回一帧建立 happens-before: 客户端等到它才结束, 上面三个捕获必定已经写入。
    co_await send_pkt(s, op::ACCEPTUPLOADREQ, {});
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto r = co_await c.cancel_transfer();
    EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message());
    auto ack = co_await c.wait_upload_outcome(2s);
    EXPECT_TRUE(ack.has_value()) << (ack ? "" : ack.error().message());
    c.close(); co_return;
  });
  EXPECT_EQ(got_proto, proto::eDonkey);
  EXPECT_EQ(got_op, op::CANCELTRANSFER);
  EXPECT_EQ(got_size, 1u);            // body = opcode(1) + 空载荷
}
TEST(C2CConnection, RequestFileTimesOut){
  IoRuntime rt; ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void>{
    (void)co_await read_frame(s); co_await send_pkt(s, op::HELLOANSWER, encode_hello(peer_hello()));
    (void)co_await read_frame(s);                       // SETREQFILEID — 不回
    co_await keep_alive(s); co_return;
  });
  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    (void)co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    (void)co_await c.handshake(peer_hello(), 2s);
    auto r = co_await c.request_file(*FileHash::from_hex("00112233445566778899aabbccddeeff"), 200ms);
    EXPECT_FALSE(r.has_value());
    if(!r) EXPECT_EQ(r.error(), make_error_code(errc::timed_out));
    c.close(); co_return;
  });
}
