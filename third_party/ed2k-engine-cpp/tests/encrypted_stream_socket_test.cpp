#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <string_view>
#include <vector>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include "ed2k/core/hash.hpp"
#include "ed2k/crypto/md5.hpp"
#include "ed2k/crypto/rc4.hpp"
#include "ed2k/net/encrypted_stream_socket.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/util/error.hpp"
#include "mock_peer.hpp"

using namespace std::chrono_literals;
using namespace ed2k;
using namespace ed2k::net;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

namespace {
template <class F>
void run_coro(IoRuntime& rt, F&& body) {
  bool done = false;
  asio::co_spawn(rt.context(),
                 [&]() -> asio::awaitable<void> {
                   co_await body();
                   done = true;
                   co_return;
                 },
                 [&](std::exception_ptr e) {
                   rt.stop();
                   if (e) {
                     std::rethrow_exception(e);
                   }
                 });
  rt.run();
  rt.restart();
  EXPECT_TRUE(done);
}

UserHash user_hash() {
  return *UserHash::from_hex("0123456789abcdeffedcba9876543210");
}

TcpObfuscationOptions deterministic_options() {
  TcpObfuscationOptions options;
  options.marker = std::byte{0x42};
  options.random_key_part = 0x01020304u;
  options.random_padding = false;
  options.padding = {std::byte{0xaa}, std::byte{0xbb}};
  return options;
}

void append_u32_le(std::vector<std::byte>& out, std::uint32_t value) {
  out.push_back(std::byte(value & 0xffu));
  out.push_back(std::byte((value >> 8) & 0xffu));
  out.push_back(std::byte((value >> 16) & 0xffu));
  out.push_back(std::byte((value >> 24) & 0xffu));
}

std::vector<std::byte> hex_bytes(std::string_view hex) {
  auto nybble = [](char c) -> unsigned {
    return c <= '9' ? static_cast<unsigned>(c - '0')
                    : static_cast<unsigned>((c | 0x20) - 'a' + 10);
  };

  std::vector<std::byte> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(std::byte((nybble(hex[i]) << 4) | nybble(hex[i + 1])));
  }
  return out;
}

ed2k::crypto::RC4 amule_tcp_rc4(const UserHash& hash, std::uint8_t role_magic,
                                std::uint32_t random_key_part) {
  std::array<std::byte, 21> key_data{};
  std::copy(hash.bytes().begin(), hash.bytes().end(), key_data.begin());
  key_data[16] = std::byte{role_magic};
  key_data[17] = std::byte(random_key_part & 0xffu);
  key_data[18] = std::byte((random_key_part >> 8) & 0xffu);
  key_data[19] = std::byte((random_key_part >> 16) & 0xffu);
  key_data[20] = std::byte((random_key_part >> 24) & 0xffu);

  ed2k::crypto::RC4 rc4(ed2k::crypto::md5(key_data));
  rc4.discard(1024);
  return rc4;
}

std::vector<std::byte> encrypted_bad_magic_request(const UserHash& target_hash) {
  constexpr std::uint32_t k_random = 0x01020304u;
  auto rc4 = amule_tcp_rc4(target_hash, 34, k_random);

  std::vector<std::byte> out{std::byte{0x42}};
  append_u32_le(out, k_random);

  std::vector<std::byte> encrypted;
  append_u32_le(encrypted, 0x01020304u);
  encrypted.push_back(std::byte{0x00});
  encrypted.push_back(std::byte{0x00});
  encrypted.push_back(std::byte{0x00});
  rc4.process(encrypted);
  out.insert(out.end(), encrypted.begin(), encrypted.end());
  return out;
}
} // namespace

TEST(EncryptedStreamSocket, InitiatorSendsAmuleClearMarkerAndRandomKeyPrefix) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void> {
    std::array<std::byte, 5> prefix{};
    auto [ec, n] = co_await asio::async_read(s, asio::buffer(prefix), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec);
    EXPECT_EQ(n, prefix.size());
    EXPECT_EQ(prefix[0], std::byte{0x42});
    EXPECT_EQ(prefix[1], std::byte{0x04});
    EXPECT_EQ(prefix[2], std::byte{0x03});
    EXPECT_EQ(prefix[3], std::byte{0x02});
    EXPECT_EQ(prefix[4], std::byte{0x01});
    boost::system::error_code ignored;
    s.close(ignored);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    EncryptedStreamSocket socket(rt.executor());
    auto connected = co_await socket.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) {
      co_return;
    }
    auto handshake = co_await socket.handshake_initiator(user_hash(), 500ms, deterministic_options());
    EXPECT_FALSE(handshake.has_value());
    socket.close();
    co_return;
  });
}

TEST(EncryptedStreamSocket, InitiatorMatchesAmuleDeterministicHandshakeBytes) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void> {
    std::array<std::byte, 14> request{};
    auto [ec, n] = co_await asio::async_read(s, asio::buffer(request), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec);
    EXPECT_EQ(n, request.size());
    EXPECT_EQ(std::vector<std::byte>(request.begin(), request.end()),
              hex_bytes("42040302018af93c49e99c1547bc"));
    boost::system::error_code ignored;
    s.close(ignored);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    EncryptedStreamSocket socket(rt.executor());
    auto connected = co_await socket.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) {
      co_return;
    }
    auto handshake = co_await socket.handshake_initiator(user_hash(), 500ms, deterministic_options());
    EXPECT_FALSE(handshake.has_value());
    socket.close();
    co_return;
  });
}

TEST(EncryptedStreamSocket, AcceptorRejectsPlainProtocolMarker) {
  IoRuntime rt;
  bool checked = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void> {
    EncryptedStreamSocket socket(std::move(s));
    auto handshake = co_await socket.handshake_acceptor(user_hash(), 2s, deterministic_options());
    EXPECT_FALSE(handshake.has_value());
    if (!handshake) {
      EXPECT_EQ(handshake.error(), make_error_code(errc::bad_magic));
    }
    checked = true;
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket raw(rt.context());
    auto [connect_ec] = co_await raw.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()),
        asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(connect_ec);
    std::array<std::byte, 1> plain{std::byte{proto::eDonkey}};
    auto [write_ec, n] = co_await asio::async_write(raw, asio::buffer(plain), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(write_ec);
    EXPECT_EQ(n, plain.size());
    boost::system::error_code ignored;
    raw.close(ignored);
    asio::steady_timer timer(rt.context());
    timer.expires_after(20ms);
    co_await timer.async_wait(asio::use_awaitable);
    co_return;
  });
  EXPECT_TRUE(checked);
}

TEST(EncryptedStreamSocket, AcceptorHandshakeUsesSingleTimeoutBudgetAcrossReads) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  boost::asio::experimental::channel<void(boost::system::error_code, std::chrono::milliseconds)>
      completed(rt.executor(), 1);
  peer.serve([&](tcp::socket socket) -> asio::awaitable<void> {
    EncryptedStreamSocket encrypted(std::move(socket));
    const auto start = std::chrono::steady_clock::now();
    auto result = co_await encrypted.handshake_acceptor(user_hash(), 80ms);
    EXPECT_FALSE(result.has_value());
    completed.try_send(boost::system::error_code{},
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start));
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket client(rt.executor());
    co_await client.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()),
        asio::use_awaitable);
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      asio::steady_timer first_delay(rt.executor(), 55ms);
      co_await first_delay.async_wait(asio::use_awaitable);
      const std::byte marker{0x42};
      (void)co_await asio::async_write(client, asio::buffer(&marker, 1),
                                      asio::as_tuple(asio::use_awaitable));
      asio::steady_timer second_delay(rt.executor(), 55ms);
      co_await second_delay.async_wait(asio::use_awaitable);
      std::array<std::byte, 4> random_part{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
      (void)co_await asio::async_write(client, asio::buffer(random_part),
                                      asio::as_tuple(asio::use_awaitable));
      co_return;
    }, asio::detached);
    const auto elapsed = co_await completed.async_receive(asio::use_awaitable);
    EXPECT_LT(elapsed, 150ms);
    co_return;
  });
}

TEST(EncryptedStreamSocket, AcceptorRejectsEncryptedWrongMagic) {
  IoRuntime rt;
  bool checked = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void> {
    EncryptedStreamSocket socket(std::move(s));
    auto handshake = co_await socket.handshake_acceptor(user_hash(), 2s, deterministic_options());
    EXPECT_FALSE(handshake.has_value());
    if (!handshake) {
      EXPECT_EQ(handshake.error(), make_error_code(errc::bad_magic));
    }
    checked = true;
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::socket raw(rt.context());
    auto [connect_ec] = co_await raw.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()),
        asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(connect_ec);
    auto request = encrypted_bad_magic_request(user_hash());
    auto [write_ec, n] = co_await asio::async_write(raw, asio::buffer(request), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(write_ec);
    EXPECT_EQ(n, request.size());
    boost::system::error_code ignored;
    raw.close(ignored);
    asio::steady_timer timer(rt.context());
    timer.expires_after(20ms);
    co_await timer.async_wait(asio::use_awaitable);
    co_return;
  });
  EXPECT_TRUE(checked);
}

TEST(EncryptedStreamSocket, HandshakeEncryptsFrameRoundTrip) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void> {
    EncryptedStreamSocket socket(std::move(s));
    auto handshake = co_await socket.handshake_acceptor(user_hash(), 2s, deterministic_options());
    EXPECT_TRUE(handshake.has_value());
    if (!handshake) {
      co_return;
    }
    auto packet = co_await socket.recv(2s);
    EXPECT_TRUE(packet.has_value());
    if (!packet) {
      co_return;
    }
    EXPECT_EQ(packet->protocol, proto::eMule);
    EXPECT_EQ(packet->opcode, 0x51);
    EXPECT_EQ(packet->payload, std::vector<std::byte>({std::byte{0x10}, std::byte{0x20}}));

    Packet reply;
    reply.protocol = proto::eDonkey;
    reply.opcode = 0x52;
    reply.payload = {std::byte{0x30}};
    auto sent = co_await socket.send(reply);
    EXPECT_TRUE(sent.has_value());
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    EncryptedStreamSocket socket(rt.executor());
    auto connected = co_await socket.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) {
      co_return;
    }
    auto handshake = co_await socket.handshake_initiator(user_hash(), 2s, deterministic_options());
    EXPECT_TRUE(handshake.has_value());
    if (!handshake) {
      co_return;
    }
    Packet request;
    request.protocol = proto::eMule;
    request.opcode = 0x51;
    request.payload = {std::byte{0x10}, std::byte{0x20}};
    auto sent = co_await socket.send(request);
    EXPECT_TRUE(sent.has_value());
    auto reply = co_await socket.recv(2s);
    EXPECT_TRUE(reply.has_value());
    if (reply) {
      EXPECT_EQ(reply->protocol, proto::eDonkey);
      EXPECT_EQ(reply->opcode, 0x52);
      EXPECT_EQ(reply->payload, std::vector<std::byte>({std::byte{0x30}}));
    }
    socket.close();
    co_return;
  });
}

// 回归(混淆流永久错位): recv 超时不得吞掉已读进来的半帧, 更不得让 RC4 的 keystream 与流位置
// 错开。下一次 recv 必须从断点续读, 并且解出**逐字节正确**的载荷。
//
// 修复前: read_exact 是一个栈上的 async_read + cancel_after, `auto [ec,n] = ...; (void)n;` ——
// 超时时 asio 已经把 n 个字节搬进了那个局部缓冲区, 一 co_return 就没了; 而这 n 个字节已经从内核
// socket 缓冲区取走, 对端不会重发。比明文侧更毒的是解密时机: 旧代码在"整块读成功之后"才对整块
// process, 于是被丢掉的那 n 个字节对应的 keystream 也一并没被消耗 —— 此后 keystream 与流位置
// 永久错开 n, 每一个包都解成随机字节, 表现只是"包一直解不对", 根本指不到加密错位上。
//
// 本用例把断点故意放在两个最毒的位置各一次: ① 5 字节帧头中间; ② 包体中间(经典 TCP 分段边界)。
// 判据是**载荷逐字节相等**而不只是"读到了一帧" —— 这正是明文侧的回归锁证明不了的那一半:
// keystream 若错了一位, 长度和帧边界仍可能碰巧对得上, 但每个字节都是垃圾。
//
// 对端用手搭的 RC4(与握手同一套密钥派生)充当 acceptor: 只有这样才能精确控制分片边界。放行用
// expires_after(0) 而不是 cancel(): cancel 只对**已经挂起**的 async_wait 有效, 对端此刻若还没
// 走到那一句就是个空操作, 会把用例吊死。
TEST(EncryptedStreamSocket, RecvTimeoutResumesPartialFrameWithoutRc4Desync) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  asio::steady_timer gate1(rt.context()), gate2(rt.context());
  gate1.expires_after(std::chrono::hours(1));
  gate2.expires_after(std::chrono::hours(1));

  Packet f1;
  f1.protocol = proto::eMule;
  f1.opcode = 0x33;
  f1.payload.resize(40);
  for (std::size_t i = 0; i < f1.payload.size(); ++i) {
    f1.payload[i] = static_cast<std::byte>(i + 1);
  }
  Packet f2;
  f2.protocol = proto::eDonkey;
  f2.opcode = 0x44;
  f2.payload = {std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}};
  const auto w1 = encode_frame(f1);   // 5(帧头) + 1(opcode) + 40 = 46
  const auto w2 = encode_frame(f2);   // 5 + 1 + 3 = 9

  peer.serve([&](tcp::socket s) -> asio::awaitable<void> {
    // 请求固定 14 字节: marker(1) + random_key_part(4) + 密文[magic(4)+method(2)+padlen(1)+pad(2)]
    std::array<std::byte, 14> request{};
    auto [re, rn] = co_await asio::async_read(s, asio::buffer(request), asio::as_tuple(asio::use_awaitable));
    if (re) co_return;

    // 服务器方向的 keystream: 握手应答与其后的所有帧共用同一个 RC4 实例, 中间不重置 ——
    // 客户端的 receive_rc4_ 必须与它严格同相, 本用例要锁的就是这个"同相"。
    auto rc4 = amule_tcp_rc4(user_hash(), 203, 0x01020304u);
    std::vector<std::byte> response;
    append_u32_le(response, 0x835e6fc4u);   // 同步魔数
    response.push_back(std::byte{0x00});    // 混淆方法
    response.push_back(std::byte{0x00});    // 无填充
    rc4.process(response);
    auto [we, wn] = co_await asio::async_write(s, asio::buffer(response), asio::as_tuple(asio::use_awaitable));
    if (we) co_return;

    std::vector<std::byte> stream(w1.begin(), w1.end());
    stream.insert(stream.end(), w2.begin(), w2.end());
    rc4.process(stream);

    auto [e1, n1] = co_await asio::async_write(s, asio::buffer(stream.data(), 3),   // 帧头只发 3/5
                                               asio::as_tuple(asio::use_awaitable));
    if (e1) co_return;
    co_await gate1.async_wait(asio::as_tuple(asio::use_awaitable));
    auto [e2, n2] = co_await asio::async_write(s, asio::buffer(stream.data() + 3, 20),  // 补齐帧头 + 部分体
                                               asio::as_tuple(asio::use_awaitable));
    if (e2) co_return;
    co_await gate2.async_wait(asio::as_tuple(asio::use_awaitable));
    co_await asio::async_write(s, asio::buffer(stream.data() + 23, stream.size() - 23),
                               asio::as_tuple(asio::use_awaitable));   // 第一帧剩余 + 完整第二帧
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    EncryptedStreamSocket socket(rt.executor());
    auto connected = co_await socket.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) {
      co_return;
    }
    auto handshake = co_await socket.handshake_initiator(user_hash(), 2s, deterministic_options());
    EXPECT_TRUE(handshake.has_value());
    if (!handshake) {
      co_return;
    }

    auto r1 = co_await socket.recv(150ms);   // 断点在帧头中间
    EXPECT_FALSE(r1.has_value());
    if (!r1) EXPECT_EQ(r1.error(), make_error_code(errc::timed_out));
    gate1.expires_after(0ms);

    auto r2 = co_await socket.recv(150ms);   // 断点在包体中间
    EXPECT_FALSE(r2.has_value());
    if (!r2) EXPECT_EQ(r2.error(), make_error_code(errc::timed_out));
    gate2.expires_after(0ms);

    auto r3 = co_await socket.recv(2s);
    EXPECT_TRUE(r3.has_value()) << "两次超时之后第一帧应当被完整续读并正确解密出来";
    if (r3) {
      EXPECT_EQ(r3->protocol, proto::eMule);
      EXPECT_EQ(r3->opcode, 0x33);
      EXPECT_TRUE(r3->payload == f1.payload) << "载荷与对端发出的不一致 —— keystream 与流位置错位了";
    }

    auto r4 = co_await socket.recv(2s);
    EXPECT_TRUE(r4.has_value()) << "超时之后混淆流仍须可用, 而不是永久错位";
    if (r4) {
      EXPECT_EQ(r4->protocol, proto::eDonkey);
      EXPECT_EQ(r4->opcode, 0x44);
      EXPECT_TRUE(r4->payload == f2.payload);
    }
    socket.close();
    co_return;
  });
}

TEST(EncryptedStreamSocket, Rc4StateContinuesAcrossMultipleFramesInBothDirections) {
  IoRuntime rt;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([](tcp::socket s) -> asio::awaitable<void> {
    EncryptedStreamSocket socket(std::move(s));
    auto handshake = co_await socket.handshake_acceptor(user_hash(), 2s, deterministic_options());
    EXPECT_TRUE(handshake.has_value());
    if (!handshake) {
      co_return;
    }
    auto first = co_await socket.recv(2s);
    auto second = co_await socket.recv(2s);
    EXPECT_TRUE(first.has_value());
    EXPECT_TRUE(second.has_value());
    if (first) {
      EXPECT_EQ(first->opcode, 0x61);
      EXPECT_EQ(first->payload, std::vector<std::byte>({std::byte{0x01}}));
    }
    if (second) {
      EXPECT_EQ(second->opcode, 0x62);
      EXPECT_EQ(second->payload, std::vector<std::byte>({std::byte{0x02}, std::byte{0x03}, std::byte{0x04}}));
    }

    Packet a;
    a.protocol = proto::eMule;
    a.opcode = 0x71;
    a.payload = {std::byte{0x0a}};
    Packet b;
    b.protocol = proto::eMule;
    b.opcode = 0x72;
    b.payload = {std::byte{0x0b}, std::byte{0x0c}};
    EXPECT_TRUE((co_await socket.send(a)).has_value());
    EXPECT_TRUE((co_await socket.send(b)).has_value());
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void> {
    EncryptedStreamSocket socket(rt.executor());
    auto connected = co_await socket.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) {
      co_return;
    }
    auto handshake = co_await socket.handshake_initiator(user_hash(), 2s, deterministic_options());
    EXPECT_TRUE(handshake.has_value());
    if (!handshake) {
      co_return;
    }
    Packet first;
    first.protocol = proto::eDonkey;
    first.opcode = 0x61;
    first.payload = {std::byte{0x01}};
    Packet second;
    second.protocol = proto::eDonkey;
    second.opcode = 0x62;
    second.payload = {std::byte{0x02}, std::byte{0x03}, std::byte{0x04}};
    EXPECT_TRUE((co_await socket.send(first)).has_value());
    EXPECT_TRUE((co_await socket.send(second)).has_value());

    auto a = co_await socket.recv(2s);
    auto b = co_await socket.recv(2s);
    EXPECT_TRUE(a.has_value());
    EXPECT_TRUE(b.has_value());
    if (a) {
      EXPECT_EQ(a->opcode, 0x71);
      EXPECT_EQ(a->payload, std::vector<std::byte>({std::byte{0x0a}}));
    }
    if (b) {
      EXPECT_EQ(b->opcode, 0x72);
      EXPECT_EQ(b->payload, std::vector<std::byte>({std::byte{0x0b}, std::byte{0x0c}}));
    }
    socket.close();
    co_return;
  });
}
