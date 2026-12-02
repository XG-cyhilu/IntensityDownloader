#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <variant>
#include <vector>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/channel.hpp>
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/encrypted_stream_socket.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/download/aich_checker.hpp"
#include "ed2k/download/part_file.hpp"   // P1(.part 参与分享): 用真实的逐 part MD4 校验产出可服务位图
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/hash/aich_hasher.hpp"
#include "ed2k/hash/ed2k_hasher.hpp"
#include "ed2k/share/client_credits.hpp"
#include "ed2k/share/known_file.hpp"
#include "ed2k/share/upload_queue.hpp"
#include "ed2k/share/upload_session.hpp"
#include "ed2k/share/upload_throttler.hpp"
#include "mock_peer.hpp"

using namespace ed2k;
using namespace ed2k::peer;
using namespace ed2k::share;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

template <class F> static void run_coro(ed2k::net::IoRuntime& rt, F&& body){
  bool done=false;
  asio::co_spawn(rt.context(),
    [&]() -> asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart();
  EXPECT_TRUE(done);
}

static HelloInfo hello(std::string name){
  HelloInfo h;
  h.nickname = std::move(name);
  h.version = 0x3C;
  h.port = 4662;
  h.user_hash = *UserHash::from_hex("0123456789abcdeffedcba9876543210");
  return h;
}

static HelloInfo hello_without_compression(std::string name){
  auto h = hello(std::move(name));
  h.supports_compression = false;
  return h;
}

static HelloInfo hello_with_hash(std::string name, std::string_view hash){
  auto h = hello(std::move(name));
  h.user_hash = *UserHash::from_hex(hash);
  return h;
}

static std::filesystem::path temp_file(std::string name){
  return std::filesystem::temp_directory_path() / std::move(name);
}

static std::vector<std::byte> sample_data(std::size_t n){
  std::vector<std::byte> data(n);
  for(std::size_t i=0;i<n;++i) data[i]=std::byte((i*37u + 11u) & 0xFFu);
  return data;
}

static std::vector<std::byte> incompressible_data(std::size_t n){
  std::vector<std::byte> data(n);
  std::uint32_t x = 0x12345678u;
  for(std::size_t i = 0; i < n; ++i) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    data[i] = std::byte(x & 0xFFu);
  }
  return data;
}

static std::vector<std::byte> partially_compressible_data(std::size_t n){
  std::vector<std::byte> data(n, std::byte{0});
  auto noise = incompressible_data(n / 2);
  std::copy(noise.begin(), noise.end(), data.begin());
  return data;
}

static void write_file(const std::filesystem::path& path, std::span<const std::byte> data){
  std::ofstream f(path, std::ios::binary|std::ios::trunc);
  f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

static KnownFile known_file_for(const std::filesystem::path& path, std::span<const std::byte> data){
  KnownFile f;
  auto h = hash_bytes(data);
  f.hash = h.file_hash;
  f.part_hashes = std::move(h.part_hashes);
  f.aich_root = aich_hash_bytes(data);
  f.name = path.filename().string();
  f.path = path;
  f.size = data.size();
  return f;
}

TEST(UploadSession, IpFilterRejectsRemoteBeforeHandshake) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    KnownFileDB db;
    auto filter = std::make_shared<ed2k::infra::IPFilter>();
    filter->add(ed2k::infra::IPRange{
        .start = *IPv4::from_dotted("127.0.0.1"),
        .end = *IPv4::from_dotted("127.0.0.1"),
        .level = 200,
        .name = "loopback",
    });

    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
      auto [accept_ec, socket] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      EXPECT_FALSE(accept_ec);
      if (accept_ec) {
        co_return;
      }
      UploadSession session(std::move(socket), db, hello("server"));
      session.set_ip_filter(filter, 127);
      auto r = co_await session.run(200ms);
      EXPECT_FALSE(r.has_value());
      if (!r) {
        EXPECT_EQ(r.error(), make_error_code(errc::ip_filtered));
      }
      co_return;
    }, asio::detached);

    tcp::socket client(rt.context());
    auto [connect_ec] = co_await client.async_connect(
        tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), acceptor.local_endpoint().port()),
        asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(connect_ec);
    co_return;
  });
}

TEST(UploadSession, EncryptedNegotiatedInboundStreamReadsAndWritesPackets) {
  net::IoRuntime rt;
  // P1 统一分诊: 混淆身份配置在 listener 级(TriageConfig), accept_peer 在分诊器读到对端 HELLO
  // 后才返回 —— 客户端必须一口气完成加密握手 + 发 HELLO(修复前"等 accept 返回再发 HELLO"的
  // 时序在新模型下是死锁: accept 在等 HELLO, 客户端在等 accept)。
  peer::TriageConfig tc; tc.local_hash = hello("server").user_hash;
  auto listener = InboundListener::create(rt.executor(), 0, std::move(tc));
  KnownFileDB db;
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void> {
    auto accepted = co_await listener->accept_peer(2s, std::nullopt);
    if (!accepted) co_return;
    UploadSession session(std::move(*accepted), db, hello("server"));
    (void)co_await session.run(2s);
    co_return;
  }, asio::detached);

  run_coro(rt, [&]() -> asio::awaitable<void> {
    net::EncryptedStreamSocket client(rt.executor());
    auto connected = co_await client.connect(*IPv4::from_dotted("127.0.0.1"),
                                             listener->local_port(), 1s);
    EXPECT_TRUE(connected.has_value());
    if (!connected) co_return;
    auto negotiated = co_await client.handshake_initiator(hello("server").user_hash, 1s);
    EXPECT_TRUE(negotiated.has_value());
    if (!negotiated) co_return;

    net::Packet hello_packet;
    hello_packet.protocol = net::proto::eDonkey;
    hello_packet.opcode = op::HELLO;
    hello_packet.payload = encode_hello_packet(hello("encrypted-client"));
    EXPECT_TRUE((co_await client.send(hello_packet)).has_value());
    auto answer = co_await client.recv(1s);
    EXPECT_TRUE(answer.has_value());
    if (!answer) co_return;
    EXPECT_EQ(answer->opcode, op::HELLOANSWER);

    net::Packet request;
    request.protocol = net::proto::eDonkey;
    request.opcode = op::SETREQFILEID;
    request.payload = encode_set_req_file(FileHash{});
    EXPECT_TRUE((co_await client.send(request)).has_value());
    auto not_found = co_await client.recv(1s);
    EXPECT_TRUE(not_found.has_value());
    if (not_found) EXPECT_EQ(not_found->opcode, op::FILEREQANSNOFIL);
    client.close();
    co_return;
  });
}

static asio::awaitable<void> send_pkt(tcp::socket& s, std::uint8_t opcode, std::span<const std::byte> payload, std::uint8_t proto_val = ed2k::net::proto::eDonkey){
  ed2k::net::Packet p;
  p.protocol=proto_val;
  p.opcode=opcode;
  p.payload.assign(payload.begin(), payload.end());
  auto frame = ed2k::net::encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame), asio::as_tuple(asio::use_awaitable));
  (void)e; (void)n; co_return;
}

static asio::awaitable<ed2k::net::Packet> read_packet(tcp::socket& s){
  std::array<std::byte,5> hdr;
  auto [e1,n1] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)n1; if(e1) co_return ed2k::net::Packet{};
  auto h = ed2k::net::parse_header(hdr);
  if(!h) co_return ed2k::net::Packet{};
  std::vector<std::byte> body(h->size);
  auto [e2,n2] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)n2; if(e2) co_return ed2k::net::Packet{};
  auto pkt = ed2k::net::assemble(h->protocol, body);
  if(!pkt) co_return ed2k::net::Packet{};
  co_return std::move(*pkt);
}

TEST(UploadSession, AnswersFilenameStatusAndHashset){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 20000000;
  f.part_hashes = {
    *PartHash::from_hex("11111111111111111111111111111111"),
    *PartHash::from_hex("22222222222222222222222222222222")
  };
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"));
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto name = co_await c.request_filename(f.hash, 2s);
    EXPECT_TRUE(name.has_value()); if(!name) co_return;
    EXPECT_EQ(*name, "shared.bin");

    auto status = co_await c.request_file(f.hash, 2s);
    EXPECT_TRUE(status.has_value()); if(!status) co_return;
    EXPECT_TRUE(status->parts.empty());

    auto hashes = co_await c.request_hashset(f.hash, 2s);
    EXPECT_TRUE(hashes.has_value()); if(!hashes) co_return;
    EXPECT_EQ(*hashes, f.part_hashes);
    c.close();
    co_return;
  });
}

// F5: 我方对 OP_REQUESTSOURCES2 的答复必须有内容。
// 症状(修复前): 答复取自 KnownFile::sources, 而写入它的唯一入口 KnownFileDB::add_source 在生产
// 代码里**从来没有被调用过**(只有单测调过) —— 于是我方的源交换答复恒为空: 只向别人索取源,
// 从不回馈。ClientList::attach_source(专门为此存在的桥)同样从未被接线。
// 修复: UploadSession 接一个 ClientList, 每当对端就某个我们分享的文件发来
// REQUESTFILENAME/SETREQFILEID/HASHSETREQUEST(它正在向我们要这个文件, 因此它自己也是该文件的
// 一个源)就 upsert + attach_source。
// 用例: 对端 A 先请求文件(从而被登记), 对端 B 随后发 REQUESTSOURCES2 —— 必须收到含 A 的答复。
TEST(UploadSession, AnswersSourceExchangeWithPeersSeenAskingForTheFile){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.name = "shared.bin";
  f.size = 20000000;
  db.add(f);
  ed2k::infra::ClientList clients;

  // 两条连接依次由同一个 acceptor 接受: 第一条是"来要文件"的 A, 第二条是"来问源"的 B。
  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t port = acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(;;){
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      { boost::system::error_code ndc; sock.set_option(tcp::no_delay(true), ndc); }
      asio::co_spawn(rt.context(),
        [sock = std::move(sock), &db, &clients]() mutable -> asio::awaitable<void>{
          UploadSession session(std::move(sock), db, hello("server"));
          session.set_client_list(&clients);
          (void)co_await session.run(2s);
          co_return;
        }, asio::detached);
    }
  }, asio::detached);

  const auto a_hash = *UserHash::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  run_coro(rt, [&]() -> asio::awaitable<void>{
    {   // A: 握手 + 请求文件名 -> 应当被登记为该文件的一个源
      C2CConnection a(rt.executor());
      auto cr = co_await a.connect(*IPv4::from_dotted("127.0.0.1"), port, 2s);
      EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
      auto hs = co_await a.handshake(hello_with_hash("A", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 2s);
      EXPECT_TRUE(hs.has_value()); if(!hs) co_return;
      auto name = co_await a.request_filename(f.hash, 2s);
      EXPECT_TRUE(name.has_value());
      a.close();
    }
    {   // B: 握手 + 源交换 -> 答复里必须有 A
      C2CConnection b(rt.executor());
      auto cr = co_await b.connect(*IPv4::from_dotted("127.0.0.1"), port, 2s);
      EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
      auto hs = co_await b.handshake(hello_with_hash("B", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), 2s);
      EXPECT_TRUE(hs.has_value()); if(!hs) co_return;
      auto ans = co_await b.request_sources2(f.hash, 2s);
      EXPECT_TRUE(ans.has_value()); if(!ans) co_return;
      EXPECT_EQ(ans->sources.size(), 1u)
          << "our source-exchange answer must not be empty - add_source was never wired up before";
      if(ans->sources.size() != 1u) co_return;
      EXPECT_EQ(ans->sources[0].user_hash, a_hash);
      EXPECT_EQ(ans->sources[0].port, 4662);
      // 这条断言此前缺失, 正因如此 ClientList::source_for 把 IPv4 按 host 序(a 在高字节)存进
      // PeerSource::client_id 的 bug 才能一路走到线上: A 从 127.0.0.1 连来, 答复里必须是线上序
      // 0x0100007F; 写成 host 序会得到 0x7F000001, 对端 IPv4::from_wire 解出 1.0.0.127。
      EXPECT_EQ(ans->sources[0].client_id, 0x0100007Fu);
      EXPECT_EQ(IPv4::from_wire(ans->sources[0].client_id).to_dotted(), "127.0.0.1");
      b.close();
    }
    co_return;
  });
}

TEST(UploadSession, SendsRequestedBlockData){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(15000);
  auto path = temp_file("ed2k-upload-session-block.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto blocks = co_await c.request_blocks(f.hash, {1000,0,0}, {14000,0,0}, 2s);
    EXPECT_TRUE(blocks.has_value()); if(!blocks) co_return;
    EXPECT_EQ(blocks->size(), 1u); if(blocks->size() != 1u) co_return;
    EXPECT_EQ((*blocks)[0].start, 1000u);
    EXPECT_EQ((*blocks)[0].end, 14000u);
    std::vector<std::byte> expected(data.begin()+1000, data.begin()+14000);
    EXPECT_EQ((*blocks)[0].data, expected);
    c.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

// F5 (P0): >4GiB 文件的下载方发的是 OP_REQUESTPARTS_I64(0xA3, 6 个 u64 偏移)。修复前 handle()
// 只判 OP_REQUESTPARTS(0x47), 这类请求被整包忽略 —— 对端只能干等到超时, 把我们当成死源。
// 反向也一并覆盖: 应答仍按每包实际偏移选宽(本例偏移都 <4GiB, 故回窄 opcode), 而客户端必须
// 逐帧接受该宽度而不是按"我请求时用的是 I64"锁定 —— 这正是 accumulate_blocks 的 F5 修复。
TEST(UploadSession, ServesRequestPartsI64AndClientAcceptsNarrowFrames){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(15000);
  auto path = temp_file("ed2k-upload-session-block-i64.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto blocks = co_await c.request_blocks_i64(f.hash, {1000,0,0}, {14000,0,0}, 2s);
    EXPECT_TRUE(blocks.has_value()); if(!blocks) co_return;
    EXPECT_EQ(blocks->size(), 1u); if(blocks->size() != 1u) co_return;
    EXPECT_EQ((*blocks)[0].start, 1000u);
    EXPECT_EQ((*blocks)[0].end, 14000u);
    std::vector<std::byte> expected(data.begin()+1000, data.begin()+14000);
    EXPECT_EQ((*blocks)[0].data, expected);
    c.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, SplitsSendingPartFramesAtAMuleChunkSize){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(25000);
  auto path = temp_file("ed2k-upload-session-split.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello_without_compression("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {25000,0,0}));

    auto p1 = co_await read_packet(s);
    auto p2 = co_await read_packet(s);
    auto p3 = co_await read_packet(s);
    EXPECT_EQ(p1.opcode, op::SENDINGPART);
    EXPECT_EQ(p2.opcode, op::SENDINGPART);
    EXPECT_EQ(p3.opcode, op::SENDINGPART);
    auto b1 = decode_sending_part(p1.payload);
    auto b2 = decode_sending_part(p2.payload);
    auto b3 = decode_sending_part(p3.payload);
    EXPECT_TRUE(b1.has_value()); if(!b1) co_return;
    EXPECT_TRUE(b2.has_value()); if(!b2) co_return;
    EXPECT_TRUE(b3.has_value()); if(!b3) co_return;
    EXPECT_EQ(b1->start, 0u);
    EXPECT_EQ(b1->end, 10240u);
    EXPECT_EQ(b2->start, 10240u);
    EXPECT_EQ(b2->end, 20480u);
    EXPECT_EQ(b3->start, 20480u);
    EXPECT_EQ(b3->end, 25000u);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, SendsCompressedPartWhenCompressionSavesBytes){
  ed2k::net::IoRuntime rt;
  std::vector<std::byte> data(25000, std::byte{0});
  auto path = temp_file("ed2k-upload-session-compressed.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {25000,0,0}));

    auto p = co_await read_packet(s);
    EXPECT_EQ(p.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(p.opcode, op::COMPRESSEDPART);
    auto block = decode_compressed_part(p.payload);
    EXPECT_TRUE(block.has_value()); if(!block) co_return;
    EXPECT_EQ(block->hash, f.hash);
    EXPECT_EQ(block->start, 0u);
    EXPECT_EQ(block->end, data.size());
    EXPECT_EQ(block->data, data);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, SplitsCompressedPartFramesAtAMuleChunkSize){
  ed2k::net::IoRuntime rt;
  auto data = partially_compressible_data(50000);
  auto path = temp_file("ed2k-upload-session-compressed-split.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {static_cast<std::uint32_t>(data.size()),0,0}));

    std::vector<std::byte> compressed;
    std::optional<std::uint32_t> compressed_size;
    std::size_t frame_count = 0;
    while(true) {
      auto p = co_await read_packet(s);
      EXPECT_EQ(p.protocol, ed2k::net::proto::eMule);
      EXPECT_EQ(p.opcode, op::COMPRESSEDPART);
      auto seg = decode_compressed_part_segment(p.payload);
      EXPECT_TRUE(seg.has_value()); if(!seg) co_return;
      EXPECT_EQ(seg->hash, f.hash);
      EXPECT_EQ(seg->start, 0u);
      if(!compressed_size) compressed_size = seg->compressed_size;
      EXPECT_EQ(seg->compressed_size, *compressed_size);
      compressed.insert(compressed.end(), seg->data.begin(), seg->data.end());
      ++frame_count;
      if(compressed.size() >= *compressed_size) break;
    }

    EXPECT_GT(frame_count, 1u);
    EXPECT_TRUE(compressed_size.has_value()); if(!compressed_size) co_return;
    EXPECT_EQ(compressed.size(), *compressed_size);
    ed2k::codec::ByteWriter w;
    w.hash16(f.hash);
    w.u32(0);
    w.u32(*compressed_size);
    w.blob(compressed);
    auto block = decode_compressed_part(w.take());
    EXPECT_TRUE(block.has_value()); if(!block) co_return;
    EXPECT_EQ(block->data, data);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, SendsUncompressedPartWhenCompressionDoesNotShrink){
  ed2k::net::IoRuntime rt;
  auto data = incompressible_data(4096);
  auto path = temp_file("ed2k-upload-session-no-compression-benefit.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {4096,0,0}));

    auto p = co_await read_packet(s);
    EXPECT_EQ(p.protocol, ed2k::net::proto::eDonkey);
    EXPECT_EQ(p.opcode, op::SENDINGPART);
    auto block = decode_sending_part(p.payload);
    EXPECT_TRUE(block.has_value()); if(!block) co_return;
    EXPECT_EQ(block->data, data);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, AnswersAichMasterHashRequest){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(4096);
  auto path = temp_file("ed2k-upload-session-aich.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto master = co_await c.request_aich_master_hash(f.hash, 2s);
    EXPECT_TRUE(master.has_value()); if(!master) co_return;
    EXPECT_EQ(*master, f.aich_root);
    c.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, AnswersAichRecoveryRequest){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(AICH_BLOCK_SIZE * 3);
  auto path = temp_file("ed2k-upload-session-aich-recovery.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto proof = co_await c.request_aich_proof(f.hash, f.aich_root, 0, 2s);
    EXPECT_TRUE(proof.has_value()); if(!proof) co_return;
    ed2k::download::AICHChecker checker{f.aich_root, f.size};
    std::span<const std::byte> block0(data.data(), AICH_BLOCK_SIZE);
    std::span<const std::byte> block2(data.data() + AICH_BLOCK_SIZE * 2, AICH_BLOCK_SIZE);
    EXPECT_TRUE(checker.verify_block(0, 0, block0, proof->hashes));
    EXPECT_TRUE(checker.verify_block(0, 2, block2, proof->hashes));
    c.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, AcceptsStartUploadWhenQueueSlotAvailable){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::ACCEPTUPLOADREQ);
    EXPECT_TRUE(ans.payload.empty());
    s.close();
    co_return;
  });
}

// STARTUPLOADREQ 命中已知文件时应累加该文件的请求计数
TEST(UploadSession, StartUploadReqIncrementsRequestCount){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::ACCEPTUPLOADREQ);
    s.close();
    co_return;
  });
  EXPECT_EQ(db.request_count(f.hash), 1u);
}

TEST(UploadSession, QueuesStartUploadWhenSlotsAreFull){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  queue.enqueue(*UserHash::from_hex("ffffffffffffffffffffffffffffffff"), f.hash);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::QUEUERANKING);
    // F3 (P0): 必须是 OP_EMULEPROT 标记 + 12 字节载荷 —— aMule 只在 ProcessExtPacket 里认这个
    // opcode 并强校验 size==12; 修复前我们发的是 eDonkey 标记 + 2 字节, 会让真实 aMule 对端在
    // ReadString() 上抛 CEOFException 并把连接断掉(即"进了我们队列的对端全都掉线")。
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.payload.size(), 12u);
    auto rank = decode_queue_ranking(ans.payload);
    EXPECT_TRUE(rank.has_value());
    if(!rank) co_return;
    EXPECT_EQ(*rank, 1u);
    s.close();
    co_return;
  });
}

// 上传队列(active+queued)都已达容量上限时, 新对端的 STARTUPLOADREQ 不被追加进等待队列。
// 【这条用例此前断言的是 QUEUEFULL(0xC5/0x93), 那个期望是错的】: eMule 的 **TCP** 命名空间里
// 0x93 是 OP_MULTIPACKETANSWER, 真实 aMule 收到空载荷的 0xC5/0x93 会在 ProcessExtPacket 里对它
// ReadHash() 抛 CEOFException, 记一次非法包并断开 —— 我们本想说"队列满了你换个源吧", 对端听到的
// 却是一个畸形包。OP_QUEUEFULL 只存在于 UDP reask 应答里(那条路在 session.cpp, 不受本改动影响)。
// 现在的期望: 回 OP_QUEUERANKING(eMule 标记 + 12 字节), 排名取队尾估计值 = 当前排队人数 + 1。
TEST(UploadSession, RespondsQueueRankingWhenUploadQueueAtCapacity){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1, nullptr, nullptr, /*max_queued=*/1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  // 预先占满槽位(1)+排队队列(1), 让下面测试用的第三个请求方撞到容量上限。
  queue.enqueue(*UserHash::from_hex("ffffffffffffffffffffffffffffffff"), f.hash);
  queue.enqueue(*UserHash::from_hex("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"), f.hash);
  ASSERT_EQ(queue.queued_size(), 1u);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::QUEUERANKING);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.payload.size(), 12u);
    auto rank = decode_queue_ranking(ans.payload);
    EXPECT_TRUE(rank.has_value()); if(!rank) co_return;
    // 队里已有 1 人 -> 队尾估计值 2。不能回 0: 0 在 eMule 语义里是"马上轮到你"。
    EXPECT_EQ(*rank, 2u);
    s.close();
    co_return;
  });
}

// P2c A8: 上传会话应答对端(下载方)发来的 EMULEINFO, 通告构造时配置的 udp_reask_port——供下载方
// 捕获后据此对我方发 UDP REASKFILEPING(见 download.cpp::setup_source_phase 对 mule_info.udp_port
// 的既有捕获逻辑)。
TEST(UploadSession, AnswersEmuleInfoWithConfiguredUdpReaskPort){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue, nullptr, nullptr,
                          /*udp_reask_port=*/4672);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);
    MuleInfo mine;
    co_await send_pkt(s, op::EMULEINFO, encode_mule_info(mine), ed2k::net::proto::eMule);
    auto mule_ans = co_await read_packet(s);
    EXPECT_EQ(mule_ans.opcode, op::EMULEINFOANSWER);
    EXPECT_EQ(mule_ans.protocol, ed2k::net::proto::eMule);
    auto decoded = decode_mule_info(mule_ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->udp_port, 4672u);
    // EMULEINFO 不应打断后续正常请求(handle() 内实现为普通分支, 非阻塞式 pump_until 等待,
    // 见 upload_session.cpp 注释)——紧接着的 STARTUPLOADREQ 应正常得到应答。
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(*FileHash::from_hex("00000000000000000000000000000000")));
    auto not_found = co_await read_packet(s);
    EXPECT_EQ(not_found.opcode, op::FILEREQANSNOFIL);
    s.close();
    co_return;
  });
}

TEST(UploadSession, AcceptsQueuedPeerAfterSlotReleaseOnReask){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);

  tcp::acceptor acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const auto port = acceptor.local_endpoint().port();
  asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
    for(int i = 0; i < 2; ++i) {
      auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
      if(ec) co_return;
      asio::co_spawn(rt.context(), [&, s = std::move(sock)]() mutable -> asio::awaitable<void>{
        UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
        (void)co_await session.run(2s);
        co_return;
      }, asio::detached);
    }
    co_return;
  }, asio::detached);

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c1(rt.executor());
    auto cr1 = co_await c1.connect(*IPv4::from_dotted("127.0.0.1"), port, 2s);
    EXPECT_TRUE(cr1.has_value()); if(!cr1) co_return;
    auto hs1 = co_await c1.handshake(hello_with_hash("client-1", "11111111111111111111111111111111"), 2s);
    EXPECT_TRUE(hs1.has_value()); if(!hs1) co_return;
    auto up1 = co_await c1.start_upload(f.hash, 2s);
    EXPECT_TRUE(up1.has_value()); if(!up1) co_return;

    C2CConnection c2(rt.executor());
    auto cr2 = co_await c2.connect(*IPv4::from_dotted("127.0.0.1"), port, 2s);
    EXPECT_TRUE(cr2.has_value()); if(!cr2) co_return;
    auto hs2 = co_await c2.handshake(hello_with_hash("client-2", "22222222222222222222222222222222"), 2s);
    EXPECT_TRUE(hs2.has_value()); if(!hs2) co_return;
    // QUEUERANKING 现在是 start_upload 的成功结果(UploadQueued{rank}), 不再是致命错误——
    // 排队是 eD2k 协议的正常路径; c1 占用了唯一的槽位, c2 应排在队列第 1 位。
    auto queued = co_await c2.start_upload(f.hash, 2s);
    EXPECT_TRUE(queued.has_value()); if(!queued) co_return;
    auto* rank = std::get_if<UploadQueued>(&*queued);
    EXPECT_NE(rank, nullptr); if(!rank) co_return;
    EXPECT_EQ(rank->rank, 1u);

    c1.close();
    asio::steady_timer t(rt.context());
    t.expires_after(20ms);
    co_await t.async_wait(asio::use_awaitable);

    auto accepted = co_await c2.start_upload(f.hash, 2s);
    EXPECT_TRUE(accepted.has_value());
    c2.close();
    co_return;
  });
}

// W3-1: 排队条目不再与 TCP 连接同寿。真实 eMule/aMule 的下载方拿到 OP_QUEUERANKING 之后按惯例
// 就断开 TCP(空闲即断), 之后靠 UDP OP_REASKFILEPING 保住位置, 上传方用 MAX_PURGEQUEUETIME(1h)
// 清逐。修复前会话的每条退出路径都无条件 queue_->remove(), 于是这类对端(也就是绝大多数真实
// eMule)一断开就被除名, 它后续的 UDP re-ask 必然 find_queued 落空 —— 我方分享的文件对它几乎
// 永远不会开始上传。
// 本用例走生产路径本身: 真的建连、真的拿到 QUEUERANKING、真的关掉 socket, 等会话协程收尾之后
// 断言队列条目仍在, 且仍能被 (来源 IP, file_hash) 反查到 —— 后者正是 UDP reask 应答的查表口径。
TEST(UploadSession, KeepsQueuedEntryAfterPeerDisconnects){
  // UploadQueue 必须比 IoRuntime 活得久: 槽位归还是协程局部量的析构行为(UploadSlotGuard),
  // 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起, 帧要到 io_context 析构才
  // 销毁, 那一刻守卫会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  // 预先占满唯一槽位, 让被测对端一定拿到 QUEUERANKING 而不是 ACCEPTUPLOADREQ。
  queue.enqueue(*UserHash::from_hex("ffffffffffffffffffffffffffffffff"), f.hash);
  const auto client_hash = *UserHash::from_hex("11111111111111111111111111111111");

  bool session_done = false;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    session_done = true;
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello_with_hash("client", "11111111111111111111111111111111")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::QUEUERANKING);
    EXPECT_EQ(queue.rank(client_hash), 1u);
    if(queue.rank(client_hash) != 1u) co_return;

    s.close();   // 对端拿到排名就断开 —— eMule/aMule 的常态
    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && !session_done; ++i){
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_TRUE(session_done) << "upload session did not exit after the peer closed the socket";
    // 再多等几拍: run() 的协程帧(以及帧里的槽位守卫)在 session_done 置位之后才最终销毁。
    for(int i = 0; i < 5; ++i){
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }

    EXPECT_EQ(queue.rank(client_hash), 1u)
        << "queued entry must outlive the peer's TCP connection (eMule keeps its place via UDP re-ask)";
    EXPECT_EQ(queue.queued_size(), 1u);
    auto found = queue.find_queued(*IPv4::from_dotted("127.0.0.1"), f.hash);
    EXPECT_TRUE(found.has_value())
        << "UDP REASKFILEPING lookup must still hit after the peer disconnected";
    if(found) EXPECT_EQ(*found, client_hash);
    co_return;
  });
}

TEST(UploadSession, ThrottlesSendingPartFrames){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(12000);
  auto path = temp_file("ed2k-upload-session-throttled.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);
  UploadBandwidthThrottler throttler(rt.executor(), 512000);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), nullptr, &throttler);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello_without_compression("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto start = std::chrono::steady_clock::now();
    auto blocks = co_await c.request_blocks(f.hash, {0,0,0}, {12000,0,0}, 2s);
    auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_TRUE(blocks.has_value()); if(!blocks) co_return;
    EXPECT_GE(elapsed, 10ms);
    c.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, AccountsUploadedBytesAfterSendingPart){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(1000);
  auto path = temp_file("ed2k-upload-session-credits.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);
  ClientCredits credits;
  const auto client_hash = *UserHash::from_hex("11111111111111111111111111111111");

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), nullptr, nullptr, &credits);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello_with_hash("client", "11111111111111111111111111111111"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;
    auto blocks = co_await c.request_blocks(f.hash, {100,0,0}, {600,0,0}, 2s);
    EXPECT_TRUE(blocks.has_value()); if(!blocks) co_return;
    c.close();
    co_return;
  });
  EXPECT_EQ(credits.uploaded(client_hash), 500u);
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(UploadSession, AnswersAskSharedFiles){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  db.add(f);

  auto self = hello("server");
  self.client_id = 0x0100007Fu;
  self.port = 4662;
  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, self, rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::ASKSHAREDFILES, {});
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::ASKSHAREDFILESANSWER);
    auto decoded = decode_shared_files_answer(ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->size(), 1u);
    if(decoded->size() != 1u) co_return;
    EXPECT_EQ((*decoded)[0].hash, f.hash);
    EXPECT_EQ((*decoded)[0].client_id, self.client_id);
    EXPECT_EQ((*decoded)[0].port, self.port);
    s.close();
    co_return;
  });
}

TEST(UploadSession, AnswersRequestSources2WithEmptySourceList){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTSOURCES2, encode_request_sources2(f.hash), ed2k::net::proto::eMule);
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::ANSWERSOURCES2);
    auto decoded = decode_answer_sources2(ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->hash, f.hash);
    EXPECT_TRUE(decoded->sources.empty());
    s.close();
    co_return;
  });
}

TEST(UploadSession, AnswersRequestSources2WithKnownSources){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  f.sources.push_back({
    0x0100007Fu,
    4662,
    0x0200007Fu,
    4661,
    *UserHash::from_hex("11111111111111111111111111111111"),
    0x03
  });
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTSOURCES2, encode_request_sources2(f.hash), ed2k::net::proto::eMule);
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::ANSWERSOURCES2);
    auto decoded = decode_answer_sources2(ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->hash, f.hash);
    EXPECT_EQ(decoded->sources.size(), 1u);
    if(decoded->sources.size() != 1u) co_return;
    EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
    EXPECT_EQ(decoded->sources[0].port, 4662u);
    EXPECT_EQ(decoded->sources[0].server_ip, 0x0200007Fu);
    EXPECT_EQ(decoded->sources[0].server_port, 4661u);
    EXPECT_EQ(decoded->sources[0].user_hash, *UserHash::from_hex("11111111111111111111111111111111"));
    EXPECT_EQ(decoded->sources[0].crypt_options, 0x03u);
    s.close();
    co_return;
  });
}

// 独立 OP_REQUESTSOURCES2(非 MULTIPACKET)载荷 = [version:1][options:2][hash:16]。此前这条分支
// 调 encode_answer_sources2 时不传 version, 走默认形参 4 —— 对端请求 v3 也照样回 v4 + 29 字节
// 条目。SOURCEEXCHANGE2_VERSION 上限为 2/3 的对端(较老 eMule / 第三方客户端)会按包内 version
// 校验条目宽度, 长度对不上就**整包丢弃**(我方自己的 decode_answer_sources2 同款逻辑, 对照
// aMule PartFile.cpp:2959-2984)。结果是我们攒起来的源表对这类对端等于没发, 且无从察觉。
// 40 行之上的 MULTIPACKET 分支一直是正确 clamp 的, 本用例要求独立分支同口径。
TEST(UploadSession, AnswersStandaloneRequestSources2WithRequestedVersion){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  f.sources.push_back({
    0x0100007Fu,
    4662,
    0x0200007Fu,
    4661,
    *UserHash::from_hex("11111111111111111111111111111111"),
    0x03
  });
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    ed2k::codec::ByteWriter req;
    req.u8(3);        // 对端上限 v3
    req.u16(0);       // options
    req.hash16(f.hash);
    co_await send_pkt(s, op::REQUESTSOURCES2, req.take(), ed2k::net::proto::eMule);

    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::ANSWERSOURCES2);
    // 应答的版本字节必须是对端请求的 3, 条目宽度也必须随之收窄到 28 字节(无 crypt_options)。
    EXPECT_EQ(ans.payload.size(), 1u + 16u + 2u + 28u);
    if(ans.payload.empty()) co_return;
    EXPECT_EQ(ans.payload[0], std::byte{3});
    auto decoded = decode_answer_sources2(ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->version, 3u);
    EXPECT_EQ(decoded->hash, f.hash);
    EXPECT_EQ(decoded->sources.size(), 1u);
    if(decoded->sources.size() != 1u) co_return;
    EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
    EXPECT_EQ(decoded->sources[0].port, 4662u);
    EXPECT_EQ(decoded->sources[0].user_hash, *UserHash::from_hex("11111111111111111111111111111111"));
    s.close();
    co_return;
  });
}

TEST(UploadSession, AnswersMultipacketRequestSources2WithKnownSources){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  f.sources.push_back({
    0x0100007Fu,
    4662,
    0x0200007Fu,
    4661,
    *UserHash::from_hex("11111111111111111111111111111111"),
    0x03
  });
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    ed2k::codec::ByteWriter req;
    req.hash16(f.hash);
    req.u8(op::REQUESTSOURCES2);
    req.u8(4);
    req.u16(0);
    co_await send_pkt(s, 0x92, req.take(), ed2k::net::proto::eMule);

    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::ANSWERSOURCES2);
    auto decoded = decode_answer_sources2(ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_EQ(decoded->hash, f.hash);
    EXPECT_EQ(decoded->sources.size(), 1u);
    if(decoded->sources.size() != 1u) co_return;
    EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
    EXPECT_EQ(decoded->sources[0].port, 4662u);
    EXPECT_EQ(decoded->sources[0].user_hash, *UserHash::from_hex("11111111111111111111111111111111"));
    s.close();
    co_return;
  });
}

TEST(UploadSession, AnswersPreviewRequestWithFirstFrame){
  net::IoRuntime rt;
  auto path = temp_file("ed2k_upload_preview.bin");
  auto data = sample_data(300 * 1024);
  write_file(path, data);

  KnownFileDB db;
  KnownFile f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    auto hello_ans = co_await read_packet(s);
    EXPECT_EQ(hello_ans.opcode, op::HELLOANSWER);

    co_await send_pkt(s, op::REQUESTPREVIEW, encode_preview_request(f.hash), ed2k::net::proto::eMule);
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::PREVIEWANSWER);
    auto preview = decode_preview_answer(ans.payload);
    EXPECT_TRUE(preview.has_value()) << (preview ? "" : preview.error().message());
    if(!preview) co_return;
    EXPECT_EQ(preview->hash, f.hash);
    EXPECT_EQ(preview->frames.size(), 1u);
    if(preview->frames.size() != 1u) co_return;
    EXPECT_EQ(preview->frames[0].size(), 256u * 1024u);
    EXPECT_EQ(preview->frames[0][0], data[0]);
    boost::system::error_code ignored; s.close(ignored);
    co_return;
  });
  std::filesystem::remove(path);
}

// 【这条用例此前断言的是"收到的 FILEDESC 被写进我方共享文件的元数据", 那个期望方向是反的】:
// OP_FILEDESC 是**文件持有者**在应答 OP_REQUESTFILENAME 时向请求方通告自己这份文件的
// rating/comment(eMule CUpDownClient::SendFileDesc 只在应答侧发, 收下它的是下载方, 存进的是它
// 正在下载的 CPartFile 的评论表)。本会话是持有者、对端是请求方 —— 按旧行为, 任意对端只要发一个
// FILEDESC 就能改写我们自己共享文件的评分与评论(known.met 落盘后长期留存)。
// 现在的期望: 收下即丢弃, 我方元数据纹丝不动, 且不影响后续请求的处理。
TEST(UploadSession, IgnoresPeerSuppliedFileDescForOurOwnSharedFile){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 1;
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::SETREQFILEID, encode_set_req_file(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::FILESTATUS);
    co_await send_pkt(s, op::FILEDESC, encode_file_desc(4, "verified source"));
    // FILEDESC 之后紧接一个正常请求: 收到它的应答即证明会话确实处理完了那条 FILEDESC(不是还没
    // 读到), 这条断言取代了旧用例里"轮询等 db 被改写"的等待。
    co_await send_pkt(s, op::REQUESTFILENAME, encode_request_filename(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::REQFILENAMEANSWER);
    boost::system::error_code ignored;
    s.shutdown(tcp::socket::shutdown_send, ignored);
    co_return;
  });

  const auto* updated = db.find(f.hash);
  ASSERT_NE(updated, nullptr);
  EXPECT_EQ(updated->rating, 0u) << "peer-supplied FILEDESC must not rewrite our own file metadata";
  EXPECT_EQ(updated->comment, "");
}

// P0-4: 上传槽/队列条目必须在 run() 的**一切**退出路径上归还, 不只是"对端关闭连接"那一条。
// 症状(修复前): queue_->remove() 在生产代码里只有一个调用点 —— recv_packet 返回 connection_closed
// 的分支。handle() 返回错误(最常见的形态: 对端在我们泵 SENDINGPART 期间 RST, send_packet 失败)
// 直接 co_return, 槽位就此永久泄漏; 攒满 max_upload_slots 次之后所有新请求只能排队, 而泄漏的
// 队首条目因晋升条件要求"队首本人再来轮询"永远不会兑现 —— 整条队列堵死到重启。
// 本用例用"截断的 REQUESTPARTS 载荷"确定性地触发 handle() 出错(decode 失败), 并**保持连接打开**,
// 以证明清理来自退出路径本身而不是 connection_closed 那条分支。
TEST(UploadSession, ReleasesUploadSlotWhenHandleFails){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  const auto client_hash = *UserHash::from_hex("11111111111111111111111111111111");

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello_with_hash("client", "11111111111111111111111111111111")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::ACCEPTUPLOADREQ);
    EXPECT_TRUE(queue.has_slot(client_hash));
    if(!queue.has_slot(client_hash)) co_return;

    std::vector<std::byte> truncated(4, std::byte{0});   // 连 16 字节 hash 都不够 -> decode 失败
    co_await send_pkt(s, op::REQUESTPARTS, truncated);

    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && queue.has_slot(client_hash); ++i) {
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(queue.has_slot(client_hash))
        << "upload slot leaked on the handle()-error exit path";
    s.close();
    co_return;
  });
}

// P0-4(第二条退出路径): 非排队态的 per-op 读超时同样必须归还槽位。
// 客户端拿到槽位后就此沉默, 会话在 run() 的 recv_packet 上超时并 co_return unexpected(timed_out)
// —— 修复前这条路径不做任何清理。
TEST(UploadSession, ReleasesUploadSlotWhenReadTimesOut){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  const auto client_hash = *UserHash::from_hex("11111111111111111111111111111111");

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(200ms);   // per-op 预算刻意取小, 让读超时快速发生
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello_with_hash("client", "11111111111111111111111111111111")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::ACCEPTUPLOADREQ);
    EXPECT_TRUE(queue.has_slot(client_hash));
    if(!queue.has_slot(client_hash)) co_return;

    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && queue.has_slot(client_hash); ++i) {
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(queue.has_slot(client_hash))
        << "upload slot leaked on the read-timeout exit path";
    s.close();
    co_return;
  });
}

// S3 领槽闭环: 服务器转达 OP_CALLBACKREQUESTED 时**我方是发起方** —— 拨出去、先发 OP_HELLO、读
// 对端的 HELLOANSWER, 握手在 C2CConnection 层就做完了(session.cpp::run_callback_dial)。这条连接
// 交给 run() 是走不通的: run() 是接受方语义, 会等一个永远不会来的 HELLO 直到超时, 我方 LowID 时
// 整条上传链路对所有 HighID 请求方因此都是断的。
// 本用例的客户端刻意**不发** HELLO, 直接发 STARTUPLOADREQ —— 复刻真实回连对端在 HELLOANSWER
// 之后的第一个包。同时覆盖 P0-4: 新入口必须与 run() 共用 QueueEntryGuard, 读超时退出也要归还
// 队列条目(peer_ 由 run_after_handshake 按传入的对端身份填好, 否则归还会静默失效)。
TEST(UploadSession, RunAfterHandshakeServesWithoutHelloAndReturnsQueueEntry){
  // UploadQueue 必须比 IoRuntime 活得久: 队列条目归还是协程局部量的析构行为(P0-4 的
  // QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "queued.bin";
  f.size = 1;
  db.add(f);
  const auto client_hash = *UserHash::from_hex("11111111111111111111111111111111");

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    // 200ms: 领槽后客户端沉默, 让读超时快速触发, 借此顺带验证退出路径归还队列条目。
    (void)co_await session.run_after_handshake(
        hello_with_hash("client", "11111111111111111111111111111111"), 200ms);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    // 刻意不发 HELLO —— 发起方握手已在拨号侧完成, 这里是握手之后的第一个真实请求。
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::ACCEPTUPLOADREQ)
        << "run_after_handshake must skip the acceptor handshake and enter the message loop";
    EXPECT_TRUE(queue.has_slot(client_hash))
        << "peer_ must be seeded from the supplied HelloInfo, otherwise enqueue keys on nothing";
    if(!queue.has_slot(client_hash)) co_return;

    asio::steady_timer timer(rt.context());
    for(int i = 0; i < 200 && queue.has_slot(client_hash); ++i) {
      timer.expires_after(10ms);
      co_await timer.async_wait(asio::use_awaitable);
    }
    EXPECT_FALSE(queue.has_slot(client_hash))
        << "upload slot leaked on the run_after_handshake exit path";
    s.close();
    co_return;
  });
}

// U1: 没有上传槽的对端发 OP_REQUESTPARTS 一个字节数据都拿不到。
// 症状(修复前): REQUESTPARTS 分支解码后只查文件存在性就开泵, 全程不问队列 —— 跳过
// OP_STARTUPLOADREQ 直接发 REQUESTPARTS 就能拿全速数据(leech mod 的标准手法), max_upload_slots /
// 排队公平性 / 限速语义全部作废。
// 用例同时覆盖正向: 补发 STARTUPLOADREQ 拿到槽位之后, 同一条 REQUESTPARTS 必须正常出数据。
TEST(UploadSession, RefusesRequestPartsWithoutUploadSlot){
  // UploadQueue 必须比 IoRuntime 活得久: UploadSession::run 的队列条目归还是协程局部量的析构行为
  // (P0-4 的 QueueEntryGuard), 而 MockPeer::serve 是 detached 协程 —— run_coro 结束时它仍挂起,
  // 帧要到 io_context 析构才销毁, 那一刻 guard 会回头触碰这个队列。
  UploadQueue queue(1);
  ed2k::net::IoRuntime rt;
  auto data = sample_data(12000);
  auto path = temp_file("ed2k-upload-session-no-slot.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor(), &queue);
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    auto client = hello_without_compression("client");
    client.user_hash = *UserHash::from_hex("11111111111111111111111111111111");
    co_await send_pkt(s, op::HELLO, encode_hello_packet(client));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    // 未持槽: 唯一的应答是 QUEUERANKING, 不能有任何 SENDINGPART/COMPRESSEDPART。
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {12000,0,0}));
    auto refused = co_await read_packet(s);
    EXPECT_EQ(refused.opcode, op::QUEUERANKING);
    EXPECT_EQ(refused.protocol, ed2k::net::proto::eMule);
    EXPECT_NE(refused.opcode, op::SENDINGPART);
    EXPECT_NE(refused.opcode, op::COMPRESSEDPART);

    // 紧接着的 ACCEPTUPLOADREQ 必须是流里的下一个包 —— 中间若混进任何数据帧, 这条断言就会失败。
    co_await send_pkt(s, op::STARTUPLOADREQ, encode_start_upload(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::ACCEPTUPLOADREQ);

    // 持槽之后同一请求正常出数据。
    co_await send_pkt(s, op::REQUESTPARTS, encode_request_parts(f.hash, {0,0,0}, {12000,0,0}));
    auto served = co_await read_packet(s);
    EXPECT_EQ(served.opcode, op::SENDINGPART);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

// AICH 服务失败(这里: 对端请求的 master 与我方不符)必须回**只含 file_hash 的 16 字节
// OP_AICHANSWER**, 并且**不断链**。修复前这条路 co_return unexpected(hash_mismatch), run() 据此
// 把整条连接打掉 —— 该对端正在进行的排队/下载一起作废。
// 对照 eMule ProcessExtPacket(OP_AICHREQUEST) 收尾的 16 字节应答。
TEST(UploadSession, AnswersAichFailureOnMasterMismatchAndKeepsConnection){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(AICH_BLOCK_SIZE * 3);
  auto path = temp_file("ed2k-upload-session-aich-mismatch.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    const auto wrong_master = *AICHHash::from_base32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    co_await send_pkt(s, op::AICHREQUEST, encode_aich_request(f.hash, wrong_master, 0), ed2k::net::proto::eMule);
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::AICHANSWER);
    EXPECT_EQ(ans.payload.size(), 16u);
    auto recovery = decode_aich_answer(ans.payload);
    EXPECT_TRUE(recovery.has_value()); if(!recovery) co_return;
    EXPECT_TRUE(recovery->failed);
    EXPECT_TRUE(recovery->hashes.empty());

    // 连接还在: 后续请求照常得到应答。
    co_await send_pkt(s, op::REQUESTFILENAME, encode_request_filename(f.hash));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::REQFILENAMEANSWER);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

// P0-3(上传侧): file_size <= AICH_BLOCK_SIZE(EMBLOCKSIZE) 的文件整棵 AICH 树退化成"只有根",
// 唯一的叶就是 master 本身(ident==1)。这种 recovery data 是非法的(接收方视 identifier==1 为非法
// 而整包拒收; eMule CAICHHashSet::CreatePartRecoveryData 在 nDataSize<=EMBLOCKSIZE 时 return
// false, 根本不生成), 修复前我们照发不误。即使 master 完全对得上, 也必须回 16 字节失败应答。
TEST(UploadSession, AnswersAichFailureForFileSmallerThanOneAichBlock){
  ed2k::net::IoRuntime rt;
  auto data = sample_data(4096);            // < AICH_BLOCK_SIZE
  auto path = temp_file("ed2k-upload-session-aich-tiny.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    co_await send_pkt(s, op::AICHREQUEST, encode_aich_request(f.hash, f.aich_root, 0), ed2k::net::proto::eMule);
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.protocol, ed2k::net::proto::eMule);
    EXPECT_EQ(ans.opcode, op::AICHANSWER);
    EXPECT_EQ(ans.payload.size(), 16u)
        << "must not ship a recovery packet whose only leaf carries the illegal ident==1";
    auto recovery = decode_aich_answer(ans.payload);
    EXPECT_TRUE(recovery.has_value()); if(!recovery) co_return;
    EXPECT_TRUE(recovery->failed);
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

// 单个请求区间的长度上限是 EMBLOCKSIZE(184320)。修复前零校验: 一条 (0, file_size) 请求就能让我们
// 对一个 GB 级共享文件做单次全量读盘 + 等大内存分配(+ 声明支持压缩时再来一遍 zlib)。
// 超限区间截断到上限: 本例请求 184320+20000 字节, 只应收到恰好 184320 字节。
TEST(UploadSession, ClampsRequestedPartLengthToEmuleBlockSize){
  ed2k::net::IoRuntime rt;
  const std::size_t oversized = AICH_BLOCK_SIZE + 20000;
  auto data = sample_data(oversized);
  auto path = temp_file("ed2k-upload-session-clamp.bin");
  write_file(path, data);
  KnownFileDB db;
  auto f = known_file_for(path, data);
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello_without_compression("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::REQUESTPARTS,
                      encode_request_parts(f.hash, {0,0,0}, {static_cast<std::uint32_t>(oversized),0,0}));

    std::uint64_t received = 0;
    while(received < AICH_BLOCK_SIZE) {
      auto p = co_await read_packet(s);
      EXPECT_EQ(p.opcode, op::SENDINGPART);
      if(p.opcode != op::SENDINGPART) co_return;
      auto block = decode_sending_part(p.payload);
      EXPECT_TRUE(block.has_value()); if(!block) co_return;
      EXPECT_EQ(block->start, received);
      received = block->end;
    }
    EXPECT_EQ(received, static_cast<std::uint64_t>(AICH_BLOCK_SIZE));

    // 下一个包必须是文件名应答 —— 若截断没生效, 这里读到的会是第 19 个 SENDINGPART。
    co_await send_pkt(s, op::REQUESTFILENAME, encode_request_filename(f.hash));
    auto next = co_await read_packet(s);
    EXPECT_EQ(next.opcode, op::REQFILENAMEANSWER)
        << "served more than EMBLOCKSIZE bytes for a single requested range";
    s.close();
    co_return;
  });
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

// 单 part 文件(size < PART_SIZE)的 hashset 条目数必须是 0: eMule 建表时
// `if (m_hashlist.GetCount() == 1) m_hashlist.RemoveAll()` —— 单 part 文件的 part hash 就是文件
// hash 本身。修复前这里有两个错: part_hashes 为空就一个字节都不回(对端干等到超时), 而我方
// KnownFileDB 恰好给单 part 文件存了 1 条 part hash, 于是又会发出 count==1 的非标应答。
// 判据见 upload_session.cpp HASHSETREQUEST 分支的注释。
// size 恰为 PART_SIZE 的文件不属于本用例: 那时 count 是 2(空尾 part MD4("")), 走多 part 分支。
TEST(UploadSession, AnswersHashsetWithZeroCountForSinglePartFile){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "single-part.bin";
  f.size = 1000;                                    // 远小于 PART_SIZE
  f.part_hashes = { *PartHash::from_hex("11111111111111111111111111111111") };
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);
    co_await send_pkt(s, op::HASHSETREQUEST, encode_hashset_request(f.hash));
    auto ans = co_await read_packet(s);
    EXPECT_EQ(ans.opcode, op::HASHSETANSWER) << "single-part files must still get an answer";
    EXPECT_EQ(ans.payload.size(), 18u);            // hash16 + u16(0), 没有 part hash
    auto decoded = decode_hashset_answer(f.hash, ans.payload);
    EXPECT_TRUE(decoded.has_value()); if(!decoded) co_return;
    EXPECT_TRUE(decoded->empty());
    s.close();
    co_return;
  });
}

// MULTIPACKET_EXT 的 u64 声明大小必须与本地文件比对: ed2k hash 相同而大小不同的文件真实存在
// (截断/补零的伪造文件), 照着我们自己的大小去答, 对端会把两份文件混成一份。修复前这个字段解析
// 出来就被丢弃。
TEST(UploadSession, RejectsMultipacketExtWithMismatchedFileSize){
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "shared.bin";
  f.size = 20000000;
  db.add(f);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.disk_executor());
    (void)co_await session.run(2s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    tcp::socket s(rt.context());
    auto [ec] = co_await s.async_connect(tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), peer.port()), asio::as_tuple(asio::use_awaitable));
    EXPECT_FALSE(ec); if(ec) co_return;
    co_await send_pkt(s, op::HELLO, encode_hello_packet(hello("client")));
    EXPECT_EQ((co_await read_packet(s)).opcode, op::HELLOANSWER);

    ed2k::codec::ByteWriter bad;
    bad.hash16(f.hash);
    bad.u64(f.size + 1);                     // 声明大小与本地文件不符
    bad.u8(op::REQUESTFILENAME);
    co_await send_pkt(s, op::MULTIPACKET_EXT, bad.take(), ed2k::net::proto::eMule);
    auto refused = co_await read_packet(s);
    EXPECT_EQ(refused.opcode, op::FILEREQANSNOFIL);

    ed2k::codec::ByteWriter good;
    good.hash16(f.hash);
    good.u64(f.size);
    good.u8(op::REQUESTFILENAME);
    co_await send_pkt(s, op::MULTIPACKET_EXT, good.take(), ed2k::net::proto::eMule);
    auto served = co_await read_packet(s);
    EXPECT_EQ(served.opcode, op::REQFILENAMEANSWER);
    s.close();
    co_return;
  });
}

// === P1(.part 参与分享): 下载中的文件对外供块 ===
// 修复前的症状: KnownFileDB 只有"完整文件"一张表, handle() 里每一处 files_.find() 未命中就答
// OP_FILEREQANSNOFIL —— 我方对**正在下载的那个文件**在整个 swarm 里的上传贡献恒为 0。既减少
// 全网源数, 也拿不到互惠 credit, 而对端恰恰就是我们的源。
// 本用例走完整条上传侧生产路径, 且可服务位图来自**真实的 MD4 校验**(PartFile 对一个只落了
// part 0 的数据文件做逐 part 回读校验), 而不是测试手搓一个 available_parts —— 后者锁不住
// "未校验的字节绝不放行"这条不变量: 手搓的位图与实现同源, 实现放宽了测试也跟着放宽。
TEST(UploadSession, ServesVerifiedPartsOfPartialFileAndRefusesTheRest){
  const std::uint64_t total = PART_SIZE + 5000;      // 2 个数据 part: part0 满, part1 只有 5000 字节
  const auto full = sample_data(static_cast<std::size_t>(total));
  const auto hashes = hash_bytes(full);
  ASSERT_EQ(hashes.part_hashes.size(), 2u);

  const auto path = temp_file("ed2k_upload_partial_share.bin");
  const auto met_path = std::filesystem::path(path.string() + ".part.met");
  std::filesystem::remove(path);
  std::filesystem::remove(met_path);
  // 只写 part 0: 数据文件在 part 1 处被截断, PartFile 的逐 part 回读校验因此只会通过 part 0。
  write_file(path, std::span<const std::byte>(full).first(static_cast<std::size_t>(PART_SIZE)));

  // PartFile 放在自己的作用域里: 它持有数据文件的写句柄, Windows 上句柄未释放时 remove 会失败。
  // 位图一旦取出就与它解耦(KnownFile 是值), 上传侧本来也只按 path 另开只读句柄。
  tl::expected<KnownFile, std::error_code> partial =
      tl::unexpected(make_error_code(errc::no_needed_parts));
  {
    ed2k::download::PartFile pf(path, total, hashes.file_hash, hashes.part_hashes);
    ASSERT_EQ(pf.verified_parts(), (std::vector<bool>{true, false}));
    partial = pf.to_partial_known_file();
  }
  ASSERT_TRUE(partial.has_value());

  // UploadQueue 必须声明在 IoRuntime **之前**: MockPeer::serve 是 detached 协程, run_coro 返回时
  // 它仍挂起, 协程帧要到 IoRuntime 析构才销毁, 而槽位归还是 QueueEntryGuard 的析构行为
  // (P0-4)——反过来声明会在退出时访问已析构的队列。
  UploadQueue queue{2};
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  db.upsert_partial(*partial);
  ASSERT_EQ(db.find(hashes.file_hash), nullptr);              // 完整文件表里刻意没有它
  ASSERT_NE(db.find_partial(hashes.file_hash), nullptr);

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.executor(), &queue);
    (void)co_await session.run(3s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    // 关掉压缩: 本用例要逐字节比对发出去的数据, 压缩路径另有专门用例覆盖。
    auto hs = co_await c.handshake(hello_without_compression("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    // (a) 不再是 FILEREQANSNOFIL(那会让 request_file 以错误返回) + (b) 位图是真实的可服务集合
    auto status = co_await c.request_file(hashes.file_hash, 2s);
    EXPECT_TRUE(status.has_value()) << (status ? "" : status.error().message());
    if(!status) co_return;
    EXPECT_EQ(status->parts, (std::vector<bool>{true, false}));

    // hashset 照发: 没有它对端无法校验从我们这儿拿到的 part, 那些字节对它就是不可用的。
    auto hashset = co_await c.request_hashset(hashes.file_hash, 2s);
    EXPECT_TRUE(hashset.has_value()); if(!hashset) co_return;
    EXPECT_EQ(*hashset, hashes.part_hashes);

    auto slot = co_await c.start_upload(hashes.file_hash, 2s);
    EXPECT_TRUE(slot.has_value()); if(!slot) co_return;
    EXPECT_TRUE(std::holds_alternative<UploadAccepted>(*slot));

    // (c) 已校验区间能取到**真数据**(逐字节比对, 而不是只看长度: 修复前的无条件按 path 读会
    //     把文件空洞当数据发出去, 长度检查恰好发现不了)。
    // 具名 array: GCC 13 对协程内 co_await f({花括号列表}) 会 ICE(见 part_file 相关注释)。
    std::array<std::uint32_t,3> ok_starts{0u, 0u, 0u};
    std::array<std::uint32_t,3> ok_ends{4096u, 0u, 0u};
    auto served = co_await c.request_blocks(hashes.file_hash, ok_starts, ok_ends, 2s);
    EXPECT_TRUE(served.has_value()) << (served ? "" : served.error().message());
    if(!served) co_return;
    EXPECT_EQ(served->size(), 1u);
    if(served->size() == 1u){
      EXPECT_EQ((*served)[0].data.size(), 4096u);
      EXPECT_TRUE(std::equal((*served)[0].data.begin(), (*served)[0].data.end(), full.begin()));
    }

    // (d) 未校验区间被拒: OP_OUTOFPARTREQS(下载侧映射为 errc::no_needed_parts)——不是断链、
    //     更不是一段读出来全是 0 的空洞数据。
    std::array<std::uint32_t,3> bad_starts{static_cast<std::uint32_t>(PART_SIZE), 0u, 0u};
    std::array<std::uint32_t,3> bad_ends{static_cast<std::uint32_t>(PART_SIZE) + 1000u, 0u, 0u};
    auto refused = co_await c.request_blocks(hashes.file_hash, bad_starts, bad_ends, 2s);
    EXPECT_FALSE(refused.has_value());
    if(!refused) EXPECT_EQ(refused.error(), make_error_code(errc::no_needed_parts));

    // AICH: 残缺文件算不出正确的树根, 走既有的失败应答(只含 file_hash 的 16 字节 OP_AICHANSWER),
    // 而不是断链、也不是拿零值 master 造一份假的 recovery data 让对端把好数据判成坏的。
    auto proof = co_await c.request_aich_proof(hashes.file_hash, AICHHash{}, 0, 2s);
    EXPECT_TRUE(proof.has_value()); if(!proof) co_return;
    EXPECT_TRUE(proof->failed);

    // 连接仍然是活的(以上每一次拒绝都没有打掉它), 再问一次文件名照常有答复。
    auto name = co_await c.request_filename(hashes.file_hash, 2s);
    EXPECT_TRUE(name.has_value());
    if(name) EXPECT_EQ(*name, path.filename().string());
    c.close();
    co_return;
  });

  std::error_code cleanup_ec;
  std::filesystem::remove(path, cleanup_ec);
  std::filesystem::remove(met_path, cleanup_ec);
}

// 完整文件的行为必须逐字节不变: available_parts 为空 = "整份都有", FILESTATUS 仍发 partcount==0
// 的空位图(eMule 对它的解读就是整份都有), 供块不经任何位图闸门。
// 这条是上面那条修复的护栏 —— 部分文件的闸门一旦误伤完整文件, 表现是所有正常分享突然开始
// 大面积回 OP_OUTOFPARTREQS, 而对端只会把我们当"暂时没块"的源静默降权, 很难归因。
TEST(UploadSession, CompleteFileStillAdvertisesEmptyBitfieldAndServesEverything){
  const auto data = sample_data(50000);
  const auto path = temp_file("ed2k_upload_complete_bitfield.bin");
  write_file(path, data);

  UploadQueue queue{2};
  ed2k::net::IoRuntime rt;
  KnownFileDB db;
  db.add(known_file_for(path, data));
  const auto hash = known_file_for(path, data).hash;

  ed2k::test::MockPeer peer(rt.context());
  peer.serve([&](tcp::socket s) -> asio::awaitable<void>{
    UploadSession session(std::move(s), db, hello("server"), rt.executor(), &queue);
    (void)co_await session.run(3s);
    co_return;
  });

  run_coro(rt, [&]() -> asio::awaitable<void>{
    C2CConnection c(rt.executor());
    auto cr = co_await c.connect(*IPv4::from_dotted("127.0.0.1"), peer.port(), 2s);
    EXPECT_TRUE(cr.has_value()); if(!cr) co_return;
    auto hs = co_await c.handshake(hello_without_compression("client"), 2s);
    EXPECT_TRUE(hs.has_value()); if(!hs) co_return;

    auto status = co_await c.request_file(hash, 2s);
    EXPECT_TRUE(status.has_value()); if(!status) co_return;
    EXPECT_TRUE(status->parts.empty());        // partcount == 0 = 完整文件

    auto slot = co_await c.start_upload(hash, 2s);
    EXPECT_TRUE(slot.has_value()); if(!slot) co_return;
    std::array<std::uint32_t,3> starts{40000u, 0u, 0u};
    std::array<std::uint32_t,3> ends{50000u, 0u, 0u};
    auto served = co_await c.request_blocks(hash, starts, ends, 2s);
    EXPECT_TRUE(served.has_value()) << (served ? "" : served.error().message());
    if(served && served->size() == 1u)
      EXPECT_TRUE(std::equal((*served)[0].data.begin(), (*served)[0].data.end(), data.begin() + 40000));
    c.close();
    co_return;
  });

  std::filesystem::remove(path);
}
