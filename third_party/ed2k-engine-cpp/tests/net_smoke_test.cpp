#include <gtest/gtest.h>
#include <boost/asio.hpp>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
#include <zlib.h>
#include "ed2k/core/hash.hpp"
#include "ed2k/net/packet.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "net/inflate.hpp"
TEST(NetSmoke, AsioContextRuns){
  boost::asio::io_context ctx;
  bool ran=false;
  boost::asio::post(ctx, [&]{ ran=true; });
  ctx.run();
  EXPECT_TRUE(ran);
}

namespace {
// 结构化、可压缩的载荷: 与线上真正要压的东西同形(重复的 tag/端点序列), 不是随机字节。
std::vector<std::byte> compressible_payload(std::size_t n){
  std::vector<std::byte> v(n);
  for(std::size_t i = 0; i < n; ++i) v[i] = static_cast<std::byte>((i / 7) % 11);
  return v;
}
}

TEST(NetInflate, DeflateLevel1RoundTrip){
  const auto in = compressible_payload(4096);
  const auto packed = ed2k::net::zlib_deflate_level1(in);
  ASSERT_FALSE(packed.empty());
  EXPECT_LT(packed.size(), in.size());
  auto back = ed2k::net::zlib_inflate(packed, ed2k::net::MAX_PACKET_SIZE);
  ASSERT_TRUE(back.has_value());
  EXPECT_TRUE(*back == in);
}

// 搬家判据: zlib_deflate_level1 从 src/peer/c2c_messages.cpp 挪到 src/net/inflate.cpp 之后,
// 输出必须**逐字节**等于 compress2(level=1) —— 也就是搬家前那份实现的全部内容。level 与 eMule
// 一致(最快档), 任何档位漂移都会改变线上字节, 这里钉死它。
TEST(NetInflate, DeflateLevel1MatchesCompress2Level1ByteForByte){
  for(std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{200}, std::size_t{10240}}){
    const auto in = compressible_payload(n);
    std::vector<std::byte> expect(compressBound(static_cast<uLong>(in.size())));
    uLongf expect_len = static_cast<uLongf>(expect.size());
    ASSERT_EQ(compress2(reinterpret_cast<Bytef*>(expect.data()), &expect_len,
                        reinterpret_cast<const Bytef*>(in.data()),
                        static_cast<uLong>(in.size()), 1), Z_OK);
    expect.resize(static_cast<std::size_t>(expect_len));
    const auto got = ed2k::net::zlib_deflate_level1(in);
    EXPECT_EQ(got.size(), expect.size()) << "n=" << n;
    EXPECT_TRUE(got == expect) << "n=" << n;
  }
}

// 同一条判据落到调用点上: OP_COMPRESSEDPART 的线上字节(hash16 + start + 压缩长度 + 压缩块)
// 在原语搬家前后必须完全一致。32/64 位两个变体各一次, 因为它们是两处独立的调用点。
TEST(NetInflate, CompressedPartWireBytesUnchangedAfterPrimitiveMove){
  using namespace ed2k;
  const auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const auto data = compressible_payload(2048);
  const auto packed = net::zlib_deflate_level1(data);
  ASSERT_FALSE(packed.empty());

  auto tail_matches = [&](const std::vector<std::byte>& wire, std::size_t prefix){
    ASSERT_EQ(wire.size(), prefix + 4 + packed.size());
    const std::uint32_t declared =
        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(wire[prefix])) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(wire[prefix + 1])) << 8) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(wire[prefix + 2])) << 16) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(wire[prefix + 3])) << 24);
    EXPECT_EQ(declared, packed.size());
    EXPECT_TRUE(std::vector<std::byte>(wire.begin() + prefix + 4, wire.end()) == packed);
  };

  tail_matches(peer::encode_compressed_part(h, 0x1000u, data), 16 + 4);       // hash16 + u32 start
  tail_matches(peer::encode_compressed_part_i64(h, 0x1000u, data), 16 + 8);   // hash16 + u64 start
}
