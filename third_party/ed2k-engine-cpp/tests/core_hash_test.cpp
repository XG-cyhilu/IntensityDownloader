#include <gtest/gtest.h>
#include <functional>
#include <utility>
#include "ed2k/core/hash.hpp"
#include "ed2k/hash/aich_hasher.hpp"
#include "ed2k/net/packet.hpp"
using namespace ed2k;

namespace {
constexpr std::array<std::byte,16> zero_md4{};
constexpr std::array<std::byte,20> zero_aich{};
constexpr auto constexpr_md4 = MD4Hash::from_bytes(zero_md4);
constexpr auto constexpr_aich = AICHHash::from_bytes(zero_aich);
constexpr auto localhost = IPv4::from_wire(0x0100007Fu);

static_assert(noexcept(MD4Hash::from_bytes(zero_md4)));
static_assert(noexcept(AICHHash::from_bytes(zero_aich)));
static_assert(noexcept(std::declval<const MD4Hash&>().bytes()));
static_assert(noexcept(std::declval<const AICHHash&>().bytes()));
static_assert(noexcept(IPv4::from_wire(0x0100007Fu)));
static_assert(constexpr_md4.bytes()[0] == std::byte{0});
static_assert(constexpr_aich.bytes()[0] == std::byte{0});
static_assert(localhost.host() == 0x7F000001u);
// wire() 是 from_wire 的对偶: 线上序 a 在低字节, host() 是 a 在高字节, 两者互为逆。
static_assert(localhost.wire() == 0x0100007Fu);
static_assert(IPv4::from_wire(localhost.wire()).host() == localhost.host());
static_assert(IPv4::from_host(0x01020304u).wire() == 0x04030201u);   // 1.2.3.4
static_assert(AICH_BLOCK_SIZE == 184320u);
static_assert(PART_SIZE == 9728000u);
static_assert(net::MAX_PACKET_SIZE == 8u * 1024u * 1024u);
}

TEST(MD4Hash, HexRoundTrip){
  auto h = MD4Hash::from_hex("31d6cfe0d16ae931b73c59d7e0c089c0");
  ASSERT_TRUE(h.has_value());
  EXPECT_EQ(h->to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
}
TEST(MD4Hash, RejectsBadHex){
  EXPECT_FALSE(MD4Hash::from_hex("xyz").has_value());
  EXPECT_FALSE(MD4Hash::from_hex("31d6").has_value()); // 长度不足
}
TEST(MD4Hash, HashSeparatesWeakPolynomialCollision){
  std::array<std::byte,16> a{};
  std::array<std::byte,16> b{};
  a[1] = std::byte{131};
  b[0] = std::byte{1};
  ASSERT_NE(a, b);
  EXPECT_NE(std::hash<MD4Hash>{}(MD4Hash::from_bytes(a)),
            std::hash<MD4Hash>{}(MD4Hash::from_bytes(b)));
}
TEST(AICHHash, Base32RoundTrip){
  std::array<std::byte,20> raw{}; for(int i=0;i<20;++i) raw[i]=std::byte(i);
  auto a = AICHHash::from_bytes(raw);
  auto b = AICHHash::from_base32(a.to_base32());
  ASSERT_TRUE(b.has_value());
  EXPECT_EQ(b->bytes(), raw);
}
// base32 字母表大小写不敏感: 某些站点/工具输出小写 AICH root, 此前只认大写 -> from_base32 报错
// -> ed2k_link.cpp 的 "h=" 分支静默丢弃, 任务无声失去 AICH 能力。
// 解法: 先统一转大写, 再做 base32 decode。
TEST(AICHHash, Base32AcceptsLowercase){
  std::array<std::byte,20> raw{}; for(int i=0;i<20;++i) raw[i]=std::byte(i*7+1);
  auto upper = AICHHash::from_bytes(raw).to_base32();
  std::string lower = upper;
  for(char& c:lower) if(c>='A'&&c<='Z') c=static_cast<char>(c-'A'+'a');
  ASSERT_NE(lower, upper);                                   // 确实含字母, 用例才有意义
  auto a = AICHHash::from_base32(lower);
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->bytes(), raw);
}
// 20 字节本来正好 32 字符不需要填充, 但有工具按 8 字符对齐机械补 '='; 一律拒收等于白丢一个
// 可用的 AICH root。非法字符仍然必须拒。
TEST(AICHHash, Base32SkipsPaddingButStillRejectsGarbage){
  std::array<std::byte,20> raw{}; for(int i=0;i<20;++i) raw[i]=std::byte(0xA0+i);
  auto s = AICHHash::from_bytes(raw).to_base32();
  auto padded = AICHHash::from_base32(s + "========");
  ASSERT_TRUE(padded.has_value());
  EXPECT_EQ(padded->bytes(), raw);
  EXPECT_FALSE(AICHHash::from_base32(s.substr(0,31) + "!").has_value());   // '!' 不在字母表里
  EXPECT_FALSE(AICHHash::from_base32(s.substr(0,31)).has_value());         // 位数不足
}
TEST(IPv4, DottedRoundTrip){
  auto ip = IPv4::from_dotted("192.168.0.1");
  ASSERT_TRUE(ip.has_value());
  EXPECT_EQ(ip->to_dotted(), "192.168.0.1");
}
TEST(IPv4, RejectsBad){ EXPECT_FALSE(IPv4::from_dotted("999.1.1").has_value()); }
