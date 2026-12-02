#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "ed2k/codec/byte_io.hpp"
#include "ed2k/kad/nodes_dat.hpp"

using namespace ed2k;
using namespace ed2k::kad;

namespace {
KadID kid(const char* hex) {
  return *KadID::from_hex(hex);
}

std::uint32_t bytes_le_u32(const std::vector<std::byte>& data, std::size_t offset) {
  return std::to_integer<std::uint32_t>(data[offset]) |
         (std::to_integer<std::uint32_t>(data[offset + 1]) << 8) |
         (std::to_integer<std::uint32_t>(data[offset + 2]) << 16) |
         (std::to_integer<std::uint32_t>(data[offset + 3]) << 24);
}

void write_amule_contact(codec::ByteWriter& writer, const Contact& contact) {
  const auto wire_id = kad_id_to_uint128_wire(contact.id);
  writer.blob(wire_id);
  writer.u32(contact.ip.host());
  writer.u16(contact.udp_port);
  writer.u16(contact.tcp_port);
  writer.u8(contact.version);
}
} // namespace

// [附](版式变更): 写出的是 eMule/aMule 的 nodes.dat **v2** 版式, 不再是自造的 "KAD2" 私有
// 版式 —— 后者 eMule/aMule 根本读不了(它们看到第一个 u32 非 0 就当成"老 Kad1 文件的联系人条数"
// 去解析, 立刻错位), 而且没有地方放 udpKey 与 verified, 重启后 K2/K4 的状态全部清零。
// 对照 aMule RoutingZone.cpp:311-330。
TEST(NodesDat, RoundTripsAmuleVersion2ContactList) {
  std::vector<Contact> contacts{
      Contact{kid("00112233445566778899aabbccddeeff"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 8},
      Contact{kid("ffeeddccbbaa99887766554433221100"), *IPv4::from_dotted("203.0.113.9"), 14665, 14662, 9},
  };
  contacts[1].udp_key = 0x0a0b0c0d;
  contacts[1].udp_key_ip = *IPv4::from_dotted("198.51.100.7");
  contacts[1].confirmed = true;

  auto bytes = write_nodes_dat(contacts);
  ASSERT_EQ(bytes.size(), 12u + contacts.size() * 34u);
  // u32 0(版本标记) + u32 2(版本) + u32 count
  EXPECT_EQ(bytes_le_u32(bytes, 0), 0u);
  EXPECT_EQ(bytes_le_u32(bytes, 4), 2u);
  EXPECT_EQ(bytes_le_u32(bytes, 8), contacts.size());

  auto parsed = parse_nodes_dat(bytes);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), contacts.size());
  // udpKey / keyIP / verified 必须原样回来: 少了它们, 重启后我们对每个联系人都发不出正确的
  // receiverVerifyKey(K4), 也不知道哪些联系人可以外发(K2)。
  EXPECT_EQ((*parsed)[0], contacts[0]);
  EXPECT_EQ((*parsed)[1], contacts[1]);
  EXPECT_EQ((*parsed)[1].udp_key, 0x0a0b0c0du);
  EXPECT_EQ((*parsed)[1].udp_key_ip.to_dotted(), "198.51.100.7");
  EXPECT_TRUE((*parsed)[1].confirmed);
  EXPECT_FALSE((*parsed)[0].confirmed);
}

// 老用户目录里可能还躺着上一版写出的 "KAD2" 私有版式, 读侧必须继续认。
TEST(NodesDat, StillParsesLegacyPrivateKad2Layout) {
  const std::vector<Contact> contacts{
      Contact{kid("00112233445566778899aabbccddeeff"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 8},
  };

  codec::ByteWriter writer;
  writer.u32(nodes_dat_magic);
  writer.u32(static_cast<std::uint32_t>(contacts.size()));
  for (const auto& contact : contacts) {
    write_amule_contact(writer, contact);
  }

  auto parsed = parse_nodes_dat(writer.take());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0], contacts[0]);
}

// 头部被改坏(这里改的是 v2 的版本标记字节)或记录被截断时一律判整份文件失败。
TEST(NodesDat, RejectsBadMagicAndTruncatedContacts) {
  std::vector<Contact> contacts{
      Contact{kid("00112233445566778899aabbccddeeff"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 8},
  };

  auto bytes = write_nodes_dat(contacts);
  bytes[0] = std::byte{'B'};
  EXPECT_FALSE(parse_nodes_dat(bytes).has_value());

  bytes = write_nodes_dat(contacts);
  bytes.pop_back();
  EXPECT_FALSE(parse_nodes_dat(bytes).has_value());
}

TEST(NodesDat, ParsesAmuleVersion2ContactList) {
  std::vector<Contact> contacts{
      Contact{kid("3322110077665544bbaa9988ffeeddcc"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 8},
      Contact{kid("ccddeeff8899aabb4455667700112233"), *IPv4::from_dotted("203.0.113.9"), 14665, 14662, 9},
  };

  codec::ByteWriter writer;
  writer.u32(0);
  writer.u32(2);
  writer.u32(static_cast<std::uint32_t>(contacts.size()));
  for (const auto& contact : contacts) {
    write_amule_contact(writer, contact);
    writer.u32(0x01020304);
    writer.u32(IPv4::from_dotted("198.51.100.7")->host());
    writer.u8(1);
  }

  // 每条记录尾部的 9 字节以前被 blob() 整个跳过, 现在解成 udpKey/keyIP/verified。
  for (auto& contact : contacts) {
    contact.udp_key = 0x01020304;
    contact.udp_key_ip = *IPv4::from_dotted("198.51.100.7");
    contact.confirmed = true;
  }

  auto parsed = parse_nodes_dat(writer.take());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), contacts.size());
  EXPECT_EQ((*parsed)[0], contacts[0]);
  EXPECT_EQ((*parsed)[1], contacts[1]);
}

TEST(NodesDat, ParsesPublicVersion2IpAsKadHostOrder) {
  const auto contact = Contact{
      kid("b9f917ade56b172ead411a3a1b3578bb"),
      *IPv4::from_dotted("218.91.30.199"),
      33396,
      7733,
      10,
  };

  codec::ByteWriter writer;
  writer.u32(0);
  writer.u32(2);
  writer.u32(1);
  write_amule_contact(writer, contact);
  writer.u32(0);
  writer.u32(0);
  writer.u8(0);

  auto parsed = parse_nodes_dat(writer.take());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0], contact);
}

TEST(NodesDat, DropsKad1AndUnusableContacts) {
  // 载入时的有效性判据: Kad1 版本、IP 为 0.0.0.0、UDP 端口为 0、老版本占用 53 端口 —— 这四类
  // 条目在 Kad2 网络里永远不会应答, 不能进引导种子表。
  const std::vector<Contact> contacts{
      Contact{kid("00112233445566778899aabbccddee01"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 1},
      Contact{kid("00112233445566778899aabbccddee02"), *IPv4::from_dotted("0.0.0.0"), 4665, 4662, 8},
      Contact{kid("00112233445566778899aabbccddee03"), *IPv4::from_dotted("10.1.2.4"), 0, 4662, 8},
      Contact{kid("00112233445566778899aabbccddee04"), *IPv4::from_dotted("10.1.2.5"), 53, 4662, 5},
      Contact{kid("00112233445566778899aabbccddee05"), *IPv4::from_dotted("10.1.2.6"), 4665, 4662, 8},
  };

  auto parsed = parse_nodes_dat(write_nodes_dat(contacts));
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0], contacts[4]);
}

TEST(NodesDat, KeepsPort53ContactFromModernNode) {
  // 判据是 `udp_port != 53 || version > 5`: 高版本节点跑在 53 端口是合法的,
  // 被拒的只有"老版本 + 53"这类历史脏数据。
  const std::vector<Contact> contacts{
      Contact{kid("00112233445566778899aabbccddee06"), *IPv4::from_dotted("10.1.2.7"), 53, 4662, 8},
  };

  auto parsed = parse_nodes_dat(write_nodes_dat(contacts));
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0], contacts[0]);
}

TEST(NodesDat, DropsUnusableContactsFromAmuleVersion2List) {
  std::vector<Contact> contacts{
      Contact{kid("3322110077665544bbaa9988ffeeddc1"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 1},
      Contact{kid("3322110077665544bbaa9988ffeeddc2"), *IPv4::from_dotted("203.0.113.9"), 14665, 14662, 9},
  };

  codec::ByteWriter writer;
  writer.u32(0);
  writer.u32(2);
  writer.u32(static_cast<std::uint32_t>(contacts.size()));
  for (const auto& contact : contacts) {
    write_amule_contact(writer, contact);
    writer.u32(0x01020304);
    writer.u32(IPv4::from_dotted("198.51.100.7")->host());
    writer.u8(1);
  }

  for (auto& contact : contacts) {
    contact.udp_key = 0x01020304;
    contact.udp_key_ip = *IPv4::from_dotted("198.51.100.7");
    contact.confirmed = true;
  }

  auto parsed = parse_nodes_dat(writer.take());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0], contacts[1]);
}

TEST(NodesDat, ParsesAmuleBootstrapEditionContactList) {
  const std::vector<Contact> contacts{
      Contact{kid("3322110077665544bbaa9988ffeeddcc"), *IPv4::from_dotted("10.1.2.3"), 4665, 4662, 8},
  };

  codec::ByteWriter writer;
  writer.u32(0);
  writer.u32(3);
  writer.u32(1);
  writer.u32(static_cast<std::uint32_t>(contacts.size()));
  for (const auto& contact : contacts) {
    write_amule_contact(writer, contact);
  }

  auto parsed = parse_nodes_dat(writer.take());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), contacts.size());
  EXPECT_EQ((*parsed)[0], contacts[0]);
}
