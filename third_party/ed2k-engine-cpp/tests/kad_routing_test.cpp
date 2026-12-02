#include <gtest/gtest.h>

#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "ed2k/kad/routing_table.hpp"

using namespace ed2k;
using namespace ed2k::kad;

namespace {
KadID kid(const char* hex) {
  return *KadID::from_hex(hex);
}

Contact contact(const char* id_hex, const char* ip, std::uint16_t udp_port) {
  return Contact{
      .id = kid(id_hex),
      .ip = *IPv4::from_dotted(ip),
      .udp_port = udp_port,
      .tcp_port = static_cast<std::uint16_t>(udp_port + 1000),
      .version = 8,
  };
}

Contact seen_contact(const char* id_hex, const char* ip, std::uint16_t udp_port) {
  auto out = contact(id_hex, ip, udp_port);
  out.confirmed = true;
  return out;
}
} // namespace

TEST(KBucket, AddsAndUpdatesLruOrder) {
  KBucket bucket;
  auto first = contact("00000000000000000000000000000001", "10.0.0.1", 4001);
  auto second = contact("00000000000000000000000000000002", "10.0.0.2", 4002);
  ASSERT_TRUE(bucket.add_or_update(first));
  ASSERT_TRUE(bucket.add_or_update(second));

  first.ip = *IPv4::from_dotted("10.0.0.9");
  first.udp_port = 4999;
  ASSERT_TRUE(bucket.add_or_update(first));

  ASSERT_EQ(bucket.contacts().size(), 2u);
  EXPECT_EQ(bucket.contacts()[0].id, second.id);
  EXPECT_EQ(bucket.contacts()[1].id, first.id);
  EXPECT_EQ(bucket.contacts()[1].ip.to_dotted(), "10.0.0.9");
  EXPECT_EQ(bucket.contacts()[1].udp_port, 4999);
}

TEST(RoutingTable, DoesNotSplitFullBucketOutsideLocalIdRange) {
  RoutingTable table(kid("00000000000000000000000000000000"));

  for (int i = 0; i < 10; ++i) {
    auto hex = "8000000000000000000000000000000" + std::to_string(i);
    ASSERT_TRUE(table.add_or_update(contact(hex.c_str(), "10.0.1.1", static_cast<std::uint16_t>(4100 + i))));
  }
  EXPECT_EQ(table.size(), 10u);
  EXPECT_EQ(table.leaf_count(), 1u);

  EXPECT_FALSE(table.add_or_update(contact("8000000000000000000000000000000a", "10.0.1.99", 4199)));
  EXPECT_EQ(table.size(), 10u);
  EXPECT_EQ(table.leaf_count(), 2u);

  EXPECT_TRUE(table.add_or_update(contact("00000000000000000000000000000001", "10.0.2.1", 4201)));
  EXPECT_EQ(table.size(), 11u);
}

TEST(RoutingTable, SplitsLocalIdSideAndMergesWhenSparse) {
  RoutingTable table(kid("00000000000000000000000000000000"));
  std::vector<KadID> added;

  for (int i = 1; i <= 11; ++i) {
    char id[33]{};
    std::snprintf(id, sizeof(id), "000000000000000000000000000000%02x", i);
    auto c = contact(id, "10.0.3.1", static_cast<std::uint16_t>(4300 + i));
    added.push_back(c.id);
    ASSERT_TRUE(table.add_or_update(c));
  }

  EXPECT_EQ(table.size(), 11u);
  EXPECT_GT(table.leaf_count(), 2u);

  for (std::size_t i = 0; i < 7; ++i) {
    EXPECT_TRUE(table.remove(added[i]));
  }

  EXPECT_EQ(table.size(), 4u);
  EXPECT_EQ(table.leaf_count(), 1u);
}

TEST(RoutingTable, ClosestToReturnsContactsByXorDistance) {
  RoutingTable table(kid("ffffffffffffffffffffffffffffffff"));
  ASSERT_TRUE(table.add_or_update(contact("00000000000000000000000000000008", "10.0.4.8", 4408)));
  ASSERT_TRUE(table.add_or_update(contact("00000000000000000000000000000001", "10.0.4.1", 4401)));
  ASSERT_TRUE(table.add_or_update(contact("00000000000000000000000000000003", "10.0.4.3", 4403)));
  ASSERT_TRUE(table.add_or_update(contact("00000000000000000000000000000002", "10.0.4.2", 4402)));

  auto closest = table.closest_to(kid("00000000000000000000000000000000"), 3);
  ASSERT_EQ(closest.size(), 3u);
  EXPECT_EQ(closest[0].id.to_hex(), "00000000000000000000000000000001");
  EXPECT_EQ(closest[1].id.to_hex(), "00000000000000000000000000000002");
  EXPECT_EQ(closest[2].id.to_hex(), "00000000000000000000000000000003");
}

// K2: bucket 满时旧实现直接把新联系人丢掉 —— 一份陈旧 nodes.dat 灌满某个 bucket 之后, 该 bucket
// 就永远无法接纳活节点了。改成进替换位, 里面的死节点被判死时立刻顶上去。
// 语义: live 表满 → 新联系人进 replacements 表; live 里的节点被判死 → 立刻从 replacements 提拔
// 一个顶上去。
TEST(KBucket, FullBucketKeepsNewContactAsReplacementAndPromotesItOnFailure) {
  KBucket bucket;
  std::vector<Contact> live;
  for (int i = 0; i < 10; ++i) {
    char id[33]{};
    std::snprintf(id, sizeof(id), "0000000000000000000000000000%04x", i);
    live.push_back(seen_contact(id, "10.0.5.1", static_cast<std::uint16_t>(4500 + i)));
    ASSERT_TRUE(bucket.add_or_update(live.back()));
  }
  ASSERT_TRUE(bucket.full());

  const auto spare = seen_contact("000000000000000000000000000000ff", "10.0.5.9", 4599);
  EXPECT_FALSE(bucket.add_or_update(spare));
  EXPECT_EQ(bucket.size(), 10u);
  ASSERT_EQ(bucket.replacements().size(), 1u);
  EXPECT_EQ(bucket.find(spare.id), nullptr);

  bucket.node_failed(live[0].id);
  EXPECT_EQ(bucket.size(), 10u);
  EXPECT_EQ(bucket.find(live[0].id), nullptr);
  EXPECT_NE(bucket.find(spare.id), nullptr);
  EXPECT_TRUE(bucket.replacements().empty());
}

// 从没验证过的联系人一次失败就踢(它本来就只是道听途说); 已验证的要么有替补立刻换人, 要么
// 攒够 max_fail_count 才淘汰。
TEST(KBucket, HeardContactDiesOnFirstFailureAndSeenContactNeedsManyFailures) {
  KBucket bucket;
  const auto heard = contact("00000000000000000000000000000001", "10.0.6.1", 4601);
  ASSERT_TRUE(bucket.add_or_update(heard));
  bucket.node_failed(heard.id);
  EXPECT_EQ(bucket.size(), 0u);

  const auto seen = seen_contact("00000000000000000000000000000002", "10.0.6.2", 4602);
  ASSERT_TRUE(bucket.add_or_update(seen));
  bucket.node_failed(seen.id);
  ASSERT_EQ(bucket.size(), 1u);
  EXPECT_EQ(bucket.contacts()[0].fail_count, 1u);

  for (std::uint16_t i = 1; i < KBucket::max_fail_count; ++i) {
    bucket.node_failed(seen.id);
  }
  EXPECT_EQ(bucket.size(), 0u);
}

// K2: 应答 KADEMLIA2_REQ 时把"仅听说"的地址交给第三方, 既污染对方的路由表, 也让对方替我们去
// 死地址上烧时间。对照 aMule CRoutingBin::GetClosestTo 的 IsIPVerified()。
TEST(RoutingTable, ClosestToHidesUnconfirmedContactsUnlessAskedFor) {
  RoutingTable table(kid("ffffffffffffffffffffffffffffffff"));
  const auto seen = seen_contact("00000000000000000000000000000002", "10.0.7.2", 4702);
  const auto heard = contact("00000000000000000000000000000001", "10.0.7.1", 4701);
  ASSERT_TRUE(table.add_or_update(seen, true));
  ASSERT_TRUE(table.add_or_update(heard, false));

  auto confirmed_only = table.closest_to(kid("00000000000000000000000000000000"), 10);
  ASSERT_EQ(confirmed_only.size(), 1u);
  EXPECT_EQ(confirmed_only[0].id, seen.id);

  // 自己发起查找时反而要用上"仅听说"的候选(不问就永远验证不了它们)。
  EXPECT_EQ(table.closest_to(kid("00000000000000000000000000000000"), 10, true).size(), 2u);
}

TEST(RoutingTable, VerifiedFlagIsStickyAndVerifyContactChecksIp) {
  RoutingTable table(kid("ffffffffffffffffffffffffffffffff"));
  const auto peer = contact("00000000000000000000000000000001", "10.0.8.1", 4801);
  ASSERT_TRUE(table.add_or_update(peer, false));
  ASSERT_NE(table.find(peer.id), nullptr);
  EXPECT_FALSE(table.find(peer.id)->confirmed);

  // KADEMLIA2_HELLO_RES_ACK 从别的 IP 冒出来时不算数(对照 aMule VerifiedContact 的 IP 校验)。
  EXPECT_FALSE(table.verify_contact(peer.id, *IPv4::from_dotted("10.0.8.9")));
  EXPECT_FALSE(table.find(peer.id)->confirmed);
  EXPECT_TRUE(table.verify_contact(peer.id, peer.ip));
  EXPECT_TRUE(table.find(peer.id)->confirmed);

  // 之后再从第三方"听说"一次同一个联系人, 不能把它降级回未验证。
  ASSERT_TRUE(table.add_or_update(peer, false));
  EXPECT_TRUE(table.find(peer.id)->confirmed);
}

TEST(RoutingTable, NodeFailedEvictsDeadContactFromTable) {
  RoutingTable table(kid("ffffffffffffffffffffffffffffffff"));
  const auto peer = contact("00000000000000000000000000000001", "10.0.9.1", 4901);
  ASSERT_TRUE(table.add_or_update(peer, false));
  ASSERT_EQ(table.size(), 1u);

  // remove() 全仓没有调用者, 死节点原来永不淘汰; node_failed 才是查找路径上的入口。
  table.node_failed(peer.id);
  EXPECT_EQ(table.size(), 0u);
  EXPECT_EQ(table.find(peer.id), nullptr);
}
