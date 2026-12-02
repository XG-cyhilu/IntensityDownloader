#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <utility>

#include "ed2k/codec/tag.hpp"
#include "ed2k/kad/indexed.hpp"

using namespace ed2k;
using namespace ed2k::kad;
using namespace std::chrono_literals;

namespace {
KadID kid(const char* hex) {
  return *KadID::from_hex(hex);
}

codec::Tag string_tag(std::uint8_t name_id, std::string value) {
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = std::move(value);
  return tag;
}

codec::Tag int_tag(std::uint8_t name_id, std::uint64_t value) {
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = value;
  return tag;
}

KadSearchEntry file_entry(const char* file_hex, std::string name, std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(file_hex),
      .tags = {string_tag(tag::filename, std::move(name)), int_tag(tag::file_size, size)},
  };
}

KadSearchEntry source_entry(const char* source_hex, std::uint16_t tcp_port, std::uint16_t udp_port,
                            std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(source_hex),
      .tags = {int_tag(tag::source_type, 1), int_tag(tag::source_port, tcp_port),
               int_tag(tag::source_udp_port, udp_port), int_tag(tag::file_size, size)},
  };
}

KadSearchEntry note_entry(const char* source_hex, std::string description, std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(source_hex),
      .tags = {string_tag(tag::description, std::move(description)), int_tag(tag::file_rating, 4),
               int_tag(tag::file_size, size)},
  };
}
} // namespace

TEST(KadIndexed, KeywordEntriesExpireByTtl) {
  KadIndexed indexed(1s);
  const auto now = KadIndexed::clock::time_point{1s};
  const auto key = kid("00112233445566778899aabbccddeeff");
  const auto file = file_entry("0102030405060708090a0b0c0d0e0f10", "ubuntu.iso", 123456789ull);

  indexed.add_keyword(key, file, now);

  // 第 3 个形参现在是 start_position(翻页起点), now 后移到第 4 位 —— 见 KadIndexed 头文件。
  auto fresh = indexed.search_keyword(key, 50, 0, now + 500ms);
  ASSERT_EQ(fresh.size(), 1u);
  EXPECT_EQ(fresh[0].answer_id, file.answer_id);

  auto expired = indexed.search_keyword(key, 50, 0, now + 1500ms);
  EXPECT_TRUE(expired.empty());
}

TEST(KadIndexed, SourceEntriesDeduplicateAndFilterBySize) {
  KadIndexed indexed(1h);
  const auto now = KadIndexed::clock::time_point{1s};
  const auto file = kid("00112233445566778899aabbccddeeff");
  auto first = source_entry("0102030405060708090a0b0c0d0e0f10", 4662, 4665, 123456789ull);
  auto updated = source_entry("0102030405060708090a0b0c0d0e0f10", 4663, 4666, 123456789ull);
  auto other_size = source_entry("101112131415161718191a1b1c1d1e1f", 5662, 5665, 42);

  indexed.add_source(file, first, now);
  indexed.add_source(file, updated, now + 100ms);
  indexed.add_source(file, other_size, now + 100ms);

  auto filtered = indexed.search_sources(file, 123456789ull, 50, 0, now + 200ms);
  ASSERT_EQ(filtered.size(), 1u);
  EXPECT_EQ(filtered[0].answer_id, updated.answer_id);
  EXPECT_EQ(source_tcp_port(filtered[0]), 4663);
  EXPECT_EQ(source_udp_port(filtered[0]), 4666);

  auto any_size = indexed.search_sources(file, 0, 50, 0, now + 200ms);
  EXPECT_EQ(any_size.size(), 2u);
}

TEST(KadIndexed, NotesExpireAndFilterBySize) {
  KadIndexed indexed(1s);
  const auto now = KadIndexed::clock::time_point{1s};
  const auto file = kid("00112233445566778899aabbccddeeff");
  const auto note = note_entry("0102030405060708090a0b0c0d0e0f10", "works", 123456789ull);
  const auto other_size = note_entry("101112131415161718191a1b1c1d1e1f", "wrong", 42);

  indexed.add_note(file, note, now);
  indexed.add_note(file, other_size, now);

  auto filtered = indexed.search_notes(file, 123456789ull, 50, 0, now + 500ms);
  ASSERT_EQ(filtered.size(), 1u);
  EXPECT_EQ(filtered[0].answer_id, note.answer_id);

  auto expired = indexed.search_notes(file, 0, 50, 0, now + 1500ms);
  EXPECT_TRUE(expired.empty());
}

// K-P2: 索引侧此前没有任何容量上限 —— 远端持续 publish 就能让我方进程内存无界增长(回收只有
// 24h TTL 一轮), 而且我们还恒回 load=0 主动宣告"完全空闲"。对照 aMule Constants.h:44-47 的
// KADEMLIAMAXINDEX / MAXSOURCEPERFILE / MAXNOTESPERFILE / MAXENTRIES 与 eMule CIndexed::Add*
// 的 "满了 load=100 且拒收"。
TEST(KadIndexed, SourceCapacityRejectsOverflowAndReportsProportionalLoad) {
  KadIndexedLimits limits;
  limits.max_sources_per_file = 4;
  KadIndexed indexed(1h, limits);
  const auto now = KadIndexed::clock::time_point{1s};
  const auto file = kid("00112233445566778899aabbccddeeff");

  const auto stored_first = indexed.add_source(file, source_entry("00000000000000000000000000000001",
                                                                  4662, 4665, 123ull), now);
  EXPECT_TRUE(stored_first.stored);
  EXPECT_EQ(stored_first.load, 25u);   // 1/4 已用

  for (const char* hex : {"00000000000000000000000000000002", "00000000000000000000000000000003",
                          "00000000000000000000000000000004"}) {
    EXPECT_TRUE(indexed.add_source(file, source_entry(hex, 4662, 4665, 123ull), now).stored);
  }

  const auto overflow = indexed.add_source(file, source_entry("00000000000000000000000000000005",
                                                              4662, 4665, 123ull), now);
  EXPECT_FALSE(overflow.stored);
  EXPECT_EQ(overflow.load, 100u);   // 拒收时必须回非 0 的真实占用率
  EXPECT_EQ(indexed.search_sources(file, 0, 50, 0, now).size(), 4u);
  EXPECT_EQ(indexed.total_entries(), 4u);

  // 已在索引里的条目续期/更新不占新名额: 否则索引一满, 里面的活源就再也无法续期。
  const auto refresh = indexed.add_source(file, source_entry("00000000000000000000000000000001",
                                                             4663, 4666, 123ull), now);
  EXPECT_TRUE(refresh.stored);
  EXPECT_EQ(indexed.total_entries(), 4u);
}

// 全局上限: 攻击者换用"海量不同 key 各发一条"就绕过了每 key 上限, 所以还需要一个总量闸门,
// 且被拒的新 key 不能在 map 里留下空桶(否则 key 这一维仍然无界)。
TEST(KadIndexed, GlobalEntryCapRejectsNewKeys) {
  KadIndexedLimits limits;
  limits.max_total_entries = 2;
  KadIndexed indexed(1h, limits);
  const auto now = KadIndexed::clock::time_point{1s};

  EXPECT_TRUE(indexed.add_keyword(kid("00000000000000000000000000000001"),
                                  file_entry("0102030405060708090a0b0c0d0e0f10", "a", 1), now).stored);
  EXPECT_TRUE(indexed.add_keyword(kid("00000000000000000000000000000002"),
                                  file_entry("0102030405060708090a0b0c0d0e0f11", "b", 1), now).stored);

  const auto rejected = indexed.add_keyword(kid("00000000000000000000000000000003"),
                                            file_entry("0102030405060708090a0b0c0d0e0f12", "c", 1), now);
  EXPECT_FALSE(rejected.stored);
  EXPECT_EQ(rejected.load, 100u);
  EXPECT_EQ(indexed.total_entries(), 2u);
  EXPECT_TRUE(indexed.search_keyword(kid("00000000000000000000000000000003"), 50, 0, now).empty());

  // TTL 到期后名额应重新可用(clean 必须把 total_entries_ 一起扣回去)。
  indexed.clean(now + 2h);
  EXPECT_EQ(indexed.total_entries(), 0u);
  EXPECT_TRUE(indexed.add_keyword(kid("00000000000000000000000000000003"),
                                  file_entry("0102030405060708090a0b0c0d0e0f12", "c", 1), now + 2h).stored);
}

// start_position 此前被完全忽略: 对端翻页时每页拿到的都是同一批前 N 条。
// KADEMLIA2_SEARCH_SOURCE_REQ 自带 start_position 字段, 索引查询必须据此跳过前 start_position
// 条再取一页, 否则翻页永远原地打转。
TEST(KadIndexed, StartPositionPagesResults) {
  KadIndexed indexed(1h);
  const auto now = KadIndexed::clock::time_point{1s};
  const auto file = kid("00112233445566778899aabbccddeeff");
  const char* hexes[] = {"00000000000000000000000000000001", "00000000000000000000000000000002",
                         "00000000000000000000000000000003"};
  for (const char* hex : hexes) {
    indexed.add_source(file, source_entry(hex, 4662, 4665, 123ull), now);
  }

  auto first_page = indexed.search_sources(file, 0, 2, 0, now);
  ASSERT_EQ(first_page.size(), 2u);
  EXPECT_EQ(first_page[0].answer_id, kid(hexes[0]));
  EXPECT_EQ(first_page[1].answer_id, kid(hexes[1]));

  auto second_page = indexed.search_sources(file, 0, 2, 2, now);
  ASSERT_EQ(second_page.size(), 1u);
  EXPECT_EQ(second_page[0].answer_id, kid(hexes[2]));

  EXPECT_TRUE(indexed.search_sources(file, 0, 2, 3, now).empty());
  EXPECT_TRUE(indexed.search_keyword(file, 2, 99, now).empty());
}
