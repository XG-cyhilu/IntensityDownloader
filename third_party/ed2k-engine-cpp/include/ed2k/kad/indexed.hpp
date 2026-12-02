#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "ed2k/kad/messages.hpp"

namespace ed2k::kad {

// 索引容量上限。对照 aMule include/protocol/kad/Constants.h:44-47 的
// KADEMLIAMAXENTRIES / KADEMLIAMAXINDEX / KADEMLIAMAXSOURCEPERFILE / KADEMLIAMAXNOTESPERFILE,
// 以及 eMule CIndexed::AddKeyword/AddSources/AddNotes 里"满了就 load=100 且拒收"的判定。
// 【为什么必须有】此前索引侧完全没有上限, 回收只靠 24 小时 TTL 一轮 —— 任何远端只要持续
// publish 就能让我方进程内存无界增长, 是纯远程可触发的 DoS(不需要任何前置条件, 我们还主动
// 在 KADEMLIA2_PUBLISH_RES 里回 load=0 告诉对方"我这里完全空闲")。
struct KadIndexedLimits {
  std::size_t max_entries_per_keyword = 50000;  // KADEMLIAMAXINDEX
  std::size_t max_sources_per_file = 1000;      // KADEMLIAMAXSOURCEPERFILE
  std::size_t max_notes_per_file = 150;         // KADEMLIAMAXNOTESPERFILE
  std::size_t max_total_entries = 60000;        // KADEMLIAMAXENTRIES(全局)
};

// eMule 的 bool CIndexed::Add*(..., uint8& load) 语义: "存下没有" + 该 key 的占用率(0..100)。
// load 会被原样回填进 KADEMLIA2_PUBLISH_RES, 发布者据此决定还要不要继续往这个节点堆东西。
struct KadStoreResult {
  bool stored = false;
  std::uint8_t load = 0;
};

class KadIndexed {
 public:
  using clock = std::chrono::steady_clock;

  explicit KadIndexed(clock::duration ttl = std::chrono::hours(24), KadIndexedLimits limits = {});

  KadStoreResult add_keyword(const KadID& key_id, KadSearchEntry entry, clock::time_point now = clock::now());
  KadStoreResult add_source(const KadID& file_id, KadSearchEntry source, clock::time_point now = clock::now());
  KadStoreResult add_note(const KadID& file_id, KadSearchEntry note, clock::time_point now = clock::now());

  // start_position: 对端 KADEMLIA2_SEARCH_*_REQ 里的翻页起点(见 KadSearchRequest::start_position)。
  // 之前被整个忽略, 对端翻页时每页拿到的都是同一批前 N 条 —— 请求里既然给了起点, 取结果就必须
  // 从那个位置开始数。
  std::vector<KadSearchEntry> search_keyword(const KadID& key_id, std::size_t max_results,
                                             std::size_t start_position = 0,
                                             clock::time_point now = clock::now());
  std::vector<KadSearchEntry> search_sources(const KadID& file_id, std::uint64_t requested_file_size,
                                             std::size_t max_results, std::size_t start_position = 0,
                                             clock::time_point now = clock::now());
  std::vector<KadSearchEntry> search_notes(const KadID& file_id, std::uint64_t requested_file_size,
                                           std::size_t max_results, std::size_t start_position = 0,
                                           clock::time_point now = clock::now());

  std::size_t total_entries() const noexcept { return total_entries_; }
  const KadIndexedLimits& limits() const noexcept { return limits_; }

  void clean(clock::time_point now = clock::now());

 private:
  struct StoredEntry {
    KadSearchEntry entry;
    clock::time_point expires_at;
  };

  using EntryMap = std::unordered_map<KadID, std::vector<StoredEntry>>;

  KadStoreResult add(EntryMap& map, const KadID& key, KadSearchEntry entry, std::size_t per_key_limit,
                     clock::time_point now);
  std::vector<KadSearchEntry> search(EntryMap& map, const KadID& key, std::size_t max_results,
                                     std::size_t start_position, clock::time_point now);

  clock::duration ttl_;
  KadIndexedLimits limits_;
  std::size_t total_entries_ = 0;
  EntryMap keywords_;
  EntryMap sources_;
  EntryMap notes_;
};

} // namespace ed2k::kad
