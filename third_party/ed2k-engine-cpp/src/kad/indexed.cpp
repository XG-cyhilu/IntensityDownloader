#include "ed2k/kad/indexed.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace ed2k::kad {
namespace {

// eMule CIndexed::AddKeyword: load = (uint8)((已用条目数 * 100) / KADEMLIAMAXINDEX), 满了回 100。
std::uint8_t occupancy_load(std::size_t used, std::size_t limit) noexcept {
  if (limit == 0) {
    return 100;
  }
  const auto percent = (used * 100) / limit;
  return static_cast<std::uint8_t>(std::min<std::size_t>(percent, 100));
}

} // namespace

KadIndexed::KadIndexed(clock::duration ttl, KadIndexedLimits limits)
    : ttl_(ttl), limits_(limits) {}

KadStoreResult KadIndexed::add_keyword(const KadID& key_id, KadSearchEntry entry, clock::time_point now) {
  return add(keywords_, key_id, std::move(entry), limits_.max_entries_per_keyword, now);
}

KadStoreResult KadIndexed::add_source(const KadID& file_id, KadSearchEntry source, clock::time_point now) {
  return add(sources_, file_id, std::move(source), limits_.max_sources_per_file, now);
}

KadStoreResult KadIndexed::add_note(const KadID& file_id, KadSearchEntry note, clock::time_point now) {
  return add(notes_, file_id, std::move(note), limits_.max_notes_per_file, now);
}

std::vector<KadSearchEntry> KadIndexed::search_keyword(const KadID& key_id, std::size_t max_results,
                                                       std::size_t start_position,
                                                       clock::time_point now) {
  return search(keywords_, key_id, max_results, start_position, now);
}

std::vector<KadSearchEntry> KadIndexed::search_sources(const KadID& file_id,
                                                       std::uint64_t requested_file_size,
                                                       std::size_t max_results,
                                                       std::size_t start_position,
                                                       clock::time_point now) {
  // 先按大小过滤再翻页: start_position 是"命中集合"里的偏移, 不是存储顺序里的偏移 —— 否则同一个
  // hash 下混着别的文件大小的条目时, 对端翻页会拿到长度参差不齐甚至全空的页。
  auto results = search(sources_, file_id, std::numeric_limits<std::size_t>::max(), 0, now);
  if (requested_file_size != 0) {
    results.erase(std::remove_if(results.begin(), results.end(), [&](const KadSearchEntry& entry) {
                    const auto indexed_size = file_size(entry);
                    return indexed_size != 0 && indexed_size != requested_file_size;
                  }),
                  results.end());
  }
  if (start_position >= results.size()) {
    return {};
  }
  results.erase(results.begin(), results.begin() + static_cast<std::ptrdiff_t>(start_position));
  if (results.size() > max_results) {
    results.resize(max_results);
  }
  return results;
}

std::vector<KadSearchEntry> KadIndexed::search_notes(const KadID& file_id,
                                                     std::uint64_t requested_file_size,
                                                     std::size_t max_results,
                                                     std::size_t start_position,
                                                     clock::time_point now) {
  auto results = search(notes_, file_id, std::numeric_limits<std::size_t>::max(), 0, now);
  if (requested_file_size != 0) {
    results.erase(std::remove_if(results.begin(), results.end(), [&](const KadSearchEntry& entry) {
                    const auto indexed_size = file_size(entry);
                    return indexed_size != 0 && indexed_size != requested_file_size;
                  }),
                  results.end());
  }
  if (start_position >= results.size()) {
    return {};
  }
  results.erase(results.begin(), results.begin() + static_cast<std::ptrdiff_t>(start_position));
  if (results.size() > max_results) {
    results.resize(max_results);
  }
  return results;
}

void KadIndexed::clean(clock::time_point now) {
  std::size_t removed = 0;
  const auto clean_map = [&](EntryMap& map) {
    for (auto it = map.begin(); it != map.end();) {
      auto& entries = it->second;
      const auto before = entries.size();
      entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const StoredEntry& entry) {
                      return entry.expires_at <= now;
                    }),
                    entries.end());
      removed += before - entries.size();
      if (entries.empty()) {
        it = map.erase(it);
      } else {
        ++it;
      }
    }
  };
  clean_map(keywords_);
  clean_map(sources_);
  clean_map(notes_);
  total_entries_ -= std::min(total_entries_, removed);
}

KadStoreResult KadIndexed::add(EntryMap& map, const KadID& key, KadSearchEntry entry,
                               std::size_t per_key_limit, clock::time_point now) {
  StoredEntry stored{.entry = std::move(entry), .expires_at = now + ttl_};
  const auto found = map.find(key);
  if (found == map.end()) {
    // 注意顺序: 必须先判上限再碰 map[key]。反过来写(先 map[key] 拿引用再判)会在被拒时留下一个
    // 空 vector, 攻击者改用"海量不同 key 各发一条"就能绕过条目上限, 把无界增长搬到 key 这一维。
    if (total_entries_ >= limits_.max_total_entries) {
      return {.stored = false, .load = 100};
    }
    map[key].push_back(std::move(stored));   // 走到这里必然真的插入一条, 不会留下空桶
    ++total_entries_;
    return {.stored = true, .load = occupancy_load(1, per_key_limit)};
  }

  auto& entries = found->second;
  const auto existing = std::find_if(entries.begin(), entries.end(), [&](const StoredEntry& current) {
    return current.entry.answer_id == stored.entry.answer_id;
  });
  if (existing != entries.end()) {
    // 同一个 answer_id 的续期/更新不占新名额, 因此永远不受上限拒绝 —— 与 eMule 一致(先按
    // sourceID 找到就覆盖), 否则索引一满, 已经在里面的源就再也无法续期, 反而先于垃圾条目过期。
    *existing = std::move(stored);
    return {.stored = true, .load = occupancy_load(entries.size(), per_key_limit)};
  }

  // 只清理这一个 key 下已过期的条目(O(该 key 条目数)), 不做全局扫描: 每收一个 publish 就全表扫
  // 一遍本身就是可被远端放大的开销。全局回收仍由 clean() 负责。
  const auto before = entries.size();
  entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const StoredEntry& current) {
                  return current.expires_at <= now;
                }),
                entries.end());
  const auto expired = before - entries.size();
  total_entries_ -= std::min(total_entries_, expired);

  if (entries.size() >= per_key_limit || total_entries_ >= limits_.max_total_entries) {
    return {.stored = false, .load = 100};
  }
  entries.push_back(std::move(stored));
  ++total_entries_;
  return {.stored = true, .load = occupancy_load(entries.size(), per_key_limit)};
}

std::vector<KadSearchEntry> KadIndexed::search(EntryMap& map, const KadID& key, std::size_t max_results,
                                               std::size_t start_position, clock::time_point now) {
  clean(now);
  const auto found = map.find(key);
  if (found == map.end() || max_results == 0 || start_position >= found->second.size()) {
    return {};
  }

  std::vector<KadSearchEntry> out;
  out.reserve(std::min(max_results, found->second.size() - start_position));
  for (std::size_t i = start_position; i < found->second.size(); ++i) {
    if (out.size() >= max_results) {
      break;
    }
    out.push_back(found->second[i].entry);
  }
  return out;
}

} // namespace ed2k::kad
