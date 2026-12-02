#include "ed2k/infra/client_list.hpp"

#include <algorithm>

namespace ed2k::infra {

ClientList::ClientList(std::chrono::seconds stale_after)
  : stale_after_(stale_after) {}

void ClientList::upsert(const UserHash& user_hash,
                        IPv4 ip,
                        std::uint16_t port,
                        std::chrono::system_clock::time_point now) {
  auto it = by_hash_.find(user_hash);
  if (it == by_hash_.end()) {
    by_hash_.emplace(user_hash, entries_.size());
    entries_.push_back({user_hash, ip, port, now});
    return;
  }

  auto& entry = entries_[it->second];
  entry.ip = ip;
  entry.port = port;
  entry.last_seen = now;
}

const ClientEntry* ClientList::find(const UserHash& user_hash) const {
  auto it = by_hash_.find(user_hash);
  if (it == by_hash_.end()) {
    return nullptr;
  }
  return &entries_[it->second];
}

std::vector<ClientEntry> ClientList::cleanup(std::chrono::system_clock::time_point now) {
  std::vector<ClientEntry> removed;
  auto keep = [&](const ClientEntry& entry) {
    if (now - entry.last_seen > stale_after_) {
      removed.push_back(entry);
      return false;
    }
    return true;
  };
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(), [&](const ClientEntry& entry) {
                   return !keep(entry);
                 }),
                 entries_.end());
  rebuild_index();
  return removed;
}

std::optional<peer::PeerSource> ClientList::source_for(const UserHash& user_hash) const {
  const auto* entry = find(user_hash);
  if (!entry) {
    return std::nullopt;
  }

  peer::PeerSource source;
  // client_id 必须是**协议线上序**(a 在低字节), 不是 IPv4::host() 的 a-在-高字节序。
  // PeerSource 会被 encode_answer_sources2 原样 w.u32() 写上线(v3/v4 不做字节交换, 见
  // c2c_messages.cpp 的 sx2_wire_id 注释), 消费侧(我方 download.cpp / c2c_connection.cpp,
  // 以及 eMule/aMule)一律 IPv4::from_wire 反解。这里此前写的是 .host(), 于是 1.2.3.4 被广播成
  // 4.3.2.1 —— 每一条源地址四段倒序, 既等于零回馈, 又在污染他人的源索引。
  // 同一约定见 server GETSOURCES 应答的 SourceEndpoint::id 与 KnownFile::sources。
  source.client_id = entry->ip.wire();
  source.port = entry->port;
  source.user_hash = entry->user_hash;
  return source;
}

std::vector<peer::PeerSource> ClientList::sources_for(std::span<const UserHash> user_hashes) const {
  std::vector<peer::PeerSource> out;
  out.reserve(user_hashes.size());
  for (const auto& user_hash : user_hashes) {
    if (auto source = source_for(user_hash)) {
      out.push_back(*source);
    }
  }
  return out;
}

bool ClientList::attach_source(ed2k::share::KnownFileDB& db,
                               const FileHash& file_hash,
                               const UserHash& user_hash) const {
  auto source = source_for(user_hash);
  if (!source) {
    return false;
  }
  return db.add_source(file_hash, *source);
}

void ClientList::rebuild_index() {
  by_hash_.clear();
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    by_hash_.emplace(entries_[i].user_hash, i);
  }
}

} // namespace ed2k::infra
