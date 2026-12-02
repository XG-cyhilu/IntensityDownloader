#pragma once
#include <cstdint>
#include <span>
#include <system_error>
#include <unordered_map>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"

namespace ed2k::share {

struct CreditRecord {
  UserHash key;
  std::uint64_t uploaded = 0;
  std::uint64_t downloaded = 0;
  auto operator<=>(const CreditRecord&) const = default;
};

std::vector<std::byte> write_client_credits(std::span<const CreditRecord> records);
tl::expected<std::vector<CreditRecord>, std::error_code>
  parse_client_credits(std::span<const std::byte> data);

class ClientCredits {
 public:
  void add_uploaded(const UserHash& key, std::uint64_t bytes);
  void add_downloaded(const UserHash& key, std::uint64_t bytes);
  std::uint64_t uploaded(const UserHash& key) const;
  std::uint64_t downloaded(const UserHash& key) const;
  // eMule/aMule CClientCredits::GetScoreRatio 的原式, 值域 [1,10] 的**乘性修正**,
  // 由上传队列乘到"已等待秒数"上得到 eMule 的排队 rating。
  //
  // 字段与 eMule 的对应关系(方向极易搞反, 写在这里备查):
  //   本类 downloaded = 我们**从**该对端下载到的字节 = eMule GetDownloadedTotal() → 比值的分子;
  //   本类 uploaded   = 我们**上传给**该对端的字节   = eMule GetUploadedTotal()   → 比值的分母。
  // 互惠的方向因此是"它喂过我们越多、我们喂过它越少 ⇒ 它排得越靠前", 而不是反过来。
  double score_ratio(const UserHash& key) const;
  const std::vector<CreditRecord>& records() const noexcept { return records_; }

 private:
  CreditRecord& ensure(const UserHash& key);
  const CreditRecord* find(const UserHash& key) const;

  std::vector<CreditRecord> records_;
  std::unordered_map<UserHash, std::size_t> by_key_;
};

} // namespace ed2k::share
