#include "ed2k/share/client_credits.hpp"
#include <algorithm>
#include <cmath>
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::share {
namespace {
constexpr std::uint8_t CLIENT_CREDITS_MAGIC = 0x12;
constexpr std::uint8_t CLIENT_CREDITS_VERSION = 1;
// eMule GetScoreRatio 里的三个魔数, 原样保留取值以便与 eMule/aMule 逐位对齐:
// 样本门槛 1000000 字节、sqrt 封顶里的 1MiB 归一化基数、以及 [1,10] 的钳位区间。
constexpr std::uint64_t SCORE_RATIO_MIN_DOWNLOADED = 1000000;
constexpr double SCORE_RATIO_MIB = 1048576.0;
constexpr double SCORE_RATIO_MIN = 1.0;
constexpr double SCORE_RATIO_MAX = 10.0;
}

std::vector<std::byte> write_client_credits(std::span<const CreditRecord> records) {
  codec::ByteWriter w;
  w.u8(CLIENT_CREDITS_MAGIC);
  w.u8(CLIENT_CREDITS_VERSION);
  w.u32(static_cast<std::uint32_t>(records.size()));
  for(const auto& r : records) {
    w.hash16(r.key);
    w.u64(r.uploaded);
    w.u64(r.downloaded);
  }
  return w.take();
}

tl::expected<std::vector<CreditRecord>, std::error_code>
parse_client_credits(std::span<const std::byte> data) {
  codec::ByteReader r(data);
  const auto magic = r.u8();
  const auto version = r.u8();
  if(magic != CLIENT_CREDITS_MAGIC || version != CLIENT_CREDITS_VERSION)
    return tl::unexpected(make_error_code(errc::bad_magic));
  const auto count = r.u32();
  if(count > 1000000) return tl::unexpected(make_error_code(errc::count_too_large));
  std::vector<CreditRecord> out;
  out.reserve(count);
  for(std::uint32_t i = 0; i < count; ++i) {
    CreditRecord rec;
    rec.key = r.hash16();
    rec.uploaded = r.u64();
    rec.downloaded = r.u64();
    if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
    out.push_back(rec);
  }
  return out;
}

void ClientCredits::add_uploaded(const UserHash& key, std::uint64_t bytes) {
  ensure(key).uploaded += bytes;
}

void ClientCredits::add_downloaded(const UserHash& key, std::uint64_t bytes) {
  ensure(key).downloaded += bytes;
}

std::uint64_t ClientCredits::uploaded(const UserHash& key) const {
  const auto* rec = find(key);
  return rec ? rec->uploaded : 0;
}

std::uint64_t ClientCredits::downloaded(const UserHash& key) const {
  const auto* rec = find(key);
  return rec ? rec->downloaded : 0;
}

double ClientCredits::score_ratio(const UserHash& key) const {
  const auto* rec = find(key);
  // 新面孔, 以及"从它那儿下到的还不足 1MB"的对端, 一律取中性 1.0。eMule 在样本太小的时候
  // 不让比值说话(GetDownloadedTotal() < 1000000 直接 return 1), 否则几十 KB 的偶然回馈就能
  // 换到 10 倍加权。
  if(!rec || rec->downloaded < SCORE_RATIO_MIN_DOWNLOADED) return SCORE_RATIO_MIN;
  // uploaded==0 = 只喂过我们、还没从我们这儿拿走过东西 —— eMule 直接给满分 10(不是除零),
  // 随后仍由下面那道 sqrt 上限按"它到底喂了多少"收敛回来。
  double result = SCORE_RATIO_MAX;
  if(rec->uploaded > 0)
    result = 2.0 * static_cast<double>(rec->downloaded) / static_cast<double>(rec->uploaded);
  // sqrt 封顶: 只上传过 1MB 的对端即便分母极小也拿不到 10 倍, 防止"喂一点点再狂拿"的套利。
  const double limit = std::sqrt(static_cast<double>(rec->downloaded) / SCORE_RATIO_MIB + 2.0);
  result = std::min(result, limit);
  return std::clamp(result, SCORE_RATIO_MIN, SCORE_RATIO_MAX);
}

CreditRecord& ClientCredits::ensure(const UserHash& key) {
  auto [it, inserted] = by_key_.emplace(key, records_.size());
  if(inserted) records_.push_back(CreditRecord{key, 0, 0});
  return records_[it->second];
}

const CreditRecord* ClientCredits::find(const UserHash& key) const {
  auto it = by_key_.find(key);
  if(it == by_key_.end()) return nullptr;
  return &records_[it->second];
}

} // namespace ed2k::share
