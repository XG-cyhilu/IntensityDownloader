#pragma once
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/metfile/known_part_met.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::share {

struct KnownFile {
  FileHash hash;
  AICHHash aich_root;
  std::vector<PartHash> part_hashes;
  std::filesystem::path path;
  std::string name;
  std::uint64_t size = 0;
  std::uint32_t date = 0;
  std::uint8_t rating = 0;
  std::string comment;
  std::vector<ed2k::peer::PeerSource> sources;
  // P1(.part 参与分享): 可对外供块的 part 位图。**空 = 完整文件**(全部 part 可服务, 与本字段
  // 引入之前的语义完全一致, 既有完整文件路径一个字节都不受影响); 非空 = 下载中的部分文件,
  // 位图里为 true 的 part 才允许对外读取。
  // 位图的唯一合法来源是 PartFile::verified_parts()(MD4 已通过的 part), 见 part_file.hpp ——
  // 未校验的字节绝不能放行, 否则我们会把坏数据传播出去。
  std::vector<bool> available_parts;
  bool is_partial() const noexcept { return !available_parts.empty(); }
  auto operator<=>(const KnownFile&) const = default;
};

struct Known2Entry {
  FileHash hash;
  AICHHash aich_root;
  std::vector<AICHHash> part_leaves;
  auto operator<=>(const Known2Entry&) const = default;
};

std::vector<std::byte> write_known_files(std::span<const KnownFile> files);
tl::expected<std::vector<KnownFile>, std::error_code> parse_known_files(std::span<const std::byte> data);

std::vector<std::byte> write_known2_met(std::span<const Known2Entry> entries);
tl::expected<std::vector<Known2Entry>, std::error_code> parse_known2_met(std::span<const std::byte> data);

class KnownFileDB {
 public:
  // cache 非空时, 目录中 (name,size,date) 三元组与 cache 内某条目匹配的文件跳过重哈希,
  // 直接复用该条目的 hash/part_hashes/aich(仅 path 更新为当前路径); 未命中的文件照常哈希。
  tl::expected<void, std::error_code> scan_dir(const std::filesystem::path& dir, const KnownFileDB* cache = nullptr);
  void add(KnownFile file);
  bool add_source(const FileHash& hash, ed2k::peer::PeerSource source);
  bool set_file_desc(const FileHash& hash, std::uint8_t rating, std::string comment);
  const KnownFile* find(const FileHash& hash) const;
  const std::vector<KnownFile>& files() const noexcept { return files_; }

  // 记录一次对该文件的上传请求(STARTUPLOADREQ 命中)
  void note_request(const FileHash& hash) { ++request_counts_[hash]; }
  // 会话内该文件累计被请求次数
  std::uint32_t request_count(const FileHash& hash) const {
    auto it = request_counts_.find(hash);
    return it == request_counts_.end() ? 0u : it->second;
  }
  // 目录重扫整体重建 DB 时迁移旧计数(按 hash)
  void adopt_request_counts(const KnownFileDB& old) { request_counts_ = old.request_counts_; }

  // === P1(.part 参与分享): 下载中的"部分文件"条目 ===
  // 【为什么是独立的容器而不是并进 files_】files_ 喂着三条现成的路径: write_known_files(known.met
  // 落盘)、publish_files(OFFERFILES)、以及上传侧 find()/files() 的"这个文件我有, 随便读"假设。
  // 部分文件在这三处的规则各不相同(met 不该记它; OFFERFILES 要按 eMule 的部分文件规则通告;
  // 读取必须先过位图), 直接混进去等于让每一条既有路径在**没有任何改动**的情况下开始服务残缺
  // 文件 —— 上传侧的 read_range 眼下就是无条件按 path 读, 会把未校验区间(甚至文件空洞)当数据
  // 发出去。故分开存放: 既有完整文件路径的行为逐字节不变, 消费方按各自的规则显式接入。
  // 换言之: 活动下载中的分享源自成一路, 由下载侧现算并显式接入, 不混进静态分享索引。
  void upsert_partial(KnownFile file);
  bool remove_partial(const FileHash& hash);
  // 只查部分文件表。find() 保持只查完整文件 —— 同一 hash 两边都有(下载刚完成、成品条目已 add
  // 而部分条目还没摘)时, 消费方应当先问 find(), 完整文件优先。
  const KnownFile* find_partial(const FileHash& hash) const;
  const std::vector<KnownFile>& partial_files() const noexcept { return partials_; }

 private:
  std::vector<KnownFile> files_;
  std::unordered_map<FileHash, std::size_t> by_hash_;
  std::unordered_map<FileHash, std::uint32_t> request_counts_;
  std::vector<KnownFile> partials_;
  std::unordered_map<FileHash, std::size_t> partial_by_hash_;
};

} // namespace ed2k::share
