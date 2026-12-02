#pragma once
#include <cstdint>
#include <optional>
#include <queue>
#include <vector>
#include <tuple>
#include <utility>
#include "ed2k/core/hash.hpp"
#include "ed2k/hash/aich_hasher.hpp"   // AICH_BLOCK_SIZE / PART_SIZE
namespace ed2k::download { class PartFile; }
namespace ed2k::download {

// AICH block base = ed2k::AICH_BLOCK_SIZE (aich_hasher.hpp); top-level part base = ed2k::PART_SIZE.
// Per-part block model: blocks never cross part boundaries, each part has ceil(part_size/AICH_BLOCK_SIZE) blocks
// (full part = 53 blocks, last block 143360B). Consistent with aMule SHAHashSet two-level tree per-part leaf order.

class BlockAllocator {
 public:
  BlockAllocator(std::uint64_t size, const std::vector<PartHash>& part_hashes,
                 const std::optional<AICHHash>& root_hash);
  // Restore from PartFile's existing block state: only enqueue incomplete blocks into pending queue
  BlockAllocator(std::uint64_t size, const std::vector<PartHash>& part_hashes,
                 const std::optional<AICHHash>& root_hash, const PartFile& pf);

  // Mark a per-part block done; returns true if the whole file is now complete
  bool mark_block_done(std::size_t part, std::size_t block_in_part);

  // Get next missing block -> (part, block_in_part, start_byte, end_byte).
  // Blocks never cross parts: end = min(start+AICH_BLOCK_SIZE, part_end, size).
  std::optional<std::tuple<std::size_t, std::size_t, std::uint64_t, std::uint64_t>> next_block();

  // Multi-source: get next block where the peer has the part. Scans pending_ queue (at most one full pass),
  // skips blocks where has_part[part]==false (re-enqueued to tail), returns first serviceable block (dequeued);
  // if no serviceable block in full pass -> nullopt (source exhausted). Single network thread access -> no lock (same as next_block).
  std::optional<std::tuple<std::size_t, std::size_t, std::uint64_t, std::uint64_t>>
    next_block_for_parts(const std::vector<bool>& has_part);

  // 审计 C6 (3-block 请求流水线): 一次性分配最多 max_count 个可服务块, 语义等价于连续调用
  // 最多 max_count 次 next_block_for_parts, 直至源耗尽(某次返回 nullopt)或凑满 max_count —— 队列
  // 剩余不足 max_count 时如实返回较少数量(从不为凑数返回空/重复块)。返回的块之间不保证同属一个
  // part(与真实 eMule GetNextRequestedBlock 一致, 允许跨 part 打包进同一次 REQUESTPARTS); 每个块
  // 本身仍遵循 next_block_for_parts 的不跨 part 边界约束。返回顺序 = 分配顺序(调用方按此顺序把
  // (start,end) 填入 REQUESTPARTS 的 3 个槽位)。调用方需在这些块失败/未被服务时自行 requeue_block
  // (本函数不做失败回滚——分配即从 pending_ 移出, 与既有 next_block_for_parts 语义一致)。
  std::vector<std::tuple<std::size_t, std::size_t, std::uint64_t, std::uint64_t>>
    next_blocks_for_parts(const std::vector<bool>& has_part, std::size_t max_count);

  // Is entire file complete?
  bool complete() const;

  // Count of missing blocks (for progress)
  std::size_t missing_count() const;

  // Re-enqueue bad block to pending queue tail (corruption recovery: retry N times with same peer then switch source, see T6)
  void requeue_block(std::size_t part, std::size_t block_in_part);

  // F6: 把整个 part 退回未完成状态 —— done_[part] 全部清零, 且该 part 里尚未在 pending_ 中的块
  // 重新入队(已在队里的不重复入队, 否则同一块会被分派给两个 worker 白费带宽)。
  // 用于 PartFile 的 part 级 MD4 校验失败: 那时 PartFile 已经把该 part 的 block_done/part_filled
  // 记账整体清零(part_file.cpp audit C1), 若 BlockAllocator 不同步复位, 两边就会分歧 —— 只有一块
  // 被 requeue, 重下后 mark_block_done 看到 done_ 仍然全满就宣告整文件完成, 而 PartFile 那边字节
  // 根本没凑够、MD4 也从未再跑过, 结果是任务以"未完成"失败, 必须重启靠续传才能恢复。
  void reset_part(std::size_t part);

 private:
  std::uint64_t size_;
  std::vector<PartHash> part_hashes_;
  std::optional<AICHHash> root_hash_;
  std::vector<std::vector<bool>> done_;      // done_[part][block_in_part]; blocks never cross parts
  std::queue<std::pair<std::size_t,std::size_t>> pending_;  // (part, block_in_part)

  std::size_t num_parts() const {
    return static_cast<std::size_t>((size_ + PART_SIZE - 1) / PART_SIZE);
  }
  std::uint64_t part_size(std::size_t part) const {
    std::uint64_t base = static_cast<std::uint64_t>(part) * PART_SIZE;
    if (base >= size_) return 0;
    return std::min(PART_SIZE, size_ - base);
  }
  std::size_t blocks_in_part(std::size_t part) const {
    return static_cast<std::size_t>((part_size(part) + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE);
  }

  void init_done();       // Initialize done_ from size_/num_parts (all false, per-part)
  void enqueue_missing(); // Enqueue blocks marked false in done_ into pending_ (part-major order)
};

}
