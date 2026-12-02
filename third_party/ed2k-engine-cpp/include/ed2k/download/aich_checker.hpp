#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <array>
#include "ed2k/core/hash.hpp"
#include "ed2k/hash/aich_hasher.hpp"
namespace ed2k::peer { struct AICHProofHash; }
namespace ed2k::download {

// AICH block-level verifier (two-level Merkle tree, matched against aMule SHAHashSet).
//   Top-level base = PART_SIZE (when file > PART_SIZE), part subtree base = AICH_BLOCK_SIZE.
//   Split rule: nLeft = ((is_left?nBlocks+1:nBlocks)/2)*base (left-biased: left ceil, right floor).
//   Two-level tree is a full binary tree (when nBlocks>=2, left and right children each have >=1 leaf), no lone-child.
//
// verify_block(part_index, block_in_part, data, proof) (M4b):
//   proof = V2 recovery data = (nLevel-1) sibling part-roots + all L leaves of that part, each with MSB-first
//   identifier (aMule WriteHash/WriteLowestLevelHashs, consistent with SetHash decoding). Two-step secure verification:
//     (1) leaf: SHA1(block_data) == hash of the corresponding leaf in proof (block data integrity);
//     (2) root: rebuild part-root from part leaves -> merge with sibling part-roots along top-level tree to file root -> == master
//              (verifies binding of data to trusted master; SHA1 preimage infeasible -> resistant to malicious peers).
//   Identifier is root->leaf MSB-first path: left child=(ident<<1)|1, right child=ident<<1; root ident=1 (=master, not in proof).
class AICHChecker {
 public:
  AICHChecker(AICHHash root_hash, std::uint64_t file_size);

  // 本文件是否适用 AICH 逐块校验。file_size <= AICH_BLOCK_SIZE 的文件整棵树退化成"只有根",
  // 唯一的叶就是根本身 (ident==1 = master)。而按协议 recovery data 从不携带 ident==1
  // (aMule ReadRecoveryData 拒之, 本类建 proof map 时同样跳过), 于是叶查找必然落空 ——
  // verify_block 对这类文件结构性恒假, 与数据是否完好无关。
  // 调用侧必须先用本判据门住整个 AICH 流程 (master-hash 协商 + 逐块校验), 否则每个源的首块都
  // "校验失败", 重试耗尽后被当成 block_corrupt 弃源, 轮完所有源整场下载失败。
  // part 大小 <= EMBLOCKSIZE 时 recovery data 既收不了也无从为其生成。语义上 AICH 是 part 级
  // MD4 校验失败后的**恢复**手段, 单块文件本就用不到它 —— 降级走 part-hash MD4 即可。
  bool applicable() const noexcept {
    return file_size_ > static_cast<std::uint64_t>(AICH_BLOCK_SIZE);
  }

  // 前置条件: applicable() == true。返回 false 一律表示"这块数据/证明不可信", 调用方据此
  // requeue+计入重试; 对 applicable()==false 的文件本函数同样返回 false (见上), 不要据此判损坏。
  bool verify_block(std::size_t part_index, std::size_t block_in_part,
                    std::span<const std::byte> data,
                    std::span<const peer::AICHProofHash> proof);
 private:
  AICHHash root_;
  std::uint64_t file_size_;
  std::uint64_t root_base_;   // (file_size <= PART_SIZE) ? AICH_BLOCK_SIZE : PART_SIZE
};

}
