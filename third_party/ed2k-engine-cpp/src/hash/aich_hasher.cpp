#include "ed2k/hash/aich_hasher.hpp"
#include "ed2k/hash/ed2k_hasher.hpp"
#include "crypto/sha1.hpp"
#include <algorithm>
#include <fstream>
#include <vector>
namespace ed2k {
namespace {
using Digest = std::array<std::byte,20>;
Digest sha1_concat(const Digest& l, const Digest& r){
  std::array<std::byte,40> buf; for(int i=0;i<20;++i){buf[i]=l[i]; buf[20+i]=r[i];}
  return crypto::sha1(buf);
}
// 两级平衡二叉 Merkle 子树（对照 aMule SHAHashSet.cpp CAICHHashTree 构造 + FindHash + ReCalculateHash）。
//   data_size: 本节点覆盖的数据长度
//   base_size: 叶层基大小（顶层 PART_SIZE / 底层 AICH_BLOCK_SIZE）
//   is_left:   m_bIsLeftBranch（左子=true，右子=false；根=true）
Digest build_subtree(std::span<const std::byte> data,
                     std::uint64_t data_size, std::uint64_t base_size, bool is_left) {
  if (data_size <= base_size) {
    // 叶节点：SHA1(原始块数据)（aMule FindHash:113 「m_nDataSize <= m_nBaseSize 即末层」）
    return crypto::sha1(data.first(static_cast<std::size_t>(data_size)));
  }
  // 平衡二叉分裂（aMule FindHash:118-120）：
  //   nBlocks = ceil(data_size / base_size)
  //   nLeft   = (is_left ? ceil(nBlocks/2) : floor(nBlocks/2)) * base_size
  std::uint64_t nBlocks = data_size / base_size + ((data_size % base_size != 0) ? 1 : 0);
  std::uint64_t nLeft   = (((is_left ? nBlocks + 1 : nBlocks) / 2)) * base_size;
  std::uint64_t nRight  = data_size - nLeft;
  // 子节点 baseSize 切换（aMule FindHash:128,138）：nLeft/nRight <= PARTSIZE → EMBLOCKSIZE
  std::uint64_t base_left  = (nLeft  <= PART_SIZE) ? AICH_BLOCK_SIZE : PART_SIZE;
  std::uint64_t base_right = (nRight <= PART_SIZE) ? AICH_BLOCK_SIZE : PART_SIZE;
  Digest left_hash  = build_subtree(data.first(static_cast<std::size_t>(nLeft)),
                                     nLeft, base_left, true);
  Digest right_hash = build_subtree(data.subspan(static_cast<std::size_t>(nLeft)),
                                     nRight, base_right, false);
  return sha1_concat(left_hash, right_hash);
}

// ---- 流式(不持有整文件)侧的同一棵树 ----
// build_subtree 需要整块数据在手, 文件路径不能这么干(C5)。下面两个函数把同一套分裂规则改写成
// "叶摘要已算好, 只做归并", 于是可以边读盘边算叶。结构必须与 build_subtree 逐条对应, 任何一处
// 改了另一处也得改 —— Aich.StreamFileMatchesInMemory* 用一堆边界尺寸把两条路径钉在一起。

// part 子树内的归并: blocks 是本 part 顺序排列的块摘要(基 = EMBLOCKSIZE)。
// part 子树里 nLeft < data_size <= PARTSIZE, 故子节点 baseSize 恒为 EMBLOCKSIZE(aMule FindHash:128,138)。
Digest merge_blocks(std::span<const Digest> blocks, std::uint64_t data_size, bool is_left){
  if (data_size <= AICH_BLOCK_SIZE) return blocks[0];       // 末层叶(aMule FindHash:113)
  std::uint64_t nBlocks = data_size / AICH_BLOCK_SIZE + ((data_size % AICH_BLOCK_SIZE != 0) ? 1 : 0);
  std::uint64_t nLeft   = (((is_left ? nBlocks + 1 : nBlocks) / 2)) * AICH_BLOCK_SIZE;
  std::uint64_t nRight  = data_size - nLeft;
  auto split = static_cast<std::size_t>(nLeft / AICH_BLOCK_SIZE);
  return sha1_concat(merge_blocks(blocks.first(split),   nLeft,  true),
                     merge_blocks(blocks.subspan(split), nRight, false));
}

// 顶层归并: 分裂点恒为 PARTSIZE 的整数倍且左子覆盖前缀, 所以这棵树的中序叶序 == 文件字节序,
// part 根可以"用到时才从流里拉一个", 不必先把所有 part 根攒在内存里。
// next(part_size, is_left) 负责顺序读走下一个 part 并给出它的子树根 —— is_left 必须由这里传下去,
// 因为 part 子树内部的 ceil/floor 分裂取决于该节点的 m_bIsLeftBranch(aMule FindHash:119)。
template <class NextPart>
Digest merge_parts(std::uint64_t data_size, bool is_left, NextPart& next){
  if (data_size <= PART_SIZE) return next(data_size, is_left);  // 该节点即一棵 part 子树
  std::uint64_t nBlocks = data_size / PART_SIZE + ((data_size % PART_SIZE != 0) ? 1 : 0);
  std::uint64_t nLeft   = (((is_left ? nBlocks + 1 : nBlocks) / 2)) * PART_SIZE;
  std::uint64_t nRight  = data_size - nLeft;
  Digest l = merge_parts(nLeft,  true,  next);   // 求值顺序必须左先右后: next 是有状态的流读取
  Digest r = merge_parts(nRight, false, next);
  return sha1_concat(l, r);
}
} // namespace

AICHHash aich_hash_bytes(std::span<const std::byte> data){
  // 两级 Merkle 树：顶层以 PARTSIZE 为基、part 子树以 EMBLOCKSIZE 为基，块不跨 part 边界。
  std::uint64_t n = static_cast<std::uint64_t>(data.size());
  if (n == 0) return AICHHash::from_bytes(crypto::sha1({}));
  // 根 baseSize（aMule SetFileSize）：n <= PARTSIZE → EMBLOCKSIZE，否则 PARTSIZE。根 isLeft=true。
  std::uint64_t root_base = (n <= PART_SIZE) ? AICH_BLOCK_SIZE : PART_SIZE;
  return AICHHash::from_bytes(build_subtree(data, n, root_base, true));
}
tl::expected<AICHHash,std::error_code> aich_hash_file(const std::filesystem::path& p,
                                                      std::size_t io_buffer_size){
  std::error_code ec; auto size=std::filesystem::file_size(p,ec);
  if(ec) return tl::unexpected(make_error_code(errc::io_error));
  std::ifstream f(p,std::ios::binary); if(!f) return tl::unexpected(make_error_code(errc::io_error));
  std::uint64_t n = size;
  if(n == 0) return AICHHash::from_bytes(crypto::sha1({}));
  // C5: 曾经是 vector<std::byte> buf(size) 读整个文件再 aich_hash_bytes —— 下载完成时
  // part_file.cpp:614 to_known_file 对成品文件调一次, 共享目录扫描 known_file.cpp:83 对每个文件
  // 各调一次, 4GB 文件就是一次 4GB 分配。现在峰值 = 一个读缓冲 + 单 part 的 53 条块摘要 +
  // O(log(part 数)) 递归栈, 与文件大小无关。
  const std::size_t bufsz = io_buffer_size ? io_buffer_size : 1;
  std::vector<std::byte> buf(bufsz);
  bool io_ok = true;
  // 顺序读走一个 part 并算出它的子树根: 边读边按 EMBLOCKSIZE 切叶, 读完再归并。
  auto next_part = [&](std::uint64_t part_size, bool is_left) -> Digest {
    std::vector<Digest> blocks;
    blocks.reserve(static_cast<std::size_t>(part_size / AICH_BLOCK_SIZE + 1));
    crypto::SHA1 blk;             // finish() 内部已 reset
    std::uint64_t fill = 0, done = 0;
    while(done < part_size){
      auto want = static_cast<std::size_t>(std::min<std::uint64_t>(bufsz, part_size-done));
      f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
      auto got = static_cast<std::size_t>(f.gcount());
      if(got == 0){ io_ok = false; return Digest{}; }
      done += got;
      for(std::size_t off=0; off<got; ){
        auto take = static_cast<std::size_t>(std::min<std::uint64_t>(got-off, AICH_BLOCK_SIZE-fill));
        blk.update(std::span<const std::byte>(buf.data()+off, take));
        fill += take; off += take;
        if(fill == AICH_BLOCK_SIZE){ blocks.push_back(blk.finish()); fill = 0; }
      }
    }
    // part 末尾的短块: 满 part 的末块只有 143360B(9728000 不是 184320 的整数倍), 末 part 更短。
    if(fill > 0) blocks.push_back(blk.finish());
    return merge_blocks(blocks, part_size, is_left);
  };
  // 根 isLeft=true(aMule SetFileSize)。n<=PARTSIZE 时整个文件就是一棵 part 子树。
  Digest root = merge_parts(n, true, next_part);
  if(!io_ok) return tl::unexpected(make_error_code(errc::io_error));
  return AICHHash::from_bytes(root);
}
}
