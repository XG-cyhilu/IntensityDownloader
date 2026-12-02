#include <gtest/gtest.h>
#include <vector>
#include <filesystem>
#include <fstream>
#include <string>
#include "ed2k/hash/aich_hasher.hpp"
#include "crypto/sha1.hpp"
using namespace ed2k;
static std::vector<std::byte> fill(std::size_t n,std::uint8_t v){ return std::vector<std::byte>(n,std::byte{v}); }

namespace {
// C5 流式 aich_hash_file 的用具。内容用固定 LCG 而不是单一填充字节: 只有每字节都不同,
// "块/part 边界被读缓冲切错"这类 bug 才会改变根哈希。
std::vector<std::byte> aich_lcg_pattern(std::size_t n){
  std::vector<std::byte> v(n);
  std::uint32_t s = 0x9E3779B9u;
  for(std::size_t i=0;i<n;++i){ s = s*1664525u + 1013904223u; v[i] = std::byte((s>>24)&0xFFu); }
  return v;
}
struct AichTempFile {
  std::filesystem::path path;
  explicit AichTempFile(std::span<const std::byte> d){
    static int ctr = 0;
    auto dir = std::filesystem::temp_directory_path() / "ed2k_hash_stream_test";
    std::filesystem::create_directories(dir);
    path = dir / ("aich_" + std::to_string(ctr++));
    std::ofstream f(path, std::ios::binary);
    if(!d.empty()) f.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
  }
  ~AichTempFile(){ std::error_code ec; std::filesystem::remove(path, ec); }
};
} // namespace
TEST(Aich, SingleBlockEqualsSha1OfData){
  // 文件 < 一个小块且 < 一个 chunk：单块、单 chunk → AICH 根 = SHA1(data)
  auto data=fill(1000,0x41);
  auto a=aich_hash_bytes(data);
  auto s=crypto::sha1(data);
  EXPECT_EQ(a.bytes(), s);
}
TEST(Aich, DeterministicAndStable){
  auto data=fill(AICH_BLOCK_SIZE*3+5, 0x5A);
  auto a1=aich_hash_bytes(data);
  auto a2=aich_hash_bytes(data);
  EXPECT_EQ(a1, a2);                 // 确定性
  EXPECT_EQ(a1.to_base32().size(), 32u);
}
TEST(Aich, DiffersFromPlainSha1WhenMultiBlock){
  auto data=fill(AICH_BLOCK_SIZE*2, 0x33);
  EXPECT_NE(aich_hash_bytes(data).bytes(), crypto::sha1(data)); // 多块走 Merkle
}
namespace {
// 独立参考实现：两级平衡二叉 Merkle（与 aich_hasher.cpp 的 build_subtree 分开编写以交叉校验）。
// 对照 aMule SHAHashSet FindHash + ReCalculateHash。真实 aMule 字节级对照留 R0-1 live。
using RDigest = std::array<std::byte,20>;
RDigest ref_cat(const RDigest& l, const RDigest& r){
  std::array<std::byte,40> b; for(int i=0;i<20;++i){b[i]=l[i];b[20+i]=r[i];}
  return crypto::sha1(b);
}
RDigest ref_build(std::span<const std::byte> d, std::uint64_t n, std::uint64_t base, bool is_left){
  if(n <= base) return crypto::sha1(d.first(static_cast<std::size_t>(n)));
  std::uint64_t nBlocks = n/base + ((n%base)!=0?1:0);
  std::uint64_t nLeft   = ((is_left?nBlocks+1:nBlocks)/2)*base;
  std::uint64_t nRight  = n - nLeft;
  std::uint64_t bl = (nLeft  <= PART_SIZE)?static_cast<std::uint64_t>(AICH_BLOCK_SIZE):PART_SIZE;
  std::uint64_t br = (nRight <= PART_SIZE)?static_cast<std::uint64_t>(AICH_BLOCK_SIZE):PART_SIZE;
  auto L = ref_build(d.first(static_cast<std::size_t>(nLeft)),  nLeft,  bl, true);
  auto R = ref_build(d.subspan(static_cast<std::size_t>(nLeft)), nRight, br, false);
  return ref_cat(L, R);
}
RDigest ref_two_level(std::span<const std::byte> d){
  std::uint64_t n = d.size();
  if(n==0) return crypto::sha1({});
  std::uint64_t root_base = (n <= PART_SIZE)?static_cast<std::uint64_t>(AICH_BLOCK_SIZE):PART_SIZE;
  return ref_build(d, n, root_base, true);
}
} // namespace

TEST(Aich, TwoLevelThreeBlocksMatchesManual){
  // 3 块(<1 part)：两级根 = SHA1(SHA1(h0||h1) || h2)。
  // 注：3 块单 part 的两级 split 恰与旧扁平 lone-child 同根，故此用例兼作两级 left-biased(ceil) 锚点。
  std::vector<std::byte> data(AICH_BLOCK_SIZE*3, std::byte(0x77));
  auto h0 = crypto::sha1(std::span(data).subspan(0, AICH_BLOCK_SIZE));
  auto h1 = crypto::sha1(std::span(data).subspan(AICH_BLOCK_SIZE, AICH_BLOCK_SIZE));
  auto h2 = crypto::sha1(std::span(data).subspan(AICH_BLOCK_SIZE*2, AICH_BLOCK_SIZE));
  std::array<std::byte,40> ab; for(int i=0;i<20;++i){ab[i]=h0[i];ab[20+i]=h1[i];}
  auto L = crypto::sha1(ab);
  std::array<std::byte,40> rb; for(int i=0;i<20;++i){rb[i]=L[i];rb[20+i]=h2[i];}
  auto expected = crypto::sha1(rb);   // SHA1(SHA1(h0||h1) || h2)
  EXPECT_EQ(aich_hash_bytes(data).bytes(), expected);
  EXPECT_EQ(aich_hash_bytes(data).bytes(), ref_two_level(data));
}
TEST(Aich, TwoLevelFourBlocksMatchesManual){
  // 4 块(<1 part)：两级根 = SHA1(SHA1(h0||h1) || SHA1(h2||h3))，验证偶数 split 归并。
  std::vector<std::byte> data(AICH_BLOCK_SIZE*4, std::byte(0x66));
  auto h0 = crypto::sha1(std::span(data).subspan(0, AICH_BLOCK_SIZE));
  auto h1 = crypto::sha1(std::span(data).subspan(AICH_BLOCK_SIZE, AICH_BLOCK_SIZE));
  auto h2 = crypto::sha1(std::span(data).subspan(AICH_BLOCK_SIZE*2, AICH_BLOCK_SIZE));
  auto h3 = crypto::sha1(std::span(data).subspan(AICH_BLOCK_SIZE*3, AICH_BLOCK_SIZE));
  std::array<std::byte,40> ab; for(int i=0;i<20;++i){ab[i]=h0[i];ab[20+i]=h1[i];}
  auto L = crypto::sha1(ab);
  std::array<std::byte,40> cd; for(int i=0;i<20;++i){cd[i]=h2[i];cd[20+i]=h3[i];}
  auto R = crypto::sha1(cd);
  std::array<std::byte,40> root; for(int i=0;i<20;++i){root[i]=L[i];root[20+i]=R[i];}
  EXPECT_EQ(aich_hash_bytes(data).bytes(), crypto::sha1(root));
  EXPECT_EQ(aich_hash_bytes(data).bytes(), ref_two_level(data));
}
TEST(Aich, TwoLevelMultiPartMatchesReference){
  // 跨 part 边界(>9728000)：两级按 part 重新切叶（part0 末叶 143360B 非 184320B），根与扁平必然不同。
  // 用独立参考实现 ref_two_level 交叉校验 aich_hash_bytes。
  // 2 part：9953280B = part0(53块)+part1(2块短)
  std::vector<std::byte> a(AICH_BLOCK_SIZE*54, std::byte(0x77));
  EXPECT_EQ(aich_hash_bytes(a).bytes(), ref_two_level(a));
  // 3 part：PART_SIZE*2+1000 = part0+part1(各53块)+part2(1000B) —— 顶层右子 floor split
  std::vector<std::byte> b(static_cast<std::size_t>(PART_SIZE*2 + 1000), std::byte(0xFF));
  EXPECT_EQ(aich_hash_bytes(b).bytes(), ref_two_level(b));
  // 两级与扁平确实不同（旧扁平 54 块 lone-child 根 ≠ 两级根）
  std::vector<std::array<std::byte,20>> leaves;
  for(std::size_t i=0;i<54;++i) leaves.push_back(crypto::sha1(std::span(a).subspan(i*AICH_BLOCK_SIZE, AICH_BLOCK_SIZE)));
  auto level = leaves;
  while(level.size()>1){
    std::vector<std::array<std::byte,20>> nxt;
    for(std::size_t i=0;i<level.size();i+=2){
      if(i+1<level.size()){ std::array<std::byte,40> bb; for(int k=0;k<20;++k){bb[k]=level[i][k];bb[20+k]=level[i+1][k];} nxt.push_back(crypto::sha1(bb)); }
      else nxt.push_back(level[i]);
    }
    level.swap(nxt);
  }
  EXPECT_NE(aich_hash_bytes(a).bytes(), level[0]);
}

// ---- C5: aich_hash_file 流式读盘(不再一次性把整文件读进内存) ----
// 旧实现就是 aich_hash_bytes(整个文件), 所以"与 aich_hash_bytes 相等"即"与改动前逐字节相等";
// 流式侧是另一套归并代码(merge_blocks/merge_parts), 这组用例是把它和 build_subtree 钉死的唯一手段。
TEST(Aich, StreamFileMatchesInMemoryAtBlockAndPartBoundaries){
  struct Case { std::size_t size; const char* b32; };
  const std::size_t PS = static_cast<std::size_t>(PART_SIZE);
  const Case cases[] = {
    {0,                  "3I42H3S6NNFQ2MSVX7XZKYAYSCX5QBYJ"},  // 空文件: SHA1("")
    {1,                  "VZHSQHPVUXIP6PFNMNY7O3K4FG3NSU7M"},
    {AICH_BLOCK_SIZE-1,  "RFDAXRGOIPYUWW6TL4PM2WZTLVKJ5D3U"},
    {AICH_BLOCK_SIZE,    "4ACBKTOVSM2KX24DGPGMNX2LZINEPKXE"},  // 恰一块 → 根就是叶
    {AICH_BLOCK_SIZE+1,  "X4XXTKAGUVIK4FPGKVCIXHDENU4BWQWV"},  // 两块, 次块 1 字节
    {AICH_BLOCK_SIZE*3,  "VUZ4L7UBVGSW5WZYJAGYA7NIESNBHEHS"},
    {PS-1,               "A66J46XSD52MFGCHQEHG2K4RGCVOS65O"},
    {PS,                 "EP6CSAISSFTHI7LCT4INOYR2GM7PNH76"},  // 恰一 part: 末块只有 143360B
    {PS+1,               "WCL2TX76VIJX4BT6T7QWPB53X7S5EOLX"},  // 两 part, 次 part 1 字节
    {PS*2,               "E7SZDVQZCYAX7CECCQEBMAWOTMINS7DZ"},  // 两 part 均满
    {PS*2+1000,          "ULXYN6SK2Q7N22CM3OPBTJNR6NMJVWGZ"},  // 三 part → 顶层右子 floor 分裂
  };
  for(const auto& c : cases){
    SCOPED_TRACE(c.size);
    auto data = aich_lcg_pattern(c.size);
    AichTempFile tf{data};
    auto disk = aich_hash_file(tf.path);
    ASSERT_TRUE(disk.has_value());
    EXPECT_EQ(disk->bytes(), aich_hash_bytes(data).bytes());
    EXPECT_EQ(disk->to_base32(), c.b32);
  }
}
// 读缓冲大小可注入, 结果必须与它无关 —— 证明缓冲真的被用上, 且块边界(184320)与 part 边界
// (9728000, 不是块的整数倍)落在缓冲中间/正好对齐/超出文件时都算对。
TEST(Aich, StreamFileResultIsIndependentOfIoBufferSize){
  const std::size_t PS = static_cast<std::size_t>(PART_SIZE);
  for(std::size_t size : {std::size_t{1}, AICH_BLOCK_SIZE, PS, PS+1}){
    SCOPED_TRACE(size);
    auto data = aich_lcg_pattern(size);
    AichTempFile tf{data};
    auto ref = aich_hash_bytes(data);
    // 4096 同时整除 184320 与 9728000 → 边界对齐缓冲; 65537 两者都不整除 → 边界落缓冲中间。
    for(std::size_t bufsz : {std::size_t{1}, std::size_t{4096}, std::size_t{65537}, PS*3}){
      if(bufsz == 1 && size > 1) continue;   // 逐字节读 10MB 太慢, 只在小文件上试
      auto r = aich_hash_file(tf.path, bufsz);
      ASSERT_TRUE(r.has_value()) << bufsz;
      EXPECT_EQ(r->bytes(), ref.bytes()) << bufsz;
    }
  }
}
TEST(Aich, StreamFileMissingPathIsIoError){
  auto r = aich_hash_file(std::filesystem::temp_directory_path()/"ed2k_aich_stream_test_nonexistent");
  EXPECT_FALSE(r.has_value());
}
