#include <gtest/gtest.h>
#include <vector>
#include <filesystem>
#include <fstream>
#include <string>
#include "ed2k/hash/ed2k_hasher.hpp"
#include "crypto/md4.hpp"
using namespace ed2k;
static std::vector<std::byte> fill(std::size_t n, std::uint8_t v){
  return std::vector<std::byte>(n, std::byte{v});
}

namespace {
// C5 流式 hash_file 的用具。
// 内容用固定 LCG 生成而不是单一填充字节: 只有每个字节都不同, "读缓冲切分点把字节顺序/长度
// 算错"这类 bug 才会改变 hash —— 全 0x55 的内容对这类错误是瞎的。
std::vector<std::byte> lcg_pattern(std::size_t n){
  std::vector<std::byte> v(n);
  std::uint32_t s = 0x12345678u;
  for(std::size_t i=0;i<n;++i){ s = s*1664525u + 1013904223u; v[i] = std::byte((s>>24)&0xFFu); }
  return v;
}
struct TempFile {
  std::filesystem::path path;
  explicit TempFile(std::span<const std::byte> d){
    static int ctr = 0;
    auto dir = std::filesystem::temp_directory_path() / "ed2k_hash_stream_test";
    std::filesystem::create_directories(dir);
    path = dir / ("ed2k_" + std::to_string(ctr++));
    std::ofstream f(path, std::ios::binary);
    if(!d.empty()) f.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
  }
  ~TempFile(){ std::error_code ec; std::filesystem::remove(path, ec); }
};
} // namespace
TEST(Ed2kHasher, SingleChunkOf0x55_Blue){
  auto data=fill(CHUNK_SIZE,0x55);
  auto r=hash_bytes(data, HashVariant::Blue);
  EXPECT_EQ(r.file_hash.to_hex(), "4127a47867b6110f0f86f2d9845fb374");
}
TEST(Ed2kHasher, SingleChunkOf0x55_Red){
  auto data=fill(CHUNK_SIZE,0x55);
  auto r=hash_bytes(data, HashVariant::Red);
  EXPECT_EQ(r.file_hash.to_hex(), "49e80f377b7e4e706dbd3ecc89f39306");
}
TEST(Ed2kHasher, EmptyFileIsMd4OfEmpty){
  auto r=hash_bytes({}, HashVariant::Blue);
  EXPECT_EQ(r.file_hash.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
  EXPECT_EQ(r.part_hashes.size(), 1u);
}
TEST(Ed2kHasher, SmallFileSingleChunkUsesDirectMd4){
  auto data=fill(100,0x41);
  auto r=hash_bytes(data, HashVariant::Blue);
  EXPECT_EQ(r.part_hashes.size(), 1u);
  EXPECT_EQ(r.file_hash, r.part_hashes[0]); // 单块直接用块哈希
}
TEST(Ed2kHasher, TwoChunksConcatHash){
  auto data=fill(CHUNK_SIZE+10,0x42);
  auto r=hash_bytes(data, HashVariant::Blue);
  EXPECT_EQ(r.part_hashes.size(), 2u);
  EXPECT_NE(r.file_hash, r.part_hashes[0]); // 多块为根哈希
}

// ---- C5: hash_file 流式读盘(不再一次性把整文件读进内存) ----
// 旧实现就是 hash_bytes(整个文件), 所以"与 hash_bytes 逐 part 相等"即"与改动前逐字节相等";
// 另外把 Red 变体的 file_hash 十六进制固化下来当回归钉。
TEST(Ed2kHasher, StreamFileMatchesInMemoryAtChunkBoundaries){
  struct Case { std::size_t size; std::size_t parts_red; const char* red_hex; };
  const Case cases[] = {
    {0,                    1, "31d6cfe0d16ae931b73c59d7e0c089c0"},  // 空文件: 单 part = MD4("")
    {1,                    1, "de2d6f9add4536cd4ae3ef01283db2cc"},
    {CHUNK_SIZE-1,         1, "5da60cbaa0d4fd710000558fecd4b72f"},
    {CHUNK_SIZE,           2, "47f67f58fb2e19ddd8e28dface651e99"},  // 整倍数 → Red 追加空尾 part
    {CHUNK_SIZE+1,         2, "536a970700f200c579a6cc14cd083453"},
    {CHUNK_SIZE*2,         3, "7774cdab4a2958f7ce6043650db72bc2"},  // 整倍数 → Red 追加空尾 part
    {CHUNK_SIZE*2+12345,   3, "94e7e2e236d85896af25284101313634"},  // 跨多 part 的非整倍数
  };
  for(const auto& c : cases){
    SCOPED_TRACE(c.size);
    auto data = lcg_pattern(c.size);
    TempFile tf{data};
    for(auto v : {HashVariant::Red, HashVariant::Blue}){
      auto mem = hash_bytes(data, v);
      auto disk = hash_file(tf.path, v);
      ASSERT_TRUE(disk.has_value());
      EXPECT_EQ(disk->part_hashes.size(), mem.part_hashes.size());
      EXPECT_EQ(disk->part_hashes, mem.part_hashes);
      EXPECT_EQ(disk->file_hash, mem.file_hash);
    }
    auto red = hash_file(tf.path, HashVariant::Red);
    ASSERT_TRUE(red.has_value());
    EXPECT_EQ(red->part_hashes.size(), c.parts_red);
    EXPECT_EQ(red->file_hash.to_hex(), c.red_hex);
  }
}
// Red 空尾 part 规则不依赖 hash_bytes 的独立核对: 整倍数文件的 part 列表必须是
// [MD4(chunk0) .. MD4(chunkN-1), MD4("")], file_hash = MD4(它们的拼接)。P0-2 踩过这条。
TEST(Ed2kHasher, StreamFileRedEmptyTailAtExactMultiple){
  for(std::size_t chunks : {std::size_t{1}, std::size_t{2}}){
    SCOPED_TRACE(chunks);
    auto data = lcg_pattern(CHUNK_SIZE*chunks);
    TempFile tf{data};
    auto r = hash_file(tf.path, HashVariant::Red);
    ASSERT_TRUE(r.has_value());
    ASSERT_EQ(r->part_hashes.size(), chunks+1);
    std::vector<std::byte> concat;
    for(std::size_t i=0;i<chunks;++i){
      auto expect = crypto::md4(std::span<const std::byte>(data).subspan(i*CHUNK_SIZE, CHUNK_SIZE));
      EXPECT_EQ(r->part_hashes[i].bytes(), expect);
      for(auto b : expect) concat.push_back(b);
    }
    auto empty = crypto::md4({});
    EXPECT_EQ(r->part_hashes.back().bytes(), empty);
    for(auto b : empty) concat.push_back(b);
    EXPECT_EQ(r->file_hash.bytes(), crypto::md4(concat));
  }
}
// 读缓冲大小是可注入的, 结果必须与它无关 —— 既证明缓冲真的被用上(不是又把整文件读进来了),
// 也证明 part 边界落在缓冲中间/正好对齐/大于文件时都算对。
TEST(Ed2kHasher, StreamFileResultIsIndependentOfIoBufferSize){
  for(std::size_t size : {std::size_t{0}, std::size_t{1}, CHUNK_SIZE, CHUNK_SIZE+1}){
    SCOPED_TRACE(size);
    auto data = lcg_pattern(size);
    TempFile tf{data};
    auto ref = hash_bytes(data, HashVariant::Red);
    // 4096 整除 CHUNK_SIZE(9728000 = 4096*2375) → part 边界正好落在缓冲边界;
    // 65537 不整除 → part 边界落在缓冲中间; CHUNK_SIZE*3 → 一次读比文件还大。
    for(std::size_t bufsz : {std::size_t{1}, std::size_t{4096}, std::size_t{65537}, CHUNK_SIZE*3}){
      if(bufsz == 1 && size > 1) continue;   // 逐字节读 10MB 太慢, 只在小文件上试
      auto r = hash_file(tf.path, HashVariant::Red, bufsz);
      ASSERT_TRUE(r.has_value()) << bufsz;
      EXPECT_EQ(r->part_hashes, ref.part_hashes) << bufsz;
      EXPECT_EQ(r->file_hash, ref.file_hash) << bufsz;
    }
  }
}
TEST(Ed2kHasher, StreamFileMissingPathIsIoError){
  auto r = hash_file(std::filesystem::temp_directory_path()/"ed2k_hash_stream_test_nonexistent");
  EXPECT_FALSE(r.has_value());
}
