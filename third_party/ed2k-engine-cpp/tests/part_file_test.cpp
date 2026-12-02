#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include "ed2k/download/part_file.hpp"
#include "ed2k/metfile/known_part_met.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/util/error.hpp"
#include "crypto/md4.hpp"
using namespace ed2k; using namespace ed2k::download;
// 驱动协程的既有测试惯例(与 download_test.cpp / download_progress_test.cpp 同款): IoRuntime 的
// run() 由 work guard 撑着, 必须在协程完成回调里显式 stop() 才会返回 —— 直接用裸 io_context::run
// 驱动 write_block_async 的 strand 跳转会悬死, 故统一走这条被全部异步用例验证过的路径。
template <class F> static void run_coro(ed2k::net::IoRuntime& rt, F&& body){
  bool done=false;
  boost::asio::co_spawn(rt.context(),
    [&]() -> boost::asio::awaitable<void>{ co_await body(); done=true; co_return; },
    [&](std::exception_ptr e){ rt.stop(); if(e) std::rethrow_exception(e); });
  rt.run(); rt.restart(); EXPECT_TRUE(done);
}
static constexpr std::uint64_t PART = 9728000;
static constexpr std::uint64_t AICH_BLK = AICH_BLOCK_SIZE;   // = ed2k::AICH_BLOCK_SIZE (aich_hasher.hpp)
static std::vector<std::byte> make_part_data(std::uint8_t fill, std::uint64_t len){
  return std::vector<std::byte>(len, std::byte(fill));
}
static PartHash md4_of(std::span<const std::byte> d){
  crypto::MD4 m; m.update(d); return PartHash::from_bytes(m.finish());
}
// 把 [0,size) 的所有 per-part 块依次写入 PartFile(块绝不跨 part 边界)
static void write_all_per_part(PartFile& pf, std::span<const std::byte> full, std::uint64_t size){
  std::size_t np = static_cast<std::size_t>((size + PART - 1) / PART);
  for(std::size_t p=0; p<np; ++p){
    std::uint64_t pstart = p*PART;
    std::uint64_t plen = std::min(PART, size - pstart);
    std::size_t nb = static_cast<std::size_t>((plen + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = pstart + b*AICH_BLK;
      std::uint64_t e = std::min(s + AICH_BLK, pstart + plen);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     full.subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
  }
}
TEST(PartFile, WritePartVerifiesAndCompletes){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_p4a_test1"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  std::uint64_t size = PART*2;
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  {
  PartFile pf(path, size, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
  EXPECT_FALSE(pf.complete());
  write_all_per_part(pf, full, size);
  EXPECT_TRUE(pf.complete());
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, WrongPartDataFails){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_p4a_test2"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto wrong = md4_of(make_part_data(0xFF, PART));   // 错误 hash
  {
  PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {wrong});
  write_all_per_part(pf, d0, PART);
  EXPECT_FALSE(pf.complete());   // part MD4 校验失败 -> block_corrupt, part 未置 done
  }
  std::filesystem::remove_all(dir);
}
// audit C1: MD4 校验失败必须重置该 part 的记账状态 (block_done 全 false + part_filled=0),
// 否则 :164 的幂等短路会让重下同一批块被静默丢弃 —— 损坏字节永久留盘, 该 part 永不可验。
// 场景: 先写满一个 part 的全部块 (内容与期望 hash 不符) -> 触发 MD4 校验并失败 -> 断言该 part
// 所有块被重新标记为未完成 -> 再用正确数据重写同一批块 -> 应能重新触发 MD4 并通过、整体 complete。
TEST(PartFile, MD4MismatchResetsPartStateForRedownload){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_md4_reset"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto correct = make_part_data(0x11, PART);
  auto corrupt = make_part_data(0xFF, PART);   // 内容不同 -> 组装后 MD4 与期望值不符
  auto h0 = md4_of(correct);                    // part 的真实期望 hash (仅 correct 数据能通过)
  {
  PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
  std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
  // 1) 写入损坏数据的全部块: 末块写入时 part 攒满触发 MD4 校验, 应失败 (block_corrupt)。
  for(std::size_t b=0; b<nb; ++b){
    std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
    auto w = pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                   std::span(corrupt).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    if(b+1 == nb) EXPECT_FALSE(w.has_value()) << "末块写入应触发 MD4 校验并因内容损坏而失败";
  }
  EXPECT_FALSE(pf.complete());
  // 2) 状态应被重置: 该 part 的所有块应重新变为未完成 (block_done 全 false)。
  for(std::size_t b=0; b<nb; ++b)
    EXPECT_FALSE(pf.is_block_done(0, b)) << "block " << b << " 应在 MD4 失败后被重置为未完成";
  auto pend = pf.pending_blocks();
  EXPECT_EQ(pend.size(), nb) << "MD4 失败后该 part 全部块应重新变为待下载";
  // 3) 重下正确数据: 若 part_filled 未归零 (bug), 重写会导致累计字节数永远无法再等于整 part 长度,
  //    MD4 校验将不会再触发, complete() 会永久为 false —— 这正是本用例要捕获的回归。
  for(std::size_t b=0; b<nb; ++b){
    std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
    auto w = pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                   std::span(correct).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    EXPECT_TRUE(w.has_value()) << "block " << b << " 重下正确数据应成功写入";
  }
  EXPECT_TRUE(pf.complete()) << "重下正确数据后该 part 应重新通过 MD4 校验并整体完成";
  }
  std::filesystem::remove_all(dir);
}
// === P0-2: 文件大小恰为 PART_SIZE 整数倍时, part 0 必须拿 hashset 的 part_hashes[0] 校验 ===
// 我方哈希器走 aMule 的 Red 变体: 文件恰为整数倍时在末尾追加一个空尾 part 的 MD4(""),
// 于是 file_hash = MD4(MD4(data) || MD4("")) —— 与 part 0 的 MD4 **不相等**(见
// hash/ed2k_hasher.cpp:16-23)。构造器此前对空 part_hashes 无条件自合成 {file_hash}, 结果是
// part 0 一凑满就 MD4 不符 -> reset_part -> 整 part 重下, 每轮烧 9.28MB 的无限循环。
// 本用例走"正常路径": 对端如实给了 n+1 个 hash 的 hashset, part 0 用 part_hashes[0] 校验, 通过。
TEST(PartFile, ExactPartSizeMultipleVerifiesAgainstHashsetPartHash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_exact_multiple"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0);
  auto tail = md4_of(std::span<const std::byte>{});          // Red 变体的空尾 part
  crypto::MD4 m; m.update(h0.bytes()); m.update(tail.bytes());
  const auto file_hash = FileHash::from_bytes(m.finish());   // = MD4(h0 || MD4("")) ≠ h0
  ASSERT_FALSE(file_hash == h0)
      << "用例前提: 整数倍文件的 file_hash 必须不等于 part 0 的 MD4, 否则测不出该缺陷";
  {
    PartFile pf(path, PART, file_hash, {h0, tail});   // hashset 比数据 part 数多一个(空尾)
    write_all_per_part(pf, d0, PART);
    EXPECT_TRUE(pf.complete()) << "part 0 必须与 part_hashes[0] 比对, 而不是与 file_hash 比对";
  }
  std::filesystem::remove_all(dir);
}
// 同款, 2 个数据 part(hashset 3 项)—— 证明"多一个空尾 hash"不会把数据 part 的下标算错。
TEST(PartFile, ExactTwoPartMultipleVerifiesAllDataParts){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_exact_multiple2"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  auto h0 = md4_of(d0), h1 = md4_of(d1), tail = md4_of(std::span<const std::byte>{});
  crypto::MD4 m; m.update(h0.bytes()); m.update(h1.bytes()); m.update(tail.bytes());
  const auto file_hash = FileHash::from_bytes(m.finish());
  {
    PartFile pf(path, PART*2, file_hash, {h0, h1, tail});
    write_all_per_part(pf, full, PART*2);
    EXPECT_TRUE(pf.complete());
    EXPECT_TRUE(pf.pending_blocks().empty());
    EXPECT_EQ(pf.done_bytes(), PART*2) << "空尾 part 不占数据 part 槽, 不得被算进进度";
  }
  std::filesystem::remove_all(dir);
}
// 自合成的适用面: **只有真正的单 part 文件(size < PART_SIZE)** 才满足"file_hash 就是该 part 的
// MD4"。整数倍文件拿不到 hashset 时无从校验 —— 必须以可诊断的失败收场(该 part 退回待下载),
// 绝不能伪造一个必然对不上的期望值, 把好数据判成损坏后无限重下。
TEST(PartFile, ExactPartSizeMultipleWithoutHashsetDoesNotSynthesizeFileHash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_exact_no_hashset"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0);
  auto tail = md4_of(std::span<const std::byte>{});
  crypto::MD4 m; m.update(h0.bytes()); m.update(tail.bytes());
  const auto file_hash = FileHash::from_bytes(m.finish());
  {
    PartFile pf(path, PART, file_hash, {});   // 空 hashset: 修复前会被合成为 {file_hash}
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0;b<nb;++b){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      auto w = pf.write_block(s, e, std::span(d0).subspan(static_cast<std::size_t>(s),
                                                          static_cast<std::size_t>(e-s)));
      if(b+1 < nb) EXPECT_TRUE(w.has_value()) << "block " << b;
    }
    EXPECT_FALSE(pf.complete());
    EXPECT_FALSE(pf.pending_blocks().empty())
        << "无 hashset 又无法自合成时该 part 必须退回待下载, 而不是被永久判成完成";
  }
  std::filesystem::remove_all(dir);
}
// 反面固定: 真正的单 part 文件(size < PART_SIZE)照旧自合成 —— eD2k 对这类文件的定义就是
// file_hash == 该 part 的 MD4, 对端(aMule GetHashCount()==0)也确实不会应答 hashset。
TEST(PartFile, SubPartSizeFileStillSynthesizesFileHashAsPartHash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_single_part_synth"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  const std::uint64_t size = 3386997;                 // < PART, 19 个 AICH 块
  auto full = make_part_data(0x5A, size);
  const auto file_hash = md4_of(full);   // FileHash/PartHash 同为 MD4Hash
  {
    PartFile pf(path, size, file_hash, {});
    write_all_per_part(pf, full, size);
    EXPECT_TRUE(pf.complete()) << "单 part 文件的 file_hash 就是该 part 的 MD4, 自合成必须继续成立";
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, ResumeSkipsVerifiedPart){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_p4a_test3"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  // 先下载完整
  { PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
    write_all_per_part(pf, full, PART*2); }
  // 重新打开:已校验的 part 应标记 done
  {
  PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
  EXPECT_TRUE(pf.complete());                          // 两 part 已校验
  auto missing = pf.missing_parts_peer_has({true,true});
  EXPECT_TRUE(missing.empty());
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, GapsForMissing){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_p4a_test4"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  {
  PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(make_part_data(0x22,PART))});
  // 只写覆盖 part0 的 per-part 块 0..52 (块 52 = [9584640, 9728000), 不跨界)
  std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
  for(std::size_t b=0; b<nb; ++b){
    std::uint64_t s = b*AICH_BLK;
    std::uint64_t e = std::min(s + AICH_BLK, PART);
    (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                   std::span(full).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
  }
  EXPECT_TRUE(pf.complete() == false);
  auto g = pf.gaps();
  ASSERT_EQ(g.size(), 1u);
  EXPECT_EQ(g[0].first, PART);
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, WriteBlockIdempotent){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_idem"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  {
    PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0)});
    // 写第 0 块两次:幂等,不重复计数
    std::size_t blk = 184320;
    auto b0 = make_part_data(0x11, blk);
    EXPECT_TRUE(pf.write_block(0, std::uint32_t(blk), b0).has_value());
    EXPECT_TRUE(pf.write_block(0, std::uint32_t(blk), b0).has_value());   // 重复写同块
    EXPECT_FALSE(pf.complete());   // 仅 1/53 块
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, IncrementalBlocksCompletePart){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_incr"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  {
    PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0)});
    std::size_t blk = 184320;
    for(std::size_t off=0; off<PART; off+=blk){
      std::uint32_t start = std::uint32_t(off);
      std::uint32_t end = std::uint32_t(std::min<std::uint64_t>(off+blk, PART));
      EXPECT_TRUE(pf.write_block(start, end, std::span(d0).subspan(off, end-start)).has_value());
    }
    EXPECT_TRUE(pf.complete());   // 所有 per-part 块写齐 -> part MD4 校验通过
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, PendingBlocksAfterReopen){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_reopen"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  // 完整下载 part0(per-part 块 0..52, 块 52 = [9584640, 9728000) 不跨界)
  { PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLK;
      std::uint64_t e = std::min(s + AICH_BLK, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(full).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    } }
  // 重新打开:part0 已验证 -> part0 所有块 done; part1 53 块 pending。
  {
  PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
  EXPECT_TRUE(pf.is_block_done(0, 0));
  EXPECT_FALSE(pf.is_block_done(1, 0));   // part1 未校验
  auto pend = pf.pending_blocks();
  EXPECT_EQ(pend.size(), 53u);
  for(auto [p,b] : pend) EXPECT_EQ(p, 1u);   // 全是 part1 的块
  }
  std::filesystem::remove_all(dir);
}
// per-part 块边界手验: part0 末块(52)= [9584640, 9728000) 恰止于 part0 终点;
// part1 首块(0)= [9728000, ...) 自 part 边界起。写入连续触发 part0 MD4; 重写幂等。
TEST(PartFile, PartBoundaryBlock){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_span"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  std::uint64_t size = PART*2;
  auto d0 = make_part_data(0x11, PART), d1 = make_part_data(0x22, PART);
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  {
    PartFile pf(path, size, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {md4_of(d0), md4_of(d1)});
    // 写 part0 块 0..51: part_filled_[0]=9584640, part0 未满。
    for(std::size_t b=0; b<=51; ++b){
      std::uint64_t s=b*AICH_BLK, e=s+AICH_BLK;
      EXPECT_TRUE(pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                                 std::span(full).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s))).has_value());
    }
    EXPECT_FALSE(pf.complete());   // part0 缺 143360B, part1 空
    // 写 part0 末块 52 = [9584640, 9728000): 完成 part0(MD4 触发)。
    std::uint64_t s52=52*AICH_BLK, e52=std::min(s52+AICH_BLK, PART);   // [9584640, 9728000)
    EXPECT_EQ(s52, 9584640u);
    EXPECT_EQ(e52, 9728000u);
    EXPECT_TRUE(pf.write_block(static_cast<std::uint32_t>(s52), static_cast<std::uint32_t>(e52),
                               std::span(full).subspan(static_cast<std::size_t>(s52), static_cast<std::size_t>(e52-s52))).has_value());
    EXPECT_FALSE(pf.complete());   // part0 done, part1 仍缺
    auto gaps = pf.gaps();
    ASSERT_EQ(gaps.size(), 1u);
    EXPECT_EQ(gaps[0].first, PART);   // 仅 part1 缺失
    // 幂等: 重写 part0 末块无副作用(不重复 MD4 / 不重复计数)
    EXPECT_TRUE(pf.write_block(static_cast<std::uint32_t>(s52), static_cast<std::uint32_t>(e52),
                               std::span(full).subspan(static_cast<std::size_t>(s52), static_cast<std::size_t>(e52-s52))).has_value());
    EXPECT_FALSE(pf.complete());
    // 补齐 part1: per-part 块 0..52
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s=PART + b*AICH_BLK, e=std::min(s+AICH_BLK, PART+PART);
      EXPECT_TRUE(pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                                 std::span(full).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s))).has_value());
    }
    EXPECT_TRUE(pf.complete());
  }
  std::filesystem::remove_all(dir);
}

// === P4c-3 M2: .part.met 续传 ===
// met-first 路径区分测试: 有效 met → 恢复 part_done_ 无需重哈希。三测试覆盖 met 与 rehash
// 分歧场景 (数据有效时两者一致, 故需构造分歧):
//   1) 有效 met + 盘上数据损坏 → met 受信 (rehash 会取消 done) → 证 met-first 生效
//   2) 损坏 met (bad magic) + 有效数据 → 回退 rehash → 恢复 done
//   3) 陈旧 met (part_hashes 不符) + 有效数据 → 忽略 met → rehash (rehash 与 met 分歧)

// (1) met 受信优先于盘上数据。设计权衡: met 仅在 part MD4 校验通过时写盘故受信,
//     牺牲盘上数据事后损坏的检测换 D1 性能 (避整文件重哈希)。
TEST(PartFile, ResumeFromPartMetTrustedOverCorruptData){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_met_trust"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0), h1 = md4_of(make_part_data(0x22, PART));
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  { PartFile pf(path, PART*2, fh, {h0,h1});                      // 写完 part0 → met 落盘 (part0 done, part1 gap)
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0;b<nb;++b){
      std::uint64_t s=b*AICH_BLK, e=std::min(s+AICH_BLK, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
    EXPECT_TRUE(pf.is_block_done(0,0));
    EXPECT_FALSE(pf.complete());
  }
  {
    auto met = path; met += ".part.met";
    std::ifstream m(met, std::ios::binary);
    ASSERT_TRUE(m.is_open());
    char first = 0;
    m.read(&first, 1);
    ASSERT_EQ(m.gcount(), 1);
    EXPECT_EQ(static_cast<unsigned char>(first), 0xE0u) << "PartFile should save aMule .part.met format";
  }
  { std::fstream z(path, std::ios::binary | std::ios::in | std::ios::out);  // 破坏 part0 数据 (大小不变 → 防截断不触发)
    std::vector<char> zero(static_cast<std::size_t>(PART), 0); z.seekp(0); z.write(zero.data(), static_cast<std::streamsize>(PART)); }
  { PartFile pf(path, PART*2, fh, {h0,h1});                      // 重开: met 标 part0 done → 受信 (rehash 读零→md4≠h0→取消)
    EXPECT_TRUE(pf.is_block_done(0,0)) << "met-first 应受信 part0 done (不重哈希)";
    EXPECT_FALSE(pf.is_block_done(1,0));
    auto pend = pf.pending_blocks();
    EXPECT_EQ(pend.size(), 53u);
    for(auto [p,b] : pend) EXPECT_EQ(p, 1u);
  }
  std::filesystem::remove_all(dir);
}
// (2) .part.met 损坏 (bad magic) → 回退 rehash_all (P4a 安全网)。数据有效 → rehash 恢复 part0 done。
TEST(PartFile, CorruptPartMetFallsBackToRehash){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_met_corrupt"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0), h1 = md4_of(make_part_data(0x22, PART));
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  { PartFile pf(path, PART*2, fh, {h0,h1});
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0;b<nb;++b){
      std::uint64_t s=b*AICH_BLK, e=std::min(s+AICH_BLK, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
  }
  auto met = path; met += ".part.met";
  { std::ofstream m(met, std::ios::binary | std::ios::trunc); std::array<char,1> bad{'\x99'}; m.write(bad.data(), 1); }
  { PartFile pf(path, PART*2, fh, {h0,h1});                      // met 解析失败 → rehash → part0 数据有效 → done
    EXPECT_TRUE(pf.is_block_done(0,0)) << "met 损坏 → rehash 回退 → part0 (数据有效) done";
    EXPECT_FALSE(pf.is_block_done(1,0));
  }
  std::filesystem::remove_all(dir);
}
// (3) 陈旧 .part.met (part_hashes 不匹配本文件) → 忽略 → rehash。分歧点: met gaps 空 → 误用会标 part0 done;
//     rehash 读 d0 → md4(d0)=h0≠h0_wrong → part0 not done。断言 not done → 证陈旧 met 被忽略 + rehash 执行。
TEST(PartFile, StalePartMetHashMismatchIgnored){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_met_stale"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0), h1 = md4_of(make_part_data(0x22, PART));
  auto h0_wrong = md4_of(make_part_data(0xFF, PART));            // 不同于 d0 的 part hash
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  { PartFile pf(path, PART*2, fh, {h0,h1});                      // 写完 part0 → met 落盘 (part_hashes=[h0,h1])
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0;b<nb;++b){
      std::uint64_t s=b*AICH_BLK, e=std::min(s+AICH_BLK, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
  }
  // 重开为 "不同文件": part0 hash 不符 → met 陈旧 → 忽略 → rehash。
  // rehash: part0 读 d0→md4=h0≠h0_wrong→not done; part1 无数据→not done。pending=106。
  { PartFile pf(path, PART*2, fh, {h0_wrong,h1});
    EXPECT_FALSE(pf.is_block_done(0,0)) << "陈旧 met 应忽略, rehash 读 d0≠h0_wrong → part0 not done";
    EXPECT_FALSE(pf.is_block_done(1,0));
    EXPECT_EQ(pf.pending_blocks().size(), 106u);
  }
  std::filesystem::remove_all(dir);
}

// === E1: 块级 .part.met 续传 ===
// 审计 E1: save_met() 此前只落盘整 part 粒度的 gaps(), 未完成 part 内已写入的块级进度不落盘。
// 暂停/取消丢失协程后, resume 只能靠 gaps() 判断"part 未完成"→ 该 part 全部块(含已下载的)重下,
// 对大文件多源下载浪费严重。本测试验证: 显式 save_met() 落盘未完成 part 的块位图, 重新打开后
// 已写入块被正确恢复为 done(不重下), 仅剩余块 pending; 补齐剩余块后 part 仍能正常触发 MD4 完成。
// 写入模式故意不连续(0..24 常规块 + 末块 52 短块 143360B), 同时覆盖"非前缀恢复模式"与"末块
// 长度不同于常规块"两个 part_filled 记账边界。
TEST(PartFile, ResumePersistsPartialBlockProgress){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_partial_persist"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0);
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
  ASSERT_EQ(nb, 53u);
  std::vector<std::size_t> written_blocks;
  for(std::size_t b=0;b<=24;++b) written_blocks.push_back(b);
  written_blocks.push_back(52);   // 末块(143360B, 短于常规 AICH_BLK), 与前缀不连续
  {
    PartFile pf(path, PART, fh, {h0});
    for(std::size_t b : written_blocks){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      auto w = pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
      EXPECT_TRUE(w.has_value()) << "block " << b;
    }
    EXPECT_FALSE(pf.complete());   // part 未整体完成(缺 25..51)
    for(std::size_t b : written_blocks) EXPECT_TRUE(pf.is_block_done(0,b)) << "block " << b;
    for(std::size_t b=25;b<=51;++b) EXPECT_FALSE(pf.is_block_done(0,b)) << "block " << b;
    pf.save_met();   // 显式 flush(暂停/取消路径的落盘时机), 落盘块级位图(E1)
  }
  // 重新打开(模拟 resume): 已写块应恢复为 done(不重下); 仅 25..51 pending。
  {
    PartFile pf(path, PART, fh, {h0});
    EXPECT_FALSE(pf.complete());
    for(std::size_t b : written_blocks)
      EXPECT_TRUE(pf.is_block_done(0,b)) << "resume 后 block " << b << " 应恢复为 done(此前已落盘)";
    for(std::size_t b=25;b<=51;++b)
      EXPECT_FALSE(pf.is_block_done(0,b)) << "block " << b << " 未写入, 应仍为 pending";
    auto pend = pf.pending_blocks();
    EXPECT_EQ(pend.size(), 27u) << "resume 后仅剩余 25..51 共 27 块应 pending(不应整 part 重下 53 块)";
    for(auto [p,b] : pend){ EXPECT_EQ(p, 0u); EXPECT_GE(b, 25u); EXPECT_LE(b, 51u); }
    // 补齐剩余块: part 应能正常触发 MD4 并完成(证 part_filled 记账在恢复后仍正确累计)。
    for(std::size_t b=25;b<=51;++b){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      auto w = pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
      EXPECT_TRUE(w.has_value()) << "block " << b;
    }
    EXPECT_TRUE(pf.complete()) << "补齐剩余块后 part 应通过 MD4 校验并完成";
  }
  std::filesystem::remove_all(dir);
}

TEST(PartFile, AmulePartPathLoadsSiblingPartMet){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_amule_sibling_met"; std::filesystem::create_directories(dir);
  auto path = dir/"001.part";
  auto met = path; met += ".met";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0), h1 = md4_of(make_part_data(0x22, PART));
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");

  {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    std::vector<char> zero(static_cast<std::size_t>(PART), 0);
    f.write(zero.data(), static_cast<std::streamsize>(zero.size()));
    f.seekp(static_cast<std::streamoff>(PART * 2 - 1));
    char last = 0;
    f.write(&last, 1);
  }
  {
    PartFileState st;
    st.hash = fh;
    st.part_hashes = {h0, h1};
    st.size = PART * 2;
    st.gaps = {{PART, PART * 2}};
    auto bytes = write_part_met(st);
    std::ofstream m(met, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

  {
    PartFile pf(path, PART * 2, fh, {h0, h1});
    EXPECT_TRUE(pf.is_block_done(0, 0)) << "aMule 001.part should load sibling 001.part.met";
    EXPECT_FALSE(pf.is_block_done(1, 0));
    auto pending = pf.pending_blocks();
    EXPECT_EQ(pending.size(), 53u);
    for(auto [p,b] : pending) EXPECT_EQ(p, 1u);
  }
  std::filesystem::remove_all(dir);
}

// 下载完成后 .part.met 必须被清理: 它只服务于未完成时的续传恢复, 完成后留在下载目录
// 就是用户可见的垃圾文件(实测下完的 exe 旁边残留 xxx.exe.part.met)。未完成时则必须保留。
TEST(PartFile, DiscardMetRemovesResumeBookkeeping){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_discard_met"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto met = path; met += ".part.met";
  auto d0 = make_part_data(0x11, PART);
  auto h0 = md4_of(d0), h1 = md4_of(make_part_data(0x22, PART));
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");

  // PartFile 持有数据文件的 fstream, Windows 上未关闭前 remove_all 会失败, 故与本文件其它
  // 用例一致: 把 pf 限定在内层作用域, 析构后再清理目录。
  {
    PartFile pf(path, PART*2, fh, {h0,h1});
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0;b<nb;++b){
      std::uint64_t s=b*AICH_BLK, e=std::min(s+AICH_BLK, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(d0).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
    pf.save_met();
    EXPECT_TRUE(std::filesystem::exists(met)) << "未完成时必须保留 met 供 resume";

    pf.discard_met();
    EXPECT_FALSE(std::filesystem::exists(met)) << "discard_met 必须删除 .part.met";
    EXPECT_TRUE(std::filesystem::exists(path)) << "数据文件不受影响";

    pf.discard_met();   // 幂等: 再删一次不得抛异常
    EXPECT_FALSE(std::filesystem::exists(met));
  }
  std::filesystem::remove_all(dir);
}

// 例外面: aMule 风格输出(xxx.part)的兄弟 met 属于 aMule 临时目录自身的记账约定, 由 aMule 在
// 完成时与 .part 一并处理。本引擎不会把 xxx.part 改名为最终文件名, 只删 met 会留下一个没有
// 记账的孤儿 .part, 故完成后必须保留它(Download.ResumesFromAmulePartMetSibling 亦依赖此)。
TEST(PartFile, DiscardMetKeepsAmuleSiblingMet){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_discard_amule"; std::filesystem::create_directories(dir);
  auto path = dir/"001.part";
  auto met = path; met += ".met";
  auto h0 = md4_of(make_part_data(0x11, PART)), h1 = md4_of(make_part_data(0x22, PART));
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");

  {
    PartFile pf(path, PART*2, fh, {h0,h1});
    pf.save_met();
    EXPECT_TRUE(std::filesystem::exists(met)) << "前置: 兄弟 met 应已落盘";
    pf.discard_met();
    EXPECT_TRUE(std::filesystem::exists(met)) << "aMule 兄弟 met 不应被删除(否则留下孤儿 .part)";
  }
  std::filesystem::remove_all(dir);
}

// === F1: 完成判定必须以逐 part MD4 校验通过为准 ===
// 恢复路径此前无条件信任 .part.met: 只要 met 声称该 part 无 gap 且数据文件长度 >= part 终点,
// 就直接置 part_done。而"文件长度"在多源乱序写入下毫无意义——末块一落盘文件就达全长, 中间仍
// 可能全是空洞。met 若因任何原因(旧代协程覆写、外部工具、崩溃时序)声称无 gap, 残缺文件就会被
// 判 complete() → run() 报成功 → discard_met() 删掉续传记账 → 残缺文件被当成品交付。
// 本用例构造该分歧: 盘上留 15..17 三块空洞但文件已达全长, met 伪造为"无 gap"。
TEST(PartFile, IncompleteDataWithGaplessMetMustNotReportComplete){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_gapless_met_incomplete";
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto met = path; met += ".part.met";
  const std::uint64_t size = 3386997;          // 单 part(< PART), 19 个 AICH 块
  auto full = make_part_data(0x5A, size);
  auto h0 = md4_of(full);
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const std::size_t nb = static_cast<std::size_t>((size + AICH_BLK - 1) / AICH_BLK);
  ASSERT_EQ(nb, 19u);
  {
    PartFile pf(path, size, fh, {h0});
    std::vector<std::size_t> blocks;
    for(std::size_t b=0;b<=14;++b) blocks.push_back(b);
    blocks.push_back(nb-1);                    // 末块先落盘 → 文件长度立刻达全长, 15..17 仍是空洞
    for(std::size_t b : blocks){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, size);
      auto w = pf.write_block(s, e, std::span(full).subspan(static_cast<std::size_t>(s),
                                                            static_cast<std::size_t>(e-s)));
      EXPECT_TRUE(w.has_value()) << "block " << b;
    }
    EXPECT_FALSE(pf.complete());
    pf.save_met();
  }
  EXPECT_EQ(std::filesystem::file_size(path), size)
      << "末块落盘后文件长度已达全长: 'data_sz >= pend' 这一防截断判据对空洞完全无效";
  {
    PartFileState st;                          // 伪造一份合法但"无 gap"的 met
    st.hash = fh; st.part_hashes = {h0}; st.size = size; st.gaps = {};
    auto bytes = write_part_met(st);
    std::ofstream m(met, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  {
    PartFile pf(path, size, fh, {h0});
    EXPECT_FALSE(pf.complete())
        << "met 声称无 gap 但盘上有空洞: 未经 MD4 校验绝不得判定完成";
    EXPECT_FALSE(pf.pending_blocks().empty())
        << "未通过校验的 part 必须重新变为可下载, 否则残缺文件既无法修复也无法被识别";
  }
  std::filesystem::remove_all(dir);
}

// === F1/F2: "全块 done 但 part 未校验" 不得成为死局 ===
// 该状态可由 io_error 分支不重置记账(F2)或外部 met 产生: 块位图全 1 → 无块可分配下载, 而
// write_block 对已 done 的块短路 → 触发 MD4 的那一刻永不再来 → part_done 永远为 false。
// 结果是每次 resume 都立刻以 0 字节失败, 且毒状态被 save_met 反复持久化。
// 断言: 重开后要么已完成(回读校验通过), 要么至少还有块可下载(校验失败被重置), 二者必居其一。
TEST(PartFile, AllBlocksDoneButUnverifiedPartMustNotDeadlock){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_allblocks_unverified";
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto met = path; met += ".part.met";
  const std::uint64_t size = 3386997;
  auto full = make_part_data(0x5A, size);
  auto h0 = md4_of(full);
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const std::size_t nb = static_cast<std::size_t>((size + AICH_BLK - 1) / AICH_BLK);
  {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(full.data()), static_cast<std::streamsize>(full.size()));
  }
  {
    PartFileState st;
    st.hash = fh; st.part_hashes = {h0}; st.size = size;
    st.gaps = {{0, size}};                                                  // met: 该 part 未完成
    st.partial_blocks.emplace_back(0u, std::vector<std::uint8_t>(nb, 1));   // 但块位图全 1
    auto bytes = write_part_met(st);
    std::ofstream m(met, std::ios::binary | std::ios::trunc);
    m.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  {
    PartFile pf(path, size, fh, {h0});
    EXPECT_TRUE(pf.complete() || !pf.pending_blocks().empty())
        << "全块 done 但 part 未校验: 既无块可下又永不可完成 = 死局";
  }
  std::filesystem::remove_all(dir);
}

// === A: 磁盘写失败必须被检测到 ===
// 修复前 write_block 从不检查 f 的流状态: f.write(...) 之后无条件 block_done[part][bip]=true。
// 而 done_bytes() 就是块位图求和(22ea14b 之后进度的唯一来源), 于是保存目录被删/只读/盘满时,
// 进度会以完整线上速率上涨 —— 消费方据此算出正的进度速率、ETA 正常收敛、停滞告警被关掉,
// UI 全程显示一次健康的下载, 直到整个 part 灌满回读 MD4 失败才回落, 而那时错误码是 io_error
// (terminal) → 该源被永久丢弃, 换下一个源再演一遍。
// 本用例构造"父目录不存在"的输出路径: 构造函数里的 ofstream 建档与 f.open 双双失败, 此后每一次
// 写盘都是静默 no-op —— 与"U 盘被拔掉/目录被删"在流状态上完全同形。
TEST(PartFile, WriteFailureIsReportedAndDoesNotMarkBlockDone){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_disk_fail";
  std::filesystem::remove_all(dir);                       // 刻意**不**创建: 父目录必须不存在
  auto path = dir/"missing_parent"/"f";
  auto data = make_part_data(0x11, PART);
  auto h0 = md4_of(data);
  PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
  ASSERT_FALSE(pf.open_for_write()) << "用例前提: 该路径必须打不开, 否则测的不是磁盘失败";
  auto w = pf.write_block(0, AICH_BLK, std::span(data).subspan(0, static_cast<std::size_t>(AICH_BLK)));
  EXPECT_FALSE(w.has_value()) << "写盘失败必须如实返回错误, 不得静默当成功";
  if(!w) EXPECT_EQ(w.error(), make_error_code(errc::disk_error))
      << "必须与'对端给了坏数据'(block_corrupt)区分开: 磁盘故障不该归咎于源";
  EXPECT_FALSE(pf.is_block_done(0, 0))
      << "写盘没成功却把块记为已完成 = 记账认的是'我调用过 write', 不是'写成功了'";
  EXPECT_EQ(pf.done_bytes(), 0u)
      << "一个字节都没落盘, 进度不得上涨(否则消费方看到的是一次健康的假下载)";
  EXPECT_FALSE(pf.complete());
  std::filesystem::remove_all(dir);
}

// === audit A 补全: write_at **中途**失败(seekp/write/flush)的故障注入 ===
// 上面的用例走的是"父目录不存在 → 构造时 f.open 失败"一条路, write_at 首行 is_open 就短路了;
// 而生产上更常见的形状是: 文件已成功打开, 下载进行中盘满/底层 IO 错误/介质被拔 —— 对应
// write_at 内部 seekp/write/flush 三个检查分支, 此前零覆盖。write_fault_hook 在指定阶段预置
// 失败位, 使紧随其后的真实操作退化为失败的那一次, 走的正是生产自己的检查分支(注入只制造状态,
// 不绕过逻辑, 见 part_file.hpp 声明处注释)。
// RAII 复位: 钩子是全局注入面, 断言失败/提前返回时也必须清掉, 否则污染同进程内的后续用例。
struct WriteFaultGuard {
  ~WriteFaultGuard(){ PartFile::write_fault_hook = nullptr; }
};
// 单块单 part 的最小文件: 首写命中指定阶段的注入 → write_block 必须回 disk_error(而非归咎于源
// 的 io_error/block_corrupt)且不置位 block_done、进度不涨; 故障解除后重写**同一块**必须成功落盘
// 并触发整 part MD4 校验通过(可恢复性: 一次写失败只表现为该块仍 pending, 不毒化任何状态)。
static void run_write_fault_recovery_case(PartFile::WriteFaultStage stage, const char* tag){
  auto dir = std::filesystem::temp_directory_path()/(std::string("ed2k_pf_fault_")+tag);
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  const std::uint64_t size = AICH_BLK;   // 单 part 单块: 重写成功即触发 MD4 判决, 端到端最短
  auto data = make_part_data(0x11, size);
  auto h0 = md4_of(data);
  {
    WriteFaultGuard guard;
    PartFile pf(path, size, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
    ASSERT_TRUE(pf.open_for_write())
        << "用例前提: 文件必须成功打开 —— 否则走的是 is_open 短路, 测的不是中途失败分支";
    std::size_t hook_hits = 0;
    PartFile::write_fault_hook = [&, stage](PartFile::WriteFaultStage s, std::uint64_t, std::size_t){
      if(s != stage) return false;
      ++hook_hits;
      return true;
    };
    auto w = pf.write_block(0, size, data);
    EXPECT_FALSE(w.has_value()) << tag << ": 写中途失败必须如实返回错误, 不得静默当成功";
    if(!w) EXPECT_EQ(w.error(), make_error_code(errc::disk_error))
        << tag << ": 必须是 disk_error(本地磁盘故障), 不得是归咎于源的 io_error/block_corrupt";
    EXPECT_EQ(hook_hits, 1u) << tag << ": 注入点必须恰好命中一次, 否则测的不是该分支";
    EXPECT_FALSE(pf.is_block_done(0, 0)) << tag << ": 写盘没成功不得置位 block_done";
    EXPECT_EQ(pf.done_bytes(), 0u) << tag << ": 没有字节被记账认可, 进度不得上涨";
    EXPECT_EQ(pf.pending_blocks().size(), 1u) << tag << ": 该块必须仍是待下载";
    // 故障解除(盘满被清理/介质恢复): 重写同一块必须成功。write_at 每次从 f.clear() 起头,
    // 上次注入留下的粘性失败位不得影响本次判定 —— 这正是可恢复性的全部含义。
    PartFile::write_fault_hook = nullptr;
    auto w2 = pf.write_block(0, size, data);
    EXPECT_TRUE(w2.has_value()) << tag << ": 故障解除后重写同块必须成功";
    EXPECT_TRUE(pf.is_block_done(0, 0)) << tag;
    EXPECT_TRUE(pf.complete()) << tag << ": 单块 part 重写成功应触发 MD4 校验并整体完成";
  }
  std::filesystem::remove_all(dir);
}
TEST(PartFile, SeekpFailureMidWriteReportsDiskErrorAndRecovers){
  run_write_fault_recovery_case(PartFile::WriteFaultStage::seekp, "seekp");
}
TEST(PartFile, WriteFailureMidWriteReportsDiskErrorAndRecovers){
  run_write_fault_recovery_case(PartFile::WriteFaultStage::write, "write");
}
TEST(PartFile, FlushFailureMidWriteReportsDiskErrorAndRecovers){
  run_write_fault_recovery_case(PartFile::WriteFaultStage::flush, "flush");
}

// async 同形: write_block_async 是 MultiSourceDownload 生产主路径实际调用的写入(写盘与记账之间
// 隔着两次 post) —— sync 分支测了而这条不测, 等于中途失败在生产路径上仍零覆盖。write 阶段注入
// 失败必须同样以 disk_error 收场且不置位; 故障解除后重写同块成功并触发 MD4 完成(可恢复性)。
// disk_ex 传 rt.disk_executor(): 生产同款拓扑(写盘在 disk 线程, 记账在网络线程)。钩子的清除发生
// 在网络线程、且此刻没有在途写入 —— 该赋值先序于下一次 post 进 disk 队列, asio 队列的互斥建立
// 跨线程 happens-before, disk 线程必见新值, 无数据竞争。
TEST(PartFile, WriteBlockAsyncMidWriteFaultReportsDiskErrorAndRecovers){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_fault_async";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  const std::uint64_t size = AICH_BLK;
  auto data = make_part_data(0x22, size);
  auto h0 = md4_of(data);
  ed2k::net::IoRuntime rt;
  {
    WriteFaultGuard guard;
    PartFile pf(path, size, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
    ASSERT_TRUE(pf.open_for_write())
        << "用例前提: 文件必须成功打开 —— 否则走的是 is_open 短路, 测的不是中途失败分支";
    PartFile::write_fault_hook = [](PartFile::WriteFaultStage s, std::uint64_t, std::size_t){
      return s == PartFile::WriteFaultStage::write;
    };
    run_coro(rt, [&]() -> boost::asio::awaitable<void>{
      // 协程体内不可用 ASSERT_*(gtest 宏含裸 return, 与协程冲突): EXPECT_* + 手动守卫(项目惯例)。
      auto w = co_await pf.write_block_async(0, size, data, rt.disk_executor());
      EXPECT_FALSE(w.has_value()) << "async: 写中途失败必须如实返回错误, 不得静默当成功";
      if(!w.has_value()) EXPECT_EQ(w.error(), make_error_code(errc::disk_error))
          << "async: 必须是 disk_error, 不得归咎于源";
      EXPECT_FALSE(pf.is_block_done(0, 0)) << "async: 写盘没成功不得置位 block_done";
      EXPECT_EQ(pf.done_bytes(), 0u) << "async: 没有字节被记账认可, 进度不得上涨";
      PartFile::write_fault_hook = nullptr;   // 故障解除(此刻无在途写入, 见用例顶部注释)
      auto w2 = co_await pf.write_block_async(0, size, data, rt.disk_executor());
      EXPECT_TRUE(w2.has_value()) << "async: 故障解除后重写同块必须成功";
      EXPECT_TRUE(pf.is_block_done(0, 0));
      co_return;
    });
    EXPECT_TRUE(pf.complete()) << "async: 重写成功应触发 MD4 校验并整体完成";
  }
  std::filesystem::remove_all(dir);
}

// P1(.part 参与分享): 下载中的文件对外只能供**已 MD4 校验**的 part。
// 症状(修复前): PartFile 根本没有对外供块的入口, 上传侧唯一的数据源是 KnownFileDB 里 scan_dir
// 扫来的完整文件 —— 我方在活跃 swarm 里零上传贡献, 既不增加全网源数, 也拿不到互惠 credit。
// 对照 eMule CPartFile 的做法: 对外位图逐 part 取"该 part 是否已通过 MD4 校验", 供块时也只放行
// 完整落在已校验 part 内的字节段。
// 本用例固化那条不可逾越的红线: **位图只含已校验 part, 未校验区间的读取一律被拒**。放行未校验
// 字节 = 把坏数据传播到全网(eMule 只分享已校验 part 正是这个理由)。
// 布局: 2 个 part。part 0 写满 -> 末块触发 MD4 并通过; part 1 只写首块 -> 记账上有字节、盘上也
// 确实有那些字节, 但整 part 从未校验过。
TEST(PartFile, PartialShareExposesOnlyVerifiedParts){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_partial_share";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  const std::uint64_t size = PART*2;
  auto d0 = make_part_data(0x33, PART), d1 = make_part_data(0x44, PART);
  std::vector<std::byte> full;
  full.insert(full.end(), d0.begin(), d0.end());
  full.insert(full.end(), d1.begin(), d1.end());
  {
    PartFile pf(path, size, *FileHash::from_hex("00112233445566778899aabbccddeeff"),
                {md4_of(d0), md4_of(d1)});
    ASSERT_TRUE(pf.open_for_write());

    // 一个 part 都没校验过时不得对外通告: 空位图在 KnownFile 里的含义是"完整文件",
    // 通告一份没有任何字节可供的条目只会换来一堆注定被拒的 REQUESTPARTS。
    auto none = pf.to_partial_known_file();
    EXPECT_FALSE(none.has_value()) << "零已校验 part 时不得给出分享条目";
    if(!none) EXPECT_EQ(none.error(), make_error_code(errc::no_needed_parts));
    EXPECT_EQ(pf.verified_parts(), (std::vector<bool>{false,false}));

    // part 0 写满 -> MD4 通过; part 1 只写首块 -> 有字节但未校验。
    const std::size_t nb0 = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0; b<nb0; ++b){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      auto w = pf.write_block(s, e, std::span(full).subspan(static_cast<std::size_t>(s),
                                                            static_cast<std::size_t>(e-s)));
      EXPECT_TRUE(w.has_value()) << "part 0 的块写入应全部成功";
    }
    auto w1 = pf.write_block(PART, PART+AICH_BLK,
                             std::span(full).subspan(static_cast<std::size_t>(PART),
                                                     static_cast<std::size_t>(AICH_BLK)));
    EXPECT_TRUE(w1.has_value());

    EXPECT_EQ(pf.verified_parts(), (std::vector<bool>{true,false}))
        << "位图口径是 part_verified(真的算过 MD4), 不是 part_done(可能只是 .part.met 的声称)";

    // 已校验区间: 读得出来, 且字节与源数据逐字相同。
    auto ok = pf.read_verified(0, AICH_BLK);
    ASSERT_TRUE(ok.has_value()) << (ok ? "" : ok.error().message());
    EXPECT_EQ(*ok, std::vector<std::byte>(full.begin(),
                                          full.begin()+static_cast<std::ptrdiff_t>(AICH_BLK)));
    auto tail = pf.read_verified(PART-16, PART);   // part 0 的最后 16 字节
    EXPECT_TRUE(tail.has_value());

    // 未校验区间: 即便那些字节已经落盘, 也必须被拒 —— 这是本用例的核心断言。
    auto bad = pf.read_verified(PART, PART+16);
    EXPECT_FALSE(bad.has_value()) << "未校验 part 的字节已在盘上, 但绝不允许对外供出";
    if(!bad) EXPECT_EQ(bad.error(), make_error_code(errc::no_needed_parts));
    // 跨界区间只要沾上一个未校验 part 就整体被拒(逐 part 判定, 不做"截断后放行前半段"的妥协)。
    auto straddle = pf.read_verified(PART-8, PART+8);
    EXPECT_FALSE(straddle.has_value()) << "跨 part 区间只要有一个 part 未校验就必须整体拒绝";
    if(!straddle) EXPECT_EQ(straddle.error(), make_error_code(errc::no_needed_parts));
    // 越界/空区间是参数错误, 与"没有这些块"分开报, 免得上传侧把自己的 bug 当成对端要错了块。
    EXPECT_FALSE(pf.read_verified(size, size+16).has_value());
    EXPECT_EQ(pf.read_verified(size, size+16).error(), make_error_code(errc::io_error));
    EXPECT_EQ(pf.read_verified(100, 100).error(), make_error_code(errc::io_error));

    auto share = pf.to_partial_known_file();
    ASSERT_TRUE(share.has_value()) << (share ? "" : share.error().message());
    EXPECT_EQ(share->available_parts, (std::vector<bool>{true,false}));
    EXPECT_TRUE(share->is_partial());
    EXPECT_EQ(share->path, path);
    EXPECT_EQ(share->size, size);
    EXPECT_EQ(share->hash, *FileHash::from_hex("00112233445566778899aabbccddeeff"));
    EXPECT_EQ(share->part_hashes, (std::vector<PartHash>{md4_of(d0), md4_of(d1)}));
    // 残缺文件算不出正确的 AICH 树根, 填一个错的比不填危险得多(对端会拿它做 recovery 校验)。
    EXPECT_EQ(share->aich_root, AICHHash{});
  }
  std::filesystem::remove_all(dir);
}

// P1(.part 参与分享)配套: MD4 不符的 part 被 reset_part 退回待下载之后, 位图必须随之收回 ——
// 否则我们会继续对外通告一个已经作废的 part, 并在对端来要时供出坏字节。
// (part_verified 的单调性只对"通过之后"成立; 本用例覆盖的是"从未通过"那一侧。)
TEST(PartFile, PartialShareBitmapDropsPartsThatFailedVerification){
  auto dir = std::filesystem::temp_directory_path()/"ed2k_pf_partial_share_reset";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  auto path = dir/"f";
  auto correct = make_part_data(0x55, PART);
  auto corrupt = make_part_data(0xEE, PART);
  auto h0 = md4_of(correct);
  {
    PartFile pf(path, PART, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0});
    ASSERT_TRUE(pf.open_for_write());
    const std::size_t nb = static_cast<std::size_t>((PART + AICH_BLK - 1) / AICH_BLK);
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      (void)pf.write_block(s, e, std::span(corrupt).subspan(static_cast<std::size_t>(s),
                                                            static_cast<std::size_t>(e-s)));
    }
    EXPECT_EQ(pf.verified_parts(), (std::vector<bool>{false}))
        << "MD4 不符的 part 不得进入分享位图";
    EXPECT_FALSE(pf.read_verified(0, 16).has_value());
    EXPECT_FALSE(pf.to_partial_known_file().has_value());
    // 用正确数据重下同一批块 -> 校验通过 -> 这时才可以对外供块。
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLK, e = std::min(s+AICH_BLK, PART);
      (void)pf.write_block(s, e, std::span(correct).subspan(static_cast<std::size_t>(s),
                                                            static_cast<std::size_t>(e-s)));
    }
    EXPECT_EQ(pf.verified_parts(), (std::vector<bool>{true}));
    auto ok = pf.read_verified(0, 16);
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ(*ok, std::vector<std::byte>(correct.begin(), correct.begin()+16));
  }
  std::filesystem::remove_all(dir);
}
