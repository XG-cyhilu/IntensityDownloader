#include <gtest/gtest.h>
#include "ed2k/download/block_allocator.hpp"
#include "ed2k/download/part_file.hpp"
#include "ed2k/core/hash.hpp"
#include "crypto/md4.hpp"
using namespace ed2k; using namespace ed2k::download;
using namespace std::literals;

static constexpr std::uint64_t PART = PART_SIZE;
static constexpr std::uint64_t AICH_BLOCK = AICH_BLOCK_SIZE;

// 2-part 文件 per-part 块数 = 53(part0) + 53(part1) = 106 (满 part 各 53 块, 末块 143360B)。
static constexpr std::size_t BLOCKS_PER_PART = static_cast<std::size_t>((PART + AICH_BLOCK - 1) / AICH_BLOCK);
static constexpr std::size_t PERPART_2PART = BLOCKS_PER_PART * 2;

TEST(BlockAllocator, EmptyTwoPartAllMissing){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  ph.push_back(*PartHash::from_hex("112233445566778899aabbccddeeff00"));
  BlockAllocator a{PART*2, ph, std::nullopt};
  EXPECT_EQ(a.missing_count(), PERPART_2PART);   // 106 per-part 块
  auto next = a.next_block();
  ASSERT_TRUE(next.has_value());
  auto [part, bip, start, end] = *next;
  EXPECT_EQ(part, 0u); EXPECT_EQ(bip, 0u);
  EXPECT_EQ(start, 0u); EXPECT_EQ(end, AICH_BLOCK);
  a.mark_block_done(part, bip);
  EXPECT_EQ(a.missing_count(), PERPART_2PART - 1);
  EXPECT_FALSE(a.complete());
}

TEST(BlockAllocator, AllDoneReturnsComplete){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  BlockAllocator a{AICH_BLOCK, ph, std::nullopt}; // one part, one block
  auto next = a.next_block();
  ASSERT_TRUE(next.has_value());
  auto [part, bip, start, end] = *next;
  a.mark_block_done(part, bip);
  EXPECT_TRUE(a.complete());
  EXPECT_EQ(a.missing_count(), 0u);
  EXPECT_FALSE(a.next_block().has_value());
}

TEST(BlockAllocator, LastPartShortBlock){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  BlockAllocator a{100000, ph, std::nullopt}; // ~ half AICH block, 1 part 1 block
  auto next = a.next_block();
  ASSERT_TRUE(next.has_value());
  auto [part, bip, start, end] = *next;
  EXPECT_EQ(start, 0u); EXPECT_EQ(end, 100000u);   // size-capped
}

TEST(BlockAllocator, PartBlockEndsAtBoundary){
  // per-part 块绝不跨 part: part0 末块(52)= [9584640, 9728000), end 被 part 边界截断。
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  ph.push_back(*PartHash::from_hex("112233445566778899aabbccddeeff00"));
  BlockAllocator a{PART*2, ph, std::nullopt};
  // 消费 part0 前 52 块
  for(std::size_t i=0; i<52; ++i){
    auto nb=a.next_block(); ASSERT_TRUE(nb.has_value()); a.mark_block_done(std::get<0>(*nb), std::get<1>(*nb));
  }
  auto nb = a.next_block();
  ASSERT_TRUE(nb.has_value());
  auto [part, bip, start, end] = *nb;
  EXPECT_EQ(part, 0u); EXPECT_EQ(bip, 52u);
  EXPECT_EQ(start, 9584640u);
  EXPECT_EQ(end, 9728000u);   // part 边界截断 (非 9768960)
  // 下一块是 part1 块 0
  auto nb2 = a.next_block();
  ASSERT_TRUE(nb2.has_value());
  auto [p2, b2, s2, e2] = *nb2;
  EXPECT_EQ(p2, 1u); EXPECT_EQ(b2, 0u);
  EXPECT_EQ(s2, 9728000u);
}

TEST(BlockAllocator, RecoversFromPartFile){
  // PartFile 已完成 part0 -> part0 53 块 done; part1 53 块 pending。
  auto dir = std::filesystem::temp_directory_path()/"ed2k_ba_rec"; std::filesystem::create_directories(dir);
  auto path = dir/"f";
  std::vector<std::byte> d0(PART, std::byte(0x11)), d1(PART, std::byte(0x22));
  std::vector<std::byte> full; full.insert(full.end(), d0.begin(), d0.end()); full.insert(full.end(), d1.begin(), d1.end());
  crypto::MD4 m; m.update(d0); auto h0 = PartHash::from_bytes(m.finish());
  m = {}; m.update(d1); auto h1 = PartHash::from_bytes(m.finish());
  {
    PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0, h1});
    // 写覆盖 part0 的 per-part 块 0..52 (块 52 = [9584640, 9728000), 不跨界)
    std::size_t nb = static_cast<std::size_t>((PART + AICH_BLOCK - 1) / AICH_BLOCK);
    for(std::size_t b=0; b<nb; ++b){
      std::uint64_t s = b*AICH_BLOCK_SIZE;
      std::uint64_t e = std::min(s + AICH_BLOCK_SIZE, PART);
      (void)pf.write_block(static_cast<std::uint32_t>(s), static_cast<std::uint32_t>(e),
                     std::span(full).subspan(static_cast<std::size_t>(s), static_cast<std::size_t>(e-s)));
    }
  }
  {   // pf 析构关闭 fstream 后再 remove_all (Windows 文件句柄)
  PartFile pf(path, PART*2, *FileHash::from_hex("00112233445566778899aabbccddeeff"), {h0, h1});
  BlockAllocator a{PART*2, {h0, h1}, std::nullopt, pf};
  // part0 done -> part0 53 块 done; part1 53 块 missing
  EXPECT_EQ(a.missing_count(), 53u);
  auto nb = a.next_block();
  ASSERT_TRUE(nb.has_value());
  auto [part, bip, start, end] = *nb;
  EXPECT_EQ(part, 1u); EXPECT_EQ(bip, 0u);   // part1 块 0 优先(队首)
  EXPECT_EQ(start, 9728000u);
  EXPECT_EQ(end, 9728000u + AICH_BLOCK_SIZE);
  }
  std::filesystem::remove_all(dir);
}

TEST(BlockAllocator, RequeueBlock){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  BlockAllocator a{PART, ph, std::nullopt};   // 1 part, 53 块
  auto nb = a.next_block();
  ASSERT_TRUE(nb.has_value());
  auto [part, bip, start, end] = *nb;
  EXPECT_EQ(part, 0u); EXPECT_EQ(bip, 0u);
  a.requeue_block(part, bip);   // 块 (0,0) 重入队尾
  EXPECT_EQ(a.missing_count(), 53u);   // 仍未完成
  // 消费到队尾应再遇到块 (0,0)
  std::size_t seen=0;
  while(auto b = a.next_block()){
    if(std::get<0>(*b)==part && std::get<1>(*b)==bip) ++seen;
  }
  EXPECT_GE(seen, 1u);
}

// 审计 C6 (3-block 流水线): next_blocks_for_parts 应等价于连续调用 3 次 next_block_for_parts,
// 按 FIFO 顺序一次性取出最多 3 个块, 且第二次调用应取到紧随其后的下 3 个(队列不重复/不遗漏)。
TEST(BlockAllocator, NextBlocksForPartsReturnsUpToMaxCountInFifoOrder){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  ph.push_back(*PartHash::from_hex("112233445566778899aabbccddeeff00"));
  BlockAllocator a{PART*2, ph, std::nullopt};   // 2 part, 106 块
  std::vector<bool> has_part{true, true};

  auto batch1 = a.next_blocks_for_parts(has_part, 3);
  ASSERT_EQ(batch1.size(), 3u);
  EXPECT_EQ(std::get<0>(batch1[0]), 0u); EXPECT_EQ(std::get<1>(batch1[0]), 0u);
  EXPECT_EQ(std::get<0>(batch1[1]), 0u); EXPECT_EQ(std::get<1>(batch1[1]), 1u);
  EXPECT_EQ(std::get<0>(batch1[2]), 0u); EXPECT_EQ(std::get<1>(batch1[2]), 2u);

  // 第二批紧随其后, 无重复/无遗漏(FIFO 队列语义: 前一批已从 pending_ 移出)。
  auto batch2 = a.next_blocks_for_parts(has_part, 3);
  ASSERT_EQ(batch2.size(), 3u);
  EXPECT_EQ(std::get<1>(batch2[0]), 3u);
  EXPECT_EQ(std::get<1>(batch2[1]), 4u);
  EXPECT_EQ(std::get<1>(batch2[2]), 5u);
}

// 队列剩余不足 max_count 时应如实返回较少数量(不为凑数返回空/重复块), 耗尽后返回空。
TEST(BlockAllocator, NextBlocksForPartsReturnsFewerWhenQueueRunsOutThenEmpty){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  BlockAllocator a{AICH_BLOCK*2, ph, std::nullopt};   // 1 part, 恰 2 整块
  std::vector<bool> has_part{true};

  auto batch1 = a.next_blocks_for_parts(has_part, 3);
  ASSERT_EQ(batch1.size(), 2u) << "只有 2 块可分配, 不应凑数到 3";
  EXPECT_EQ(std::get<1>(batch1[0]), 0u);
  EXPECT_EQ(std::get<1>(batch1[1]), 1u);

  auto batch2 = a.next_blocks_for_parts(has_part, 3);
  EXPECT_TRUE(batch2.empty()) << "源已耗尽, 不应返回任何块";
}

// has_part 过滤应在批次内生效: part0 对该源不可服务(FIFO 队首却是 part0)时, 批次应只含
// part1 的块(与 next_block_for_parts 单块语义一致, 不可服务块被重入队尾而非返回)。
TEST(BlockAllocator, NextBlocksForPartsSkipsUnavailablePartsWithinBatch){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  ph.push_back(*PartHash::from_hex("112233445566778899aabbccddeeff00"));
  BlockAllocator a{PART*2, ph, std::nullopt};
  std::vector<bool> has_part{false, true};   // 只有 part1 对该源可服务

  auto batch = a.next_blocks_for_parts(has_part, 3);
  ASSERT_EQ(batch.size(), 3u);
  for(const auto& b : batch) EXPECT_EQ(std::get<0>(b), 1u) << "part0 不可服务, 批次应全部来自 part1";
}

// === F6 (P0): part 级 MD4 校验失败后, 整个 part 必须退回未完成 ===
// PartFile 在 MD4 不符时会把该 part 的 block_done/part_filled 整体清零(part_file.cpp audit C1),
// 但 BlockAllocator 此前没有对应的复位接口 —— 只有出错的那一块被 requeue, done_ 里同 part 的其余
// 块仍是 true。重下那一块后 mark_block_done 看到 done_ 全满就宣告整文件完成, 而 PartFile 那边字节
// 没凑够、MD4 再没跑过, run() 末尾的 pf.complete() 门于是把整个任务判失败。
TEST(BlockAllocator, ResetPartMakesEveryBlockOfThatPartPendingAgain){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  ph.push_back(*PartHash::from_hex("112233445566778899aabbccddeeff00"));
  BlockAllocator a{PART*2, ph, std::nullopt};

  // 取完并标记完成 part0 的全部块(模拟"整个 part 已写满, 正要做 MD4 校验")。
  std::vector<bool> only_part0{true, false};
  for(std::size_t i = 0; i < BLOCKS_PER_PART; ++i){
    auto nb = a.next_block_for_parts(only_part0);
    ASSERT_TRUE(nb.has_value());
    a.mark_block_done(std::get<0>(*nb), std::get<1>(*nb));
  }
  EXPECT_EQ(a.missing_count(), BLOCKS_PER_PART);          // 只剩 part1
  EXPECT_FALSE(a.next_block_for_parts(only_part0).has_value());   // part0 对该源已无可取块

  a.reset_part(0);

  EXPECT_FALSE(a.complete());
  EXPECT_EQ(a.missing_count(), PERPART_2PART) << "整个 part0 必须重新变成缺失";
  // part0 的每一块都必须能被重新取到(且恰好一次 —— 不能因重复入队而多出来)。
  std::vector<bool> seen(BLOCKS_PER_PART, false);
  for(std::size_t i = 0; i < BLOCKS_PER_PART; ++i){
    auto nb = a.next_block_for_parts(only_part0);
    ASSERT_TRUE(nb.has_value()) << "reset_part 之后 part0 的第 " << i << " 块应可重新分配";
    EXPECT_EQ(std::get<0>(*nb), 0u);
    const auto bip = std::get<1>(*nb);
    ASSERT_LT(bip, BLOCKS_PER_PART);
    EXPECT_FALSE(seen[bip]) << "同一块被重复分配(pending_ 里出现了重复项)";
    seen[bip] = true;
  }
  EXPECT_FALSE(a.next_block_for_parts(only_part0).has_value()) << "part0 恰好 " << BLOCKS_PER_PART << " 块, 不应更多";
}

// reset_part 不能把"已经在队列里等待"的块再入队一次 —— 重复项会让同一块被派给两个 worker。
TEST(BlockAllocator, ResetPartDoesNotDuplicateAlreadyPendingBlocks){
  std::vector<PartHash> ph;
  ph.push_back(*PartHash::from_hex("00112233445566778899aabbccddeeff"));
  BlockAllocator a{AICH_BLOCK*3, ph, std::nullopt};   // 1 part, 3 块

  std::vector<bool> has_part{true};
  auto b0 = a.next_block_for_parts(has_part);         // 取走块0 并标完成
  ASSERT_TRUE(b0.has_value());
  a.mark_block_done(std::get<0>(*b0), std::get<1>(*b0));
  EXPECT_EQ(a.missing_count(), 2u);                   // 块1/块2 仍在队列里

  a.reset_part(0);

  EXPECT_EQ(a.missing_count(), 3u);
  std::size_t handed_out = 0;
  while(a.next_block_for_parts(has_part).has_value()) ++handed_out;
  EXPECT_EQ(handed_out, 3u) << "三个块各分配一次, 队列里不应有重复项";
}
