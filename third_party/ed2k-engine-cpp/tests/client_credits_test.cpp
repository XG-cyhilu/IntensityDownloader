#include <gtest/gtest.h>
#include <array>
#include <chrono>
#include "ed2k/share/client_credits.hpp"
#include "ed2k/share/upload_queue.hpp"

using namespace ed2k;
using namespace ed2k::share;

static UserHash user_hash(std::string_view hex){
  return *UserHash::from_hex(hex);
}

TEST(ClientCredits, RoundTripPreservesAccounting){
  ClientCredits credits;
  const auto peer = user_hash("11111111111111111111111111111111");
  credits.add_uploaded(peer, 1200);
  credits.add_downloaded(peer, 300);

  auto data = write_client_credits(credits.records());
  auto parsed = parse_client_credits(data);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);
  EXPECT_EQ((*parsed)[0].key, peer);
  EXPECT_EQ((*parsed)[0].uploaded, 1200u);
  EXPECT_EQ((*parsed)[0].downloaded, 300u);
}

// U2: 原用例 ScoreReflectsUploadedMinusDownloaded 固化的期望("我们上传给它的越多 => 分数越高")
// 与 eMule 完全相反 —— 那等于把互惠机制倒过来用, 我们喂过的 leech 反而插到贡献者前面。
// eMule CClientCredits::GetScoreRatio 的分子是"我们从它那儿下到的", 分母才是"我们上传给它的"。
TEST(ClientCredits, ScoreRatioRewardsPeersThatFedUsAndPenalizesOnesWeFed){
  ClientCredits credits;
  const auto fed_us = user_hash("11111111111111111111111111111111");
  const auto we_fed = user_hash("22222222222222222222222222222222");
  credits.add_downloaded(fed_us, 100ull * 1024 * 1024);   // 它给了我们 100MiB
  credits.add_uploaded(fed_us, 1ull * 1024 * 1024);       // 我们只回喂了 1MiB
  credits.add_uploaded(we_fed, 100ull * 1024 * 1024);     // 我们白喂了它 100MiB

  // 2*100MiB/1MiB = 200, 被 sqrt(100+2)≈10.0995 压住, 再被上限钳到 10
  EXPECT_DOUBLE_EQ(credits.score_ratio(fed_us), 10.0);
  EXPECT_DOUBLE_EQ(credits.score_ratio(we_fed), 1.0);
  EXPECT_GT(credits.score_ratio(fed_us), credits.score_ratio(we_fed));
}

// downloaded==0 的新面孔与样本不足 1MB 的对端都取中性 1.0(eMule 的 GetDownloadedTotal()<1000000
// 提前返回), 不能因为分母为 0 而炸掉或给出 10 倍加权。
TEST(ClientCredits, ScoreRatioNeutralForUnknownAndUndersampledPeers){
  ClientCredits credits;
  const auto stranger = user_hash("11111111111111111111111111111111");
  const auto tiny = user_hash("22222222222222222222222222222222");
  credits.add_downloaded(tiny, 999999);   // 恰好差 1 字节够不到门槛

  EXPECT_DOUBLE_EQ(credits.score_ratio(stranger), 1.0);   // 表里根本没有这条记录
  EXPECT_DOUBLE_EQ(credits.score_ratio(tiny), 1.0);
}

// uploaded==0(只喂过我们、还没从我们这儿拿走过东西): eMule 给满分 10 而不是除零, 随后仍被
// sqrt(downloaded/1MiB + 2) 上限收敛 —— 只上传了 2MiB 的对端拿到的是 sqrt(4)=2, 不是 10。
TEST(ClientCredits, ScoreRatioHandlesZeroUploadedAndClampsToRange){
  ClientCredits credits;
  const auto giver = user_hash("11111111111111111111111111111111");
  const auto heavy_leech = user_hash("22222222222222222222222222222222");
  credits.add_downloaded(giver, 2ull * 1024 * 1024);
  credits.add_downloaded(heavy_leech, 2ull * 1024 * 1024);
  credits.add_uploaded(heavy_leech, 100ull * 1024 * 1024);

  EXPECT_DOUBLE_EQ(credits.score_ratio(giver), 2.0);
  // 2*2MiB/100MiB = 0.04, 下限钳到 1: 评分只做加权, 不做惩罚性归零
  EXPECT_DOUBLE_EQ(credits.score_ratio(heavy_leech), 1.0);
}

// U2: 原用例 UploadQueueUsesCreditScoreForQueuedOrder 让"我们上传过 10000 字节"的对端直接插到
// 队首, 期望本身就是反的; 且旧实现只在入队瞬间比一次分, 等待时间完全不参与。现在按 eMule
// CUpDownClient::GetScore 的 rating = 等待秒数 × 信用修正 排序, 贡献者的斜率高 10 倍, 即便晚到
// 也会反超我们白喂过的那个。
TEST(ClientCredits, QueueOrdersByWaitTimeTimesCreditRatio){
  using clock = UploadQueue::clock;
  ClientCredits credits;
  const auto file = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const auto active = user_hash("11111111111111111111111111111111");
  const auto we_fed = user_hash("22222222222222222222222222222222");
  const auto fed_us = user_hash("33333333333333333333333333333333");
  credits.add_uploaded(we_fed, 100ull * 1024 * 1024);
  credits.add_downloaded(fed_us, 100ull * 1024 * 1024);
  credits.add_uploaded(fed_us, 1ull * 1024 * 1024);

  UploadQueue q(1, &credits);
  const auto t0 = clock::now();
  EXPECT_EQ(q.enqueue(active, file, IPv4{}, t0).state, UploadQueueState::accepted);
  // we_fed 先到 30 秒, 此刻它当然排在前面(新来者的等待时间是 0, 信用再高也不能凭空插队)
  EXPECT_EQ(q.enqueue(we_fed, file, IPv4{}, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(fed_us, file, IPv4{}, t0 + std::chrono::seconds(30)).rank, 2u);

  // 再过 30 秒重排: fed_us 30s×10 = 300 > we_fed 60s×1 = 60
  q.purge(t0 + std::chrono::seconds(60));
  EXPECT_EQ(q.rank(fed_us), 1u);
  EXPECT_EQ(q.rank(we_fed), 2u);

  q.release(active);
  auto grants = q.tick(t0 + std::chrono::seconds(60));
  ASSERT_EQ(grants.size(), 1u);
  EXPECT_EQ(grants[0].user_hash, fed_us);
}

// "等得久必被服务": 高信用的回头客刚到时等待时间为 0, 不能把已经等了很久的基准分对端顶下去。
// 修复前 enqueue 按 credits 一次性定位, 高分者持续到达就能把基准分对端无限顺延在队尾。
TEST(ClientCredits, FreshHighCreditPeerDoesNotPreemptLongWaitingPeer){
  using clock = UploadQueue::clock;
  ClientCredits credits;
  const auto file = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const auto active = user_hash("11111111111111111111111111111111");
  const auto patient = user_hash("22222222222222222222222222222222");
  const auto high = user_hash("33333333333333333333333333333333");
  credits.add_downloaded(high, 100ull * 1024 * 1024);
  credits.add_uploaded(high, 1ull * 1024 * 1024);          // score_ratio = 10

  UploadQueue q(1, &credits);
  const auto t0 = clock::now();
  EXPECT_EQ(q.enqueue(active, file, IPv4{}, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(patient, file, IPv4{}, t0).rank, 1u);

  // patient 已等 100s(rating 100), high 刚到(rating 0)
  EXPECT_EQ(q.enqueue(high, file, IPv4{}, t0 + std::chrono::seconds(100)).rank, 2u);
  q.purge(t0 + std::chrono::seconds(110));
  EXPECT_EQ(q.rank(patient), 1u);                          // 110×1 = 110 > 10×10 = 100

  // 追平点之后信用才兑现: 120s 时 high 是 20×10 = 200 > patient 的 120×1
  q.purge(t0 + std::chrono::seconds(120));
  EXPECT_EQ(q.rank(high), 1u);
  EXPECT_EQ(q.rank(patient), 2u);
}
