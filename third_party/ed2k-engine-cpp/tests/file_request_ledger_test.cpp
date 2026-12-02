#include <gtest/gtest.h>
#include <chrono>
#include <thread>
#include "ed2k/download/file_request_ledger.hpp"

// FileRequestLedger 影子计分与暂停恢复宽限(resume grace)的行为契约。
// 对端(eMule/aMule CheckForAggressive)的真实规则: 早问(<MIN_REQUESTTIME) +3, 礼貌问 -1(下限 0),
// 分 >= 10 才 Ban。账本为每个对端维护该计分的影子, grant_resume_grace 仅在"授予后即使立刻早问
// 影子分也 <= kGraceScoreCeiling(6)"时提前放行 —— 峰值 9 < 10, 数学上不可能触发封禁。
// steady_clock 不可注入, 用例以短 interval(毫秒级) + 真实 sleep 驱动"自然到期"。

using ed2k::download::FileRequestLedger;
using ed2k::server::SourceEndpoint;
using namespace std::chrono_literals;

namespace {
SourceEndpoint ep(std::uint32_t id = 0x0100007Fu, std::uint16_t port = 4662){
  SourceEndpoint e; e.id = id; e.port = port; return e;
}
}

// 单次暂停恢复(用户最常见的操作): 冷却中的对端经宽限立即可发, 影子分 +3 仍在安全区。
TEST(FileRequestLedger, ResumeGraceAllowsImmediateReask){
  FileRequestLedger ledger;
  const auto peer = ep();
  ASSERT_TRUE(ledger.take_slot(peer, 200ms));        // 首问(不计分), 相位推进 200ms
  EXPECT_FALSE(ledger.due(peer));                    // 冷却中
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);        // 恢复: 宽限放行
  EXPECT_TRUE(ledger.due(peer));
  EXPECT_TRUE(ledger.take_slot(peer, 200ms));        // 立即重问(早问, 影子分 0 -> 3)
  EXPECT_EQ(ledger.shadow_score(peer), 3);
}

// 连续暴力暂停恢复: 第二次宽限仍放行(3+3=6 <= 6), 第三次起影子分不够安全, 回落到硬等待。
TEST(FileRequestLedger, RepeatedGraceFallsBackToHardWaitOnceScoreIsUnsafe){
  FileRequestLedger ledger;
  const auto peer = ep();
  ASSERT_TRUE(ledger.take_slot(peer, 500ms));        // 首问
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);        // 恢复 1
  ASSERT_TRUE(ledger.take_slot(peer, 500ms));        // 早问 -> 3
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);        // 恢复 2: 3+3=6 <= 6 仍放行
  ASSERT_TRUE(ledger.take_slot(peer, 500ms));        // 早问 -> 6
  EXPECT_EQ(ledger.shadow_score(peer), 6);
  EXPECT_EQ(ledger.grant_resume_grace(), 0u);        // 恢复 3: 6+3=9 > 6, 拒绝
  EXPECT_FALSE(ledger.due(peer));                    // 保持硬等待
  EXPECT_EQ(ledger.shadow_score(peer), 6);           // 峰值 6, 早问后至多 9, 永远到不了 10
}

// 礼貌问逐次赎回影子分, 赎回到安全区后宽限重新可用。
TEST(FileRequestLedger, PoliteAsksRedeemScoreAndRestoreGrace){
  FileRequestLedger ledger;
  const auto peer = ep();
  constexpr auto kInterval = 60ms;
  ASSERT_TRUE(ledger.take_slot(peer, kInterval));    // 首问
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);
  ASSERT_TRUE(ledger.take_slot(peer, kInterval));    // 早问 -> 3
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);
  ASSERT_TRUE(ledger.take_slot(peer, kInterval));    // 早问 -> 6
  ASSERT_EQ(ledger.shadow_score(peer), 6);

  // 三次自然到期的礼貌问: 6 -> 5 -> 4 -> 3。前两次后宽限仍被拒(5+3、4+3 都 > 6),
  // 第三次后(3+3=6 <= 6)恢复可用。
  for(int expected : {5, 4}){
    std::this_thread::sleep_for(kInterval + 20ms);
    ASSERT_TRUE(ledger.take_slot(peer, kInterval));
    EXPECT_EQ(ledger.shadow_score(peer), expected);
    EXPECT_EQ(ledger.grant_resume_grace(), 0u);
  }
  std::this_thread::sleep_for(kInterval + 20ms);
  ASSERT_TRUE(ledger.take_slot(peer, kInterval));
  EXPECT_EQ(ledger.shadow_score(peer), 3);
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);        // 赎回完成, 宽限重新可用
  EXPECT_TRUE(ledger.due(peer));
}

// 已到期/从未问过的对端不需要也不消耗宽限; 正在拨号(reserved)的条目被跳过。
TEST(FileRequestLedger, GraceSkipsDueUnknownAndReservedPeers){
  FileRequestLedger ledger;
  const auto cooling = ep(0x100u, 1111);
  const auto reserved = ep(0x200u, 2222);
  ASSERT_TRUE(ledger.take_slot(cooling, 300ms));     // 冷却中 -> 宽限对象
  ASSERT_TRUE(ledger.try_reserve_dial(reserved));    // 拨号预留 -> 跳过
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);        // 只有 cooling 一条获得宽限
  EXPECT_TRUE(ledger.due(cooling));
  EXPECT_FALSE(ledger.due(reserved));                // reserved 仍由预留约束
}

// prune 不得裁掉带影子分的条目 —— 裁掉等于让暴力操作者靠"等条目过期"绕过分数护栏。
TEST(FileRequestLedger, PruneKeepsScoredEntries){
  FileRequestLedger ledger;
  const auto peer = ep();
  ASSERT_TRUE(ledger.take_slot(peer, 30ms));         // 首问
  EXPECT_EQ(ledger.grant_resume_grace(), 1u);
  ASSERT_TRUE(ledger.take_slot(peer, 30ms));         // 早问 -> 3
  ASSERT_EQ(ledger.shadow_score(peer), 3);
  std::this_thread::sleep_for(50ms);                 // 相位过期
  EXPECT_EQ(ledger.prune(), 0u);                     // 有分: 不裁
  EXPECT_EQ(ledger.shadow_score(peer), 3);           // 分数仍在, 护栏未被绕过
}
