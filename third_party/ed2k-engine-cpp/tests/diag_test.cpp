#include <gtest/gtest.h>
#include <atomic>
#include <string>
#include <vector>
#include "ed2k/util/diag.hpp"

using ed2k::DiagLevel;
using ed2k::DiagSink;

namespace {
// 记录"消息工厂被调用了几次"。零开销契约的**唯一可验证形式**就是这个数: 未开启时它必须恒为 0,
// 因为构造消息串正是埋点唯一昂贵的部分(格式化 + 堆分配)。
struct FactoryCounter {
  int calls = 0;
  std::string operator()() { ++calls; return "expensive message"; }
};
}  // namespace

// 默认构造(宿主未设置回调)时, 消息工厂一次都不许被调用。这是本接口最硬的一条要求:
// 埋点位于"每个块、每个 peer 都会走到"的路径上, 未配置日志的用户不该为此付出任何格式化代价。
TEST(Diag, DefaultSinkNeverBuildsMessages){
  DiagSink sink;
  FactoryCounter counter;
  for(auto level : {DiagLevel::trace, DiagLevel::debug, DiagLevel::info,
                    DiagLevel::warn, DiagLevel::error}){
    EXPECT_FALSE(sink.enabled(level)) << "level " << ed2k::to_string(level);
    sink.log(level, "peer", [&]{ return counter(); });
  }
  sink.trace("peer", [&]{ return counter(); });
  sink.debug("peer", [&]{ return counter(); });
  sink.info("peer",  [&]{ return counter(); });
  sink.warn("peer",  [&]{ return counter(); });
  sink.error("peer", [&]{ return counter(); });
  EXPECT_EQ(counter.calls, 0);
  EXPECT_FALSE(sink.active());
}

// 传入空 DiagFn 等价于默认构造, 即便同时传了一个很低的级别阈值。
TEST(Diag, NullHandlerIsAlwaysOff){
  DiagSink sink(nullptr, DiagLevel::trace);
  FactoryCounter counter;
  sink.trace("peer", [&]{ return counter(); });
  sink.error("peer", [&]{ return counter(); });
  EXPECT_EQ(counter.calls, 0);
  EXPECT_FALSE(sink.active());
  EXPECT_EQ(sink.min_level(), DiagLevel::off);
}

// 阈值以下的级别同样不构造消息 —— 默认级别 info 时, trace/debug 埋点必须是纯分支。
TEST(Diag, BelowThresholdNeverBuildsMessages){
  std::vector<std::string> got;
  DiagSink sink([&](DiagLevel, std::string_view, std::string m){ got.push_back(std::move(m)); },
                DiagLevel::info);
  FactoryCounter cold, hot;
  sink.trace("peer", [&]{ return cold(); });
  sink.debug("peer", [&]{ return cold(); });
  sink.info("peer",  [&]{ return hot(); });
  sink.warn("peer",  [&]{ return hot(); });
  sink.error("peer", [&]{ return hot(); });
  EXPECT_EQ(cold.calls, 0);
  EXPECT_EQ(hot.calls, 3);
  EXPECT_EQ(got.size(), 3u);
}

// level / category / message 如实传给宿主。
TEST(Diag, DeliversLevelCategoryAndMessage){
  struct Event { DiagLevel level; std::string category, message; };
  std::vector<Event> got;
  DiagSink sink([&](DiagLevel l, std::string_view c, std::string m){
                  got.push_back(Event{l, std::string(c), std::move(m)});
                }, DiagLevel::trace);
  sink.debug(ed2k::diag_cat::peer, []{ return std::string("1.2.3.4:4662 worker start"); });
  sink.warn(ed2k::diag_cat::download, []{ return std::string("part 3 MD4 mismatch"); });
  ASSERT_EQ(got.size(), 2u);
  EXPECT_EQ(got[0].level, DiagLevel::debug);
  EXPECT_EQ(got[0].category, "peer");
  EXPECT_EQ(got[0].message, "1.2.3.4:4662 worker start");
  EXPECT_EQ(got[1].level, DiagLevel::warn);
  EXPECT_EQ(got[1].category, "download");
}

// 契约规定 handler 不得抛异常, 但引擎在 noexcept 上下文(detached 协程)里调用它 —— 真抛了必须
// 被吞掉而不是 std::terminate。同样地, 消息工厂自己抛异常也不能把下载带崩。
TEST(Diag, HandlerAndFactoryExceptionsAreSwallowed){
  int delivered = 0;
  DiagSink throwing([&](DiagLevel, std::string_view, std::string){
                      ++delivered;
                      throw std::runtime_error("handler misbehaves");
                    }, DiagLevel::trace);
  EXPECT_NO_THROW(throwing.info("peer", []{ return std::string("x"); }));
  EXPECT_EQ(delivered, 1);

  DiagSink sane([](DiagLevel, std::string_view, std::string){}, DiagLevel::trace);
  EXPECT_NO_THROW(sane.info("peer", []() -> std::string {
    throw std::runtime_error("message factory misbehaves");
  }));
}

// DiagSink 会被按值拷进每个 peer_worker 协程帧(一次下载可以有一两百个), 因此拷贝必须廉价且
// 共享同一个宿主回调 —— 拷贝出来的副本投递的事件要落到同一个 handler 上。
TEST(Diag, CopiesShareTheSameHandler){
  std::atomic<int> delivered{0};
  DiagSink original([&](DiagLevel, std::string_view, std::string){ ++delivered; }, DiagLevel::trace);
  std::vector<DiagSink> copies(64, original);
  for(auto& c : copies) c.debug("peer", []{ return std::string("copy"); });
  original.debug("peer", []{ return std::string("original"); });
  EXPECT_EQ(delivered.load(), 65);
}

TEST(Diag, LevelNamesRoundTrip){
  for(auto level : {DiagLevel::trace, DiagLevel::debug, DiagLevel::info,
                    DiagLevel::warn, DiagLevel::error, DiagLevel::off}){
    EXPECT_EQ(ed2k::parse_diag_level(ed2k::to_string(level)), level);
  }
  // 不认识的名字回落到 fallback(CLI 借此把 `--diag:dbg` 这类手误判成用法错误)。
  EXPECT_EQ(ed2k::parse_diag_level("nonsense", DiagLevel::warn), DiagLevel::warn);
  EXPECT_EQ(ed2k::parse_diag_level("Debug", DiagLevel::info), DiagLevel::info);  // 大小写敏感
}
