#include <gtest/gtest.h>
#include <chrono>
#include <string>
#include "ed2k/infra/friend_list.hpp"
#include "ed2k/share/upload_queue.hpp"

using namespace ed2k;
using namespace ed2k::share;

static UserHash user_hash(std::string_view hex){
  return *UserHash::from_hex(hex);
}

static FileHash file_hash(std::string_view hex){
  return *FileHash::from_hex(hex);
}

TEST(UploadQueue, GrantsAvailableSlotAndQueuesOverflowInInsertionOrder){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");
  const auto p3 = user_hash("33333333333333333333333333333333");

  auto d1 = q.enqueue(p1, file);
  EXPECT_EQ(d1.state, UploadQueueState::accepted);
  EXPECT_EQ(d1.rank, 0u);

  auto d2 = q.enqueue(p2, file);
  auto d3 = q.enqueue(p3, file);
  EXPECT_EQ(d2.state, UploadQueueState::queued);
  EXPECT_EQ(d2.rank, 1u);
  EXPECT_EQ(d3.state, UploadQueueState::queued);
  EXPECT_EQ(d3.rank, 2u);
  EXPECT_TRUE(q.has_slot(p1));

  q.release(p1);
  auto grants = q.tick();
  ASSERT_EQ(grants.size(), 1u);
  EXPECT_EQ(grants[0].user_hash, p2);
  EXPECT_EQ(grants[0].file_hash, file);
  EXPECT_TRUE(q.has_slot(p2));
  EXPECT_EQ(q.rank(p3), 1u);
}

TEST(UploadQueue, DuplicatePeerKeepsExistingQueuePosition){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");

  EXPECT_EQ(q.enqueue(p1, file).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(p2, file).rank, 1u);
  auto again = q.enqueue(p2, file);
  EXPECT_EQ(again.state, UploadQueueState::queued);
  EXPECT_EQ(again.rank, 1u);
}

TEST(UploadQueue, ReaskingFrontQueuedPeerGetsReleasedSlotWithoutBypass){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");
  const auto p3 = user_hash("33333333333333333333333333333333");

  EXPECT_EQ(q.enqueue(p1, file).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(p2, file).rank, 1u);
  q.release(p1);

  auto bypass = q.enqueue(p3, file);
  EXPECT_EQ(bypass.state, UploadQueueState::queued);
  EXPECT_EQ(bypass.rank, 2u);

  auto front = q.enqueue(p2, file);
  EXPECT_EQ(front.state, UploadQueueState::accepted);
  EXPECT_EQ(front.rank, 0u);
  EXPECT_TRUE(q.has_slot(p2));
  EXPECT_EQ(q.rank(p3), 1u);
}

TEST(UploadQueue, FriendSlotTakesPriorityOverQueuedNonFriends){
  infra::FriendList friends;
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto active = user_hash("11111111111111111111111111111111");
  const auto regular = user_hash("22222222222222222222222222222222");
  const auto friend_peer = user_hash("33333333333333333333333333333333");
  friends.add({friend_peer, std::nullopt, "friend", true});

  UploadQueue q(1, nullptr, &friends);
  EXPECT_EQ(q.enqueue(active, file).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(regular, file).rank, 1u);

  auto fd = q.enqueue(friend_peer, file);
  EXPECT_EQ(fd.state, UploadQueueState::queued);
  EXPECT_EQ(fd.rank, 1u);
  EXPECT_EQ(q.rank(regular), 2u);

  q.release(active);
  auto grants = q.tick();
  ASSERT_EQ(grants.size(), 1u);
  EXPECT_EQ(grants[0].user_hash, friend_peer);
}

// 排队人数应可查询：占满槽位后新请求进入等待队列
TEST(UploadQueue, QueuedSizeReflectsWaitingPeers){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");

  EXPECT_EQ(q.enqueue(p1, file).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(p2, file).state, UploadQueueState::queued);
  EXPECT_EQ(q.queued_size(), 1u);
  q.remove(p2);
  EXPECT_EQ(q.queued_size(), 0u);
}

// P2c A7: 排队队列已达 max_queued 容量上限时, 新的(此前从未出现过的)请求方应得到 full 而非
// 无限制地追加到 queued_ 尾巴——调用方据此答 QUEUEFULL 而不是给一个不断增长、永远排不到的名次。
TEST(UploadQueue, QueueFullWhenQueuedLengthReachesCapacity){
  UploadQueue q(1, nullptr, nullptr, /*max_queued=*/1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");
  const auto p3 = user_hash("33333333333333333333333333333333");

  EXPECT_EQ(q.enqueue(p1, file).state, UploadQueueState::accepted);   // 占满唯一槽位
  EXPECT_EQ(q.enqueue(p2, file).state, UploadQueueState::queued);     // 排队队列恰好占满 1 个名额
  auto full = q.enqueue(p3, file);                                    // 队列已达容量上限
  EXPECT_EQ(full.state, UploadQueueState::full);
  EXPECT_EQ(q.queued_size(), 1u);   // p3 未被插入 queued_
  EXPECT_FALSE(q.has_slot(p3));
}

// 默认构造(不传 max_queued)必须保持不限队列长度的旧行为——防止本次改动回归既有调用方。
TEST(UploadQueue, DefaultConstructedQueueHasUnboundedQueueLength){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  EXPECT_EQ(q.enqueue(user_hash("11111111111111111111111111111111"), file).state, UploadQueueState::accepted);
  static constexpr char kHexDigits[] = "0123456789abcdef";
  for(int i = 2; i < 50; ++i){
    std::string hex(32, '0');
    hex[0] = kHexDigits[(i / 16) % 16];
    hex[1] = kHexDigits[i % 16];
    EXPECT_EQ(q.enqueue(user_hash(hex), file).state, UploadQueueState::queued);
  }
  EXPECT_EQ(q.queued_size(), 48u);
}

// P2c A8: find_queued 按 (ip, file_hash) 反查排队中记录的 user_hash——UDP REASKFILEPING 应答的
// 核心查表(载荷只有文件 hash, 身份靠数据报来源 IP 匹配 enqueue() 时记录的 ip)。
TEST(UploadQueue, FindQueuedMatchesByIpAndFileHash){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto other_file = file_hash("ffeeddccbbaa99887766554433221100");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto p2 = user_hash("22222222222222222222222222222222");
  const auto ip1 = *IPv4::from_dotted("127.0.0.1");
  const auto ip2 = *IPv4::from_dotted("127.0.0.2");

  EXPECT_EQ(q.enqueue(p1, file, ip1).state, UploadQueueState::accepted);   // 占满槽位(active, 非 queued_)
  EXPECT_EQ(q.enqueue(p2, file, ip2).state, UploadQueueState::queued);

  auto found = q.find_queued(ip2, file);
  ASSERT_TRUE(found.has_value());
  EXPECT_EQ(*found, p2);

  EXPECT_FALSE(q.find_queued(ip1, file).has_value());          // p1 在 active_ 不在 queued_, 查不到
  EXPECT_FALSE(q.find_queued(ip2, other_file).has_value());     // 同 ip 不同文件不匹配
  EXPECT_FALSE(q.find_queued(*IPv4::from_dotted("127.0.0.3"), file).has_value());   // 未知 ip
}

// P0-4: 超过 kMaxQueueAge(eMule MAX_PURGEQUEUETIME)没再露面的排队条目必须被清掉。修复前 Entry
// 连时间戳都没有, 一个断线后再没回来的队首条目会永久占着第 1 名, 把整条队列堵死。
TEST(UploadQueue, PurgeDropsSilentQueuedEntriesAndKeepsFreshOnes){
  using clock = UploadQueue::clock;
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto stale = user_hash("22222222222222222222222222222222");
  const auto fresh = user_hash("33333333333333333333333333333333");
  const auto t0 = clock::now();

  EXPECT_EQ(q.enqueue(p1, file, IPv4{}, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(stale, file, IPv4{}, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(fresh, file, IPv4{}, t0 + std::chrono::minutes(30)).rank, 2u);

  auto dropped = q.purge(t0 + std::chrono::minutes(61));
  ASSERT_EQ(dropped.size(), 1u);
  EXPECT_EQ(dropped[0], stale);                  // 静默 61 分钟
  EXPECT_EQ(q.queued_size(), 1u);
  EXPECT_EQ(q.rank(fresh), 1u);                  // 静默 31 分钟, 留下并顶上队首
  EXPECT_EQ(q.rank(stale), 0u);
}

// re-ask(TCP 侧重发 OP_REQUESTFILE)只刷新 last_seen 保活, 不重置 wait_since —— eMule 的
// m_dwWaitStartTime 跨 re-ask 保持不变, 否则一个守规矩每 4 分钟问一次的对端永远攒不出等待时间。
TEST(UploadQueue, ReaskRefreshesLastSeenWithoutResettingWaitStart){
  using clock = UploadQueue::clock;
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto early = user_hash("22222222222222222222222222222222");
  const auto later = user_hash("33333333333333333333333333333333");
  const auto t0 = clock::now();

  EXPECT_EQ(q.enqueue(p1, file, IPv4{}, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(early, file, IPv4{}, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(later, file, IPv4{}, t0 + std::chrono::minutes(40)).rank, 2u);
  EXPECT_EQ(q.enqueue(early, file, IPv4{}, t0 + std::chrono::minutes(50)).state,
            UploadQueueState::queued);

  EXPECT_TRUE(q.purge(t0 + std::chrono::minutes(55)).empty());   // 两者都在保活期内
  EXPECT_EQ(q.rank(early), 1u);                                  // 等待 55min > later 的 15min
  EXPECT_EQ(q.rank(later), 2u);
}

// UDP REASKFILEPING 走的是 find_queued 而不是 enqueue, 那条腿也必须算保活 —— 否则一个只用 UDP
// re-ask 的对端(aMule ClientUDPSocket.cpp 的正常路径)照样会被 purge 当成失联清掉。
TEST(UploadQueue, FindQueuedCountsAsKeepAlive){
  using clock = UploadQueue::clock;
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto p1 = user_hash("11111111111111111111111111111111");
  const auto waiter = user_hash("22222222222222222222222222222222");
  const auto ip1 = *IPv4::from_dotted("127.0.0.1");
  const auto ip2 = *IPv4::from_dotted("127.0.0.2");
  const auto t0 = clock::now();

  EXPECT_EQ(q.enqueue(p1, file, ip1, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(waiter, file, ip2, t0).rank, 1u);

  auto found = q.find_queued(ip2, file, t0 + std::chrono::minutes(50));
  ASSERT_TRUE(found.has_value());
  EXPECT_EQ(*found, waiter);

  EXPECT_TRUE(q.purge(t0 + std::chrono::minutes(61)).empty());
  EXPECT_EQ(q.queued_size(), 1u);
}

// W3-1: release() 只归还活跃上传槽, 排队条目原样留着(上传会话的每条退出路径走的就是它)。
// remove() 才是"这个对端我们不记了"。修复前守卫用的是 remove, 于是拿到 QUEUERANKING 就断开 TCP
// 的真实 eMule/aMule 对端一断线即被除名, 后续 UDP re-ask 必然落空。
TEST(UploadQueue, ReleaseReturnsSlotButKeepsQueuedEntry){
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto uploading = user_hash("11111111111111111111111111111111");
  const auto waiting = user_hash("22222222222222222222222222222222");

  EXPECT_EQ(q.enqueue(uploading, file).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(waiting, file).rank, 1u);

  q.release(uploading);                 // 活跃槽会话结束
  EXPECT_FALSE(q.has_slot(uploading));
  q.release(waiting);                   // 排队中的会话结束: 条目必须留下
  EXPECT_EQ(q.rank(waiting), 1u);
  EXPECT_EQ(q.queued_size(), 1u);

  q.remove(waiting);                    // 显式撤销才删
  EXPECT_EQ(q.queued_size(), 0u);
}

// W3-1: 断线的排队条目继续留在队里(靠 kMaxQueueAge 过期), 但**不得挡住空槽** —— 我方没有
// "轮到你了就主动回连你"的通路(eMule 那边是 CUploadQueue::AddUpNextClient 里的 TryToConnect),
// 槽位只能交给此刻正在线上问我们的对端。否则队首那条断线条目会把空槽锁到 1h 清逐为止。
TEST(UploadQueue, StaleQueuedEntryDoesNotBlockPresentPeerFromFreeSlot){
  using clock = UploadQueue::clock;
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto uploading = user_hash("11111111111111111111111111111111");
  const auto gone = user_hash("22222222222222222222222222222222");    // 拿到排名后断开 TCP
  const auto here = user_hash("33333333333333333333333333333333");    // 一直连着, 持续轮询
  const auto ip_gone = *IPv4::from_dotted("127.0.0.2");
  const auto ip_here = *IPv4::from_dotted("127.0.0.3");
  const auto t0 = clock::now();

  EXPECT_EQ(q.enqueue(uploading, file, *IPv4::from_dotted("127.0.0.1"), t0).state,
            UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(gone, file, ip_gone, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(here, file, ip_here, t0).rank, 2u);
  q.release(uploading);   // 槽位空出

  // 20 分钟后: gone 只发过 UDP re-ask(保活, 但 UDP 上发不出 ACCEPTUPLOADREQ), here 照常 TCP 轮询。
  const auto t1 = t0 + std::chrono::minutes(20);
  EXPECT_TRUE(q.find_queued(ip_gone, file, t1).has_value());
  auto promoted = q.enqueue(here, file, ip_here, t1);
  EXPECT_EQ(promoted.state, UploadQueueState::accepted);
  EXPECT_TRUE(q.has_slot(here));
  EXPECT_EQ(q.rank(gone), 1u);                 // 位置保住了, 只是没挡道
  EXPECT_TRUE(q.purge(t1).empty());            // 也没被当成失联清掉
}

// 反向: 前面那位**确实还连着**(在 kTcpPresenceWindow 内经 TCP 露过面)时照旧挡住空槽 ——
// 排队公平性不能因为上面的放宽而失效。
TEST(UploadQueue, PresentQueuedPeerAheadStillBlocksPromotion){
  using clock = UploadQueue::clock;
  UploadQueue q(1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto uploading = user_hash("11111111111111111111111111111111");
  const auto first = user_hash("22222222222222222222222222222222");
  const auto second = user_hash("33333333333333333333333333333333");
  const auto t0 = clock::now();

  EXPECT_EQ(q.enqueue(uploading, file, IPv4{}, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(first, file, IPv4{}, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(second, file, IPv4{}, t0).rank, 2u);
  q.release(uploading);

  const auto t1 = t0 + std::chrono::seconds(10);   // 队首仍在 TCP 在场窗口(30s)内
  auto blocked = q.enqueue(second, file, IPv4{}, t1);
  EXPECT_EQ(blocked.state, UploadQueueState::queued);
  EXPECT_EQ(blocked.rank, 2u);
  EXPECT_EQ(q.enqueue(first, file, IPv4{}, t1).state, UploadQueueState::accepted);
}

// UDP REASKFILEPING 应答要靠它区分"你不在我队列里"(不作答)与"我这儿真挤不下了"(QUEUEFULL)。
TEST(UploadQueue, QueueFullReflectsConfiguredCapacity){
  UploadQueue q(1, nullptr, nullptr, /*max_queued=*/1);
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  EXPECT_FALSE(q.queue_full());
  EXPECT_EQ(q.enqueue(user_hash("11111111111111111111111111111111"), file).state,
            UploadQueueState::accepted);
  EXPECT_FALSE(q.queue_full());
  EXPECT_EQ(q.enqueue(user_hash("22222222222222222222222222222222"), file).state,
            UploadQueueState::queued);
  EXPECT_TRUE(q.queue_full());
}

// friend slot 在改用 rating 排序之后仍然是绝对优先级(eMule GetScore 对 friend slot 直接
// return 0x0FFFFFFF, 不参与等待时间×信用的比较), 清逐时的重排也不能把它挤下去。
TEST(UploadQueue, FriendSlotKeepsPriorityAfterRatingResort){
  using clock = UploadQueue::clock;
  infra::FriendList friends;
  const auto file = file_hash("00112233445566778899aabbccddeeff");
  const auto active = user_hash("11111111111111111111111111111111");
  const auto regular = user_hash("22222222222222222222222222222222");
  const auto friend_peer = user_hash("33333333333333333333333333333333");
  friends.add({friend_peer, std::nullopt, "friend", true});

  UploadQueue q(1, nullptr, &friends);
  const auto t0 = clock::now();
  EXPECT_EQ(q.enqueue(active, file, IPv4{}, t0).state, UploadQueueState::accepted);
  EXPECT_EQ(q.enqueue(regular, file, IPv4{}, t0).rank, 1u);
  EXPECT_EQ(q.enqueue(friend_peer, file, IPv4{}, t0 + std::chrono::minutes(30)).rank, 1u);

  q.purge(t0 + std::chrono::minutes(40));
  EXPECT_EQ(q.rank(friend_peer), 1u);   // rating 只有 regular 的 1/4, 但仍居首
  EXPECT_EQ(q.rank(regular), 2u);
}
