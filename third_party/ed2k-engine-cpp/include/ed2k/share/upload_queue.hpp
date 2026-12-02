#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>
#include "ed2k/core/hash.hpp"
#include "ed2k/infra/friend_list.hpp"
#include "ed2k/share/client_credits.hpp"

namespace ed2k::share {

enum class UploadQueueState {
  accepted,
  queued,
  // P2c A7: 新请求本应入队但排队队列已达 max_queued 容量上限——不插入 queued_, 由调用方(上传会话)
  // 据此答 QUEUEFULL 而非 QUEUERANKING, 让下载方放弃本源而不是傻等一个不会到来的排名。
  full
};

struct UploadQueueDecision {
  UploadQueueState state = UploadQueueState::queued;
  std::uint16_t rank = 0;
};

struct UploadQueueGrant {
  UserHash user_hash;
  FileHash file_hash;
};

// 排队队列长度不设上限的哨兵值(向后兼容旧行为: 构造时不传 max_queued 即为不限)。
inline constexpr std::size_t kUnboundedQueueLength = std::numeric_limits<std::size_t>::max();

// P0-4: 排队条目的最大静默时长, 对齐 eMule opcodes.h 的 MAX_PURGEQUEUETIME(60*60*1000ms) ——
// 超过这么久没再露面(既没重发 OP_REQUESTFILE, 也没发 UDP REASKFILEPING)的条目被判定为"人已经
// 走了", 从等待队列里清掉。没有这道闸门时, 一个断线后再没回来的队首条目会**永久**占着第 1 名,
// 后面所有人的排名永远只会增长。
// W3-1 之后这条闸门是排队条目的**唯一**归宿: 会话结束不再删条目(见 upload_session.cpp 的
// 槽位守卫), 一个真的走了的对端就靠这里过期。
inline constexpr std::chrono::seconds kMaxQueueAge{3600};

// W3-1: "这条排队记录此刻还握着一条我方可用来下发 OP_ACCEPTUPLOADREQ 的 TCP 连接吗"的判定窗口。
// 【为什么需要区分这个】eMule/aMule 的下载方拿到 OP_QUEUERANKING 之后按惯例就断开 TCP(空闲即断),
// 之后只靠每隔十几分钟一次的 UDP OP_REASKFILEPING 保住队列位置 —— 排队条目因此必须比 TCP 连接
// 活得久。但我方**没有**"轮到你了就主动回连你"的通路(eMule 那边是 CUploadQueue::AddUpNextClient
// 里的 TryToConnect), 槽位只能在对端自己再来问的那一刻下发。
// 于是: 一条早已断线的排队条目不能挡住空槽 —— 否则队首那个此刻联系不上的人会把空槽一直锁到
// kMaxQueueAge(1h)清逐为止, 而所有还连着、每 150ms 轮询一次的排队者一个都升不上来(整条分享
// 链路表现为"有空槽却没人在传")。
// 判据取"最近一次经 TCP 露面(enqueue)的时刻": 排队中的上传会话每 kUploadQueuePollInterval
// (150ms, 见 upload_session.cpp message_loop)就重新 enqueue 一次, 30s 的窗口远宽于它, 又足够
// 短到断线后很快让位。UDP re-ask 只刷新 last_seen(保活、防 purge), **不**算 TCP 在场——
// ACCEPTUPLOADREQ 是 TCP 报文, 发不到 UDP 上去。
inline constexpr std::chrono::seconds kTcpPresenceWindow{30};

class UploadQueue {
 public:
  // 排队时序一律用单调时钟(与 kad/indexed.hpp 的 `using clock = std::chrono::steady_clock` +
  // `now = clock::now()` 默认实参同一套可测试写法): 系统时间跳变不该把整条队列清空或洗牌。
  using clock = std::chrono::steady_clock;

  explicit UploadQueue(std::size_t max_slots,
                       const ClientCredits* credits = nullptr,
                       const infra::FriendList* friends = nullptr,
                       std::size_t max_queued = kUnboundedQueueLength);

  // ip: 该请求方的来源 IP(供 P2c A8 的 UDP REASKFILEPING 应答按 (ip,file_hash) 反查 user_hash 用;
  // 已在 active_/queued_ 中的重复请求不会更新已记录的 ip)。调用方不关心该项时可省略(默认 IPv4{}),
  // 不影响原有 accepted/queued 判定逻辑。
  // now: 本次请求到达的时刻。命中已有条目时只刷新 last_seen(证明人还在), **不**重置 wait_since ——
  // eMule 的 m_dwWaitStartTime 跨 OP_REASKFILEPING 保持不变, 否则每次 re-ask 都把自己已经攒下的
  // 等待时间清零, "等得久必被服务"就永远兑现不了。
  // 【本函数是唯一的 TCP 在场信号】只有握着一条活 TCP 连接的对端才会走到这里(上传会话处理
  // OP_STARTUPLOADREQ, 以及排队期间每 150ms 的重新入队轮询), 所以它同时刷新 last_tcp_seen;
  // 晋升判定据此跳过队列里那些此刻联系不上的条目, 见 kTcpPresenceWindow。
  UploadQueueDecision enqueue(const UserHash& user_hash, const FileHash& file_hash,
                              IPv4 ip = IPv4{}, clock::time_point now = clock::now());
  // 把队首依次提升为活跃槽直到槽位用满, 返回本次发出的授权。
  // 【接生产之前先读这段】它**不看** TCP 在场(kTcpPresenceWindow), 因为它对应的是 eMule
  // CUploadQueue::AddUpNextClient —— 那边选中队首之后会 TryToConnect **主动回连**对端把
  // OP_ACCEPTUPLOADREQ 送过去。本引擎目前没有这条回连通路, 所以生产代码里没有调用者: 直接接上
  // 会把槽位发给一个此刻联系不上的对端, 而 active_ 不在 purge 的管辖范围内, 那就是一个不会自愈
  // 的槽位泄漏。要接就必须连同回连一起做。
  std::vector<UploadQueueGrant> tick(clock::time_point now = clock::now());
  // P0-4: 按 kMaxQueueAge 清逐静默过久的排队条目, 并按当下的 rating 重排等待队列(等待时间是
  // rating 的因子, 不定期重算的话高分回头客会把基准分对端无限顺延到队尾)。返回被清掉的
  // user_hash, 供调用方顺带丢弃自己那边的关联状态。
  // 只处理 queued_: active_ 里的槽位由上传会话在退出路径上 release() 负责归还。
  std::vector<UserHash> purge(clock::time_point now = clock::now(),
                              clock::duration max_age = kMaxQueueAge);
  // W3-1: **只**归还活跃上传槽, 保留该对端的排队条目。上传会话的每条退出路径都调它(见
  // upload_session.cpp 的槽位守卫): 槽位与 TCP 连接同寿(连接没了就没人在传), 排队条目不是。
  void release(const UserHash& user_hash);
  // 活跃槽 + 排队条目一并删除。语义是"这个对端我们不再记它了", 生产路径上只有 purge 之外的
  // 显式撤销才该用; 会话结束一律走 release()。
  void remove(const UserHash& user_hash);
  bool has_slot(const UserHash& user_hash) const;
  std::uint16_t rank(const UserHash& user_hash) const;
  // 当前等待上传的排队人数
  std::size_t queued_size() const noexcept { return queued_.size(); }
  // 排队队列是否已达 max_queued 容量上限(= enqueue 会对新面孔答 full)。UDP REASKFILEPING 应答
  // 需要它来区分"你不在队列里"与"我这儿真的挤不下了": 只有后者才该回 OP_QUEUEFULL。
  bool queue_full() const noexcept { return queued_.size() >= max_queued_; }
  // P2c A8: 按 (ip, file_hash) 反查当前排队中的 user_hash——UDP REASKFILEPING 载荷只携带文件
  // hash, 发送方身份只能靠数据报的来源 IP 与 enqueue() 时记录的 ip 匹配(同 aMule
  // CClientList::GetClientByIP 的现实限制: 同 IP 下多个客户端排队同一文件时只能取先匹配的一个,
  // 已知的、可接受的边界情况)。未找到匹配返回 nullopt, 供调用方判定为"未知"而答 QUEUEFULL。
  // 命中即刷新该条目的 last_seen: UDP re-ask 是排队方保活的唯一信号(TCP 侧走 enqueue),
  // 不在这里记一笔的话, 一个老老实实每 4 分钟 ping 一次的对端照样会被 purge 当成失联清掉。
  std::optional<UserHash> find_queued(IPv4 ip, const FileHash& file_hash,
                                      clock::time_point now = clock::now());

 private:
  struct Entry {
    UserHash user_hash;
    FileHash file_hash;
    IPv4 ip;
    clock::time_point wait_since{};   // 首次入队时刻 = eMule 的 m_dwWaitStartTime, re-ask 不重置
    clock::time_point last_seen{};    // 最近一次露面时刻(TCP 或 UDP), 供 purge 判定静默时长
    clock::time_point last_tcp_seen{};// 最近一次经 TCP 露面的时刻, 供晋升判定, 见 kTcpPresenceWindow
  };

  // eMule CUpDownClient::GetScore 的排队评分: 基准分就是**已等待的秒数**, 再乘以信用修正
  // (thePrefs.UseCreditSystem() 时 fBaseValue *= GetScoreRatio())。
  double rating(const Entry& e, clock::time_point now) const;
  void sort_queued(clock::time_point now);
  // queued_[0, before) 里是否还有此刻 TCP 在场的条目 —— 有就说明前面排着一个我们**确实能**下发
  // ACCEPTUPLOADREQ、且评分更高的人, 空槽该留给它; 没有则前面全是联系不上的条目, 不该挡道。
  bool blocked_ahead(std::size_t before, clock::time_point now) const;

  std::size_t max_slots_ = 0;
  const ClientCredits* credits_ = nullptr;
  const infra::FriendList* friends_ = nullptr;
  std::size_t max_queued_ = kUnboundedQueueLength;
  std::vector<Entry> active_;
  std::vector<Entry> queued_;
};

} // namespace ed2k::share
