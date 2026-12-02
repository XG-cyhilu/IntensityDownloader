#include "ed2k/share/upload_queue.hpp"
#include <algorithm>

namespace ed2k::share {

UploadQueue::UploadQueue(std::size_t max_slots, const ClientCredits* credits,
                        const infra::FriendList* friends, std::size_t max_queued)
  : max_slots_(max_slots), credits_(credits), friends_(friends), max_queued_(max_queued) {}

double UploadQueue::rating(const Entry& e, clock::time_point now) const {
  const auto waited =
    std::chrono::duration_cast<std::chrono::duration<double>>(now - e.wait_since).count();
  const double ratio = credits_ ? credits_->score_ratio(e.user_hash) : 1.0;
  return (waited > 0.0 ? waited : 0.0) * ratio;
}

void UploadQueue::sort_queued(clock::time_point now) {
  // stable_sort + "wait_since 早者优先"的兜底比较: 同一瞬间入队的一批人(rating 全为 0)保持先来
  // 先服务, 既是 eMule 的语义, 也让本文件既有的插入序用例不依赖排序算法的实现细节。
  std::stable_sort(queued_.begin(), queued_.end(), [&](const Entry& lhs, const Entry& rhs) {
    // friend slot 仍然是绝对优先级: eMule GetScore 对 friend slot 直接 return 0x0FFFFFFF,
    // 不参与 rating 比较, 所以这里也放在乘性评分之前判。
    const bool lhs_friend = friends_ && friends_->is_friend_slot(lhs.user_hash);
    const bool rhs_friend = friends_ && friends_->is_friend_slot(rhs.user_hash);
    if(lhs_friend != rhs_friend) return lhs_friend;
    const double lhs_rating = rating(lhs, now);
    const double rhs_rating = rating(rhs, now);
    if(lhs_rating != rhs_rating) return lhs_rating > rhs_rating;
    return lhs.wait_since < rhs.wait_since;
  });
}

bool UploadQueue::blocked_ahead(std::size_t before, clock::time_point now) const {
  const auto limit = std::min(before, queued_.size());
  for(std::size_t i = 0; i < limit; ++i) {
    if(now - queued_[i].last_tcp_seen < kTcpPresenceWindow) return true;
  }
  return false;
}

UploadQueueDecision UploadQueue::enqueue(const UserHash& user_hash, const FileHash& file_hash,
                                         IPv4 ip, clock::time_point now) {
  const auto active_it = std::find_if(active_.begin(), active_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  });
  if(active_it != active_.end()) {
    active_it->last_seen = now;
    active_it->last_tcp_seen = now;
    return {UploadQueueState::accepted, 0};
  }
  const auto queued_it = std::find_if(queued_.begin(), queued_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  });
  if(queued_it != queued_.end()) {
    queued_it->last_seen = now;
    queued_it->last_tcp_seen = now;   // 走到这里必然握着一条活 TCP 连接(见头文件 enqueue 注释)
    const auto pos = static_cast<std::size_t>(std::distance(queued_.begin(), queued_it));
    // W3-1: 晋升条件从"必须是队首"放宽为"队首到我之间没有 TCP 在场的人"。排队条目在 W3-1 之后
    // 会在对端断开 TCP 之后继续存活(eMule 拿到排名就断线是常态), 而我方只能对**正在线上问我们**
    // 的对端下发 ACCEPTUPLOADREQ —— 若仍死守"必须是队首", 队首那条断线条目会把空槽一直锁到
    // kMaxQueueAge 清逐, 谁都传不成。前面还连着的人照旧优先(它自己每 150ms 轮询, 会先拿到槽)。
    if(active_.size() < max_slots_ && !blocked_ahead(pos, now)) {
      Entry entry = *queued_it;
      queued_.erase(queued_it);
      active_.push_back(entry);
      return {UploadQueueState::accepted, 0};
    }
    return {UploadQueueState::queued, static_cast<std::uint16_t>(pos + 1)};
  }

  // 新面孔只有在完全没人排队时才直接给槽 —— 有人在等就得排到队尾, 不能插队(eMule 的新客户端
  // 一律先进 m_waitinglist)。前面全是断线条目的情形不在这里特判: 它下一次 150ms 轮询就会走上面
  // 那条放宽后的晋升分支, 多的只是一个 QUEUERANKING 往返, 却不会把"新来的越过老排队者"写进
  // 首次应答里。
  if(active_.size() < max_slots_ && queued_.empty()) {
    active_.push_back({user_hash, file_hash, ip, now, now, now});
    return {UploadQueueState::accepted, 0};
  }
  // P2c A7: 队列已满(queued_ 已达 max_queued_ 容量上限)——不插入, 让调用方答 QUEUEFULL 而非把
  // 这个新请求方派进一个它永远等不到晋升的队列尾巴。
  if(queued_.size() >= max_queued_) return {UploadQueueState::full, 0};

  // 新人的 rating 恒为 0(还没等过), 排序后自然落到同批次的最后 —— 这正是 eMule 的取值:
  // 信用只是等待时间的乘数, 不能凭空把刚到的人抬到已经等了很久的人前面。反过来, 高信用者
  // 一旦开始等待就以更快的斜率追上去。修复前这里是"入队时按 credits 一次性定位、此后再不重算",
  // 高分回头客持续到达就能把基准分对端无限顺延在队尾。
  queued_.push_back(Entry{user_hash, file_hash, ip, now, now, now});
  sort_queued(now);
  const auto inserted_it = std::find_if(queued_.begin(), queued_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  });
  return {UploadQueueState::queued,
          static_cast<std::uint16_t>(std::distance(queued_.begin(), inserted_it) + 1)};
}

std::vector<UploadQueueGrant> UploadQueue::tick(clock::time_point now) {
  sort_queued(now);
  std::vector<UploadQueueGrant> grants;
  while(active_.size() < max_slots_ && !queued_.empty()) {
    Entry entry = queued_.front();
    queued_.erase(queued_.begin());
    active_.push_back(entry);
    grants.push_back({entry.user_hash, entry.file_hash});
  }
  return grants;
}

std::vector<UserHash> UploadQueue::purge(clock::time_point now, clock::duration max_age) {
  const auto expired = [&](const Entry& e) { return now - e.last_seen >= max_age; };
  std::vector<UserHash> dropped;
  for(const auto& e : queued_) {
    if(expired(e)) dropped.push_back(e.user_hash);
  }
  queued_.erase(std::remove_if(queued_.begin(), queued_.end(), expired), queued_.end());
  sort_queued(now);
  return dropped;
}

void UploadQueue::release(const UserHash& user_hash) {
  active_.erase(std::remove_if(active_.begin(), active_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  }), active_.end());
}

void UploadQueue::remove(const UserHash& user_hash) {
  release(user_hash);
  queued_.erase(std::remove_if(queued_.begin(), queued_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  }), queued_.end());
}

bool UploadQueue::has_slot(const UserHash& user_hash) const {
  return std::any_of(active_.begin(), active_.end(), [&](const Entry& e) {
    return e.user_hash == user_hash;
  });
}

std::uint16_t UploadQueue::rank(const UserHash& user_hash) const {
  for(std::size_t i = 0; i < queued_.size(); ++i) {
    if(queued_[i].user_hash == user_hash) return static_cast<std::uint16_t>(i + 1);
  }
  return 0;
}

std::optional<UserHash> UploadQueue::find_queued(IPv4 ip, const FileHash& file_hash,
                                                 clock::time_point now) {
  for(auto& e : queued_) {
    if(e.ip == ip && e.file_hash == file_hash) {
      // 只刷新 last_seen(保活、防 purge), 刻意**不**动 last_tcp_seen: UDP 上发不出
      // ACCEPTUPLOADREQ, 一次 re-ask 证明人还在, 不证明我们此刻能把槽位交给它(见
      // upload_queue.hpp kTcpPresenceWindow)。
      e.last_seen = now;
      return e.user_hash;
    }
  }
  return std::nullopt;
}

} // namespace ed2k::share
