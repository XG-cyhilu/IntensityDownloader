#pragma once
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <vector>
#include "ed2k/server/messages.hpp"   // server::SourceEndpoint

namespace ed2k::download {

// === 反封禁: 每对端"文件请求"相位记账 ===
//
// eMule/aMule 的 AddRequestCount(BaseClient.cpp)对同一对端两次**文件请求**间隔 < MIN_REQUESTTIME
// (590s)累计 badrequests, 累计到阈值就静默 Ban 2 小时(ban 期间我方的请求被直接丢弃, 表象只是
// timeout/connection_closed)。触发 AddRequestCount 的只有两种报文: TCP OP_STARTUPLOADREQ
// (经 CUploadQueue::AddClientToQueue)与 UDP OP_REASKFILEPING(经 ClientUDPSocket 的同名分支)。
// 握手 / OP_SETREQFILEID / OP_HASHSETREQUEST 都不进这本账 —— setup 阶段的 fetch_hashset 因此
// 不消费配额(它只发前三者), 但它**会**占一个拨号预留(见 try_reserve_dial)。
//
// 本引擎有三个发出点: run_source_session 的 start_upload_phase(TCP)、queue_wait_phase 的
// reask(UDP)、queued_reask_supervisor 的 reask(UDP)。三者必须共用**同一份** per-peer 相位,
// 否则两套时钟必然错位: 生产(600s 周期, eMule 对排队中的下载方约 40s 空闲即断 TCP)下,
// T=600 supervisor 发 UDP、T=640 worker 重连发 STARTUPLOADREQ(相距 40s)、T=1200 supervisor
// 再发(相距 560s)…… 约 21 分钟就凑满三次越界被 Ban —— 用户看到的"下着下着变 0 速度"。
// 这道闸同时覆盖死源表到期复活的路径(那条路对 upload_queued/timed_out/connection_closed 取 0
// 冷却, 没有它就会在 source_reask_interval(生产 3 分钟)后立刻重发一次 STARTUPLOADREQ)。
//
// 【生命周期: Session 级, 不是 run() 级】
// 账本若只活一次 MultiSourceDownload::run(), 有三条路径直接绕过它:
//   (1) 暂停/恢复: Session::pause() 让任务协程退出、resume() 重新 run_task, 账本从零开始 ——
//       用户点一下"暂停"再点"继续", 就对同一批对端立刻重发一遍 STARTUPLOADREQ;
//   (2) 重启程序: 同上。而 user_hash 现在是每安装持久化的, 封禁会精确地跟着这个身份走;
//   (3) 多任务共用对端: 同一个 Session 里两个任务若有共同的源, 各算各的账, 而对端看到的是
//       **合并**后的请求流, 间隔可以被压到任意小。
// 因此本类型由 Session::Impl 持有一份(所有任务共用), 经 Builder::file_request_ledger 注入;
// 没有 Session 的调用方(app::download_link 这条 CLI 路径)由 run() 自建一份 run 级的, 接口
// 完全一致 —— CLI 一个进程只跑一次下载, run 级与 session 级在那里本就等价。
// (2) 仍未被覆盖: 跨进程要持久化到磁盘才行, 结论与理由见 CHANGELOG/评审记录。
//
// 【键 = (ip, port), 不含 user_hash, 也不含 file hash】
//  - 不含 user_hash: eMule 的 Ban 是按 **IP** 下的(Ban() -> AddBannedClient(GetConnectIP())),
//    而 UDP 侧的请求归属查找是按 (IP, UDP 端口)(GetWaitingClientByIP_UDP)。user_hash 在本引擎
//    的源模型里还是 optional(服务器 GETSOURCES 只给 id+port), 拿它当键会在"这次不知道对端
//    user_hash"时凭空多出一条相位, 等于给账本开后门。更要命的是反过来: 同一 IP 换 user_hash
//    在 2 小时内会**直接触发 Ban**, 若把 user_hash 放进键, 对端换 hash 反而会让我们认为"这是
//    个新对端"而立刻重发请求 —— 正好撞在那条判定上。键必须是对端用来惩罚我们的那个东西。
//    换言之: 即便这次恰好知道对端的 user_hash, 它也只是这条相位的附属信息, 不参与定位。
//  - 含 port(而不是只用 IP): eMule 的计分对象是 CUpDownClient 实例, 一个 NAT 后的公网 IP 上
//    可以有多个彼此独立的对端; 只用 IP 会把它们并成一条相位, 平白折半可用带宽。
//  - 不含 file hash(于是"每对端一条相位", 而不是"每对端每文件一条"): eMule 的
//    m_RequestedFiles_list 确实是 per-file 的, 按那个粒度记账才是"最小充分"。刻意更保守,
//    是因为 eMule 的 CUpDownClient 同一时刻只为**一个**文件排队(OP_SETREQFILEID 覆盖前一个),
//    两个任务对同一对端交替索取不同文件, 结果是互相把对方的排队位挤掉 —— 那比多等一个周期
//    更糟。每对端一条相位天然把它们串行化。
//
// 【影子计分: 把硬闸门校准到对端的真实容忍度】
// aMule CheckForAggressive(UploadClient.cpp)的完整规则: 早问(<MIN_REQUESTTIME) 恶意分 +3,
// 礼貌问(>=) -1(下限 0), **分 >= 10 才 Ban** —— 即对端容忍连续 3 次早问(9 < 10)。旧闸门把
// "任何一次早问"都硬挡, 比协议现实严格 4 倍; 冷门资源(全部源都在冷却中)暂停一恢复就要干等
// 满整个剩余相位(最长 600s), 而对照实现恢复后直接重问、吃一次 +3 毫发无损。
// 本账本为每个对端维护对端计分的**影子**(同一套 +3/-1 规则, 在真实发出文件请求的 commit/
// take_slot 时刻更新), grant_resume_grace(暂停恢复时由 Session 调用)仅当"授予后即使立刻早问,
// 影子分也 <= kGraceScoreCeiling"才把相位提前放行 —— 上限取 6: 授予后早问一次分至多 9,
// 数学上不可能到 10; 连续暴力暂停恢复第三次起(影子分 6+3 > 6)自动回落到硬等待, 分数靠此后的
// 礼貌问每次 -1 慢慢赎回。影子只会比对端真实分更保守: 对端重启即清零, 我们仍记着。
//
// 【线程契约】仅网络线程访问, 无锁(与 SharedState / Session::Impl 一致)。
class FileRequestLedger {
 public:
  // grace 授予的影子分安全上限(授予后立刻早问 => 分至多 ceiling+3 = 9 < aMule 的 Ban 阈值 10)。
  static constexpr int kGraceScoreCeiling = 6;
  // 距离"允许对该对端再发一次文件请求"还差多久; zero = 相位上此刻即可发(不含预留判定, 仅供
  // 等待方计算下一次该睡多久)。表里没有该源 = 从未对它发过文件请求 -> 立即放行。
  std::chrono::milliseconds wait(const server::SourceEndpoint& ep) const {
    const auto* e = find(ep);
    if(!e) return std::chrono::milliseconds::zero();
    const auto now = std::chrono::steady_clock::now();
    if(now >= e->next_allowed) return std::chrono::milliseconds::zero();
    return std::chrono::duration_cast<std::chrono::milliseconds>(e->next_allowed - now);
  }

  // 此刻能不能对该对端发一次文件请求(相位到期且没有 worker/探测预留)。供常驻循环挑选到期条目。
  bool due(const server::SourceEndpoint& ep) const {
    const auto* e = find(ep);
    if(!e) return true;
    return !e->reserved && std::chrono::steady_clock::now() >= e->next_allowed;
  }

  // UDP 侧(queue_wait_phase / queued_reask_supervisor)取配额: 拿到 true 的调用方必须真的把
  // REASKFILEPING 发出去; 未到期或已被拨号中的 worker 预留则返回 false, 本轮跳过。
  bool take_slot(const server::SourceEndpoint& ep, std::chrono::milliseconds interval) {
    if(!due(ep)) return false;
    const auto now = std::chrono::steady_clock::now();
    if(auto* e = find(ep)){ score_request(*e, now, interval); e->next_allowed = now + interval; return true; }
    Phase p{ep, now + interval, false};
    p.last_request = now;
    insert(std::move(p));
    return true;
  }

  // TCP 侧(peer_worker)在**拿到并发名额之后、拨号之前**取配额: 到期且无人预留时把配额预留给
  // 本次拨号。预留刻意**不推进相位** —— 连接可能根本建不起来(connect_failed 一个文件请求都没
  // 发出), 提前推进会让这类失败白背一整个 peer_reask_interval 的冷却, 与"连都没连上用短退避
  // 快速重试"的既有语义冲突。相位由随后真正发出 STARTUPLOADREQ 时的 commit 推进, 没发成则由
  // release_reservation 原样归还。
  bool try_reserve(const server::SourceEndpoint& ep) {
    if(!due(ep)) return false;
    if(auto* e = find(ep)){ e->reserved = true; return true; }
    insert(Phase{ep, std::chrono::steady_clock::now(), true});
    return true;
  }

  // setup 竞速的探测用: **只要拨号互斥, 不看相位**。
  // 探测(fetch_hashset)只发 HELLO/EMULEINFO/OP_SETREQFILEID/OP_HASHSETREQUEST, 一个都不进
  // eMule 的 AddRequestCount, 因此它不消费配额; 但它仍然是一条真实的 TCP 连接, 必须与本任务的
  // worker、以及**其它任务**的拨号互斥, 否则同一对端会被同时拨两次号、收到两遍 SETREQFILEID。
  // 为什么不能沿用 try_reserve: 账本升到 Session 级之后, 恢复一个刚暂停的任务时全部源都还在
  // 冷却期, try_reserve 会一个都拿不到 -> 竞速无候选 -> setup 直接以 connect_failed 失败,
  // 任务变成 failed 而不是"等相位到期再问"。相位该拦的是**文件请求**, 不是拨号。
  // 相位未到期时预留出来的条目保持原有 next_allowed(不回退也不推进), 由随后接手的 worker 用
  // await_file_request_slot 等满剩余时间。
  bool try_reserve_dial(const server::SourceEndpoint& ep) {
    if(auto* e = find(ep)){
      if(e->reserved) return false;
      e->reserved = true;
      return true;
    }
    insert(Phase{ep, std::chrono::steady_clock::now(), true});
    return true;
  }

  // 真正发出 STARTUPLOADREQ 的那一刻推进相位并释放预留。调用方(run_source_session)一定持有
  // 预留, 故无需再判到期 —— 判了反而会把"预留期间被 UDP 抢跑"这种本不该发生的情况变成一次
  // 无谓的重连。
  void commit(const server::SourceEndpoint& ep, std::chrono::milliseconds interval) {
    const auto now = std::chrono::steady_clock::now();
    if(auto* e = find(ep)){
      score_request(*e, now, interval);
      e->next_allowed = now + interval;
      e->reserved = false;
      return;
    }
    Phase p{ep, now + interval, false};
    p.last_request = now;
    insert(std::move(p));
  }

  // 暂停恢复的宽限(由 Session::resume 调用): 把"影子分仍在安全区"的冷却中对端的相位提前放行,
  // 恢复后的第一轮文件请求立即可发, 不再干等满整个剩余相位(冷门资源全部源都在冷却中时, 那是
  // 用户可见的整段 0 连接 0 速度)。安全性论证见类头注释: 授予判据保证即使立刻早问, 影子分也
  // 不超过 kGraceScoreCeiling + 3 = 9 < 对端的 Ban 阈值 10; 连续暴力暂停恢复自第三次起自动
  // 回落到硬等待。reserved(正在拨号)的条目跳过 —— 它们已经在发了, 不需要宽限。
  // 返回获得宽限的条目数(诊断/测试用)。
  std::size_t grant_resume_grace() {
    const auto now = std::chrono::steady_clock::now();
    std::size_t granted = 0;
    for(auto& e : entries_){
      if(e.reserved) continue;
      if(now >= e.next_allowed) continue;                       // 已到期: 本来就能发
      if(e.aggressiveness + 3 > kGraceScoreCeiling) continue;   // 影子分不够安全: 保持硬等待
      e.next_allowed = now;
      ++granted;
    }
    return granted;
  }

  // 这次尝试没能发出文件请求(连接失败/握手失败/被取消/探测落选)时归还预留, 相位保持原样。幂等。
  void release_reservation(const server::SourceEndpoint& ep) {
    if(auto* e = find(ep)) e->reserved = false;
  }

  // 过期裁剪: "相位已到期且无人预留"的条目与"表里没有这一条"完全等价(wait 返回 zero、due 返回
  // true), 因此可以安全删除。账本活到 Session 级之后会随时间单调增长(每个见过的对端一条,
  // 多服务器取源 + Kad + SX2 一天下来是几千条), 而每次 due/wait 都是线性扫描 —— 不裁剪的话
  // 常驻 UDP 循环的每一轮开销会持续变大。做法与 source_reask_supervisor 里 udp_last_poll 的
  // "每轮丢掉不再需要的条目"同构(download.cpp)。裁剪后表的规模自然收敛到"最近一个
  // peer_reask_interval 内问过的对端数"。
  // 自动触发点是 insert(唯一的增长路径), 公开出来供测试与将来的显式调用。
  std::size_t prune() {
    const auto now = std::chrono::steady_clock::now();
    const auto before = entries_.size();
    // aggressiveness != 0 的条目不裁: 裁掉等于给影子分开后门 —— 暴力暂停恢复把分推高后,
    // 只要等条目过期被裁, 重建时分数归零, 护栏就被绕过。这类条目只来自 grace 早问(每对端
    // 一次暂停恢复至多 +3), 数量与"最近被 grace 过的对端数"同阶(几十条级), 且每次礼貌问
    // -1 会赎回到 0 后照常可裁, 表规模仍有界。
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const Phase& e){
                                    return !e.reserved && now >= e.next_allowed && e.aggressiveness == 0;
                                  }),
                   entries_.end());
    return before - entries_.size();
  }

  std::size_t size() const noexcept { return entries_.size(); }

  // 影子分只读访问(测试/诊断)。表里没有该对端 = 从未问过 = 0。
  int shadow_score(const server::SourceEndpoint& ep) const {
    const auto* e = find(ep);
    return e ? e->aggressiveness : 0;
  }

 private:
  struct Phase {
    server::SourceEndpoint endpoint;
    std::chrono::steady_clock::time_point next_allowed;   // 最早可再发一次文件请求的时刻
    // 某个 peer_worker(或 setup 阶段的探测)正在为该对端拨号+握手, 马上就要发 STARTUPLOADREQ。
    // 这段时间里两条 UDP 路径必须让路 —— 否则它们会在 worker 握手的那几毫秒内把刚到期的配额
    // 抢走, worker 只好退避重来, 而它重来时又撞上常驻循环同一格的轮询, 于是 TCP 这条**唯一能
    // 收到 ACCEPTUPLOADREQ 的晋升路径**被系统性饿死(实测: 只加闸不加预留时, 整个测试窗口里
    // STARTUPLOADREQ 只发得出第一个)。
    bool reserved = false;
    // 影子计分(见类头注释): 上次真实发出文件请求的时刻 + 对端恶意分的本地估计。
    // last_request 为 epoch(默认构造)表示从未问过 —— aMule 对首问只记时刻不计分, 同构。
    std::chrono::steady_clock::time_point last_request{};
    int aggressiveness = 0;
  };

  // 影子计分更新(与 aMule CheckForAggressive 逐条对齐): 在每次真实发出文件请求的时刻调用。
  // 判据用调用方传入的 interval 而非硬编码 590s —— 测试传短间隔时计分语义随之缩放, 与相位
  // 推进同一时间基。生产 interval(600s) > MIN_REQUESTTIME(590s), 影子只会比对端更严, 安全。
  static void score_request(Phase& e, std::chrono::steady_clock::time_point now,
                            std::chrono::milliseconds interval) {
    if(e.last_request != std::chrono::steady_clock::time_point{}){
      if(now - e.last_request < interval) e.aggressiveness += 3;
      else if(e.aggressiveness > 0) --e.aggressiveness;
    }
    e.last_request = now;
  }

  // 身份口径与 download.cpp/session.cpp 的 same_source 一致(id + port)。
  static bool same_peer(const server::SourceEndpoint& lhs, const server::SourceEndpoint& rhs) noexcept {
    return lhs.id == rhs.id && lhs.port == rhs.port;
  }
  Phase* find(const server::SourceEndpoint& ep) {
    auto it = std::find_if(entries_.begin(), entries_.end(),
                           [&](const Phase& e){ return same_peer(e.endpoint, ep); });
    return it == entries_.end() ? nullptr : &*it;
  }
  const Phase* find(const server::SourceEndpoint& ep) const {
    auto it = std::find_if(entries_.begin(), entries_.end(),
                           [&](const Phase& e){ return same_peer(e.endpoint, ep); });
    return it == entries_.end() ? nullptr : &*it;
  }
  // 唯一的增长路径: 先裁掉已过期的死条目再追加, 使表的规模有界(见 prune)。调用方已经确认过
  // find(ep) == nullptr, 而 prune 只删"已到期且未预留"的条目, 不会删出新的同键条目。
  void insert(Phase p) {
    prune();
    entries_.push_back(std::move(p));
  }

  std::vector<Phase> entries_;
};

}
