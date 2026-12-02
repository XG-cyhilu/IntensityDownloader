#include "ed2k/app/server_session.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/download/download.hpp"
#include "ed2k/kad/network.hpp"   // KadNetwork::routing_table (B4: kad_peers 快照)
#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "util/diag_fmt.hpp"
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <algorithm>
#include <atomic>
#include <exception>
#include <memory>
#include <optional>
#include <unordered_set>
namespace ed2k::app {
std::vector<ServerTarget> fallback_servers(){
  // spec §6.5 内建可达服务器（自探测 8/9 可达）
  auto add=[](std::vector<ServerTarget>& v, const char* ip, std::uint16_t p){
    if(auto x=IPv4::from_dotted(ip)) v.push_back({*x, p});
  };
  std::vector<ServerTarget> v;
  add(v, "45.82.80.155", 5687);
  add(v, "176.123.5.89", 4725);
  add(v, "91.208.162.87", 4232);
  add(v, "85.121.5.137", 4232);
  add(v, "77.42.68.79", 4232);
  add(v, "91.208.162.182", 4232);
  add(v, "213.141.198.207", 4232);
  add(v, "45.87.41.16", 6262);
  return v;
}
std::vector<ServerTarget> build_targets(std::span<const std::byte> met_bytes,
                                        std::optional<ServerTarget> override){
  std::vector<ServerTarget> out;
  std::unordered_set<std::uint64_t> seen;
  auto push=[&](const ServerTarget& t){
    std::uint64_t k = (std::uint64_t(t.ip.host()) << 16) | t.port;
    if(seen.insert(k).second) out.push_back(t);
  };
  if(override) push(*override);
  if(auto sl = parse_server_met(met_bytes)){
    for(const auto& s : sl->servers) {
      ServerTarget t;
      t.ip = s.ip;
      t.port = s.port;
      t.udp_flags = s.udp_flags;
      t.udp_key = s.udp_key;
      t.udp_key_ip = s.udp_key_ip;
      t.tcp_obf_port = s.tcp_obf_port;
      t.udp_obf_port = s.udp_obf_port;
      push(t);
    }
  }
  for(const auto& t : fallback_servers()) push(t);
  return out;
}
namespace {
// 进程内记忆: 上次成功登录的服务器 (key 与 build_targets 去重同款: ip<<16|port; 0=无记录)。
// 下次登录把它提到队首 —— 首窗口并发中它大概率最快胜出, 稳定后每次登录都近似"直连上次
// 的可用服务器"。仅进程内, 不做跨进程持久化。atomic: 多个 Session 的 io_context 可能跑在
// 不同线程, 保持无锁线程安全。
std::atomic<std::uint64_t> g_last_success_key{0};

std::uint64_t target_key(const ServerTarget& t){
  return (std::uint64_t(t.ip.host()) << 16) | t.port;
}

// 并行竞速登录的共享状态。由 shared_ptr 持有、每个竞速分支按值捕获一份所有权: 即使外层
// 协程在等待期间被取消而提前退栈, 分支协程引用的一切(含各自的连接)仍然存活, 无 UAF。
struct LoginRaceState {
  ed2k::server::LoginParams params;                       // 拷贝一份, 分支不得引用外层栈帧
  std::optional<ed2k::infra::ProxyConfig> proxy;
  std::shared_ptr<const ed2k::infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  std::chrono::milliseconds timeout{0};
  // 每分支自建连接(ServerConnection move-only)。槽位有值 = 分支在途; 外层对其 close()
  // 即"下达取消"——挂起中的 connect/read 立即以错误完成, 分支自行收尾。
  std::vector<std::optional<ed2k::server::ServerConnection>> conns;
  std::optional<LoginSession> winner;                     // 首个成功者(其连接被移入)
  std::error_code last_error;                             // 全败时返回最后收到的错误
  // 分支完成信号: 每分支结束时恰好 try_send 一个 token。容量 = targets 总数 >= 实际派生
  // 数, try_send 必然成功, 不会丢信号。签名对照 download.cpp 的 ResultCh。
  boost::asio::experimental::channel<void(boost::system::error_code, int)> done;
  LoginRaceState(boost::asio::any_io_executor ex, std::size_t n,
                 const ed2k::server::LoginParams& p,
                 std::optional<ed2k::infra::ProxyConfig> px,
                 std::shared_ptr<const ed2k::infra::IPFilter> f, std::uint8_t lvl,
                 std::chrono::milliseconds to)
    : params(p), proxy(std::move(px)), ip_filter(std::move(f)), ip_filter_level(lvl),
      timeout(to), conns(n), last_error(make_error_code(errc::connect_failed)), done(ex, n) {}
};

// 单个竞速分支: 对 target 做 connect_and_login。首个成功者把连接移入 winner; 失败者与
// 迟到的成功者关闭自己的连接。参数全部按值传入(协程帧持有拷贝), 生命周期自洽。
// 单网络线程模型: 从"判定 winner 是否已有"到"落位/关闭"之间没有挂起点, 无并发竞争。
boost::asio::awaitable<void>
login_race_attempt(std::shared_ptr<LoginRaceState> st, std::size_t idx, ServerTarget t){
  // 收尾 RAII(P1 健壮性): 销毁本分支连接槽位 + 发 done 令牌, 覆盖正常返回与 co_await 抛出
  // (bad_alloc 等)两种退出 —— 手动写在协程尾部的收尾在异常路径上会被跳过, 外层"等分支归零"
  // 就永远等不齐。槽位 reset 的语义: 胜者槽位此时是 moved-from 空壳, 缺省析构安全(但绝不能对
  // moved-from 的 ServerConnection 调 close()——其 impl_ 已为空); 置空后外层的"取消所有在途
  // 分支"循环自然跳过本槽位。
  struct BranchDone {
    std::shared_ptr<LoginRaceState> st; std::size_t idx;
    ~BranchDone(){
      st->conns[idx].reset();
      st->done.try_send(boost::system::error_code{}, static_cast<int>(idx));
    }
  } branch_done{st, idx};
  auto& conn = *st->conns[idx];
  auto r = st->proxy
    ? co_await conn.connect_and_login_via_proxy(*st->proxy, t.ip, t.port, st->params, st->timeout)
    : co_await conn.connect_and_login(t.ip, t.port, st->params, st->timeout);
  if(r.has_value() && !st->winner.has_value()){
    st->winner.emplace(LoginSession{std::move(conn), *r, t});
  } else {
    if(!r.has_value()) st->last_error = r.error();
    conn.close();   // 幂等; 迟到的成功者也在此断开
  }
}

// 首批并发窗口大小: 首批 8 个同时发起, 之后每有一个分支失败立即补入下一个候选(滑动
// 窗口)。既保住"死服务器不再串行烧超时"的竞速收益, 又给并发连接数一个上限。
constexpr std::size_t kLoginRaceWindow = 8;
// MultiSourceDownload::run() 的第二个实参 = max_retries, 即"同一个块被对端服务出损坏数据/AICH
// 校验失败时, 在放弃该源之前允许重下的次数"(见 download.cpp pull_blocks_phase 的
// `if(++retry > max_retries)`)。它**不是**并发对端数上限 —— 那是 F6 的
// Builder::max_peer_connections。此前这里写的是裸字面量 3, 极易被误读成并发上限。
constexpr std::size_t kBlockRetryBudget = 3;
}   // namespace

// 并行竞速登录(替换旧的严格串行轮换): 旧实现逐个 connect_and_login, 每个死服务器都烧满
// per_server_timeout 才轮下一个, 实测要到第 5~8 个才登上, 用户等 ~80s; eMule 类客户端
// 并行竞速 ~3s。这里对候选并发发起登录, 首个成功者立即胜出返回, 其余在途连接统一关闭
// 取消, 并等全部分支归零后才返回 —— 调用方视角与旧实现完全一致(一次完成, 无残留协程)。
boost::asio::awaitable<tl::expected<LoginSession, std::error_code>>
login_with_rotation(boost::asio::any_io_executor ex,
                    std::span<const std::byte> met_bytes,
                    std::optional<ServerTarget> override,
                    const ed2k::server::LoginParams& p,
                    std::chrono::milliseconds per_server_timeout,
                    std::optional<ed2k::infra::ProxyConfig> proxy,
                    std::shared_ptr<const ed2k::infra::IPFilter> ip_filter,
                    std::uint8_t ip_filter_level){
  auto targets = build_targets(met_bytes, override);
  if(targets.empty()) co_return tl::unexpected(make_error_code(errc::connect_failed));
  // 上次成功的服务器提到队首(若本次候选里有它): 进入首批并发且大概率最快胜出。
  if(const auto k = g_last_success_key.load(std::memory_order_relaxed)){
    auto it = std::find_if(targets.begin(), targets.end(),
                           [&](const ServerTarget& t){ return target_key(t) == k; });
    if(it != targets.end() && it != targets.begin()) std::rotate(targets.begin(), it, it + 1);
  }
  auto st = std::make_shared<LoginRaceState>(ex, targets.size(), p, std::move(proxy),
                                             std::move(ip_filter), ip_filter_level,
                                             per_server_timeout);
  std::size_t spawned = 0, completed = 0;
  auto spawn_next = [&]{
    const std::size_t idx = spawned++;
    st->conns[idx].emplace(ex);
    st->conns[idx]->set_ip_filter(st->ip_filter, st->ip_filter_level);
    boost::asio::co_spawn(ex, login_race_attempt(st, idx, targets[idx]), boost::asio::detached);
  };
  while(spawned < targets.size() && spawned < kLoginRaceWindow) spawn_next();
  // 收完成信号: 胜者出现即停止补位; 否则一个失败补一个候选, 直到候选耗尽。
  while(completed < spawned && !st->winner.has_value()){
    (void)co_await st->done.async_receive(boost::asio::use_awaitable);
    ++completed;
    if(!st->winner.has_value() && spawned < targets.size()) spawn_next();
  }
  // 对所有仍在途的分支下达取消: 关闭其连接, 挂起中的操作立即以错误完成。已结束的分支
  // 槽位已被自身 reset, 此处只会命中在途者, 不会触碰 moved-from 对象。
  for(auto& c : st->conns) if(c.has_value()) c->close();
  // 等已派生分支全部归零后才返回: 保证返回时刻不再有在途连接/后台协程。共享状态本身由
  // shared_ptr 兜底(外层被取消提前退栈时分支仍安全), 这里的"归零等待"进一步保证正常
  // 路径下对调用方零残留。
  while(completed < spawned){
    (void)co_await st->done.async_receive(boost::asio::use_awaitable);
    ++completed;
  }
  if(st->winner.has_value()){
    g_last_success_key.store(target_key(st->winner->target), std::memory_order_relaxed);
    co_return std::move(*st->winner);
  }
  co_return tl::unexpected(st->last_error);
}

std::vector<ed2k::server::SourceEndpoint>
filter_high_id(const std::vector<ed2k::server::SourceEndpoint>& sources){
  std::vector<ed2k::server::SourceEndpoint> out;
  for(const auto& s : sources) if(!s.low_id()) out.push_back(s);
  return out;
}

boost::asio::awaitable<tl::expected<void, std::error_code>>
download_link(boost::asio::any_io_executor ex, const ed2k::Ed2kFileLink& link,
              std::span<const std::byte> met_bytes, std::optional<ServerTarget> override,
              const DownloadOpts& opts){
  ed2k::server::LoginParams p; p.nickname="ed2k-tool"; p.client_port=opts.client_port;
  p.user_hash = opts.local_user_hash.value_or(
      *ed2k::UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  auto lg = co_await login_with_rotation(ex, met_bytes, override, p, opts.per_server_timeout,
                                         opts.proxy, opts.ip_filter, opts.ip_filter_level);
  // 埋点(问题 1, CLI 路径的登录 + 取源)。与 Session 路径同口径, 使 CLI 复现出来的日志能和
  // 桌面端的日志逐行对照。
  if(!lg){
    opts.diag.warn(diag_cat::server, [&]{
      return fmt::format("server login failed: {}", diag_fmt::ec(lg.error()));
    });
    co_return tl::unexpected(lg.error());
  }
  opts.diag.info(diag_cat::server, [&]{
    return fmt::format("server login ok: {} high_id={} client_id={}",
                       diag_fmt::ipport(lg->target.ip, lg->target.port), lg->result.high_id,
                       lg->result.client_id);
  });
  const auto gs_t0 = std::chrono::steady_clock::now();
  auto gs = co_await lg->conn.get_sources(link.hash, link.size, opts.per_server_timeout);
  if(!gs){
    opts.diag.error(diag_cat::server, [&]{
      return fmt::format("TCP GETSOURCES failed after {}ms: {}", diag_fmt::ms_since(gs_t0),
                         diag_fmt::ec(gs.error()));
    });
    co_return tl::unexpected(gs.error());
  }
  opts.diag.info(diag_cat::server, [&]{
    return fmt::format("TCP GETSOURCES -> {} source(s) in {}ms", gs->sources.size(),
                       diag_fmt::ms_since(gs_t0));
  });
  // M3: 不再 filter 掉 LowID —— HighID 直连, LowID 走回调(listener+server_conn)。
  // P1 门控判据修复(与 session.cpp run_task 同一处缺陷的 CLI 路径版): 建不建 listener 只看
  // **我方是不是 HighID** —— LowID 回调要求我们可被回连; 我方 LowID 时服务器会拒绝
  // CALLBACKREQUEST, listener 毫无用处。旧判据"首批源是否含 LowID"答错了问题: 首批全 HighID
  // 时 listener 不建, 之后 Kad/SX2 补进来的 LowID 源全被 worker 侧 !wc.listener 守卫跳过。
  // Fix(I1) 语义保留: create 的 bind 失败(端口被占用/权限不足)在此 catch 并降级 —— 保持
  // listener 为空, peer_worker 的 LowID 分支已有 `if(!server_conn || !listener)` 防御性守卫
  // -> LowID 源优雅跳过, HighID 源照常进行, CLI 不崩(spec §6.1)。
  std::shared_ptr<ed2k::peer::InboundListener> listener;
  if(lg->result.high_id){
    try {
      ed2k::peer::TriageConfig tc;
      tc.local_hash = opts.local_user_hash;
      tc.policy = opts.obfuscation_policy;
      // 审查 I-1: 入站过滤必须随分诊配置一并注入 —— 旧 accept_peer 逐调用收 filter, 挪到
      // listener 级后漏赋这两行会让 ipfilter.dat 对入站整体失效(出站照拒, 形成静默不对称)。
      tc.ip_filter = opts.ip_filter;
      tc.ip_filter_level = opts.ip_filter_level;
      tc.diag = opts.diag;
      listener = ed2k::peer::InboundListener::create(ex, opts.client_port, std::move(tc));
    }
    catch(const std::exception&) { /* bind 失败 — 保持 listener 为空; LowID 源优雅跳过 */ }
  }
  // M2: aich=nullopt -> MultiSourceDownload 走 part-MD4 兜底路径
  auto builder = ed2k::download::MultiSourceDownload::Builder(ex)
                   .out(opts.out_path)
                   .hash(link.hash)
                   .size(link.size)
                   .aich(std::nullopt)
                   .sources(std::move(gs->sources))
                   .obfuscation(opts.obfuscation_policy, opts.local_user_hash)
                   .server(lg->conn);
  if(listener) builder.listener(*listener);
  if(opts.kad_network){
    // B4: MultiSourceDownload::run() 不再自行从 kad_network 的路由表取 peers(该值现在必须由
    // 调用方显式传入, 见 download.hpp Builder::kad_peers 注释)。download_link 是一次性 CLI
    // 用法(不像 Session 那样有常驻 kad_run 单读者), 这里直接用 opts.kad_network 自己的路由表
    // 做快照——与本函数改动前 run() 内部隐式做的事完全等价, 保持既有调用方(CLI/测试)行为不变。
    auto& kad_network = opts.kad_network->get();
    const auto file_id = kad::KadID::from_bytes(link.hash.bytes());
    // include_unconfirmed=true: 这是**我方自己发起**的取源查找, 未验证联系人照用。bootstrap 只把
    // 应答者本身记成已验证, 从 BOOTSTRAP_RES 学来的一整批都是未验证的 —— 用缺省口径取, 刚引导完
    // 就只剩种子那一个候选。守住已验证口径的是外发方向(应答别人的 KADEMLIA2_REQ 时不把道听途说
    // 的地址交给第三方), 见 routing_table.hpp closest_to 的注释。
    builder.kad_network(kad_network)
           .kad_peers(kad_network.routing_table().closest_to(file_id, kad::KBucket::capacity, true))
           // 周期性 Kad 补源: source_reask_supervisor 每轮经此 provider 重新快照同一实例自身
           // 的路由表——find_sources 沿途的 add_or_update 会把学到的联系人喂进表里, 后续轮次
           // 的快照可能比首次更丰富。引用捕获安全: CLI 的 KadNetwork 由调用方持有, 生命周期
           // 覆盖 download_link 全程(dl.run() 在本函数内被 co_await 到完成)。
           .kad_peers_provider([&kad_network, file_id]{
              return kad_network.routing_table().closest_to(file_id, kad::KBucket::capacity, true);
            });
  }
  if(opts.ip_filter) builder.ip_filter(opts.ip_filter, opts.ip_filter_level);
  if(opts.on_progress) builder.on_progress(opts.on_progress);   // (c) 进度回调接线
  if(opts.on_stats) builder.on_stats(opts.on_stats);            // 源统计回调接线
  builder.max_peer_connections(opts.max_peer_connections);      // F6: 并发对端数上限
  // 反封禁记账(见 download.hpp Builder::file_request_ledger)刻意**不**注入: download_link 是
  // 一次性 CLI 用法, 一个进程只跑一次下载、没有 Session 这样的常驻宿主可以挂账本, run() 自建
  // 的那份 run 级账本在这里与 Session 级完全等价(生命周期同为"这一次下载")。
  // 未覆盖的仍然是跨进程那一段: 20 分钟内反复跑同一条链接的 CLI, 对端记的是同一个 IP 的账,
  // 而我们每次都从零开始 —— 那需要把账本持久化到磁盘才能解决, 属另一议题。
  builder.diag(opts.diag);                                      // 诊断事件落点(CLI --diag)
  auto dl = builder.build();
  // 对源如实通告自身身份: LowID 时对端走"等我们重连当场发槽"的 LowID 路径而非回连
  // (NAT 后回连必失败且被静默除名), 见 DownloaderIdentity 注释。
  dl.set_downloader_identity(ed2k::download::DownloaderIdentity{
      lg->result.client_id, lg->target.ip, lg->target.port, opts.client_port, 0});
  // 第二个实参是 max_retries(块级 AICH/损坏重试预算), 不是并发上限 —— 并发上限是
  // Builder::max_peer_connections(F6, 默认 20), 已在上面接线。
  co_return co_await dl.run(opts.total_timeout, kBlockRetryBudget);
}
}
