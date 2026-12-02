#include "ed2k/session/session.hpp"
#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstring>
#include <exception>
#include <fstream>
#include <map>
#include <span>
#include <string_view>
#include <unordered_set>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <spdlog/spdlog.h>
#include "util/diag_fmt.hpp"
#include "ed2k/download/download.hpp"
#include "ed2k/infra/client_list.hpp"
#include "ed2k/infra/http_download.hpp"
#include "ed2k/kad/keywords.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/kad/nodes_dat.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/net/udp_socket.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/server/connection.hpp"
#include "ed2k/server/udp_connection.hpp"
#include "ed2k/share/client_credits.hpp"
#include "ed2k/share/known_file.hpp"
#include "ed2k/share/upload_queue.hpp"
#include "ed2k/share/upload_session.hpp"
#include "ed2k/share/upload_throttler.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::session {
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

namespace {
// 读整个文件到内存; 不存在/失败返回空(login_with_rotation 空 met 时走内建 fallback 服务器)
std::vector<std::byte> read_file_bytes(const std::filesystem::path& p){
  std::ifstream f(p, std::ios::binary);
  if(!f) return {};
  std::vector<char> buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  std::vector<std::byte> out(buf.size());
  std::memcpy(out.data(), buf.data(), buf.size());
  return out;
}
// persist_server_met 临时文件名的进程内自增序号(M1: 避免同目录多 Session 实例并发落盘时
// 固定文件名互相覆盖; 结合 tcp_port 进一步降低跨进程碰撞概率)。
std::atomic<std::uint64_t> g_persist_seq{0};

// K5 第二块: Kad UDP 混淆密钥的持久化文件名(data_dir 下)。
// 【为什么不塞进 nodes.dat】nodes.dat 是**联系人表**, 有 eMule/aMule 兼容的既定版式, 而这把
// key 是纯本机私有状态(它是我方发出的 verify key 的种子, 见 kad/udp_crypto.hpp
// kad_udp_verify_key = f(kad_udp_key, 对端 IP))。混进 nodes.dat 既破坏互换性, 也会在用户拿
// 别处的 nodes.dat 覆盖过来时连带把身份换掉。单独一个小文件, 语义干净。
// 【为什么必须持久化】第一批已经把写死的常量 0x4b414432 改成"传 0 则随机生成", 但不落盘的话
// 每次重启都是新 key: 重启前的对端手里那份 verify key 是用旧 key 算的, 它们发来的包我方一律
// 校验不过 —— 刚重启的一段时间内旧邻居全部失联, 与"随机 key"想解决的问题正好抵消。
constexpr const char* kKadKeyFileName = "kad_key.dat";

// 读回上次的 Kad UDP key; 文件不存在/格式不符一律返回 0(= 让 KadNetwork 随机生成一把新的)。
// 版式: 8 位小写十六进制文本 + 换行, 便于人工查看/清除。
std::uint32_t read_kad_udp_key(const std::filesystem::path& data_dir){
  std::ifstream f(data_dir / kKadKeyFileName);
  if(!f) return 0;
  std::string text;
  f >> text;
  if(text.size() != 8) return 0;
  std::uint32_t v = 0;
  const auto* first = text.data();
  const auto* last = text.data() + text.size();
  auto res = std::from_chars(first, last, v, 16);
  if(res.ec != std::errc{} || res.ptr != last) return 0;
  return v;
}

// 落盘 Kad UDP key: 写临时文件后 rename 原子替换, 与 persist_server_met/nodes_dat/known_met 同构
// (临时文件名带 tcp_port + 进程内自增序号, 防同目录多实例互相覆盖)。失败仅告警 —— 下次启动
// 退化为重新随机, 不影响本次运行。
void write_kad_udp_key(const std::filesystem::path& data_dir, std::uint16_t tcp_port,
                       std::uint32_t key){
  std::error_code ec;
  std::filesystem::create_directories(data_dir, ec);
  const auto seq = g_persist_seq.fetch_add(1, std::memory_order_relaxed);
  auto tmp_path = data_dir /
    (std::string(kKadKeyFileName) + "." + std::to_string(tcp_port) + "." + std::to_string(seq) + ".tmp");
  {
    std::ofstream f(tmp_path, std::ios::trunc);
    if(!f){
      spdlog::warn("Session: failed to open temp file {} for Kad UDP key", tmp_path.string());
      return;
    }
    f << fmt::format("{:08x}", key) << '\n';
  }
  std::filesystem::rename(tmp_path, data_dir / kKadKeyFileName, ec);
  if(ec) spdlog::warn("Session: persisting Kad UDP key to {} failed: {}",
                      (data_dir / kKadKeyFileName).string(), ec.message());
}

// MultiSourceDownload::run() 的第二个实参 = max_retries, 即"同一个块被对端服务出损坏数据/AICH
// 校验失败时, 在放弃该源之前允许重下的次数"(见 download.cpp pull_blocks_phase 的
// `if(++retry > max_retries)`)。它**不是**并发对端数上限 —— 那是 F6 的
// SessionConfig::max_peer_connections / Builder::max_peer_connections。此前这里写的是裸字面量 3,
// 极易被误读成"并发上限被硬编码成 3"。
constexpr std::size_t kBlockRetryBudget = 3;

// B6: eD2k 链接内嵌 "s=IP:port" 源提示 + 服务器零源时的 UDP GLOBGETSOURCES2 全局兜底, 详见
// run_task 内对应注释。下面 ipv4_to_wire/same_source 与 download.cpp 匿名命名空间里的同名
// 函数语义完全一致——那两个是 TU-local(内部链接), 无法跨翻译单元复用, 这里镜像一份而非为了
// 两处 4 行代码新增公共 API、扩大 download 模块的对外接口。
std::uint32_t ipv4_to_wire(IPv4 ip) noexcept {
  const auto host = ip.host();
  return ((host & 0x000000ffu) << 24) |
         ((host & 0x0000ff00u) << 8) |
         ((host & 0x00ff0000u) >> 8) |
         ((host & 0xff000000u) >> 24);
}
bool same_source(const server::SourceEndpoint& lhs, const server::SourceEndpoint& rhs) noexcept {
  return lhs.id == rhs.id && lhs.port == rhs.port;
}
// 按 same_source(id+port) 去重后并入; 已存在则跳过。B6a(链接源提示)/B6b(UDP 全局源)共用同一份
// 去重逻辑, 与 download.cpp 里合并 Kad 源时用的判定同构。
void merge_source(std::vector<server::SourceEndpoint>& into, const server::SourceEndpoint& ep){
  const bool known = std::any_of(into.begin(), into.end(),
                                 [&](const server::SourceEndpoint& s){ return same_source(s, ep); });
  if(!known) into.push_back(ep);
}
// 把链接 "s=" 段的原始字符串解析成 (IP,port), 只接受最简单的 "a.b.c.d:port" 格式(与
// ed2k_link.cpp::to_string 写回时用的格式一致)。解析失败(缺冒号/IP 非法/端口非数字或越界/
// 端口为 0)一律返回 nullopt, 由调用方静默跳过该条——单条源提示格式有问题不该拖累链接里的
// 其它源, 更不该让整个下载任务失败。直连源天然是 HighID(提示里就是真实 IP), 故 id 用
// ipv4_to_wire 编成协议 wire 序, 与服务器 GETSOURCES/GLOBGETSOURCES2 应答里的 HighID 同构
// (见 download.cpp/c2c_connection.cpp 里 IPv4::from_wire(endpoint.id) 的反向转换)。
std::optional<server::SourceEndpoint> parse_link_source_hint(std::string_view hint){
  const auto colon = hint.find(':');
  if(colon == std::string_view::npos) return std::nullopt;
  auto ip = IPv4::from_dotted(hint.substr(0, colon));
  if(!ip) return std::nullopt;
  const auto port_sv = hint.substr(colon + 1);
  std::uint16_t port = 0;
  auto res = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port);
  if(res.ec != std::errc{} || res.ptr != port_sv.data() + port_sv.size() || port == 0) return std::nullopt;
  server::SourceEndpoint ep;
  ep.id = ipv4_to_wire(*ip);
  ep.port = port;
  return ep;
}
// F1: 一轮全局 UDP 取源同时询问的服务器数量上限。
// 【为什么必须问很多台】eD2k 每台服务器的源索引是**互相独立**的: 同一个 hash, A 服务器登记了
// 3 个源、B 服务器登记的是另外 4 个, 没有任何同步。只问一台 = 只拿到全网源的一小片。成熟客户端
// (eMule 的全局 UDP 取源)对已知服务器表里的**每一台**服务器都发一份 GLOBGETSOURCES2, 取并集,
// 且**没有**"已经有源就跳过"的门。实测同资源同时刻对照 9 源稳定 437KB/s、我方 2 源 0 速度,
// 源数差距的最大成因就在这里。
// 旧值 3 + "零源才触发" + "拿到第一个源就 break" 三重阉割在此一并去掉; 上限提到 20(与单任务的
// 并发对端上限同量级), 且由于下面 udp_global_sources 是并行发问, 这 20 台的总耗时仍然只有一个
// per_server_timeout, 不再是"逐台顺序 * 超时"的线性累加。
constexpr std::size_t kMaxUdpGlobalSourceServers = 20;

// eD2k 约定: 服务器的 UDP 端口 = TCP 端口 + 4(server.met 里存的是 TCP 端口)。
// "port > 65531 就跳过"是必须的溢出保护: +4 会绕回到一个无关的低端口, 把 UDP 询问打到别人身上。
// 【这是一个真实缺陷】此前 B6b 直接把 server.met 里的 TCP 端口当 UDP 端口用, 于是 GLOBGETSOURCES2
// 全部打在没有 UDP 监听者的端口上, 整条兜底路径对着真实服务器**从来没有拿回过一个源**(既有单测
// 之所以通过, 是因为它用 add_server 直接登记了 MockUdpServer 的端口)。
std::optional<download::UdpSourceServer> server_udp_target(const ServerEntry& e){
  if(e.port == 0 || e.port > 65531) return std::nullopt;
  // udp_flags 原样透传(server.met UdpFlags tag; 未记录 = 0), UdpServerConnection::get_sources
  // 据此在 GLOBGETSOURCES2 与老版 GLOBGETSOURCES 之间分流 —— 未通告 ext2 的服务器收到 0x94
  // 恒不应答, 修复前它们在整条 UDP 取源腿上形同不存在。
  return download::UdpSourceServer{e.ip, static_cast<std::uint16_t>(e.port + 4), e.udp_flags};
}

// 动态 IP 服务器(server.met 的 DynIp tag)域名解析的单台超时。DNS 往返正常在几十毫秒级, 而这
// 一步是登录的**串行前置**: 用 cfg.per_server_timeout(默认 30s)的话, 一台域名已经挂掉的服务器
// 就能让每一次登录先干等满 30 秒。取 2s, 与 udp_source_poll_timeout 同一量级、同一理由。
constexpr std::chrono::milliseconds kDynIpResolveTimeout{2000};
// 一次登录之前最多解析几台动态 IP 服务器。逐台串行(真实 server.met 里这类条目通常只有 0~2 条,
// 不值得为它引入 udp_global_sources 那套并行 latch 的复杂度), 上限 4 把最坏总耗时钉死在 8s。
constexpr std::size_t kMaxDynIpResolves = 4;

// 登录后空闲期常驻读的单轮时长(见 Impl::server_idle_read_loop)。**唯一**的取值依据是"前台请求
// (search/get_sources/publish_files)最多等多久才能拿到那把共用的门闸" —— 常驻读整轮都握着它。
// 500ms: 用户点搜索时感觉不到, 又足够让服务器推送在半秒内被读出来。它不是网络预算, 读不满就
// 超时、下一轮接着读同一条流(recv 可续读, 见 src/net/connection.cpp 的断点注释), 因此把它取小
// 不会丢帧, 只是多几次定时器往返。
constexpr std::chrono::milliseconds kServerIdleReadSlice{500};

// 从已知服务器表里取出最多 limit 个可用的 UDP 询问目标(已做 TCP->UDP 端口换算)。
std::vector<download::UdpSourceServer>
udp_source_targets(const std::vector<ServerEntry>& servers, std::size_t limit){
  std::vector<download::UdpSourceServer> out;
  out.reserve(std::min(limit, servers.size()));
  for(const auto& e : servers){
    if(out.size() >= limit) break;
    if(auto t = server_udp_target(e)) out.push_back(*t);
  }
  return out;
}

// 全局 UDP 取源这一步的单台超时上限。**不能**直接用 cfg.per_server_timeout(默认 30s):
// udp_global_sources 是个 barrier(收满全部令牌才返回)且位于 dl.run() 之前, 所以整步耗时等于
// **最慢那一台**的超时 —— 服务器表里只要有一台不响应, 每次开始下载都要先干等满 30 秒才动。
//
// 2s 是实测标定的, 不是拍脑袋(ed2k-tool sources-udp --timeout:N, 用户机器上的 server.met, 8 台):
//   有应答的 7 台耗时 265/297/309/349/350/355/363 ms, 无一例外在 400ms 以内;
//   第 8 台(213.141.198.207)恒定烧满超时, 8s/2s/1s 三次探测都是它。
//   并集在 --timeout:1000 与 --timeout:2000 下分别是 67 / 68 个源, 说明缩到 1s 都没有因超时丢掉
//   任何一台 —— 取 2s 是给跨洲/劣化链路留 5 倍余量, 而不是因为需要这么久。
// 慢过 2s 的服务器不会被永久放弃: supervisor 的 kUdpGlobalSourceReaskInterval 周期腿会在后台重问,
// 不值得拿"下载迟迟不启动"去换那点尾部概率。
// 取 min 而非写死, 是为了让传短超时的测试仍然按测试给的值走。
// 成熟客户端根本不阻塞这一步: 全局 UDP 取源是 fire-and-forget 的, 每 tick 把到期的服务器包塞进
// 发送队列, 应答何时到就何时并进去。把这一步彻底改成非阻塞是更正确的形态, 但需要把补源通路
// 接进已经在跑的 download, 属于后续重构; 在那之前这个上限把可见代价从 30s 压到 2s。
inline std::chrono::milliseconds udp_source_poll_timeout(std::chrono::milliseconds per_server_timeout){
  return std::min<std::chrono::milliseconds>(per_server_timeout, std::chrono::seconds(2));
}

// F1: 向一批服务器**并行**发 UDP GLOBGETSOURCES2, 返回去重后的并集。
// 并行而非逐台顺序: 顺序问 20 台在最坏情况下是 20 * 单台超时的阻塞, 而这段查询在 run_task 里是
// 完全串行的前置(它返回前一个 worker 都不会 spawn)。并行之后整轮耗时收敛到一个单台超时(见
// udp_source_poll_timeout), 与对照实现"一次 tick 把所有 due 的服务器包全部塞进发送队列"的行为
// 等价。
// 每台服务器各自一个临时 UdpServerConnection(各自独立 socket), 满足 UdpServerConnection 的
// 单读者约束; 单台超时/协议错误只丢弃该台结果, 不影响其余。
// 全部子协程都在同一网络执行器上跑(单线程), 故对共享 out 的写入无竞争; 父协程收满 N 个完成
// 令牌之后才返回, 保证所有子协程都已结束。
boost::asio::awaitable<std::vector<server::SourceEndpoint>>
udp_global_sources(boost::asio::any_io_executor ex,
                   std::vector<download::UdpSourceServer> targets,
                   FileHash hash, std::uint64_t size,
                   std::chrono::milliseconds per_server_timeout,
                   // 逐台归因(诊断): 按值传, 子协程按值捕获 —— 见下方 lambda 处注释。
                   DiagSink diag = {}){
  std::vector<server::SourceEndpoint> merged;
  if(targets.empty()) co_return merged;
  using Latch = boost::asio::experimental::channel<void(boost::system::error_code)>;
  auto latch = std::make_shared<Latch>(ex, targets.size());
  auto out = std::make_shared<std::vector<server::SourceEndpoint>>();
  for(const auto& target : targets){
    boost::asio::co_spawn(ex,
      // diag 按值捕获(与其余捕获同): 子协程的生命周期不由父协程保证, 绝不能持有外部引用。
      [ex, target, hash, size, per_server_timeout, latch, out, diag]() -> boost::asio::awaitable<void>{
        const auto t0 = std::chrono::steady_clock::now();
        // 完成令牌必须由 RAII 发出, 不能写在协程末尾: UdpServerConnection 的构造会同步 open+bind
        // 一个新 socket(net::UdpSocket 用的是抛异常的那个 asio 重载), 文件描述符耗尽/bind 失败时
        // 会**抛出**并跳过末尾的 try_send —— 父协程那句"收满 N 个令牌"就永远等不到, run_task 会
        // 卡死在取源这一步(任务永远停在 connecting)。本轮一次性开 20 个 socket, 并非理论风险。
        struct Token {
          std::shared_ptr<Latch> latch;
          ~Token(){ latch->try_send(boost::system::error_code{}); }   // 容量 = 目标数, 永不阻塞
        } token{latch};
        try {
          server::UdpServerConnection conn(ex, target.ip, target.port);
          auto r = co_await conn.get_sources(hash, size, per_server_timeout, target.udp_flags);
          conn.close();
          if(r) for(const auto& s : r->sources) merge_source(*out, s);
          // 逐台归因(问题 1 的 "哪台超时"): 整步耗时等于最慢那一台, 只报总数就永远查不出是哪台。
          diag.debug(diag_cat::server, [&]{
            return fmt::format("udp {} -> {} in {}ms", diag_fmt::ipport(target.ip, target.port),
                               r ? fmt::format("{} source(s)", r->sources.size())
                                 : fmt::format("failed: {}", diag_fmt::ec(r.error())),
                               diag_fmt::ms_since(t0));
          });
        } catch(...) {
          // 单台服务器的 socket 建不起来/查询异常不致命: 丢弃该台结果, 其余照常(与超时同待遇)。
          diag.debug(diag_cat::server, [&]{
            return fmt::format("udp {} -> threw after {}ms (socket/bind failure)",
                               diag_fmt::ipport(target.ip, target.port), diag_fmt::ms_since(t0));
          });
        }
        co_return;
      }, boost::asio::detached);
  }
  for(std::size_t i = 0; i < targets.size(); ++i)
    co_await latch->async_receive(boost::asio::use_awaitable);
  co_return std::move(*out);
}
}

struct TaskEntry {
  std::uint64_t id = 0;
  Ed2kFileLink link;
  std::filesystem::path out_path;
  TaskState state = TaskState::queued;
  std::error_code error;
  // 引擎上报的进度真值(= 此刻已落盘且被块级记账认可的字节, 与 .part.met 恒等)。**不保证单调**:
  // 整 part 的 MD4 不符时那一整段字节作废重下, 引擎会如实报一个更小的值(见 download.hpp
  // ProgressFn 的口径说明)。此处直接赋值即可 —— 不要为了"进度条不倒退"做 max 夹取, 那会让它与
  // 剩余量/续传状态永久脱节; 速度也不能由它差分(下面 wire_bytes 才是速度的数据源, 差分恒非负)。
  std::uint64_t bytes_done = 0;
  std::uint64_t speed_bps = 0;
  // 测速数据源(见 download.hpp Builder::wire_meter): 引擎每收到一个 ~10240 字节的数据子帧就在这
  // 上面加一次, 速度由它的每秒差分算出。**刻意不用 bytes_done 差分**: 进度的记账单位是一个完整
  // AICH 块(184320 字节), 慢于 ~180KiB/s 的源(真实 eD2k 单源常在 5-50KiB/s)在一个采样窗口里凑不
  // 齐一整块, 差分于是精确地读成 0 —— 这就是"速度频繁显示 0 B 但数据一直在收"的成因。
  // 与 TaskEntry 同寿(不随 pause/resume 重建), 因此永远单调递增, 差分恒非负。
  // 线程: 引擎在网络 io_context(单线程, 见 net/runtime.hpp)上累加, 采样协程也在同一 context 上
  // 读, 故用普通 uint64 即可; 将来若把采样挪到别的线程, 这里要换成 relaxed atomic。
  std::shared_ptr<std::uint64_t> wire_bytes = std::make_shared<std::uint64_t>(0);
  std::uint64_t last_sample_wire = 0;
  std::chrono::steady_clock::time_point last_sample_time{};
  // run() 之前由 GETSOURCES/Kad 的结果直接赋值; run() 开跑后改由 download::StatsFn 持续回写
  // (见 run_task 的 on_stats), 否则这两个数字会冻结在 run() 启动前的那一刻。
  std::size_t known_sources = 0;
  std::size_t active_sources = 0;
  // 真正持有 TCP 连接名额的对端数 / 停在对端上传队列里的源数(口径见 TaskSnapshot 的字段注释)。
  std::size_t connected_peers = 0;
  std::size_t queued_sources = 0;
  // 被反封禁相位闸门挡住的源数(口径见 TaskSnapshot::request_gated_sources)。
  std::size_t request_gated_sources = 0;
  // 最早解禁时刻。存**截止时刻**而不是收到的那个剩余毫秒数: 闸门期间引擎不产生任何事件(没有
  // 连接建立、没有进出排队), 统计上报只在进/出闸门时各来一次, 直接存剩余值会让 UI 上的倒计时
  // 冻在进入闸门那一刻。剩余量随时间单调递减, 而它的**跳变**(有 worker 进/出闸门)恰好都伴随
  // 一次上报, 因此换算成截止时刻后由 snapshot() 现算是完全准确的, 不需要额外的定时器。
  std::chrono::steady_clock::time_point request_gate_deadline{};
  std::shared_ptr<bool> stop;        // 本代运行的停止标志
  std::uint32_t generation = 0;      // resume 递增; 旧代协程回写作废
};

struct Session::Impl : std::enable_shared_from_this<Session::Impl> {
  net::IoRuntime& rt;
  SessionConfig cfg;
  std::uint64_t next_id = 1;
  std::map<std::uint64_t, TaskEntry> tasks;
  std::size_t active = 0;
  bool shutting_down = false;
  std::function<void(const SessionEvent&)> handler;
  std::vector<std::byte> server_met_bytes;
  // 服务器列表(server.met 解析结果); add_server/remove_server/update_server_met 修改后立即落盘。
  ServerList servers;
  // 当前登录会话; nullopt 表示未连接。
  // C2(终审): shared_ptr 而非 optional——活动下载(run_task/supervisor/LowID callback)持该 LoginSession
  // 的 shared 副本, 保活其 ServerConnection 覆盖整个 dl.run; 使 disconnect_server/re-connect_server 的
  // login.reset() 只脱开 Session 自己的引用, 不会在下载仍持有引用时销毁连接(否则 supervisor 下次
  // get_sources / callback_request 解引用已析构对象 = UAF)。
  std::shared_ptr<app::LoginSession> login;
  // run_task 走独立轮换登录时拿到的连接只活在它自己的协程帧里, Impl 够不着 —— 而我们给它挂了
  // 常驻空闲读者(owned_login_idle_read_loop)。少了这张登记表, shutdown() 就没有任何办法叫醒那条
  // 读循环: 它会一直挂在 receive_events 里**持着请求门闸**, 直到 io_context 析构才随帧销毁, 而那时
  // shutdown_services 已经先把 channel 上排队的 async_receive op 释放掉了, 帧销毁触发的
  // ~ServerRequestGate -> try_send() 正好写进已释放的 op(SEH 0xC0000005)。
  // 用 weak 而不是 shared: 登记表不该延长这些连接的寿命(它们归 run_task 管), 只是给 shutdown()
  // 一条"如果还活着就把 socket 关掉"的通路。
  std::vector<std::weak_ptr<app::LoginSession>> owned_logins;
  server::ServerConnection::Subscription server_sub;
  ServerStateEvent server_state;
  // 每次 connect_server/disconnect_server 递增, 令在途的旧 connect_server 初始快照读窗口
  // 协程在挂起恢复后发现代次不匹配而安静退出, 不误用已失效/已被替换的 login/conn
  // (方案 C: 见下方 connect_server 注释, 不再有常驻 receive_loop, 但快照窗口本身跨越
  // 多次 co_await, 仍需此重入防护)。
  std::uint32_t server_generation = 0;
  // connect_server 初始快照窗口内, on_event 回调收到 ServerIdentEvent 时置位, 供窗口循环
  // 判断是否可提前结束(拿到服务器自报的真实身份即可, 无需耗满整个窗口预算)。
  bool snapshot_ident_seen = false;
  // cancel(remove_files=true) 在任务运行中被调用时, 文件此刻仍被 PartFile 打开(Windows 删除会失败);
  // 删除动作先记录到此处, 待协程退出(句柄已释放)后由 on_task_coroutine_exit 执行。键 = 任务 id。
  std::map<std::uint64_t, std::vector<std::filesystem::path>> pending_remove;
  // 按任务 id 统计在途 run_task 协程数, 跨代累计(不放 TaskEntry: cancel() erase 任务后仍需保留计数)。
  // pause→resume 竞态下同一 id 可能有新旧两代协程并存(旧代挂起未醒, 新代已 pump 启动),
  // 用布尔标记无法表达"多个在途"这一状态, 必须用计数; 只有归零(最后一个持句柄的协程退出)才安全删文件。
  std::map<std::uint64_t, int> inflight;
  // 反封禁: 每对端"文件请求"相位记账, **整个 Session 一份**(见
  // include/ed2k/download/file_request_ledger.hpp 顶部注释)。
  // 放在这一层而不是每次下载各持一份, 是因为对端的封禁账是按 IP 算的、且完全不关心我们把它
  // 分给了哪个任务: 账本只活一次 MultiSourceDownload::run() 的话, 暂停/恢复(run_task 重来一
  // 遍)与"两个任务共用同一个源"都会把它清零, 于是同一对端在几百毫秒内连收两次
  // OP_STARTUPLOADREQ —— eMule 按 MIN_REQUESTTIME(590s)计分, 三次就静默 Ban 我方 IP 两小时。
  // 线程契约与 Impl 其余成员一致(仅网络线程访问, 无锁); 用 shared_ptr 是为了让下载协程在
  // Session 已析构而它尚未排空的窗口里仍持有一份有效账本(见 download.hpp
  // Builder::file_request_ledger 注释)。
  std::shared_ptr<download::FileRequestLedger> file_requests =
      std::make_shared<download::FileRequestLedger>();
  // Kad(DHT) 网络实例; cfg.enable_kad=false 时、或 enable_kad=true 但 UDP 端口绑定失败时恒为空。
  // 目前仅由 Impl::kad_run 作为唯一读者维护(路由表/可被网络发现/nodes.dat 持久化); 下载侧的
  // Kad 增源(find_sources)刻意未接入 run_task 的 Builder, 见 run_task 内注释。
  std::unique_ptr<kad::KadNetwork> kad;

  // 分享的文件库(哈希扫描结果); set_shared_dirs 每次调用整体重建, 不做增量。
  share::KnownFileDB db;
  std::vector<std::filesystem::path> shared_dirs;
  // known.met 哈希缓存: 仅首次 set_shared_dirs 调用时从 cfg.data_dir/known.met 加载一次,
  // 之后每次扫描成功后原子写回并同步刷新, 供下一次 rescan 命中 (name,size,date) 三元组
  // 跳过重哈希(见 set_shared_dirs 实现)。
  bool known_met_loaded = false;
  share::KnownFileDB known_met_cache;
  bool sharing_active = false;
  // P1 统一入站分诊: cfg.tcp_port 上只存在**一个** InboundListener 实例, 下载 LowID 回调与
  // 分享入站上传共用它(路由由分诊器按 HELLO client_id / 来源 IP / 上传 sink 完成, 见
  // inbound_listener.hpp)。修复前"分享 listener(optional 成员) + 下载 listener(弱引用)双向
  // 互斥"的结构被整体废除 —— 那个结构下分享开启时下载 listener 永不创建, 源回连被上传循环
  // 接走后双方死等, LowID 回调事实上必然失败(GAP_AUDIT Part 6 第 2 条)。
  //
  // 生命周期: Impl 只持弱引用(统一入口 listener_weak), 真正的 owner 是"当前需要它的人"——
  //   - 每个需要 LowID 回调的 run_task 协程持一个 shared_ptr 副本(与 C2 之
  //     shared_ptr<LoginSession> 同构), 协程退出自动释放;
  //   - 分享开启期间 share_hold 持一份(sink 注册与其同生命周期), 停止分享时释放。
  // 最后一个持有者释放时实例析构、acceptor 关闭, 不需要手动计数(D3 的免"对称递减"性质保留)。
  // ensure_listener() 是唯一的获取/创建入口: lock 命中即复用(bind 端口天然唯一, D3 的
  // TASK 间互斥不变量由"单实例"直接保证), 未命中才 create 并发布弱引用。
  std::weak_ptr<peer::InboundListener> listener_weak;
  std::shared_ptr<peer::InboundListener> share_hold;
  // set_shared_dirs 挂起(逐目录 disk hop)期间, 若又有一次更晚的调用抢先完成, 用代次让本次
  // 恢复后的写回安静作废, 避免两次并发调用互相覆盖 db/shared_dirs(与 server_generation 同构)。
  std::uint32_t share_generation = 0;
  share::ClientCredits credits;
  // F5: "我见过谁"的登记表 —— 每个连上来索取某个分享文件的对端都会被 upsert 进这里, 并
  // attach_source 到该文件, 使我方对 OP_REQUESTSOURCES2 的答复不再恒为空(见
  // upload_session.hpp set_client_list 与 Impl::run_upload 里的接线注释)。
  infra::ClientList clients;
  // P2c A7: 槽位数/队列长度上限现由 cfg.max_upload_slots/cfg.max_upload_queue_length 配置(默认值
  // 与改动前的硬编码 10/不限完全一致); cfg 声明早于本成员, 默认成员初始化器里引用它安全
  // (与下面引用 credits 同一模式)。
  share::UploadQueue upload_queue{cfg.max_upload_slots, &credits, nullptr, cfg.max_upload_queue_length};
  // U3: 全局上行限速器, **所有上传会话共享同一实例**(否则 N 个槽各限 N 倍速, 等于没限)。
  // 线程/执行器约束(见 upload_throttler.hpp/.cpp): 内部 next_available_ 是裸成员且 acquire()
  // 在 co_await 前后读改它, 只有"全部使用者都在同一个 io_context 单线程上"才无竞争 —— 本引擎
  // 的 run_upload 全部 co_spawn 在 rt.context() 上, 满足该前提。cfg.upload_limit_bps == 0 时
  // acquire() 立即返回(见其首行 early-return), 因此这里无条件构造并注入是安全的, 默认行为与
  // 接线之前逐字节等价。声明在 cfg 之后: 默认成员初始化器按声明序执行, 此刻 rt/cfg 已由构造
  // 函数初始化列表就绪(与上面 upload_queue 引用 cfg/credits 同一模式)。
  share::UploadBandwidthThrottler upload_throttler{rt.executor(), cfg.upload_limit_bps};
  std::size_t active_uploads = 0;
  // S3: 在途的"应答服务器回调请求"拨号数。服务器推来的 OP_CALLBACKREQUESTED 是**外部输入**——
  // 一台恶意/被攻陷的服务器可以连续推任意 ip:port 让我们替它去拨号(把我们当反射器)。eMule 同样
  // 无条件回连, 但我们至少给一个并发上限: 超过就丢弃该条(下一次对端还会重试)。
  static constexpr std::size_t kMaxCallbackDials = 8;
  std::size_t callback_dials_inflight = 0;
  // 在途拨号名额的 RAII 归还(拨号协程有多个 co_await 提前返回点; 漏减一次名额就永久少一个)。
  struct CallbackDialSlot {
    std::weak_ptr<Impl> weak;
    ~CallbackDialSlot(){
      if(auto s = weak.lock()){
        if(s->callback_dials_inflight > 0) --s->callback_dials_inflight;
      }
    }
  };
  // 上传速率采样(与下载采样同一协程内做差分)
  std::uint64_t upload_speed_bps = 0;
  std::uint64_t upload_last_sample_bytes = 0;
  std::chrono::steady_clock::time_point upload_last_sample_time{};
  // P2c A8: 入站 UDP reask 应答 socket; sharing_active=true 时非空(与 share_hold 同生命周期,
  // 绑定同一端口号——UDP/TCP 端口号是独立命名空间, 不冲突; udp_reask_loop 是其唯一读者)。
  std::optional<net::UdpSocket> share_udp_;
  // 诊断事件落点(见 ed2k/util/diag.hpp)。由 cfg.diag / cfg.diag_level 一次性构造, 之后按值分发给
  // 每个下载的 MultiSourceDownload::Builder(拷贝 = 一次引用计数)。cfg.diag 为空时恒关闭。
  DiagSink diag;

  // 多服务器搜索的代次。每次 search() 自增; 后台扇出协程在 emit 之前比对, 不符即静默丢弃本批 ——
  // 上一次搜索的迟到结果绝不能混进新一次搜索的列表里。也用于 shutdown: shutting_down 时同样丢弃。
  std::uint32_t search_generation = 0;

  // F1 节流: 全局 UDP 取源(GLOBGETSOURCES2)的"上次发问时刻"记账表, 键 = (文件 hash, 服务器 UDP
  // 端点)。run_task 的等待循环据此兑现 download::kUdpGlobalSourceReaskInterval(1300s)的节律。
  //
  // 【为什么必须有】等待循环的节拍是 cfg.source_reask_interval(默认 180s), 而循环体里那条 UDP
  // 取源腿此前**每轮把整张服务器表全量重发**一遍且毫无记账: 一个源枯竭/全 LowID 的任务会永远
  // 留在循环里, 于是每台已知服务器每 180 秒收一个包(20 次/小时/台), 是
  // download::kUdpGlobalSourceReaskInterval(1300s)所要求节律的 7 倍;
  // N 个这样卡住的任务各自计时就是 N 倍。eserver/lugdunum 的 UDP flood 保护会开始丢包并临时
  // 拉黑我方 IP —— 连正常下载任务那条已经合规的 1300s 腿(download.cpp 的 udp_last_poll)也一起
  // 哑掉, 表现与我们正要治的"源太少"一模一样。
  //
  // 【为什么放在 Impl 上而不是协程帧里】放协程帧 = per-task 记账, 同一 Session 里 N 个任务对同一
  // 台服务器仍然各记各的。放这里, 表由所有任务共用: 同一文件被 pause/resume(新一代协程)或被
  // 多个任务重复添加时, 冷却期继续生效而不会随协程帧一起清零。线程/生命周期安全: Session 的
  // 所有协程都跑在同一个 net::IoRuntime 的单 io_context 上(与既有 tasks/inflight/servers 等
  // 普通成员同一契约, 无锁), 且 run_task 每次 co_await 之后都重新 weak.lock() 才访问 self,
  // Impl 析构后不会再有人碰这张表。
  //
  // 【为什么键里带 hash 而不是只按服务器】eD2k 的源索引是**每文件**的: 对服务器 S 问过文件 A,
  // 完全不代表文件 B 在 S 上的源也被问到了。只按服务器记账会让"先到的那个任务"永久霸占每台
  // 服务器的冷却窗口(它的循环总是先到期), 其它文件在该服务器上永远问不出去 —— 那是把限流做成
  // 了饿死。成熟客户端的记账粒度同样是(每下载 × 每服务器): "上次向服务器 S 问过文件 F 的时刻"
  // 挂在每个下载任务自己的服务器状态上, 而不是全局按服务器只记一份。
  struct UdpSourcePollRecord {
    FileHash hash;
    std::pair<IPv4, std::uint16_t> server;                 // 已换算的 UDP 端点
    std::chrono::steady_clock::time_point at{};
  };
  std::vector<UdpSourcePollRecord> udp_source_polls;

  // 丢弃已经过了冷却期的记录: 它们与"表里没有"在语义上完全等价(都判定为立即到期), 因此删掉
  // 不改变任何行为, 只是让这张表的规模自然收敛到"最近 1300s 内真的问过的 (文件×服务器) 条数"
  // ——任务被 cancel/completed 之后它的条目也就这样自然消失, 不需要额外的对称清理。
  void prune_udp_source_polls(std::chrono::steady_clock::time_point now){
    udp_source_polls.erase(
      std::remove_if(udp_source_polls.begin(), udp_source_polls.end(),
                     [&](const UdpSourcePollRecord& r){
                       return now - r.at >= download::kUdpGlobalSourceReaskInterval;
                     }),
      udp_source_polls.end());
  }

  // 无条件记账(不过滤): 用于任务刚创建时那一次性的首轮询问 —— 用户刚点下载就该立刻问一轮,
  // 不能被冷却期挡掉; 但问完必须落账, 否则等待循环在一个 source_reask_interval 之后又会把
  // 整张表轰一遍(那正是本次要修的行为)。
  void mark_udp_source_polls(const FileHash& hash,
                             const std::vector<download::UdpSourceServer>& targets){
    const auto now = std::chrono::steady_clock::now();
    for(const auto& srv : targets){
      // 记账键 = (ip, port): udp_flags 只是能力描述, 不参与身份。
      const auto key = std::pair<IPv4, std::uint16_t>{srv.ip, srv.port};
      auto it = std::find_if(udp_source_polls.begin(), udp_source_polls.end(),
                             [&](const UdpSourcePollRecord& r){
                               return r.hash == hash && r.server == key;
                             });
      if(it != udp_source_polls.end()) it->at = now;
      else udp_source_polls.push_back(UdpSourcePollRecord{hash, key, now});
    }
    prune_udp_source_polls(now);
  }

  // 从 targets 里筛出"该文件在该服务器上已过冷却期"的那些, 并就地把它们标记为刚问过: 取用即记账,
  // "判断到期"与"记下已发"必须是同一步, 否则调用方漏记一次就等于绕过了整个冷却。
  // 表里没有的条目 = 从未问过 = 立即到期(与 download.cpp 的 udp_last_poll 同口径)。
  std::vector<download::UdpSourceServer>
  take_due_udp_source_targets(const FileHash& hash,
                              const std::vector<download::UdpSourceServer>& targets){
    const auto now = std::chrono::steady_clock::now();
    std::vector<download::UdpSourceServer> due;
    due.reserve(targets.size());
    for(const auto& srv : targets){
      const auto key = std::pair<IPv4, std::uint16_t>{srv.ip, srv.port};
      auto it = std::find_if(udp_source_polls.begin(), udp_source_polls.end(),
                             [&](const UdpSourcePollRecord& r){
                               return r.hash == hash && r.server == key;
                             });
      if(it != udp_source_polls.end()){
        if(now - it->at < download::kUdpGlobalSourceReaskInterval) continue;   // 仍在冷却期
        it->at = now;
      } else {
        udp_source_polls.push_back(UdpSourcePollRecord{hash, key, now});
      }
      due.push_back(srv);
    }
    prune_udp_source_polls(now);
    return due;
  }

  // W1-1: 向**登录服务器**发 TCP GETSOURCES 的节律记账, 键 = (文件 hash, 服务器端点)。
  //
  // 【为什么必须有】run_task 的"等待可用源"循环每轮(cfg.source_reask_interval, 生产 180s)无条件
  // 重发一次 GETSOURCES。源枯竭的任务会在这个循环里停留数小时, 于是同一台服务器每小时收到 20 次
  // 同一文件的查询 —— 是 eMule/aMule 社区节律(800s, 见 download::kServerTcpSourceReaskInterval)的
  // 4.4 倍, N 个卡住的任务再乘 N。eserver/lugdunum 的按文件查询防洪泛一旦把我们降权/临时拉黑,
  // 受损的不只是这条腿: 同一 IP 的 UDP 全局取源与登录会话会一起哑掉。
  // 记账口径与 download.cpp 的 supervisor 腿(tcp_next_ask / tcp_last_answer)逐字同构: 800s 节律
  // (发出即推进下次到期)+ 300s 新鲜度抑制(刚拿到过源就说明服务器侧索引就是这些, 再问只会拿回
  // 同一批被去重挡掉的条目)。常量共用 download.hpp 那一份, 不另造数字。
  //
  // 【为什么放在 Impl 上】与 udp_source_polls 同一理由: 放协程帧就是 per-(任务, 代次)记账, 用户
  // pause/resume 一次(新一代协程)冷却期即清零, 对同一台服务器立刻再问一遍 —— 正是要治的形状。
  // 键里带 hash 的理由同上: eD2k 的源索引是每文件的, 只按服务器记账会让先到的那个任务永久霸占
  // 每台服务器的冷却窗口, 把限流做成饿死。
  struct TcpSourceAskRecord {
    FileHash hash;
    std::pair<IPv4, std::uint16_t> server;
    std::chrono::steady_clock::time_point next_ask{};                  // 下次允许发问的时刻
    std::optional<std::chrono::steady_clock::time_point> last_answer;  // 上次服务器真的回了源
  };
  std::vector<TcpSourceAskRecord> tcp_source_asks;

  // 丢弃"与表里没有这条完全等价"的记录(已过节律窗口且新鲜度也已过期), 与 prune_udp_source_polls
  // 同一手法: 不改变任何判定, 只让表规模随任务收敛, 不需要对称的删除逻辑。
  void prune_tcp_source_asks(std::chrono::steady_clock::time_point now){
    tcp_source_asks.erase(
      std::remove_if(tcp_source_asks.begin(), tcp_source_asks.end(),
                     [&](const TcpSourceAskRecord& r){
                       const bool due = now >= r.next_ask;
                       const bool stale_answer =
                           !r.last_answer || (now - *r.last_answer) >= download::kServerTcpSourceFreshness;
                       return due && stale_answer;
                     }),
      tcp_source_asks.end());
  }

  TcpSourceAskRecord& tcp_source_ask_record(const FileHash& hash,
                                            const std::pair<IPv4, std::uint16_t>& server){
    auto it = std::find_if(tcp_source_asks.begin(), tcp_source_asks.end(),
                           [&](const TcpSourceAskRecord& r){
                             return r.hash == hash && r.server == server;
                           });
    if(it != tcp_source_asks.end()) return *it;
    tcp_source_asks.push_back(TcpSourceAskRecord{hash, server, {}, std::nullopt});
    return tcp_source_asks.back();
  }

  // 无条件落账(不过滤): 用于任务刚创建时那一次性的首轮 GETSOURCES —— 用户刚点下载就该立刻问,
  // 不能被冷却期挡掉; 但问完必须记, 否则等待循环会在一个 source_reask_interval 之后立刻再问。
  void mark_tcp_source_ask(const FileHash& hash, const std::pair<IPv4, std::uint16_t>& server,
                           bool answered){
    const auto now = std::chrono::steady_clock::now();
    auto& rec = tcp_source_ask_record(hash, server);
    rec.next_ask = now + download::kServerTcpSourceReaskInterval;
    if(answered) rec.last_answer = now;
    prune_tcp_source_asks(now);
  }

  // 只刷新新鲜度(不动节律): take_due_tcp_source_ask 已在发问那一刻推进过 next_ask。
  void mark_tcp_source_answer(const FileHash& hash, const std::pair<IPv4, std::uint16_t>& server){
    const auto now = std::chrono::steady_clock::now();
    tcp_source_ask_record(hash, server).last_answer = now;
  }

  // 到期判定 + 取用即记账(与对照实现"发出即推进 next = now + 800"同款)。表里没有 = 从未问过 =
  // 立即到期。返回 false 的两种情形: 还没到 800s 节律, 或距上次真拿到源不足 300s。
  bool take_due_tcp_source_ask(const FileHash& hash, const std::pair<IPv4, std::uint16_t>& server){
    const auto now = std::chrono::steady_clock::now();
    auto& rec = tcp_source_ask_record(hash, server);
    const bool due = now >= rec.next_ask;
    const bool fresh = rec.last_answer &&
                       (now - *rec.last_answer) < download::kServerTcpSourceFreshness;
    if(!due || fresh){ prune_tcp_source_asks(now); return false; }
    rec.next_ask = now + download::kServerTcpSourceReaskInterval;
    prune_tcp_source_asks(now);
    return true;
  }

  // W1-2: Kad 取源查询的节律记账, 键 = 文件 hash(Kad 的源查询是按文件做迭代式全网查找, 与具体
  // 服务器无关)。等待循环此前每轮(180s)就把 find_sources 完整重跑一次, 而 supervisor 侧早已按
  // download::kKadSourceReaskInterval(1h) * min(已查次数, kKadSourceReaskMaxSteps=7) 递增退避。
  // 迭代式查找一轮要向 k 个节点发多轮 KADEMLIA2_REQ/SEARCH_SOURCE, 是全网可见的放大流量; 每 3
  // 分钟重跑一次相当于对照实现首轮频率的 20 倍, 且永不退避。放 Impl 而非协程帧的理由同上(要跨
  // pause/resume 与代次存活)。
  struct KadSourceQueryRecord {
    FileHash hash;
    std::chrono::steady_clock::time_point next_query{};
    std::size_t queries = 0;   // 已发起过几次, 用于递增退避的步长
  };
  std::vector<KadSourceQueryRecord> kad_source_queries;

  // 到期判定 + 取用即记账。**只有真的要发起查询时才调用**: 当轮路由表快照为空(冷启动)时一次
  // 查询都没发生, 若也推进就等于把这条腿一睡一小时地睡没了(与 download.cpp 里同一处的取舍一致)。
  //
  // escalate: 递增退避是否生效。supervisor 那边恒为 true —— 它的前提是"任务已经在下载、手上已经
  // 有源", 问 Kad 只是锦上添花, 越问越疏是对的。**等待循环的前提正相反**: 它的不变式是"一个可
  // 直连的源都没有"(见 no_usable_source 那个 while), 此时 Kad 往往是唯一还有指望的腿(实测同一
  // 文件服务器只给 6 个而 Kad 有 144 个)。冷启动时路由表刚变非空的头几轮多半空手而归, 若照搬
  // 递增退避, 恰好把这条唯一的腿推进到 1h→7h 档, 任务就此干等 —— 所以零源时只用平坦间隔。
  bool take_due_kad_source_query(const FileHash& hash, bool escalate){
    const auto now = std::chrono::steady_clock::now();
    auto it = std::find_if(kad_source_queries.begin(), kad_source_queries.end(),
                           [&](const KadSourceQueryRecord& r){ return r.hash == hash; });
    if(it == kad_source_queries.end()){
      kad_source_queries.push_back(KadSourceQueryRecord{hash, {}, 0});
      it = std::prev(kad_source_queries.end());
    }
    if(now < it->next_query) return false;
    ++it->queries;
    const auto steps = escalate
        ? std::min(it->queries, download::kKadSourceReaskMaxSteps)
        : std::size_t{1};
    it->next_query = now + download::kKadSourceReaskInterval *
        static_cast<std::chrono::milliseconds::rep>(steps);
    // 已经睡到最长一档的条目留在表里也无妨(每文件一条, 数量 = 并发任务数量级); 与
    // udp_source_polls 不同, 这里没有"过期即等价于不存在"的时刻可以安全裁剪 —— 删掉就等于
    // 把退避步数清零, 恰好是要治的行为。任务 cancel 后的残留条目由 sampler 的周期裁剪清理。
    return true;
  }

  // W1-1/W1-2: 两张取源节律表按"该 hash 还有没有对应任务"裁剪。它们都缺少 udp_source_polls
  // 那种"过期即等价于表里没有"的自然收敛时刻(Kad 那张尤其如此: 删早了等于把递增退避的步数
  // 清零), 不清理的话长跑会话里会随历史任务数单调增长。挂在采样那条既有定时循环上, 与
  // upload_queue.purge 同一处; paused 的任务仍在 tasks 里, 因此冷却期照常跨暂停/恢复存活。
  void prune_source_ask_tables(){
    const auto alive = [&](const FileHash& h){
      return std::any_of(tasks.begin(), tasks.end(),
                         [&](const auto& kv){ return kv.second.link.hash == h; });
    };
    std::erase_if(tcp_source_asks, [&](const TcpSourceAskRecord& r){ return !alive(r.hash); });
    std::erase_if(kad_source_queries, [&](const KadSourceQueryRecord& r){ return !alive(r.hash); });
  }

  Impl(net::IoRuntime& rt_arg, SessionConfig cfg_arg)
    : rt(rt_arg), cfg(std::move(cfg_arg)) {
    diag = DiagSink(cfg.diag, cfg.diag_level);
    server_met_bytes = read_file_bytes(cfg.data_dir / "server.met");
    // 解析失败(文件不存在/损坏)保持 servers 为空表; login_with_rotation 内部走内建 fallback。
    if(auto parsed = parse_server_met(server_met_bytes)) servers = std::move(*parsed);
    if(cfg.enable_kad){
      const auto user_hash = effective_user_hash();
      kad::KadNetworkOptions opts;
      opts.id = kad::KadID::from_user_hash(user_hash, 1);
      opts.ip = IPv4::from_dotted("0.0.0.0").value();   // 本地公网 IP 未知, 占位(与 CLI 一致)
      opts.udp_port = cfg.kad_udp_port;
      opts.tcp_port = cfg.tcp_port;
      opts.version = kad::kad2_version;
      opts.user_hash = kad::KadID::from_bytes(user_hash.bytes());
      // K5 第二块: 注入上次落盘的 UDP key(读不到给 0 = KadNetwork 随机生成一把新的),
      // 构造成功后若与读到的值不同(= 本次是新生成的)再落盘。理由见 kKadKeyFileName 注释。
      const auto saved_kad_key = read_kad_udp_key(cfg.data_dir);
      opts.kad_udp_key = saved_kad_key;
      // KadNetwork 构造函数同步 bind UDP 端口; 端口被占用(如本机已跑真实 eMule/aMule, 或同一
      // data_dir 下多个 enable_kad=true 的 Session 实例复用了同一固定端口)会抛异常。Kad 是
      // 可选子系统, 不应该因为端口冲突拖垮整个 Session 构造——bind 失败时降级为 kad=nullptr
      // (kad_status().running 自然为 false), 仅记一条 warn, Session 其余功能不受影响。
      try {
        kad = std::make_unique<kad::KadNetwork>(rt.executor(), opts);
        if(kad->kad_udp_key() != saved_kad_key)
          write_kad_udp_key(cfg.data_dir, cfg.tcp_port, kad->kad_udp_key());
      } catch(const std::exception& e){
        spdlog::warn("Session: Kad UDP port {} bind failed, Kad disabled: {}", cfg.kad_udp_port, e.what());
        kad.reset();
      }
    }
  }

  // cfg.user_hash 未设置时的默认值(与既有 login_params() 保持一致的占位 user_hash)。
  UserHash effective_user_hash() const {
    return cfg.user_hash.value_or(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  }

  // 把 servers 落盘到 cfg.data_dir/server.met: 写临时文件后 rename 原子替换。
  // 无论落盘是否成功, server_met_bytes 都同步更新, 保证运行期(login_with_rotation 的轮换目标)
  // 立即反映最新列表, 不依赖磁盘 IO 结果。
  void persist_server_met(){
    auto bytes = write_server_met(servers);
    server_met_bytes = bytes;
    std::error_code ec;
    std::filesystem::create_directories(cfg.data_dir, ec);
    // M1: 临时文件名带 tcp_port + 进程内自增序号, 避免同目录多 Session 实例(或同实例并发调用)
    // 固定文件名 "server.met.tmp" 互相覆盖导致的写坏/丢数据。
    const auto seq = g_persist_seq.fetch_add(1, std::memory_order_relaxed);
    auto tmp_path = cfg.data_dir /
      ("server.met." + std::to_string(cfg.tcp_port) + "." + std::to_string(seq) + ".tmp");
    auto final_path = cfg.data_dir / "server.met";
    std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
    if(!f){
      // M2: 落盘失败不再静默; 内存态(server_met_bytes/servers)已更新, 仅本次持久化放弃。
      spdlog::warn("Session::persist_server_met: failed to open temp file {}", tmp_path.string());
      return;
    }
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    f.close();
    std::filesystem::rename(tmp_path, final_path, ec);   // 原子替换
    if(ec){
      spdlog::warn("Session::persist_server_met: rename {} -> {} failed: {}",
                   tmp_path.string(), final_path.string(), ec.message());
    }
  }

  // 把当前 Kad 路由表联系人落盘到 cfg.data_dir/nodes.dat: 写临时文件后 rename 原子替换,
  // 与 persist_server_met 同构(临时文件名带 tcp_port + 进程内自增序号防并发覆盖)。仅在
  // shutdown() 里调用一次(kad->close() 之后), 不在运行期频繁落盘。
  void persist_nodes_dat(){
    if(!kad) return;
    auto bytes = kad::write_nodes_dat(kad->routing_table().all_contacts());
    std::error_code ec;
    std::filesystem::create_directories(cfg.data_dir, ec);
    const auto seq = g_persist_seq.fetch_add(1, std::memory_order_relaxed);
    auto tmp_path = cfg.data_dir /
      ("nodes.dat." + std::to_string(cfg.tcp_port) + "." + std::to_string(seq) + ".tmp");
    auto final_path = cfg.data_dir / "nodes.dat";
    std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
    if(!f){
      spdlog::warn("Session::persist_nodes_dat: failed to open temp file {}", tmp_path.string());
      return;
    }
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    f.close();
    std::filesystem::rename(tmp_path, final_path, ec);
    if(ec){
      spdlog::warn("Session::persist_nodes_dat: rename {} -> {} failed: {}",
                   tmp_path.string(), final_path.string(), ec.message());
    }
  }

  // 把 db(本轮扫描结果) 落盘到 cfg.data_dir/known.met, 作为下一次 set_shared_dirs 的哈希缓存,
  // 与 persist_server_met/persist_nodes_dat 同构(临时文件名带 tcp_port + 进程内自增序号,
  // 写临时文件后 rename 原子替换)。无论落盘是否成功都同步更新内存态 known_met_cache(与
  // persist_server_met 一致), 保证下一轮 rescan 立即用上最新哈希缓存, 不依赖磁盘 IO 结果——
  // 否则持久化持续失败(只读/磁盘满)时内存缓存永远不推进, 每次重扫都退化为全量重新哈希。
  // 特例: 取消全部分享(db.files() 为空)且旧缓存非空时, 视为"临时清空", 保留旧缓存(内存与
  // 磁盘 known.met 均不变), 供将来重新分享时复用哈希, 避免整批哈希白白丢弃、下次重新分享
  // 时又要全量重算。
  void persist_known_met(){
    const bool preserve_old_cache = db.files().empty() && !known_met_cache.files().empty();
    if(preserve_old_cache){
      return;   // 保留旧缓存: 内存态与磁盘 known.met 文件均不动
    }
    known_met_cache = db;   // 无论落盘是否成功都同步更新内存态, 语义同 persist_server_met
    auto bytes = share::write_known_files(db.files());
    std::error_code ec;
    std::filesystem::create_directories(cfg.data_dir, ec);
    const auto seq = g_persist_seq.fetch_add(1, std::memory_order_relaxed);
    auto tmp_path = cfg.data_dir /
      ("known.met." + std::to_string(cfg.tcp_port) + "." + std::to_string(seq) + ".tmp");
    auto final_path = cfg.data_dir / "known.met";
    std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
    if(!f){
      spdlog::warn("Session::persist_known_met: failed to open temp file {}", tmp_path.string());
      return;
    }
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    f.close();
    std::filesystem::rename(tmp_path, final_path, ec);
    if(ec){
      spdlog::warn("Session::persist_known_met: rename {} -> {} failed: {}",
                   tmp_path.string(), final_path.string(), ec.message());
    }
  }

  // P1(.part 参与分享): 向服务器通告的分享清单 = 扫描到的完整文件 + 正在下载且已有已校验 part
  // 的部分文件。二者在 KnownFileDB 里刻意分两张表(见 known_file.hpp 的注释), 只有 OFFERFILES
  // 这一路需要把它们并起来 —— known.met 落盘那一路仍然只写完整文件(部分文件的身份存在
  // .part.met 里, 由下载侧维护, 记进 known.met 只会在下次启动时冒出一条指向残缺文件的"完整"
  // 分享条目)。
  // 【为什么部分文件也要发】eD2k 的源索引就在服务器上: 不发 OFFERFILES, 别人搜到这个 hash 时
  // 拿不到我们这个端点, 我们能供的那些 part 对全网等于不存在。eMule 同样把 CPartFile 一并
  // 通告(CSharedFileList 里 partfile 与完整文件并列), 只是每条目的 client_id/port 用
  // 0xFCFCFCFC/0xFCFC 这组"部分文件"哨兵而不是完整文件的 0xFBFBFBFB/0xFBFB —— 我们这边
  // ServerConnection::publish_files 统一填的是登录得到的真实 client_id/port(LowID 时填 0),
  // 那是比哨兵信息量更大的一种通告, 两条哨兵的区分能力对服务器索引没有影响。
  std::vector<share::KnownFile> publishable_files() const {
    std::vector<share::KnownFile> out;
    out.reserve(db.files().size() + db.partial_files().size());
    out.insert(out.end(), db.files().begin(), db.files().end());
    out.insert(out.end(), db.partial_files().begin(), db.partial_files().end());
    return out;
  }
  bool has_publishable_files() const {
    return !db.files().empty() || !db.partial_files().empty();
  }

  // S3 实时性的最后一环: 登录后空闲期的常驻读协程。
  // 【为什么必须有】方案 C 之后, 登录快照窗口(<= 2s)一结束就**没有任何协程在读服务器 socket**。
  // 而 OP_CALLBACKREQUESTED 是服务器随时主动推来的帧(别人要下我们分享的文件、或我们在别人队列里
  // 排到了要去领上传槽, 都由服务器在那一刻转达) —— 没人读它就一直躺在内核缓冲区里, 直到下一次
  // 前台请求(search/get_sources)偶然把它顺带泵出来为止。我方 LowID 时, 这等于"整条上传/领槽通路
  // 的延迟由用户下一次点搜索的时刻决定"。run_callback_dial 接得再好, 事件读不出来都是空的。
  // 【为什么以前不能做】上一版 Connection::recv 的超时会**丢掉**已经读进局部缓冲的字节, 用短超时
  // 反复读一条随时可能被 TCP 分段的连接必然把流读错位。net-core 已把 recv 改成可续读(断点存在
  // Connection::Impl::partial, 见 src/net/connection.cpp recv 上方的长注释), 这个前提现在才成立。
  // 【与前台请求的关系】receive_events 内部走的是同一把 acquire_request_gate(容量 1 的二元信号量,
  // 见 src/server/connection.cpp:72), 因此本协程与 search/get_sources/publish_files 天然互斥, 单读者
  // 铁律不变; 代价只是前台请求最多多等一个 kServerIdleReadSlice —— 那正是该常量取小的唯一理由。
  // 对照 eMule/aMule: CServerSocket 是常驻的 OnReceive 事件源, 服务器推送本来就随到随处理。
  static asio::awaitable<void> server_idle_read_loop(std::weak_ptr<Impl> weak, std::uint32_t gen){
    for(;;){
      auto self = weak.lock();
      if(!self || self->shutting_down) co_return;
      // 代次不符 = disconnect_server / 又一次 connect_server 已经接管, 本代退场(与快照窗口同判据)。
      if(self->server_generation != gen || !self->login) co_return;
      // 挂起前先持一份 LoginSession 的 shared 副本: disconnect_server_internal() 会在我们正挂在
      // receive_events 里的时候 login.reset(), 只靠 self(Impl 的 shared_ptr)保活不到里面那个 conn
      // (与 run_task 里 shared_login 的 C2 注释同款)。它先 close(), 挂起的 recv 因此立刻以错误
      // 返回, 下面那行判定为非超时错误即退出。
      auto session = self->login;
      auto r = co_await session->conn.receive_events(kServerIdleReadSlice);
      // 超时 = 本轮没有推送, 正常, 继续下一轮。其它错误(连接已断/协议错)说明这条流不能再读了 ——
      // 必须退出, 否则就是对着一个死 socket 每 0ms 一轮的空转。
      // 刻意**不**在这里 emit disconnected: 方案 C 明确不做主动掉线检测(见 connect_server 里的
      // "已知降级"注释), 本协程只是把推送读出来, 不改变连接状态语义。
      if(!r && r.error() != make_error_code(errc::timed_out)) co_return;
      // 第二道判据, 不单靠错误码: socket 已经关掉时, 挂起的读被 close() 取消, asio 报的同样是
      // operation_aborted —— 与 cancel_after 的真超时无法从错误码上区分(net/connection.cpp 已用
      // is_open() 在底层分开了, 这里再兜一层)。少了它, 一旦哪天底层的映射又变回去, 这个循环就会
      // 在死 socket 上以零耗时反复重试, 把 io_context 钉死。
      if(!session->conn.is_open()) co_return;
    }
  }

  // 多服务器搜索的后台腿: 对 server.met 里**除已登录那台之外**的服务器各开一条临时连接, 登录后
  // 搜同一个表达式, 每答完一台就把该台的新增条目(按 hash 与此前全部批次去重)经 SearchResultsEvent
  // 发给宿主。全部收尾后再发一个 final 批。
  //
  // 【为什么要有】eD2k 每台服务器的文件名索引互相独立。实测(8 台 server.met, 关键词 ubuntu):
  // 已登录那台 52 条, 去重并集 724 条 —— 改动前只能拿到 7%。逐台数字与复现命令见
  // session.hpp 的 SearchResultsEvent 注释。对照 eMule: CSearchDlg 的"全局搜索"同样是把同一个
  // 查询发给服务器列表里每一台, 结果按到达顺序陆续并进同一张列表, 而不是等齐了一次性出。
  //
  // 【为什么每台都新开连接而不复用】ServerConnection 是单读者模型, self->login 那条被前台请求与
  // 常驻空闲读者共用同一把门闸; 把 7 台的搜索也塞进去只会串行化并抢占门闸。各自独立连接与
  // poll_udp_global_sources 的临时 UdpServerConnection 同一思路, 天然满足单读者约束, 单台失败
  // (登录被拒/超时/协议错)只丢弃该台, 不影响其余。
  //
  // 【生命周期】每个子协程只持 weak_ptr, 在每次 co_await 之后重新 lock 并比对 search_generation:
  // 新一次 search() 会自增代次, 迟到的旧批次因此被静默丢弃, 绝不会混进新列表。Session 已销毁
  // (lock 失败)时直接退场。子协程不持有 self 的强引用跨越挂起, 所以它们不会拖住 Session 的析构;
  // 最坏情况是成为孤儿再跑一个 per_server_timeout 后自行结束, 结果无人接收即丢弃。
  // expr 用 shared_ptr 传: SearchExpr 内含 unique_ptr(And/Or/AndNot 的 Box), 只可移动不可拷贝,
  // 而这里要把同一个表达式分发给 N 个子协程。共享只读副本, 谁都不改它。
  static asio::awaitable<void>
  search_other_servers(std::weak_ptr<Impl> weak, std::uint32_t gen,
                       std::shared_ptr<const server::SearchExpr> expr,
                       std::vector<app::ServerTarget> targets,
                       std::shared_ptr<std::vector<FileHash>> seen){
    auto self = weak.lock();
    if(!self || self->shutting_down || self->search_generation != gen) co_return;
    const auto ex = self->rt.executor();
    const auto params = self->login_params();
    const auto timeout = self->cfg.per_server_timeout;
    const DiagSink diag = self->diag;
    auto done = std::make_shared<std::size_t>(0);
    // 逐台归因用 debug; 整轮汇总用 info(与 run_task 那条 "UDP GLOBGETSOURCES2 asked N server(s)
    // -> M returned, K new" 同款)。少了汇总这一条, 宿主日志里根本看不出这条腿有没有起作用 ——
    // 而"搜出来的条数对不对"正是用户唯一会报的现象。
    auto answered = std::make_shared<std::size_t>(0);
    auto new_items = std::make_shared<std::size_t>(0);
    const std::size_t total = targets.size();
    const auto round_t0 = std::chrono::steady_clock::now();
    self.reset();   // 别跨 co_await 持强引用(见上方生命周期注释)

    for(const auto& t : targets){
      asio::co_spawn(ex,
        [weak, gen, ex, t, expr, params, timeout, diag, seen, done,
         answered, new_items]() -> asio::awaitable<void>{
          // 完成计数由 RAII 记: ServerConnection 构造/连接路径抛出时也必须计数, 否则下面那个
          // "等全部收尾" 的循环永远等不齐, final 事件不发, 宿主的"搜索中"状态复位不了。
          struct Token {
            std::shared_ptr<std::size_t> done;
            ~Token(){ ++(*done); }
          } token{done};
          const auto t0 = std::chrono::steady_clock::now();
          try {
            server::ServerConnection conn(ex);
            auto lr = co_await conn.connect_and_login(t.ip, t.port, params, timeout);
            if(!lr){
              conn.close();
              diag.debug(diag_cat::server, [&]{
                return fmt::format("search {} -> login failed: {} ({}ms)",
                                   diag_fmt::ipport(t.ip, t.port), diag_fmt::ec(lr.error()),
                                   diag_fmt::ms_since(t0));
              });
              co_return;
            }
            auto sr = co_await conn.search(*expr, timeout);
            conn.close();
            if(!sr){
              diag.debug(diag_cat::server, [&]{
                return fmt::format("search {} -> failed: {} ({}ms)",
                                   diag_fmt::ipport(t.ip, t.port), diag_fmt::ec(sr.error()),
                                   diag_fmt::ms_since(t0));
              });
              co_return;
            }
            // 去重与 emit 都在网络线程上、且不跨 co_await, 因此对 seen 的读改无竞争。
            auto s = weak.lock();
            if(!s || s->shutting_down || s->search_generation != gen) co_return;
            SearchResultsEvent ev;
            ev.ip = t.ip; ev.port = t.port;
            for(const auto& item : *sr){
              if(std::find(seen->begin(), seen->end(), item.hash) != seen->end()) continue;
              seen->push_back(item.hash);
              ev.items.push_back(item);
            }
            ++(*answered);
            *new_items += ev.items.size();
            diag.debug(diag_cat::server, [&]{
              return fmt::format("search {} -> {} item(s), {} new ({}ms)",
                                 diag_fmt::ipport(t.ip, t.port), sr->size(), ev.items.size(),
                                 diag_fmt::ms_since(t0));
            });
            if(!ev.items.empty()) s->emit(ev);
          } catch(...) {
            // 单台的连接/协议异常不致命, 与超时同待遇: 丢弃该台, 其余照常。
            diag.debug(diag_cat::server, [&]{
              return fmt::format("search {} -> threw after {}ms",
                                 diag_fmt::ipport(t.ip, t.port), diag_fmt::ms_since(t0));
            });
          }
          co_return;
        }, asio::detached);
    }

    // 等全部子协程收尾后发 final。切片轮询而非 channel 收令牌: 与 poll_udp_global_sources 同一
    // 模型, 单线程执行器上对该计数器无竞争, 且能在每一拍重新检查代次/关停而不依赖取消语义。
    asio::steady_timer timer(ex);
    while(*done < total){
      timer.expires_after(kServerIdleReadSlice);
      co_await timer.async_wait(asio::use_awaitable);
      auto s = weak.lock();
      // 会话已销毁/关停/被新一次搜索接管: 本轮不再发 final(新一次搜索自己会发它的)。
      if(!s || s->shutting_down || s->search_generation != gen) co_return;
    }
    auto s = weak.lock();
    if(!s || s->shutting_down || s->search_generation != gen) co_return;
    s->diag.info(diag_cat::server, [&]{
      return fmt::format("multi-server search: asked {} server(s) -> {} answered, {} new item(s) in {}ms",
                         total, *answered, *new_items, diag_fmt::ms_since(round_t0));
    });
    SearchResultsEvent fin; fin.final = true;
    s->emit(fin);
    co_return;
  }

  // 上面那个常驻读者只管 self->login(connect_server 建立的那条共享连接)。run_task 在未连接服务器
  // 时会走独立轮换登录, 拿到的是一条**只属于该任务**的连接(owned_login), 它既不在 self->login 里
  // 也不受 server_generation 管辖 —— 此前全仓库没有为它启动过任何常驻读者。后果是精确的:
  // 下载在 src/download/download.cpp 的 await_lowid_callback 里等一整个 accept 超时(生产 30s,
  // 宿主侧可达 300s)期间没有任何协程读这条 socket, 服务器早就回过来的 OP_CALLBACK_FAIL
  // ("那个 LowID 客户端联系不上")只是躺在内核缓冲区里, 那条"收到即放弃该源"的失败腿于是**永远
  // 不触发**, 每个死 LowID 源照旧白白吃满超时 —— 修复只在已连接搜索服务器的那条路上生效。
  // 生命周期判据换成 LoginSession 自身(上面那个用的是代次): run_task 结束/被取消时它随协程帧
  // 释放, weak 失效, 本协程下一轮退场, 最多多握一个 kServerIdleReadSlice。
  // 对照 eMule/aMule: CServerSocket 的 OnReceive 是常驻事件源, 与"这条连接归谁用"无关。
  static asio::awaitable<void> owned_login_idle_read_loop(std::weak_ptr<Impl> weak,
                                                          std::weak_ptr<app::LoginSession> weak_login){
    for(;;){
      auto self = weak.lock();
      if(!self || self->shutting_down) co_return;
      // 挂起前先持一份 shared 副本(与上面持 self->login 副本同一理由): run_task 可能在我们挂在
      // receive_events 里的时候收尾并释放它, 只靠 self 保活不到这个 conn。
      auto session = weak_login.lock();
      if(!session) co_return;
      auto r = co_await session->conn.receive_events(kServerIdleReadSlice);
      // 判据与上面完全一致: 超时 = 本轮无推送, 继续; 其它错误 = 这条流不能再读了, 退出。
      if(!r && r.error() != make_error_code(errc::timed_out)) co_return;
      // 第二道判据, 不单靠错误码: socket 已经关掉时, 挂起的读被 close() 取消, asio 报的同样是
      // operation_aborted —— 与 cancel_after 的真超时无法从错误码上区分(net/connection.cpp 已用
      // is_open() 在底层分开了, 这里再兜一层)。少了它, 一旦哪天底层的映射又变回去, 这个循环就会
      // 在死 socket 上以零耗时反复重试, 把 io_context 钉死。
      if(!session->conn.is_open()) co_return;
    }
  }

  // server.met 的 DynIp tag: 动态 IP 服务器在文件里 ip 恒记为 0.0.0.0, 真实地址只有一个域名
  // (metfile/server_met.cpp:57 解析进 ServerEntry::dyn_host)。上一批把域名读了出来, 但登录候选表
  // 是 app::build_targets(server_session.cpp:36-60)照 ServerEntry::ip 生成的 —— 这类服务器一律以
  // 0.0.0.0 进候选: 白占一个并发竞速名额, 且永远连不上, **修复至今不生效**。
  // 这里在登录之前把域名解析成 IPv4 写进 server_met_bytes(候选表的唯一来源), 让它们像普通
  // 服务器一样参赛。
  // 对照 eMule: CServerConnect 每次连接动态 IP 服务器之前都重新解析 CServer::GetDynIP(动态地址
  // 随时会变), 而不是只在读 met 时解析一次。
  // 失败(解析超时 / 无 A 记录 / 只有 IPv6)一律**跳过该台**: ip 保持 0.0.0.0, 既不中断本次登录也
  // 不影响其它服务器, 下次登录再试一次。
  static asio::awaitable<void> resolve_dynamic_servers(std::weak_ptr<Impl> weak){
    auto self = weak.lock();
    if(!self || self->shutting_down) co_return;
    // 先快照(拷贝)待解析的 (域名, 端口), 不把 servers.servers 这张活表的引用带过 co_await:
    // 挂起期间 add_server/remove_server/update_server_met 可能 push_back 触发扩容重分配, 恢复后
    // 再解引用就是悬垂访问(与 run_task 里快照 UDP 目标的理由完全相同)。
    std::vector<std::pair<std::string, std::uint16_t>> pending;
    for(const auto& e : self->servers.servers){
      if(e.dyn_host.empty()) continue;
      // met 里本就带着最后已知地址(别的客户端写的)就直接用, 不再解析: DNS 位于登录关键路径上,
      // 没必要为已经能用的条目多跑一次往返。注意这里**不会**命中"上一轮解析过的条目"——解析结果
      // 刻意不回写活表(见函数末尾), 所以每次登录都会照 eMule 的口径重新解析一次。
      if(e.ip.host() != 0) continue;
      if(pending.size() >= kMaxDynIpResolves) break;
      pending.emplace_back(e.dyn_host, e.port);
    }
    if(pending.empty()) co_return;
    auto ex = self->rt.executor();
    std::vector<std::pair<std::string, IPv4>> resolved_hosts;
    for(const auto& target : pending){
      const std::string& host = target.first;
      tcp::resolver resolver(ex);
      // service 传端口的十进制字符串而不是空串: getaddrinfo 对空 servname 在部分平台上返回
      // EAI_NONAME, 传数字既可移植又不需要 numeric_service 标志。
      auto [ec, results] = co_await resolver.async_resolve(
          host, std::to_string(target.second),
          asio::cancel_after(kDynIpResolveTimeout, asio::as_tuple(asio::use_awaitable)));
      self = weak.lock();
      if(!self || self->shutting_down) co_return;
      if(ec){
        self->diag.debug(diag_cat::server, [&]{
          return fmt::format("dynip resolve {} failed: {}", host, ec.message());
        });
        continue;
      }
      std::optional<IPv4> resolved;
      for(const auto& entry : results){
        if(!entry.endpoint().address().is_v4()) continue;   // eD2k 服务器只存在于 IPv4 地址空间
        resolved = IPv4::from_host(entry.endpoint().address().to_v4().to_uint());
        break;
      }
      if(!resolved) continue;                                // 只有 AAAA 记录: 当作解析失败跳过
      resolved_hosts.emplace_back(host, *resolved);
      self->diag.info(diag_cat::server, [&]{
        return fmt::format("dynip resolve {} -> {}", host, resolved->to_dotted());
      });
    }
    if(resolved_hosts.empty()) co_return;
    // 解析结果只进 server_met_bytes(login_with_rotation 唯一的候选来源), **活表 servers 一个字节
    // 都不改**。这不是洁癖: add_server/remove_server/update_server_met 都会调 persist_server_met(),
    // 而那是 write_server_met(servers) 的全量重写, 且 DynIp 标签会被原样写回 —— 只要活表里带着
    // 上一次的解析结果, 磁盘上的条目就变成 "ip=<陈旧地址> + DynIp=<域名>", 下次启动时上面那道
    // "ip 非 0 就不解析"的门会永久跳过重解析, 动态地址一变就再也连不上。
    // 代价是每次登录都要为这些条目重跑一次 DNS(上限 kMaxDynIpResolves 台 * kDynIpResolveTimeout),
    // 而这恰恰是 eMule 的口径: CServerConnect 每次连接动态 IP 服务器之前都重新解析 GetDynIP。
    // 另一半代价: 这类条目在活表里仍是 0.0.0.0, 因而不会成为 UDP 取源目标(server_udp_target 会
    // 跳过它们)。相比"动态服务器整台永久失联", 少一个 UDP 询问目标是明显更小的损失。
    // 按域名匹配(而不是按下标): 解析期间表可能被增删, 下标不再可靠。同一域名下的多个端口条目
    // 一并受益, 符合 server.met 里同一台机器多端口的常见写法。
    ServerList patched = self->servers;
    for(auto& e : patched.servers){
      if(e.dyn_host.empty() || e.ip.host() != 0) continue;
      for(const auto& [host, ip] : resolved_hosts){
        if(e.dyn_host != host) continue;
        e.ip = ip;
        break;
      }
    }
    self->server_met_bytes = write_server_met(patched);
    co_return;
  }

  // 断开当前服务器连接: 幂等(未连接时 no-op)。递增 server_generation 使在途的 connect_server
  // 快照窗口协程在挂起恢复后发现代次不匹配而安静退出, 不重复 emit、不误用已失效连接。
  void disconnect_server_internal(){
    if(!login) return;
    login->conn.close();
    login.reset();
    server_sub = server::ServerConnection::Subscription{};
    ++server_generation;
    server_state.connected = false;
    emit(server_state);
  }

  void emit(const SessionEvent& ev){ if(handler) handler(ev); }
  void set_state(TaskEntry& t, TaskState s, std::error_code ec = {}){
    t.state = s; t.error = ec;
    if(s == TaskState::failed) t.speed_bps = 0;   // 失败态清空速度, 避免残留旧速度
    // 字节数快照随事件带出(见 TaskStateEvent 注释): completed 时 run_task 已把 bytes_done 钉到
    // link.size, 这里如实透传即可, 不做任何 clamp(bytes_done 语义可回退、恒 <= total, 消费方同禁)。
    emit(TaskStateEvent{t.id, s, ec, t.bytes_done, t.link.size});
  }
  // 指定代次仍存活的任务; 不匹配返回 nullptr(任务已删/已重启新代)
  TaskEntry* find_alive(std::uint64_t id, std::uint32_t gen){
    auto it = tasks.find(id);
    if(it == tasks.end() || it->second.generation != gen) return nullptr;
    return &it->second;
  }
  server::LoginParams login_params() const {
    server::LoginParams p;
    p.nickname = cfg.nickname;
    p.client_port = cfg.tcp_port;
    p.user_hash = effective_user_hash();
    return p;
  }
  // P1 统一入站分诊的唯一获取/创建入口。lock 命中即复用(bind 端口天然唯一); 未命中才 create。
  // bind 失败(端口被外部进程占用)返回 nullptr, 调用方按"LowID 回调不可用"优雅降级 —— 与旧
  // 门控的 catch 分支同一语义。TriageConfig 一次性从会话配置固化: 同一端口只可能有一套本地
  // 身份与混淆策略(见 TriageConfig 注释)。
  std::shared_ptr<peer::InboundListener> ensure_listener(){
    if(auto l = listener_weak.lock()) return l;
    try {
      peer::TriageConfig tc;
      tc.local_hash = effective_user_hash();
      tc.policy = cfg.obfuscation;
      // ip_filter 刻意不填: SessionConfig 没有入站过滤配置(历史如此, 旧 run_task 的
      // accept_peer 也一直传 nullptr)。将来若给 Session 加 ipfilter, 必须记得补到这里
      // (CLI 路径的 server_session.cpp 有同名注入点可对照, 见审查 I-1)。
      tc.diag = diag;
      auto l = peer::InboundListener::create(rt.executor(), cfg.tcp_port, std::move(tc));
      listener_weak = l;
      return l;
    }
    catch(const std::exception&){ return nullptr; }
  }
  // 入站上传会话用来向对端自报身份的 HelloInfo。port 优先取 listener 实际绑定端口
  // (cfg.tcp_port==0 时由系统分配, 与 cfg.tcp_port 不同), listener 不存在时退化为 cfg.tcp_port。
  peer::HelloInfo hello_info() const {
    peer::HelloInfo h;
    h.user_hash = effective_user_hash();
    h.nickname = cfg.nickname;
    auto l = listener_weak.lock();
    h.port = l ? l->local_port() : cfg.tcp_port;
    // F4: 通过 HELLO 的 CT_EMULE_UDPPORTS 如实通告我方的 UDP reask 端口(与 UploadSession 在
    // EMULEINFOANSWER 里给的 ET_UDPPORT 是同一个值)。share_udp_ 没绑成功时通告 0, 对端优雅退化
    // 为纯 TCP 被动等待。
    h.udp_port = share_udp_ && l ? l->local_port() : std::uint16_t{0};
    // W1-3: 如实通告 client_id 与当前登录的服务器端点。此前这三项一直是 HelloInfo 的默认值
    // (0/nullopt/nullopt), 于是每个入站上传对端与每条 S3 回调拨号看到的都是"未连服务器、
    // client_id=0"。后果不只是信息缺失: aMule/eMule 的 ProcessHelloTypePacket 会按 client_id
    // 判定我方是 HighID 还是 LowID —— 通告 0 时对端一律按"可回连的 HighID"处理, 我方真是 LowID
    // 时它的回连必然失败, 我们被静默移出队列且等待时间清零; 而 server_ip/port 是对端替我们
    // 走服务器回调(OP_CALLBACKREQUEST)的唯一线索, 缺了它 LowID 通道整条无法建立。
    // 做法与下载侧 download.cpp 的 default_hello/DownloaderIdentity 一致(取当前登录态)。
    if(login){
      h.client_id = login->result.client_id;
      h.server_ip = login->target.ip;      // 实际登录成功的那台(竞速登录可能不是请求的那台)
      h.server_port = login->target.port;
    }
    // W1-3: 混淆三位由 cfg.obfuscation 推出(经 CT_EMULE_MISCOPTIONS2 的 bit7/8/9 上线)。恒为 0
    // 的旧行为在 obfuscation=required 的会话里是自相矛盾的: 对端读到 crypt_support=0 就按明文
    // 回连, 而我方 triage 按 required 把明文入站一律拒掉 —— 该对端从此永久失联; 经 SX2 二次
    // 传播出去的我方条目也全带 crypt=0, 错误会扩散到没跟我们直接握过手的第三方。
    h.supports_obfuscation = cfg.obfuscation != peer::ObfuscationPolicy::disabled;
    h.requests_obfuscation = cfg.obfuscation != peer::ObfuscationPolicy::disabled;
    h.requires_obfuscation = cfg.obfuscation == peer::ObfuscationPolicy::required;
    return h;
  }
  // 启动排队任务直到并发上限
  void pump(){
    if(shutting_down) return;
    // max_concurrent_tasks == 0 会使下面的 active>=上限 恒真, 队列永不启动(死锁); clamp 到至少 1
    const std::size_t max_slots = std::max<std::size_t>(1, cfg.max_concurrent_tasks);
    for(auto& [id, t] : tasks){
      if(active >= max_slots) break;
      if(t.state != TaskState::queued) continue;
      // F4: 该 id 仍有在途协程时绝不启动新一代。pause() 只是置停标志, 旧代协程可能还挂在一次
      // 在途请求里(最多再跑满一个 kPeerOpTimeout≈30s)才醒; 若 resume() 立刻 pump 起新一代,
      // 两代会各持自己的 PartFile(各自的 fstream 与各自的 part_done 视图)写同一个数据文件和
      // 同一个 .part.met, last-writer-wins:
      //   - 旧代收尾的 save_met() 可能在新代 discard_met() 之后执行 → 复活一份陈旧 met;
      //   - 或用旧视图整份覆盖新代已推进的进度 → 块级进度丢失。
      // 这正是 .part.met 与数据文件产生分歧的现实途径, 也是"met 声称无 gap 而数据残缺"这一
      // 误判完成场景(见 PartFile::complete 的 F1 注释)的前置条件。
      // 不需要额外的唤醒机制: 最后一个在途协程退出时 on_task_coroutine_exit → finish_slot →
      // pump() 会把排队中的它接上(见下方 inflight 计数归零处的注释)。
      if(auto inf = inflight.find(id); inf != inflight.end() && inf->second > 0) continue;
      ++active;
      t.stop = std::make_shared<bool>(false);
      ++inflight[id];                   // 本代协程即将启动, 计数 +1, 供 cancel() 判断是否需延迟删文件
      set_state(t, TaskState::connecting);
      asio::co_spawn(rt.context(), run_task(weak_from_this(), id, t.generation), asio::detached);
    }
  }
  void finish_slot(){
    if(active > 0) --active;
    pump();
  }
  // 协程退出统一收尾入口: run_task 所有出口都必须调用它(而非直接 finish_slot), 以避免遗漏
  // pending_remove 的清理。不依赖 TaskEntry 是否存活: cancel() 已把任务从 tasks erase,
  // 这里只按 id 匹配 pending_remove/inflight, 与 TaskEntry 生命周期解耦。
  void on_task_coroutine_exit(std::uint64_t id){
    if(auto it = inflight.find(id); it != inflight.end()){
      if(--it->second <= 0){
        inflight.erase(it);
        // 计数归零: 该 id 所有代的协程都已退出, PartFile 句柄全部释放, 此刻删文件在 Windows 上是安全的。
        // 若仍 >0(pause/resume 竞态导致新旧两代协程并存), 说明还有协程持有句柄, 本次不删, 等下一次归零。
        if(auto pr = pending_remove.find(id); pr != pending_remove.end()){
          for(const auto& p : pr->second){ std::error_code ec; std::filesystem::remove(p, ec); }
          pending_remove.erase(pr);
        }
      }
    }
    finish_slot();
  }

  // 任务编排协程(static + weak_ptr: Session 析构后挂起协程安全退化为 no-op)。
  // 流程复刻 app::download_link: login_with_rotation → get_sources → MultiSourceDownload。
  static asio::awaitable<void> run_task(std::weak_ptr<Impl> weak, std::uint64_t id, std::uint32_t gen){
    auto self = weak.lock();
    if(!self) co_return;
    auto ex = self->rt.executor();
    auto* t = self->find_alive(id, gen);
    if(!t || t->state != TaskState::connecting){ self->on_task_coroutine_exit(id); co_return; }
    auto stop = t->stop;
    auto link = t->link;
    auto out_path = t->out_path;

    // B2: 优先用已连接的搜索服务器取源(eD2k 源知识 per-server, 搜索所在服务器最可能有该文件的源;
    // 独立轮换登录到随机服务器是"源太少/为零"的主因)。仅当未连接搜索服务器时才回退到独立轮换登录。
    // owned_login 在回退路径持有该独立登录会话, 保证其连接生命周期覆盖到 dl.run 结束; 用已连服务器
    // 时连接由 self->login 持有(self 在本协程各 co_await 后一直被 relock 持有, 收尾前不析构)。
    // shared_ptr 而非 optional: S6 给这条独立连接补的常驻读协程要用 weak_ptr 判活(见
    // owned_login_idle_read_loop), 而协程帧上的 optional 没法安全地被别的协程观测。
    std::shared_ptr<app::LoginSession> owned_login;
    std::shared_ptr<app::LoginSession> shared_login;   // C2: 用已连服务器时持 self->login 的 shared 副本, 保活 conn 覆盖 dl.run
    server::ServerConnection* src_conn = nullptr;
    bool self_high_id = false;
    if(self->login){
      shared_login = self->login;          // C2: 持 shared 副本, disconnect/reconnect 的 login.reset() 不会析构本下载仍用的 conn
      src_conn = &shared_login->conn;
      self_high_id = self->server_state.high_id;
    } else {
      // 登录前先把动态 IP 服务器的域名解析回填(见 resolve_dynamic_servers): 不做的话它们以
      // 0.0.0.0 进候选表, 白占并发竞速名额且恒连不上。失败静默跳过, 不影响本次登录。
      co_await resolve_dynamic_servers(weak);
      self = weak.lock(); if(!self) co_return;
      t = self->find_alive(id, gen);
      if(!t){ self->on_task_coroutine_exit(id); co_return; }
      if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
      auto lg = co_await app::login_with_rotation(ex, self->server_met_bytes, self->cfg.server_override,
                                                  self->login_params(), self->cfg.per_server_timeout);
      self = weak.lock(); if(!self) co_return;
      t = self->find_alive(id, gen);
      if(!t){ self->on_task_coroutine_exit(id); co_return; }
      if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }        // pause/cancel 已改状态, 不覆盖
      if(!lg){ self->set_state(*t, TaskState::failed, lg.error()); self->on_task_coroutine_exit(id); co_return; }
      owned_login = std::make_shared<app::LoginSession>(std::move(*lg));
      src_conn = &owned_login->conn;
      self_high_id = owned_login->result.high_id;
      // S6: 这条连接同样需要常驻读者, 否则 await_lowid_callback 的 OP_CALLBACK_FAIL 竞速腿在本
      // 路径上恒不触发(理由见 owned_login_idle_read_loop)。它与下面所有前台请求共用同一把请求
      // 门闸, 因此不破坏单读者铁律, 代价只是前台请求最多多等一个 kServerIdleReadSlice。
      // 先登记再 spawn: shutdown() 靠这张表才够得着这条连接, 否则读循环无人叫醒(见 owned_logins
      // 的声明处注释)。顺手清掉已失效的表项, 免得长跑会话里这张表随任务数单调增长。
      std::erase_if(self->owned_logins, [](const std::weak_ptr<app::LoginSession>& w){ return w.expired(); });
      self->owned_logins.push_back(std::weak_ptr<app::LoginSession>(owned_login));
      asio::co_spawn(self->rt.context(),
                     owned_login_idle_read_loop(weak, std::weak_ptr<app::LoginSession>(owned_login)),
                     asio::detached);
    }

    // W1-1: TCP GETSOURCES 节律记账的键 = (文件, **实际登录成功的那台服务器**)。取
    // LoginSession::target 而不是 cfg.server_override/请求目标: 竞速登录可能落在候选表里的另一台,
    // 记错键等于给真正被问的那台开了一扇没有节流的门。
    const app::LoginSession* login_for_key = shared_login ? shared_login.get() : owned_login.get();
    const auto src_server = login_for_key
        ? std::pair<IPv4, std::uint16_t>{login_for_key->target.ip, login_for_key->target.port}
        : std::pair<IPv4, std::uint16_t>{};

    // 埋点(问题 1, 首次 TCP 取源)。self_high_id 一并记: 我方 LowID 会让整条 LowID 源路径失效
    // (LowID<->LowID 无法直连), 是"源看着不少却一个都用不上"的头号成因, 必须在日志开头就可见。
    self->diag.info(diag_cat::server, [&]{
      return fmt::format("task {} using server connection (self_high_id={}), asking TCP GETSOURCES",
                         id, self_high_id);
    });
    const auto tcp_t0 = std::chrono::steady_clock::now();
    auto gs = co_await src_conn->get_sources(link.hash, link.size, self->cfg.per_server_timeout);
    self = weak.lock(); if(!self) co_return;
    t = self->find_alive(id, gen);
    if(!t){ self->on_task_coroutine_exit(id); co_return; }
    if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
    if(!gs){
      self->diag.error(diag_cat::server, [&]{
        return fmt::format("task {} TCP GETSOURCES failed after {}ms: {}", id,
                           diag_fmt::ms_since(tcp_t0), diag_fmt::ec(gs.error()));
      });
      self->set_state(*t, TaskState::failed, gs.error()); self->on_task_coroutine_exit(id); co_return;
    }
    self->diag.info(diag_cat::server, [&]{
      return fmt::format("task {} TCP GETSOURCES -> {} source(s) in {}ms", id, gs->sources.size(),
                         diag_fmt::ms_since(tcp_t0));
    });
    // W1-1: 首轮询问是**无条件**的(用户刚点下载就该立刻问一轮, 与上方 UDP 首轮同一取舍), 但必须
    // 落账 —— 否则下面的等待循环会在一个 source_reask_interval(180s)之后立刻对同一台再问一遍。
    self->mark_tcp_source_ask(link.hash, src_server, !gs->sources.empty());

    // B6a: 链接内嵌 "s=IP:port" 源提示直接并入初始源集合。冷门/稀有文件的链接常常自带一个已知
    // 可直连的源, 而这类文件搜索服务器的 GETSOURCES 往往查无结果(见下方 B6b)——链接提示是不花
    // 任何额外网络往返就能拿到的已知信息, 不论服务器源多寡都无条件叠加(与 B6b 仅在服务器零源
    // 时才触发不同)。ed2k_link.cpp 只把 "s=" 段原样保留为字符串(不做协议语义转换), 这里按
    // "ip:port" 做最小解析, 格式不符/IP 非法/端口越界的条目静默跳过(不影响其它源或整体下载)。
    for(const auto& hint : link.sources){
      if(auto ep = parse_link_source_hint(hint)) merge_source(gs->sources, *ep);
    }
    // B6a 的另一半: eMule "复制含源的 ED2K 链接" 产出的是 "|sources,ip:port[,ip:port...]|" 段,
    // 与上面的 "s=" (eMule 规范里那是**备用 HTTP 源 URL**)完全是两回事, 解析后落在
    // link.peer_sources(见 ed2k_link.hpp:18-25 与 ed2k_link.cpp:120-129)。上一批加了解析却没有
    // 任何消费者 —— 这批直连 eD2k 对端被解出来后原地丢弃, 修复至今**不生效**; 而它们恰恰是冷门
    // 文件唯一可用的源(服务器/Kad 都查无结果时链接自带的那几个)。
    // 条目已由 ed2k_link.cpp 规格化成 "host:port"(percent-decode 过、端口已校验), 与 "s=" 段同
    // 形态, 直接复用同一个 parse_link_source_hint + merge_source(按 id+port 去重)。
    // 【已知边界】parse_link_source_hint 只认点分 IP: host 是域名的条目会被静默跳过(不做 DNS),
    // 与 "s=" 段里非 ip:port 形态的处理口径一致 —— 单条跳过, 不影响其它源。
    for(const auto& hint : link.peer_sources){
      if(auto ep = parse_link_source_hint(hint)) merge_source(gs->sources, *ep);
    }

    // B6b/F1: 全局 UDP GLOBGETSOURCES2 广度取源。上面只问了当前登录/轮换到的这一台服务器
    // (TCP GETSOURCES), 而 eD2k 每台服务器的源索引是彼此独立的 —— 只问一台就只能拿到全网源的
    // 一小片。GLOBGETSOURCES2 走 UDP、不需要登录握手, 可以廉价地并行问过 self->servers(已知服务
    // 器列表, server.met/add_server 维护)中的前 kMaxUdpGlobalSourceServers 台, 取并集。
    //
    // F1 相对旧实现去掉了三重阉割: (a) 旧代码只在 gs->sources.empty() 时才触发 —— 成熟客户端
    // 没有这道门, "已经有 2 个源"恰恰是最需要补广度的时刻; (b) 旧上限 3 台 -> 20 台; (c) 旧代码
    // 拿到任意源就 break —— 应当对每一台都发, 因为不同服务器给的是不同的源。
    // 并行询问 + 每台独立 ephemeral socket 的理由见 udp_global_sources 注释; 单台失败静默跳过。
    // 当前只走明文 UDP(不套用服务器的 UDP 混淆 tags); 已知服务器若强制要求混淆 UDP, 该台会静默
    // 拿不到结果(不影响其它服务器/整体流程), 留作后续按需补齐。
    if(!self->servers.servers.empty()){
      // 先快照(拷贝)再用, 不把 self->servers.servers 这个活表的引用带过 co_await: 挂起期间
      // add_server/remove_server/update_server_met(均在同一网络线程调用, 但可在本协程挂起时被
      // 交替调度到)可能 push_back 触发扩容重分配, 恢复后再解引用就是悬垂访问。做法与下方 B4
      // 快照 Kad 路由表 peers 完全同构。
      // 这一处是**任务刚创建时的一次性询问**: 用户刚点下载, 就该立刻问一轮, 因此**不**经过
      // take_due_udp_source_targets 的冷却过滤(否则同一文件被 pause/resume 或重复添加时,
      // 用户会看到"点了下载却什么都没发生")。但必须落账 —— 下面等待循环那处按记账节流,
      // 没有这一笔的话它会在一个 source_reask_interval(180s)之后立刻把整张表再轰一遍。
      auto targets = udp_source_targets(self->servers.servers, kMaxUdpGlobalSourceServers);
      self->mark_udp_source_polls(link.hash, targets);
      const std::size_t asked = targets.size();
      const auto udp_t0 = std::chrono::steady_clock::now();
      auto found = co_await udp_global_sources(ex, std::move(targets), link.hash, link.size,
                                               udp_source_poll_timeout(self->cfg.per_server_timeout),
                                               self->diag);
      self = weak.lock(); if(!self) co_return;
      t = self->find_alive(id, gen);
      if(!t){ self->on_task_coroutine_exit(id); co_return; }
      if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
      const std::size_t before_udp = gs->sources.size();
      for(const auto& src : found) merge_source(gs->sources, src);
      // 埋点(问题 1, UDP 广度取源)。耗时 = 最慢那一台(barrier 语义), 恒定接近 timeout 就说明
      // server.met 里有台烧超时的服务器; "returned 很多但 new 很少"则说明各台源索引其实高度重合。
      self->diag.info(diag_cat::server, [&]{
        return fmt::format("task {} UDP GLOBGETSOURCES2 asked {} server(s) -> {} returned, {} new "
                           "in {}ms (sources now {})", id, asked, found.size(),
                           gs->sources.size() - before_udp, diag_fmt::ms_since(udp_t0),
                           gs->sources.size());
      });
    }

    t->known_sources = gs->sources.size();

    // "此刻没有可用源"不等于"这个文件下不了": eD2k 的源集合是活的——服务器/Kad 的下一轮重查
    // 可能返回新源, LowID 源重连服务器后会变成 HighID, 对端也可能通过服务器回调主动连过来。
    // 成熟客户端(eMule/aMule/Motrix)对这种情况一律保持任务在下载态持续重查, 由用户决定去留;
    // 早期实现在这里直接判失败(空源 -> file_not_found; 我方 LowID 且源全 LowID -> both_lowid),
    // 表现为"别的客户端还在等, 我们秒失败"。改为: 不失败, 等一个重查周期后重新取源再判断。
    // 只有用户 pause/cancel(stop 标志)或 Session 关闭才退出该等待。
    std::optional<kad::KadNetwork> query_node;
    std::vector<kad::Contact> kad_peers_snapshot;
    if(self->kad){
      const auto file_id = kad::KadID::from_bytes(link.hash.bytes());
      // include_unconfirmed=true: 这是**我方自己发起查找**的方向, 拨错了顶多白花一个超时。
      // closest_to 的默认值(只给 confirmed)是为"答别人的 KADEMLIA2_REQ"准备的 —— 把没验证过的
      // 地址交给第三方会污染对方的路由表, 那个方向必须收紧, 见 routing_table.hpp 的注释。
      // 这里若也用默认值, 刚 bootstrap 完的种子集合会从最多 k 个收窄到"只有应答过我们的那一个"
      // (BOOTSTRAP_RES 里学来的联系人一律是未验证的), Kad 取源直接近乎归零。
      kad_peers_snapshot = self->kad->routing_table().closest_to(file_id, kad::KBucket::capacity, /*include_unconfirmed=*/true);
      const auto user_hash = self->effective_user_hash();
      kad::KadNetworkOptions opts;
      opts.id = kad::KadID::from_user_hash(user_hash, 1);
      opts.ip = IPv4::from_dotted("0.0.0.0").value();   // 本地公网 IP 未知, 占位(与主实例/kad_search 一致)
      opts.udp_port = 0;                                // ephemeral, 独立 socket, 不与 kad_run 争抢
      opts.tcp_port = self->cfg.tcp_port;
      opts.version = kad::kad2_version;
      opts.user_hash = kad::KadID::from_bytes(user_hash.bytes());
      query_node.emplace(self->rt.executor(), std::move(opts));
    }


    const auto no_usable_source = [&](const std::vector<server::SourceEndpoint>& sources){
      if(sources.empty()) return true;
      // 我方 LowID 且源全是 LowID: LowID<->LowID 无法直连, 服务器回调也需要 HighID 中介,
      // 此刻确实无法开工 —— 但下一轮重查可能就有 HighID 源了。
      return !self_high_id && std::all_of(sources.begin(), sources.end(),
                                          [](const server::SourceEndpoint& s){ return s.low_id(); });
    };
    // 等待期间必须让上层知道"在等什么": 不判失败之后, 若什么都不说, 用户看到的就是一个毫无
    // 动静也没有解释的任务(比旧的"秒失败但给了原因"更让人困惑)。这里把原因作为 error 字段
    // 附在**非终态**的状态事件上(state 仍是 connecting, 不是 failed), 上层据此显示中性提示。
    // 只在原因变化时发一次, 避免每轮重查都刷同样的事件。
    std::error_code waiting_reason;
    // F3: 本轮等待期间见过的 callback-only(防火墙后, 需 buddy/direct 回调)Kad 源的 Kad ID。
    // 它们不进 gs->sources(我们还没实现回调通道, 拨号必然白连), 但计入上报的已知源数。
    std::vector<kad::KadID> callback_only_seen;
    while(no_usable_source(gs->sources)){
      // 空源 = 还没有任何源报告持有该文件; 全 LowID = 有源但此刻都不可直连(见 no_usable_source)。
      const auto reason = gs->sources.empty() ? make_error_code(errc::file_not_found)
                                              : make_error_code(errc::both_lowid);
      if(reason != waiting_reason){
        waiting_reason = reason;
        self->set_state(*t, t->state, reason);   // 保持 connecting 态, 仅携带原因
      }
      // 埋点: 这个循环把任务挡在 dl.run() 之前, 期间 UI 显示的是"连接中"且毫无动静 —— 用户
      // 报告的"下不动"有相当一部分其实卡在这里, 而不是卡在下载。warn 级(不是 info): 停在这儿
      // 本身就是异常态。每 source_reask_interval 一条。
      self->diag.warn(diag_cat::download, [&]{
        return fmt::format("task {} waiting for a usable source ({}): {} known, self_high_id={}; "
                           "retrying in {}ms", id, diag_fmt::ec(reason), gs->sources.size(),
                           self_high_id, diag_fmt::as_ms(self->cfg.source_reask_interval));
      });
      // 保持任务存活并等待下一轮重查(与 supervisor 的服务器重问同一节律)。此处任务仍是
      // connecting 态(downloading 要到下面真正开跑 dl.run 时才置), 关键只在于"不转 failed"。
      auto timer = boost::asio::steady_timer(ex);
      auto waited = std::chrono::milliseconds::zero();
      const auto slice = std::chrono::milliseconds(250);
      while(waited < self->cfg.source_reask_interval){
        timer.expires_after(slice);
        co_await timer.async_wait(boost::asio::use_awaitable);
        waited += slice;
        self = weak.lock(); if(!self) co_return;
        t = self->find_alive(id, gen);
        if(!t){ self->on_task_coroutine_exit(id); co_return; }
        if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
      }
      // W1-1【必须节流】本循环的节拍是 cfg.source_reask_interval(默认 180s), 而同一文件向同一台
      // 服务器发 TCP GETSOURCES 的社区节律是 download::kServerTcpSourceReaskInterval(800s)+
      // kServerTcpSourceFreshness(300s)新鲜度抑制 —— 与下面那条 UDP 腿、以及 dl.run() 里
      // source_reask_supervisor 的同名两道门是同一套判据。源枯竭的任务会在本循环里停留数小时,
      // 每轮无条件重发就是每小时 20 次同文件查询/每台服务器, 踩中 eserver 的按文件查询防洪泛后
      // 我方会被降权乃至临时拉黑, 合规的 UDP 腿与登录会话一并受损。
      // 到期判定与记账都在 Impl 上(键 = 文件 hash × 服务器), 因此跨 pause/resume(新一代协程)
      // 与多任务共用同一台服务器时依然生效; 详见 Impl::tcp_source_asks 的注释。
      if(self->take_due_tcp_source_ask(link.hash, src_server)){
        auto again = co_await src_conn->get_sources(link.hash, link.size, self->cfg.per_server_timeout);
        self = weak.lock(); if(!self) co_return;
        t = self->find_alive(id, gen);
        if(!t){ self->on_task_coroutine_exit(id); co_return; }
        if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
        if(again){
          // 真的拿到源才刷新新鲜度(空应答不算"服务器侧索引就是这些", 否则一台恒答 0 源的服务器
          // 会把自己的 300s 抑制窗口一直续下去)。与 download.cpp 的 tcp_last_answer 同口径。
          if(!again->sources.empty()) self->mark_tcp_source_answer(link.hash, src_server);
          gs = std::move(again); t->known_sources = gs->sources.size();
        }
        // get_sources 失败(服务器连接问题)不致命: 下一轮继续等待重查, 与 supervisor 同口径。
      }

      // F1: 这个循环恰恰是"源少到开不了工"的时刻 —— 最需要广度的地方。只重问登录的那一台服务器
      // 等于反复问同一个已知答不出的对象; 每轮同时并行问一遍已知服务器表的 UDP 全局取源, 把其它
      // 服务器各自独立的源索引也纳进来(理由与上方首次取源处的 F1 注释同源)。
      // 【必须节流】本循环的节拍是 cfg.source_reask_interval(默认 180s), 但**每台服务器**的
      // 全局 UDP 取源节律是 download::kUdpGlobalSourceReaskInterval(1300s)。源枯竭的任务会永远
      // 留在这个循环里, 若每轮无条件全量重发, 每台服务器每小时会收到 20 个包(N 个卡住的任务就是
      // N 倍), 踩中 eserver/lugdunum 的 UDP flood 保护后我方 IP 被临时拉黑, 连正常下载任务
      // 那条合规的 1300s 腿也一起失效。记账放在 Impl 上(所有任务共用一张表, 键 = 文件 hash ×
      // 服务器), 理由见 Impl::udp_source_polls 注释。
      if(!self->servers.servers.empty()){
        auto due = self->take_due_udp_source_targets(
            link.hash, udp_source_targets(self->servers.servers, kMaxUdpGlobalSourceServers));
        if(!due.empty()){
          auto extra = co_await udp_global_sources(ex, std::move(due), link.hash, link.size,
                                                   udp_source_poll_timeout(self->cfg.per_server_timeout),
                                                   self->diag);
          self = weak.lock(); if(!self) co_return;
          t = self->find_alive(id, gen);
          if(!t){ self->on_task_coroutine_exit(id); co_return; }
          if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
          for(const auto& src : extra) merge_source(gs->sources, src);
        }
      }
      // callback_only_seen 必须一起算进去, 否则本行与下面 Kad 分支那行会让报给 UI 的源数在
      // 每轮之间来回跳(一轮含 callback-only、下一轮又不含)。放在 UDP 分支**之外**: 上面
      // `if(again)` 那次赋值只写了 gs->sources.size(), 本轮没有 due 的服务器时同样需要把
      // callback-only 计数补回去(否则跳数问题在被节流挡掉的那些轮次里复发)。
      t->known_sources = gs->sources.size() + callback_only_seen.size();

      // 只问服务器是不够的 —— 服务器往往只给个位数的源且可能全是 LowID, 而 Kad 对同一文件
      // 常能给出数十上百个(实测同一链接: 服务器 6 个 vs Kad 144 个)。dl.run() 里虽有 Kad 增源腿,
      // 但本循环恰恰把任务挡在 run() 之前, 不在这里问 Kad 就等于永远问不到 —— 表现为"卡在
      // 等待可直连的源, 而别的客户端正常下载"。每轮重查服务器之后紧接着查一次 Kad, 合并去重。
      // W1-2【必须节流】两道门与 dl.run() 的 source_reask_supervisor 完全同一套(常量共用
      // download.hpp 那一份):
      //   (1) 源数门: 已知源 >= download::kMaxKadSourcesPerFile(50) 就不查 —— eMule 同样是
      //       ">50 源不查"。本循环的不变式是"一个可用源都没有", 因此这道门在这里几乎恒为真,
      //       写出来是为了与 supervisor 同口径(且它挡住的那个边角恰好是"源多到 50 个却全是
      //       LowID 而我方也是 LowID": 那种局面下多查几十个源也换不来可直连的对端)。
      //   (2) 递增退避: kKadSourceReaskInterval(1h) * min(已查次数, kKadSourceReaskMaxSteps=7)。
      //       一轮 find_sources 是迭代式全网查找(向 k 个节点发多轮请求), 跟着 180s 的循环节拍
      //       重跑就是对照实现首轮频率的 20 倍放大流量, 且永不退避。
      // 到期判定必须放在"确实要发起查询"的位置(peers 非空之后): 冷启动时主路由表还是空的, 当轮
      // 一个包都没发, 若也推进就等于把这条腿一睡一小时地睡没了。
      if(query_node && self->kad &&
         gs->sources.size() + callback_only_seen.size() < download::kMaxKadSourcesPerFile){
        const auto file_id = kad::KadID::from_bytes(link.hash.bytes());
        auto peers = self->kad->routing_table().closest_to(file_id, kad::KBucket::capacity, /*include_unconfirmed=*/true);
        // escalate 只在"手上已经有源"时才打开: 本循环的不变式是一个可直连源都没有, 此时 Kad
        // 常常是唯一还有指望的腿(见 take_due_kad_source_query 的注释), 递增退避会把它睡没。
        const bool has_any_source = !gs->sources.empty();
        if(!peers.empty() && self->take_due_kad_source_query(link.hash, has_any_source)){
          auto kad_found = co_await query_node->find_sources(peers, file_id, link.size,
                                                             self->cfg.per_server_timeout);
          self = weak.lock(); if(!self) co_return;
          t = self->find_alive(id, gen);
          if(!t){ self->on_task_coroutine_exit(id); co_return; }
          if(stop && *stop){ self->on_task_coroutine_exit(id); co_return; }
          if(kad_found){
            for(const auto& entry : *kad_found){
              // F3: 分类与取舍统一由 download::kad_source_kind 决定(此前这里手写的
              // `type != 1 && type != 4` 连 type 0 的普通源都丢, 与 download.cpp 里那份
              // 同款过滤各写一遍还容易走样)。callback-only(3/5/6)源计数但不入可拨号源集合。
              switch(download::kad_source_kind(entry)){
                case download::KadSourceKind::connectable:
                  // 变量名刻意不叫 id: 本协程作用域里 id 是任务 ID(find_alive(id, gen) /
                  // on_task_coroutine_exit(id) 全靠它), 遮蔽掉是给后续改动埋雷。
                  if(auto kad_identity = download::peer_identity_from_kad_source(entry))
                    merge_source(gs->sources, kad_identity->endpoint);
                  break;
                case download::KadSourceKind::callback_only:
                  if(std::find(callback_only_seen.begin(), callback_only_seen.end(), entry.answer_id)
                     == callback_only_seen.end())
                    callback_only_seen.push_back(entry.answer_id);
                  break;
                case download::KadSourceKind::unusable:
                  break;
              }
            }
            t->known_sources = gs->sources.size() + callback_only_seen.size();
            self->diag.info(diag_cat::kad, [&]{
              return fmt::format("task {} wait-loop Kad lookup over {} peer(s) -> {} answers "
                                 "(sources now {}, callback-only {})", id, peers.size(),
                                 kad_found->size(), gs->sources.size(), callback_only_seen.size());
            });
          } else {
            self->diag.debug(diag_cat::kad, [&]{
              return fmt::format("task {} wait-loop Kad lookup failed: {}", id,
                                 diag_fmt::ec(kad_found.error()));
            });
          }
        }
      }
    }
    // 等到可用源了: 清掉等待原因, 否则那条提示会一直挂在已经正常开跑的任务上。
    if(waiting_reason) self->set_state(*t, t->state, {});

    // LowID 源回调需要 listener; ensure_listener() bind 失败(端口被外部进程占用)时返回空,
    // worker 守卫优雅跳过 LowID。
    // P1 门控判据修复(GAP_AUDIT Part 6 第 1/2 条): 建不建 listener 只看**我们自己是不是
    // HighID** —— LowID 回调的机制是"经服务器叫源回连我们", 前提是我们可被连入(HighID);
    // 我方 LowID 时服务器会拒绝我们的 CALLBACKREQUEST, listener 毫无用处。修复前的判据
    // "首批 GETSOURCES 是否含 LowID 源"答错了问题: 首批全 HighID 时 listener 不建, 此后
    // reask/Kad/SX2 补进来的每一个 LowID 源都被 worker 侧 !wc.listener 守卫永久跳过; 而
    // "!sharing_active"分支在分享开启时让 listener 恒不创建, LowID 源整体不可用 —— 统一
    // 分诊后分享与下载共用同一实例(上传走 sink, 回调按 client_id 路由), 互斥门控整体废除。
    // 协程持 shared_ptr 副本(与 shared_login 同构), 所有退出路径随协程帧自动释放; 最后一个
    // 持有者(含分享的 share_hold)释放时实例析构并关闭 acceptor。
    std::shared_ptr<peer::InboundListener> listener;
    if(self_high_id) listener = self->ensure_listener();

    // B4: Kad 增源接入下载。不能直接把 self->kad 注入 MultiSourceDownload::Builder——
    // self->kad 的 socket 由 Impl::kad_run 的 serve_once 循环常驻独占读取(单读者模型,
    // 见 kad_run 注释), find_sources 若共用同一个 KadNetwork 实例/socket 会与 kad_run 的
    // recv 互相偷走对方期待的响应包。做法与 Session::kad_search 完全同构(同一 ephemeral
    // 实例模式): 先从主路由表(self->kad)快照出 peers(拷贝, 隔离主表后续被 kad_run 修改的
    // 影响), 再新建一个独立 socket(udp_port=0, 系统分配)的临时 KadNetwork
    // 专供本次下载使用; peers 作为参数传给 find_sources(见 download.cpp Builder::kad_peers),
    // 而非依赖 query_node 自己(全新为空)的路由表。query_node 声明在 run_task 函数作用域
    // (与上面的 owned_login 同构), 而非某个先于 dl.run() 结束的 if 块内部, 以保证其生命周期
    // 覆盖到下面 dl.run() 结束——Builder 只存 kad::KadNetwork& 引用, 提前析构会悬垂。
    // 未启用 Kad 时 query_node 保持 nullopt, 不调用 builder.kad_network()/kad_peers(),
    // MultiSourceDownload::run() 的 Kad 分支整体跳过, 行为与改动前一致(仅服务器源)。
    // 冷启动修复: 只要启用了 Kad 就无条件创建 ephemeral 查询实例, 不再以"当前快照非空"为前置
    // 条件——它只是一个独立发包 socket, 自身路由表空不妨碍使用; 而启动初期主路由表常为空, 若
    // 因此不建实例, 该下载全程(包括路由表随后被 bootstrap 喂大之后)都失去 Kad 增源腿。首次
    // 快照为空时 run() 开头的一次性查询自然跳过, 后续补源由下方注入的 kad_peers_provider 在
    // source_reask_supervisor 的周期重问轮次里完成。
    self->set_state(*t, TaskState::downloading);
    auto builder = download::MultiSourceDownload::Builder(ex)
      .out(out_path).hash(link.hash).size(link.size)
      .aich(std::nullopt)
      .sources(std::move(gs->sources))
      .obfuscation(self->cfg.obfuscation, self->cfg.user_hash)
      .server(*src_conn)
      .disk_executor(self->rt.disk_executor())
      .stop_flag(stop)
      // 测速计数器: 与本任务同寿的那一个(见 TaskEntry::wire_bytes)。引擎在网络线程上直接对它做
      // 整数加法, 不经回调 —— 这条路径每 ~10240 字节走一次, 一次下载几万次。计数器由 shared_ptr
      // 保活, 下载协程即使晚于 Session 的这次调用退出也不会悬垂。
      .wire_meter(t->wire_bytes)
      .on_progress([weak, id, gen](std::uint64_t done, std::uint64_t){
        if(auto s = weak.lock())
          if(auto* e = s->find_alive(id, gen)) e->bytes_done = done;
      })
      // 源统计回写(守卫写法与上面的 on_progress 完全一致: weak.lock() + find_alive 代次校验,
      // 令已删除/已重启新代的任务不被旧代协程回写)。没有这条, known_sources 会永远停在上面那次
      // GETSOURCES 的数字上 —— dl.run() 内部的服务器周期重问 / Kad 周期查源 / SX2 源交换补进来
      // 的源全都发生在 run() 之后, 对 Session 完全不可见, UI 上的"连接数"于是整场下载纹丝不动。
      .on_stats([weak, id, gen](const download::DownloadStats& stats){
        auto s = weak.lock();
        if(!s) return;
        auto* e = s->find_alive(id, gen);
        if(!e) return;
        e->known_sources = stats.known_sources;
        e->active_sources = stats.workers;
        // "连接数"是这一个, 不是 workers —— 见 TaskSnapshot 的字段注释。
        e->connected_peers = stats.connections;
        e->queued_sources = stats.queued;
        e->request_gated_sources = stats.request_gated;
        e->request_gate_deadline = std::chrono::steady_clock::now() + stats.request_gate_remaining;
        // 反封禁相位闸门的等待原因(与 run() 之前那个"没有可用源"等待循环同口径: 非终态,
        // state 不变, 只把原因挂在 error 字段上, 只在原因翻转时发一次事件)。
        // 【判定边界】"一条连接都没有" + "至少一个 worker 被闸门挡住"。
        //   - 为什么要求 connections == 0: 只要还有连接在, 任务对用户就是有动静的(要么在传,
        //     要么在握手), 此刻再告诉他"正在等防封禁间隔"只会让人以为下载被限速了。这条提示
        //     要解释的恰恰是"全场 0 连接 0 速度"那个画面。
        //   - 为什么不要求 queued == 0: 排队中的源同样不占连接名额、同样 0 速度, 而"有人被
        //     闸门挡住"在那种局面下依然是真话(且排队数在 UI 上另有显示, 两条信息不冲突)。
        //     把 queued 也写进条件只会让提示在最需要它的边界上消失。
        //   - 为什么不能靠特征反推: connections==0 && workers>0 这个形状, "全部 worker 在
        //     重连退避"与"被闸门挡住"完全一致, 只有 request_gated 这个显式计数分得开。
        const auto throttled = make_error_code(errc::request_throttled);
        const bool gated_now = stats.connections == 0 && stats.request_gated > 0;
        // 只碰自己这一个原因值: 既不覆盖别的等待原因, 也不误清别人写进去的 error。
        if(gated_now && e->error != throttled) s->set_state(*e, e->state, throttled);
        else if(!gated_now && e->error == throttled) s->set_state(*e, e->state, {});
      });
    if(listener) builder.listener(*listener);
    builder.max_peer_connections(self->cfg.max_peer_connections);   // F6: 并发对端数上限
    // 反封禁记账: 注入 Session 那一份, 使 per-peer 相位跨任务、跨暂停/恢复存活(见 Impl 成员
    // file_requests 的注释)。不注入的话每次 run_task 都会拿到一份全新的空账本 —— 用户点一下
    // "暂停"再点"继续", 就对同一批对端立刻重发一遍 STARTUPLOADREQ。
    builder.file_request_ledger(self->file_requests);
    // 对端信用记账(见 download.hpp Builder::client_credits): 注入 Session 那一份账本 ——
    // 与 UploadQueue 共用同一个 self->credits, 于是"我从谁那里下过多少"与"我给谁传过多少"记在
    // 同一本账上, ClientCredits::score_ratio() 的分子才有值。
    // 【不接这一行的后果】add_downloaded 在生产上一次都不会被调用, 比例式评分的分子恒为 0,
    // 所有对端的分数退化成 1.0 —— 第二批做的整套互惠(排队优先级按 credits 排)在生产上空转,
    // 只有单测能看到它工作。credits 与 self 同寿, self 在 dl.run() 的整个 co_await 期间由本协程
    // 持 shared_ptr 保活, 指针不会悬垂。
    builder.client_credits(&self->credits);
    // P1(.part 参与分享): 把"这些 part 我已经校验过了"登记进 KnownFileDB 的部分文件表, 上传侧
    // 从此对这个 hash 不再答 FILEREQANSNOFIL, 而是发真实位图并供出这些 part(见
    // upload_session.cpp 的 find_shared / servable_range)。
    // 【不接这一行的后果】整条 .part 分享链路是死的: 部分文件表永远为空, find_partial 恒不命中,
    // 我们在活跃 swarm 里对**正在下的那个文件**贡献恒为 0 —— 既减少全网源数, 也拿不到互惠
    // credit, 而对端恰恰就是我们的源。
    // weak 守卫与 on_progress/on_stats 同款; 刻意**不**做 find_alive 的代次校验: 部分分享条目
    // 按 hash(不是任务 id)挂在 db 上, 而位图是单调的 —— 旧代协程迟到的一次登记至多是一个更小
    // 的真子集, 那些字节在盘上同样静止可服务, 不存在误放行。
    builder.on_partial_share([weak](const share::KnownFile& partial){
      if(auto s = weak.lock()) s->db.upsert_partial(partial);
    });
    builder.diag(self->diag);   // 诊断事件落点(见 ed2k/util/diag.hpp); 未配置时为关闭态
    // F1: 全局 UDP 取源的常驻周期腿(见 download.hpp UdpSourceServersProvider 注释)。上面首次
    // 取源时问过一轮已知服务器表, 但那是一次性的 —— 下载跑起来之后其它服务器新登记的源必须靠
    // 这条周期腿才进得来(每台服务器 1300s 一轮的常驻轮询)。provider 每轮重新取"当下"的
    // 服务器表快照(add_server/update_server_met 随时可能改动它), 并就地完成 TCP->UDP 端口换算,
    // 下载层因此不必感知 server.met 的表示。weak 防悬垂: Session 已析构时返回空表, 监督当轮
    // 静默跳过。与 kad_peers_provider 同线程契约(下载协程所在的网络线程)。
    builder.udp_source_servers_provider([weak]() -> std::vector<download::UdpSourceServer>{
      auto s = weak.lock();
      if(!s) return {};
      return udp_source_targets(s->servers.servers, kMaxUdpGlobalSourceServers);
    });
    if(query_node){
      // 周期性 Kad 补源(冷启动修复): source_reask_supervisor 每轮经此 provider 从主路由表取
      // "当下"的最新快照, 而非沿用上面那份一次性快照——主路由表由 kad_run/bootstrap 持续喂大,
      // 启动初期为空、几分钟后变多是常态。provider 在下载协程所在的网络线程被调用, 与既有代码
      // 同线程读主表, 无竞争; weak 防悬垂(Session 已析构/关闭 Kad 时返回空, 监督当轮静默跳过)。
      const auto file_id = kad::KadID::from_bytes(link.hash.bytes());
      builder.kad_network(*query_node)
             .kad_peers(std::move(kad_peers_snapshot))
             .kad_peers_provider([weak, file_id]() -> std::vector<kad::Contact>{
                auto s = weak.lock();
                if(!s || !s->kad) return {};
                return s->kad->routing_table().closest_to(file_id, kad::KBucket::capacity, /*include_unconfirmed=*/true);
              });
    }
    auto dl = builder.build();
    // 对源如实通告自身身份(client_id/登录服务器/监听端口): LowID 时对端走"等我们重连当场
    // 发槽"的 LowID 路径而非回连(NAT 后回连必失败且被静默除名), 见 DownloaderIdentity 注释。
    if(const app::LoginSession* ls = shared_login ? shared_login.get()
                                                  : (owned_login ? &*owned_login : nullptr)){
      dl.set_downloader_identity(download::DownloaderIdentity{
          ls->result.client_id, ls->target.ip, ls->target.port, self->cfg.tcp_port, 0});
    }
    // P2c A8: peer_reask_interval 是第 5 个形参, 必须先显式给出第 4 个(source_reconnect_backoff)
    // 才能定位到它——用其生产默认值 kSourceReconnectBackoff, 与改动前行为一致; 真正新增的是
    // 最后的 self->cfg.peer_reask_interval(生产默认沿用 peer::kReaskInterval, 测试可缩短)。
    // 第 2 个实参是 max_retries(块级 AICH/损坏重试预算, 见 download.cpp pull_blocks_phase 的
    // `if(++retry > max_retries)`), **不是**并发对端数上限 —— 后者是 F6 新增的
    // Builder::max_peer_connections(cfg.max_peer_connections, 默认 20), 已在上面接线。
    auto r = co_await dl.run(self->cfg.task_io_timeout, kBlockRetryBudget,
                             self->cfg.source_reask_interval,
                             download::kSourceReconnectBackoff, self->cfg.peer_reask_interval);

    self = weak.lock(); if(!self) co_return;
    // P1(.part 参与分享): 下载成功即摘掉部分分享条目。**不能等 find_alive**: 任务可能已被
    // cancel()(条目已从 tasks erase), 而部分条目是挂在 db 上按 hash 索引的, 漏摘就永远留在
    // 那里 —— 它指向的路径此后可能被 cancel(remove_files) 删掉, 或被完成后的成品条目覆盖,
    // 于是对端向我们要块时读到的是一个已经不存在/语义不同的文件。
    // 只在**成功**时摘: 失败/暂停留下的 .part 仍然有已校验的 part 可供, 继续分享才是对的
    // (eMule 对暂停中的 partfile 同样保持分享), 那些字节在盘上是静止的(见 KnownFile::
    // available_parts 的单调性论证)。
    if(r) self->db.remove_partial(link.hash);
    t = self->find_alive(id, gen);
    if(t){
      // 无论哪种结局, worker 都已全部退出(run() 的收尾等待保证), 活跃连接数归零。最后一个
      // worker 的 on_stats 通常已经报过 0, 这里只是让三条退出路径都有确定值(例如任务在 run()
      // 收尾期间被 pause 后又被采样到)。
      t->active_sources = 0;
      t->connected_peers = 0;
      t->queued_sources = 0;
      t->request_gated_sources = 0;   // worker 已全部退出, 闸门里不可能还留着人
      if(r){
        t->bytes_done = link.size;
        t->speed_bps = 0;
        self->set_state(*t, TaskState::completed);
      } else if(r.error() == make_error_code(errc::cancelled)) {
        // pause()/cancel() 已设终态并发过事件, 此处不覆盖
        t->speed_bps = 0;
      } else {
        self->set_state(*t, TaskState::failed, r.error());
      }
    }
    // D3: listener(shared_ptr 局部变量)在此随协程帧结束自动析构, 引用计数自动回收, 不需要像
    // 旧的 int 计数那样手动对称递减(覆盖成功/失败/取消全部三种结局, 见上方 listener 创建处注释)。
    self->on_task_coroutine_exit(id);
    co_return;
  }

  // 1s 速度采样循环(差分)。weak_ptr 防悬垂; shutdown 后自然退出。
  static asio::awaitable<void> sampler(std::weak_ptr<Impl> weak){
    for(;;){
      auto self = weak.lock();
      if(!self || self->shutting_down) co_return;
      asio::steady_timer timer(self->rt.context());
      timer.expires_after(std::chrono::seconds(1));
      self.reset();                                    // 等待期间不持有 Impl
      co_await timer.async_wait(asio::use_awaitable);
      self = weak.lock();
      if(!self || self->shutting_down) co_return;
      const auto now = std::chrono::steady_clock::now();
      for(auto& [id, t] : self->tasks){
        if(t.state != TaskState::downloading) continue;
        // 速度差分的数据源是 wire_bytes(线上字节)而非 bytes_done(整块记账), 理由见
        // TaskEntry::wire_bytes 注释。bytes_done 完全不参与速度计算 —— 它是进度的真值,
        // 与速率表是两个概念, 不该被"看起来能省一个字段"合并回去。
        const std::uint64_t wire_now = t.wire_bytes ? *t.wire_bytes : 0;
        if(t.last_sample_time.time_since_epoch().count() != 0){
          auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - t.last_sample_time).count();
          if(ms > 0 && wire_now >= t.last_sample_wire)
            t.speed_bps = (wire_now - t.last_sample_wire) * 1000 / static_cast<std::uint64_t>(ms);
        }
        t.last_sample_wire = wire_now;
        t.last_sample_time = now;
      }
      // 上传总量差分 -> 全局上传速率
      std::uint64_t uploaded_now = 0;
      for(const auto& rec : self->credits.records()) uploaded_now += rec.uploaded;
      if(self->upload_last_sample_time.time_since_epoch().count() != 0){
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now - self->upload_last_sample_time).count();
        if(ms > 0 && uploaded_now >= self->upload_last_sample_bytes)
          self->upload_speed_bps = (uploaded_now - self->upload_last_sample_bytes) * 1000 / static_cast<std::uint64_t>(ms);
      }
      self->upload_last_sample_bytes = uploaded_now;
      self->upload_last_sample_time = now;

      // P0-4 第三块: 周期清逐上传队列。第一批给 UploadQueue 加了 purge(now, max_age), 但生产
      // 代码从来没调过它 —— 一个下线/失联的对端占着队首(它的 UploadSession 协程已经退出, 没有
      // 任何人再碰这条记录), 后面所有排队者永远升不上来, 队列被一条僵尸记录堵死。
      // 阈值 share::kMaxQueueAge(1h) 对齐 eMule MAX_PURGEQUEUETIME; 记录的 last_seen 由 TCP 侧
      // enqueue 与 UDP 侧 find_queued(REASKFILEPING)共同刷新, 老老实实保活的对端不会被误清。
      // 接在采样这条既有定时循环上(与 prune_udp_source_polls 一样, 不为一件小事另起协程)。
      auto purged = self->upload_queue.purge(now);
      if(!purged.empty())
        spdlog::debug("Session: purged {} stale upload queue entrie(s)", purged.size());
      self->prune_source_ask_tables();   // W1-1/W1-2 记账表随任务表收敛(见该函数注释)
    }
  }

  // Kad 常驻协程(static + weak_ptr: Session 析构后挂起协程安全退化为 no-op, 与 run_task/sampler
  // 同构)。先用 nodes.dat 解析出的 seeds 做一次性 bootstrap(填充路由表), 完成后转入 serve_once
  // 常驻循环(应答入站 Kad 请求, 使本节点成为正常网络参与者)。
  // 刻意合并成单协程顺序执行(而非 bootstrap/serve 各自独立 co_spawn): KadNetwork 的 UDP 收包
  // (recv_kad_packet)是无请求/响应 ID 分发的单读者模型——bootstrap()/serve_once() 都直接
  // co_await 同一个 socket 的 recv, 谁在当前时刻发起 recv 谁就拿走下一个到达的数据报。若两者
  // 并发跑在同一个 KadNetwork 实例上, 会互相偷走对方期待的响应包(与 Task 6/7 里
  // server::ServerConnection 必须"单读者"的既有约束同构)。顺序执行从根上避免这个自引入的竞态。
  // 这个 kad_run 协程是本 Session 里唯一持续读取 self->kad 这个 socket 的地方(run_task 刻意
  // 未把 kad 注入 MultiSourceDownload::Builder, 见 run_task 内注释), 因此整个 Kad 子系统在任意
  // 时刻只有一个 socket 读者, 严格单读者、零竞态。
  // K6 余留: 引导用的一次性预算(1500ms)在第一批加了分批节流(每批 3 个 seed、每批片 300ms,
  // 见 kad/network.cpp k_bootstrap_batch/k_bootstrap_batch_slice)之后, 一轮只覆盖种子表前
  // **约 15 条**。而 nodes.dat 常有几百条, 且是按写入顺序保存的 —— 排在最前的往往是最老、最可能
  // 已经下线的那批。它们全部超时 = 路由表恒空 = 整个进程生命周期里 Kad 取源永远不启动。
  // 因此引导必须是**可重复**的: 路由表不足时每 30 秒再引导一轮(下一轮换下一片种子), 而不是
  // 开机试一次就算数。
  static constexpr std::size_t kBootstrapSeedSlice = 15;                 // 与一轮 1500ms 预算的覆盖量对齐
  static constexpr std::chrono::seconds kBootstrapRetryInterval{30};     // 路由表不足时的重引导节流
  // 外网 UDP 端口重探周期。取分钟级而不是秒级: 这个值只在 NAT 映射漂移时才会变, 探得太勤纯粹是
  // 给对端添噪声(eMule 侧同样只在防火墙自检那条线上偶发地问)。
  static constexpr std::chrono::minutes kExternalPortProbeInterval{15};

  static asio::awaitable<void> kad_run(std::weak_ptr<Impl> weak, std::vector<kad::Contact> seeds){
    auto self = weak.lock();
    if(!self || self->shutting_down || !self->kad) co_return;
    // 逐片消费种子, 直到路由表非空或种子用尽。片与片之间的 30s 节流窗口**不空转**: 用
    // serve_once 短超时轮询顶上 —— 既守住"同一时刻只有一个 Kad socket 读者"的铁律(bootstrap 与
    // serve_once 都直接 co_await 同一个 socket 的 recv, 见本函数原注释), 又让我们在等下一片的
    // 期间照常应答入站请求; 更重要的是 serve_once 认得 kad2_bootstrap_res(network.cpp:1113),
    // 上一片里迟到的引导应答会在这个窗口里被收进路由表, 不会白白丢掉。
    std::size_t cursor = 0;
    for(;;){
      if(cursor < seeds.size()){
        const auto take = std::min(kBootstrapSeedSlice, seeds.size() - cursor);
        auto slice = std::span<const kad::Contact>(seeds.data() + cursor, take);
        auto bootstrapped = co_await self->kad->bootstrap(slice, std::chrono::milliseconds(1500));
        (void)bootstrapped;   // 失败(全部超时)不致命: 下一片继续, serve_once 也能被动学到联系人
        cursor += take;
        self = weak.lock();
        if(!self || self->shutting_down || !self->kad) co_return;
      }
      if(cursor >= seeds.size()) break;                        // 种子用尽: 转入常驻 serve 循环
      if(self->kad->routing_table().size() > 0) break;          // 已经引导成功, 剩余种子不必再试
      // 30s 节流窗口(用 serve_once 顶着走)
      const auto until = std::chrono::steady_clock::now() + kBootstrapRetryInterval;
      while(std::chrono::steady_clock::now() < until){
        auto served = co_await self->kad->serve_once(std::chrono::milliseconds(2000));
        (void)served;
        self = weak.lock();
        if(!self || self->shutting_down || !self->kad) co_return;
        if(self->kad->routing_table().size() > 0) break;        // 被动学到联系人也算引导成功
      }
      if(self->kad->routing_table().size() > 0) break;
    }
    self = weak.lock();
    if(!self || self->shutting_down || !self->kad) co_return;

    // 我方外网 UDP 端口只能从别人嘴里问出来: KADEMLIA2_PING 的应答(PONG)载荷里带的就是对端
    // **看到的**我方源端口。不问的话 external_udp_port_ 恒为 nullopt, 于是 KADEMLIA2_FIREWALLUDP
    // 的判定退化成"只比本地绑定端口" —— NAT/端口映射之后那个比较必然不等, 我方永远自判 firewalled,
    // 等于主动把自己从 Kad 的可达节点集合里摘掉。
    // 节律: 引导成功后先探一次(此时刚学到一批联系人), 之后每 kExternalPortProbeInterval 重探 ——
    // NAT 映射会过期/漂移, 一次性探测的结论撑不了一整个会话。探测失败(对端不应答/超时)不致命,
    // 下一轮再来; 挑联系人时优先已验证的, 拿不到就跳过本轮。
    auto probe_external_port = [](std::shared_ptr<Impl>& s) -> asio::awaitable<void> {
      auto peers = s->kad->routing_table().closest_to(s->kad->self_contact().id,
                                                      kad::KBucket::capacity);
      if(peers.empty()) co_return;
      (void)co_await s->kad->probe_external_udp_port(peers.front(), std::chrono::milliseconds(3000));
    };
    co_await probe_external_port(self);
    self = weak.lock();
    if(!self || self->shutting_down || !self->kad) co_return;
    auto next_probe = std::chrono::steady_clock::now() + kExternalPortProbeInterval;

    for(;;){
      // self 在 co_await 期间保持存活(持有额外 shared_ptr 引用), 保证 self->kad 指向的
      // KadNetwork 不会被析构; shutdown() 会调用 kad->close() 促使 recv 尽快因 socket 关闭
      // 而返回错误, 不会无限期挂起到 Impl 引用计数归零才被回收。
      auto served = co_await self->kad->serve_once(std::chrono::milliseconds(2000));
      (void)served;       // 超时/解析失败/socket 已关闭都继续下一轮
      self = weak.lock();
      if(!self || self->shutting_down || !self->kad) co_return;   // Session 已析构/正在关闭
      if(std::chrono::steady_clock::now() >= next_probe){
        co_await probe_external_port(self);
        self = weak.lock();
        if(!self || self->shutting_down || !self->kad) co_return;
        next_probe = std::chrono::steady_clock::now() + kExternalPortProbeInterval;
      }
    }
  }

  // 单个入站上传会话(weak_ptr 模式)。P1 统一入站分诊后, 上传连接不再来自独立的 accept 循环,
  // 而是 InboundListener 的 upload sink 投递(set_shared_dirs 里注册): 分诊器已完成明文/混淆
  // 判定并读过对端 HELLO(帧在连接的预读缓存里), UploadSession::handshake 照常收包, 无感。
  // 附带修复: 旧 accept 循环把裸 socket 直接交给 UploadSession, 混淆入站上传从未被支持过 ——
  // 分诊器统一做混淆握手后, 加密对端现在同样能到达上传路径。
  // self 在 co_await session.run(...) 期间保持存活(持有额外 shared_ptr 引用, 与 kad_run 同款),
  // 保证 self->db/upload_queue/credits(UploadSession 以引用/指针持有)在本协程收尾前不被析构。
  // peer_hello 非空 = 这条连接是**我方拨出并已完成发起方握手**的(S3 服务器回调通道, 见
  // run_callback_dial): 走 UploadSession::run_after_handshake 跳过接受方握手, 其余处理完全同路。
  static asio::awaitable<void> run_upload(std::weak_ptr<Impl> weak, peer::C2CConnection conn,
                                          std::optional<peer::HelloInfo> peer_hello = std::nullopt){
    auto self = weak.lock();
    if(!self || self->shutting_down || !self->sharing_active) co_return;
    ++self->active_uploads;
    {
      // P2c A8: 只有 share_udp_ 真正绑定成功时才通告一个会响应的 udp_port——否则如实通告 0
      // (对端优雅降级为纯 TCP 被动等待, 见 default_mule_info() 里对称的注释)。
      auto l = self->listener_weak.lock();
      const std::uint16_t udp_port = self->share_udp_ && l ? l->local_port() : std::uint16_t{0};
      // U3: 第 6 个实参此前恒为 nullptr(限速链路整条未接线, 见 SessionConfig::upload_limit_bps)。
      // 传的是 Impl 那**一个**共享实例, 不是 per-session 新建 —— 限速必须是全局口径。
      share::UploadSession session(std::move(conn), self->db, self->hello_info(),
                                   self->rt.disk_executor(), &self->upload_queue,
                                   &self->upload_throttler, &self->credits,
                                   udp_port);
      // F5: 把"我见过谁"的登记表接进来 —— 每个向我们索取某个分享文件的对端都会被记成该文件的
      // 一个源, 我方回答别人 OP_REQUESTSOURCES2 时才有内容可答(此前 KnownFileDB::add_source 在
      // 生产代码里从未被调用, 我们的源交换答复恒为空: 只索取、不回馈)。clients 与 db 同属
      // Impl, 生命周期覆盖本会话(self 是 shared_ptr, 持有到 run() 返回)。
      session.set_client_list(&self->clients);
      if(peer_hello){
        (void)co_await session.run_after_handshake(std::move(*peer_hello), std::chrono::seconds(60));
      } else {
        (void)co_await session.run(std::chrono::seconds(60));
      }
    }
    self = weak.lock();
    if(self) --self->active_uploads;
    co_return;
  }

  // S3: 应答服务器转达的回调请求(OP_CALLBACKREQUESTED, src/server/connection.cpp 解码为
  // CallbackRequestedEvent)。语义: "有个 HighID 客户端要你回连 ip:port"。
  //
  // 【方向 —— 这一步最容易搞反】我们是**发起方**: 主动 TCP 连出去, 由我们先发 OP_HELLO, 对端回
  // OP_HELLOANSWER。而 share::UploadSession::handshake() 是**接受方**语义(先 recv 一个 HELLO 再
  // 回 HELLOANSWER, 见 src/share/upload_session.cpp:228-243), 因此拨出去的这条连接**不能**直接
  // 丢给 run_upload —— 那样 UploadSession 会等一个永远不会来的 HELLO 直到超时。
  // 对照: eMule CServerSocket 收到 OP_CALLBACKREQUESTED 后 new 一个 CUpDownClient 并 TryToConnect(),
  // 连上后在 ConnectionEstablished() 里发 HELLO。
  //
  // 【闭环】连出去 → 发 HELLO / 收 HELLOANSWER(handshake_with_mule_info)→ 把连接连同解出的对端
  // 身份交给 run_upload 的 run_after_handshake 分支。上一版到握手为止就 close(), 即"拨出去了但
  // 没人接管": 我方 LowID 时每一个 HighID 请求方(以及排队轮到我们领上传槽的那一方)看到的仍然是
  // 一条握完手就断的连接。
  static asio::awaitable<void> run_callback_dial(std::weak_ptr<Impl> weak, IPv4 ip, std::uint16_t port){
    auto self = weak.lock();
    if(!self || self->shutting_down) co_return;
    if(port == 0) co_return;                       // 服务器给了个不可用端点: 丢弃
    if(self->callback_dials_inflight >= kMaxCallbackDials){
      spdlog::warn("Session: dropping server callback request to {} (already {} dials in flight)",
                   diag_fmt::ipport(ip, port), self->callback_dials_inflight);
      co_return;
    }
    ++self->callback_dials_inflight;
    [[maybe_unused]] CallbackDialSlot slot{weak};  // 所有退出路径自动归还名额(纯 RAII, 不再引用)
    const auto timeout = self->cfg.task_io_timeout;
    const auto hello = self->hello_info();
    // 通告的 mule 能力与上传侧 EMULEINFOANSWER 一致: 默认构造的 MuleInfo 就是那份不变量
    // (udp_version=4 / extended_requests_version=0, 见 c2c_messages.hpp MuleInfo 的注释),
    // 只补一个真实可达的 udp_port。
    peer::MuleInfo mule;
    {
      auto l = self->listener_weak.lock();
      mule.udp_port = self->share_udp_ && l ? l->local_port() : std::uint16_t{0};
    }
    peer::C2CConnection conn(self->rt.executor());
    // self 在整个拨号期间保持存活(持有额外 shared_ptr 引用), 与 run_upload/kad_run 同款: 保证
    // conn 用的执行器与 diag 落点在本协程收尾前不被析构。代价是 Session 析构最多被本协程多拖
    // 一个 timeout —— shutdown() 已置 shutting_down, 下面每个 co_await 之后都会检查并提前退出。
    // 明文拨号: CallbackRequestedEvent 只带 ip/port, 服务器没有转达对端的 crypt options
    // (decode_callback_requested 也不解析该字段), 无从判断是否该发起混淆握手 —— 取影响面最小的一侧。
    auto cr = co_await conn.connect(ip, port, timeout);
    if(self->shutting_down) co_return;
    if(!cr){
      self->diag.debug(diag_cat::peer, [&]{
        return fmt::format("callback dial to {} failed: {}", diag_fmt::ipport(ip, port),
                           diag_fmt::ec(cr.error()));
      });
      co_return;
    }
    auto hs = co_await conn.handshake_with_mule_info(hello, mule, timeout);
    if(self->shutting_down) co_return;
    if(!hs){
      self->diag.debug(diag_cat::peer, [&]{
        return fmt::format("callback handshake with {} failed: {}", diag_fmt::ipport(ip, port),
                           diag_fmt::ec(hs.error()));
      });
      co_return;
    }
    // S3 领槽闭环: 把已完成发起方握手的连接交给上传处理路径。UploadSession::run() 不能用(它是
    // 接受方语义, 会等一个永远不会来的 HELLO), 走本批为此新增的 run_after_handshake —— 用刚从
    // HELLOANSWER 拿到的对端身份填 peer_, 直接进消息循环。
    // 【另起协程而不是就地 co_await】上传会话可以持续几分钟, 就地等会把 CallbackDialSlot 的名额
    // (kMaxCallbackDials=8)一直占着, 之后真正的拨号请求会被误判成"拨号拥塞"而丢弃。交给
    // run_upload 之后本协程立刻退出, slot 随即归还, 与 P1 入站分诊 sink 的"立即移交独立协程"同款。
    self->diag.info(diag_cat::peer, [&]{
      return fmt::format("callback dial to {} handshaked (peer '{}'), handing over to upload session",
                         diag_fmt::ipport(ip, port), hs->hello.nickname);
    });
    asio::co_spawn(self->rt.context(), run_upload(weak, std::move(conn), hs->hello), asio::detached);
    co_return;
  }

  // P2c A8/A7: 入站 UDP reask 应答循环(weak_ptr + 短超时轮询退出检查模式,
  // 见该函数注释)。share_udp_ 全程只有本协程一个读者独占 recv_from, 不存在并发读同一 UDP
  // socket 的问题(与 InboundListener::accept_matched 修复前要根治的那一类问题同源, 这里从一
  // 开始就只有单一读者, 不需要 D1 式的等待者分发)。每个数据报同步处理完再收下一个——reask 往返
  // 本身极轻量(查表 + 回一个几字节的包), 不需要为并发应答专门拆协程。
  static asio::awaitable<void> udp_reask_loop(std::weak_ptr<Impl> weak){
    for(;;){
      auto self = weak.lock();
      if(!self || self->shutting_down || !self->sharing_active || !self->share_udp_) co_return;
      auto received = co_await self->share_udp_->recv_from(std::chrono::seconds(1));
      self = weak.lock();
      if(!self || self->shutting_down || !self->sharing_active || !self->share_udp_) co_return;
      if(!received) continue;   // 超时/瞬时错误: 继续下一轮轮询(借此重新检查停止条件)
      auto& [pkt, sender] = *received;
      if(pkt.protocol != net::proto::eMule || pkt.opcode != peer::op::REASKFILEPING) continue;
      auto hash = peer::decode_reask_file_ping(pkt.payload);
      if(!hash) continue;                        // 畸形载荷: 静默丢弃(UDP 无连接, 不值得为此中断循环)
      if(!sender.address().is_v4()) continue;
      const auto sender_ip = IPv4::from_host(sender.address().to_v4().to_uint());
      // W3-2: 三分应答, 对齐 eMule/aMule 处理 OP_REASKFILEPING 的分支结构。
      //  (1) 这个文件我方根本没有(完整表与部分文件表都查不到)→ OP_FILENOTFOUND, 让对端把我们
      //      从该文件的源表里剔除, 别再周期性空打我方 UDP 口。
      //  (2) 发送者在我方等待队列里 → OP_REASKACK + 当前排名。
      //  (3) 不在队列里, 但队列还有位置 → **不作答**。修复前这里一律答 QUEUEFULL, 而 QUEUEFULL
      //      的语义是"你还在我队列里, 只是暂时没槽": 对端据此继续被动等一个不会到来的晋升, 而
      //      **不会**回头用 TCP 重新入队。落空的真实含义恰恰相反——"你根本不在我队列里"。不作答
      //      让对端的 UDP re-ask 超时并回落到 TCP 重新请求, 那是我方唯一能把它重新拉进队列的通路。
      //  (4) 队列真的满了(达到 cfg.max_upload_queue_length)→ 才答 QUEUEFULL, 此时它就是字面意思。
      // eMule 的 UDP 命名空间里 0x92 是 OP_FILENOTFOUND(TCP 侧同一个字节是 OP_MULTIPACKET, 两者
      // 靠传输层区分), 因此这里不复用 peer::op:: 里那个按 TCP 语义命名的常量。
      constexpr std::uint8_t kUdpFileNotFound = 0x92;
      const bool have_file = self->db.find(*hash) != nullptr || self->db.find_partial(*hash) != nullptr;
      net::Packet ans;
      ans.protocol = net::proto::eMule;
      if(!have_file){
        ans.opcode = kUdpFileNotFound;
      } else if(auto user_hash = self->upload_queue.find_queued(sender_ip, *hash)){
        ans.opcode = peer::op::REASKACK;
        // F4 (P0): 我方在 HELLO(CT_EMULE_MISCOPTIONS1)与 EMULEINFOANSWER(ET_UDPVER)里通告 UDP v4,
        // 对端就按 v4 解析这个应答 —— 排名前面必须先有一段 part 状态(aMule
        // ClientUDPSocket.cpp:214-222)。修复前只回 2 字节裸排名, 对端把排名当成 part 计数,
        // 再从越界处读排名 => 排队保活对真实 eMule/aMule 下载方形同虚设。
        // 位图必须与 TCP 侧 OP_FILESTATUS 发出的那份**一致**: 部分文件(正在下载中、只有若干 part
        // 通过 MD4)发真实位图, 完整文件才发空位图(= aMule 的 `else WriteUInt16(0)` 分支)。
        // 恒发空位图意味着"整份我都有", 排在队列里等一个部分文件的对端据此来要我们没有的区间,
        // 白跑一趟再吃一发 OP_OUTOFPARTREQS。
        const auto* partial = self->db.find_partial(*hash);
        ans.payload = peer::encode_reask_ack_v4(partial ? partial->available_parts : std::vector<bool>{},
                                                self->upload_queue.rank(*user_hash));
      } else if(self->upload_queue.queue_full()){
        ans.opcode = peer::op::QUEUEFULL;
      } else {
        continue;   // 不在队列且队列还有位置: 不作答, 迫使对端走 TCP 重新入队(见上)
      }
      (void)co_await self->share_udp_->send_to(sender, ans);
    }
  }

  TaskSnapshot snapshot(const TaskEntry& t) const {
    TaskSnapshot s;
    s.id = t.id; s.name = t.link.name; s.hash = t.link.hash;
    s.total_size = t.link.size; s.bytes_done = t.bytes_done; s.speed_bps = t.speed_bps;
    s.known_sources = t.known_sources; s.active_sources = t.active_sources;
    s.connected_peers = t.connected_peers; s.queued_sources = t.queued_sources;
    // 倒计时现算(理由见 TaskEntry::request_gate_deadline)。截止时刻已过但闸门尚未被引擎撤销
    // (上报还在路上)时钳到 0, 不让它变成一个巨大的负数换算值。
    s.request_gated_sources = t.request_gated_sources;
    if(t.request_gated_sources > 0){
      const auto now = std::chrono::steady_clock::now();
      s.request_gate_remaining = now >= t.request_gate_deadline
          ? std::chrono::milliseconds::zero()
          : std::chrono::duration_cast<std::chrono::milliseconds>(t.request_gate_deadline - now);
    }
    s.state = t.state; s.error = t.error;
    s.out_path = t.out_path;
    return s;
  }
};

Session::Session(net::IoRuntime& rt, SessionConfig cfg)
  : impl_(std::make_shared<Impl>(rt, std::move(cfg))) {
  asio::co_spawn(rt.context(), Impl::sampler(impl_->weak_from_this()), asio::detached);
  if(impl_->kad){
    // nodes.dat 不存在/解析失败(首次运行/损坏)时 seeds 为空; Impl::kad_run 内部的 bootstrap()
    // 对空 seeds 会快速返回失败, 不阻塞 Session 可用, 随后仍进入 serve_once 常驻循环。
    std::vector<kad::Contact> seeds;
    auto nodes_bytes = read_file_bytes(impl_->cfg.data_dir / "nodes.dat");
    if(auto parsed = kad::parse_nodes_dat(nodes_bytes)) seeds = std::move(*parsed);
    asio::co_spawn(rt.context(), Impl::kad_run(impl_->weak_from_this(), std::move(seeds)), asio::detached);
  }
}

Session::~Session(){ shutdown(); }

void Session::shutdown() noexcept {
  if(!impl_ || impl_->shutting_down) return;   // 幂等: shutting_down 已 true 时不重复处理
  impl_->shutting_down = true;
  for(auto& [id, t] : impl_->tasks) if(t.stop) *t.stop = true;
  // I2: 主动关闭服务器 socket, 促使挂起在 connect_server 初始快照窗口(或前台请求 search/
  // get_sources 等)里的 recv 尽快以错误唤醒返回, 不必等到超时 Impl 才被释放。这里只调用
  // close()(而非完整的 disconnect_server_internal()): shutdown() 是 noexcept 且在析构路径上
  // 被调用, 不适合在此处 emit 事件(调用用户 handler 可能抛出)。
  if(impl_->login) impl_->login->conn.close();
  // 独立轮换登录的连接同理 —— 而且比上面那条更要紧: 它们各自挂着一个常驻空闲读者, 不关 socket
  // 的话那条读循环会一直持着请求门闸挂在 receive_events 里, 一路活到 io_context 析构; 那时
  // shutdown_services 已先释放 channel 上排队的 op, 帧销毁触发的 ~ServerRequestGate -> try_send()
  // 就会写进已释放的内存。close() 让 recv 立刻以错误返回, 读循环在 io_context 还活着的时候正常退场。
  for(auto& weak_login : impl_->owned_logins){
    if(auto owned = weak_login.lock()) owned->conn.close();
  }
  // 同理关闭 Kad UDP socket, 促使 kad_run 里挂起的 bootstrap/serve_once recv 尽快因 socket
  // 已关闭而返回错误(而非等到超时); 随后落盘当前路由表联系人到 nodes.dat, 供下次启动做种子
  // 引导。persist_nodes_dat 内部已用 std::error_code/spdlog::warn 处理失败, 不抛异常, 满足
  // shutdown() 的 noexcept 约束。
  if(impl_->kad){
    impl_->kad->close();
    impl_->persist_nodes_dat();
  }
  // 同理主动关闭统一入站 listener(下载回调 + 分享上传共用, P1), 促使其内部的常驻 accept 循环
  // 与在途分诊协程尽快因 acceptor/socket 已关闭而收尾, 等待中的 waiter 立即被唤醒。
  if(auto l = impl_->listener_weak.lock()) l->close();
  // P2c A8: 同理主动关闭 UDP reask 应答 socket, 促使 udp_reask_loop 挂起的 recv_from 尽快因 socket
  // 已关闭而返回错误唤醒退出。
  if(impl_->share_udp_) impl_->share_udp_->close();
}

std::uint64_t Session::add_download(const Ed2kFileLink& link, const std::filesystem::path& save_dir){
  if(link.size == 0 || link.name.empty()) return 0;
  TaskEntry t;
  t.id = impl_->next_id++;
  t.link = link;
  t.out_path = save_dir / link.name;
  auto id = t.id;
  impl_->tasks.emplace(id, std::move(t));
  impl_->emit(TaskStateEvent{id, TaskState::queued, {}, 0, link.size});
  impl_->pump();
  return id;
}

bool Session::pause(std::uint64_t id){
  auto it = impl_->tasks.find(id);
  if(it == impl_->tasks.end()) return false;
  auto& t = it->second;
  // 尚未启动的排队任务直接改状态即可, 无需置停标志
  if(t.state == TaskState::queued){ impl_->set_state(t, TaskState::paused); return true; }
  if(t.state != TaskState::connecting && t.state != TaskState::downloading) return false;
  if(t.stop) *t.stop = true;         // 通知 run_task/下载协程尽快退出(errc::cancelled 分支不覆盖终态)
  t.speed_bps = 0;
  t.active_sources = 0;              // 协程还在排空, 但已不该再向用户展示活跃连接数
  t.connected_peers = 0; t.queued_sources = 0; t.request_gated_sources = 0;
  impl_->set_state(t, TaskState::paused);
  return true;
}

bool Session::resume(std::uint64_t id){
  auto it = impl_->tasks.find(id);
  if(it == impl_->tasks.end()) return false;
  auto& t = it->second;
  if(t.state != TaskState::paused && t.state != TaskState::failed) return false;
  ++t.generation;                       // 旧代协程若仍在收尾, 其回写全部作废
  t.stop.reset();
  t.error = {};
  t.last_sample_time = {};
  // 测速基线与计数器当前值对齐: last_sample_time 清零后第一次采样只建基线不算速度, 但显式对齐
  // 仍是必要的 —— 否则若将来有人改动采样器的首帧处理, 恢复后的第一个窗口会把"整个暂停期间"
  // 算成一次巨大的速率尖峰。
  t.last_sample_wire = t.wire_bytes ? *t.wire_bytes : 0;
  // 暂停恢复宽限(见 FileRequestLedger::grant_resume_grace): 影子分在安全区的冷却中对端相位
  // 提前放行, 恢复后第一轮文件请求立即可发。冷门资源(全部源都在冷却中)修复前要干等满剩余
  // 相位(最长 600s), 表象是恢复后整段 0 连接 0 速度外加"防封禁间隔"倒计时。账本是 Session 级
  // 全局的, 宽限也全局授予 —— 其它任务与本任务共享的对端一并受惠, 分数护栏对谁都一样。
  impl_->file_requests->grant_resume_grace();
  impl_->set_state(t, TaskState::queued);
  // F4: pump() 自身会跳过"该 id 仍有在途协程"的任务(见 pump() 内注释), 因此这里的调用只在旧代
  // 协程确已退出时才真正拉起新一代; 否则任务留在 queued, 由最后一个在途协程退出时的
  // on_task_coroutine_exit → finish_slot → pump() 接力启动。绝不能在此处绕过该门闸直接起协程:
  // 两代并存会各写各的 PartFile/.part.met, 互相覆盖并制造 met 与数据文件的分歧。
  impl_->pump();
  return true;
}

bool Session::cancel(std::uint64_t id, bool remove_files){
  auto it = impl_->tasks.find(id);
  if(it == impl_->tasks.end()) return false;
  auto& t = it->second;
  // 用"是否有在途协程"而非可见状态判断: paused 态旧协程可能仍未排空(仍占着文件句柄),
  // 若只看 state==connecting/downloading 会误判 paused 为"已停"。用 Impl 级计数(而非
  // TaskEntry 布尔)是因为 pause→resume 竞态下同一 id 可能有新旧两代协程同时在途,
  // 布尔会被后到的一代覆盖导致误判; 计数能正确反映"是否所有代都已退出"。
  const bool has_inflight = (impl_->inflight.count(id) && impl_->inflight[id] > 0);
  if(t.stop) *t.stop = true;
  impl_->set_state(t, TaskState::cancelled);
  // P1(.part 参与分享): 任务被移除 = 这份 .part 不再由我们维护, 部分分享条目必须同步摘掉。
  // 尤其是 remove_files 的情形: 条目留着而文件被删, 对端向我们要块时只会拿到读盘失败, 我们
  // 在它眼里就是一个会答应供块却给不出数据的坏源。**放在 erase(it) 之前** —— hash 存在
  // TaskEntry 里, 之后就取不到了。
  impl_->db.remove_partial(t.link.hash);
  if(remove_files){
    std::vector<std::filesystem::path> files{
      t.out_path,
      std::filesystem::path(t.out_path.string() + ".part.met")};
    if(has_inflight){
      impl_->pending_remove[id] = std::move(files);      // 协程退出后删(此刻句柄未释放)
    } else {
      for(const auto& p : files){ std::error_code ec; std::filesystem::remove(p, ec); }
    }
  }
  impl_->tasks.erase(it);
  return true;
}

std::optional<TaskSnapshot> Session::query(std::uint64_t id) const {
  auto it = impl_->tasks.find(id);
  if(it == impl_->tasks.end()) return std::nullopt;
  return impl_->snapshot(it->second);
}

std::vector<TaskSnapshot> Session::query_all() const {
  std::vector<TaskSnapshot> out;
  out.reserve(impl_->tasks.size());
  for(const auto& [id, t] : impl_->tasks) out.push_back(impl_->snapshot(t));
  return out;
}

void Session::set_event_handler(std::function<void(const SessionEvent&)> handler){
  impl_->handler = std::move(handler);
}

asio::awaitable<tl::expected<server::LoginResult, std::error_code>>
Session::connect_server(std::optional<app::ServerTarget> target){
  // UAF 修复: 本方法跨越多次 co_await(login_with_rotation + 快照窗口内的多轮 receive_events),
  // 若中途 Session 被销毁(如调用方 quit/切账号), 隐式捕获的 this 会在挂起恢复后变成悬垂指针。
  // 与 run_task/sampler 同构: 只经 weak_ptr 访问 Impl, 每个 co_await 之后都重新 lock() 并判空;
  // lock() 成功期间 self 持有一份额外的 shared_ptr 引用, 足以让 Impl(及其里面的连接)在本协程
  // 收尾前不被析构, 即使 Session 本体已经先行销毁。
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));   // 理论上入口处必然存活, 仅防御
  self->disconnect_server_internal();      // 先清掉旧连接(幂等), 保证只有一个存活连接
  // I1: 在挂起(co_await login_with_rotation)之前就占用本次连接尝试的代次。若挂起期间又有
  // 一次更晚的 connect_server()/disconnect_server() 调用抢先执行, 它会继续推进
  // server_generation; 本次恢复后发现代次已不匹配, 即可判定"被抢先", 从而丢弃自己刚建立的
  // 连接而不覆盖 self->login, 避免两次并发 connect_server 都各自 std::move 进 login 导致
  // 静默丢弃前一个连接、绕过"先 close 再 reset"的次序。
  const auto gen = ++self->server_generation;
  auto ex = self->rt.executor();
  // 登录前先把动态 IP 服务器(server.met DynIp tag)的域名解析回填, 理由见
  // Impl::resolve_dynamic_servers。整步最坏 kMaxDynIpResolves * kDynIpResolveTimeout, 且只在表里
  // 真有这类条目时才发生一次 DNS 往返; 失败静默跳过, 不影响本次登录。
  co_await Impl::resolve_dynamic_servers(weak);
  self = weak.lock();
  if(!self || self->shutting_down) co_return tl::unexpected(make_error_code(errc::cancelled));
  if(self->server_generation != gen) co_return tl::unexpected(make_error_code(errc::cancelled));
  auto lg = co_await app::login_with_rotation(ex, self->server_met_bytes,
                                              target ? target : self->cfg.server_override,
                                              self->login_params(), self->cfg.per_server_timeout);
  self = weak.lock();
  if(!self || self->shutting_down) co_return tl::unexpected(make_error_code(errc::cancelled));
  if(self->server_generation != gen){
    // 本次尝试已被更晚的调用抢先: 关闭刚建立的连接(若登录成功), 不写入 login, 直接返回。
    if(lg) lg->conn.close();
    co_return tl::unexpected(make_error_code(errc::cancelled));
  }
  // 埋点(问题 1 的前置): 登录结果决定后面一切 —— LowID 会让所有 LowID 源不可达、也让别人无法
  // 回连我们。一次连接一条, info 级。
  if(!lg){
    self->diag.warn(diag_cat::server, [&]{
      return fmt::format("server login failed: {}", diag_fmt::ec(lg.error()));
    });
    co_return tl::unexpected(lg.error());
  }
  self->diag.info(diag_cat::server, [&]{
    return fmt::format("server login ok: {} high_id={} client_id={}",
                       diag_fmt::ipport(lg->target.ip, lg->target.port), lg->result.high_id,
                       lg->result.client_id);
  });
  auto result = lg->result;                 // 先取值, 避免 move 之后再读悬空成员
  // P3: 登录窗口(订阅还没建立)内服务器推来的文本消息 —— "server full"/"you are banned"/
  // "requires eMule 0.50+" 全在这里, 此前一律静默丢弃(见 server::LoginResult::messages)。
  for(const auto& text : result.messages){
    self->diag.info(diag_cat::server, [&]{ return fmt::format("server message: {}", text); });
  }
  self->login = std::make_shared<app::LoginSession>(std::move(*lg));

  self->server_state = ServerStateEvent{};
  self->server_state.connected = true;
  self->server_state.high_id = result.high_id;
  // C2: 这里的 ip/port 只是"请求连接的目标"占位值——login_with_rotation 内部会在该目标失败时
  // 故障转移到 server.met/内建 fallback 里的其它服务器, 实际连上的可能是另一个地址。真正权威
  // 的地址以下面 on_event 收到的 ServerIdentEvent(服务器自报的 ip/port/name)为准并会覆盖。
  if(target){ self->server_state.ip = target->ip; self->server_state.port = target->port; }
  else if(self->cfg.server_override){
    self->server_state.ip = self->cfg.server_override->ip;
    self->server_state.port = self->cfg.server_override->port;
  }

  // ServerStatusEvent(users/files) 与 ServerIdentEvent(name+ip+port, 服务器自报的真实身份)
  // 合并进 server_state 并转发为 SessionEvent。回调本身已经是 weak_ptr 驱动(与本方法体无关的
  // 独立生命周期), 直接复用上面拿到的 weak, 不必再派生一次。
  self->snapshot_ident_seen = false;
  self->server_sub = self->login->conn.on_event(
    [weak](const server::ServerEvent& ev){
      auto s = weak.lock();
      if(!s) return;
      if(auto* status = std::get_if<server::ServerStatusEvent>(&ev)){
        s->server_state.users = status->users;
        s->server_state.files = status->files;
        s->emit(s->server_state);
      } else if(auto* ident = std::get_if<server::ServerIdentEvent>(&ev)){
        s->server_state.name = ident->name;
        s->server_state.ip = ident->ip;      // C2: 用服务器自报地址覆盖占位的 target/override
        s->server_state.port = ident->port;
        s->snapshot_ident_seen = true;
        s->emit(s->server_state);
      } else if(auto* cb = std::get_if<server::CallbackRequestedEvent>(&ev)){
        // S3: 入站 OP_CALLBACKREQUESTED 此前**全仓库没有任何消费者** —— 帧被解码、被 dispatch,
        // 然后掉进地上。后果: 我方 LowID 时, 任何 HighID 对端(要下我们分享的文件, 或是排队轮到
        // 我们领上传槽的那一方)请求回调都石沉大海。回调必须**立即主动拨号**(eMule 语义), 而
        // 本回调运行在网络线程上的 dispatch_push 里, 绝不能在这里阻塞 —— 交给独立协程。
        if(s->shutting_down) return;
        asio::co_spawn(s->rt.context(), Impl::run_callback_dial(weak, cb->ip, cb->port),
                       asio::detached);
      } else if(auto* cf = std::get_if<server::CallbackFailedEvent>(&ev)){
        // P3: OP_CALLBACK_FAIL —— "你要回调的那个 LowID 客户端联系不上"。真正的消费者是
        // src/download/download.cpp 的 await_lowid_callback: 它按 client_id 订阅同一条连接的
        // 事件流, 与 accept 竞速, 收到即当场放弃该源(省下一整个 accept 超时); 接线点是同文件
        // fetch_hashset 的 LowID 分支与 peer_worker 里的同款等待。
        // 这里只是如实记一条, 让"源看着有却一个都用不上"能在日志里被归因到服务器侧。
        s->diag.debug(diag_cat::server, [&]{
          return fmt::format("server reported callback failure for client_id {}", cf->client_id);
        });
      }
    });

  self->emit(self->server_state);   // 先 emit 一次 connected=true(占位地址), 让调用方尽快感知已连接

  // 方案 C: 不再启动常驻 receive_loop——Task 6 的常驻推送监听与 search()/get_sources() 等前台
  // 请求共用同一条连接时会并发调用 conn.recv(), 而 asio 不允许对同一 socket 并发发起读操作;
  // 曾尝试用 owner/waiter 解复用修复(见历史提交), 但 Opus 审查发现服务器掉线时挂起的等待者
  // 会在已析构对象上恢复(UAF), 且 eD2k 响应帧不带请求 ID, 并发同 opcode 请求会互相错投。
  // 根治方式是回到"单读者"模型: 一条连接任意时刻至多一个协程读取。
  // 因此这里只在 login 成功后同步读一个短窗口(<= per_server_timeout 且 <= 2s), 尽量捕获服务器
  // 紧跟着 login 应答(IDCHANGE)发来的 SERVERSTATUS/SERVERIDENT 初始快照(经上面的 on_event
  // 合并进 server_state 并各自触发一次 emit); 拿到 SERVERIDENT(真实身份)后可提前结束, 否则
  // 读满窗口预算即停。窗口结束后连接转入空闲(无任何协程持续读取), 之后 search()/get_sources()
  // 等前台请求可安全独占读取该连接, 无需任何并发协调。
  // 已知降级(方案 C 的取舍): 窗口结束后服务器再推送的状态更新不会被感知; 也不再主动检测服务器
  // 掉线, 只有在下一次前台请求(如 search)因连接已断而失败时才会发现。
  const auto snapshot_budget = std::min(self->cfg.per_server_timeout, std::chrono::milliseconds(2000));
  const auto snapshot_deadline = std::chrono::steady_clock::now() + snapshot_budget;
  for(;;){
    if(self->shutting_down || self->server_generation != gen || !self->login)
      co_return tl::unexpected(make_error_code(errc::cancelled));   // 被更晚的调用抢先/正在关闭, 让出
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
      snapshot_deadline - std::chrono::steady_clock::now());
    if(rem.count() <= 0) break;                // 窗口预算耗尽, 结束快照读取
    auto r = co_await self->login->conn.receive_events(rem);
    self = weak.lock();
    if(!self || self->shutting_down || self->server_generation != gen || !self->login)
      co_return tl::unexpected(make_error_code(errc::cancelled));
    if(!r) break;                              // 超时或本轮无更多推送: 结束窗口(login 已成功, 不因此判定断线)
    if(self->snapshot_ident_seen) break;        // 已拿到服务器自报的真实身份, 无需再等
  }

  // P2 修复(重连/换服后分享形同关闭): OFFERFILES 此前只在 set_shared_dirs 里发一次。分享期间
  // 掉线重连、或用户手动换一台服务器之后, **新服务器的索引里没有我方任何文件** —— 而服务器索引
  // 是易失的(不落盘, 重启即空), 别人搜不到也拿不到我们这个源, 分享等于关着。
  // 对照 eMule: 每次收到 OP_IDCHANGE(= 每次登录成功)都无条件把共享列表重发一遍
  // (CSharedFileList::SendListToServer), 与是否搜索无关。
  // 位置放在快照窗口之后: 窗口里的 receive_events 与这里的 publish_files 共用同一把门闸, 顺序
  // co_await 不会并发; 先读完初始推送再发布, 也不会打断服务器的 IDCHANGE 后续帧。
  if(self->sharing_active && self->login && self->has_publishable_files()){
    // 先拷一份再传: publish_files 内部第一件事是 co_await 抢门闸, 之后才用这个 span 编码。
    // 挂起期间 set_shared_dirs 完全可能在同一线程上被交替调度到并整体替换 self->db(它就是
    // `self->db = std::move(new_db)`), 那样恢复后 span 指向的就是已析构的 vector。
    // (self 是本协程持有的 shared_ptr, 跨这次 co_await 保活 Impl 与其中的连接, 因此挂起恢复后
    //  不需要再 weak.lock() 一次 —— 与上面快照窗口里 login 由 self->login 持有的道理相同。)
    const std::vector<share::KnownFile> files_snapshot = self->publishable_files();
    auto pr = co_await self->login->conn.publish_files(files_snapshot);
    if(!pr) spdlog::warn("Session::connect_server: re-publishing shared files failed: {}",
                         pr.error().message());
  }

  // S3: 转入空闲之前挂上常驻读协程, 让服务器推送(尤其是 OP_CALLBACKREQUESTED)在空闲期也能被读
  // 出来, 而不是等下一次前台请求顺带泵出。绑定本次连接代次 gen: disconnect_server 与下一次
  // connect_server 都会推进 server_generation, 旧协程下一轮自行退场(不需要额外的取消通道)。
  // 放在 publish_files 之后: 两者共用同一把门闸, 先把这次登录该做的事做完再转常驻。
  asio::co_spawn(self->rt.context(), Impl::server_idle_read_loop(weak, gen), asio::detached);
  co_return result;
}

void Session::disconnect_server(){
  impl_->disconnect_server_internal();
}

bool Session::server_connected() const {
  return impl_->login != nullptr;
}

std::vector<ServerInfo> Session::server_list() const {
  std::vector<ServerInfo> out;
  out.reserve(impl_->servers.servers.size());
  const bool connected = (impl_->login != nullptr) && impl_->server_state.connected;
  for(const auto& e : impl_->servers.servers){
    ServerInfo info;
    info.ip = e.ip; info.port = e.port; info.name = e.name;
    info.users = e.users; info.files = e.files; info.max_users = e.max_users;
    info.connected = connected && impl_->server_state.ip == e.ip && impl_->server_state.port == e.port;
    if(info.connected){
      // 连接期收到的 SERVERSTATUS 实时值比 met 静态值新
      info.users = impl_->server_state.users;
      info.files = impl_->server_state.files;
    }
    out.push_back(std::move(info));
  }
  return out;
}

bool Session::add_server(IPv4 ip, std::uint16_t port, const std::string& name){
  auto& list = impl_->servers.servers;
  bool exists = std::any_of(list.begin(), list.end(),
    [&](const ServerEntry& e){ return e.ip == ip && e.port == port; });
  if(exists) return false;
  ServerEntry e; e.ip = ip; e.port = port; e.name = name;
  list.push_back(std::move(e));
  impl_->persist_server_met();
  return true;
}

bool Session::remove_server(IPv4 ip, std::uint16_t port){
  auto& list = impl_->servers.servers;
  auto it = std::find_if(list.begin(), list.end(),
    [&](const ServerEntry& e){ return e.ip == ip && e.port == port; });
  if(it == list.end()) return false;
  list.erase(it);
  impl_->persist_server_met();
  return true;
}

asio::awaitable<tl::expected<std::size_t, std::error_code>>
Session::update_server_met(const std::string& url){
  // UAF 修复: 同 connect_server/search——co_await dl.fetch(...) 期间 Session 可能被销毁,
  // 改为 weak_ptr 驱动, co_await 之后重新 lock() 才能安全访问 Impl。
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));
  std::error_code ec;
  std::filesystem::create_directories(self->cfg.data_dir, ec);
  auto tmp_path = self->cfg.data_dir / "server_met_download.tmp";
  infra::HTTPDownload dl(self->rt.executor());
  auto fr = co_await dl.fetch(url, tmp_path, std::chrono::seconds(30));
  self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));
  if(!fr) co_return tl::unexpected(fr.error());

  auto bytes = read_file_bytes(tmp_path);
  std::filesystem::remove(tmp_path, ec);
  auto parsed = parse_server_met(bytes);
  if(!parsed) co_return tl::unexpected(parsed.error());

  auto key = [](IPv4 ip, std::uint16_t port){ return (std::uint64_t(ip.host()) << 16) | port; };
  std::unordered_set<std::uint64_t> seen;
  seen.reserve(self->servers.servers.size());
  for(const auto& e : self->servers.servers) seen.insert(key(e.ip, e.port));

  std::size_t added = 0;
  for(auto& e : parsed->servers){
    if(seen.insert(key(e.ip, e.port)).second){
      self->servers.servers.push_back(std::move(e));
      ++added;
    }
  }
  if(added > 0) self->persist_server_met();
  co_return added;
}

asio::awaitable<tl::expected<std::vector<server::SearchResultItem>, std::error_code>>
Session::search(const std::string& keyword, const SearchFilters& filters){
  // UAF 修复: 与 connect_server 同理——co_await conn.search(...) 期间若 Session 被销毁, 隐式
  // 捕获的 this 会在挂起恢复后悬垂。改为 weak_ptr 驱动: 入口 lock 一次拿到 self(其持有的额外
  // shared_ptr 引用保证 Impl/连接在本协程收尾前存活), co_await 之后再 lock 一次才能安全返回。
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self || self->shutting_down || !self->login)
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  // 按 filters 逐项用 operator& 组合进 SearchExpr; 只在非默认值时才追加对应子表达式。
  // 关键词先分词再 AND(见 parse_keyword_query)：整串作单 Keyword 时多词/带下划线查询
  // 无法命中服务器按 token 匹配的文件名索引。
  server::SearchExpr expr = server::parse_keyword_query(keyword);
  if(filters.type != server::FileType::Any)
    expr = std::move(expr) & server::SearchExpr(server::TypeIs{filters.type});
  if(filters.min_size > 0)
    expr = std::move(expr) & server::SearchExpr(server::SizeAtLeast{filters.min_size});
  if(filters.min_avail > 0)
    expr = std::move(expr) & server::SearchExpr(server::AvailAtLeast{filters.min_avail});
  const auto timeout = self->cfg.per_server_timeout;
  // 代次在**挂起之前**自增(与 connect_server 的 server_generation 同判据): 挂起期间又来一次
  // search 时, 上一次的后台扇出会在自己的下一个检查点因代次不符退场, 迟到结果不会混进新列表。
  const std::uint32_t search_gen = ++self->search_generation;
  const auto primary_ip = self->login->target.ip;
  const auto primary_port = self->login->target.port;
  // 共享只读副本: SearchExpr 只可移动, 而后台腿要把同一个表达式分发给 N 个子协程。
  auto shared_expr = std::make_shared<const server::SearchExpr>(std::move(expr));
  auto r = co_await self->login->conn.search(*shared_expr, timeout);
  self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));
  // 已登录那台的结果按原时机返回(首屏不变慢); 其余服务器由后台腿补, 结果经 SearchResultsEvent
  // 追加。本次搜索期间又发起了新搜索时 search_gen 已过期, 不再派发。
  if(self->cfg.multi_server_search && self->search_generation == search_gen && !self->shutting_down){
    // 已登录那台已经搜过, 从候选里剔除, 否则它的结果会被再问一遍(去重能挡住重复条目, 但白开
    // 一条连接、白等一个超时)。
    std::vector<app::ServerTarget> targets;
    std::size_t dropped = 0;
    for(const auto& e : self->servers.servers){
      if(e.ip == primary_ip && e.port == primary_port) continue;
      if(e.port == 0) continue;
      if(targets.size() >= self->cfg.multi_server_search_fanout){ ++dropped; continue; }
      app::ServerTarget t; t.ip = e.ip; t.port = e.port;
      t.udp_flags = e.udp_flags; t.udp_key = e.udp_key; t.udp_key_ip = e.udp_key_ip;
      targets.push_back(t);
    }
    if(dropped > 0){
      // 不静默截断: 被丢掉的服务器数如实记一条, 否则"搜了全部服务器"的印象与事实不符。
      self->diag.info(diag_cat::server, [&]{
        return fmt::format("multi-server search: fanout capped at {}, {} server(s) skipped",
                           self->cfg.multi_server_search_fanout, dropped);
      });
    }
    if(targets.empty()){
      // 没有别的服务器可问, 也**必须**发 final。契约是"multi_server_search 开着且 search()
      // 成功返回 => 必定会收到恰好一个 final 事件", 宿主据此把 UI 的"搜索中"状态复位。
      // 少了这条, server.met 里只有一台(或其余都是 port=0 的坏条目)时界面会一直转圈到自己的
      // 超时兜底才报错 —— 比不做多服务器搜索还糟。
      SearchResultsEvent fin; fin.final = true;
      self->emit(fin);
    } else {
      // 已经返回给调用方的那批 hash 先进 seen, 后台腿只发真正的新增。
      auto seen = std::make_shared<std::vector<FileHash>>();
      if(r) for(const auto& item : *r) seen->push_back(item.hash);
      asio::co_spawn(self->rt.context(),
                     Impl::search_other_servers(weak, search_gen, std::move(shared_expr),
                                                std::move(targets), std::move(seen)),
                     asio::detached);
    }
  }
  co_return r;
}

asio::awaitable<tl::expected<std::vector<server::SearchResultItem>, std::error_code>>
Session::search_more(){
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self || self->shutting_down || !self->login)
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  const auto timeout = self->cfg.per_server_timeout;
  auto r = co_await self->login->conn.search_more(timeout);
  self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));
  co_return r;
}

Session::KadStatus Session::kad_status() const {
  return KadStatus{impl_->kad != nullptr,
                    impl_->kad ? impl_->kad->routing_table().size() : std::size_t{0},
                    impl_->kad ? impl_->kad->kad_udp_key() : std::uint32_t{0}};
}

asio::awaitable<tl::expected<std::vector<kad::KadSearchEntry>, std::error_code>>
Session::kad_search(const std::string& keyword){
  // 与其它跨 co_await 门面同构的 weak_ptr 驱动: 入口 lock 一次, co_await 后再 lock 一次。
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self || self->shutting_down || !self->kad)
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  // 取路由表联系人快照(拷贝): 临时查询实例查询期间主表可能被 kad_run 改动, 用快照隔离。
  std::vector<kad::Contact> peers = self->kad->routing_table().all_contacts();
  if(peers.empty())
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  // 临时查询实例: udp_port=0 走系统分配的 ephemeral 端口, 用独立 socket 自收自响应,
  // 从而不与常驻 kad_run 协程争抢主 Kad socket。id/user_hash 与主实例同源(见 Impl 构造)。
  const auto user_hash = self->effective_user_hash();
  kad::KadNetworkOptions opts;
  opts.id = kad::KadID::from_user_hash(user_hash, 1);
  opts.ip = IPv4::from_dotted("0.0.0.0").value();   // 本地公网 IP 未知, 占位(与主实例一致)
  opts.udp_port = 0;                                // ephemeral, 独立 socket
  opts.tcp_port = self->cfg.tcp_port;
  opts.version = kad::kad2_version;
  opts.user_hash = kad::KadID::from_bytes(user_hash.bytes());
  kad::KadNetwork query_node(self->rt.executor(), std::move(opts));
  // 多词查询: 用最长词的 keyword_id 定位(整串哈希会落到无索引的 DHT 位置而超时),
  // 其余词留作本地过滤; 无有效词(全 <3 字符)时回退整串。
  const auto query = kad::build_keyword_query(keyword);
  const auto key = query.valid ? query.target : kad::keyword_id(keyword);
  const auto timeout = self->cfg.per_server_timeout;
  auto r = co_await query_node.search_keyword(peers, key, timeout);
  // co_await 期间 Session 可能被销毁: 再 lock 一次才能安全返回(query_node 是本协程栈上局部, 仍存活)。
  self = weak.lock();
  if(!self) co_return tl::unexpected(make_error_code(errc::cancelled));
  if(r && query.valid && !query.filters.empty()){
    // 本地按其余词过滤结果名(定位词只保证结果含该词, 多词需逐 entry 校验全部命中)。
    auto& entries = r.value();
    entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const kad::KadSearchEntry& e){
      return !kad::name_contains_all(kad::file_name(e), query.filters);
    }), entries.end());
  }
  co_return r;
}

asio::awaitable<tl::expected<void, std::error_code>>
Session::set_shared_dirs(std::vector<std::filesystem::path> dirs){
  // weak_ptr 驱动: 本方法跨越多次 co_await(逐目录 disk hop + 可能的 publish_files), 与
  // connect_server/search 同构——co_await 之后必须重新 weak.lock() 才能安全访问 Impl。
  auto weak = impl_->weak_from_this();
  auto self = weak.lock();
  if(!self || self->shutting_down) co_return tl::unexpected(make_error_code(errc::cancelled));
  // I1 同款抢占保护: 挂起期间若又有一次更晚的 set_shared_dirs() 调用抢先完成, 本次恢复后发现
  // 代次已不匹配即放弃写回, 避免两次并发调用互相覆盖 db/shared_dirs 产生撕裂状态。
  const auto gen = ++self->share_generation;
  const bool dirs_empty = dirs.empty();
  auto disk_ex = self->rt.disk_executor();
  auto net_ex = self->rt.executor();

  // 首次调用: 从 cfg.data_dir/known.met 加载哈希缓存, 供本轮及后续 rescan 复用, 避免全量
  // 重哈希。解析失败(文件不存在/损坏)时缓存保持为空, 等价于无缓存, 不影响正确性。
  if(!self->known_met_loaded){
    self->known_met_loaded = true;
    const auto known_met_path = self->cfg.data_dir / "known.met";
    std::error_code kec;
    if(std::filesystem::exists(known_met_path, kec) && !kec){
      auto bytes = read_file_bytes(known_met_path);
      if(auto parsed = share::parse_known_files(bytes)){
        for(auto& f : *parsed) self->known_met_cache.add(std::move(f));
      } else {
        spdlog::warn("Session::set_shared_dirs: parse_known_files({}) failed: {}",
                     known_met_path.string(), parsed.error().message());
      }
    }
  }

  // 整体重建: KnownFileDB::scan_dir 是增量 upsert, 若直接复用旧 db 会残留"已从 dirs 移除的
  // 目录"里的旧文件条目; 用一个全新的临时 db 逐目录扫描, 完成后整体替换 self->db。
  share::KnownFileDB new_db;
  for(const auto& dir : dirs){
    // 哈希扫描是重 CPU/IO 操作, 卸载到 disk_executor 执行(单线程磁盘池, 不占网络线程),
    // 完成后 hop 回网络线程再继续(模式同 part_file.cpp 的 disk hop 注释)。
    co_await asio::post(disk_ex, asio::bind_executor(disk_ex, asio::use_awaitable));
    auto r = new_db.scan_dir(dir, &self->known_met_cache);
    co_await asio::post(net_ex, asio::bind_executor(net_ex, asio::use_awaitable));
    self = weak.lock();
    if(!self || self->shutting_down) co_return tl::unexpected(make_error_code(errc::cancelled));
    if(self->share_generation != gen) co_return tl::unexpected(make_error_code(errc::cancelled));
    if(!r){
      // 单个目录扫描失败(不存在/IO 错误)不致命, 记日志后跳过, 继续扫描其余目录。
      spdlog::warn("Session::set_shared_dirs: scan_dir({}) failed: {}", dir.string(), r.error().message());
    }
  }

  new_db.adopt_request_counts(self->db);  // 重扫保留请求计数
  // P1(.part 参与分享): 部分文件表也必须迁移过来。它的来源是**正在跑的下载任务**(见 run_task
  // 里的 on_partial_share 接线), 与 shared_dirs 扫描完全无关 —— 整体重建时不搬, 用户每按一次
  // "重新扫描分享目录"就把当前所有下载的部分分享条目清空, 且要等下一个 part 校验通过才会重新
  // 出现(一个 part 常以分钟计)。
  for(const auto& partial : self->db.partial_files()) new_db.upsert_partial(partial);
  self->db = std::move(new_db);
  self->shared_dirs = std::move(dirs);
  // 原子写回 known.met, 供下一次 set_shared_dirs 复用哈希缓存(失败仅告警, 见 persist_known_met)。
  self->persist_known_met();

  if(dirs_empty){
    // 空列表 = 停止分享: 注销上传 sink + 释放保活引用。listener 实例本身若仍被下载任务持有则
    // 继续存活(只是不再有 sink, 无人认领的入站连接回到"关闭丢弃"), 无下载持有者时随引用计数
    // 归零自动析构 —— P1 统一分诊后不再直接 close(): 那会把还在等 LowID 回调的下载 waiter
    // 一并杀掉。
    self->sharing_active = false;
    if(self->share_hold) self->share_hold->clear_upload_sink();
    self->share_hold.reset();
    // P2c A8: 同步释放 UDP reask 应答 socket, 促使 udp_reask_loop 挂起的 recv_from 尽快因 socket
    // 已关闭而返回错误唤醒退出, 不必等到 1s 轮询超时。
    if(self->share_udp_) self->share_udp_->close();
    self->share_udp_.reset();
  } else if(!self->share_hold){
    // P1 统一分诊: 与下载共用同一个 listener 实例(ensure_listener 复用或新建), 旧"反向门控"
    // (下载 listener 存活时分享整轮不启动)随双向互斥的废除一并删除 —— 上传连接由分诊器的
    // sink 兜底, LowID 回调按 HELLO client_id 路由给下载 waiter, 两者天然共存。
    auto listener = self->ensure_listener();
    if(!listener){
      spdlog::warn("Session::set_shared_dirs: listener bind on port {} failed", self->cfg.tcp_port);
      co_return tl::unexpected(make_error_code(errc::connect_failed));
    }
    self->share_hold = listener;
    // sink 在网络线程上被分诊器同步调用: 立即移交给独立的 run_upload 协程, 不阻塞分诊。
    // 捕获 weak(而非 self): sink 的生命周期由 listener 持有, 不得延长 Impl; relock 失败或
    // 会话正在关闭时直接返回, 连接随 conn 形参析构关闭。
    listener->set_upload_sink([weak](peer::C2CConnection&& conn, peer::HelloInfo){
      auto self = weak.lock();
      if(!self || self->shutting_down || !self->sharing_active) return;
      asio::co_spawn(self->rt.context(), Impl::run_upload(weak, std::move(conn)), asio::detached);
    });
    // P2c A8: UDP reask 应答 socket 绑定同一端口号(TCP/UDP 端口号是独立命名空间, 不冲突)。
    // 绑定失败(极少见)不应拖垮整个分享启动——降级为 share_udp_=空, run_upload 据此如实通告
    // udp_port=0(对端优雅退化为纯 TCP 被动等待, 与 mule 握手协商失败的既有降级路径一致)。
    try {
      self->share_udp_.emplace(net_ex, listener->local_port());
    } catch(const std::exception& e){
      spdlog::warn("Session::set_shared_dirs: UDP reask responder bind on port {} failed: {}",
                   listener->local_port(), e.what());
      self->share_udp_.reset();
    }
    self->sharing_active = true;
    if(self->share_udp_) asio::co_spawn(self->rt.context(), Impl::udp_reask_loop(weak), asio::detached);
  }
  // else: 分享已在运行, 本次调用只重新扫描, 不重启监听。

  if(self->login){
    // 发布分享列表给服务器; 只发不收(publish_files 内部只 send, 不 recv), 不违反服务器连接
    // 单读者约束, 也不会与其它前台请求(search/get_sources)争抢读取。失败仅记日志不报错。
    // 清单含正在下载的部分文件(见 publishable_files); 先落成局部量再传 —— publish_files 内部
    // 第一件事是 co_await 抢门闸, 直接传 db 的内部 vector 会让挂起期间的另一次 set_shared_dirs
    // 把 span 指向已析构的存储(与 connect_server 里那处同一理由)。
    const std::vector<share::KnownFile> to_publish = self->publishable_files();
    auto pr = co_await self->login->conn.publish_files(to_publish);
    self = weak.lock();
    if(!self || self->shutting_down) co_return tl::unexpected(make_error_code(errc::cancelled));
    if(self->share_generation != gen) co_return tl::unexpected(make_error_code(errc::cancelled));
    if(!pr) spdlog::warn("Session::set_shared_dirs: publish_files failed: {}", pr.error().message());
  }
  co_return tl::expected<void, std::error_code>{};
}

std::vector<SharedFileInfo> Session::shared_files() const {
  std::vector<SharedFileInfo> out;
  out.reserve(impl_->db.files().size());
  // uploaded 近似值: credits 只按对端(UserHash)记账, 不区分具体文件, 这里用会话内全部对端
  // 上传字节数的汇总近似代表每个文件(见 SharedFileInfo::uploaded 注释)。
  std::uint64_t total_uploaded = 0;
  for(const auto& record : impl_->credits.records()) total_uploaded += record.uploaded;
  for(const auto& f : impl_->db.files()){
    SharedFileInfo info;
    info.name = f.name;
    info.path = f.path;
    info.size = f.size;
    info.hash = f.hash;
    info.uploaded = total_uploaded;
    info.requests = impl_->db.request_count(f.hash);
    out.push_back(std::move(info));
  }
  return out;
}

UploadStats Session::upload_stats() const {
  UploadStats stats;
  stats.active_sessions = impl_->active_uploads;
  for(const auto& record : impl_->credits.records()){
    stats.total_uploaded += record.uploaded;
    stats.total_downloaded += record.downloaded;
  }
  stats.speed_bps = impl_->upload_speed_bps;
  stats.queued_count = static_cast<std::uint32_t>(impl_->upload_queue.queued_size());
  return stats;
}

// W1-4: 运行期改速。做法是**就地重建**那一个共享限速器实例, 而不是给 UploadBandwidthThrottler
// 加 setter —— 后者要改 include/ed2k/share/upload_throttler.hpp(不属于本次改动范围)。就地赋值
// 是安全的: 对象地址不变, 已经把 &upload_throttler 存下来的在途 UploadSession 继续指向同一个,
// 下一次取令牌就按新速率走; 而 acquire() 只在 co_await 之前读改成员(co_await 之后只碰栈上的
// timer), 全部使用者又都在同一个 io_context 单线程上, 因此挂起中的取令牌协程也不会读到半新半旧
// 的状态。代价是 next_available_ 被重置为"现在"(见头文件里对这一点的边界说明)。
void Session::set_upload_limit_bps(std::uint64_t bps){
  if(!impl_) return;
  impl_->cfg.upload_limit_bps = bps;
  impl_->upload_throttler = share::UploadBandwidthThrottler(impl_->rt.executor(), bps);
}

std::uint64_t Session::upload_limit_bps() const {
  return impl_ ? impl_->cfg.upload_limit_bps : 0;
}

// W1-4: 只抄语义一一对应的字段, 其余留给本结构体的默认值(取舍见头文件里的注释)。
SessionConfig SessionConfig::from_preferences(const infra::Preferences& prefs){
  SessionConfig cfg;
  cfg.nickname = prefs.nickname;
  cfg.tcp_port = prefs.tcp_port;
  cfg.data_dir = prefs.config_dir;          // server.met/nodes.dat/kad_key.dat 的落点
  cfg.upload_limit_bps = prefs.upload_limit_bps;
  // Preferences::upload_slots 与 SessionConfig::max_upload_slots 是同一件事(同时上传的活跃槽位数)。
  // 0 会让 UploadQueue 永远发不出槽, 视为"用引擎默认值"而不是"禁止上传"。
  if(prefs.upload_slots > 0) cfg.max_upload_slots = prefs.upload_slots;
  // 混淆策略: Preferences 用 enable/request/require 三个互相叠加的布尔(eMule 的
  // CryptLayerSupported/Requested/Required 三分), SessionConfig 只有 disabled/preferred/required
  // 三态。从强到弱取第一个成立的; request 这一档在本引擎里并入 preferred —— ObfuscationPolicy
  // 非 disabled 时我方 HELLO 的 supports/requests 两位本来就一起置 1(见 Impl::hello_info),
  // 引擎没有"支持但不主动请求"这个中间态可映射。
  if(!prefs.enable_obfuscation) cfg.obfuscation = peer::ObfuscationPolicy::disabled;
  else if(prefs.require_obfuscation) cfg.obfuscation = peer::ObfuscationPolicy::required;
  else cfg.obfuscation = peer::ObfuscationPolicy::preferred;
  cfg.enable_kad = prefs.enable_kad;
  cfg.kad_udp_port = prefs.udp_port;        // Preferences 的 udp_port 就是 Kad 的 UDP 监听端口
  return cfg;
}

}
