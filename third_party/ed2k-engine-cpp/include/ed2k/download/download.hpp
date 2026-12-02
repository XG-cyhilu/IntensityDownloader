#pragma once
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>
#include <algorithm>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/download/file_request_ledger.hpp"   // FileRequestLedger (反封禁记账, Session 级)
#include "ed2k/util/diag.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/kad/routing_table.hpp"  // kad::Contact (B4: kad_peers 快照)
#include "ed2k/server/messages.hpp"   // SourceEndpoint
#include "ed2k/server/connection.hpp"  // ServerConnection (M3 LowID callback)
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/peer/inbound_listener.hpp"  // InboundListener (M3 LowID callback)
#include "ed2k/peer/peer_reask.hpp"    // peer::kReaskInterval (P2c A8: run() 排队保活周期默认值)
namespace ed2k::kad {
class KadNetwork;
struct KadSearchEntry;
}
namespace ed2k::share { class ClientCredits; }
namespace ed2k::download {

// F3: Kad 源应答条目(KADEMLIA_SRC_NOTES / FOUNDSOURCE)的可用性分类。
// eMule 在 TAG_SOURCETYPE 里用 0..6 表达"这个源怎么才联系得上":
//   0 = 普通源(与 1 同为直连语义, 只是没有 udp 端口信息)
//   1 = 直连源(HighID, 直接 TCP)
//   3 = buddy callback(防火墙后, 要经它的 buddy 中转 Kad 回调)
//   4 = 直连源(带 udp/加密能力标记)
//   5 = buddy callback(同 3, 另一种编码)
//   6 = direct callback(防火墙后, 但可直接对它的 Kad UDP 端口发回调请求)
// 修复前本引擎写的是 `if (type != 1 && type != 4) return nullopt;` —— **连 type 0 的普通源都
// 丢掉**, Kad 这条腿因此白白损失一大块源。上列六种 type 全都是有效源: 0/1/4 可直连, 3/5 经
// buddy 中转回调、6 直接向对方 Kad UDP 端口发回调请求, 都应计入源表 —— "能不能直接建连"是
// 另一个维度, 由下面的 KadSourceKind 分档表达, 不该在解析阶段就把源丢掉。
enum class KadSourceKind {
  unusable,        // 缺 IP/TCP 端口, 或 type 不在 eMule 定义的六种之内
  connectable,     // type 0/1/4: 可直接建连(LowID 则走服务器回调)的源
  callback_only,   // type 3/5/6: 防火墙后, 只能经 buddy/direct callback 触达
};
KadSourceKind kad_source_kind(const kad::KadSearchEntry& entry);

// 仅对 KadSourceKind::connectable 的条目返回身份; callback_only/unusable 一律返回 nullopt ——
// 把它们塞进 worker spawn 路径只会白连(3/5 给出的 IP 其实是 buddy 的地址, 6 是个 LowID),
// 白占并发额度还会把无意义的 connect_failed 写进 st.first_err 盖住真正的失败原因。
// 调用方若要统计"已知源总数", 应另外用 kad_source_kind 把 callback_only 计进去(见
// StatsFn 注释里 known_sources 的口径)。
std::optional<peer::PeerIdentity>
peer_identity_from_kad_source(const kad::KadSearchEntry& entry);

// 下载方在 C2C 握手中对源通告的自身身份。对照 aMule 语义, 这些字段决定对端"轮到上传槽时
// 如何联系我们":
// - client_id: 服务器分配的 ID。**LowID(NAT 后)必须如实通告** —— aMule 对 client_id=0 会
//   用我们的真实来源 IP 覆盖并把我们当可回连的 HighID, 发槽时先把我们移出队列再直连回连
//   我们通告的 tcp_port; NAT 后连不进 -> 静默删除+等待时间清零, 排队永远轮空。如实通告
//   LowID 后对端走 LowID 发槽路径: 标记"等他重连时当场发 ACCEPTUPLOADREQ", 无需回连。
// - server_ip/server_port: 登录服务器地址, 对端对 LowID 客户端做服务器 callback 时需要。
// - tcp_port: HELLO 通告的监听端口(可直连场景对端回连用)。
// - announce_udp_port: 排队保活 REASKFILEPING 的发出端口(run() 内部创建 socket 后回填)。
struct DownloaderIdentity {
  std::uint32_t client_id = 0;
  std::optional<IPv4> server_ip;
  std::optional<std::uint16_t> server_port;
  std::uint16_t tcp_port = 4662;
  std::uint16_t announce_udp_port = 0;
};

// 把可直连的 HighID 源稳定地排到前面。LowID 源要走服务器回调 + accept_peer 等入站; 我方也是
// LowID 时该回调的回连永远不来, 会阻塞满超时。若服务器把某个 LowID 源返回在 HighID 源之前
// (GETSOURCES 顺序不保证), 早期那版串行 setup 就卡死在它上面, 永远走不到能直连的 HighID 源 ——
// 实测"多连接 0 速度 / 11 分钟"的主因。
// setup 改成并发竞速之后本函数依然是必需的, 且职责更明确: 竞速只对 HighID 源发起(LowID 的
// accept_peer 不可取消、也无法按源路由, 且探测协程不允许持有 server_conn/listener 这类只承诺
// 覆盖 run() 的引用 —— 见 download.cpp 竞速处的注释), 而竞速正是靠"HighID 是 sources 前缀"来
// 划定候选范围的。stable_partition 保持同类相对顺序, 只把 HighID 提前。
inline void partition_high_id_first(std::vector<peer::PeerIdentity>& sources){
  std::stable_partition(sources.begin(), sources.end(),
                        [](const peer::PeerIdentity& s){ return !s.endpoint.low_id(); });
}

// GUI 进度回调: (已完成字节, 总字节)。在网络线程触发, 调用方负责跨线程转投。
// bytes_done 的口径 = 此刻已落盘且被块级记账认可的字节(PartFile::done_bytes(), 与 .part.met 记的
// 完成量恒等), 每次上报都整体重取, 不是一个只增计数器。
// 【调用方必须容忍进度回退】整 part 的 MD4 不符时, 该 part 已落盘的字节全部作废、全部块退回待
// 下载(见 part_file.hpp done_bytes 与 part_file.cpp audit C1), 这一次回调给出的 bytes_done 就会
// 比上一次小 —— 回退是真话: 那些字节确实要重下。据此计算的百分比/ETA/剩余量都必须按新值刷新;
// 尤其**不要**用"进度只要在涨就说明没卡住"当停滞判据的短路条件, 也不要对回退做夹取(max 保持),
// 那只会把真相盖回去(重下期间进度按真实速率上涨, 一夹取就与"还剩多少"永久脱节)。
// 【audit A 之后的加强】"被块级记账认可"现在名副其实: 块只在写盘**确实成功**之后才计入。此前
// 写盘失败根本不检查, 保存目录被删/只读/盘满时 bytes_done 照样以完整线上速率上涨(纯属假进度),
// 现在这种情况一个字节都不会涨, 任务改以 errc::disk_error 终止。
// 【收尾必有一次上报】run() 在收尾判定(pf.complete())之后必定再上报一次 —— 恢复一个 .part.met
// 声称已完成但数据文件损坏的任务时, 迟到的逐 part MD4 校验会把坏 part 整个退回待下载, 那一次
// 回退就发生在这里。消费方据此刷新即可, 无需自行猜测"这次结果对应多少字节"。
using ProgressFn = std::function<void(std::uint64_t bytes_done, std::uint64_t total)>;

// GUI 源统计快照。与 ProgressFn 同一线程契约(网络线程触发, 调用方负责跨线程转投)。
// 存在动机: run() 启动后源集合只活在 run() 的局部 self.sources 里 —— 服务器周期重问、Kad 周期
// 查源、SX2 对端源交换合并进来的新源, 调用方(Session/GUI)此前完全看不到, 只能沿用 run() 之前
// 那次 GETSOURCES 的静态计数, 于是 UI 上的"连接数"整场下载恒定不变(实测 77MB 文件全程显示 2),
// 既误导用户, 也让补源机制是否生效无从判断。
//
// **四个数字而不是两个**: 此前只报 (known, workers), 而 UI 把 workers 显示成 "Connections"。
// 二者根本不是一回事 —— workers 是"已 spawn 的 peer_worker 协程数"(可以有一两百个), 其中真正
// 持有 TCP 连接名额的最多只有 max_peer_connections(默认 20)个, 其余全都堵在
// acquire_peer_connection 的等名额轮询上或在退避里。于是用户看到"180 连接却 0 速度", 排查者也
// 被同一个数字误导。connections/queued 这两个新数字正是区分"源多但连不上"与"连上了但都在排队"
// 的关键, 此前完全不可观测。
struct DownloadStats {
  // 本次下载迄今见过的全部源(只增不减, 含已放弃/冷却中的死源, 对照 aMule 的 SourceCount);
  // 另含 Kad 见到但本引擎暂时触达不了的 callback-only 源(见 KadSourceKind)。
  std::size_t known_sources = 0;
  // 此刻仍有 peer_worker 协程在跑的源数(等名额中/连接中/排队中/传输中/退避中)。
  std::size_t workers = 0;
  // 此刻真正持有对端连接名额的数量, 被 max_peer_connections 钳住。这才是"TCP 连接数"口径。
  // setup 竞速阶段计入仍在飞的并发探测(它们同样是真实的 TCP 连接)。
  std::size_t connections = 0;
  // 此刻停在对端上传队列里等放行的源数(已收到 QUEUERANKING, 尚未被 ACCEPTUPLOADREQ 接受)。
  // 排队的源刻意不占连接名额(见 kDefaultMaxPeerConnections), 所以它不含在 connections 里。
  std::size_t queued = 0;
  // 此刻卡在 await_file_request_slot 里等"文件请求"相位到期的 worker 数(反封禁闸门, 记账见
  // file_request_ledger.hpp)。这个数字之所以必须单独暴露: 被闸门挡住时的快照是
  // known_sources>0, workers>0, connections==0, queued==0, speed==0 —— 与"全部 worker 都在
  // 重连退避"**完全同形**。调用方靠前四个数猜不出区别, 猜错就是给用户一个有时正确的自信
  // 错误提示。而这两者对用户的含义完全相反: 前者是刻意等待(等满就会自己动起来), 后者才是
  // 真的连不上。
  // 【为什么是新字段而不是复用 workers】被挡住的 worker 同时也算在 workers 里(协程确实在跑),
  // 二者是包含关系而非并列, 相减得不到任何东西。
  std::size_t request_gated = 0;
  // 上面那些被挡住的 worker 里**最短**的剩余等待。取最小值 = 距离"这个任务重新出现动静"还有
  // 多久, 正好是 UI 该显示的倒计时; 取最大值/平均值都不对应任何用户能理解的事件。
  // request_gated == 0 时恒为 zero。
  std::chrono::milliseconds request_gate_remaining{0};
};
// 触发点: 上述任一数字发生变化时(worker spawn/退出、名额取还、进出排队、进出相位闸门), 以及
// run() 开头的 Kad 首次补源与 setup 竞速的每一轮。因此调用方拿到的永远是"当下"的值, 不需要
// 自己轮询。唯一的例外是 request_gate_remaining: 它随时间单调递减, 而闸门期间没有任何事件
// 可挂 —— 调用方若要显示倒计时, 应当在收到时换算成截止时刻自己递减(Session 就是这么做的,
// 见 TaskEntry::request_gate_deadline)。

using StatsFn = std::function<void(const DownloadStats&)>;

// P1(.part 参与分享): "可对外服务的 part 集合变了"的通知。
//
// 【为什么必须由下载侧推出来】能不能对外供块, 判据只有一个 —— 那个 part 的 MD4 真的算过并相符
// (见 part_file.hpp verified_parts 的信任模型: .part.met 声称的 done 不算数)。这份判决只在
// PartFile 内部做得出来, 而 PartFile 的所有权在本层。调用方(Session)手上只有 out_path/hash/size,
// 它若想自己得出同一份位图, 就只能把整份文件再 MD4 一遍 —— 一份刚刚算过的账再算一遍, 且从此
// 有两处独立维护"哪些字节可信", 一旦走样就是把坏数据传播到全网。
//
// 参数是**当下**可分享的部分文件条目(PartFile::to_partial_known_file() 的产物: 位图 = 已校验
// part, 刻意不带 AICH 根)。触发点是每次块写盘成功后的进度同步, 仅在集合真的变化时才回调一次
// (整 part MD4 失败导致回退也算变化, 那时集合会缩小)。一个已校验 part 都没有时不回调。
// 与 ProgressFn/StatsFn 同一线程契约(网络线程同步触发), 且**保证先于同一次 on_progress 触发** ——
// 调用方看到进度推进时, 对应的分享条目已经登记好了。为空(默认) = 不通知, 行为与引入前完全一致。
using PartialShareFn = std::function<void(const share::KnownFile&)>;

// Kad 候选 peers 的按需提供者(冷启动修复): source_reask_supervisor 每个周期调用一次, 取"主"
// 路由表当下的最新联系人快照。区别于 Builder::kad_peers(一次性快照, 只喂 run() 开头的首次
// Kad 查询): 桌面 Session 刚启动时主路由表常为空, 首次快照拿不到任何联系人, 仅靠一次性快照
// 该下载的 Kad 增源腿会整个缺席; 有了 provider, 路由表被 bootstrap/kad_run 喂大之后的后续
// 周期仍能拿到非空 peers, Kad 源得以持续补进下载。在网络线程(下载 executor)上被调用——实现方
// 与主路由表同线程时可直接读表(Session::run_task 的用法), 无需加锁。为空(默认) = 不做周期
// Kad 补源, 行为与引入前完全一致。
using KadPeersProvider = std::function<std::vector<kad::Contact>()>;

// F1: 全局 UDP 取源(GLOBGETSOURCES2)的服务器 **UDP** 端点提供者。
// eD2k 每台服务器的源索引彼此独立(A 服务器知道 3 个源、B 服务器知道另外 4 个), 只问登录的那
// 一台 = 只拿到全网源的一小片。正确做法是在整个下载存活期间**周期性**地对已知服务器列表里的
// 每一台各发一份 GLOBGETSOURCES2, 每台各自按 kUdpGlobalSourceReaskInterval 独立计时, 且不带
// "已经有源了就跳过"的门 —— 源会掉线也会新增, 一旦停问这条腿就等于关掉了。
// 返回值是**已经换算过的 UDP 端点**(server.met 存 TCP 端口, UDP = TCP + 4), 由实现方负责换算,
// 下载层不感知 server.met 的表示。在网络线程(下载 executor)上被调用, 与 KadPeersProvider 同一
// 线程契约。为空(默认) = 不做周期 UDP 取源, 行为与引入前完全一致。
// udp_flags: 该服务器通告的 UDP 能力(server.met UdpFlags tag), 决定取源 opcode 分流 —— 见
// UdpServerConnection::get_sources 注释。未知(met 里没记录)= 0, 会退回全服务器都认识的老版
// GLOBGETSOURCES。
struct UdpSourceServer {
  IPv4 ip;
  std::uint16_t port = 0;         // UDP 端口(已 +4 换算)
  std::uint32_t udp_flags = 0;
};
using UdpSourceServersProvider = std::function<std::vector<UdpSourceServer>()>;

// F1: 同一台服务器两次全局 UDP 取源之间的最小间隔, 取 1300 秒(约 21.7 分钟) —— 与 eD2k 客户端
// 惯用的服务器 UDP 重问周期同量级, 更密的重问会撞上服务器侧的 flood 保护。
// 从未问过的服务器立即到期(首轮监督即发问), 之后按本间隔轮转。
inline constexpr std::chrono::milliseconds kUdpGlobalSourceReaskInterval{std::chrono::seconds(1300)};

// PS3: 同一文件向**登录服务器**发 TCP GETSOURCES 的最小间隔, 取 800 秒(约 13 分钟), 发出后
// 即推进下一次到期时刻(而不是等回应)。
// 此前这条腿**没有任何自己的记账**, 只要 server_conn 有值就每个监督周期(kSourceReaskInterval,
// 3 分钟)问一次 = 每小时 20 次 = 本间隔所允许频率的 4.4 倍, 多任务还要翻倍 —— 正是 eserver
// flood 保护降权/临时拉黑的典型触发形状, 而被拉黑之后合规的 UDP 取源腿与
// 登录会话会一起受损。必须与监督周期解耦: 监督周期还要驱动 UDP/Kad/死源复活三条腿, 不能为了
// 这条腿把整轮拉长。
inline constexpr std::chrono::milliseconds kServerTcpSourceReaskInterval{std::chrono::seconds(800)};
// PS3 新鲜度抑制: 距上一次"服务器确实回了源"不足这个时长就不再问(以最近一次**有效应答**的
// 时刻为准, 而不是以发问时刻为准)。刚拿到过源说明服务器侧的索引就是这些, 再问一遍只会拿回
// 同一批被去重挡掉的条目。
inline constexpr std::chrono::milliseconds kServerTcpSourceFreshness{std::chrono::seconds(300)};

// PS4: Kad 源查询的递增退避基准与封顶倍数: `delay = 3600s * min(已查次数, 7)`(1h -> 7h 递增),
// 且同一文件同时只允许一个 traversal; eMule 的 KADEMLIAREASKTIME 同为小时级。此前这条腿同样
// 没有记账, 每个监督周期(3 分钟)就完整重跑一次迭代式 find_sources = 1h 基准频率的 20 倍。
inline constexpr std::chrono::milliseconds kKadSourceReaskInterval{std::chrono::hours(1)};
inline constexpr std::size_t kKadSourceReaskMaxSteps = 7;
// PS4 源数门: 已知可用源到达这个数就不再查 Kad(eMule 同样是源数超过 50 就不再发 Kad 源查询:
// 源已经足够多时再查只是白烧 UDP 与 traversal 预算)。
// 口径是"存活源"而非"迄今见过的源", 理由见 SharedState::live_source_count。
inline constexpr std::size_t kMaxKadSourcesPerFile = 50;

// Task 6(源重试/重连 + 编排周期重问)的默认时间参数, 经 MultiSourceDownload::run() 的对应
// 形参暴露(与既有 max_retries 同一模式: 生产调用方用默认值, 测试可传入更短的间隔避免真实
// 等待, 无需为此新增 Builder 旋钮/破坏既有构造链)。
// kSourceReaskInterval:   编排监督重新 get_sources 的周期(eMule 惯例"每隔几分钟重问服务器")。
// kSourceReconnectBackoff: peer_worker 对同源 transient 失败重连前的退避等待(固定值, 非指数)。
inline constexpr std::chrono::milliseconds kSourceReaskInterval{std::chrono::minutes(3)};
inline constexpr std::chrono::milliseconds kSourceReconnectBackoff{5000};
// F2 死源冷却基准(对照 aMule CDeadSourceList 的每文件档 BLOCKTIME=45min): 一个源在耗尽 worker
// 的重连预算后进入死源表, 冷却到期前既不重试、也不会被服务器/Kad 的重复应答重新带回来; 到期后
// source_reask_supervisor 重新为它启动 worker。LowID 源按 aMule 的 60/45 比例自动加长(见
// download.cpp dead_source_cooldown_for)。生产用默认值, 测试传短值避免真实等待 45 分钟。
inline constexpr std::chrono::milliseconds kDeadSourceCooldown{std::chrono::minutes(45)};

// F6: 同一次下载**同时**在连接/传输的对端数量上限。
// 取 20: 单文件同时握手/传输 20 个对端足以吃满家用上行/下行, 再多只是放大握手风暴。
// 【为什么需要这个上限】此前本引擎**根本没有**并发上限: run() 对源表里的每一个源都直接
// co_spawn 一个 worker, 编排监督/SX2 合并进来的新源同样是来一个 spawn 一个, 唯一的天花板是
// kSourceExchangeMaxSources(500)。实测单台服务器一次 GETSOURCES 就能回 26 个源, 全部同时开连
// 既无谓地放大握手风暴, 也让慢源/坏源与好源争抢同一份带宽和调度。
// 【为什么排队中的对端不占额度】额度只对"正在建连/正在传输"两态计数 —— 排队中、退避重试中、
// 以及"此刻没有我要的块"的对端一律不计。排队是 eD2k 的常态(热门源几乎必然先排队), 若让排队
// 占额度, 20 个名额会被一批"只是在排队"的源全部占死,
// 真正能立刻供块的源反而连不上, 结果就是"多连接、0 速度"。
// 【上限不适用于"已经拿到上传槽"的对端】被对端 ACCEPTUPLOADREQ 接受之后必须立刻发
// REQUESTPARTS, 若此时还要排队等名额, 对端会因为我方迟迟不请求而把槽位收回 —— 这一步因此是
// 无条件放行的(允许短暂超出上限)。同理, 上限只用来决定**是否发起新连接**(active < max 时才
// 发起), 从不为了守住上限去掐断一个已经在下载的对端。
inline constexpr std::size_t kDefaultMaxPeerConnections = 20;

class Download {
 public:
  Download(boost::asio::any_io_executor ex, const std::filesystem::path& out,
           const FileHash& hash, std::uint64_t size, const ed2k::server::SourceEndpoint& source);
  Download(boost::asio::any_io_executor ex, const std::filesystem::path& out,
           const FileHash& hash, std::uint64_t size, peer::PeerIdentity source,
           peer::ObfuscationPolicy policy, std::optional<UserHash> local_user_hash = std::nullopt);
  void set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level = 127);
  boost::asio::awaitable<tl::expected<void,std::error_code>> run(std::chrono::milliseconds timeout);
  // 源在 mule-info 握手中通告的 UDP 端口 (ET_UDPPORT); run() 成功前恒为 0。0 表示对端未
  // 通告 (纯 eDonkey 客户端/交换失败, 见 handshake_with_mule_info 的优雅降级) ——
  // 供未来的 UDP reask 排队保活寻址 (Task 4), 本任务只负责捕获与暴露。
  std::uint16_t source_udp_port() const noexcept { return source_udp_port_; }
 private:
  ed2k::peer::C2CConnection conn_;
  std::filesystem::path out_;
  FileHash hash_;
  std::uint64_t size_;
  peer::PeerIdentity source_;
  peer::ObfuscationPolicy obfuscation_policy_ = peer::ObfuscationPolicy::disabled;
  std::optional<UserHash> local_user_hash_;
  std::shared_ptr<const infra::IPFilter> ip_filter_;
  std::uint8_t ip_filter_level_ = 127;
  std::uint16_t source_udp_port_ = 0;
};

// R1-3 S2: Builder construction + injected references replace raw pointers. server/listener use
// optional<reference_wrapper> to express "optional, non-null-means-valid, non-owning reference"
// (replacing nullable/dangling raw pointers). disk_executor is injected via Builder (replacing
// set_disk_executor temporal coupling). Old constructor kept [[deprecated]] for gradual migration.
class MultiSourceDownload {
 public:
  class Builder {
   public:
    explicit Builder(boost::asio::any_io_executor net_ex) : net_ex_(net_ex), disk_ex_(net_ex) {}
    Builder& out(std::filesystem::path p) { out_ = std::move(p); return *this; }
    Builder& hash(FileHash h) { hash_ = h; return *this; }
    Builder& size(std::uint64_t s) { size_ = s; return *this; }
    Builder& aich(std::optional<AICHHash> a) { aich_ = std::move(a); return *this; }
    Builder& sources(std::vector<server::SourceEndpoint> s) {
      sources_.clear(); sources_.reserve(s.size());
      for (auto& endpoint : s) sources_.push_back(peer::PeerIdentity{endpoint, std::nullopt});
      return *this;
    }
    Builder& sources(std::vector<peer::PeerIdentity> s) { sources_ = std::move(s); return *this; }
    Builder& peer_sources(std::vector<peer::PeerSource> s) {
      sources_.clear(); sources_.reserve(s.size());
      for (const auto& source : s) sources_.push_back(peer::peer_identity(source));
      return *this;
    }
    Builder& obfuscation(peer::ObfuscationPolicy policy, std::optional<UserHash> local_user_hash) {
      obfuscation_policy_ = policy;
      local_user_hash_ = std::move(local_user_hash);
      return *this;
    }
    Builder& server(server::ServerConnection& s) { server_ = std::ref(s); return *this; }
    Builder& listener(peer::InboundListener& l) { listener_ = std::ref(l); return *this; }
    Builder& kad_network(kad::KadNetwork& k) { kad_network_ = std::ref(k); return *this; }
    // B4: kad_network 自身路由表为空的 ephemeral 实例场景下, run() 不能再靠
    // kad_network.routing_table().closest_to(...) 取 peers(结果恒为空)——peers 必须由调用方
    // 从"主"路由表(如 Session::Impl::kad, 与 ephemeral 查询实例分离)显式快照后传入。
    Builder& kad_peers(std::vector<kad::Contact> p) { kad_peers_ = std::move(p); return *this; }
    // 周期性 Kad 补源的 peers 提供者(见 KadPeersProvider 注释)。与 kad_peers 互补而非替代:
    // kad_peers 是 run() 开头首次查询用的一次性快照, provider 供 source_reask_supervisor 每个
    // 周期重新取当下快照。仅在同时注入了 kad_network 时生效。
    Builder& kad_peers_provider(KadPeersProvider p) { kad_peers_provider_ = std::move(p); return *this; }
    // F1: 周期性全局 UDP 取源的服务器列表提供者(见 UdpSourceServersProvider 注释)。
    Builder& udp_source_servers_provider(UdpSourceServersProvider p) {
      udp_source_servers_provider_ = std::move(p); return *this;
    }
    // F6: 同时连接/传输的对端数上限(见 kDefaultMaxPeerConnections 注释)。0 视为 1。
    Builder& max_peer_connections(std::size_t n) {
      max_peer_connections_ = n ? n : 1; return *this;
    }
    // 反封禁记账(见 file_request_ledger.hpp 顶部注释)。**注入 = 与调用方的其它下载共用一份**:
    // Session 持有一份供全部任务共用, 于是相位跨任务、跨暂停/恢复存活。不注入(默认) = run()
    // 自建一份 run 级账本, 语义与本次修复之前完全一致 —— 适用于一个进程只跑一次下载的
    // app::download_link(CLI)与绝大多数单测。
    // 用 shared_ptr 而非引用: Session::Impl 本身由 shared_ptr 管理, 而下载协程只持 weak_ptr
    // (见 session.hpp 的协程契约), Session 可能在 dl.run() 挂起期间被析构 —— 存引用就是一个
    // 悬垂窗口。shared_ptr 让 run() 的协程帧自己把账本保活到最后一个 worker 退出。
    Builder& file_request_ledger(std::shared_ptr<FileRequestLedger> l) {
      file_request_ledger_ = std::move(l); return *this;
    }
    // 对端信用记账(share/client_credits.hpp)。**下载侧必须接上这条线**: eMule 的排队优先级
    // score_ratio = (我们从该对端下载到的字节 × 2) / (我们上传给该对端的字节), 分子只能由下载侧
    // 记 —— 不注入的话 add_downloaded 在生产代码里一次都不会被调用, 所有对端的 score_ratio 恒
    // 退化成 1.0, 我方上传队列的互惠排序形同虚设。记账点就是收到 OP_SENDINGPART 的那一刻:
    // 按 (对端 user hash, 本帧数据字节数) 累加。
    // 裸指针而非引用/shared_ptr: 账本由 Session 拥有并与上传侧共用同一份(它比任何一次下载都长寿),
    // 下载只借用; 为空(默认) = 不记账, 行为与引入前完全一致(CLI/单测路径)。
    Builder& client_credits(share::ClientCredits* credits) { credits_ = credits; return *this; }
    Builder& disk_executor(boost::asio::any_io_executor ex) { disk_ex_ = ex; return *this; }
    Builder& ip_filter(std::shared_ptr<const infra::IPFilter> f, std::uint8_t level = 127) {
      ip_filter_ = std::move(f);
      ip_filter_level_ = level;
      return *this;
    }
    Builder& on_progress(ProgressFn fn) { on_progress_ = std::move(fn); return *this; }
    // 测速计数器(见 peer/c2c_connection.hpp request_blocks 的 wire_meter 注释)。注入一个由调用方
    // 持有的 uint64: 每收到一个属于本文件的数据子帧就累加该子帧的线上长度, 供调用方按自己的采样
    // 周期做差分算速度。
    // 【为什么不是回调而是计数器】这条路径每 ~10240 字节走一次, 一次下载几万次 —— 回调意味着几万
    // 次 std::function 间接调用与跨层通知风暴; 一次整数加法则是零成本。shared_ptr 而非引用/裸指针:
    // 下载协程的生命周期与调用方(Session::TaskEntry)并不严格嵌套(见 session.hpp 的协程契约),
    // 由计数器自己保活最省心。
    // 【纪律】它只喂速度: 可以大于 bytes_done(空闲超时丢弃、AICH 校验失败、整 part MD4 重置都会
    // 让线上字节白流), 绝不参与进度显示, 绝不写进 .part.met。进度的唯一真值是 PartFile 的块级
    // 状态(每次上报都由 pf.done_bytes() 重取, 见 download.cpp SharedState::sync_progress)。
    // 为空(默认) = 不计数, 行为与引入前完全一致。
    Builder& wire_meter(std::shared_ptr<std::uint64_t> counter) {
      wire_meter_ = std::move(counter); return *this;
    }
    // 源统计回调(见 StatsFn 注释)。为空(默认) = 不上报, 行为与引入前完全一致。
    Builder& on_stats(StatsFn fn) { on_stats_ = std::move(fn); return *this; }
    // P1(.part 参与分享): 可服务 part 集合的变化通知(见 PartialShareFn 注释)。
    Builder& on_partial_share(PartialShareFn fn) { on_partial_share_ = std::move(fn); return *this; }
    // 诊断事件落点(见 ed2k/util/diag.hpp)。默认构造的 DiagSink = 完全关闭, 每个埋点退化为一次
    // 整数比较, 不构造任何字符串 —— 这条路径每个块/每个 peer 都会走到, 零开销是硬要求。
    Builder& diag(DiagSink sink) { diag_ = std::move(sink); return *this; }
    Builder& stop_flag(std::shared_ptr<const bool> flag) { stop_ = std::move(flag); return *this; }
    MultiSourceDownload build();
   private:
    friend class MultiSourceDownload;
    boost::asio::any_io_executor net_ex_, disk_ex_;
    std::filesystem::path out_;
    FileHash hash_{};
    std::uint64_t size_ = 0;
    std::optional<AICHHash> aich_;
    std::vector<peer::PeerIdentity> sources_;
    peer::ObfuscationPolicy obfuscation_policy_ = peer::ObfuscationPolicy::disabled;
    std::optional<UserHash> local_user_hash_;
    std::optional<std::reference_wrapper<server::ServerConnection>> server_;
    std::optional<std::reference_wrapper<peer::InboundListener>> listener_;
    std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network_;
    std::vector<kad::Contact> kad_peers_;
    KadPeersProvider kad_peers_provider_;
    UdpSourceServersProvider udp_source_servers_provider_;
    std::size_t max_peer_connections_ = kDefaultMaxPeerConnections;
    std::shared_ptr<FileRequestLedger> file_request_ledger_;
    share::ClientCredits* credits_ = nullptr;
    std::shared_ptr<const infra::IPFilter> ip_filter_;
    std::uint8_t ip_filter_level_ = 127;
    ProgressFn on_progress_;
    StatsFn on_stats_;
    PartialShareFn on_partial_share_;
    std::shared_ptr<std::uint64_t> wire_meter_;
    DiagSink diag_;
    std::shared_ptr<const bool> stop_;
  };

  [[deprecated("Use MultiSourceDownload::Builder")]]
  MultiSourceDownload(boost::asio::any_io_executor ex,
                      const std::filesystem::path& out,
                      const FileHash& hash, std::uint64_t size,
                      const std::optional<AICHHash>& aich,
                      std::vector<server::SourceEndpoint> sources,
                      server::ServerConnection* server_conn = nullptr,
                      peer::InboundListener* listener = nullptr);

  [[deprecated("Use Builder.disk_executor()")]]
  void set_disk_executor(boost::asio::any_io_executor ex);
  // 在 run() 之前调用(与 set_disk_executor 同模式的后置注入, 避免再膨胀构造链):
  // 设置 C2C 握手对源通告的自身身份(client_id/server/tcp_port), 见 DownloaderIdentity 注释。
  void set_downloader_identity(DownloaderIdentity identity);

  // peer_reask_interval(P2c A8): 排队等待循环里"TCP 静默多久才发一次 UDP REASKFILEPING 保活"的
  // 周期; 生产默认 peer::kReaskInterval(60s, eMule 惯例)。测试可传短值, 避免真实等待一整分钟
  // 才走到 engine-to-engine 排队/reask 场景(见 session_test.cpp 的 EngineToEngine 用例)。
  boost::asio::awaitable<tl::expected<void,std::error_code>> run(
    std::chrono::milliseconds total_timeout, std::size_t max_retries = 3,
    std::chrono::milliseconds source_reask_interval = kSourceReaskInterval,
    std::chrono::milliseconds source_reconnect_backoff = kSourceReconnectBackoff,
    std::chrono::milliseconds peer_reask_interval = peer::kReaskInterval,
    std::chrono::milliseconds dead_source_cooldown = kDeadSourceCooldown);

  MultiSourceDownload(const MultiSourceDownload&) = delete;
  MultiSourceDownload& operator=(const MultiSourceDownload&) = delete;
  ~MultiSourceDownload();
  MultiSourceDownload(MultiSourceDownload&&) noexcept;
  MultiSourceDownload& operator=(MultiSourceDownload&&) noexcept;
 private:
  MultiSourceDownload(boost::asio::any_io_executor net_ex,
                      boost::asio::any_io_executor disk_ex,
                      std::filesystem::path out, FileHash hash, std::uint64_t size,
                      std::optional<AICHHash> aich,
                      std::vector<peer::PeerIdentity> sources,
                      std::optional<std::reference_wrapper<server::ServerConnection>> server_conn,
                      std::optional<std::reference_wrapper<peer::InboundListener>> listener,
                      std::optional<std::reference_wrapper<kad::KadNetwork>> kad_network,
                      std::vector<kad::Contact> kad_peers,
                      std::shared_ptr<const infra::IPFilter> ip_filter,
                      std::uint8_t ip_filter_level,
                      peer::ObfuscationPolicy obfuscation_policy,
                      std::optional<UserHash> local_user_hash,
                      ProgressFn on_progress,
                      std::shared_ptr<const bool> stop);
  struct Impl;
  std::unique_ptr<Impl> impl_;
  friend class Builder;
};

}
