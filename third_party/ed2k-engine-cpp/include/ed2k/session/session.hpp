#pragma once
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/export.hpp"
#include "ed2k/util/diag.hpp"
#include "ed2k/infra/preferences.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/app/server_session.hpp"

namespace ed2k::session {

enum class TaskState { queued, connecting, downloading, paused, completed, failed, cancelled };

struct TaskSnapshot {
  std::uint64_t id = 0;
  std::string name;
  FileHash hash;
  std::uint64_t total_size = 0;
  std::uint64_t bytes_done = 0;
  // 下载速率(1s 采样)。口径是**线上到达的字节**(每 ~10240 字节的数据子帧计一次), 不是 bytes_done
  // 的差分 —— 后者的记账单位是一个完整 AICH 块(184320 字节), 慢于 ~180KiB/s 的源(真实 eD2k 单源
  // 常在 5-50KiB/s)在一秒窗口内凑不齐一整块, 差分于是精确地读成 0, 表现为"速度频繁显示 0 B 而
  // 数据一直在收"。因此本字段可以在 bytes_done 一动不动时非零(数据在飞、块尚未凑齐), 也可以在
  // 线上字节最终被丢弃(空闲超时/AICH 校验失败/整 part MD4 重置)时非零而进度不涨 —— 那是真话,
  // 且正是判断"网卡在忙但下不动"所需的信息。要显示进度请一律用 bytes_done/total_size。
  std::uint64_t speed_bps = 0;
  // 迄今见过的全部源(只增不减, 含已放弃/冷却中的源)。下载开跑后由 download::StatsFn 持续回写,
  // 服务器周期重问 / Kad 周期查源 / SX2 源交换补进来的源都会体现在这里。
  std::size_t known_sources = 0;
  // 此刻仍有 peer_worker 协程在跑的源数(等名额中/连接中/排队中/传输中/退避中)。
  // **这不是"连接数"** —— 它可以有一两百个, 而其中真正握着 TCP 连接的最多 max_peer_connections
  // (默认 20)个。UI 上的"连接数"应当用下面的 connected_peers, 见 download::DownloadStats。
  std::size_t active_sources = 0;
  // 此刻真正持有对端连接名额的数量(被 max_peer_connections 钳住), 即 UI 口径的"连接数"。
  std::size_t connected_peers = 0;
  // 此刻停在对端上传队列里等放行的源数。connected_peers 很低而这个数很高 = 源都在排队,
  // 不是连不上; 二者都低而 known_sources 很高 = 源多但触达不了。
  std::size_t queued_sources = 0;
  // 此刻被反封禁相位闸门挡住的源数(见 download::DownloadStats::request_gated)。
  // 典型触发场景: 用户暂停再恢复 —— 账本是 Session 级的, 对暂停前刚问过的对端, 恢复后的第一次
  // 文件请求必须等满剩余的 peer_reask_interval(生产 600s)。此时 connected_peers/queued_sources/
  // speed_bps 全为 0, **和"下不动"长得一模一样**, 上层只有靠这个字段才分得出"刻意等待"。
  std::size_t request_gated_sources = 0;
  // 距离最早一个被挡住的源解禁还有多久(request_gated_sources == 0 时为 zero)。可直接当倒计时
  // 显示。**这个值在两次采样之间也是新鲜的**: Session 收到统计时把它换算成截止时刻存起来,
  // 每次 query/snapshot 现算(闸门期间引擎没有任何事件可挂, 只靠上报会让倒计时冻住)。
  std::chrono::milliseconds request_gate_remaining{0};
  TaskState state = TaskState::queued;
  std::error_code error;
  std::filesystem::path out_path;
};

struct SessionConfig {
  std::string nickname = "ed2k";
  std::uint16_t tcp_port = 4662;
  std::filesystem::path data_dir;                    // server.met 等数据目录
  std::size_t max_concurrent_tasks = 3;
  peer::ObfuscationPolicy obfuscation = peer::ObfuscationPolicy::disabled;
  std::optional<UserHash> user_hash;
  std::optional<app::ServerTarget> server_override;  // 测试/设置注入的优先服务器
  // 搜索时是否并发去 server.met 里**其余**服务器各搜一遍, 新增结果经 SearchResultsEvent 追加
  // (见该结构注释里的实测数字与理由)。关掉即退回"只搜已登录那一台"。
  bool multi_server_search = true;
  // 后台那一腿最多同时问几台。8 = login_with_rotation 首批并发窗口(kLoginRaceWindow)同值:
  // 真实 server.met 通常十几到几十台, 全量并发会瞬间开出几十条 TCP 且大多是死服务器, 而实测
  // 有效索引集中在头部几台。超出的按 server.met 顺序丢弃并在 diag 里记一条(不静默截断)。
  std::size_t multi_server_search_fanout = 8;
  std::chrono::milliseconds per_server_timeout = std::chrono::seconds(30);
  // 每次网络操作超时(非总时长); 即 per-op timeout, 用于握手/hashset/block/AICH 等 RPC 的单次
  // 快超时。P0 排队等待重构引入三层超时架构, 以下两类子步骤刻意不复用本值(与其解耦), 沿用
  // 本字段名不改(避免影响已消费该字段的外部调用方, 如 GDownload 侧的 overlay 集成):
  //   ① mule 扩展信息交换子步(握手内)固定用更短的独立值 peer::kMuleHandshakeTimeout(≈5s,
  //      见 c2c_connection.hpp), 不占用本值——纯 eDonkey 对端(不支持该扩展)原本要拖到整个
  //      per-op 预算才优雅降级, 现在把这一步的等待上限单独收紧。
  //   ② 上传排队等待(源发 QUEUERANKING 后, 见 peer_worker/queue_wait_phase, download.cpp)用
  //      独立的存活上限(≈30min, 随任何 inbound 刷新, st.stop/取消可提前退出), 不计入本值——
  //      排队是正常协议流程, 不应被这个"单次 RPC"超时打断。
  std::chrono::milliseconds task_io_timeout = std::chrono::seconds(60);
  // 编排监督(Task 6 source_reask_supervisor)周期重问服务器源的间隔; 生产默认 3 分钟(eMule 惯例),
  // 独立字段便于测试注入更短值。语义等同 download::kSourceReaskInterval。
  std::chrono::milliseconds source_reask_interval = std::chrono::minutes(3);
  // P2c A8: 本会话(作为下载方时)排队等待循环里"TCP 静默多久才发一次 UDP REASKFILEPING 保活"的
  // 周期; 生产默认 600s(语义等同 peer::kReaskInterval, 此处不直接引用该常量以避免 session.hpp
  // 新增对 peer_reask.hpp 的头文件依赖 —— 两处默认值必须保持同步, 改一处务必改另一处)。
  // 【必须 >= eMule/aMule MIN_REQUESTTIME(590s)】原值 60s 会触发对端 aggressive 封禁, 导致排队
  // 位置被清零、永不轮到上传槽(见 peer_reask.hpp kReaskInterval 注释)。测试可传短值。
  std::chrono::milliseconds peer_reask_interval = std::chrono::seconds(600);
  // F6: 单个下载任务同时连接/传输的对端数上限。默认 20, 与成熟客户端"每任务并发源"的量级一致。
  // 排队中的对端不占这个额度(只对正在连接/正在传输的对端计数), 详见 download.hpp
  // kDefaultMaxPeerConnections 注释。0 视为 1。
  std::size_t max_peer_connections = ed2k::download::kDefaultMaxPeerConnections;
  // P2c A7: 本会话(作为分享/上传方时)同时上传的活跃槽位数上限; 默认沿用旧硬编码值 10
  // (eMule 传统默认)。
  std::size_t max_upload_slots = 10;
  // U3: 全局上行限速(字节/秒), **0 = 不限速**(默认, 与接线本字段之前的行为完全一致)。
  // 【为什么必须有】此前 run_upload 构造 UploadSession 时 throttler 实参恒为 nullptr, 全仓库
  // 没有任何地方构造过 UploadBandwidthThrottler —— infra::Preferences::upload_limit_bps 解析了
  // 也没人读。多槽并发时上行被打满, 自身下载的 TCP ACK 与服务器/UDP 通信一起被挤压, 表现为
  // "一开始分享, 下载就变慢"。通行做法是开新上传槽之前先查全局上行是否已经超限; 本引擎的节流点
  // 更细: 每次向对端写块数据前按字节数取令牌(见 upload_throttler)。
  // 口径: 全部上传会话**共享同一个**限速器实例(Session::Impl 持有), 因此这是全局上行上限,
  // 不是每连接上限。宿主可用下面的 from_preferences() 一次性从 infra::Preferences 填进来,
  // 运行期改速用 Session::set_upload_limit_bps(scheduler 的时段限速就靠它落地)。
  std::uint64_t upload_limit_bps = 0;
  // P2c A7: 上传排队队列长度上限——超出后 STARTUPLOADREQ/REASKFILEPING 均判定为 QUEUEFULL 而非
  // 正常入队/维持排名, 促使下载方放弃该源而不是傻等一个进不去的队列。默认不限(SIZE_MAX, 保持
  // 与引入本字段之前完全一致的行为); 测试可传很小的值确定性触发 QUEUEFULL。
  std::size_t max_upload_queue_length = SIZE_MAX;
  // 启用 Kad(DHT) 子系统: 用 data_dir/nodes.dat 做种子引导, 维护路由表并可被其它 Kad 节点发现,
  // shutdown 时把当前路由表落盘回 nodes.dat。下载增源(find_sources)已接入(B4): run_task 从
  // 主路由表快照 peers 后, 新建一个独立 socket 的 ephemeral KadNetwork 专供该次下载查询, 不与
  // 本字段维护的常驻单读者 socket(kad_run/serve_once)抢包; 见 session.cpp::run_task 内注释。
  // kad_udp_port 端口绑定失败(如已被其它 Kad 客户端占用)时自动降级为不启用, 不影响 Session
  // 其余功能; kad_status().running 会反映实际是否成功启用。
  bool enable_kad = false;
  std::uint16_t kad_udp_port = 4672;    // Kad UDP 监听端口; 0 = 系统分配
  // 诊断事件回调(见 ed2k/util/diag.hpp 的 DiagFn 契约: 网络线程同步调用、不得抛异常、不得反调
  // 引擎方法)。为空(默认) = 完全关闭, 引擎内每个埋点退化为一次整数比较, 不构造任何字符串。
  // 事件覆盖: 服务器登录/取源、Kad 查源、SX2 源交换、setup 竞速、每个 peer worker 的生命周期、
  // 并发名额与防封禁账本、块分配与 MD4 校验。
  DiagFn diag;
  // 诊断最低级别(diag 非空时才有意义)。默认 info: 只出里程碑与每轮取源汇总, 一次下载几十行。
  // 排查"下不动"应当调到 debug(每个 peer 一两行, 一次下载几百行); trace 是每块/每包级别, 只在
  // 复现具体协议问题时开。
  DiagLevel diag_level = DiagLevel::info;

  // W1-4: 从宿主已解析的 infra::Preferences 一次性初始化。
  // 【为什么需要】Preferences 里那些**已经解析好却没有任何消费者**的字段(upload_limit_bps 是
  // 最典型的一个: 全仓库没有一处把它读进 SessionConfig)只能靠宿主逐字段手抄, 抄漏一个就是一条
  // 静默失效的设置 —— 本仓库自带的 CLI 宿主至今没接 upload_limit_bps, 用户改了配置也不限速。
  // 只映射语义**一一对应**的字段, 其余保持本结构体的默认值(刻意不猜: 例如 Preferences 的
  // max_connections 是全局连接上限, 与本结构体的 max_peer_connections"单任务并发对端数"不是
  // 一回事, 硬映射会把一个 200 直接写成每任务 200 条连接)。
  static SessionConfig from_preferences(const infra::Preferences& prefs);
};

// 状态事件携带字节数快照(P1 终态真值): 终态(completed/failed/paused)事件此前不带任何字节
// 信息, 宿主只能用最后一次周期采样的缓存值当"已传输"显示 —— 失败任务的采样可能停在几秒前,
// 数字系统性偏高(完成态偏低)。bytes_done 是事件发出那一刻 PartFile 块级记账的真值(与
// TaskSnapshot::bytes_done 同源同口径), total_size 一并给出免得宿主再查一次快照。
struct TaskStateEvent {
  std::uint64_t task_id = 0;
  TaskState state = TaskState::queued;
  std::error_code error;
  std::uint64_t bytes_done = 0;
  std::uint64_t total_size = 0;
};

struct ServerInfo {                      // UI 服务器列表行
  IPv4 ip; std::uint16_t port = 0;
  std::string name;                      // 来自 server.met tags 或 IDENT, 可为空
  bool connected = false;
  std::uint32_t users = 0;               // met 静态值; 已连接行为实时值
  std::uint32_t files = 0;               // 同上
  std::uint32_t max_users = 0;           // 仅 met 静态值(SERVERSTATUS 不含此项)
};
struct ServerStateEvent {                // 服务器连接状态变化事件
  bool connected = false;
  IPv4 ip; std::uint16_t port = 0;
  std::string name;
  bool high_id = false;
  std::uint32_t users = 0, files = 0;
};
// 多服务器搜索的增量结果。eD2k 每台服务器的文件名索引互相独立, 只搜"登录到的那一台"会系统性
// 漏结果。实测(8 台 server.met, 关键词 ubuntu, `ed2k-tool --diag:debug session-search` 可复现):
//   已登录那台(ed2k-rust)   52 条    <- 改动前用户能看到的全部
//   45.87.41.16             41 条
//   91.208.162.182          89 条
//   213.141.198.207        132 条
//   91.208.162.87/77.42.68.79/176.123.5.89/85.121.5.137  各 153 条
//   去重并集                724 条    <- 改动后
// 即改动前只能拿到 7% 的结果。而且丢的不是随机一份: login_with_rotation 是"并行竞速、首个成功
// 者胜出", 赢的恒定是登录最快的那台(3~5s), 慢 5~10 秒的 lugdunum 那组永远轮不到, 而它们恰好
// 是索引最大的 —— 我们系统性地只拿到最小的那份。
//
// 形态对照 eMule: CSearchDlg 的"全局搜索"把同一个查询发给服务器列表里每一台, 结果按到达顺序
// 陆续并进同一张列表(OnSearchResult 增量插入), 而不是等齐了一次性出。这里同构:
// search() 仍按原时机返回已登录那台的结果(首屏不变慢), 随后后台并发登录其余服务器, 每答完
// 一台就发一个本事件, items 只含**本批新增**(已按 hash 与此前全部批次去重)。
//
// 为什么走 TCP 而不是 UDP GLOBSEARCHREQ: 后者是 eMule 的"全局搜索"机制、开销低得多, 但实测
// 用户 met 里 8 台服务器对它全部零应答(同样的 UDP 端口 GLOBGETSOURCES2 是通的, 265~363ms),
// lugdunum 普遍把它关了。用 `ed2k-tool search-udp` 可复现。
//
// 过期批次由引擎侧按搜索代次拦掉, 不会发给宿主, 因此本事件不带 id: 宿主收到就无条件追加。
//
// 【final 的契约】cfg.multi_server_search 为真且 search() **成功返回**时, 宿主必定会收到恰好
// 一个 final=true 的事件 —— 即使 server.met 里没有别的服务器可问(此时它在 search() 返回后
// 立即发出)。宿主可以放心用它把"搜索中"状态复位: 少了这条保证, 只有一台服务器的用户会看到
// 界面一直转圈到自己的超时兜底。
// 唯二不发 final 的情形: ① 本次搜索被更晚的一次 search() 抢占(那一次会发它自己的 final);
// ② 会话正在关停。两者宿主都不需要再复位什么。
struct SearchResultsEvent {
  std::vector<server::SearchResultItem> items;   // 本批新增条目; final 批恒为空
  IPv4 ip; std::uint16_t port = 0;               // 结果来自哪台服务器(final 批为占位 0 值)
  bool final = false;                            // true = 本次搜索的所有服务器都已收尾
};
using SessionEvent = std::variant<TaskStateEvent, ServerStateEvent, SearchResultsEvent>;

// search() 过滤条件: 类型/最小大小/最少源数, 均为 0/Any 表示不限, 按需组合进 SearchExpr。
struct SearchFilters {
  server::FileType type = server::FileType::Any;
  std::uint64_t min_size = 0;   // 字节; 0 = 不限
  std::uint32_t min_avail = 0;  // 最少源数; 0 = 不限
};

// 分享的文件信息(UI 展示用), 对应 share::KnownFileDB 中的一条记录。
struct SharedFileInfo {
  std::string name;
  std::filesystem::path path;
  std::uint64_t size = 0;
  FileHash hash;
  // 本会话累计上传字节数的近似值: share::ClientCredits 只按对端(UserHash)记账, 不区分具体
  // 文件, 因此这里用会话内全部上传字节的汇总近似代表——只分享单个文件时是精确值, 同时分享
  // 多个文件时无法精确拆分到每个文件。
  std::uint64_t uploaded = 0;
  std::uint32_t requests = 0;  // 会话内累计被请求次数(目录重扫时按 hash 保留)
};

// 上传统计快照(UI 展示用)。
struct UploadStats {
  std::size_t active_sessions = 0;   // 当前在途的入站上传会话数
  std::uint64_t total_uploaded = 0;  // 本会话累计上传字节数(全部对端汇总)
  // 本会话累计**从**对端下载到的字节数(share::ClientCredits 记的那一份, 全部对端汇总)。
  // 与 TaskSnapshot::bytes_done 是两个口径: 后者是单个任务的落盘进度, 这里是互惠账本的分子
  // (eMule GetDownloadedTotal), 与 total_uploaded 一起构成我方对每个对端的分享比。
  // 【为什么现在才有值】下载侧的 add_downloaded 记账在第二批就做好了, 但生产路径一直没有把
  // Session 的账本注入 MultiSourceDownload::Builder(见 run_task 里 builder.client_credits),
  // 于是这个数在生产上恒为 0, credits 比例式评分的分子也恒为 0。
  std::uint64_t total_downloaded = 0;
  std::uint64_t speed_bps = 0;       // 上传速率(1s 采样, 全局)
  std::uint32_t queued_count = 0;    // 等待上传的排队人数
};

// GUI 友好的任务管理门面: 任务注册表 + 下载编排协程 + 并发调度 + 1s 速度采样 + 状态事件。
// 契约(调用方必须遵守):
//  1. 所有公共方法必须在网络线程(rt.executor())上调用; 内部状态无 mutex/condition_variable。
//  2. set_event_handler 注册的回调不得抛出异常(在 detached 协程内触发, 抛出会 std::terminate);
//     回调内也不得反过来调用 Session 的方法(如 add_download/cancel), 应把事件转投到 UI 线程后处理。
//  3. 同一条服务器连接上的前台请求(connect_server/search/update_server_met 等)必须串行:
//     await 上一个完成后再发起下一个, 不可并发。否则会在同一 socket 上产生并发 recv(单读者模型
//     被破坏)。下载任务各自独立连接, 不受此限。
// 维护者注意: 新增任何跨 co_await 的成员协程时, 必须沿用 run_task/sampler 的 weak_ptr 驱动模式
//   (每次 co_await 后 weak.lock() 判空 + 检查 shutting_down, 绝不跨 co_await 解引用 this/impl_),
//   否则调用方在协程挂起期间销毁 Session 会造成 use-after-free。
class ED2K_EXPORT Session {
 public:
  Session(net::IoRuntime& rt, SessionConfig cfg);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;
  // 契约: 所有方法必须在网络线程(rt.executor())上调用
  std::uint64_t add_download(const Ed2kFileLink& link, const std::filesystem::path& save_dir);
  bool pause(std::uint64_t id);                       // queued/connecting/downloading → paused
  bool resume(std::uint64_t id);                      // paused/failed → queued(重新排队, .part.met 续传)
  bool cancel(std::uint64_t id, bool remove_files);   // 任意态 → 移除任务; remove_files 删数据+met(延迟到协程退出后)
  std::optional<TaskSnapshot> query(std::uint64_t id) const;
  std::vector<TaskSnapshot> query_all() const;
  void set_event_handler(std::function<void(const SessionEvent&)> handler);
  void shutdown() noexcept;   // 置停全部任务; 幂等; 析构自动调用

  // 服务器管理: 连接状态 + 列表维护 + server.met 持久化。所有方法必须在网络线程调用。
  // target 为空时按 cfg.server_override + server.met + 内建 fallback 轮换登录。
  // 方案 C(见 session.cpp 实现注释): 登录成功后先同步读一个短窗口(<= 2s)捕获服务器初始推送
  // 快照(SERVERSTATUS/SERVERIDENT), 之后由一个常驻读协程按 500ms 切片继续读该连接, 与
  // search/update_server_met 等前台请求共用同一把请求门闸(单读者铁律不变)。因此服务器随后推来的
  // 状态更新与 OP_CALLBACKREQUESTED 都能被及时读出。
  // 仍然保留的降级: 不主动检测服务器掉线——常驻读者只把推送读出来, 不改变连接状态语义, 断线仍
  // 要等下一次前台请求(如 search)失败时才被发现。
  boost::asio::awaitable<tl::expected<server::LoginResult, std::error_code>>
    connect_server(std::optional<app::ServerTarget> target);
  void disconnect_server();                                       // 幂等; 未连接时 no-op
  bool server_connected() const;
  std::vector<ServerInfo> server_list() const;
  bool add_server(IPv4 ip, std::uint16_t port, const std::string& name);   // 去重; 落盘 server.met
  bool remove_server(IPv4 ip, std::uint16_t port);                          // 落盘 server.met
  // 从 url 下载 server.met, 按 (ip,port) 去重合并进当前列表并落盘, 返回新增条数。
  boost::asio::awaitable<tl::expected<std::size_t, std::error_code>>
    update_server_met(const std::string& url);

  // 搜索: 关键词 + 类型/大小/源数过滤。需已 connect_server, 否则返回 errc::connect_failed。
  // 返回值是**已登录那台服务器**的结果(时机与单服务器时代一致, 首屏不变慢); server.met 里其余
  // 服务器由后台并发登录后各搜一遍, 新增条目经 SearchResultsEvent 陆续追加(见该结构注释)。
  // 后台这一腿由 cfg.multi_server_search 控制, 默认开; 关掉即退回"只搜已登录那台"的旧行为。
  boost::asio::awaitable<tl::expected<std::vector<server::SearchResultItem>, std::error_code>>
    search(const std::string& keyword, const SearchFilters& filters);

  // 取回上一次 search 的下一批结果(OP_QUERY_MORE_RESULT)。必须与 search 在同一连接上
  // 串行调用(单读者); 未连接返回 connect_failed。空列表表示服务器已无更多结果。
  boost::asio::awaitable<tl::expected<std::vector<server::SearchResultItem>, std::error_code>>
  search_more();

  // Kad(DHT) 状态: running 反映 cfg.enable_kad 是否生效(网络对象是否已构造), contacts 为路由表
  // 当前联系人数。cfg.enable_kad=false 时恒为 {false, 0}。
  // udp_key: 本节点当前的 Kad UDP 混淆密钥(K5)。随 data_dir/kad_key.dat 持久化, 重启后不变 ——
  // 旧对端用我们上一把 key 加密的包才解得开(落盘/读回见 session.cpp 的 read_kad_udp_key /
  // write_kad_udp_key 与 kKadKeyFileName 注释)。未启用 Kad 时为 0。
  struct KadStatus { bool running = false; std::size_t contacts = 0; std::uint32_t udp_key = 0; };
  KadStatus kad_status() const;

  // Kad(DHT) 关键词搜索。为绕开常驻 kad_run 协程对主 Kad socket 的单读者独占, 每次搜索
  // 构造一个临时 KadNetwork(ephemeral 端口)独立收发, 待查询 peer 取自主实例路由表快照,
  // 用完即弃。Kad 未启用或路由表为空时返回 errc::connect_failed(沿用现有错误码, 不新增)。
  // 契约: 必须在网络线程(rt.executor())上调用。
  boost::asio::awaitable<tl::expected<std::vector<kad::KadSearchEntry>, std::error_code>>
  kad_search(const std::string& keyword);

  // 分享与上传: 重新扫描 dirs 下全部文件并(重新)启动入站上传监听; dirs 为空则停止分享、释放
  // listener。哈希扫描经磁盘线程执行, 不阻塞网络线程。已连接服务器时会尝试发布分享列表给服务器
  // (失败仅记日志, 不影响本方法返回值)。分享的入站上传与下载侧的 LowID 回调**共用同一个**
  // cfg.tcp_port 上的 listener 实例(统一入站分诊: 上传走 sink, 回调按 client_id 路由), 二者
  // 不再互斥, 谁先要谁创建、最后一个持有者释放时关闭 —— 见 src/session/session.cpp
  // Impl::ensure_listener。仅当该端口被**外部进程**占住而 bind 失败时才降级: 本方法照常完成
  // 扫描/发布, 只是不启动入站上传(记一条 warn, 返回值仍为成功)。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    set_shared_dirs(std::vector<std::filesystem::path> dirs);
  std::vector<SharedFileInfo> shared_files() const;
  UploadStats upload_stats() const;

  // W1-4: 运行期改全局上行限速(字节/秒, 0 = 不限)。infra::Scheduler 的时段限速规则要靠这个入口
  // 才能落地 —— 它按"星期几 + 当日分钟"给出 BandwidthLimits, 宿主每分钟查一次并在值变化时调用
  // 本方法; 没有这个入口时 scheduler 在整个仓库里没有任何消费者(限速只能在构造 Session 时定死)。
  // 立即对**已经在传的**上传会话生效(全部会话共享同一个限速器实例)。
  // 边界: 改速会重置限速器内部的"下一次可发时刻", 因此紧随其后的第一次取令牌不排队 —— 对分钟级
  // 的时段切换无意义, 但不要拿它当每秒调用的动态限速接口。契约同上: 必须在网络线程调用。
  void set_upload_limit_bps(std::uint64_t bps);
  std::uint64_t upload_limit_bps() const;
 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;   // 协程持 weak_ptr, Session 销毁后挂起协程安全退化
};

}
