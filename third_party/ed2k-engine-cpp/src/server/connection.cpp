#include "ed2k/server/connection.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/net/connection.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/util/error.hpp"
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <spdlog/spdlog.h>
#include <chrono>
#include <map>
#include <span>
#include <string>
#include <utility>
#include <vector>
namespace ed2k::server {
namespace asio = boost::asio;
using clock_type = std::chrono::steady_clock;

namespace {
// OP_CALLBACK_FAIL: 服务器对 OP_CALLBACKREQUEST 的失败应答(载荷 = 4 字节 client_id)。
// 【为什么写在这里而不是 opcodes.hpp】opcodes.hpp 不在本次改动的文件范围内; 常量语义与
// op::CALLBACKREQUESTED(0x35) 相邻, 归位到 op:: 是后续该文件可动时的清理项(见返回值 CROSS-FILE)。
// 值取自 eMule ED2KProtocol/aMule ServerSocket.cpp 的 OP_CALLBACK_FAIL。
constexpr std::uint8_t kOpCallbackFail = 0x36;
// 登录窗口内缓存的服务器文本消息条数上限: 恶意/话痨服务器不该能靠推送把我们的内存喂大。
constexpr std::size_t kMaxLoginMessages = 8;
}

struct ServerConnection::SubscriptionState {
  std::map<std::size_t, std::function<void(const ServerEvent&)>> sinks;
  std::size_t next_id = 1;
};

// B2(Task 7): 前台请求串行化门闸的 RAII 令牌持有者。co_await acquire_request_gate() 取得,
// 析构(正常 co_return / 异常 / 提前返回)时放回令牌, 保证任一时刻至多一个前台请求独占该连接。
struct ServerRequestGate {
  asio::experimental::channel<void(boost::system::error_code)>* ch = nullptr;
  explicit ServerRequestGate(asio::experimental::channel<void(boost::system::error_code)>* c) noexcept : ch(c) {}
  // is_open() 守卫不是防御性冗余, 是必需的。本对象是协程局部量, 而**协程帧可能在 io_context
  // 析构时才被销毁**(detached 的常驻空闲读者挂在 receive_events 里, 没人跑 context 就没人唤醒它)。
  // ~io_context 的顺序是先 shutdown_services 释放 channel 上排队的 op, 再销毁协程帧 —— 此刻无条件
  // try_send 就会走进已释放的 op(实测 SEH 0xC0000005: rax=0 后 mov rax,[rax+8])。
  // 关掉的 channel 上 try_send 是安全的空操作, 所以 close() 会先把门闸关掉(见 ServerConnection::close)。
  ~ServerRequestGate(){ if(ch && ch->is_open()) ch->try_send(boost::system::error_code{}); }
  ServerRequestGate(const ServerRequestGate&) = delete;
  ServerRequestGate& operator=(const ServerRequestGate&) = delete;
  ServerRequestGate(ServerRequestGate&& o) noexcept : ch(o.ch){ o.ch = nullptr; }
  ServerRequestGate& operator=(ServerRequestGate&&) = delete;
};

struct ServerConnection::Impl {
  explicit Impl(asio::any_io_executor ex)
    : conn(ex), observers(std::make_shared<SubscriptionState>()), request_gate(ex, 1) {
    // 初始塞一个令牌: 门闸起始态=空闲可用(仿 download.cpp 的 ReaskGate)。
    request_gate.try_send(boost::system::error_code{});
  }

  void dispatch_push(const net::Packet& pkt);
  // reject_is_login_failure: 只有登录期(等 IDCHANGE)才把 OP_REJECT 判为 errc::login_rejected。
  // 【为什么必须分开】REJECT 是"服务器拒绝了刚才那条命令", 不带任何命令标识。此前它在所有等待
  // 里都被映射成 login_rejected: 服务器对一条无关命令(常见于 OFFERFILES 超限/GETSOURCES 频率
  // 限制)回一个良性 REJECT, 恰好在门闸内等待的 get_sources/search 就被以"登录被拒"中止, run_task
  // 于是把一条完全健康的连接上的任务标成 failed, 错误码还把排障引到登录去。
  // 正确做法: 非登录期收到 OP_REJECT 只记一条 debug 日志, 状态机回到读下一帧, 不中止任何东西。
  asio::awaitable<tl::expected<net::Packet,std::error_code>>
    pump_until(std::uint8_t want, std::chrono::milliseconds budget,
               bool reject_is_login_failure = false);
  // B2(Task 7): 串行化同一连接上的前台请求(search/search_more/get_sources/get_server_list)。
  // 方案 C 让连接在 login 后转入空闲、由单个前台请求独占读取; 但 max_concurrent_tasks 默认 3, 且
  // 下载任务改用已连搜索服务器(self->login->conn)取源后, 多任务的 get_sources 会并发 send+pump_until
  // (recv)——asio 不允许同 socket 并发读, eD2k 响应又无请求 ID 会互相错投。容量 1 的 channel 作二元
  // 信号量把前台请求串行化。connect_and_login(登录)在连接刚建立、无并发前台请求时不参与本门闸;
  // receive_events(connect_server 快照窗口)原也豁免, 但终审 C1 发现它会与"连接刚 emit connected 后
  // 立即启动的下载"的 get_sources 并发 recv, 已纳入本门闸(见 receive_events 实现)。
  asio::awaitable<ServerRequestGate> acquire_request_gate(){
    // 用 as_tuple 而不是让 use_awaitable 抛: close() 之后门闸 channel 是关闭态, async_receive 会以
    // channel_closed 完成 —— 抛出去的话, 挂在这里的 detached 常驻读者就会以未捕获异常终止进程,
    // 把一次正常的关闭变成 terminate。拿不到令牌时返回一个**空持有者**(析构不回令牌): 连接既已
    // 关闭, 调用方随后的 send/recv 会立刻以 connection_closed 失败, 串行化也就无从谈起。
    auto [ec] = co_await request_gate.async_receive(asio::as_tuple(asio::use_awaitable));
    if(ec) co_return ServerRequestGate{nullptr};
    co_return ServerRequestGate{&request_gate};
  }

  // P0-1 余留: 记下这次登录的真值, 供 publish_files 填 OFFERFILES 每条目的 client_id/port。
  void remember_login(const IdChange& ic, std::uint16_t client_port) noexcept {
    login_client_id = ic.id;
    login_high_id = ic.high_id();
    login_client_port = client_port;
    logged_in = true;
  }

  net::Connection conn;
  std::shared_ptr<SubscriptionState> observers;
  asio::experimental::channel<void(boost::system::error_code)> request_gate;
  // P0-1 余留: 登录结果的真值副本, 供 publish_files 填 OFFERFILES 每条目的 client_id/port。
  // 由 connect_and_login/connect_and_login_via_proxy 在拿到 IDCHANGE 之后写入。
  std::uint32_t login_client_id = 0;
  std::uint16_t login_client_port = 0;
  bool login_high_id = false;
  bool logged_in = false;
  // P3: 登录窗口内的 OP_SERVERMESSAGE 缓存(见 LoginResult::messages)。
  bool capture_login_messages = false;
  std::vector<std::string> login_messages;

  // P3: 登录期间开启 SERVERMESSAGE 缓存的 RAII 开关 —— connect_and_login 有 5 个提前返回点,
  // 手写 `capture = false` 必漏一个, 漏掉之后连接会在整个生命周期里持续往缓存里堆消息。
  struct MessageCapture {
    Impl* impl;
    explicit MessageCapture(Impl* i) noexcept : impl(i) {
      impl->login_messages.clear();
      impl->capture_login_messages = true;
    }
    ~MessageCapture(){ impl->capture_login_messages = false; }
    MessageCapture(const MessageCapture&) = delete;
    MessageCapture& operator=(const MessageCapture&) = delete;
  };
};

ServerConnection::Subscription::Subscription(std::weak_ptr<SubscriptionState> state, std::size_t id) noexcept
  : state_(std::move(state)), id_(id) {}
ServerConnection::Subscription::~Subscription() { reset(); }
ServerConnection::Subscription::Subscription(Subscription&& other) noexcept
  : state_(std::move(other.state_)), id_(std::exchange(other.id_, 0)) {}
ServerConnection::Subscription& ServerConnection::Subscription::operator=(Subscription&& other) noexcept {
  if(this != &other){
    reset();
    state_ = std::move(other.state_);
    id_ = std::exchange(other.id_, 0);
  }
  return *this;
}
void ServerConnection::Subscription::reset() noexcept {
  if(id_ == 0) return;
  if(auto state = state_.lock()) state->sinks.erase(id_);
  id_ = 0;
}

ServerConnection::ServerConnection(asio::any_io_executor ex) : impl_(std::make_unique<Impl>(ex)) {}
ServerConnection::~ServerConnection() = default;
ServerConnection::ServerConnection(ServerConnection&&) noexcept = default;
ServerConnection& ServerConnection::operator=(ServerConnection&&) noexcept = default;

ServerConnection::Subscription ServerConnection::on_event(std::function<void(const ServerEvent&)> sink){
  const auto id = impl_->observers->next_id++;
  impl_->observers->sinks.emplace(id, std::move(sink));
  return Subscription{impl_->observers, id};
}
void ServerConnection::set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level) {
  impl_->conn.set_ip_filter(std::move(filter), level);
}
void ServerConnection::close() noexcept {
  impl_->conn.close();
  // 一并关掉前台请求门闸。close() 之后这条连接不会再有新的前台请求, 而**已经挂在门闸里的等待者
  // 需要被叫醒**(async_receive 以 channel_closed 返回), 否则它们会一直挂到 io_context 析构 ——
  // 那正是 ~ServerRequestGate 走进已释放 op 的场景(见该析构函数的注释)。
  // 关闭是幂等的, 重复 close() 安全。
  impl_->request_gate.close();
}
bool ServerConnection::is_open() const noexcept { return impl_->conn.is_open(); }

void ServerConnection::Impl::dispatch_push(const net::Packet& pkt){
  // P3: 登录窗口的文本消息先落缓存, **在 sinks 空判之前** —— 这一条恰恰是"此刻还没有任何
  // 订阅者"的窗口(订阅要等 connect_and_login 返回后才可能发生), 放到空判之后等于没做。
  if(capture_login_messages && pkt.opcode == op::SERVERMESSAGE
     && login_messages.size() < kMaxLoginMessages){
    if(auto d = decode_server_message(std::span<const std::byte>{pkt.payload}))
      login_messages.push_back(std::move(*d));
  }
  if(observers->sinks.empty()) return;
  auto dispatch = [&](ServerEvent event) {
    std::vector<std::function<void(const ServerEvent&)>> sinks;
    sinks.reserve(observers->sinks.size());
    for(auto& [id, sink] : observers->sinks) sinks.push_back(sink);
    for(auto& sink : sinks) sink(event);
  };
  std::span<const std::byte> p{pkt.payload};
  switch(pkt.opcode){
    case op::SERVERMESSAGE: { auto d=decode_server_message(p); if(d) dispatch(ServerMessageEvent{std::move(*d)}); break; }
    case op::SERVERSTATUS:  { auto d=decode_server_status(p);  if(d) dispatch(ServerStatusEvent{d->users,d->files}); break; }
    case op::SERVERIDENT:   { auto d=decode_server_ident(p);   if(d) dispatch(ServerIdentEvent{d->hash,d->ip,d->port,d->name,d->description}); break; }
    case op::SERVERLIST:    { auto d=decode_server_list(p);    if(d) dispatch(ServerListEvent{std::move(*d)}); break; }
    case op::CALLBACKREQUESTED: { auto d=decode_callback_requested(p); if(d) dispatch(CallbackRequestedEvent{d->ip,d->port}); break; }
    case kOpCallbackFail: {
      // 载荷 = 4 字节 client_id(我方 CALLBACKREQUEST 里发过去的那个)。messages.cpp 里没有对应的
      // decode 原语(那是 opcodes/messages 那对文件的活儿), 这里就地读 —— 结构简单到没有歧义。
      codec::ByteReader r(p);
      const auto client_id = r.u32();
      if(r.ok()) dispatch(CallbackFailedEvent{client_id});
      break;
    }
    default: break;
  }
}

asio::awaitable<tl::expected<net::Packet,std::error_code>>
ServerConnection::Impl::pump_until(std::uint8_t want, std::chrono::milliseconds budget,
                                   bool reject_is_login_failure){
  auto deadline = clock_type::now() + budget;
  while(true){
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
    if(rem.count() <= 0) co_return tl::unexpected(make_error_code(errc::timed_out));
    auto rp = co_await conn.recv(rem);
    if(!rp) co_return tl::unexpected(rp.error());
    auto& pkt = *rp;
    if(pkt.opcode == want) co_return pkt;
    if(pkt.opcode == op::REJECT){
      if(reject_is_login_failure) co_return tl::unexpected(make_error_code(errc::login_rejected));
      // 非登录期的良性拒绝: 只记日志继续泵(理由见本函数声明处的长注释)。
      spdlog::debug("ServerConnection: server rejected a command (OP_REJECT) while waiting for "
                    "opcode 0x{:02x}; ignoring", want);
      continue;
    }
    bool is_push = (pkt.opcode==op::SERVERMESSAGE||pkt.opcode==op::SERVERSTATUS||pkt.opcode==op::SERVERIDENT
                    ||pkt.opcode==op::SERVERLIST||pkt.opcode==op::CALLBACKREQUESTED
                    ||pkt.opcode==kOpCallbackFail);
    if(is_push){
      dispatch_push(pkt);
      if(want == op::NONE) co_return pkt;        // receive_events：收一个推送即返回
      continue;
    }
    // 未知/非预期响应类 opcode：记录并跳过（继续泵）
    continue;
  }
}

asio::awaitable<tl::expected<LoginResult,std::error_code>>
ServerConnection::connect_and_login(IPv4 ip, std::uint16_t port, const LoginParams& p, std::chrono::milliseconds timeout){
  Impl::MessageCapture capture{impl_.get()};   // P3: 登录窗口的 SERVERMESSAGE 就地缓存
  auto cr = co_await impl_->conn.connect(ip, port, timeout);
  if(!cr) co_return tl::unexpected(cr.error());
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::LOGINREQUEST; req.payload = encode_login(p);
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::IDCHANGE, timeout, /*reject_is_login_failure=*/true);
  if(!rp) co_return tl::unexpected(rp.error());
  auto ic = decode_id_change(rp->payload);
  if(!ic) co_return tl::unexpected(ic.error());
  LoginResult lr; lr.client_id = ic->id; lr.flags = ic->flags; lr.high_id = ic->high_id();
  lr.messages = impl_->login_messages;
  impl_->remember_login(*ic, p.client_port);   // P0-1: 供 publish_files 填真实 client_id/port
  co_return lr;
}

asio::awaitable<tl::expected<LoginResult,std::error_code>>
ServerConnection::connect_and_login_via_proxy(const infra::ProxyConfig& proxy,
                                              IPv4 ip,
                                              std::uint16_t port,
                                              const LoginParams& p,
                                              std::chrono::milliseconds timeout){
  Impl::MessageCapture capture{impl_.get()};   // P3: 同 connect_and_login
  auto cr = co_await impl_->conn.connect_via_proxy(proxy, ip, port, timeout);
  if(!cr) co_return tl::unexpected(cr.error());
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::LOGINREQUEST; req.payload = encode_login(p);
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::IDCHANGE, timeout, /*reject_is_login_failure=*/true);
  if(!rp) co_return tl::unexpected(rp.error());
  auto ic = decode_id_change(rp->payload);
  if(!ic) co_return tl::unexpected(ic.error());
  LoginResult lr; lr.client_id = ic->id; lr.flags = ic->flags; lr.high_id = ic->high_id();
  lr.messages = impl_->login_messages;
  impl_->remember_login(*ic, p.client_port);
  co_return lr;
}

const std::vector<std::string>& ServerConnection::login_messages() const noexcept {
  return impl_->login_messages;
}

asio::awaitable<tl::expected<std::vector<SearchResultItem>,std::error_code>>
ServerConnection::search(const SearchExpr& expr, std::chrono::milliseconds timeout){
  auto gate = co_await impl_->acquire_request_gate();   // B2: 串行化同一连接的前台请求
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::SEARCHREQUEST; req.payload = encode_search(expr);
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::SEARCHRESULT, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_search_result(rp->payload);
}

asio::awaitable<tl::expected<std::vector<SearchResultItem>,std::error_code>>
ServerConnection::search_more(std::chrono::milliseconds timeout){
  auto gate = co_await impl_->acquire_request_gate();   // B2: 串行化同一连接的前台请求
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::QUERYMORERESULTS;
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::SEARCHRESULT, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_search_result(rp->payload);
}

asio::awaitable<tl::expected<FoundSources,std::error_code>>
ServerConnection::get_sources(const FileHash& h, std::uint64_t size, std::chrono::milliseconds timeout){
  auto gate = co_await impl_->acquire_request_gate();   // B2: 串行化同一连接的前台请求(多下载任务并发取源)
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::GETSOURCES; req.payload = encode_get_sources(h, size);
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  // S2: 必须**逐帧比对 hash**, 不能只按 opcode 认第一个 FOUNDSOURCES。
  // 【为什么】门闸只保证"同一时刻至多一个前台请求", 不保证"上一个请求的应答已经被取走":
  // 任务 A 的 get_sources 超时后释放门闸, A 的迟到 FOUNDSOURCES 仍留在 socket 里; 任务 B 随后
  // 泵到的第一帧就是 A 的应答 —— B 拿着文件 A 的源去连(全部白连), 而 B 自己的应答又留给下一个
  // 请求, 这条连接从此**永久 off-by-one** 直到换服务器。
  // 修法: 解析 FOUNDSOURCES 时必须带上"期待的文件 hash", 载荷里的 hash 不符就直接丢弃该帧。
  // 此处丢弃后**继续泵**(不是失败返回), 因为紧随其后的往往就是本请求的正确应答 —— 一并把
  // 陈旧帧从 socket 里排干净。
  const auto deadline = clock_type::now() + timeout;
  while(true){
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
    if(rem.count() <= 0) co_return tl::unexpected(make_error_code(errc::timed_out));
    auto rp = co_await impl_->pump_until(op::FOUNDSOURCES, rem);
    if(!rp) co_return tl::unexpected(rp.error());
    auto fs = decode_found_sources(rp->payload);
    // 解码失败保持原行为(直接上报): 那是畸形帧, 不是"别人的应答", 不该被当成可以跳过的陈旧包。
    if(!fs) co_return fs;
    if(fs->hash == h) co_return fs;
    spdlog::debug("ServerConnection::get_sources: dropping stale OP_FOUNDSOURCES for another file "
                  "({} source(s)); still waiting for the requested hash", fs->sources.size());
  }
}
asio::awaitable<tl::expected<std::vector<std::pair<IPv4,std::uint16_t>>,std::error_code>>
ServerConnection::get_server_list(std::chrono::milliseconds timeout){
  auto gate = co_await impl_->acquire_request_gate();   // B2: 串行化同一连接的前台请求
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::GETSERVERLIST; req.payload = encode_get_server_list();
  auto sr = co_await impl_->conn.send(req);
  if(!sr) co_return tl::unexpected(sr.error());
  auto rp = co_await impl_->pump_until(op::SERVERLIST, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return decode_server_list(rp->payload);
}
asio::awaitable<tl::expected<void,std::error_code>>
ServerConnection::callback_request(std::uint32_t client_id, std::chrono::milliseconds timeout){
  (void)timeout;
  auto gate = co_await impl_->acquire_request_gate();   // 终审 I1: send 也串行, 防与 gated get_sources send 交织 async_write
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::CALLBACKREQUEST;
  req.payload = encode_callback_request(client_id);
  co_return co_await impl_->conn.send(req);
}

asio::awaitable<tl::expected<void,std::error_code>>
ServerConnection::publish_files(std::span<const ed2k::share::KnownFile> files){
  auto gate = co_await impl_->acquire_request_gate();   // 终审 I1: send 串行, 同 callback_request
  // P0-1 余留: 透传登录得到的真实 client_id / 我方 TCP 端口。
  // 取值规则与 eMule 发 OFFERFILES 时一致:
  //   highId ? clientId : 0   /   highId ? localTcpPort : 0
  // 也就是 **LowID 时两个字段都写 0** —— LowID 的 id 只在当前服务器的会话内有意义, 我方的
  // 监听端口对外也不可达, 如实告诉服务器"我不是一个可直连的完整源端点", 由它按 LowID 规则
  // (要源的人走 CALLBACKREQUEST)处理。
  // 尚未登录(理论上不会发生: 调用方都在 login 之后)时退回 encode_offer_files 的默认哨兵
  // 0xFBFBFBFB/0xFBFB(eMule"完整文件"惯例), 与本条修复之前的行为完全一致。
  const bool have = impl_->logged_in;
  const std::uint32_t id = have ? (impl_->login_high_id ? impl_->login_client_id : 0u)
                                : offerfile::COMPLETE_ID;
  const auto port = static_cast<std::uint16_t>(
      have ? (impl_->login_high_id ? impl_->login_client_port : std::uint16_t{0})
           : offerfile::COMPLETE_PORT);
  net::Packet req; req.protocol = net::proto::eDonkey; req.opcode = op::OFFERFILES;
  req.payload = encode_offer_files(files, id, port);
  co_return co_await impl_->conn.send(req);
}

asio::awaitable<tl::expected<void,std::error_code>>
ServerConnection::receive_events(std::chrono::milliseconds timeout){
  // 终审 C1 修复: 快照窗口的 receive_events 也走同一门闸, 与下载 run_task 的 get_sources 串行——
  // 否则 connect_server 快照窗口(仍在 recv 推送)与"连接刚 emit connected 后立即启动的下载"的
  // get_sources 会在同一 socket 上并发 recv(net::Connection 无内部读串行化)=UB。
  auto gate = co_await impl_->acquire_request_gate();
  auto rp = co_await impl_->pump_until(op::NONE, timeout);
  if(!rp) co_return tl::unexpected(rp.error());
  co_return tl::expected<void,std::error_code>{};
}
}
