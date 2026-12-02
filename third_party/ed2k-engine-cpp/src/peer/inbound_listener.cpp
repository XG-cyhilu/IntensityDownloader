#include "ed2k/peer/inbound_listener.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/net/encrypted_stream_socket.hpp"
#include "ed2k/net/packet.hpp"
#include <algorithm>
#include <utility>
#include <fmt/format.h>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/experimental/channel.hpp>
namespace ed2k::peer {
namespace asio = boost::asio; using tcp = asio::ip::tcp;
namespace {
// 单条入站连接的分诊预算(混淆握手 + 读 HELLO 合计)。正常网络下这两步在 2s 内完成; 恶意或挂死
// 的半开连接最多占用一个分诊协程这么久就被清理。刻意远小于下载侧 waiter 的等待窗口(生产 300s):
// 分诊超时只废弃这一条连接, 不影响 waiter 继续等下一条。
constexpr std::chrono::milliseconds kTriageTimeout{15000};
// accept 循环遇到非致命错误(EMFILE 资源耗尽等)时的退避, 防止错误恒在时空转烧满网络线程。
constexpr std::chrono::milliseconds kAcceptErrorBackoff{100};
// 审查 M-4: 并发分诊协程上限。listener 常驻后任意连入都会占一个协程 + 一个 fd + 最坏
// 一次 RC4 握手运算, 慢速客户端(每步都拖到预算边缘)单条最坏 ~45s —— 不设上限就是一个
// 免费的资源放大器。超限的连接直接关闭: 正常负载(几个回调 + 分享请求)远够不着这个数。
constexpr std::size_t kMaxConcurrentTriage = 64;
}

// 等待者记录(P1 统一分诊版)。修复前的 Waiter 携带裸 socket 结果、依赖"临时 accepter"轮换;
// 现在路由/IO 全部由常驻 accept 循环 + 分诊协程完成, waiter 纯等待自己的信号量, 不再兼职。
struct InboundListener::Waiter {
  std::optional<std::uint32_t> expected_client_id;
  std::optional<IPv4> expected_ip;
  std::shared_ptr<asio::experimental::channel<void(boost::system::error_code)>> ready;
  std::optional<C2CConnection> result;   // route() 命中时填充(HELLO 已在连接的预读缓存里)
  std::error_code fail;                  // close() 强制唤醒时的原因
  Waiter(std::optional<std::uint32_t> id, std::optional<IPv4> ip, decltype(ready) ch)
    : expected_client_id(id), expected_ip(ip), ready(std::move(ch)) {}
};

InboundListener::InboundListener(asio::any_io_executor ex, std::uint16_t port, TriageConfig cfg)
  : acceptor_(ex, tcp::endpoint(asio::ip::address_v4::any(), port)), cfg_(std::move(cfg)) {
  acceptor_.set_option(asio::socket_base::reuse_address(true));
}

std::shared_ptr<InboundListener> InboundListener::create(asio::any_io_executor ex,
                                                         std::uint16_t port,
                                                         TriageConfig cfg) {
  // 私有构造 + make_shared 的标准 enabler; 分诊协程依赖 shared_from_this, 栈上/值语义实例
  // 无法提供保活, 因此构造入口收窄到本工厂。
  struct Enabler : InboundListener {
    Enabler(asio::any_io_executor e, std::uint16_t p, TriageConfig c)
      : InboundListener(std::move(e), p, std::move(c)) {}
  };
  auto self = std::make_shared<Enabler>(ex, port, std::move(cfg));
  asio::co_spawn(ex, accept_loop(self->weak_from_this()), asio::detached);
  return self;
}

std::uint16_t InboundListener::local_port() const noexcept {
  boost::system::error_code ig; return acceptor_.local_endpoint(ig).port();
}

// 常驻 accept 循环: 全引擎唯一从 acceptor_ 读连接的协程。挂起期间只持弱引用 —— 持强引用会
// 构成"自己保活自己"的引用环, listener 永不析构。恢复后先 relock 再触碰任何成员; lock 失败
// (对象已析构, 本次完成必为 operation_aborted)时直接退出, 不解引用已悬垂的 acceptor 局部引用。
asio::awaitable<void> InboundListener::accept_loop(std::weak_ptr<InboundListener> weak) {
  for (;;) {
    auto self = weak.lock();
    if (!self) co_return;
    tcp::acceptor& acceptor = self->acceptor_;
    auto ex = acceptor.get_executor();
    self.reset();
    auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
    self = weak.lock();
    if (!self) co_return;
    if (ec) {
      // close() 或析构: 循环使命结束。其它错误(EMFILE 等)退避后继续 —— accept 循环是所有
      // 入站能力(LowID 回调 + 分享上传)的单点, 除关闭外不轻易退出。
      if (ec == asio::error::operation_aborted || !self->acceptor_.is_open()) co_return;
      asio::steady_timer backoff(ex, kAcceptErrorBackoff);
      co_await backoff.async_wait(asio::as_tuple(asio::use_awaitable));
      continue;
    }
    // 审查 M-4: 在途分诊数达到上限时直接丢弃新连接, 不 spawn。
    if (self->triage_inflight_ >= kMaxConcurrentTriage) {
      self->cfg_.diag.debug(diag_cat::peer, [&]{
        return std::string("inbound triage: concurrency cap reached, dropping connection");
      });
      sock.close();
      continue;
    }
    ++self->triage_inflight_;
    asio::co_spawn(ex, triage(std::move(self), std::move(sock)), asio::detached);
  }
}

// 每条入站连接一个分诊协程: 完成 IP 过滤 → 明文/混淆判定(与旧 accept_peer 同一套 marker 语义)
// → 读第一帧 HELLO → 塞回预读缓存 → 同步路由。任何一步失败都只废弃本连接, 不影响其它等待者。
// 自持 shared_ptr: listener 被外部全部释放时分诊协程把它撑到自己收尾; close() 已把 acceptor
// 关掉, 本协程手里的 socket 操作不受影响, 超时自清。
asio::awaitable<void> InboundListener::triage(std::shared_ptr<InboundListener> self,
                                              tcp::socket socket) {
  // M-4 计数配平: accept_loop 在 spawn 前已 ++, 本协程所有退出路径(含 co_await 抛出)在此 --。
  // 纯计数递减不摸任何随协程帧走的状态, self 是 shared_ptr, 析构安全。
  struct InflightGuard {
    std::shared_ptr<InboundListener> self;
    ~InflightGuard(){ --self->triage_inflight_; }
  } inflight_guard{self};
  boost::system::error_code remote_ec;
  auto remote_endpoint = socket.remote_endpoint(remote_ec);
  std::optional<IPv4> remote;
  if (!remote_ec && remote_endpoint.address().is_v4()) {
    remote = IPv4::from_host(remote_endpoint.address().to_v4().to_uint());
    if (self->cfg_.ip_filter && self->cfg_.ip_filter->blocked(*remote, self->cfg_.ip_filter_level)) {
      self->cfg_.diag.debug(diag_cat::peer, [&]{
        return fmt::format("inbound triage: {} rejected by ip filter", remote->to_dotted());
      });
      socket.close();
      co_return;
    }
  }

  std::byte first{};
  auto [peek_ec, count] = co_await socket.async_receive(
      asio::buffer(&first, 1), tcp::socket::message_peek,
      asio::cancel_after(kTriageTimeout, asio::as_tuple(asio::use_awaitable)));
  if (peek_ec || count != 1) { socket.close(); co_return; }

  const auto marker = std::to_integer<std::uint8_t>(first);
  const bool plain = marker == net::proto::eDonkey || marker == net::proto::eMule ||
                     marker == net::proto::zlib;
  std::optional<C2CConnection> conn;
  if (plain) {
    if (self->cfg_.policy == ObfuscationPolicy::required) {
      self->cfg_.diag.debug(diag_cat::peer, [&]{
        return std::string("inbound triage: plain marker rejected (obfuscation required)");
      });
      socket.close();
      co_return;
    }
    conn.emplace(std::move(socket));
  } else {
    if (self->cfg_.policy == ObfuscationPolicy::disabled || !self->cfg_.local_hash) {
      socket.close();
      co_return;
    }
    net::EncryptedStreamSocket encrypted(std::move(socket));
    auto negotiated = co_await encrypted.handshake_acceptor(*self->cfg_.local_hash, kTriageTimeout);
    if (!negotiated) co_return;
    conn.emplace(C2CConnection(std::move(encrypted), remote));
  }

  auto pkt = co_await conn->recv_packet(kTriageTimeout);
  // 审查 M-3: opcode 与 protocol 一起验 —— eMule 协议(0xC5)下同一字节 0x01 是 EMULEINFO,
  // 只看 opcode 会把它误当 HELLO 去解(decode_hello 靠首字节 hashsize 挡住是撞运气不是判定)。
  if (!pkt || pkt->opcode != op::HELLO || pkt->protocol != net::proto::eDonkey) {
    // eD2k 的入站首帧必是 eDonkey HELLO(下载回调与上传请求皆然); 其它一律按协议噪声丢弃。
    conn->close();
    co_return;
  }
  auto hello = decode_hello(pkt->payload);
  if (!hello) { conn->close(); co_return; }
  conn->push_front_packet(std::move(*pkt));
  self->route(std::move(*conn), std::move(*hello));
  co_return;
}

void InboundListener::route(C2CConnection&& conn, HelloInfo hello) {
  auto deliver = [&](std::list<std::shared_ptr<Waiter>>::iterator it) {
    auto w = *it;
    waiters_.erase(it);
    w->result.emplace(std::move(conn));
    w->ready->try_send(boost::system::error_code{});
  };
  // 1. client_id 精确匹配 —— LowID 回调的强身份信号(0 = 对端未连服务器, 无信息量, 跳过)。
  if (hello.client_id != 0) {
    for (auto it = waiters_.begin(); it != waiters_.end(); ++it) {
      if ((*it)->expected_client_id && *(*it)->expected_client_id == hello.client_id) {
        cfg_.diag.debug(diag_cat::peer, [&]{
          return fmt::format("inbound triage: routed to waiter by client_id {}", hello.client_id);
        });
        deliver(it);
        return;
      }
    }
  }
  // 2. 来源 IP 精确匹配(D1 既有能力)。
  // 【顺序是契约, 不是巧合 —— P0-5 依赖它】本步**必须**排在下面的 upload_sink_ 之前。eMule 轮到
  // 排队中的下载方时若 TCP 已断就主动回连并发 OP_ACCEPTUPLOADREQ, 而下载侧正是靠在退避期间登记
  // 一个 expected_ip waiter 来接住那条回连(见 download.cpp await_upload_slot_callback)。这一步
  // 若挪到 sink 之后, 分享一旦开启, 所有回连都会被上传 sink 吞掉、ACCEPTUPLOADREQ 无人消费,
  // 对端收回槽并把我们移出队列 —— 排几小时的队系统性作废。
  // 回归防线见 tests/inbound_listener_test.cpp 的 IpWaiterOutranksUploadSink。
  if (auto remote = conn.remote_ip()) {
    for (auto it = waiters_.begin(); it != waiters_.end(); ++it) {
      if ((*it)->expected_ip && *(*it)->expected_ip == *remote) {
        deliver(it);
        return;
      }
    }
  }
  // 3. 上传 sink: 无 waiter 认领的连接就是来下载我们分享文件的对端。放在 FIFO 之前是刻意的 ——
  //    分享开启时 FIFO 兜底若在前, 所有上传请求都会被某个"无期望"的下载等待劫走。
  if (upload_sink_) {
    cfg_.diag.debug(diag_cat::peer, [&]{
      return fmt::format("inbound triage: handed to upload sink (client_id {})", hello.client_id);
    });
    upload_sink_(std::move(conn), std::move(hello));
    return;
  }
  // 4. FIFO 兜底(仅无 sink 时走到, sink 在第 3 步已兜走一切): 只投给最早登记的**无期望**
  //    等待者 —— 兼容拿不到 id/ip 的调用方(测试/旧式用法)。审查 M-2: 不投给带明确期望的
  //    waiter。生产两处调用恒传 expected_client_id, 若这里宽容投递, 一个陌生连接(此前下载过
  //    的对端回拨做 SX2 reask 是活跃期常态)就会吃掉正在等回调的 waiter; 200ms 后带着匹配 id
  //    的真回调到达时 waiter 已被消费, 整个回调窗口损失。真回调 id 与期望不符(源掉线重连拿
  //    新 id)的残余场景按丢弃处理 —— worker 的重试周期会重发 CALLBACKREQUEST。
  for (auto it = waiters_.begin(); it != waiters_.end(); ++it) {
    if (!(*it)->expected_client_id && !(*it)->expected_ip) {
      deliver(it);
      return;
    }
  }
  // 5. 无人认领: 关闭丢弃, 不抢占已有明确期望、正在等别的源的等待者。
  cfg_.diag.debug(diag_cat::peer, [&]{
    return fmt::format("inbound triage: unclaimed connection dropped (client_id {})", hello.client_id);
  });
  conn.close();
}

asio::awaitable<tl::expected<C2CConnection, std::error_code>>
InboundListener::accept_peer(std::chrono::milliseconds timeout,
                             std::optional<std::uint32_t> expected_client_id,
                             std::optional<IPv4> expected_ip) {
  // 审查 M-1: close() 之后登记的 waiter 没有任何人会投递或唤醒(accept 循环已死, close 的
  // 清扫只覆盖当时在表里的), 会睡满全额超时(生产 300s)。入口即查, 兑现头文件的契约。
  if (!acceptor_.is_open()) co_return tl::unexpected(make_error_code(errc::connection_closed));
  auto ready = std::make_shared<asio::experimental::channel<void(boost::system::error_code)>>(
      acceptor_.get_executor(), 1);
  auto w = std::make_shared<Waiter>(expected_client_id, expected_ip, std::move(ready));
  waiters_.push_back(w);
  auto [ec] = co_await w->ready->async_receive(
      asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  if (ec) {
    // 超时(operation_aborted)或 channel 异常: 自摘登记表。与 deliver 的竞态防御 —— cancel 触发
    // 与投递同 tick 交错时, deliver 可能已把我们摘走并填了 result, 此时以结果为准。
    auto pos = std::find(waiters_.begin(), waiters_.end(), w);
    if (pos != waiters_.end()) waiters_.erase(pos);
    if (w->result) co_return std::move(*w->result);
    co_return tl::unexpected(w->fail ? w->fail : make_error_code(errc::timed_out));
  }
  if (!w->result) co_return tl::unexpected(w->fail ? w->fail : make_error_code(errc::connection_closed));
  co_return std::move(*w->result);
}

void InboundListener::set_upload_sink(std::function<void(C2CConnection&&, HelloInfo)> sink) {
  upload_sink_ = std::move(sink);
}
void InboundListener::clear_upload_sink() { upload_sink_ = nullptr; }

void InboundListener::close() noexcept {
  boost::system::error_code ig;
  acceptor_.close(ig);
  // 审查 S-3: waiters_ 的遍历/清空必须发生在网络线程 —— close() 由 Session::shutdown 在宿主
  // 线程调用(与既有的跨线程 socket close 同一路径), 而 route()/accept_peer 在网络线程随时
  // 读写这张表, 直接在这里清扫是数据竞争。acceptor close 之后 accept_peer 的入口检查(M-1)
  // 已挡住新登记; 存量 waiter 的唤醒 post 到网络线程串行执行。weak 捕获: close 后 listener
  // 可能立即析构, post 的任务不得延长也不得触碰已死对象。
  try {
    asio::post(acceptor_.get_executor(), [weak = weak_from_this()]{
      auto self = weak.lock();
      if (!self) return;
      for (auto& w : self->waiters_) {
        w->fail = make_error_code(errc::connection_closed);
        w->ready->try_send(boost::system::error_code{});
      }
      self->waiters_.clear();
    });
  }
  catch(...) { /* post 分配失败: waiter 退化为等满自己的超时, 不违反 noexcept */ }
}
}
