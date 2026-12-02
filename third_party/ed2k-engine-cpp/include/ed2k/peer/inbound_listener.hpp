#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/util/diag.hpp"
namespace ed2k::peer {

// 分诊参数(P1 统一入站修复): 混淆与过滤是**连接级**属性, 由监听方在创建时一次性配置, 而不是
// 像旧 accept_peer 那样每次调用各传一份 —— 同一个端口上的入站连接只可能有一套本地身份与策略,
// per-call 传参在"多个 waiter + 上传 sink 共享同一 acceptor"的模型下没有合法的歧义空间。
struct TriageConfig {
  // 混淆解密身份。无值时 policy!=disabled 的混淆入站会因无法完成握手而被丢弃。
  std::optional<UserHash> local_hash;
  ObfuscationPolicy policy = ObfuscationPolicy::preferred;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  DiagSink diag{};
};

// 统一入站分诊器(P1: "下载 LowID 回调"与"分享入站上传"共用同一 cfg.tcp_port 的唯一监听者)。
//
// 修复前的结构性缺陷: 下载侧 accept_matched(waiters_ 登记表)与分享侧裸 accept() 各自独立对同一
// acceptor 发起 async_accept, OS 任意分派 —— 分享开启时 LowID 源经服务器回调回连 cfg.tcp_port,
// 连接被上传 accept 循环接走, UploadSession 等 STARTUPLOADREQ、回连源等 FILEREQUEST, 双方死等
// 超时, LowID 回调事实上必然失败; 反向门控又使下载 listener 在分享期间永不创建。
//
// 新模型: 唯一的常驻 accept 循环(create 内启动) → 每条入站连接 spawn 一个独立分诊协程(不堵
// accept 管线) → 分诊完成混淆判定/握手 + 读第一帧 HELLO → 按下列顺序路由:
//   1. HELLO.client_id 精确匹配某 waiter 的 expected_client_id(LowID 回调的强身份信号 ——
//      我方发 CALLBACKREQUEST 用的正是该 id, 对端回连的 HELLO 会如实携带);
//   2. 来源 IP 精确匹配某 waiter 的 expected_ip(D1 既有能力, 保留);
//   3. 上传 sink(分享开启时注册): 陌生连接就是来下载我们分享文件的对端;
//      —— 1/2 先于 3 是**契约**: 上传方轮到排队中的下载方时会主动回连并发 OP_ACCEPTUPLOADREQ,
//      下载侧靠退避期间登记的 waiter 接住它(见 download.cpp await_upload_slot_callback)。若 3
//      抢在前面, 分享一开这条领槽通道就整体失效。见 route() 第 2 步处的长注释。
//   4. FIFO: 最早登记且未指定任何期望的 waiter(兼容拿不到 id/ip 的调用方);
//   5. 无人认领: 关闭丢弃。
// 已读的 HELLO 帧通过 C2CConnection 的预读缓存(push_front_packet)原样塞回连接, 消费方的协议
// 流程(handshake_acceptor* / UploadSession::handshake)从缓存里收到它, 完全无感 —— 时序上仍是
// "对端先 HELLO, 我方回 HELLOANSWER"。
//
// 生命周期: 必须以 shared_ptr 持有(create 工厂), 分诊协程各自持 shared_from_this 保活;
// close() 后 accept 循环与在途分诊自然收尾, 等待中的 waiter 经网络线程一跳后以
// connection_closed 唤醒(唤醒 post 到 executor 串行执行 —— close() 可能从宿主线程调用,
// 而 waiters_ 表只归网络线程碰), close() 之后的 accept_peer 调用立即失败不再登记。
class InboundListener : public std::enable_shared_from_this<InboundListener> {
 public:
  // bind 失败抛 boost::system::system_error(与旧构造函数一致, 调用方 catch 后按"端口被占"降级)。
  static std::shared_ptr<InboundListener> create(boost::asio::any_io_executor ex,
                                                 std::uint16_t port = 4662,
                                                 TriageConfig cfg = {});
  std::uint16_t local_port() const noexcept;

  // 等待一条入站 peer 连接(下载侧 LowID 回调路径)。返回的连接已完成传输层就绪(明文或混淆握手
  // 完毕), 对端的 HELLO 帧在预读缓存中等待消费方按原协议时序处理。
  // expected_client_id: 我方 CALLBACKREQUEST 所用的源 LowID id, 是首选的身份路由信号;
  // expected_ip: 调用方已知回连来源 IP 时的次选信号。两者都空则登记为 FIFO 兜底等待者。
  boost::asio::awaitable<tl::expected<C2CConnection, std::error_code>>
    accept_peer(std::chrono::milliseconds timeout,
                std::optional<std::uint32_t> expected_client_id,
                std::optional<IPv4> expected_ip = std::nullopt);

  // 上传 sink: 分诊后无 waiter 认领的连接交给它(分享启用时由 Session 注册)。回调在网络线程上
  // 同步调用, 应立即把连接移交给独立协程(如 co_spawn run_upload)后返回, 不得阻塞分诊。
  void set_upload_sink(std::function<void(C2CConnection&&, HelloInfo)> sink);
  void clear_upload_sink();

  void close() noexcept;

 private:
  InboundListener(boost::asio::any_io_executor ex, std::uint16_t port, TriageConfig cfg);
  static boost::asio::awaitable<void> accept_loop(std::weak_ptr<InboundListener> weak);
  static boost::asio::awaitable<void> triage(std::shared_ptr<InboundListener> self,
                                             boost::asio::ip::tcp::socket socket);
  // 分诊完成后的同步路由(单网络线程, 无挂起点): 按注释头的 1-5 顺序投递或关闭。
  void route(C2CConnection&& conn, HelloInfo hello);

  struct Waiter;
  boost::asio::ip::tcp::acceptor acceptor_;
  TriageConfig cfg_;
  std::list<std::shared_ptr<Waiter>> waiters_;
  std::function<void(C2CConnection&&, HelloInfo)> upload_sink_;
  // 在途分诊协程数(网络线程独占读写)。上限见 .cpp kMaxConcurrentTriage —— 无上限时任意连入
  // 都能占一个协程 + 一个 fd + 最坏一次 RC4 握手, 是免费的资源放大器。
  std::size_t triage_inflight_ = 0;
};
}
