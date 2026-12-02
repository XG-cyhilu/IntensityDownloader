#include "ed2k/net/connection.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/util/error.hpp"
#include <array>
#include <string>
#include <utility>
#include <vector>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/buffers_iterator.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/read_until.hpp>
namespace ed2k::net {
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

struct Connection::Impl {
  explicit Impl(asio::any_io_executor ex) : socket(ex) {}
  explicit Impl(tcp::socket&& s) : socket(std::move(s)) {
    // TCP_NODELAY: eD2k 为短帧请求-应答协议 (AICH proof/REQUESTPARTS 等), 禁用 Nagle
    // 避免小帧等对端 delayed-ACK 造成 ~200ms/轮次的停顿 (accept 侧: LowID 回调接入的 socket)。
    boost::system::error_code ec;
    socket.set_option(tcp::no_delay(true), ec);
  }

  // 半读帧的续读状态, 语义见 Connection::recv 的长注释。跟着连接走(而不是 recv 的栈帧),
  // 这样"这一轮没读完"与"这条流废了"才是两回事。
  struct PartialFrame {
    std::array<std::byte,5> hdr{};
    std::size_t hdr_filled = 0;
    bool have_header = false;
    FrameHeader header{};
    std::vector<std::byte> body;
    std::size_t body_filled = 0;
    void reset() {
      hdr_filled = 0;
      have_header = false;
      body.clear();
      body_filled = 0;
    }
  };

  tcp::socket socket;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  PartialFrame partial;
};

Connection::Connection(asio::any_io_executor ex) : impl_(std::make_unique<Impl>(ex)) {}
Connection::Connection(tcp::socket&& s) : impl_(std::make_unique<Impl>(std::move(s))) {}
Connection::~Connection() = default;
Connection::Connection(Connection&&) noexcept = default;
Connection& Connection::operator=(Connection&&) noexcept = default;

void Connection::close() noexcept {
  boost::system::error_code ig;
  impl_->socket.cancel(ig);
  impl_->socket.close(ig);
  // 续读状态必须跟着 socket 一起丢: 半帧只对**那条**已经关掉的 TCP 流有意义, 留着它,
  // 这个 Connection 对象若被重新 connect 就会拿上一条流的残字节去拼新流的第一帧。
  impl_->partial.reset();
}
bool Connection::is_open() const noexcept { return impl_->socket.is_open(); }
void Connection::set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level) {
  impl_->ip_filter = std::move(filter);
  impl_->ip_filter_level = level;
}

std::optional<IPv4> Connection::remote_ip() const {
  boost::system::error_code ec;
  auto endpoint = impl_->socket.remote_endpoint(ec);
  if (ec || !endpoint.address().is_v4()) {
    return std::nullopt;
  }
  return IPv4::from_host(endpoint.address().to_v4().to_uint());
}

asio::awaitable<tl::expected<void,std::error_code>>
Connection::connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout){
  // 新流从零开始: 上一条流的半帧在这里无条件作废。close() 里也有一次同样的清理, 但它不是
  // 唯一的出路 —— send() 写失败时直接 socket.close() 自救, recv 拿到 connection_closed 时
  // 干脆什么都不关, 两条路都会把半帧留在原地。**能**让这个对象接着用的只有重新 connect,
  // 所以把清理钉在这里就堵死了全部旁路: 绝不会拿上一条流的残字节去拼新流的第一帧。
  impl_->partial.reset();
  if (impl_->ip_filter && impl_->ip_filter->blocked(ip, impl_->ip_filter_level)) {
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  }
  tcp::endpoint ep(asio::ip::address_v4(ip.host()), port);
  auto [ec] = co_await impl_->socket.async_connect(
      ep, asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  if(ec){
    if(ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  }
  // TCP_NODELAY: 禁用 Nagle —— 请求-应答短帧 (AICH proof 等) 不被小帧合并延迟 (client 侧)。
  { boost::system::error_code ndc; impl_->socket.set_option(tcp::no_delay(true), ndc); }
  co_return tl::expected<void,std::error_code>{};
}

asio::awaitable<tl::expected<void,std::error_code>>
Connection::connect_via_proxy(const infra::ProxyConfig& proxy,
                              IPv4 target_ip,
                              std::uint16_t target_port,
                              std::chrono::milliseconds timeout) {
  impl_->partial.reset();   // 同 connect(): 新流不继承上一条流的半帧
  if (impl_->ip_filter && impl_->ip_filter->blocked(target_ip, impl_->ip_filter_level)) {
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  }

  tcp::resolver resolver(impl_->socket.get_executor());
  auto [resolve_ec, endpoints] = co_await resolver.async_resolve(
      proxy.host,
      std::to_string(proxy.port),
      asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  if(resolve_ec) {
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  }
  auto [connect_ec, endpoint] = co_await asio::async_connect(
      impl_->socket,
      endpoints,
      asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  (void)endpoint;
  if(connect_ec) {
    if(connect_ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  }
  { boost::system::error_code ndc; impl_->socket.set_option(tcp::no_delay(true), ndc); }

  if(proxy.type == infra::ProxyType::Socks5) {
    std::array<std::byte, 3> greeting{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}};
    auto [write_ec, write_n] = co_await asio::async_write(
        impl_->socket, asio::buffer(greeting),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    (void)write_n;
    if(write_ec) co_return tl::unexpected(make_error_code(errc::connection_closed));

    std::array<std::byte, 2> greeting_answer{};
    auto [read_ec, read_n] = co_await asio::async_read(
        impl_->socket, asio::buffer(greeting_answer),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    (void)read_n;
    if(read_ec) {
      if(read_ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
      co_return tl::unexpected(make_error_code(errc::connection_closed));
    }
    if(greeting_answer[0] != std::byte{0x05} || greeting_answer[1] != std::byte{0x00}) {
      co_return tl::unexpected(make_error_code(errc::connect_failed));
    }

    const auto host = target_ip.host();
    std::array<std::byte, 10> request{
      std::byte{0x05}, std::byte{0x01}, std::byte{0x00}, std::byte{0x01},
      static_cast<std::byte>((host >> 24) & 0xFFu),
      static_cast<std::byte>((host >> 16) & 0xFFu),
      static_cast<std::byte>((host >> 8) & 0xFFu),
      static_cast<std::byte>(host & 0xFFu),
      static_cast<std::byte>((target_port >> 8) & 0xFFu),
      static_cast<std::byte>(target_port & 0xFFu)};
    auto [req_ec, req_n] = co_await asio::async_write(
        impl_->socket, asio::buffer(request),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    (void)req_n;
    if(req_ec) co_return tl::unexpected(make_error_code(errc::connection_closed));

    std::array<std::byte, 10> answer{};
    auto [ans_ec, ans_n] = co_await asio::async_read(
        impl_->socket, asio::buffer(answer),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    (void)ans_n;
    if(ans_ec) {
      if(ans_ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
      co_return tl::unexpected(make_error_code(errc::connection_closed));
    }
    if(answer[0] != std::byte{0x05} || answer[1] != std::byte{0x00}) {
      co_return tl::unexpected(make_error_code(errc::connect_failed));
    }
    co_return tl::expected<void,std::error_code>{};
  }

  const std::string target = target_ip.to_dotted() + ":" + std::to_string(target_port);
  const std::string request =
    "CONNECT " + target + " HTTP/1.1\r\n"
    "Host: " + target + "\r\n\r\n";
  auto [write_ec, write_n] = co_await asio::async_write(
      impl_->socket, asio::buffer(request),
      asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  (void)write_n;
  if(write_ec) co_return tl::unexpected(make_error_code(errc::connection_closed));

  asio::streambuf response;
  auto [read_ec, read_n] = co_await asio::async_read_until(
      impl_->socket, response, "\r\n\r\n",
      asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  (void)read_n;
  if(read_ec) {
    if(read_ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
    co_return tl::unexpected(make_error_code(errc::connection_closed));
  }
  const std::string text(asio::buffers_begin(response.data()), asio::buffers_end(response.data()));
  if(text.find(" 200 ") == std::string::npos && text.find(" 200\r\n") == std::string::npos) {
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  }
  co_return tl::expected<void,std::error_code>{};
}

asio::awaitable<tl::expected<void,std::error_code>>
Connection::send(const Packet& p){
  auto frame = encode_frame(p);
  auto [ec,n] = co_await asio::async_write(
      impl_->socket, asio::buffer(frame.data(), frame.size()),
      asio::cancel_after(kSendTimeout, asio::as_tuple(asio::use_awaitable)));
  (void)n;
  if(ec){
    // 写失败之后这条连接**必须**立刻关掉, 不能留着让调用方接着用。
    //
    // 【Linux 独有的永久挂起, 若不 close 就会发生】asio 的 epoll reactor 是边沿触发
    // (EPOLL_CTL_ADD 带 EPOLLET, 见 epoll_reactor::register_descriptor)。第一次 send 拿到
    // EPIPE 时, reactive_socket_send_op 因为 bytes_transferred(0) < 请求长度而返回
    // done_and_exhausted, epoll_reactor::start_op 据此把该描述符的 try_speculative_[write_op]
    // 置 false —— 于是**下一个** async_write 不再先试一次 sendto, 而是直接排进写队列等一个
    // EPOLLOUT 边沿。可对端已经 RST, 内核不会再产生任何新边沿, 这个写操作就永远不会完成。
    // strace 实测: `sendto(8,...) = -1 EPIPE` 之后, 同一 fd 上再没有任何 sendto 系统调用。
    // Windows(IOCP)没有推测执行/边沿这套机制, 每次 WSASend 都当场失败; macOS 的 kqueue 每次
    // 都重新 EV_ADD|EV_CLEAR 且 RST 会带 EV_EOF 重新触发 —— 所以这条路径只在 Linux 上挂死。
    //
    // 症状: peer_worker 卡在 start_upload 的 send 里 -> st.active_workers 永不归零 ->
    // MultiSourceDownload::run() 的收尾等待永不收敛 -> 整个下载(以及跑它的用例)永久挂起。
    // close() 之后, 同一连接上后续的 send/recv 立刻以 bad_descriptor 失败, 调用方按既有的
    // connection_closed 语义重连该源 —— 也就是 Windows/macOS 上本来就在走的那条路。
    boost::system::error_code ignored;
    impl_->socket.close(ignored);
    if(ec == asio::error::operation_aborted) co_return tl::unexpected(make_error_code(errc::timed_out));
    co_return tl::unexpected(make_error_code(errc::connection_closed));
  }
  co_return tl::expected<void,std::error_code>{};
}

// 可续读的收帧: 超时只意味着"这一轮没读完", **绝不丢弃**已经读进缓冲区的字节, 下一次 recv
// 从断点接着读。
//
// 【修复前的现场】以前 header/body 各自是一个栈上的 async_read + cancel_after: 超时时
// async_read 的确会把它已经搬进缓冲区的 n 个字节报告给我们(composed read_op 完成时带
// total_transferred_), 可那个缓冲区是 recv 的局部变量, 一 co_return 就没了。而那 n 个字节
// 已经从内核 socket 缓冲区里被取走, 对端不会重发 —— 于是**这条 TCP 流从此永久错位**:
// 下一次 recv 把上一帧的残体当帧头解析, 读出一个垃圾 size, 再按它去吞后面的字节, 一路错到底。
// 最恶心的是双方都不知道: 我方只看到"包一直解不对", 对端看到的连接完全正常。
//
// 【为什么这不是个边角情况】带超时的 recv 是本仓库里最常见的读法 —— 各 pump_until 系列(等某个
// opcode 到达, 其余帧顺手处理掉)、以及"短窗轮询看看有没有服务器推送 OP_CALLBACKREQUESTED"
// (LowID 排队领槽的通道)全都是短超时 + 反复 recv。只要对端的一帧被 TCP 分了段而分段边界恰好
// 落在窗口里, 就必然踩中; 帧越大(HASHSETANSWER/ANSWERSOURCES/压缩块)越容易。
//
// 【对照实现】eMule/aMule 的 CEMSocket 也是把断点挂在连接对象上而不是某次读的栈上:
// m_pendingPacket / m_pendingPacketSize 跨 OnReceive 累积, 一次 OnReceive 没读满就原样留着,
// 下一次事件从 m_pendingPacketSize 处接着填。本函数是这套模型的协程写法: 用 PartialFrame
// 存断点, 超时返回 errc::timed_out 而不动断点。
//
// 【与既有两条路径的关系】混淆流(EncryptedStreamSocket)是并列的另一个 Stream 备选, 不经过本
// 函数; 预读缓存(C2CConnection::push_front_packet)坐在更上层的 Impl::recv 里, 命中时压根不碰
// socket。两者都不与这里的断点状态交叠。
//
// 【前提】单读者。同一 Connection 上并发 recv 本来就是 UB(见 server/connection.cpp:351 的同一
// 约束), 断点状态只是把这条既有约束的后果从"两个协程抢字节"变成"两个协程抢同一个断点"。
asio::awaitable<tl::expected<Packet,std::error_code>>
Connection::recv(std::chrono::milliseconds timeout){
  auto& pf = impl_->partial;
  if(!pf.have_header){
    while(pf.hdr_filled < pf.hdr.size()){
      auto [ec,n] = co_await asio::async_read(
          impl_->socket,
          asio::buffer(pf.hdr.data() + pf.hdr_filled, pf.hdr.size() - pf.hdr_filled),
          asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
      // 先记账再判错: n 是**已经搬进 pf.hdr 的**字节数, 出错(含超时取消)时同样有效。
      pf.hdr_filled += n;
      if(ec){
        // operation_aborted 有**两个**来源, 必须分开: cancel_after 到点取消(= 真超时, 连接还好好的,
        // 下一轮接着读), 与 close() 取消挂起的读(= 连接没了)。两者都报 operation_aborted, 只能靠
        // socket 是否还开着来区分。混为一谈的后果是: 常驻空闲读者把"连接没了"当成"本轮无数据",
        // 立刻发起下一次读, 而在已关闭的 socket 上这次读**立即返回**、不挂起 —— 循环退化成忙等
        // 自旋, io_context 永远排不干, 进程/测试挂死。
        if(ec == asio::error::operation_aborted && impl_->socket.is_open())
          co_return tl::unexpected(make_error_code(errc::timed_out));
        co_return tl::unexpected(make_error_code(errc::connection_closed));
      }
    }
    auto h = parse_header(pf.hdr);
    // 帧头非法 = 这条流已经废了(协议字节不对/size 越界), 续读毫无意义, 清干净让调用方断连。
    if(!h){ pf.reset(); co_return tl::unexpected(h.error()); }
    pf.header = *h;
    pf.have_header = true;
    pf.body.assign(h->size, std::byte{0});
    pf.body_filled = 0;
  }
  while(pf.body_filled < pf.body.size()){
    auto [ec,n] = co_await asio::async_read(
        impl_->socket,
        asio::buffer(pf.body.data() + pf.body_filled, pf.body.size() - pf.body_filled),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    pf.body_filled += n;
    if(ec){
      // 同上: close() 取消挂起的读同样报 operation_aborted, 靠 is_open() 与真超时区分。
      if(ec == asio::error::operation_aborted && impl_->socket.is_open())
        co_return tl::unexpected(make_error_code(errc::timed_out));
      co_return tl::unexpected(make_error_code(errc::connection_closed));
    }
  }
  auto packet = assemble(pf.header.protocol, pf.body);
  // 一整帧的字节已经消费完, 无论 assemble 成功还是解压失败, 流的边界都对齐在下一帧头上。
  pf.reset();
  co_return packet;
}

boost::asio::any_io_executor Connection::executor() { return impl_->socket.get_executor(); }
}
