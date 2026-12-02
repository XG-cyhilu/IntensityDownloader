#pragma once
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"     // IPv4
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/infra/proxy.hpp"
#include "ed2k/net/packet.hpp"
namespace ed2k::net {
// 单次 TCP 写的上限。本引擎写出去的都是几十字节的控制帧, 正常情形下 async_write 一次
// 非阻塞 send 就走完, 这个预算永远不会触发; 它防的是"对端连上了却不再读"——我方发送
// 缓冲区被填满之后 async_write 会**无限期**挂起, 而写这一侧此前是整个引擎里唯一没有
// 截止时间的 I/O(recv/connect/握手全都套了 cancel_after)。取值与 download 层的单次 RPC
// 预算 kPeerOpTimeout(30s)同量级, 不引入跨层依赖故各自写各自的常量。
inline constexpr std::chrono::milliseconds kSendTimeout{std::chrono::seconds(30)};

class Connection {
 public:
  explicit Connection(boost::asio::any_io_executor ex);
  explicit Connection(boost::asio::ip::tcp::socket&& s);
  ~Connection();
  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;
  Connection(Connection&&) noexcept;
  Connection& operator=(Connection&&) noexcept;

  boost::asio::awaitable<tl::expected<void,std::error_code>>
    connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    connect_via_proxy(const infra::ProxyConfig& proxy,
                      IPv4 target_ip,
                      std::uint16_t target_port,
                      std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    send(const Packet& p);
  boost::asio::awaitable<tl::expected<Packet,std::error_code>>
    recv(std::chrono::milliseconds timeout);
  boost::asio::any_io_executor executor();
  void set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level = 127);
  std::optional<IPv4> remote_ip() const;
  void close() noexcept;
  bool is_open() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}
