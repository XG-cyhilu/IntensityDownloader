#pragma once
#include <cstddef>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/net/udp_socket.hpp"
#include "ed2k/server/udp_messages.hpp"
#include "ed2k/server/search_query.hpp"
namespace ed2k::server {
struct InvalidLowIdEvent { std::uint32_t id=0; };
struct UdpServerIdentEvent { MD4Hash hash; IPv4 ip; std::uint16_t port=0; std::string name, description; };
using UdpEvent = std::variant<InvalidLowIdEvent, UdpServerIdentEvent>;

struct UdpServerObfuscation {
  std::uint32_t udp_key = 0;
  std::uint16_t udp_port = 0;
  std::chrono::milliseconds probe_timeout{500};
  bool fallback_plain = true;
  std::uint16_t random_key_part = 0;
  std::uint8_t marker = 0;
  bool enabled() const noexcept { return udp_key != 0 && udp_port != 0; }
};

class UdpServerConnection {
  struct SubscriptionState;
 public:
  class Subscription {
   public:
    Subscription() noexcept = default;
    ~Subscription();
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    Subscription(Subscription&& other) noexcept;
    Subscription& operator=(Subscription&& other) noexcept;

   private:
    friend class UdpServerConnection;
    Subscription(std::weak_ptr<SubscriptionState> state, std::size_t id) noexcept;
    void reset() noexcept;

    std::weak_ptr<SubscriptionState> state_;
    std::size_t id_ = 0;
  };

  UdpServerConnection(boost::asio::any_io_executor ex, IPv4 server_ip, std::uint16_t server_udp_port);
  UdpServerConnection(boost::asio::any_io_executor ex, IPv4 server_ip, std::uint16_t server_udp_port,
                      UdpServerObfuscation obfuscation);
  [[nodiscard]] Subscription on_event(std::function<void(const UdpEvent&)> sink);

  boost::asio::awaitable<tl::expected<UdpSearchResult,std::error_code>>
    global_search(const SearchExpr&, std::chrono::milliseconds timeout);
  // udp_flags: 该服务器通告的 UDP 能力(server.met UdpFlags tag / GLOBSERVSTATRES), 决定取源
  // opcode 分流 —— 含 udpflag::EXT_GETSOURCES2 时发 GLOBGETSOURCES2(hash+size), 否则退回老版
  // GLOBGETSOURCES(裸 hash16): 未通告 ext2 的服务器收到 0x94 会因不认识 opcode 静默不应答,
  // 修复前对这类服务器整条 UDP 取源腿恒零应答。>4GiB 文件要求 EXT_GETSOURCES2+LARGEFILES,
  // 缺任一直接返回空(老格式表达不了 64 位 size, 发出去只会被误解)。
  // 默认值 = ext2|largefiles: 兼容既有调用方(测试/CLI 直连 mock 的路径), 行为与改动前一致。
  boost::asio::awaitable<tl::expected<FoundSources,std::error_code>>
    get_sources(const FileHash&, std::uint64_t size, std::chrono::milliseconds timeout,
                std::uint32_t udp_flags = udpflag::EXT_GETSOURCES2 | udpflag::LARGEFILES);
  // Task 6 additions: server_status / server_list / server_desc
  boost::asio::awaitable<tl::expected<ServerStat,std::error_code>>
    server_status(std::uint32_t challenge, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<std::vector<std::pair<IPv4,std::uint16_t>>,std::error_code>>
    server_list(IPv4 ask_ip, std::uint16_t ask_port, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<ServerDesc,std::error_code>>
    server_desc(std::uint32_t challenge, std::chrono::milliseconds timeout);
  // Diagnostic for sequential request use. Like the request operations themselves,
  // this connection is not safe for concurrent calls.
  [[nodiscard]] bool last_response_encrypted() const noexcept { return last_response_encrypted_; }
  void close() noexcept;
 private:
  boost::asio::ip::udp::endpoint obfuscated_endpoint() const;
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    send_request(const ed2k::net::Packet& request, bool obfuscated);
  boost::asio::awaitable<tl::expected<ed2k::net::Packet,std::error_code>>
    request_response(const ed2k::net::Packet& request, std::uint8_t want, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<ed2k::net::Packet,std::error_code>>
    pump_until(std::uint8_t want, std::chrono::milliseconds budget);
  ed2k::net::UdpSocket sock_;
  boost::asio::ip::udp::endpoint plain_server_;
  UdpServerObfuscation obfuscation_;
  bool last_response_encrypted_ = false;
  std::shared_ptr<SubscriptionState> observers_;
};
}
