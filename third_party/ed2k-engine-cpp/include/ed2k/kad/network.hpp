#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <tl/expected.hpp>

#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/kad/indexed.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/kad/routing_table.hpp"
#include "ed2k/net/udp_socket.hpp"

namespace ed2k::kad {

struct KadNetworkOptions {
  KadID id;
  IPv4 ip;
  std::uint16_t udp_port = 0;
  std::uint16_t tcp_port = 0;
  std::uint8_t version = kad2_version;
  KadID user_hash;
  // 0 = 让 KadNetwork 随机生成一把。Kad UDP key 是本节点的私有秘密(verify key =
  // f(kad_udp_key, 对端 IP), 对端只能验证不能反推), 一旦是全网可算的常量, 任何第三方都能为任意
  // 受害者算出正确的 senderVerifyKey, 伪造 HELLO/BOOTSTRAP 把受害者路由表里我们这条记录改到
  // 任意 IP:port。所以它必须是每个节点各自随机生成、且不外泄的一把。
  // 调用方若要跨进程保持同一把 key(eMule 存在 preferencesKad.dat), 应持久化 KadNetwork::
  // kad_udp_key() 并在下次启动时从这里传回来。
  std::uint32_t kad_udp_key = 0;
  std::shared_ptr<const infra::IPFilter> ip_filter;
  std::uint8_t ip_filter_level = 127;
  // 我方作为索引节点时的容量上限(缺省 = aMule Constants.h 的那组常量)。暴露出来是为了让
  // 上层能按内存预算收紧, 也为了测试能用很小的上限验证"满了就拒收且回 load=100"。
  KadIndexedLimits index_limits;
};

enum class KadFirewallState {
  unknown,
  open,
  firewalled,
};

enum class KadBuddyState {
  inactive,
  connecting,
  active,
};

struct KadFirewallUdpResult {
  std::uint8_t error_code = 0;
  std::uint16_t incoming_port = 0;
  IPv4 sender_ip;
  bool reachable = false;
  bool remote_error = false;
};

struct KadBuddyInfo {
  Contact contact;
  KadID buddy_id;
  KadID user_hash;
  std::uint8_t connect_options = 0;
};

struct KadCallbackEvent {
  KadID buddy_id;
  KadID file_id;
  IPv4 requester_ip;
  std::uint16_t requester_tcp_port = 0;
};

class KadNetwork {
 public:
  explicit KadNetwork(boost::asio::any_io_executor ex, KadNetworkOptions options);

  const Contact& self_contact() const noexcept { return self_; }
  boost::asio::ip::udp::endpoint local_endpoint() const { return socket_.local_endpoint(); }
  // 实际生效的 Kad UDP key(构造时若传 0 则是随机生成的那一把), 供调用方持久化。
  std::uint32_t kad_udp_key() const noexcept { return kad_udp_key_; }

  RoutingTable& routing_table() noexcept { return routing_; }
  const RoutingTable& routing_table() const noexcept { return routing_; }

  KadFirewallState udp_firewall_state() const noexcept { return udp_firewall_state_; }
  const std::optional<KadFirewallUdpResult>& last_udp_firewall_result() const noexcept {
    return last_udp_firewall_result_;
  }
  const std::optional<IPv4>& observed_external_ip() const noexcept { return observed_external_ip_; }
  // W4-1: 对端在 KADEMLIA2_PONG 里告诉我们的、它看到的我方 UDP 源端口 —— 也就是 NAT 映射之后的
  // 外网端口。nullopt = 还没探到(此时只能拿本地绑定端口当唯一判据)。
  const std::optional<std::uint16_t>& external_udp_port() const noexcept { return external_udp_port_; }
  KadBuddyState buddy_state() const noexcept { return buddy_state_; }
  const std::optional<KadBuddyInfo>& buddy() const noexcept { return buddy_; }
  const std::optional<KadCallbackEvent>& last_callback() const noexcept { return last_callback_; }
  void deactivate_buddy() noexcept;

  boost::asio::awaitable<tl::expected<Contact, std::error_code>>
  send_hello(boost::asio::ip::udp::endpoint remote, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<std::vector<Contact>, std::error_code>>
  request_closest(const Contact& remote, KadID target, std::uint8_t count, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  bootstrap(std::span<const Contact> seeds, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
  publish_keyword(const Contact& remote, KadID key_id, std::span<const KadSearchEntry> entries,
                  std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
  publish_source(const Contact& remote, KadID file_id, const KadSearchEntry& source,
                 std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
  publish_notes(const Contact& remote, KadID file_id, const KadSearchEntry& note,
                std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
  search_keyword(std::span<const Contact> peers, KadID key_id, std::chrono::milliseconds timeout);

  // abort: 每轮候选(以及每次等应答)之前问一次"还要不要继续查"。缺省(空 std::function)= 一直
  // 查到 timeout 为止, 行为与加入该形参之前完全一致。
  // 为什么需要它: 一次 find_sources 是**串行的迭代式查找**, 逐个候选各等一个 k_search_step_timeout,
  // 直到 deadline 或候选耗尽 —— 中途既不返回也不检查任何外部条件。调用方(下载)的两个信号
  // "用户取消了"与"文件已经被下完了"因此完全被它吞掉: 实测开局那次查询会把整整 20 秒(写死的
  // kKadReaskQueryTimeout)钉在下载启动前, 而它挂在下载收尾时就是同样长的一段"进度满格却还在
  // 下载中"。abort 让这两个信号在**一个查询步(500ms)**内被看见。
  // 语义: 中断时**保留已经拿到的应答**(与自然到达 deadline 的返回路径完全一致), 不当作失败。
  boost::asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
  find_sources(std::span<const Contact> peers, KadID file_id, std::uint64_t file_size,
               std::chrono::milliseconds timeout, std::function<bool()> abort = {});

  boost::asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
  search_notes(std::span<const Contact> peers, KadID file_id, std::uint64_t file_size,
               std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<IPv4, std::error_code>>
  check_tcp_firewall(const Contact& remote, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_udp_firewall_result(const Contact& remote, std::uint16_t incoming_port, std::uint8_t error_code);

  // W4-1: 发 KADEMLIA2_PING 并等对端的 KADEMLIA2_PONG, 从里面取出我方的外网 UDP 端口并记住。
  // 为什么必须有它: KADEMLIA2_FIREWALL_UDP 的可达性判定要拿"检查方看到的源端口"与我方端口比对,
  // 而 self_.udp_port 只是**本地绑定端口** —— 一旦经过 NAT/端口映射, 两者必然不等, 我们就把自己
  // 恒判成 firewalled。extern 端口只能由 PONG 学到。
  boost::asio::awaitable<tl::expected<std::uint16_t, std::error_code>>
  probe_external_udp_port(const Contact& remote, std::chrono::milliseconds timeout);

  // W4-2: 向一个 type 6(direct callback)源发 OP_DIRECTCALLBACKREQ —— 目标是**源自己的 UDP 端口**
  // (Kad 源条目里的 TAG_SOURCEUPORT), 源收到后主动 TCP 回连我方 self_.tcp_port。
  // 这是 eMule 0.49+ 防火墙客户端最常见的可达方式, 且不需要任何 buddy 基础设施, 只要求我方 TCP
  // 可达; 我方 tcp_port 为 0(没有可回连的入口)时直接失败, 发出去只会让对方去连 0 号端口。
  // 单向发送, 没有 UDP 应答可等: 结果表现为对方来的一条入站 TCP 连接, 由调用方在监听侧按
  // user hash 认领。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_direct_callback_request(IPv4 ip, std::uint16_t udp_port, std::uint8_t connect_options = 0);

  boost::asio::awaitable<tl::expected<KadBuddyInfo, std::error_code>>
  request_buddy(const Contact& remote, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_callback(const Contact& buddy_contact, KadID buddy_id, KadID file_id);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  serve_once(std::chrono::milliseconds timeout);

  void close() noexcept { socket_.close(); }

 private:
  struct ReceivedPacket {
    net::Packet packet;
    boost::asio::ip::udp::endpoint sender;
    std::uint32_t sender_verify_key = 0;
    bool encrypted = false;
    bool valid_receiver_key = false;
  };

  // 三个 search 只在"向候选要值"这一步上不同, 迭代查找本身完全同构(见 run_search)。
  enum class SearchKind : std::uint8_t { keyword, source, notes };

  // K7: alpha 并行的迭代式查找。search_keyword / find_sources / search_notes 都是它的薄封装。
  boost::asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
  run_search(std::span<const Contact> peers, KadID target, SearchKind kind, std::uint64_t file_size,
             std::chrono::milliseconds timeout, const std::function<bool()>& abort);

  // K4: 发往 remote 的包该带哪把 receiverVerifyKey(0 = 不带)。
  std::uint32_t receiver_verify_key_for(const Contact& remote) const noexcept;
  // K4: 把对端这一封包里的 senderVerifyKey 记到联系人上, 下次发包当 receiverVerifyKey 回填。
  void remember_udp_key(Contact& contact, std::uint32_t sender_verify_key) const noexcept;
  // K3: 我方 HELLO 里的 TAG_KADMISCOPTIONS。
  KadHelloOptions hello_options(bool request_ack) const noexcept;
  // K3: 对端要求三次握手时回 KADEMLIA2_HELLO_RES_ACK(0x22)。发送失败只记不抛: 这一封是给对方
  // 做 IP 验证用的, 失败不影响本次 HELLO 的结果。
  boost::asio::awaitable<void>
  ack_hello_if_requested(const KadHello& hello, const boost::asio::ip::udp::endpoint& sender,
                         std::uint32_t receiver_verify_key);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_kad_packet(const Contact& remote, const net::Packet& packet);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_kad_packet(boost::asio::ip::udp::endpoint remote, const net::Packet& packet,
                  std::uint32_t receiver_verify_key);

  boost::asio::awaitable<tl::expected<ReceivedPacket, std::error_code>>
  recv_kad_packet(std::chrono::milliseconds timeout);

  // 把一次索引查询的命中结果按每包 50 条切成多封 KADEMLIA2_SEARCH_RES 发出。
  // 见 .cpp 内注释: 单包塞几百条会被 IP 分片, 而分片 UDP 在 NAT/家用路由上大面积被丢。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
  send_search_results(const boost::asio::ip::udp::endpoint& remote, std::uint32_t receiver_verify_key,
                      const KadID& target, std::span<const KadSearchEntry> entries);

  bool ip_filtered(IPv4 ip) const noexcept;

  net::UdpSocket socket_;
  Contact self_;
  KadID user_hash_;
  std::uint32_t kad_udp_key_ = 0;
  RoutingTable routing_;
  KadIndexed indexed_;
  std::shared_ptr<const infra::IPFilter> ip_filter_;
  std::uint8_t ip_filter_level_ = 127;
  KadFirewallState udp_firewall_state_ = KadFirewallState::unknown;
  std::optional<KadFirewallUdpResult> last_udp_firewall_result_;
  std::optional<IPv4> observed_external_ip_;
  std::optional<std::uint16_t> external_udp_port_;
  KadBuddyState buddy_state_ = KadBuddyState::inactive;
  std::optional<KadBuddyInfo> buddy_;
  std::optional<KadCallbackEvent> last_callback_;
};

} // namespace ed2k::kad
