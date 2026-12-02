#include "ed2k/kad/network.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <utility>

#include "ed2k/kad/udp_crypto.hpp"
#include "ed2k/net/udp_framing.hpp"
#include "ed2k/util/error.hpp"
#include "net/inflate.hpp"   // zlib_deflate_level1(私有头, 经 src PRIVATE include)

namespace ed2k::kad {
namespace {
namespace asio = boost::asio;
using udp = asio::ip::udp;
constexpr std::size_t k_index_response_limit = 300;
constexpr std::size_t k_search_max_candidates = 300;
constexpr std::uint32_t k_search_tolerance = 16777216;
constexpr std::chrono::milliseconds k_search_step_timeout{500};
// K7: 迭代查找的并发度与收敛判据。旧实现 alpha=1 完全串行(先 request_closest 等最多 500ms, 再
// 等一封 SEARCH_RES 又 500ms), 路由表里混着失联节点时**每个死候选独占整整 1 秒** —— 20 秒预算
// 最多触达约 20 个候选, 且没有任何"够了就收工"的判据。
// eMule/aMule 的迭代查找是 alpha 并行的(ALPHA_QUERY): 同时最多 alpha 个查询在飞, 收到足够多
// 活节点的应答就停止向外扩张。这里取 alpha=3、targetNodes=8, 与它们同量级。
constexpr std::size_t k_search_alpha = 3;
constexpr std::size_t k_search_target_nodes = 8;
// eMule/aMule 的索引侧(CIndexed::SendValidKeywordResult / SendValidSourceResult)把命中结果按
// 每包 50 条切成多封 KADEMLIA2_SEARCH_RES 发出, 单次查询总量封顶 k_index_response_limit 条。
// 所以一封 SEARCH_RES 只是分片之一, 只有短包(不足 50 条)才是最后一封。
constexpr std::size_t k_search_res_entries_per_packet = 50;
// 超过这个长度(含 2 字节包头)的 Kad UDP 包压成 0xE5 KADEMLIA_PACKED_PROT 再发。阈值与判据都取自
// aMule src/kademlia/net/KademliaUDPListener.cpp CKademliaUDPListener::SendPacket 的
// `if (uLenPacket > 200)` 分支(压缩发生在混淆之前, 混淆是 UDP 那一层的事)。
constexpr std::size_t k_kad_compress_threshold = 200;
// bootstrap 的探测节律: 每批最多 k_bootstrap_batch 个 seed; 时间片按"剩余预算 / 预留批数"切,
// 并封顶 k_bootstrap_batch_slice。见 bootstrap() 内注释。
constexpr std::size_t k_bootstrap_batch = 3;
constexpr std::size_t k_bootstrap_planned_batches = 4;
constexpr std::chrono::milliseconds k_bootstrap_batch_slice{300};

IPv4 endpoint_ip(const udp::endpoint& endpoint) {
  return IPv4::from_host(endpoint.address().to_v4().to_uint());
}

udp::endpoint endpoint_from_contact(const Contact& contact) {
  return udp::endpoint(asio::ip::address_v4(contact.ip.host()), contact.udp_port);
}

// Kad 唯一的发包出口: 长包压成 0xE5 KADEMLIA_PACKED_PROT, 其余照常明文。
// 【为什么非压不可】我方作为索引节点应答时, 一封 50 条的 KADEMLIA2_SEARCH_RES 约 2.8KB, 超过常见
// 路径 MTU 就被 IP 分片, 而大量 NAT/家用路由器直接丢弃分片 UDP —— 结果是"索引一旦真有内容, 对外
// 服务反而失效"。收包侧本来就认 0xE5(见 net::parse_udp_datagram), 这是发包侧的对称补齐。
// 压不动(zlib 出错, 或小载荷压完反而更长)就退回明文: 0xE5 与 0xE4 是同一份载荷的两种可选外衣,
// 只在真的更短时才值得穿。
std::vector<std::byte> encode_kad_datagram(const net::Packet& packet) {
  auto plain = net::encode_udp_packet(packet);
  if (packet.protocol != kad_protocol || plain.size() <= k_kad_compress_threshold) {
    return plain;
  }
  auto packed = net::zlib_deflate_level1(std::span<const std::byte>(plain).subspan(2));
  if (packed.empty() || packed.size() + 2 >= plain.size()) {
    return plain;
  }
  std::vector<std::byte> out;
  out.reserve(packed.size() + 2);
  out.push_back(std::byte{kad_packed_protocol});
  out.push_back(std::byte{packet.opcode});
  out.insert(out.end(), packed.begin(), packed.end());
  return out;
}

tl::expected<void, std::error_code> protocol_error() {
  return tl::unexpected(make_error_code(errc::server_protocol_error));
}

std::error_code protocol_error_code() {
  return make_error_code(errc::server_protocol_error);
}

void append_or_replace(std::vector<KadSearchEntry>& entries, KadSearchEntry entry) {
  const auto existing = std::find_if(entries.begin(), entries.end(), [&](const KadSearchEntry& current) {
    return current.answer_id == entry.answer_id;
  });
  if (existing != entries.end()) {
    *existing = std::move(entry);
    return;
  }
  entries.push_back(std::move(entry));
}

// K7: 一个候选在本次查找里的全部状态。旧实现只有一个 searched 的 KadID 列表, 因为一次只允许
// 一个候选在飞; 并行之后必须能按数据报来源把应答对上号, 并各自记账超时。
struct SearchNode {
  Contact contact;
  bool queried = false;       // 已发出 KADEMLIA2_REQ
  bool responded = false;     // 已收到它的 KADEMLIA2_RES
  bool failed = false;        // 超时/发不出去
  bool value_sent = false;    // 已向它发出 SEARCH_*_REQ
  bool value_done = false;    // 它的分片已收全(短包)或已到上限/超时
  std::size_t value_entries = 0;
  std::chrono::steady_clock::time_point query_deadline{};
  std::chrono::steady_clock::time_point value_deadline{};
};

constexpr std::size_t k_no_search_node = static_cast<std::size_t>(-1);

std::size_t find_search_node(const std::vector<SearchNode>& nodes, IPv4 ip,
                             std::uint16_t udp_port) noexcept {
  for (std::size_t i = 0; i < nodes.size(); ++i) {
    if (nodes[i].contact.ip == ip && nodes[i].contact.udp_port == udp_port) {
      return i;
    }
  }
  return k_no_search_node;
}

// 候选表始终按到 target 的距离有序, 新联系人按序插入, 超过上限就砍掉最远的那个。
bool append_search_node(std::vector<SearchNode>& nodes, const Contact& contact, const KadID& self_id,
                        const KadID& target) {
  if (contact.id == self_id || contact.ip.host() == 0 || contact.udp_port == 0) {
    return false;
  }
  const auto known = std::find_if(nodes.begin(), nodes.end(), [&](const SearchNode& current) {
    return current.contact.id == contact.id;
  });
  if (known != nodes.end()) {
    return false;
  }
  const auto position = std::lower_bound(nodes.begin(), nodes.end(), contact,
                                         [&](const SearchNode& lhs, const Contact& rhs) {
                                           return closer_to_target(lhs.contact.id, rhs.id, target);
                                         });
  if (nodes.size() >= k_search_max_candidates && position == nodes.end()) {
    return false;
  }
  nodes.insert(position, SearchNode{.contact = contact});
  if (nodes.size() > k_search_max_candidates) {
    nodes.pop_back();
  }
  return true;
}

// 收敛判据: 最近的 targetNodes 个候选都已经有结论(应答或判死), 且没有更近的新节点冒出来
// (冒出来就会插到前面, 让这一条不成立)。一个应答都还没拿到时不收敛 —— 那正是"路由表里全是
// 尸体"的场景, 必须继续往远处试, 而不是原地收工。
bool search_converged(const std::vector<SearchNode>& nodes, std::size_t alive) noexcept {
  if (alive == 0) {
    return false;
  }
  if (alive >= k_search_target_nodes) {
    return true;
  }
  const auto limit = std::min(nodes.size(), k_search_target_nodes);
  for (std::size_t i = 0; i < limit; ++i) {
    if (!nodes[i].responded && !nodes[i].failed) {
      return false;
    }
  }
  return true;
}

std::uint32_t distance_msw(const KadID& lhs, const KadID& rhs) noexcept {
  const auto distance = xor_distance(lhs, rhs).bytes();
  return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(distance[0])) << 24) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(distance[1])) << 16) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(distance[2])) << 8) |
         static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(distance[3]));
}

bool is_zero_id(const KadID& id) noexcept {
  return std::all_of(id.bytes().begin(), id.bytes().end(), [](std::byte value) {
    return value == std::byte{0};
  });
}

bool is_within_search_tolerance(const KadID& peer_id, const KadID& target) noexcept {
  return distance_msw(peer_id, target) <= k_search_tolerance;
}

// tag 名既可能是 1 字节 name_id, 也可能是长度为 1 的 name_str(线上两种写法都有), 两种都要认。
bool tag_matches(const codec::Tag& tag_value, std::uint8_t name_id) noexcept {
  if (tag_value.name_id == name_id) {
    return true;
  }
  return tag_value.name_str.size() == 1 &&
         static_cast<std::uint8_t>(static_cast<unsigned char>(tag_value.name_str[0])) == name_id;
}

bool kad_trace_enabled() noexcept {
  static const bool enabled = [] {
    const char* value = std::getenv("ED2K_KAD_TRACE");
    return value != nullptr && value[0] != '\0' && value[0] != '0';
  }();
  return enabled;
}

void trace_packet(const char* direction, const udp::endpoint& endpoint, const net::Packet& packet,
                  const char* detail) {
  if (!kad_trace_enabled()) {
    return;
  }
  std::fprintf(stderr, "[kad] %s %s:%u proto=0x%02x op=0x%02x payload=%zu %s\n",
               direction,
               endpoint.address().to_string().c_str(),
               endpoint.port(),
               packet.protocol,
               packet.opcode,
               packet.payload.size(),
               detail);
}

void trace_datagram_error(const udp::endpoint& endpoint, std::size_t size, const char* detail,
                          const std::error_code& error) {
  if (!kad_trace_enabled()) {
    return;
  }
  std::fprintf(stderr, "[kad] rx %s:%u datagram=%zu %s error=%s\n",
               endpoint.address().to_string().c_str(),
               endpoint.port(),
               size,
               detail,
               error.message().c_str());
}

void trace_search_candidate(const char* kind, const Contact& peer, const KadID& target) {
  if (!kad_trace_enabled()) {
    return;
  }
  const auto msw = distance_msw(peer.id, target);
  std::fprintf(stderr, "[kad] search-%s peer=%s:%u distance_msw=%u within_tolerance=%u\n",
               kind,
               peer.ip.to_dotted().c_str(),
               peer.udp_port,
               msw,
               msw <= k_search_tolerance ? 1u : 0u);
}

void trace_search_response(const char* kind, const udp::endpoint& endpoint, const char* detail,
                           const std::error_code& error = {}) {
  if (!kad_trace_enabled()) {
    return;
  }
  std::fprintf(stderr, "[kad] search-%s-response %s:%u %s%s%s\n",
               kind,
               endpoint.address().to_string().c_str(),
               endpoint.port(),
               detail,
               error ? " error=" : "",
               error ? error.message().c_str() : "");
}

std::chrono::milliseconds remaining_until(std::chrono::steady_clock::time_point deadline) {
  auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
      deadline - std::chrono::steady_clock::now());
  if (remaining.count() <= 0) {
    remaining = std::chrono::milliseconds(1);
  }
  return remaining;
}

std::chrono::milliseconds bounded_remaining_until(std::chrono::steady_clock::time_point deadline,
                                                  std::chrono::milliseconds cap) {
  auto remaining = remaining_until(deadline);
  return remaining < cap ? remaining : cap;
}

// 一批 bootstrap 探测的等待窗口。只按"预留批数"(而不是剩余全部批数)切分预算: 种子表有几百条时
// 若按批数均分, 每批只能分到几毫秒 —— 比一次真实 RTT 还短, 等于没等, 又退化成全量广播。
std::chrono::milliseconds bootstrap_batch_wait(std::chrono::steady_clock::time_point deadline,
                                               std::size_t batches_left) {
  const auto planned = std::min<std::size_t>(batches_left == 0 ? std::size_t{1} : batches_left,
                                             k_bootstrap_planned_batches);
  auto wait = remaining_until(deadline) / static_cast<std::chrono::milliseconds::rep>(planned);
  if (wait < std::chrono::milliseconds(1)) {
    wait = std::chrono::milliseconds(1);
  }
  return wait < k_bootstrap_batch_slice ? wait : k_bootstrap_batch_slice;
}

// 按 eMule/aMule 的做法随机取 4 字节, 为 0 时回落 1(0 在线协议里表示"本包没带 key")。写死成
// 编译期常量等于全网共享同一把钥匙。
std::uint32_t random_kad_udp_key() {
  std::random_device device;
  std::mt19937 engine(device());
  return std::uniform_int_distribution<std::uint32_t>(1u, 0xffffffffu)(engine);
}

codec::Tag int_tag(std::uint8_t name_id, std::uint64_t value) {
  codec::Tag tag_value;
  tag_value.name_str = std::string(1, static_cast<char>(name_id));
  tag_value.value = value;
  return tag_value;
}

// 用数据报的真实来源**覆盖**(而不是补充)条目里的同名标签。当前只用于 TAG_SOURCEIP ——
// 两个端口为什么保留自报值, 见 kad2_publish_source_req 分支里的注释。
void replace_int_tag(KadSearchEntry& entry, std::uint8_t name_id, std::uint64_t value) {
  entry.tags.erase(std::remove_if(entry.tags.begin(), entry.tags.end(), [&](const codec::Tag& tag_value) {
                     return tag_matches(tag_value, name_id);
                   }),
                   entry.tags.end());
  entry.tags.push_back(int_tag(name_id, value));
}

KadID fallback_user_hash(const KadNetworkOptions& options) noexcept {
  if (!is_zero_id(options.user_hash)) {
    return options.user_hash;
  }
  return options.id;
}

KadID bitwise_not_id(const KadID& id) noexcept {
  std::array<std::byte, KadID::size> bytes{};
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = std::byte{static_cast<unsigned char>(~std::to_integer<unsigned char>(id.bytes()[i]))};
  }
  return KadID::from_bytes(bytes);
}
} // namespace

KadNetwork::KadNetwork(asio::any_io_executor ex, KadNetworkOptions options)
    : socket_(ex, options.udp_port),
      self_(Contact{
          .id = options.id,
          .ip = options.ip,
          .udp_port = socket_.local_endpoint().port(),
          .tcp_port = options.tcp_port,
          .version = options.version,
      }),
      user_hash_(fallback_user_hash(options)),
      kad_udp_key_(options.kad_udp_key == 0 ? random_kad_udp_key() : options.kad_udp_key),
      routing_(options.id),
      indexed_(std::chrono::hours(24), options.index_limits),
      ip_filter_(std::move(options.ip_filter)),
      ip_filter_level_(options.ip_filter_level) {}

bool KadNetwork::ip_filtered(IPv4 ip) const noexcept {
  return ip_filter_ && ip_filter_->blocked(ip, ip_filter_level_);
}

std::uint32_t KadNetwork::receiver_verify_key_for(const Contact& remote) const noexcept {
  auto key = remote.udp_key;
  auto key_ip = remote.udp_key_ip;
  if (key == 0) {
    // 候选联系人多半是从别处传进来的裸 Contact(搜索 peers / 上层路由表快照 / 线上解出来的联系人
    // 列表), 它们身上没有 key; 但我们自己的路由表里可能已经存着它上一次发包时给我们的那把。
    const auto* known = routing_.find(remote.id);
    if (known != nullptr && known->ip == remote.ip) {
      key = known->udp_key;
      key_ip = known->udp_key_ip;
    }
  }
  if (key == 0) {
    return 0;
  }
  // key = f(对端的 kad_udp_key, 我方 IP): 我方外网 IP 一换这把 key 就不再成立。eMule 用
  // CKadUDPKey::GetKeyValue(dwIP) 做同样判断(IP 不符返回 0 = 本包不带 receiverVerifyKey)。
  if (key_ip.host() != 0 && observed_external_ip_ && key_ip != *observed_external_ip_) {
    return 0;
  }
  return key;
}

void KadNetwork::remember_udp_key(Contact& contact, std::uint32_t sender_verify_key) const noexcept {
  if (sender_verify_key == 0) {
    return;
  }
  contact.udp_key = sender_verify_key;
  contact.udp_key_ip = observed_external_ip_.value_or(IPv4{});
}

KadHelloOptions KadNetwork::hello_options(bool request_ack) const noexcept {
  return KadHelloOptions{
      // UDP 被墙时必须如实上报: 对端据此不把我们放进它的路由表(放进去也只是个收不到查询的
      // 空位)。tcp_firewalled 这一层拿不到真值(KadNetwork 只有 UDP socket, 判定 HighID/LowID
      // 是会话层的事), 按"能力真值"报 false —— 与加这个标签之前的默认解读一致。
      // 【恢复条件】KadNetwork 能读到会话层的 HighID/LowID 结论后, 把它接到这里。
      .udp_firewalled = udp_firewall_state_ == KadFirewallState::firewalled,
      .tcp_firewalled = false,
      .request_ack = request_ack,
  };
}

asio::awaitable<void>
KadNetwork::ack_hello_if_requested(const KadHello& hello, const udp::endpoint& sender,
                                   std::uint32_t receiver_verify_key) {
  if (!hello.options.request_ack) {
    co_return;
  }
  // 对端只在"还没验证过我们的 IP"时置这一位; 收到这一封它才会把我们标成 IP-verified, 此后才
  // 会在 KADEMLIA2_RES 里把我们交给第三方。对照 aMule ProcessHelloResponse 的 bSendACK 分支。
  (void)co_await send_kad_packet(sender, encode_kad2_hello_res_ack(self_.id), receiver_verify_key);
  co_return;
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_kad_packet(const Contact& remote, const net::Packet& packet) {
  if (ip_filtered(remote.ip)) {
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  }
  const auto endpoint = endpoint_from_contact(remote);
  if (remote.version >= 6) {
    trace_packet("tx", endpoint, packet, "target-id-obfuscated");
    auto encoded = encode_kad_obfuscated_datagram(encode_kad_datagram(packet),
                                                  KadUdpEncryptOptions{
                                                      .target_id = remote.id,
                                                      // K4: 旧实现这里恒为 0, 对端的 validReceiverKey
                                                      // 于是永远 false —— 我们永远不被标成 IP-verified,
                                                      // 也就永远不会被交给第三方(在 Kad 里实质隐身)。
                                                      .receiver_verify_key = receiver_verify_key_for(remote),
                                                      .sender_verify_key = kad_udp_verify_key(kad_udp_key_, remote.ip),
                                                  });
    if (!encoded) {
      co_return tl::unexpected(encoded.error());
    }
    auto sent = co_await socket_.send_datagram(endpoint, *encoded);
    if (!sent) {
      co_return tl::unexpected(sent.error());
    }
    co_return tl::expected<void, std::error_code>{};
  }

  trace_packet("tx", endpoint, packet, "clear");
  auto sent = co_await socket_.send_datagram(endpoint, encode_kad_datagram(packet));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_kad_packet(udp::endpoint remote, const net::Packet& packet,
                            std::uint32_t receiver_verify_key) {
  const auto remote_ip = endpoint_ip(remote);
  if (ip_filtered(remote_ip)) {
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  }
  if (receiver_verify_key != 0) {
    trace_packet("tx", remote, packet, "receiver-key-obfuscated");
    auto encoded = encode_kad_obfuscated_datagram(encode_kad_datagram(packet),
                                                  KadUdpEncryptOptions{
                                                      .receiver_verify_key = receiver_verify_key,
                                                      .sender_verify_key = kad_udp_verify_key(kad_udp_key_, remote_ip),
                                                  });
    if (!encoded) {
      co_return tl::unexpected(encoded.error());
    }
    auto sent = co_await socket_.send_datagram(remote, *encoded);
    if (!sent) {
      co_return tl::unexpected(sent.error());
    }
    co_return tl::expected<void, std::error_code>{};
  }

  trace_packet("tx", remote, packet, "clear");
  auto sent = co_await socket_.send_datagram(remote, encode_kad_datagram(packet));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<KadNetwork::ReceivedPacket, std::error_code>>
KadNetwork::recv_kad_packet(std::chrono::milliseconds timeout) {
  auto received = co_await socket_.recv_datagram(timeout);
  if (!received) {
    co_return tl::unexpected(received.error());
  }

  const auto sender_ip = endpoint_ip(received->second);
  auto decoded = decode_kad_obfuscated_datagram(received->first, self_.id,
                                                kad_udp_verify_key(kad_udp_key_, sender_ip));
  if (!decoded) {
    trace_datagram_error(received->second, received->first.size(), "decode", decoded.error());
    co_return tl::unexpected(decoded.error());
  }

  auto packet = net::parse_udp_datagram(decoded->datagram);
  if (!packet) {
    trace_datagram_error(received->second, decoded->datagram.size(), "parse", packet.error());
    co_return tl::unexpected(packet.error());
  }

  trace_packet("rx", received->second, *packet,
               decoded->encrypted
                   ? (decoded->valid_receiver_key ? "encrypted receiver-key" : "encrypted target-id")
                   : "clear");

  co_return ReceivedPacket{
      .packet = std::move(*packet),
      .sender = received->second,
      .sender_verify_key = decoded->sender_verify_key,
      .encrypted = decoded->encrypted,
      .valid_receiver_key = decoded->valid_receiver_key,
  };
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_search_results(const udp::endpoint& remote, std::uint32_t receiver_verify_key,
                                const KadID& target, std::span<const KadSearchEntry> entries) {
  // 每包最多 k_search_res_entries_per_packet(50)条。单包塞满 k_index_response_limit(300)条时,
  // 一个 hash 在我们索引里只要有二三十个源, 应答就超过常见路径 MTU 被 IP 分片, 而大量 NAT/家用
  // 路由器直接丢弃分片 UDP —— 结果是"我方索引一旦真有内容, 对外服务反而失效"。
  // 对照 aMule Indexed.cpp:815-857(SendValidKeywordResult / SendValidSourceResult 每凑够 50 条
  // 就发一封)与 KademliaUDPListener.cpp:1606-1612。第一批已经把**接收**侧改成累积多封分片
  // (search_keyword/find_sources 里"短包=最后一封"的收束条件), 这是发送侧的对称修复。
  // 命中数正好是 50 的整数倍时不补发空包 —— aMule 也不补, 请求方靠自己的等待窗口收束。
  std::size_t offset = 0;
  do {
    const auto count = std::min(k_search_res_entries_per_packet, entries.size() - offset);
    auto sent = co_await send_kad_packet(remote,
                                         encode_kad2_search_res(self_.id, target,
                                                                entries.subspan(offset, count)),
                                         receiver_verify_key);
    if (!sent) {
      co_return tl::unexpected(sent.error());
    }
    offset += count;
  } while (offset < entries.size());
  co_return tl::expected<void, std::error_code>{};
}

void KadNetwork::deactivate_buddy() noexcept {
  buddy_.reset();
  buddy_state_ = KadBuddyState::inactive;
}

asio::awaitable<tl::expected<Contact, std::error_code>>
KadNetwork::send_hello(udp::endpoint remote, std::chrono::milliseconds timeout) {
  auto sent = co_await send_kad_packet(remote, encode_kad2_hello_req(self_, hello_options(false)), 0);
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  auto received = co_await recv_kad_packet(timeout);
  if (!received) {
    co_return tl::unexpected(received.error());
  }

  auto& packet = received->packet;
  if (packet.protocol != kad_protocol || packet.opcode != opcode::kad2_hello_res) {
    co_return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  auto hello = decode_kad2_hello(packet, endpoint_ip(received->sender), received->sender.port());
  if (!hello) {
    co_return tl::unexpected(hello.error());
  }

  co_await ack_hello_if_requested(*hello, received->sender, received->sender_verify_key);

  auto contact = hello->contact;
  remember_udp_key(contact, received->sender_verify_key);
  // UDP 被墙的联系人不入表: 它收不到任何人的查询, 留在路由表里只是个占位的死格子。
  // 对照 aMule AddContact2 末尾的 `if (!bUDPFirewalled) ... Add(...)`。
  if (!hello->options.udp_firewalled) {
    routing_.add_or_update(contact, true);
  }
  co_return contact;
}

asio::awaitable<tl::expected<std::vector<Contact>, std::error_code>>
KadNetwork::request_closest(const Contact& remote, KadID target, std::uint8_t count,
                            std::chrono::milliseconds timeout) {
  // 还没应答之前只是"听说过"。旧实现无条件当成可信联系人写进表, 于是任何调用方传进来的地址
  // 都能被我们当成查找结果外发给第三方。
  routing_.add_or_update(remote, false);

  auto sent = co_await send_kad_packet(remote, encode_kad2_req(target, remote.id, count));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  std::error_code last_error = make_error_code(errc::timed_out);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    auto received = co_await recv_kad_packet(remaining_until(deadline));
    if (!received) {
      last_error = received.error();
      if (last_error == make_error_code(errc::timed_out)) {
        break;
      }
      continue;
    }

    auto response = decode_kad2_res(received->packet);
    if (!response) {
      last_error = response.error();
      continue;
    }
    if (response->target != target) {
      last_error = protocol_error_code();
      continue;
    }

    auto answered = remote;
    remember_udp_key(answered, received->sender_verify_key);
    routing_.add_or_update(answered, true);
    for (const auto& contact : response->contacts) {
      routing_.add_or_update(contact, false);
    }
    co_return response->contacts;
  }

  // K2: 死节点必须被记账, 否则一份陈旧 nodes.dat 灌满的 bucket 永远换不掉里面的尸体。
  routing_.node_failed(remote.id);
  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::bootstrap(std::span<const Contact> seeds, std::chrono::milliseconds timeout) {
  std::error_code last_error = make_error_code(errc::timed_out);
  const auto batch_count = (seeds.size() + k_bootstrap_batch - 1) / k_bootstrap_batch;

  // 为什么分批串行而不是把整份 nodes.dat 一次性打出去: eMule 把 nodes.dat 读进 m_liBootstapList
  // 之后, CKademlia::Process 每次只弹**一个**联系人发引导包(路由表为空时约 2 秒一个, 否则 15 秒
  // 一个), 收到应答就不再往下试 —— 几百条种子永远不会在同一时刻被全量广播出去。本函数是带
  // deadline 的一次性引导而不是常驻 tick, 所以把 eMule 的"逐个试探, 有应答即停"折算成小批次:
  // 每批 k_bootstrap_batch 个 seed, 发完等一个窗口, 有应答立即收束, 没有才推进下一批; 预算
  // (timeout)耗尽就不再探测剩余 seed。
  const auto bootstrap_deadline = std::chrono::steady_clock::now() + timeout;
  for (std::size_t batch = 0; batch < batch_count; ++batch) {
    if (batch != 0 && std::chrono::steady_clock::now() >= bootstrap_deadline) {
      break;
    }

    bool sent_batch = false;
    const auto batch_end = std::min(seeds.size(), (batch + 1) * k_bootstrap_batch);
    for (std::size_t i = batch * k_bootstrap_batch; i < batch_end; ++i) {
      // 应答之前不入路由表: nodes.dat 里的条目只是"听说过"的地址, 没经过任何往返验证, 直接
      // add_or_update 等于让一份陈旧文件单方面决定我们的路由表内容。eMule 同样是等
      // BOOTSTRAP_RES / HELLO_RES 回来才把对方 Add 进 CRoutingZone。
      auto sent_bootstrap = co_await send_kad_packet(seeds[i], encode_kad2_bootstrap_req());
      if (!sent_bootstrap) {
        last_error = sent_bootstrap.error();
      } else {
        sent_batch = true;
      }
    }
    if (!sent_batch) {
      continue;
    }

    const auto batch_deadline = std::chrono::steady_clock::now() +
                                bootstrap_batch_wait(bootstrap_deadline, batch_count - batch);
    while (std::chrono::steady_clock::now() < batch_deadline) {
      auto received_bootstrap = co_await recv_kad_packet(remaining_until(batch_deadline));
      if (!received_bootstrap) {
        last_error = received_bootstrap.error();
        if (last_error == make_error_code(errc::timed_out)) {
          break;
        }
        continue;
      }

      auto response = decode_kad2_bootstrap_res(received_bootstrap->packet,
                                                endpoint_ip(received_bootstrap->sender),
                                                received_bootstrap->sender.port());
      if (!response) {
        last_error = response.error();
        continue;
      }

      auto sender_contact = response->sender;
      remember_udp_key(sender_contact, received_bootstrap->sender_verify_key);
      routing_.add_or_update(sender_contact, true);
      for (const auto& contact : response->contacts) {
        routing_.add_or_update(contact, false);
      }
      co_return tl::expected<void, std::error_code>{};
    }
  }

  // 老节点(Kad1 时代的 eMule)不认 KADEMLIA2_BOOTSTRAP_REQ, 只会应答 HELLO —— 回落轮同样按批走,
  // 不再对全部 seeds 再广播一遍。
  const auto hello_deadline = std::chrono::steady_clock::now() + timeout;
  for (std::size_t batch = 0; batch < batch_count; ++batch) {
    if (batch != 0 && std::chrono::steady_clock::now() >= hello_deadline) {
      break;
    }

    bool sent_batch = false;
    const auto batch_end = std::min(seeds.size(), (batch + 1) * k_bootstrap_batch);
    for (std::size_t i = batch * k_bootstrap_batch; i < batch_end; ++i) {
      auto sent_hello = co_await send_kad_packet(endpoint_from_contact(seeds[i]),
                                                 encode_kad2_hello_req(self_, hello_options(false)), 0);
      if (!sent_hello) {
        last_error = sent_hello.error();
      } else {
        sent_batch = true;
      }
    }
    if (!sent_batch) {
      continue;
    }

    const auto batch_deadline = std::chrono::steady_clock::now() +
                                bootstrap_batch_wait(hello_deadline, batch_count - batch);
    while (std::chrono::steady_clock::now() < batch_deadline) {
      auto received_hello = co_await recv_kad_packet(remaining_until(batch_deadline));
      if (!received_hello) {
        last_error = received_hello.error();
        if (last_error == make_error_code(errc::timed_out)) {
          break;
        }
        continue;
      }

      auto& packet = received_hello->packet;
      if (packet.protocol != kad_protocol || packet.opcode != opcode::kad2_hello_res) {
        last_error = protocol_error_code();
        continue;
      }

      auto hello = decode_kad2_hello(packet, endpoint_ip(received_hello->sender),
                                     received_hello->sender.port());
      if (!hello) {
        last_error = hello.error();
        continue;
      }
      co_await ack_hello_if_requested(*hello, received_hello->sender,
                                      received_hello->sender_verify_key);
      auto seed_contact = hello->contact;
      remember_udp_key(seed_contact, received_hello->sender_verify_key);
      if (hello->options.udp_firewalled) {
        // UDP 被墙的种子对我们没有引导价值(它自己也收不到别人的查询), 换下一个。
        last_error = protocol_error_code();
        continue;
      }
      routing_.add_or_update(seed_contact, true);

      auto closest = co_await request_closest(seed_contact, self_.id, KBucket::capacity, timeout);
      if (!closest) {
        last_error = closest.error();
        co_return tl::expected<void, std::error_code>{};
      }
      co_return tl::expected<void, std::error_code>{};
    }
  }

  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
KadNetwork::publish_keyword(const Contact& remote, KadID key_id, std::span<const KadSearchEntry> entries,
                            std::chrono::milliseconds timeout) {
  // 还没应答之前只算"听说过"(见 request_closest 的同款注释)。
  routing_.add_or_update(remote, false);

  auto sent = co_await send_kad_packet(remote, encode_kad2_publish_key_req(key_id, entries));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  std::error_code last_error = make_error_code(errc::timed_out);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    auto received = co_await recv_kad_packet(remaining_until(deadline));
    if (!received) {
      last_error = received.error();
      if (last_error == make_error_code(errc::timed_out)) {
        break;
      }
      continue;
    }

    auto response = decode_kad2_publish_res(received->packet);
    if (!response) {
      last_error = response.error();
      continue;
    }
    if (response->target != key_id) {
      last_error = protocol_error_code();
      continue;
    }

    // 应答到手 = 这条联系人可用, 并且它把自己的 senderVerifyKey 给了我们(K4)。
    auto answered = remote;
    remember_udp_key(answered, received->sender_verify_key);
    routing_.add_or_update(answered, true);
    co_return *response;
  }

  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
KadNetwork::publish_source(const Contact& remote, KadID file_id, const KadSearchEntry& source,
                           std::chrono::milliseconds timeout) {
  // 还没应答之前只算"听说过"(见 request_closest 的同款注释)。
  routing_.add_or_update(remote, false);

  auto sent = co_await send_kad_packet(remote, encode_kad2_publish_source_req(file_id, source));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  std::error_code last_error = make_error_code(errc::timed_out);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    auto received = co_await recv_kad_packet(remaining_until(deadline));
    if (!received) {
      last_error = received.error();
      if (last_error == make_error_code(errc::timed_out)) {
        break;
      }
      continue;
    }

    auto response = decode_kad2_publish_res(received->packet);
    if (!response) {
      last_error = response.error();
      continue;
    }
    if (response->target != file_id) {
      last_error = protocol_error_code();
      continue;
    }

    // 应答到手 = 这条联系人可用, 并且它把自己的 senderVerifyKey 给了我们(K4)。
    auto answered = remote;
    remember_udp_key(answered, received->sender_verify_key);
    routing_.add_or_update(answered, true);
    co_return *response;
  }

  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<KadPublishResponse, std::error_code>>
KadNetwork::publish_notes(const Contact& remote, KadID file_id, const KadSearchEntry& note,
                          std::chrono::milliseconds timeout) {
  // 还没应答之前只算"听说过"(见 request_closest 的同款注释)。
  routing_.add_or_update(remote, false);

  auto sent = co_await send_kad_packet(remote, encode_kad2_publish_notes_req(file_id, note));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  std::error_code last_error = make_error_code(errc::timed_out);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    auto received = co_await recv_kad_packet(remaining_until(deadline));
    if (!received) {
      last_error = received.error();
      if (last_error == make_error_code(errc::timed_out)) {
        break;
      }
      continue;
    }

    auto response = decode_kad2_publish_res(received->packet);
    if (!response) {
      last_error = response.error();
      continue;
    }
    if (response->target != file_id) {
      last_error = protocol_error_code();
      continue;
    }

    // 应答到手 = 这条联系人可用, 并且它把自己的 senderVerifyKey 给了我们(K4)。
    auto answered = remote;
    remember_udp_key(answered, received->sender_verify_key);
    routing_.add_or_update(answered, true);
    co_return *response;
  }

  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
KadNetwork::run_search(std::span<const Contact> peers, KadID target, SearchKind kind,
                       std::uint64_t file_size, std::chrono::milliseconds timeout,
                       const std::function<bool()>& abort) {
  std::vector<KadSearchEntry> entries;
  std::vector<SearchNode> nodes;
  std::error_code last_error = make_error_code(errc::timed_out);
  bool received_response = false;
  std::size_t queried_total = 0;
  const auto search_deadline = std::chrono::steady_clock::now() + timeout;
  // 调用方喊停(取消/文件已下完)。缺省谓词为空 = 从不中断。中断时**保留已经拿到的应答**, 与
  // 自然到达 deadline 的返回路径完全一致。
  const auto aborted = [&] { return abort && abort(); };
  const char* const lookup_trace = kind == SearchKind::keyword  ? "lookup-keyword"
                                   : kind == SearchKind::source ? "lookup-source"
                                                                : "lookup-notes";
  const char* const value_trace = kind == SearchKind::keyword  ? "keyword"
                                  : kind == SearchKind::source ? "source"
                                                               : "notes";
  const auto value_request = [&] {
    switch (kind) {
      case SearchKind::keyword:
        return encode_kad2_search_key_req(target, 0);
      case SearchKind::source:
        return encode_kad2_search_source_req(target, 0, file_size);
      case SearchKind::notes:
        break;
    }
    return encode_kad2_search_notes_req(target, file_size);
  };

  for (const auto& peer : peers) {
    append_search_node(nodes, peer, self_.id, target);
  }

  while (std::chrono::steady_clock::now() < search_deadline) {
    if (aborted()) {
      break;
    }

    // 1) 结算超时: 一个候选最多占用 k_search_step_timeout, 到点就判死并记进路由表(K2), 名额
    //    立刻让给下一个候选 —— 这正是"死候选独占 1 秒"的解法。
    const auto now = std::chrono::steady_clock::now();
    std::size_t in_flight = 0;
    std::size_t alive = 0;
    std::size_t value_pending = 0;
    for (auto& node : nodes) {
      if (node.queried && !node.responded && !node.failed) {
        if (now >= node.query_deadline) {
          node.failed = true;
          routing_.node_failed(node.contact.id);
        } else {
          ++in_flight;
        }
      }
      if (node.responded) {
        ++alive;
      }
      if (node.value_sent && !node.value_done) {
        if (now >= node.value_deadline) {
          node.value_done = true;
        } else {
          ++value_pending;
        }
      }
    }

    // 2) 扩张: 把在飞的 KADEMLIA2_REQ 补到 alpha 个(旧实现恒为 1)。
    const bool converged = search_converged(nodes, alive);
    bool waiting = in_flight != 0 || value_pending != 0;
    if (!converged) {
      for (std::size_t i = 0; i < nodes.size() && in_flight < k_search_alpha; ++i) {
        if (nodes[i].queried) {
          continue;
        }
        if (queried_total >= k_search_max_candidates) {
          break;
        }
        nodes[i].queried = true;
        nodes[i].query_deadline = std::chrono::steady_clock::now() + k_search_step_timeout;
        ++queried_total;
        const auto peer = nodes[i].contact;
        routing_.add_or_update(peer, false);
        trace_search_candidate(lookup_trace, peer, target);
        auto sent = co_await send_kad_packet(peer, encode_kad2_req(target, peer.id, KBucket::capacity));
        if (!sent) {
          nodes[i].failed = true;
          last_error = sent.error();
          continue;
        }
        ++in_flight;
        waiting = true;
      }
    }

    // 3) 没有在飞请求也没有可扩张的候选(或已收敛)就收工, 不必把预算耗光。
    if (!waiting) {
      break;
    }

    auto received = co_await recv_kad_packet(bounded_remaining_until(search_deadline,
                                                                     k_search_step_timeout));
    if (!received) {
      last_error = received.error();
      continue;
    }

    const auto sender_ip = endpoint_ip(received->sender);
    const auto sender_port = received->sender.port();
    if (received->packet.protocol != kad_protocol) {
      last_error = protocol_error_code();
      continue;
    }

    if (received->packet.opcode == opcode::kad2_res) {
      auto response = decode_kad2_res(received->packet);
      if (!response) {
        last_error = response.error();
        continue;
      }
      if (response->target != target) {
        last_error = protocol_error_code();
        continue;
      }

      const auto answered = find_search_node(nodes, sender_ip, sender_port);
      if (answered != k_no_search_node && !nodes[answered].responded) {
        nodes[answered].responded = true;
        nodes[answered].failed = false;
        remember_udp_key(nodes[answered].contact, received->sender_verify_key);
        routing_.add_or_update(nodes[answered].contact, true);
      }
      for (const auto& contact : response->contacts) {
        routing_.add_or_update(contact, false);
        append_search_node(nodes, contact, self_.id, target);
      }

      // 上面的插入会重排候选表, 下标必须重新取。
      const auto index = find_search_node(nodes, sender_ip, sender_port);
      if (index == k_no_search_node || nodes[index].value_sent || !nodes[index].responded) {
        continue;
      }
      // 离 target 太远的节点不可能存着这个 key/hash 的索引, 问它只是浪费一个来回。
      if (!is_within_search_tolerance(nodes[index].contact.id, target)) {
        continue;
      }
      nodes[index].value_sent = true;
      nodes[index].value_deadline = std::chrono::steady_clock::now() + k_search_step_timeout;
      const auto peer = nodes[index].contact;
      trace_search_candidate(value_trace, peer, target);
      auto sent = co_await send_kad_packet(peer, value_request());
      if (!sent) {
        last_error = sent.error();
        const auto failed = find_search_node(nodes, sender_ip, sender_port);
        if (failed != k_no_search_node) {
          nodes[failed].value_done = true;
        }
      }
      continue;
    }

    if (received->packet.opcode == opcode::kad2_search_res) {
      auto response = decode_kad2_search_res(received->packet);
      if (!response) {
        last_error = response.error();
        trace_search_response(value_trace, received->sender, "decode-failed", response.error());
        continue;
      }
      if (response->target != target) {
        last_error = protocol_error_code();
        trace_search_response(value_trace, received->sender, "target-mismatch");
        continue;
      }

      received_response = true;
      const auto fragment = response->entries.size();
      if (fragment == 0) {
        trace_search_response(value_trace, received->sender, "empty");
      } else {
        trace_search_response(value_trace, received->sender, "accepted");
        for (auto& entry : response->entries) {
          append_or_replace(entries, std::move(entry));
        }
      }

      // 一个 peer 的应答可能是多封 SEARCH_RES 分片(见 k_search_res_entries_per_packet):
      // 短包 = 最后一封; 满包则把这个 peer 的等待窗口续上一段, 但不超过 eMule 单次查询的总量
      // 上限。对照 aMule Indexed.cpp:815-857 的发送侧。
      const auto index = find_search_node(nodes, sender_ip, sender_port);
      if (index != k_no_search_node) {
        nodes[index].value_entries += fragment;
        if (fragment < k_search_res_entries_per_packet ||
            nodes[index].value_entries >= k_index_response_limit) {
          nodes[index].value_done = true;
        } else {
          nodes[index].value_deadline = std::chrono::steady_clock::now() + k_search_step_timeout;
        }
      }
      continue;
    }

    // 与本次查找无关的包(例如迟到的 BOOTSTRAP_RES): 只记账, 不当成失败吞掉整轮。
    last_error = protocol_error_code();
  }

  if (!received_response) {
    co_return tl::unexpected(last_error);
  }
  co_return entries;
}

asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
KadNetwork::search_keyword(std::span<const Contact> peers, KadID key_id, std::chrono::milliseconds timeout) {
  // 具名变量而不是就地 {}: co_await f({...}) 会触发 GCC 13 的协程 ICE(见仓库记录)。
  const std::function<bool()> no_abort;
  co_return co_await run_search(peers, key_id, SearchKind::keyword, 0, timeout, no_abort);
}

asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
KadNetwork::find_sources(std::span<const Contact> peers, KadID file_id, std::uint64_t file_size,
                         std::chrono::milliseconds timeout, std::function<bool()> abort) {
  co_return co_await run_search(peers, file_id, SearchKind::source, file_size, timeout, abort);
}

asio::awaitable<tl::expected<std::vector<KadSearchEntry>, std::error_code>>
KadNetwork::search_notes(std::span<const Contact> peers, KadID file_id, std::uint64_t file_size,
                         std::chrono::milliseconds timeout) {
  const std::function<bool()> no_abort;
  co_return co_await run_search(peers, file_id, SearchKind::notes, file_size, timeout, no_abort);
}

asio::awaitable<tl::expected<IPv4, std::error_code>>
KadNetwork::check_tcp_firewall(const Contact& remote, std::chrono::milliseconds timeout) {
  // 还没应答之前只算"听说过"(见 request_closest 的同款注释)。
  routing_.add_or_update(remote, false);

  auto request_packet = remote.version > 6 ? encode_kademlia_firewalled2_req(self_.tcp_port, user_hash_, 0)
                                           : encode_kademlia_firewalled_req(self_.tcp_port);
  auto sent = co_await send_kad_packet(remote, request_packet);
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  auto received = co_await recv_kad_packet(timeout);
  if (!received) {
    co_return tl::unexpected(received.error());
  }

  auto response = decode_kademlia_firewalled_res(received->packet);
  if (!response) {
    co_return tl::unexpected(response.error());
  }

  observed_external_ip_ = response->ip;
  co_return response->ip;
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_udp_firewall_result(const Contact& remote, std::uint16_t incoming_port,
                                     std::uint8_t error_code) {
  auto sent = co_await send_kad_packet(remote, encode_kad2_firewall_udp(error_code, incoming_port));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<std::uint16_t, std::error_code>>
KadNetwork::probe_external_udp_port(const Contact& remote, std::chrono::milliseconds timeout) {
  auto sent = co_await send_kad_packet(remote, encode_kad2_ping());
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }

  std::error_code last_error = make_error_code(errc::timed_out);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    auto received = co_await recv_kad_packet(remaining_until(deadline));
    if (!received) {
      last_error = received.error();
      if (last_error == make_error_code(errc::timed_out)) {
        break;
      }
      continue;
    }
    // 这一封是**我们主动问出来的**, 认领判据是"来自被问的那个节点"(与 request_closest /
    // check_tcp_firewall 同口径)。unsolicited 的 PONG 走 serve_once, 那里的门槛更高。
    if (endpoint_ip(received->sender) != remote.ip) {
      last_error = protocol_error_code();
      continue;
    }
    auto port = decode_kad2_pong(received->packet);
    if (!port) {
      last_error = port.error();
      continue;
    }
    if (*port == 0) {
      last_error = protocol_error_code();
      continue;
    }
    external_udp_port_ = *port;
    co_return *port;
  }
  co_return tl::unexpected(last_error);
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_direct_callback_request(IPv4 ip, std::uint16_t udp_port,
                                         std::uint8_t connect_options) {
  if (ip.host() == 0 || udp_port == 0) {
    co_return tl::unexpected(protocol_error_code());
  }
  // 我方没有可被回连的 TCP 入口时这一封毫无意义 —— 对端只会拿到端口 0。语义与"双方都 LowID"
  // 同一个后果: 这个源本次无法建立连接。
  if (self_.tcp_port == 0) {
    co_return tl::unexpected(make_error_code(errc::both_lowid));
  }
  if (ip_filtered(ip)) {
    co_return tl::unexpected(make_error_code(errc::ip_filtered));
  }

  const auto endpoint = udp::endpoint(asio::ip::address_v4(ip.host()), udp_port);
  const auto packet = encode_direct_callback_req(self_.tcp_port, user_hash_, connect_options);
  // 明文发送。eMule 只在"对端通告过支持 UDP 混淆、且我们知道它的 user hash"时才混淆这一封, 而
  // Kad 源条目里没有对端的 user hash; 明文是任何客户端都认的那一种。
  // 也不走 encode_kad_datagram: 那里的 0xE5 压缩外衣只对 Kad 协议(0xE4)成立, 而这是 0xC5。
  trace_packet("tx", endpoint, packet, "clear direct-callback");
  auto sent = co_await socket_.send_datagram(endpoint, net::encode_udp_packet(packet));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<KadBuddyInfo, std::error_code>>
KadNetwork::request_buddy(const Contact& remote, std::chrono::milliseconds timeout) {
  // 还没应答之前只算"听说过"(见 request_closest 的同款注释)。
  routing_.add_or_update(remote, false);
  buddy_state_ = KadBuddyState::connecting;

  const auto buddy_id = bitwise_not_id(self_.id);
  auto sent = co_await send_kad_packet(remote, encode_kademlia_find_buddy_req(buddy_id, user_hash_, self_.tcp_port));
  if (!sent) {
    deactivate_buddy();
    co_return tl::unexpected(sent.error());
  }

  auto received = co_await recv_kad_packet(timeout);
  if (!received) {
    deactivate_buddy();
    co_return tl::unexpected(received.error());
  }

  auto response = decode_kademlia_find_buddy_res(received->packet);
  if (!response) {
    deactivate_buddy();
    co_return tl::unexpected(response.error());
  }
  if (bitwise_not_id(response->buddy_id) != self_.id) {
    deactivate_buddy();
    co_return tl::unexpected(protocol_error_code());
  }

  Contact buddy_contact = remote;
  buddy_contact.tcp_port = response->tcp_port;
  KadBuddyInfo info{
      .contact = buddy_contact,
      .buddy_id = response->buddy_id,
      .user_hash = response->user_hash,
      .connect_options = response->has_connect_options ? response->connect_options : std::uint8_t{0},
  };
  buddy_ = info;
  buddy_state_ = KadBuddyState::active;
  co_return info;
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::send_callback(const Contact& buddy_contact, KadID buddy_id, KadID file_id) {
  auto sent = co_await send_kad_packet(buddy_contact,
                                      encode_kademlia_callback_req(buddy_id, file_id, self_.tcp_port));
  if (!sent) {
    co_return tl::unexpected(sent.error());
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<void, std::error_code>>
KadNetwork::serve_once(std::chrono::milliseconds timeout) {
  auto received = co_await recv_kad_packet(timeout);
  if (!received) {
    co_return tl::unexpected(received.error());
  }

  const auto& packet = received->packet;
  const auto& sender = received->sender;
  if (packet.protocol != kad_protocol) {
    co_return protocol_error();
  }

  switch (packet.opcode) {
    case opcode::kad2_bootstrap_req: {
      auto request = decode_kad2_bootstrap_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      auto contacts = routing_.all_contacts();
      if (contacts.size() > 20) {
        contacts.resize(20);
      }
      auto sent = co_await send_kad_packet(sender, encode_kad2_bootstrap_res(self_, contacts),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_bootstrap_res: {
      auto response = decode_kad2_bootstrap_res(packet, endpoint_ip(sender), sender.port());
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      auto sender_contact = response->sender;
      remember_udp_key(sender_contact, received->sender_verify_key);
      routing_.add_or_update(sender_contact, true);
      for (const auto& contact : response->contacts) {
        routing_.add_or_update(contact, false);
      }
      break;
    }
    case opcode::kad2_hello_req: {
      auto hello = decode_kad2_hello(packet, endpoint_ip(sender), sender.port());
      if (!hello) {
        co_return tl::unexpected(hello.error());
      }
      auto contact = hello->contact;
      remember_udp_key(contact, received->sender_verify_key);
      // K3: UDP 被墙的联系人一律不进路由表(对照 aMule AddContact2 的 bUDPFirewalled 分支) ——
      // 它收不到任何人的查询, 留在表里只是个占位的死格子, 还会被我们当结果外发给第三方。
      if (!hello->options.udp_firewalled) {
        routing_.add_or_update(contact, true);
      }

      auto response_endpoint = udp::endpoint(sender.address(), contact.udp_port);
      // K3: 对方这一封没带我们的 receiverVerifyKey ⇒ 它的 IP 还没被我们验证过, 按 eMule 的三次
      // 握手在应答里置 requestsACK, 等它回 KADEMLIA2_HELLO_RES_ACK 再标成已验证。
      auto sent = co_await send_kad_packet(response_endpoint,
                                           encode_kad2_hello_res(self_,
                                                                 hello_options(!received->valid_receiver_key)),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_hello_res: {
      auto hello = decode_kad2_hello(packet, endpoint_ip(sender), sender.port());
      if (!hello) {
        co_return tl::unexpected(hello.error());
      }
      co_await ack_hello_if_requested(*hello, sender, received->sender_verify_key);
      auto contact = hello->contact;
      remember_udp_key(contact, received->sender_verify_key);
      if (!hello->options.udp_firewalled) {
        routing_.add_or_update(contact, true);
      }
      break;
    }
    // K3: 0x22 以前有 opcode 定义却没有 handler, 真收到会掉进 default 判成 protocol_error。
    // 它是三次握手的收尾: 对方按我们 HELLO_RES 里的 requestsACK 回过来, 证明它确实在那个 IP 上。
    // 对照 aMule ProcessHelloResponseAck: validReceiverKey 为假就直接丢, 否则 VerifiedContact。
    case opcode::kad2_hello_res_ack: {
      auto remote_id = decode_kad2_hello_res_ack(packet);
      if (!remote_id) {
        co_return tl::unexpected(remote_id.error());
      }
      if (!received->valid_receiver_key) {
        co_return tl::expected<void, std::error_code>{};
      }
      routing_.verify_contact(*remote_id, endpoint_ip(sender));
      break;
    }
    case opcode::kad2_req: {
      auto request = decode_kad2_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      if (request->receiver_id != self_.id) {
        co_return tl::expected<void, std::error_code>{};
      }

      auto count = std::min<std::size_t>(request->count, KBucket::capacity);
      auto contacts = routing_.closest_to(request->target, count);
      auto sent = co_await send_kad_packet(sender, encode_kad2_res(request->target, contacts),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_res: {
      auto response = decode_kad2_res(packet);
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      // 别人给的联系人列表只是"听说": 没经过任何往返验证, 不能当成可外发的结果。
      for (const auto& contact : response->contacts) {
        routing_.add_or_update(contact, false);
      }
      break;
    }
    case opcode::kad2_search_key_req: {
      auto request = decode_kad2_search_key_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      // request->restrictive(0x8000)时对方还带了一棵表达式树, 我们跳过它照常应答, 见
      // decode_kad2_search_key_req 的注释。start_position 必须透传, 否则对端翻页时每页都是同
      // 一批前 N 条。
      auto entries = indexed_.search_keyword(request->target, k_index_response_limit,
                                             request->start_position);
      auto sent = co_await send_search_results(sender, received->sender_verify_key, request->target,
                                               entries);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_search_source_req: {
      auto request = decode_kad2_search_source_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      auto entries = indexed_.search_sources(request->target, request->file_size, k_index_response_limit,
                                             request->start_position);
      auto sent = co_await send_search_results(sender, received->sender_verify_key, request->target,
                                               entries);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_search_notes_req: {
      auto request = decode_kad2_search_notes_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      // notes 请求线格式里没有 start_position 字段(见 decode_kad2_search_notes_req), 只能从头给。
      auto entries = indexed_.search_notes(request->target, request->file_size, k_index_response_limit);
      auto sent = co_await send_search_results(sender, received->sender_verify_key, request->target,
                                               entries);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_search_res: {
      auto response = decode_kad2_search_res(packet);
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      break;
    }
    case opcode::kad2_publish_key_req: {
      auto request = decode_kad2_publish_key_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      // 距离检查: 我方 KadID 离 target 太远就不是这个 key 的合理存储节点, 直接不收也不应答。
      // 对照 aMule KademliaUDPListener.cpp:1113-1132: distance.Get32BitChunk(0) > SEARCHTOLERANCE
      // 时 return, 连 PUBLISH_RES 都不发。没有这道门, 任意远端都能把任意内容堆到我们这里。
      if (!is_within_search_tolerance(self_.id, request->key_id)) {
        co_return tl::expected<void, std::error_code>{};
      }
      std::uint8_t load = 0;
      for (auto& entry : request->entries) {
        const auto stored = indexed_.add_keyword(request->key_id, std::move(entry));
        load = std::max(load, stored.load);
      }
      // load 必须是真实占用率: 恒回 0 等于对全网广播"我这里完全空闲", 把发布流量吸引过来。
      auto sent = co_await send_kad_packet(sender, encode_kad2_publish_res(request->key_id, load),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_publish_source_req: {
      auto request = decode_kad2_publish_source_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      if (!is_within_search_tolerance(self_.id, request->file_id)) {
        co_return tl::expected<void, std::error_code>{};
      }
      auto source = std::move(request->source);
      // 缺 TAG_SOURCETYPE(或值越界)的条目整条丢弃: 没有类型就无从判断它是可拨号源还是
      // buddy/回调源, 存下来只会变成下载侧的垃圾。对照 aMule Process2PublishSourceRequest:
      // 解析完标签后没拿到 sourceType 就 delete entry 并 return(不应答)。
      if (!source_type_checked(source)) {
        co_return tl::expected<void, std::error_code>{};
      }
      // 【源注入反射器】无条件用数据报的真实来源覆盖发布者自报的 TAG_SOURCEIP。采信自报 IP 时,
      // 攻击者只要向我们批量 publish 指向受害者的条目, 此后每个向我们查该 hash 的下载者都会拿到
      // 一整批指向受害者的"源"并去拨号 —— 我方节点被当成 DDoS 反射器, 同时给全网注入垃圾源。
      // Kad 里只能发布自己作为源, 所以"发布者"与"源"必然是同一台, 覆盖不会误伤诚实节点。
      replace_int_tag(source, tag::source_ip, endpoint_ip(sender).host());
      // 两个端口都**保留自报值**, 只做合法性校验:
      //  - TAG_SOURCEPORT(TCP): UDP 数据报证明不了对方的 TCP 端口, eMule 同样只能采信。
      //  - TAG_SOURCEUPORT: 看着像可以用数据报源端口顶替, 但那只在"Kad 与客户端 UDP 复用同一个
      //    socket"的实现里成立(eMule/aMule 按协议字节 0xE4/0xE5 与 0xC5 多路复用同一个 UDP 端口)。
      //    本引擎的 cfg.kad_udp_port 与分享侧的 UDP 端口是两个独立 socket, 别的客户端也可以这么做 ——
      //    用 Kad 数据报的源端口去顶替对方的 **eD2k reask 端口**, 会让下载者把 REASKFILEPING 发到
      //    一个不监听该协议的口上, 排队保活静默失效。
      //    这不构成反射面: IP 已被强制为发送者本人, 端口再怎么伪造也只能指向它自己。
      //    越界/缺失的值由取值侧的 kad::source_udp_port() 归一为 0(= 没有 UDP 口), 无需在此改写。
      const auto stored = indexed_.add_source(request->file_id, std::move(source));
      auto sent = co_await send_kad_packet(sender, encode_kad2_publish_res(request->file_id, stored.load),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_publish_notes_req: {
      auto request = decode_kad2_publish_notes_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      if (!is_within_search_tolerance(self_.id, request->file_id)) {
        co_return tl::expected<void, std::error_code>{};
      }
      const auto stored = indexed_.add_note(request->file_id, std::move(request->note));
      auto sent = co_await send_kad_packet(sender, encode_kad2_publish_res(request->file_id, stored.load),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    case opcode::kad2_publish_res: {
      auto response = decode_kad2_publish_res(packet);
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      break;
    }
    case opcode::kad2_publish_res_ack:
      break;
    // KADEMLIA_FIREWALLED(2)_REQ: 请求方要的不是"告诉我 IP", 而是"请回连我的 TCP 端口"——
    // KADEMLIA_FIREWALLED_RES 在 eMule 语义里等于"我已经连上你了", 请求方据此把这一轮检查记为
    // 已完成; 只回 IP 而不回连, 对方永远等不到那个 TCP 连接, 白白消耗一个检查名额(eMule 一轮
    // 只问有限几个节点), 反而更可能把自己误判成 LowID。
    // 对照 aMule KademliaUDPListener.cpp:1365-1409 ProcessFirewalledRequest:
    // `if (!theApp->clientlist->RequestTCP(&contact, 0)) return;` —— 连不上就**什么都不回**。
    // 我方现状: KadNetwork 这一层只有 UDP socket, 拿不到 TCP 拨号能力, 因此按"能力真值"原则
    // 一律不应答(与 aMule 连不上时的行为一致), 请求方会立刻改问下一个节点。
    // 【恢复条件】KadNetwork 拿到向 sender_ip:request->tcp_port 发起 TCP 连接的入口之后:
    // 先 connect, 成功再回 encode_kademlia_firewalled_res(endpoint_ip(sender)), 失败仍不回。
    case opcode::kademlia_firewalled_req: {
      auto request = decode_kademlia_firewalled_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      break;
    }
    case opcode::kademlia_firewalled2_req: {
      auto request = decode_kademlia_firewalled2_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      break;
    }
    case opcode::kademlia_firewalled_res: {
      auto response = decode_kademlia_firewalled_res(packet);
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      observed_external_ip_ = response->ip;
      break;
    }
    case opcode::kademlia_firewalled_ack_res: {
      auto ack = decode_kademlia_firewalled_ack_res(packet);
      if (!ack) {
        co_return tl::unexpected(ack.error());
      }
      break;
    }
    // W4-1: 0x60 以前只有常量没有 handler, 真收到会掉进 default 判成 protocol_error —— 我方纯
    // 消费该协议(自己要探外网端口)却不提供服务, 对端还会把我们记成不响应的节点。
    // eMule/aMule 的 PING 不是保活: 应答方把**收到 PING 的那个数据报的源端口**原样写进 PONG,
    // 请求方据此得到自己经 NAT 映射后的外网 UDP 端口(对照 aMule Process2Ping)。
    case opcode::kad2_ping: {
      auto request = decode_kad2_ping(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      auto sent = co_await send_kad_packet(sender, encode_kad2_pong(sender.port()),
                                           received->sender_verify_key);
      if (!sent) {
        co_return tl::unexpected(sent.error());
      }
      break;
    }
    // 反方向: 别人告诉我们它看到的我方源端口。这里收到的是**没有 probe_external_udp_port 在等**
    // 的那一封, 所以门槛必须更高 —— 只认带对了我方 receiverVerifyKey 的包。那把 key 是
    // f(我方私钥, 对方 IP), 只有被我们主动发过包的节点才知道; 否则任何人都能凭一封伪造的 PONG
    // 把我方外网端口改成任意值, 而这个值随后要参与 KADEMLIA2_FIREWALL_UDP 的可达性判定。
    case opcode::kad2_pong: {
      auto port = decode_kad2_pong(packet);
      if (!port) {
        co_return tl::unexpected(port.error());
      }
      if (received->valid_receiver_key && *port != 0) {
        external_udp_port_ = *port;
      }
      break;
    }
    case opcode::kad2_firewall_udp: {
      auto result = decode_kad2_firewall_udp(packet);
      if (!result) {
        co_return tl::unexpected(result.error());
      }

      // W4-1: extern 与 intern 任一端口相符都算数。self_.udp_port 是**本地绑定端口**, 而检查方
      // 报回来的是它观察到的源端口 —— 一旦中间有 NAT/端口映射, 两者必然不等, 只比 intern 就把
      // 自己恒判成 firewalled; 而 firewalled 会经 hello_options() 如实上报, 于是没人再把我们放进
      // 路由表, 等于自己把自己从 Kad 里摘掉。extern 由 KADEMLIA2_PONG 学到(见 probe_external_udp_port)。
      // 对照 aMule Process2FirewallUDP: incomingPort 必须等于 externKadPort 或 internKadPort 之一
      // 且不为 0, 这次检查才作数。
      const bool port_matches =
          result->incoming_port != 0 &&
          (result->incoming_port == self_.udp_port ||
           (external_udp_port_ && result->incoming_port == *external_udp_port_));
      const bool reachable = port_matches && result->error_code == 0;
      last_udp_firewall_result_ = KadFirewallUdpResult{
          .error_code = result->error_code,
          .incoming_port = result->incoming_port,
          .sender_ip = endpoint_ip(sender),
          .reachable = reachable,
          // 只有"端口对得上、但对端回了非 0 错误码"才是真的远端错误; 端口对不上是这次检查作废,
          // 与对端报错是两回事。
          .remote_error = port_matches && result->error_code != 0,
      };
      udp_firewall_state_ = reachable ? KadFirewallState::open : KadFirewallState::firewalled;
      break;
    }
    case opcode::kademlia_find_buddy_req: {
      auto request = decode_kademlia_find_buddy_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      // 【一律不应答】答复 FIND_BUDDY_RES 是一句承诺: "我给你当 buddy, 别人找你就走我这转"。
      // 对方随后会把我们写进它发布的 Kad 源条目(TAG_SERVERIP/TAG_SERVERPORT/TAG_BUDDYHASH),
      // 此后所有想连它的下载者都把 KADEMLIA_CALLBACK_REQ 发给我们 —— 而我们的 callback 分支
      // 只记 last_callback_、从不向那个防火墙节点转发(见下面 kademlia_callback_req)。结果是
      // **我们主动废掉一个真实源**: 那个 LowID 节点对全网不可达, 且 eMule 侧 20 分钟内不会另找
      // buddy。旧实现更糟 —— 连我方自己是否在 NAT 后、UDP 状态是不是 unknown 都不看就答应。
      // 对照 aMule KademliaUDPListener.cpp:1448-1459(ProcessFindBuddyRequest 先检查自身是不是
      // 开放节点/已有 buddy)与 1512-1540(ProcessCallbackRequest 真的把请求转发给 buddy 客户端)。
      // 这是"能力真值"原则: 不能履行就不要承诺。
      // 【恢复条件】等 CALLBACK_REQ 能真正转发给 buddy(需要一条到该防火墙客户端的 TCP 通道)
      // 之后, 再恢复"记录 buddy_ + 回 encode_kademlia_find_buddy_res"这两步, 并补上 aMule 的
      // 前置判定: 自身 UDP/TCP 未被防火墙、当前没有别的 buddy。
      break;
    }
    case opcode::kademlia_find_buddy_res: {
      auto response = decode_kademlia_find_buddy_res(packet);
      if (!response) {
        co_return tl::unexpected(response.error());
      }
      break;
    }
    case opcode::kademlia_callback_req: {
      auto request = decode_kademlia_callback_req(packet);
      if (!request) {
        co_return tl::unexpected(request.error());
      }
      last_callback_ = KadCallbackEvent{
          .buddy_id = request->buddy_id,
          .file_id = request->file_id,
          .requester_ip = endpoint_ip(sender),
          .requester_tcp_port = request->tcp_port,
      };
      break;
    }
    default:
      co_return protocol_error();
  }

  co_return tl::expected<void, std::error_code>{};
}

} // namespace ed2k::kad
