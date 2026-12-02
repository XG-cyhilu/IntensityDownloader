#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include <tl/expected.hpp>

#include "ed2k/codec/tag.hpp"
#include "ed2k/kad/routing_table.hpp"
#include "ed2k/net/packet.hpp"

namespace ed2k::kad {

inline constexpr std::uint8_t kad_protocol = 0xE4;
inline constexpr std::uint8_t kad_packed_protocol = 0xE5;
inline constexpr std::uint8_t kad2_version = 0x08;

namespace tag {
inline constexpr std::uint8_t filename = 0x01;
inline constexpr std::uint8_t file_size = 0x02;
inline constexpr std::uint8_t file_type = 0x03;
inline constexpr std::uint8_t description = 0x0B;
inline constexpr std::uint8_t sources = 0x15;
inline constexpr std::uint8_t file_rating = 0xF7;
inline constexpr std::uint8_t source_udp_port = 0xFC;
inline constexpr std::uint8_t source_port = 0xFD;
inline constexpr std::uint8_t source_ip = 0xFE;
inline constexpr std::uint8_t source_type = 0xFF;
} // namespace tag

namespace opcode {
inline constexpr std::uint8_t kad2_bootstrap_req = 0x01;
inline constexpr std::uint8_t kad2_bootstrap_res = 0x09;
inline constexpr std::uint8_t kad2_hello_req = 0x11;
inline constexpr std::uint8_t kad2_hello_res = 0x19;
inline constexpr std::uint8_t kad2_req = 0x21;
inline constexpr std::uint8_t kad2_hello_res_ack = 0x22;
inline constexpr std::uint8_t kad2_res = 0x29;
inline constexpr std::uint8_t kad2_search_key_req = 0x33;
inline constexpr std::uint8_t kad2_search_source_req = 0x34;
inline constexpr std::uint8_t kad2_search_notes_req = 0x35;
inline constexpr std::uint8_t kad2_search_res = 0x3B;
inline constexpr std::uint8_t kad2_publish_key_req = 0x43;
inline constexpr std::uint8_t kad2_publish_source_req = 0x44;
inline constexpr std::uint8_t kad2_publish_notes_req = 0x45;
inline constexpr std::uint8_t kad2_publish_res = 0x4B;
inline constexpr std::uint8_t kad2_publish_res_ack = 0x4C;
inline constexpr std::uint8_t kademlia_firewalled_req = 0x50;
inline constexpr std::uint8_t kademlia_find_buddy_req = 0x51;
inline constexpr std::uint8_t kademlia_callback_req = 0x52;
inline constexpr std::uint8_t kademlia_firewalled2_req = 0x53;
inline constexpr std::uint8_t kademlia_firewalled_res = 0x58;
inline constexpr std::uint8_t kademlia_firewalled_ack_res = 0x59;
inline constexpr std::uint8_t kademlia_find_buddy_res = 0x5A;
inline constexpr std::uint8_t kad2_ping = 0x60;
inline constexpr std::uint8_t kad2_pong = 0x61;
inline constexpr std::uint8_t kad2_firewall_udp = 0x62;
} // namespace opcode

// W4-2: OP_DIRECTCALLBACKREQ 走的**不是** Kad 协议(0xE4/0xE5)而是 eMule 的客户端 UDP 协议
// (0xC5) —— 它请求的是一次 eD2k 客户端回连, 收包方按客户端 UDP 分派表处理, 与 Kad 无关。
// 用 kad_protocol 发出去的同一个字节 0x95 在对端只会被当成未知 Kad opcode 丢掉。
namespace emule_udp {
inline constexpr std::uint8_t protocol = net::proto::eMule;
inline constexpr std::uint8_t direct_callback_req = 0x95;
} // namespace emule_udp

// K3: TAG_KADMISCOPTIONS(0xF2)的三位。旧实现解出来就扔, 于是我方既看不见对端的防火墙状态,
// 也永远不会应答它要的三次握手。对照 aMule CKademliaUDPListener::AddContact2:
// bit0 = 对端 UDP 被墙, bit1 = 对端 TCP 被墙, bit2 = 对端要求回 KADEMLIA2_HELLO_RES_ACK。
struct KadHelloOptions {
  bool udp_firewalled = false;
  bool tcp_firewalled = false;
  bool request_ack = false;
};

struct KadHello {
  Contact contact;
  KadHelloOptions options;
};

struct Kad2Request {
  std::uint8_t count = 0;
  KadID target;
  KadID receiver_id;
};

struct Kad2Response {
  KadID target;
  std::vector<Contact> contacts;
};

struct KadBootstrapResponse {
  Contact sender;
  std::vector<Contact> contacts;
};

struct KadSearchRequest {
  KadID target;
  std::uint16_t start_position = 0;
  std::uint64_t file_size = 0;
  // KADEMLIA2_SEARCH_KEY_REQ 的 start_position 高位 0x8000 = "受限搜索": 包尾还跟着一棵搜索
  // 表达式树(多词关键字/大小/类型条件)。主流 eMule/aMule 一旦不是单词搜索就会置这一位。
  // 见 decode_kad2_search_key_req 里对表达式树的处理约定。
  bool restrictive = false;
};

struct KadSearchEntry {
  KadID answer_id;
  std::vector<codec::Tag> tags;
};

struct KadSearchResponse {
  KadID sender_id;
  KadID target;
  std::vector<KadSearchEntry> entries;
};

struct KadPublishKeyRequest {
  KadID key_id;
  std::vector<KadSearchEntry> entries;
};

struct KadPublishSourceRequest {
  KadID file_id;
  KadSearchEntry source;
};

struct KadPublishNotesRequest {
  KadID file_id;
  KadSearchEntry note;
};

struct KadPublishResponse {
  KadID target;
  std::uint8_t load = 0;
  bool requests_ack = false;
};

struct KadFirewalledRequest {
  std::uint16_t tcp_port = 0;
  KadID user_hash;
  std::uint8_t connect_options = 0;
  bool has_user_hash = false;
};

struct KadFirewalledResponse {
  IPv4 ip;
};

struct KadFirewallUdp {
  std::uint8_t error_code = 0;
  std::uint16_t incoming_port = 0;
};

struct KadBuddyMessage {
  KadID buddy_id;
  KadID user_hash;
  std::uint16_t tcp_port = 0;
  std::uint8_t connect_options = 0;
  bool has_connect_options = false;
};

struct KadCallbackRequest {
  KadID buddy_id;
  KadID file_id;
  std::uint16_t tcp_port = 0;
};

// W4-2: OP_DIRECTCALLBACKREQ 的载荷。user_hash 是 **eD2k 客户端 hash 的原始 16 字节**(与
// KadNetworkOptions::user_hash 同一份), 不是 Kad 的 uint128 线序 —— 对端回连后要拿它和 HELLO
// 里的 user hash 逐字节比对来认出是哪次请求, 任何字节重排都会让这次回连对不上号。
struct DirectCallbackRequest {
  std::uint16_t tcp_port = 0;
  KadID user_hash;
  std::uint8_t connect_options = 0;
};

net::Packet encode_kad2_hello_req(const Contact& self, KadHelloOptions options = {});
net::Packet encode_kad2_hello_res(const Contact& self, KadHelloOptions options = {});
tl::expected<KadHello, std::error_code> decode_kad2_hello(const net::Packet& packet,
                                                           IPv4 sender_ip,
                                                           std::uint16_t sender_udp_port);

// 三次握手的第三程: 对端在 HELLO 里置了 requestsACK 位时必须回这一封, 它据此把我们标成
// IP-verified —— 没有这一步我们永远不会被对方交给第三方(K3/K4 合起来的后果)。
// payload = 我方 KadID + 一个字节的 tag count(0), 与 aMule ProcessHelloResponse 发的完全一致。
net::Packet encode_kad2_hello_res_ack(const KadID& self_id);
tl::expected<KadID, std::error_code> decode_kad2_hello_res_ack(const net::Packet& packet);

net::Packet encode_kad2_bootstrap_req();
tl::expected<void, std::error_code> decode_kad2_bootstrap_req(const net::Packet& packet);
net::Packet encode_kad2_bootstrap_res(const Contact& self, std::span<const Contact> contacts);
tl::expected<KadBootstrapResponse, std::error_code> decode_kad2_bootstrap_res(
    const net::Packet& packet, IPv4 sender_ip, std::uint16_t sender_udp_port);

net::Packet encode_kad2_req(const KadID& target, const KadID& receiver_id, std::uint8_t count);
tl::expected<Kad2Request, std::error_code> decode_kad2_req(const net::Packet& packet);

net::Packet encode_kad2_res(const KadID& target, std::span<const Contact> contacts);
tl::expected<Kad2Response, std::error_code> decode_kad2_res(const net::Packet& packet);

net::Packet encode_kad2_search_key_req(const KadID& target, std::uint16_t start_position);
tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_key_req(const net::Packet& packet);

net::Packet encode_kad2_search_source_req(const KadID& target, std::uint16_t start_position,
                                           std::uint64_t file_size);
tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_source_req(const net::Packet& packet);

net::Packet encode_kad2_search_notes_req(const KadID& target, std::uint64_t file_size);
tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_notes_req(const net::Packet& packet);

net::Packet encode_kad2_search_res(const KadID& sender_id, const KadID& target,
                                    std::span<const KadSearchEntry> entries);
tl::expected<KadSearchResponse, std::error_code> decode_kad2_search_res(const net::Packet& packet);

net::Packet encode_kad2_publish_key_req(const KadID& key_id, std::span<const KadSearchEntry> entries);
tl::expected<KadPublishKeyRequest, std::error_code> decode_kad2_publish_key_req(const net::Packet& packet);

net::Packet encode_kad2_publish_source_req(const KadID& file_id, const KadSearchEntry& source);
tl::expected<KadPublishSourceRequest, std::error_code> decode_kad2_publish_source_req(const net::Packet& packet);

net::Packet encode_kad2_publish_notes_req(const KadID& file_id, const KadSearchEntry& note);
tl::expected<KadPublishNotesRequest, std::error_code> decode_kad2_publish_notes_req(const net::Packet& packet);

net::Packet encode_kad2_publish_res(const KadID& target, std::uint8_t load);
tl::expected<KadPublishResponse, std::error_code> decode_kad2_publish_res(const net::Packet& packet);

net::Packet encode_kademlia_firewalled_req(std::uint16_t tcp_port);
tl::expected<KadFirewalledRequest, std::error_code> decode_kademlia_firewalled_req(const net::Packet& packet);

net::Packet encode_kademlia_firewalled2_req(std::uint16_t tcp_port, const KadID& user_hash,
                                             std::uint8_t connect_options);
tl::expected<KadFirewalledRequest, std::error_code> decode_kademlia_firewalled2_req(const net::Packet& packet);

net::Packet encode_kademlia_firewalled_res(IPv4 ip);
tl::expected<KadFirewalledResponse, std::error_code> decode_kademlia_firewalled_res(const net::Packet& packet);

net::Packet encode_kademlia_firewalled_ack_res();
tl::expected<void, std::error_code> decode_kademlia_firewalled_ack_res(const net::Packet& packet);

net::Packet encode_kad2_firewall_udp(std::uint8_t error_code, std::uint16_t incoming_port);
tl::expected<KadFirewallUdp, std::error_code> decode_kad2_firewall_udp(const net::Packet& packet);

// W4-1: KADEMLIA2_PING(0x60)/PONG(0x61)。在 eMule/aMule 里 PING 不是保活, 而是"帮我看一下我的
// 外网 UDP 端口": 应答方把**收到 PING 的那个数据报的源端口**原样写进 PONG 的 2 字节载荷, 请求方
// 据此得到 NAT 映射之后的端口(Process2Ping / Process2Pong)。PING 自身不带载荷。
net::Packet encode_kad2_ping();
tl::expected<void, std::error_code> decode_kad2_ping(const net::Packet& packet);
net::Packet encode_kad2_pong(std::uint16_t observed_udp_port);
tl::expected<std::uint16_t, std::error_code> decode_kad2_pong(const net::Packet& packet);

// W4-2: 向一个防火墙后的源直接索要 TCP 回连。协议字节是 0xC5(见 emule_udp 命名空间的注释)。
net::Packet encode_direct_callback_req(std::uint16_t tcp_port, const KadID& user_hash,
                                        std::uint8_t connect_options);
tl::expected<DirectCallbackRequest, std::error_code> decode_direct_callback_req(const net::Packet& packet);

net::Packet encode_kademlia_find_buddy_req(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port);
net::Packet encode_kademlia_find_buddy_res(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port);
net::Packet encode_kademlia_find_buddy_res(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port, std::uint8_t connect_options);
tl::expected<KadBuddyMessage, std::error_code> decode_kademlia_find_buddy_req(const net::Packet& packet);
tl::expected<KadBuddyMessage, std::error_code> decode_kademlia_find_buddy_res(const net::Packet& packet);

net::Packet encode_kademlia_callback_req(const KadID& buddy_id, const KadID& file_id,
                                          std::uint16_t tcp_port);
tl::expected<KadCallbackRequest, std::error_code> decode_kademlia_callback_req(const net::Packet& packet);

std::string file_name(const KadSearchEntry& entry);
std::uint64_t file_size(const KadSearchEntry& entry) noexcept;
std::uint8_t source_type(const KadSearchEntry& entry) noexcept;
// F3: 与 source_type() 的区别在于能区分"该条目确实声明了 type 0"和"根本没有 type 标签 / 标签
// 值越界"——source_type() 对这三种情况一律返回 0。type 0 是 eMule 定义的合法普通源类型(见
// download.hpp KadSourceKind), 一旦开始接受它, 就必须能把它和"缺标签/垃圾标签"区分开, 否则
// 任何畸形条目都会被当成可拨号的普通源。缺标签/越界时返回 nullopt。
std::optional<std::uint8_t> source_type_checked(const KadSearchEntry& entry) noexcept;
std::optional<IPv4> source_ip(const KadSearchEntry& entry) noexcept;
std::uint16_t source_tcp_port(const KadSearchEntry& entry) noexcept;
std::uint16_t source_udp_port(const KadSearchEntry& entry) noexcept;

} // namespace ed2k::kad
