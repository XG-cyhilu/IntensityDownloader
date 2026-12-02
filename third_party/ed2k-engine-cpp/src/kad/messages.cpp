#include "ed2k/kad/messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <string>
#include <utility>
#include <variant>

#include "ed2k/codec/byte_io.hpp"
#include "ed2k/codec/tag.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::kad {
namespace {
constexpr std::size_t k_contact_wire_size = 25;
constexpr std::uint8_t k_tag_kad_misc_options = 0xF2;
constexpr std::uint8_t k_tag_source_udp_port = 0xFC;

std::uint32_t ipv4_to_wire(IPv4 ip) noexcept {
  const auto host = ip.host();
  return ((host & 0x000000ffu) << 24) |
         ((host & 0x0000ff00u) << 8) |
         ((host & 0x00ff0000u) >> 8) |
         ((host & 0xff000000u) >> 24);
}

bool has_name_id(const codec::Tag& tag, std::uint8_t name_id) noexcept {
  if (tag.name_id == name_id) {
    return true;
  }
  if (tag.name_str.size() != 1) {
    return false;
  }
  return static_cast<std::uint8_t>(static_cast<unsigned char>(tag.name_str[0])) == name_id;
}

std::uint64_t integer_value(const codec::Tag& tag) noexcept {
  if (const auto* value = std::get_if<std::uint64_t>(&tag.value)) {
    return *value;
  }
  return 0;
}

std::string string_value(const codec::Tag& tag) {
  if (const auto* value = std::get_if<std::string>(&tag.value)) {
    return *value;
  }
  return {};
}

const codec::Tag* find_tag(const KadSearchEntry& entry, std::uint8_t name_id) noexcept {
  for (const auto& tag_value : entry.tags) {
    if (has_name_id(tag_value, name_id)) {
      return &tag_value;
    }
  }
  return nullptr;
}

tl::expected<void, std::error_code> require_packet(const net::Packet& packet, std::uint8_t opcode) {
  if (packet.protocol != kad_protocol || packet.opcode != opcode) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return {};
}

tl::expected<void, std::error_code> require_exact_payload(const net::Packet& packet,
                                                          std::uint8_t opcode,
                                                          std::size_t size) {
  auto ok = require_packet(packet, opcode);
  if (!ok) {
    return tl::unexpected(ok.error());
  }
  if (packet.payload.size() != size) {
    return tl::unexpected(make_error_code(packet.payload.size() < size ? errc::buffer_underflow
                                                                       : errc::server_protocol_error));
  }
  return {};
}

tl::expected<void, std::error_code> require_min_payload(const net::Packet& packet,
                                                        std::uint8_t opcode,
                                                        std::size_t size) {
  auto ok = require_packet(packet, opcode);
  if (!ok) {
    return tl::unexpected(ok.error());
  }
  if (packet.payload.size() < size) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return {};
}

tl::expected<void, std::error_code> require_hello_packet(const net::Packet& packet) {
  if (packet.protocol != kad_protocol ||
      (packet.opcode != opcode::kad2_hello_req && packet.opcode != opcode::kad2_hello_res)) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return {};
}

tl::expected<KadID, std::error_code> read_kad_id(codec::ByteReader& reader) {
  auto id_blob = reader.blob(KadID::size);
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  std::array<std::byte, KadID::size> id_bytes{};
  std::copy(id_blob.begin(), id_blob.end(), id_bytes.begin());
  return kad_id_from_uint128_wire(id_bytes);
}

void write_kad_id(codec::ByteWriter& writer, const KadID& id) {
  const auto wire_id = kad_id_to_uint128_wire(id);
  writer.blob(wire_id);
}

void write_contact(codec::ByteWriter& writer, const Contact& contact) {
  write_kad_id(writer, contact.id);
  writer.u32(contact.ip.host());
  writer.u16(contact.udp_port);
  writer.u16(contact.tcp_port);
  writer.u8(contact.version);
}

void write_tag_list(codec::ByteWriter& writer, std::span<const codec::Tag> tags) {
  const auto count = std::min<std::size_t>(tags.size(), std::numeric_limits<std::uint8_t>::max());
  writer.u8(static_cast<std::uint8_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    codec::write_tag(writer, tags[i]);
  }
}

tl::expected<std::vector<codec::Tag>, std::error_code> read_tag_list(codec::ByteReader& reader) {
  const auto count = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return codec::read_taglist(reader, count);
}

void write_search_entry(codec::ByteWriter& writer, const KadSearchEntry& entry) {
  write_kad_id(writer, entry.answer_id);
  write_tag_list(writer, entry.tags);
}

tl::expected<KadSearchEntry, std::error_code> read_search_entry(codec::ByteReader& reader) {
  auto answer = read_kad_id(reader);
  if (!answer) {
    return tl::unexpected(answer.error());
  }
  auto tags = read_tag_list(reader);
  if (!tags) {
    return tl::unexpected(tags.error());
  }

  KadSearchEntry entry;
  entry.answer_id = *answer;
  entry.tags = std::move(*tags);
  return entry;
}

tl::expected<Contact, std::error_code> read_contact(codec::ByteReader& reader) {
  auto id = read_kad_id(reader);
  if (!id) {
    return tl::unexpected(id.error());
  }

  Contact contact;
  contact.id = *id;
  contact.ip = IPv4::from_host(reader.u32());
  contact.udp_port = reader.u16();
  contact.tcp_port = reader.u16();
  contact.version = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return contact;
}

net::Packet make_packet(std::uint8_t opcode, std::vector<std::byte> payload) {
  net::Packet packet;
  packet.protocol = kad_protocol;
  packet.opcode = opcode;
  packet.payload = std::move(payload);
  return packet;
}

std::uint8_t kad_misc_options_value(const KadHelloOptions& options) noexcept {
  return static_cast<std::uint8_t>((options.udp_firewalled ? 0x01u : 0u) |
                                   (options.tcp_firewalled ? 0x02u : 0u) |
                                   (options.request_ack ? 0x04u : 0u));
}

net::Packet encode_hello(std::uint8_t opcode, const Contact& self, const KadHelloOptions& options) {
  codec::ByteWriter writer;
  write_kad_id(writer, self.id);
  writer.u16(self.tcp_port);
  writer.u8(self.version);
  // K3: 旧实现写死 tag count = 0, 我方发出的 HELLO 从不带 TAG_KADMISCOPTIONS —— 对端因此永远
  // 收不到我们的防火墙状态, 也永远不会被我们要求做 IP 验证握手。对照 aMule
  // CKademliaUDPListener::SendMyDetails: KADEMLIA2_HELLO_REQ/RES 一律带这个标签。
  writer.u8(1);
  codec::Tag misc;
  misc.name_id = k_tag_kad_misc_options;
  misc.value = static_cast<std::uint64_t>(kad_misc_options_value(options));
  codec::write_tag(writer, misc);
  return make_packet(opcode, writer.take());
}
} // namespace

net::Packet encode_kad2_hello_req(const Contact& self, KadHelloOptions options) {
  return encode_hello(opcode::kad2_hello_req, self, options);
}

net::Packet encode_kad2_hello_res(const Contact& self, KadHelloOptions options) {
  return encode_hello(opcode::kad2_hello_res, self, options);
}

tl::expected<KadHello, std::error_code> decode_kad2_hello(const net::Packet& packet,
                                                           IPv4 sender_ip,
                                                           std::uint16_t sender_udp_port) {
  auto ok = require_hello_packet(packet);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto id = read_kad_id(reader);
  if (!id) {
    return tl::unexpected(id.error());
  }

  KadHello hello;
  Contact& contact = hello.contact;
  contact.id = *id;
  contact.ip = sender_ip;
  contact.udp_port = sender_udp_port;
  contact.tcp_port = reader.u16();
  contact.version = reader.u8();
  const auto tag_count = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (contact.version < 2) {
    return tl::unexpected(make_error_code(errc::unsupported_version));
  }

  for (std::uint8_t i = 0; i < tag_count; ++i) {
    auto tag = codec::read_tag(reader);
    if (!tag) {
      return tl::unexpected(tag.error());
    }
    if (has_name_id(*tag, k_tag_source_udp_port)) {
      const auto port = integer_value(*tag);
      if (port > 0 && port <= std::numeric_limits<std::uint16_t>::max()) {
        contact.udp_port = static_cast<std::uint16_t>(port);
      }
    } else if (has_name_id(*tag, k_tag_kad_misc_options)) {
      // K3: 这三位以前解出来就丢。对照 aMule AddContact2: UDP 被墙的联系人一律不进路由表
      // (它收不到任何人的查询, 留在表里只是个空位), requestsACK 为真时必须回 HELLO_RES_ACK。
      const auto value = integer_value(*tag);
      hello.options.udp_firewalled = (value & 0x01u) != 0;
      hello.options.tcp_firewalled = (value & 0x02u) != 0;
      hello.options.request_ack = (value & 0x04u) != 0;
    }
  }

  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return hello;
}

net::Packet encode_kad2_hello_res_ack(const KadID& self_id) {
  codec::ByteWriter writer;
  write_kad_id(writer, self_id);
  writer.u8(0); // tag count: aMule 这一封目前也不带任何标签。
  return make_packet(opcode::kad2_hello_res_ack, writer.take());
}

tl::expected<KadID, std::error_code> decode_kad2_hello_res_ack(const net::Packet& packet) {
  auto ok = require_min_payload(packet, opcode::kad2_hello_res_ack, KadID::size);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto id = read_kad_id(reader);
  if (!id) {
    return tl::unexpected(id.error());
  }
  // tag count 之后的标签(将来版本可能有)一律跳过, 不能因此判包畸形。
  return *id;
}

net::Packet encode_kad2_bootstrap_req() {
  return make_packet(opcode::kad2_bootstrap_req, {});
}

tl::expected<void, std::error_code> decode_kad2_bootstrap_req(const net::Packet& packet) {
  return require_exact_payload(packet, opcode::kad2_bootstrap_req, 0);
}

net::Packet encode_kad2_bootstrap_res(const Contact& self, std::span<const Contact> contacts) {
  const auto count = std::min<std::size_t>(contacts.size(), std::numeric_limits<std::uint16_t>::max());

  codec::ByteWriter writer;
  write_kad_id(writer, self.id);
  writer.u16(self.tcp_port);
  writer.u8(self.version);
  writer.u16(static_cast<std::uint16_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    write_contact(writer, contacts[i]);
  }
  return make_packet(opcode::kad2_bootstrap_res, writer.take());
}

tl::expected<KadBootstrapResponse, std::error_code> decode_kad2_bootstrap_res(
    const net::Packet& packet, IPv4 sender_ip, std::uint16_t sender_udp_port) {
  auto ok = require_min_payload(packet, opcode::kad2_bootstrap_res, 21);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto sender_id = read_kad_id(reader);
  if (!sender_id) {
    return tl::unexpected(sender_id.error());
  }

  KadBootstrapResponse response;
  response.sender.id = *sender_id;
  response.sender.ip = sender_ip;
  response.sender.udp_port = sender_udp_port;
  response.sender.tcp_port = reader.u16();
  response.sender.version = reader.u8();
  const auto count = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (response.sender.version < 2) {
    return tl::unexpected(make_error_code(errc::unsupported_version));
  }
  if (reader.remaining() != static_cast<std::size_t>(count) * k_contact_wire_size) {
    return tl::unexpected(make_error_code(reader.remaining() < static_cast<std::size_t>(count) * k_contact_wire_size
                                             ? errc::buffer_underflow
                                             : errc::server_protocol_error));
  }

  response.contacts.reserve(count);
  for (std::uint16_t i = 0; i < count; ++i) {
    auto contact = read_contact(reader);
    if (!contact) {
      return tl::unexpected(contact.error());
    }
    response.contacts.push_back(*contact);
  }
  return response;
}

net::Packet encode_kad2_req(const KadID& target, const KadID& receiver_id, std::uint8_t count) {
  codec::ByteWriter writer;
  writer.u8(static_cast<std::uint8_t>(count & 0x1Fu));
  write_kad_id(writer, target);
  write_kad_id(writer, receiver_id);
  return make_packet(opcode::kad2_req, writer.take());
}

tl::expected<Kad2Request, std::error_code> decode_kad2_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  Kad2Request request;
  request.count = static_cast<std::uint8_t>(reader.u8() & 0x1Fu);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  auto receiver_id = read_kad_id(reader);
  if (!receiver_id) {
    return tl::unexpected(receiver_id.error());
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0 || request.count == 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  request.target = *target;
  request.receiver_id = *receiver_id;
  return request;
}

net::Packet encode_kad2_res(const KadID& target, std::span<const Contact> contacts) {
  const auto count = std::min<std::size_t>(contacts.size(), std::numeric_limits<std::uint8_t>::max());

  codec::ByteWriter writer;
  write_kad_id(writer, target);
  writer.u8(static_cast<std::uint8_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    write_contact(writer, contacts[i]);
  }
  return make_packet(opcode::kad2_res, writer.take());
}

tl::expected<Kad2Response, std::error_code> decode_kad2_res(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_res);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  const auto count = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != static_cast<std::size_t>(count) * k_contact_wire_size) {
    return tl::unexpected(make_error_code(reader.remaining() < static_cast<std::size_t>(count) * k_contact_wire_size
                                             ? errc::buffer_underflow
                                             : errc::server_protocol_error));
  }

  Kad2Response response;
  response.target = *target;
  response.contacts.reserve(count);
  for (std::uint8_t i = 0; i < count; ++i) {
    auto contact = read_contact(reader);
    if (!contact) {
      return tl::unexpected(contact.error());
    }
    response.contacts.push_back(*contact);
  }
  return response;
}

net::Packet encode_kad2_search_key_req(const KadID& target, std::uint16_t start_position) {
  codec::ByteWriter writer;
  write_kad_id(writer, target);
  writer.u16(static_cast<std::uint16_t>(start_position & 0x7fffu));
  return make_packet(opcode::kad2_search_key_req, writer.take());
}

tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_key_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_search_key_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  const auto start = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  KadSearchRequest request;
  request.target = *target;
  // 0x8000 = 受限搜索, 包尾跟着一棵搜索表达式树。旧实现把它判成 unsupported_version 后静默不
  // 应答, 于是**任何用多词关键字搜索的 eMule/aMule 客户端**(置该位是常态)向我们发的请求都石沉
  // 大海, 我方对外的关键字索引对主流客户端完全不可用。对照 aMule
  // KademliaUDPListener.cpp:934-955 Process2SearchKeyRequest: 剥掉 0x8000 得到 startPosition,
  // 有剩余字节就解析成表达式树, 然后照常 SendValidKeywordResult。
  // 我方取舍: 只跳过表达式树、不做本地过滤 —— 应答里可能含有不满足附加词条的条目(超集), 由
  // 请求方自己筛。宁可多给也好过一条不给; 真正实现表达式树求值是后续项。
  request.restrictive = (start & 0x8000u) != 0;
  request.start_position = static_cast<std::uint16_t>(start & 0x7fffu);
  if (!request.restrictive && reader.remaining() != 0) {
    // 非受限搜索没有表达式树, 多出来的字节就是畸形包。
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return request;
}

net::Packet encode_kad2_search_source_req(const KadID& target, std::uint16_t start_position,
                                           std::uint64_t file_size) {
  codec::ByteWriter writer;
  write_kad_id(writer, target);
  writer.u16(static_cast<std::uint16_t>(start_position & 0x7fffu));
  writer.u64(file_size);
  return make_packet(opcode::kad2_search_source_req, writer.take());
}

tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_source_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_search_source_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  KadSearchRequest request;
  request.target = *target;
  request.start_position = static_cast<std::uint16_t>(reader.u16() & 0x7fffu);
  request.file_size = reader.u64();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return request;
}

net::Packet encode_kad2_search_notes_req(const KadID& target, std::uint64_t file_size) {
  codec::ByteWriter writer;
  write_kad_id(writer, target);
  writer.u64(file_size);
  return make_packet(opcode::kad2_search_notes_req, writer.take());
}

tl::expected<KadSearchRequest, std::error_code> decode_kad2_search_notes_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_search_notes_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  KadSearchRequest request;
  request.target = *target;
  request.file_size = reader.u64();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return request;
}

net::Packet encode_kad2_search_res(const KadID& sender_id, const KadID& target,
                                    std::span<const KadSearchEntry> entries) {
  const auto count = std::min<std::size_t>(entries.size(), std::numeric_limits<std::uint16_t>::max());

  codec::ByteWriter writer;
  write_kad_id(writer, sender_id);
  write_kad_id(writer, target);
  writer.u16(static_cast<std::uint16_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    write_search_entry(writer, entries[i]);
  }
  return make_packet(opcode::kad2_search_res, writer.take());
}

tl::expected<KadSearchResponse, std::error_code> decode_kad2_search_res(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_search_res);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto sender = read_kad_id(reader);
  if (!sender) {
    return tl::unexpected(sender.error());
  }
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  const auto count = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  KadSearchResponse response;
  response.sender_id = *sender;
  response.target = *target;
  response.entries.reserve(count);
  for (std::uint16_t i = 0; i < count; ++i) {
    auto entry = read_search_entry(reader);
    if (!entry) {
      return tl::unexpected(entry.error());
    }
    response.entries.push_back(std::move(*entry));
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return response;
}

net::Packet encode_kad2_publish_key_req(const KadID& key_id, std::span<const KadSearchEntry> entries) {
  const auto count = std::min<std::size_t>(entries.size(), std::numeric_limits<std::uint16_t>::max());

  codec::ByteWriter writer;
  write_kad_id(writer, key_id);
  writer.u16(static_cast<std::uint16_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    write_search_entry(writer, entries[i]);
  }
  return make_packet(opcode::kad2_publish_key_req, writer.take());
}

tl::expected<KadPublishKeyRequest, std::error_code> decode_kad2_publish_key_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_publish_key_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto key = read_kad_id(reader);
  if (!key) {
    return tl::unexpected(key.error());
  }
  const auto count = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  KadPublishKeyRequest request;
  request.key_id = *key;
  request.entries.reserve(count);
  for (std::uint16_t i = 0; i < count; ++i) {
    auto entry = read_search_entry(reader);
    if (!entry) {
      return tl::unexpected(entry.error());
    }
    request.entries.push_back(std::move(*entry));
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return request;
}

net::Packet encode_kad2_publish_source_req(const KadID& file_id, const KadSearchEntry& source) {
  codec::ByteWriter writer;
  write_kad_id(writer, file_id);
  write_search_entry(writer, source);
  return make_packet(opcode::kad2_publish_source_req, writer.take());
}

tl::expected<KadPublishSourceRequest, std::error_code> decode_kad2_publish_source_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_publish_source_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto file = read_kad_id(reader);
  if (!file) {
    return tl::unexpected(file.error());
  }
  auto source = read_search_entry(reader);
  if (!source) {
    return tl::unexpected(source.error());
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  KadPublishSourceRequest request;
  request.file_id = *file;
  request.source = std::move(*source);
  return request;
}

net::Packet encode_kad2_publish_notes_req(const KadID& file_id, const KadSearchEntry& note) {
  codec::ByteWriter writer;
  write_kad_id(writer, file_id);
  write_search_entry(writer, note);
  return make_packet(opcode::kad2_publish_notes_req, writer.take());
}

tl::expected<KadPublishNotesRequest, std::error_code> decode_kad2_publish_notes_req(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_publish_notes_req);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto file = read_kad_id(reader);
  if (!file) {
    return tl::unexpected(file.error());
  }
  auto note = read_search_entry(reader);
  if (!note) {
    return tl::unexpected(note.error());
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  KadPublishNotesRequest request;
  request.file_id = *file;
  request.note = std::move(*note);
  return request;
}

net::Packet encode_kad2_publish_res(const KadID& target, std::uint8_t load) {
  codec::ByteWriter writer;
  write_kad_id(writer, target);
  writer.u8(load);
  return make_packet(opcode::kad2_publish_res, writer.take());
}

tl::expected<KadPublishResponse, std::error_code> decode_kad2_publish_res(const net::Packet& packet) {
  auto ok = require_packet(packet, opcode::kad2_publish_res);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  auto target = read_kad_id(reader);
  if (!target) {
    return tl::unexpected(target.error());
  }
  KadPublishResponse response;
  response.target = *target;
  response.load = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() > 0) {
    const auto options = reader.u8();
    response.requests_ack = (options & 0x01u) != 0;
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() != 0) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  return response;
}

net::Packet encode_kademlia_firewalled_req(std::uint16_t tcp_port) {
  codec::ByteWriter writer;
  writer.u16(tcp_port);
  return make_packet(opcode::kademlia_firewalled_req, writer.take());
}

tl::expected<KadFirewalledRequest, std::error_code> decode_kademlia_firewalled_req(const net::Packet& packet) {
  auto ok = require_exact_payload(packet, opcode::kademlia_firewalled_req, 2);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadFirewalledRequest request;
  request.tcp_port = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return request;
}

net::Packet encode_kademlia_firewalled2_req(std::uint16_t tcp_port, const KadID& user_hash,
                                             std::uint8_t connect_options) {
  codec::ByteWriter writer;
  writer.u16(tcp_port);
  write_kad_id(writer, user_hash);
  writer.u8(connect_options);
  return make_packet(opcode::kademlia_firewalled2_req, writer.take());
}

tl::expected<KadFirewalledRequest, std::error_code> decode_kademlia_firewalled2_req(const net::Packet& packet) {
  auto ok = require_min_payload(packet, opcode::kademlia_firewalled2_req, 19);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadFirewalledRequest request;
  request.tcp_port = reader.u16();
  auto user_hash = read_kad_id(reader);
  if (!user_hash) {
    return tl::unexpected(user_hash.error());
  }
  request.user_hash = *user_hash;
  request.connect_options = reader.u8();
  request.has_user_hash = true;
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return request;
}

net::Packet encode_kademlia_firewalled_res(IPv4 ip) {
  codec::ByteWriter writer;
  writer.u32(ipv4_to_wire(ip));
  return make_packet(opcode::kademlia_firewalled_res, writer.take());
}

tl::expected<KadFirewalledResponse, std::error_code> decode_kademlia_firewalled_res(const net::Packet& packet) {
  auto ok = require_exact_payload(packet, opcode::kademlia_firewalled_res, 4);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadFirewalledResponse response;
  response.ip = IPv4::from_wire(reader.u32());
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return response;
}

net::Packet encode_kademlia_firewalled_ack_res() {
  return make_packet(opcode::kademlia_firewalled_ack_res, {});
}

tl::expected<void, std::error_code> decode_kademlia_firewalled_ack_res(const net::Packet& packet) {
  return require_exact_payload(packet, opcode::kademlia_firewalled_ack_res, 0);
}

net::Packet encode_kad2_firewall_udp(std::uint8_t error_code, std::uint16_t incoming_port) {
  codec::ByteWriter writer;
  writer.u8(error_code);
  writer.u16(incoming_port);
  return make_packet(opcode::kad2_firewall_udp, writer.take());
}

tl::expected<KadFirewallUdp, std::error_code> decode_kad2_firewall_udp(const net::Packet& packet) {
  auto ok = require_min_payload(packet, opcode::kad2_firewall_udp, 3);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadFirewallUdp result;
  result.error_code = reader.u8();
  result.incoming_port = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return result;
}

net::Packet encode_kad2_ping() {
  return make_packet(opcode::kad2_ping, {});
}

tl::expected<void, std::error_code> decode_kad2_ping(const net::Packet& packet) {
  // 只校验协议/opcode, 不校验载荷长度: 应答一封 PONG 需要的全部信息(对端源端口)来自数据报本身,
  // 将来版本若在 PING 后面挂标签, 因为多出几个字节就拒绝应答等于平白丢掉一个可服务的请求。
  return require_packet(packet, opcode::kad2_ping);
}

net::Packet encode_kad2_pong(std::uint16_t observed_udp_port) {
  codec::ByteWriter writer;
  writer.u16(observed_udp_port);
  return make_packet(opcode::kad2_pong, writer.take());
}

tl::expected<std::uint16_t, std::error_code> decode_kad2_pong(const net::Packet& packet) {
  auto ok = require_min_payload(packet, opcode::kad2_pong, 2);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  const auto port = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return port;
}

net::Packet encode_direct_callback_req(std::uint16_t tcp_port, const KadID& user_hash,
                                        std::uint8_t connect_options) {
  codec::ByteWriter writer;
  writer.u16(tcp_port);
  // 原始字节直写, 不走 write_kad_id: 那个函数做的是 Kad uint128 的线序重排, 而这里的 16 字节是
  // eD2k 客户端 hash(见 DirectCallbackRequest 的注释)。
  writer.blob(user_hash.bytes());
  writer.u8(connect_options);

  net::Packet packet;
  packet.protocol = emule_udp::protocol;
  packet.opcode = emule_udp::direct_callback_req;
  packet.payload = writer.take();
  return packet;
}

tl::expected<DirectCallbackRequest, std::error_code> decode_direct_callback_req(const net::Packet& packet) {
  if (packet.protocol != emule_udp::protocol || packet.opcode != emule_udp::direct_callback_req) {
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  }
  if (packet.payload.size() < 2 + KadID::size + 1) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  codec::ByteReader reader(packet.payload);
  DirectCallbackRequest request;
  request.tcp_port = reader.u16();
  auto hash_blob = reader.blob(KadID::size);
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  std::array<std::byte, KadID::size> hash_bytes{};
  std::copy(hash_blob.begin(), hash_blob.end(), hash_bytes.begin());
  request.user_hash = KadID::from_bytes(hash_bytes);
  request.connect_options = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return request;
}

net::Packet encode_kademlia_find_buddy_req(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port) {
  codec::ByteWriter writer;
  write_kad_id(writer, buddy_id);
  write_kad_id(writer, user_hash);
  writer.u16(tcp_port);
  return make_packet(opcode::kademlia_find_buddy_req, writer.take());
}

net::Packet encode_kademlia_find_buddy_res(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port) {
  codec::ByteWriter writer;
  write_kad_id(writer, buddy_id);
  write_kad_id(writer, user_hash);
  writer.u16(tcp_port);
  return make_packet(opcode::kademlia_find_buddy_res, writer.take());
}

net::Packet encode_kademlia_find_buddy_res(const KadID& buddy_id, const KadID& user_hash,
                                            std::uint16_t tcp_port, std::uint8_t connect_options) {
  codec::ByteWriter writer;
  write_kad_id(writer, buddy_id);
  write_kad_id(writer, user_hash);
  writer.u16(tcp_port);
  writer.u8(connect_options);
  return make_packet(opcode::kademlia_find_buddy_res, writer.take());
}

tl::expected<KadBuddyMessage, std::error_code> decode_buddy_message(const net::Packet& packet,
                                                                    std::uint8_t opcode_value) {
  auto ok = require_min_payload(packet, opcode_value, 34);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadBuddyMessage message;
  auto buddy_id = read_kad_id(reader);
  if (!buddy_id) {
    return tl::unexpected(buddy_id.error());
  }
  auto user_hash = read_kad_id(reader);
  if (!user_hash) {
    return tl::unexpected(user_hash.error());
  }
  message.buddy_id = *buddy_id;
  message.user_hash = *user_hash;
  message.tcp_port = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (reader.remaining() > 0) {
    message.connect_options = reader.u8();
    message.has_connect_options = true;
  }
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return message;
}

tl::expected<KadBuddyMessage, std::error_code> decode_kademlia_find_buddy_req(const net::Packet& packet) {
  return decode_buddy_message(packet, opcode::kademlia_find_buddy_req);
}

tl::expected<KadBuddyMessage, std::error_code> decode_kademlia_find_buddy_res(const net::Packet& packet) {
  return decode_buddy_message(packet, opcode::kademlia_find_buddy_res);
}

net::Packet encode_kademlia_callback_req(const KadID& buddy_id, const KadID& file_id,
                                          std::uint16_t tcp_port) {
  codec::ByteWriter writer;
  write_kad_id(writer, buddy_id);
  write_kad_id(writer, file_id);
  writer.u16(tcp_port);
  return make_packet(opcode::kademlia_callback_req, writer.take());
}

tl::expected<KadCallbackRequest, std::error_code> decode_kademlia_callback_req(const net::Packet& packet) {
  auto ok = require_min_payload(packet, opcode::kademlia_callback_req, 34);
  if (!ok) {
    return tl::unexpected(ok.error());
  }

  codec::ByteReader reader(packet.payload);
  KadCallbackRequest request;
  auto buddy_id = read_kad_id(reader);
  if (!buddy_id) {
    return tl::unexpected(buddy_id.error());
  }
  auto file_id = read_kad_id(reader);
  if (!file_id) {
    return tl::unexpected(file_id.error());
  }
  request.buddy_id = *buddy_id;
  request.file_id = *file_id;
  request.tcp_port = reader.u16();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return request;
}

std::string file_name(const KadSearchEntry& entry) {
  if (const auto* tag_value = find_tag(entry, tag::filename)) {
    return string_value(*tag_value);
  }
  return {};
}

std::uint64_t file_size(const KadSearchEntry& entry) noexcept {
  if (const auto* tag_value = find_tag(entry, tag::file_size)) {
    return integer_value(*tag_value);
  }
  return 0;
}

std::uint8_t source_type(const KadSearchEntry& entry) noexcept {
  return source_type_checked(entry).value_or(0);
}

// F3: 见头文件注释 —— 缺标签/值越界返回 nullopt, 以便调用方把它与合法的 type 0 区分开。
std::optional<std::uint8_t> source_type_checked(const KadSearchEntry& entry) noexcept {
  if (const auto* tag_value = find_tag(entry, tag::source_type)) {
    const auto value = integer_value(*tag_value);
    if (value <= std::numeric_limits<std::uint8_t>::max()) {
      return static_cast<std::uint8_t>(value);
    }
  }
  return std::nullopt;
}

std::optional<IPv4> source_ip(const KadSearchEntry& entry) noexcept {
  if (const auto* tag_value = find_tag(entry, tag::source_ip)) {
    const auto value = integer_value(*tag_value);
    if (value <= std::numeric_limits<std::uint32_t>::max()) {
      return IPv4::from_host(static_cast<std::uint32_t>(value));
    }
  }
  return std::nullopt;
}

std::uint16_t source_tcp_port(const KadSearchEntry& entry) noexcept {
  if (const auto* tag_value = find_tag(entry, tag::source_port)) {
    const auto value = integer_value(*tag_value);
    if (value <= std::numeric_limits<std::uint16_t>::max()) {
      return static_cast<std::uint16_t>(value);
    }
  }
  return 0;
}

std::uint16_t source_udp_port(const KadSearchEntry& entry) noexcept {
  if (const auto* tag_value = find_tag(entry, tag::source_udp_port)) {
    return static_cast<std::uint16_t>(integer_value(*tag_value));
  }
  return 0;
}

} // namespace ed2k::kad
