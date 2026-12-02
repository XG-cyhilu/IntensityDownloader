#include "ed2k/kad/nodes_dat.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>

#include "ed2k/codec/byte_io.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::kad {
namespace {
constexpr std::size_t k_contact_wire_size = 25;
constexpr std::size_t k_contact_metadata_size = 9;

tl::expected<Contact, std::error_code> read_contact(codec::ByteReader& reader) {
  auto id_blob = reader.blob(KadID::size);
  std::array<std::byte, KadID::size> id_bytes{};
  std::copy(id_blob.begin(), id_blob.end(), id_bytes.begin());

  Contact contact;
  contact.id = kad_id_from_uint128_wire(id_bytes);
  contact.ip = IPv4::from_host(reader.u32());
  contact.udp_port = reader.u16();
  contact.tcp_port = reader.u16();
  contact.version = reader.u8();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  return contact;
}

// 入 seeds 前必须过一道有效性筛: nodes.dat 是一份长期沉淀的
// 文件, 里面混着大量在 Kad2 网络里永远不会应答的条目 —— version<=1 是 Kad1 节点, ip==0 /
// udp_port==0 是残缺记录, udp_port==53 是被 DNS 地址污染的老脏数据(仅对老版本拒绝, 高版本
// 节点确实可能合法地跑在 53 端口上)。放它们进 seeds 只会白白烧掉引导预算。
bool valid_nodes_dat_contact(const Contact& contact) noexcept {
  if (contact.version <= 1 || contact.ip.host() == 0 || contact.udp_port == 0) {
    return false;
  }
  return contact.udp_port != 53 || contact.version > 5;
}

// v2 记录尾部的 9 字节: u32 udpKey / u32 keyIP / u8 verified。旧实现只是 blob() 跳过, 于是
// 重启后所有联系人退回"未验证、没有 udpKey"—— K2/K4 刚攒起来的状态每次启动清零一遍。
// 对照 aMule RoutingZone.cpp:149-173 (ReadFile)。
void read_contact_metadata(codec::ByteReader& reader, Contact& contact) {
  contact.udp_key = reader.u32();
  contact.udp_key_ip = IPv4::from_host(reader.u32());
  contact.confirmed = reader.u8() != 0;
}

tl::expected<std::vector<Contact>, std::error_code> parse_contacts(codec::ByteReader& reader,
                                                                    std::uint32_t count,
                                                                    std::size_t metadata_size) {
  const auto record_size = k_contact_wire_size + metadata_size;
  if (record_size == 0 ||
      count > std::numeric_limits<std::size_t>::max() / record_size) {
    return tl::unexpected(make_error_code(errc::count_too_large));
  }

  const auto expected_size = static_cast<std::size_t>(count) * record_size;
  if (reader.remaining() != expected_size) {
    return tl::unexpected(make_error_code(reader.remaining() < expected_size ? errc::buffer_underflow
                                                                             : errc::count_too_large));
  }

  std::vector<Contact> contacts;
  contacts.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    auto contact = read_contact(reader);
    if (!contact) {
      return tl::unexpected(contact.error());
    }
    if (metadata_size == k_contact_metadata_size) {
      read_contact_metadata(reader, *contact);
    } else if (metadata_size != 0) {
      (void)reader.blob(metadata_size);
    }
    if (!reader.ok()) {
      return tl::unexpected(make_error_code(errc::buffer_underflow));
    }
    // 丢弃不合格条目但继续按 record_size 往下读: 结构上的完整性校验(总长度)已经在上面做过,
    // 这里只是内容过滤, 不能因为一条脏数据判整份文件失败。
    if (valid_nodes_dat_contact(*contact)) {
      contacts.push_back(*contact);
    }
  }

  return contacts;
}
} // namespace

// 写出 eMule/aMule 的 nodes.dat **v2** 版式(u32 0 / u32 2 / u32 count / 每条 25+9 字节)。
// 旧实现写的是自造的 "KAD2" 私有版式: eMule/aMule 根本读不了(它们看到第一个 u32 非 0 就当成
// "老 Kad1 文件里的联系人条数"去解析, 立刻错位), 而且丢掉 udpKey 与 verified —— 重启后 K2/K4
// 攒下来的验证状态与 receiverVerifyKey 全部归零。
// 对照 aMule RoutingZone.cpp:311-330 (WriteFile)。
// 读侧继续认 "KAD2" 私有版式(parse_nodes_dat 的 nodes_dat_magic 分支), 老用户的旧文件不作废。
std::vector<std::byte> write_nodes_dat(std::span<const Contact> contacts) {
  codec::ByteWriter writer;
  writer.u32(0);
  writer.u32(2);
  writer.u32(static_cast<std::uint32_t>(contacts.size()));
  for (const auto& contact : contacts) {
    const auto wire_id = kad_id_to_uint128_wire(contact.id);
    writer.blob(wire_id);
    writer.u32(contact.ip.host());
    writer.u16(contact.udp_port);
    writer.u16(contact.tcp_port);
    writer.u8(contact.version);
    writer.u32(contact.udp_key);
    writer.u32(contact.udp_key_ip.host());
    writer.u8(contact.confirmed ? 1 : 0);
  }
  return writer.take();
}

tl::expected<std::vector<Contact>, std::error_code> parse_nodes_dat(std::span<const std::byte> data) {
  codec::ByteReader reader(data);
  const auto first = reader.u32();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  if (first == nodes_dat_magic) {
    const auto count = reader.u32();
    if (!reader.ok()) {
      return tl::unexpected(make_error_code(errc::buffer_underflow));
    }
    return parse_contacts(reader, count, 0);
  }

  if (first != 0) {
    return parse_contacts(reader, first, 0);
  }

  const auto version = reader.u32();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }
  if (version < 1 || version > 3) {
    return tl::unexpected(make_error_code(errc::unsupported_version));
  }

  bool bootstrap_edition = false;
  if (version == 3) {
    const auto edition = reader.u32();
    if (!reader.ok()) {
      return tl::unexpected(make_error_code(errc::buffer_underflow));
    }
    bootstrap_edition = edition == 1;
  }

  const auto count = reader.u32();
  if (!reader.ok()) {
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  }

  const auto metadata_size = version >= 2 && !bootstrap_edition ? k_contact_metadata_size : 0u;
  return parse_contacts(reader, count, metadata_size);
}

} // namespace ed2k::kad
