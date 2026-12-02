#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/codec/tag.hpp"
#include "ed2k/util/error.hpp"
namespace ed2k {
namespace stag {
constexpr std::uint8_t Name=0x01, Description=0x0B, MaxUsers=0x87, SoftFiles=0x88, HardFiles=0x89;
// eMule opcodes.h ST_DYNIP: 动态 IP 服务器的域名。server.met 里这类条目的 IP 字段写作 0.0.0.0,
// 真正的地址靠这个 tag 的域名在每次连接前重新解析。
constexpr std::uint8_t DynIp=0x85;
constexpr std::uint8_t UdpFlags=0x92, UdpKey=0x95, UdpKeyIp=0x96;
constexpr std::uint8_t TcpPortObfuscation=0x97, UdpPortObfuscation=0x98;
}
struct ServerEntry {
  IPv4 ip; std::uint16_t port=0;
  std::string name, description;
  // ST_DYNIP(0x85)的域名。非空即表示"这台服务器的 ip 字段不可信(通常是 0.0.0.0), 连接前必须
  // 先解析 dyn_host"。此前完全不解析这个 tag, 于是所有动态 IP 服务器都以 0.0.0.0 留在池子里、
  // 永远连不上, 服务器池变相缩水。
  // 注意是**无条件**保存, 而不是只在 ip 恰为 0.0.0.0 时才采纳 —— 这样 write 侧能原样写回(否则一次
  // 读->写 就把别人 met 里的 dynip 抹掉了), 是否优先用它由连接侧决定。
  std::string dyn_host;
  std::uint32_t users=0, files=0, max_users=0;
  std::uint32_t udp_flags=0, udp_key=0, udp_key_ip=0;
  std::uint16_t tcp_obf_port=0, udp_obf_port=0;
  std::vector<codec::Tag> extra;
  auto operator<=>(const ServerEntry&) const = default;
};
struct ServerList { std::vector<ServerEntry> servers; };
tl::expected<ServerList,std::error_code> parse_server_met(std::span<const std::byte>);
std::vector<std::byte> write_server_met(const ServerList&);
ServerList merge_server_list(ServerList existing,
                             std::span<const std::pair<IPv4, std::uint16_t>> fetched);
}
