#include "ed2k/metfile/server_met.hpp"
#include "ed2k/codec/byte_io.hpp"
#include <string_view>
#include <unordered_set>
namespace ed2k {
using namespace ed2k::codec;
namespace {
void write_u32_tag(ByteWriter& w, std::uint8_t id, std::uint32_t value){
  w.u8(tagtype::Uint32 | tagtype::NameFlag);
  w.u8(id);
  w.u32(value);
}
void write_u16_tag(ByteWriter& w, std::uint8_t id, std::uint16_t value){
  w.u8(tagtype::Uint16 | tagtype::NameFlag);
  w.u8(id);
  w.u16(value);
}
void write_string_tag(ByteWriter& w, std::uint8_t id, const std::string& value){
  w.u8(tagtype::String | tagtype::NameFlag);
  w.u8(id);
  w.string16(value);
}
bool numeric_tag(const Tag& t){
  return std::holds_alternative<std::uint64_t>(t.value);
}
// server.met 里同一个语义既可能以单字节 name id 出现(0x85), 也可能以字符串名出现("dynip")。
// 第一批修复给 codec/tag.cpp 加了"长度为 1 的字符串名折叠成 name_id"之后, **1 字节**的那一支已经
// 统一落到 name_id 上; 但真正的多字符字符串名(aMule 写 .met 时对部分 tag 用的就是它)仍然只在
// name_str 里。故 tag_matches 走 id 与字符串名二选一的口径。
// 只给 dynip 用这个双口径: 既有的 name/description/... 维持仅按 name_id 匹配的现状, 免得把此前
// 一直落进 extra、并被原样写回的 tag 悄悄改道(会动到 round-trip 的字节)。
bool tag_matches(const Tag& t, std::uint8_t id, std::string_view name){
  return t.has_string_name() ? t.name_str==name : t.name_id==id;
}
std::uint32_t numeric32(const Tag& t){
  return static_cast<std::uint32_t>(std::get<std::uint64_t>(t.value));
}
std::uint16_t numeric16(const Tag& t){
  return static_cast<std::uint16_t>(std::get<std::uint64_t>(t.value));
}
}
tl::expected<ServerList,std::error_code> parse_server_met(std::span<const std::byte> data){
  ByteReader r(data);
  std::uint8_t magic=r.u8();
  if(magic!=0x0E && magic!=0xE0) return tl::unexpected(make_error_code(errc::bad_magic));
  std::uint32_t count=r.u32();
  if(count>1000000) return tl::unexpected(make_error_code(errc::count_too_large));
  ServerList list; list.servers.reserve(count);
  for(std::uint32_t i=0;i<count;++i){
    ServerEntry e; e.ip=IPv4::from_host(r.u32_be()); e.port=r.u16();
    std::uint32_t tagc=r.u32();
    auto tags=read_taglist(r,tagc); if(!tags) return tl::unexpected(tags.error());
    for(auto& t:*tags){
      if(t.name_id==stag::Name && std::holds_alternative<std::string>(t.value)) e.name=std::get<std::string>(t.value);
      else if(t.name_id==stag::Description && std::holds_alternative<std::string>(t.value)) e.description=std::get<std::string>(t.value);
      // 只认字符串值: 0x85 这个 id 在个别老客户端里还被当数值 tag 用过, 那种落进 extra 原样保留。
      else if(tag_matches(t, stag::DynIp, "dynip") && std::holds_alternative<std::string>(t.value)) e.dyn_host=std::get<std::string>(t.value);
      else if(t.name_id==stag::MaxUsers && std::holds_alternative<std::uint64_t>(t.value)) e.max_users=std::uint32_t(std::get<std::uint64_t>(t.value));
      else if(t.name_id==stag::UdpFlags && numeric_tag(t)) e.udp_flags=numeric32(t);
      else if(t.name_id==stag::UdpKey && numeric_tag(t)) e.udp_key=numeric32(t);
      else if(t.name_id==stag::UdpKeyIp && numeric_tag(t)) e.udp_key_ip=numeric32(t);
      else if(t.name_id==stag::TcpPortObfuscation && numeric_tag(t)) e.tcp_obf_port=numeric16(t);
      else if(t.name_id==stag::UdpPortObfuscation && numeric_tag(t)) e.udp_obf_port=numeric16(t);
      else e.extra.push_back(std::move(t));
    }
    if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
    list.servers.push_back(std::move(e));
  }
  return list;
}
std::vector<std::byte> write_server_met(const ServerList& list){
  ByteWriter w; w.u8(0xE0); w.u32(std::uint32_t(list.servers.size()));
  for(auto& e:list.servers){
    w.u32_be(e.ip.host()); w.u16(e.port);
    std::vector<codec::Tag> tags;
    if(!e.name.empty()){ codec::Tag t; t.name_id=stag::Name; t.value=e.name; tags.push_back(t); }
    if(!e.description.empty()){ codec::Tag t; t.name_id=stag::Description; t.value=e.description; tags.push_back(t); }
    if(e.max_users){ codec::Tag t; t.name_id=stag::MaxUsers; t.value=std::uint64_t(e.max_users); tags.push_back(t); }
    std::uint32_t tag_count = std::uint32_t(tags.size() + e.extra.size());
    if(!e.dyn_host.empty()) ++tag_count;
    if(e.udp_flags) ++tag_count;
    if(e.udp_key) ++tag_count;
    if(e.udp_key_ip) ++tag_count;
    if(e.tcp_obf_port) ++tag_count;
    if(e.udp_obf_port) ++tag_count;
    w.u32(tag_count);
    write_taglist(w, tags);
    // 按 eMule 的 ST_DYNIP 原样写回(单字节 name id + 字符串值), 否则一次 读->写 就把动态 IP
    // 服务器的域名抹成"IP 是 0.0.0.0 且没有任何补充信息"的死条目。
    if(!e.dyn_host.empty()) write_string_tag(w, stag::DynIp, e.dyn_host);
    if(e.udp_flags) write_u32_tag(w, stag::UdpFlags, e.udp_flags);
    if(e.udp_key) write_u32_tag(w, stag::UdpKey, e.udp_key);
    if(e.udp_key_ip) write_u32_tag(w, stag::UdpKeyIp, e.udp_key_ip);
    if(e.tcp_obf_port) write_u16_tag(w, stag::TcpPortObfuscation, e.tcp_obf_port);
    if(e.udp_obf_port) write_u16_tag(w, stag::UdpPortObfuscation, e.udp_obf_port);
    write_taglist(w, e.extra);
  }
  return w.take();
}

ServerList merge_server_list(ServerList existing,
                             std::span<const std::pair<IPv4, std::uint16_t>> fetched){
  std::unordered_set<std::uint64_t> seen;
  seen.reserve(existing.servers.size() + fetched.size());
  auto key=[](IPv4 ip, std::uint16_t port){
    return (std::uint64_t(ip.host()) << 16) | port;
  };
  for(const auto& server : existing.servers) seen.insert(key(server.ip, server.port));
  for(const auto& [ip, port] : fetched){
    if(!seen.insert(key(ip, port)).second) continue;
    ServerEntry entry;
    entry.ip = ip;
    entry.port = port;
    existing.servers.push_back(std::move(entry));
  }
  return existing;
}
}
