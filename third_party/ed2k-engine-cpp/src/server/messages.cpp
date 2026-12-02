#include "ed2k/server/messages.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/codec/tag.hpp"        // Tag, write_taglist
namespace ed2k::server {
using codec::ByteWriter;
using codec::ByteReader;
using codec::Tag;

namespace {
Tag string_tag(std::uint8_t id, std::string_view v){ Tag t; t.name_id=id; t.value=std::string(v); return t; }
Tag u32_tag(std::uint8_t id, std::uint32_t v){ Tag t; t.name_id=id; t.value=std::uint64_t(v); return t; }
Tag u64_tag(std::uint8_t id, std::uint64_t v){ Tag t; t.name_id=id; t.value=v; return t; }

// 与 HELLO 里通告的版本保持同一来源(src/peer/c2c_messages.cpp:46-48 emule_version_2_3_3):
// eMule 版式 (compat<<24)|(maj<<17)|(min<<10)|(upd<<7), compat=3 即 aMule。
// 两处若不一致, 服务器与对端会看到我们自称两个不同的客户端版本。
constexpr std::uint32_t emule_version_2_3_3(){
  return (3u << 24) | (2u << 17) | (3u << 10) | (3u << 7);
}
}

std::vector<std::byte> encode_login(const LoginParams& p){
  ByteWriter w;
  w.hash16(p.user_hash);
  w.u32(0);                                          // client ID = 0 (登录时)
  w.u16(p.client_port);
  std::vector<Tag> tags;
  tags.push_back(string_tag(tag::CT_NAME, p.nickname));
  tags.push_back(u32_tag(tag::CT_VERSION, p.version));
  tags.push_back(u32_tag(tag::CT_SERVER_FLAGS, p.server_flags));
  // eMule/aMule 登录时一并报版本(CT_EMULE_VERSION = 0xfb, 登录 taglist 的第 4 个 tag),
  // 服务器与统计侧据此做客户端分流。
  tags.push_back(u32_tag(tag::CT_EMULE_VERSION, emule_version_2_3_3()));
  w.u32(static_cast<std::uint32_t>(tags.size()));
  codec::write_taglist(w, tags);
  return w.take();
}
std::vector<std::byte> encode_search(const SearchExpr& e){ return serialize_search(e); }
std::vector<std::byte> encode_get_sources(const FileHash& h, std::uint64_t size){
  ByteWriter w; w.hash16(h);
  // eD2k GETSOURCES 大文件约定: size > 0xFFFFFFFF(>4GiB)时直接把 32 位 size 字段截断会环绕成
  // 一个很小的值(服务器按错误的极小文件大小去查源)。约定做法是 32 位 size 字段写 0(大文件哨兵),
  // 紧跟真实的 64 位 size；<=4GiB 时保持原有紧凑的 32 位形式不变。
  if(size > 0xFFFFFFFFull){
    w.u32(0);
    w.u64(size);
  } else {
    w.u32(static_cast<std::uint32_t>(size));
  }
  return w.take();
}
std::vector<std::byte> encode_callback_request(std::uint32_t client_id){
  ByteWriter w; w.u32(client_id); return w.take();
}
std::vector<std::byte> encode_get_server_list(){ return {}; }
std::vector<std::byte> encode_offer_files(std::span<const ed2k::share::KnownFile> files,
                                          std::uint32_t client_id, std::uint16_t client_port){
  ByteWriter w;
  w.u32(static_cast<std::uint32_t>(files.size()));
  for(const auto& f : files){
    w.hash16(f.hash);
    // 每条目的布局是 hash16 + u32 client_id + u16 port + u32 tagcount + taglist。少写 id/port,
    // 服务器就把 tagcount 读成 client_id、把首个 tag 的头 2 字节读成 port, 从错位偏移取出垃圾
    // tagcount ⇒ 整包解析失败, 分享文件永远进不了索引, 严格的 eserver 还会因畸形包断连。
    // 布局与 eMule/aMule 发 OFFERFILES 时的每条目格式一致。
    w.u32(client_id);
    w.u16(client_port);
    std::vector<Tag> tags;
    tags.push_back(string_tag(tag::FT_FILENAME, f.name));
    tags.push_back(u64_tag(tag::FT_FILESIZE, f.size));
    // 这里原来还发了一个 0x11 字符串 tag 当 AICH 根: eMule 服务器协议的文件 tag 空间里没有 AICH
    // 这一项(AICH 只在 C2C 的 OP_AICHFILEHASH/OP_AICHANSWER 里走), 且 0x11 在 tag 名字空间是
    // CT_VERSION —— 发它只会让服务器把 AICH 根当版本号解析。这里只留 FT_FILENAME + FT_FILESIZE。
    w.u32(static_cast<std::uint32_t>(tags.size()));
    codec::write_taglist(w, tags);
  }
  return w.take();
}

tl::expected<IdChange,std::error_code> decode_id_change(std::span<const std::byte> data){
  ByteReader r(data);
  IdChange ic; ic.id = r.u32();
  if(r.remaining() >= 4) ic.flags = r.u32();      // 可选 flags
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return ic;
}
tl::expected<ServerStatus,std::error_code> decode_server_status(std::span<const std::byte> data){
  ByteReader r(data);
  ServerStatus s; s.users = r.u32(); s.files = r.u32();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return s;
}
tl::expected<std::string,std::error_code> decode_server_message(std::span<const std::byte> data){
  ByteReader r(data);
  std::string msg = r.string16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return msg;
}
tl::expected<ServerIdent,std::error_code> decode_server_ident(std::span<const std::byte> data){
  ByteReader r(data);
  ServerIdent si;
  si.hash = r.hash16();
  si.ip = IPv4::from_host(r.u32_be());
  si.port = r.u16();
  std::uint32_t tc = r.u32();
  auto tags = codec::read_taglist(r, tc);
  if(!tags) return tl::unexpected(tags.error());
  for(auto& t : *tags){
    if(t.name_id == tag::ST_SERVERNAME && std::holds_alternative<std::string>(t.value))
      si.name = std::get<std::string>(t.value);
    else if(t.name_id == tag::ST_DESCRIPTION && std::holds_alternative<std::string>(t.value))
      si.description = std::get<std::string>(t.value);
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return si;
}
tl::expected<std::vector<std::pair<IPv4,std::uint16_t>>,std::error_code>
decode_server_list(std::span<const std::byte> data){
  ByteReader r(data);
  std::uint8_t count = r.u8();
  std::vector<std::pair<IPv4,std::uint16_t>> out; out.reserve(count);
  for(std::uint8_t i=0;i<count && r.ok();++i){
    IPv4 ip = IPv4::from_host(r.u32_be());
    std::uint16_t port = r.u16();
    out.emplace_back(ip, port);
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}
tl::expected<CallbackRequested,std::error_code> decode_callback_requested(std::span<const std::byte> data){
  ByteReader r(data);
  CallbackRequested cr;
  cr.ip = IPv4::from_host(r.u32_be());
  cr.port = r.u16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return cr;
}
tl::expected<std::vector<SearchResultItem>,std::error_code>
decode_search_result(std::span<const std::byte> data){
  ByteReader r(data);
  std::uint32_t count = r.u32();
  if(count > 100000) return tl::unexpected(make_error_code(errc::count_too_large));
  std::vector<SearchResultItem> out; out.reserve(count);
  for(std::uint32_t i=0;i<count && r.ok();++i){
    SearchResultItem item;
    item.hash = r.hash16();
    item.client_id = r.u32();
    item.port = r.u16();
    std::uint32_t tc = r.u32();
    auto tags = codec::read_taglist(r, tc);
    if(!tags) return tl::unexpected(tags.error());
    item.tags = std::move(*tags);
    // >4GiB 的结果服务器拆成两个 u32 tag 发: FT_FILESIZE 只带低 32 位, 高 32 位在 FT_FILESIZE_HI。
    // 只认 0x02 的话 5GiB 会被读成 1GiB, 用户据此建的任务分 part/校验/完成判定全错。
    // 正确解法: 两个 tag 都读, size = low | high<<32。
    std::uint64_t size_lo = 0, size_hi = 0;
    for(auto& t : item.tags){
      if(t.name_id == tag::FT_FILENAME && std::holds_alternative<std::string>(t.value))
        item.name = std::get<std::string>(t.value);
      else if(t.name_id == tag::FT_FILESIZE && std::holds_alternative<std::uint64_t>(t.value))
        size_lo = std::get<std::uint64_t>(t.value);
      else if(t.name_id == tag::FT_FILESIZE_HI && std::holds_alternative<std::uint64_t>(t.value))
        size_hi = std::get<std::uint64_t>(t.value);
      else if(t.name_id == tag::FT_SOURCES && std::holds_alternative<std::uint64_t>(t.value))
        item.sources = static_cast<std::uint32_t>(std::get<std::uint64_t>(t.value));
      else if(t.name_id == tag::FT_COMPLETE_SOURCES && std::holds_alternative<std::uint64_t>(t.value))
        item.complete_sources = static_cast<std::uint32_t>(std::get<std::uint64_t>(t.value));
    }
    // 有 HI 位说明服务器走的是拆分形式, 此时 FT_FILESIZE 按定义只有低 32 位有效 —— 显式截一下,
    // 免得畸形包(同时发 UINT64 的 0x02 和 0x3A)把高位或成天文数字。
    item.size = size_hi ? ((size_lo & 0xFFFFFFFFull) | (size_hi << 32)) : size_lo;
    out.push_back(std::move(item));
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}
tl::expected<FoundSources,std::error_code> decode_found_sources(std::span<const std::byte> data){
  ByteReader r(data);
  FoundSources fs;
  fs.hash = r.hash16();
  std::uint8_t count = r.u8();
  for(std::uint8_t i=0;i<count && r.ok();++i){
    SourceEndpoint s; s.id = r.u32(); s.port = r.u16();
    fs.sources.push_back(s);
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return fs;
}
}
