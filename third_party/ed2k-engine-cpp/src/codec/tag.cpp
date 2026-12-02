#include "ed2k/codec/tag.hpp"
namespace ed2k::codec {
void write_tag(ByteWriter& w, const Tag& t){
  std::uint8_t type =
    std::holds_alternative<std::string>(t.value) ? tagtype::String :
    std::holds_alternative<MD4Hash>(t.value)     ? tagtype::Hash16 :
    std::holds_alternative<std::vector<std::byte>>(t.value) ? tagtype::Blob :
    (std::get<std::uint64_t>(t.value) > 0xFFFFFFFFull ? tagtype::Uint64 : tagtype::Uint32);
  if(t.has_string_name()){
    w.u8(type); w.string16(t.name_str);
  } else {
    w.u8(type | tagtype::NameFlag); w.u8(t.name_id);
  }
  switch(type){
    case tagtype::String: w.string16(std::get<std::string>(t.value)); break;
    case tagtype::Hash16: w.hash16(std::get<MD4Hash>(t.value)); break;
    case tagtype::Uint32: w.u32(std::uint32_t(std::get<std::uint64_t>(t.value))); break;
    case tagtype::Uint64: w.u64(std::get<std::uint64_t>(t.value)); break;
    case tagtype::Blob: { auto& b=std::get<std::vector<std::byte>>(t.value);
      w.u32(std::uint32_t(b.size())); w.blob(b); } break;
  }
}
tl::expected<Tag,std::error_code> read_tag(ByteReader& r){
  std::uint8_t type=r.u8(); Tag t;
  if(type & tagtype::NameFlag){ type&=~tagtype::NameFlag; t.name_id=r.u8(); }
  else {
    // eMule CTag 的老式写法(WriteTagToFile 写 .met、服务器在客户端未通告 NEWTAGS 时发包)
    // 把单字节的 name id 当成长度为 1 的字符串名发出来；全仓下游(server_met/known_part_met/
    // 搜索结果)一律按 name_id 匹配，不折叠就等于把这些元数据全丢掉。
    // 折叠规则：名字长度为 1 时把该字节直接当作 name_id。
    std::uint16_t nlen = r.u16();
    auto nb = r.blob(nlen);
    // name_id==0 是本仓库的"无 id"哨兵(见 Tag::has_string_name())，单字节 0x00 名折叠后
    // 会既没有 id 也没有名字，故这种畸形 tag 仍走 name_str 路径。
    if(nb.size()==1 && nb[0]!=std::byte{0}) t.name_id=std::to_integer<std::uint8_t>(nb[0]);
    else if(!nb.empty()) t.name_str=std::string(reinterpret_cast<const char*>(nb.data()), nb.size());
  }
  if(type >= tagtype::Str1 && type <= tagtype::Str22){
    // eMule 短字符串优化：type 即长度(1..16)，无长度前缀
    std::uint8_t n = static_cast<std::uint8_t>(type - tagtype::Str1 + 1);
    auto b = r.blob(n);
    t.value = std::string(reinterpret_cast<const char*>(b.data()), b.size());
  } else switch(type){
    case tagtype::String: t.value=r.string16(); break;
    case tagtype::Hash16: t.value=r.hash16(); break;
    case tagtype::Uint32: t.value=std::uint64_t(r.u32()); break;
    case tagtype::Uint16: t.value=std::uint64_t(r.u16()); break;
    case tagtype::Uint8:  t.value=std::uint64_t(r.u8()); break;
    case tagtype::Uint64: t.value=r.u64(); break;
    case tagtype::Float32: t.value=std::uint64_t(r.u32()); break; // 4 字节，位模式消费
    case tagtype::Bool: t.value=std::uint64_t(r.u8()); break;
    // eMule CTag 读 BOOLARRAY 用的历史算式是 Seek(len/8+1)，不是 (len+7)/8
    // (0.42e.29 之前的版本就这么写，之后为兼容旧 .met 保留)。值可丢，字节必须消费，
    // 否则同一 taglist 里后续 tag 全部错位。
    case tagtype::BoolArray: { std::uint16_t n=r.u16(); (void)r.blob(std::size_t(n)/8+1);
      t.value=std::uint64_t(0); } break;
    case tagtype::Blob: { std::uint32_t n=r.u32(); auto b=r.blob(n);
      t.value=std::vector<std::byte>(b.begin(),b.end()); } break;
    case tagtype::BSOB: { std::uint8_t n=r.u8(); auto b=r.blob(n);
      t.value=std::vector<std::byte>(b.begin(),b.end()); } break;
    default: return tl::unexpected(make_error_code(errc::unsupported_version));
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return t;
}
void write_taglist(ByteWriter& w, std::span<const Tag> tags){
  for(auto& t:tags) write_tag(w,t);
}
tl::expected<std::vector<Tag>,std::error_code> read_taglist(ByteReader& r, std::uint32_t count){
  if(count>100000) return tl::unexpected(make_error_code(errc::count_too_large));
  std::vector<Tag> out; out.reserve(count);
  for(std::uint32_t i=0;i<count;++i){ auto t=read_tag(r); if(!t) return tl::unexpected(t.error());
    out.push_back(std::move(*t)); }
  return out;
}
}
