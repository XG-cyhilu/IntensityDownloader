#include "ed2k/core/hash.hpp"
#include <cstdio>
namespace ed2k {
namespace {
int hexval(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10;
  if(c>='A'&&c<='F')return c-'A'+10; return -1; }
}
tl::expected<MD4Hash,std::error_code> MD4Hash::from_hex(std::string_view s){
  if(s.size()!=32) return tl::unexpected(make_error_code(errc::invalid_hex));
  std::array<std::byte,16> out{};
  for(int i=0;i<16;++i){ int hi=hexval(s[i*2]),lo=hexval(s[i*2+1]);
    if(hi<0||lo<0) return tl::unexpected(make_error_code(errc::invalid_hex));
    out[i]=std::byte((hi<<4)|lo); }
  return MD4Hash::from_bytes(out);
}
// 不使用 std::format:libc++ 的 formatter 会实例化浮点分支,依赖 to_chars(float),
// 在 macOS 部署目标 < 13.3 时因 availability 检查无法编译
std::string MD4Hash::to_hex() const {
  static constexpr char H[]="0123456789abcdef";
  std::string s; s.reserve(32);
  for(auto b:b_){ auto v=std::to_integer<unsigned>(b); s+=H[v>>4]; s+=H[v&0xf]; }
  return s;
}
namespace {
const char* B32="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// RFC4648 base32 的字母表是大小写不敏感的, 只是规范形式写作大写。部分站点/工具产出小写的 AICH
// root, 此前 b32val 只认大写 -> from_base32 报 invalid_base32 -> ed2k_link.cpp 的 "h=" 分支
// (if(a) f.aich=*a) 静默丢弃, 该任务从此失去 AICH 恢复能力而**用户看不到任何提示**。
// 故查表前先把小写归一成大写, 等价于 RFC4648 要求的大小写不敏感解码。
int b32val(char c){ if(c>='a'&&c<='z') c=static_cast<char>(c-'a'+'A');
  for(int i=0;i<32;++i) if(B32[i]==c) return i; return -1; }
}
std::string AICHHash::to_base32() const {
  std::string out; int bits=0; std::uint32_t acc=0;
  for(auto by:b_){ acc=(acc<<8)|std::to_integer<unsigned>(by); bits+=8;
    while(bits>=5){ bits-=5; out+=B32[(acc>>bits)&31]; } }
  if(bits>0) out+=B32[(acc<<(5-bits))&31];
  return out; // 20 字节 → 32 字符
}
tl::expected<AICHHash,std::error_code> AICHHash::from_base32(std::string_view s){
  std::array<std::byte,20> out{}; int bits=0; std::uint32_t acc=0; std::size_t oi=0;
  // 20 字节正好 32 个 base32 字符(160 bit / 5), 本不需要 '=' 填充; 但有工具按 8 字符对齐机械补 '=',
  // 一律拒收等于白丢一个可用的 AICH root。跳过填充即可, 长度仍由末尾 oi!=20 兜底。
  for(char c:s){ if(c=='=') continue;
    int v=b32val(c); if(v<0) return tl::unexpected(make_error_code(errc::invalid_base32));
    acc=(acc<<5)|v; bits+=5; if(bits>=8){ bits-=8; if(oi>=20) return tl::unexpected(make_error_code(errc::invalid_base32));
      out[oi++]=std::byte((acc>>bits)&0xff); } }
  if(oi!=20) return tl::unexpected(make_error_code(errc::invalid_base32));
  return AICHHash::from_bytes(out);
}
tl::expected<IPv4,std::error_code> IPv4::from_dotted(std::string_view s){
  unsigned a,b,c,d; char extra;
  std::string str(s);
  if(std::sscanf(str.c_str(),"%u.%u.%u.%u%c",&a,&b,&c,&d,&extra)!=4)
    return tl::unexpected(make_error_code(errc::malformed_link));
  if(a>255||b>255||c>255||d>255) return tl::unexpected(make_error_code(errc::malformed_link));
  return IPv4::from_host((a<<24)|(b<<16)|(c<<8)|d);
}
std::string IPv4::to_dotted() const {
  char buf[16];
  std::snprintf(buf,sizeof(buf),"%u.%u.%u.%u",(value_>>24)&0xff,(value_>>16)&0xff,(value_>>8)&0xff,value_&0xff);
  return buf;
}
}
