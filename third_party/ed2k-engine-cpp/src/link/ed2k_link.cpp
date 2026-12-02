#include "ed2k/link/ed2k_link.hpp"
#include <charconv>
#include <cstdint>
#include <string>
#include <vector>
namespace ed2k {
namespace {
std::vector<std::string> split(std::string_view s, char d){
  std::vector<std::string> out; std::size_t i=0;
  while(true){ auto j=s.find(d,i); out.emplace_back(s.substr(i, j==std::string_view::npos? j : j-i));
    if(j==std::string_view::npos) break; i=j+1; }
  return out;
}
tl::unexpected<std::error_code> bad(){ return tl::unexpected(make_error_code(errc::malformed_link)); }

int hexdig(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10;
  if(c>='A'&&c<='F')return c-'A'+10; return -1; }

// RFC3986 percent-decode。宽松策略: '%' 后面不是两位十六进制时原样保留 '%' —— 文件名里出现
// 裸 '%' 是常态(旧下载器/压缩包名), 为此拒收整条链接会误伤大量真实链接。
// 解码结果随后还要过 sanitize_name, 严格拒收换不来额外安全, 只会误杀链接。
std::string percent_decode(std::string_view s){
  std::string out; out.reserve(s.size());
  for(std::size_t i=0;i<s.size();++i){
    if(s[i]=='%' && i+2<s.size()){
      int hi=hexdig(s[i+1]), lo=hexdig(s[i+2]);
      if(hi>=0 && lo>=0){ out.push_back(char(hi*16+lo)); i+=2; continue; }
    }
    out.push_back(s[i]);
  }
  return out;
}

// RFC3986 unreserved 集合(字母数字 + "-._~")之外一律 %XX。
// 这**不是**个人偏好: eMule 的 CreateED2kLink 走 EncodeUrlUtf8 -> URLEncode, 输出的就是这种形态
// (所以野生 ed2k 链接里空格是 %20 而不是裸空格)。不编码的话, 文件名里一个 '|' 或 '%' 就能
// 产出一条谁也解析不回来的坏链接。
std::string percent_encode(std::string_view s){
  static constexpr char H[]="0123456789ABCDEF";
  std::string out; out.reserve(s.size());
  for(char ch:s){
    const auto c=static_cast<unsigned char>(ch);
    const bool unreserved = (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||
                            c=='-'||c=='.'||c=='_'||c=='~';
    if(unreserved) out.push_back(char(c));
    else { out.push_back('%'); out.push_back(H[c>>4]); out.push_back(H[c&0xf]); }
  }
  return out;
}

// 解码之后才需要消毒: 编码形态下 '/'、'\\'、控制字符只能以 %2F/%5C/%00 出现, 落不到文件名里;
// 一旦开始 percent-decode, "%2E%2E%2F" 这类就会变成真的 "../", 而 name 是要直接拿去拼落盘路径的。
// 把 '/' 与 '\\' 换成 '_' 是最低限度: 它们是路径分隔符, 留着等于让链接自己决定落盘位置;
// 控制字符(含 NUL)是我们这边多加的一条 —— std::filesystem 遇到嵌入 NUL 的路径行为未定义。
std::string sanitize_name(std::string name){
  for(char& ch:name){
    const auto c=static_cast<unsigned char>(ch);
    if(ch=='/'||ch=='\\'||c<0x20) ch='_';
  }
  return name;
}

// "host:port"、"host:port:cryptopts"、"host:port:cryptopts:userhash" 三种形态, 规格化成 "host:port"。
// 校验口径: 2..4 段、host/port 非空、port ∈ [1,65535]、cryptopts ≤ 65535、userhash 为 32 位十六进制。
// 校验不过返回 nullopt(调用方跳过这一条, 不影响同段里的其它源)。
std::optional<std::string> parse_link_endpoint(std::string_view one){
  auto f=split(one, ':');
  if(f.size()<2 || f.size()>4) return std::nullopt;
  const std::string host=percent_decode(f[0]);
  if(host.empty() || f[1].empty()) return std::nullopt;
  std::uint32_t port=0;
  auto pr=std::from_chars(f[1].data(), f[1].data()+f[1].size(), port);
  if(pr.ec!=std::errc{} || pr.ptr!=f[1].data()+f[1].size() || port==0 || port>65535) return std::nullopt;
  if(f.size()>=3){
    std::uint32_t crypt=0;
    auto cr=std::from_chars(f[2].data(), f[2].data()+f[2].size(), crypt);
    if(f[2].empty() || cr.ec!=std::errc{} || cr.ptr!=f[2].data()+f[2].size() || crypt>65535)
      return std::nullopt;
  }
  if(f.size()>=4 && !UserHash::from_hex(f[3])) return std::nullopt;
  return host + ':' + std::to_string(port);
}
}
tl::expected<Ed2kLink,std::error_code> parse_link(std::string_view in){
  constexpr std::string_view pfx="ed2k://|";
  // 从浏览器/网页/聊天窗口复制出来的链接整条是 URL 编码的("ed2k://%7Cfile%7C..."), 竖线不还原
  // 就一个段都切不出来, 整条被判 malformed_link 拒收。只在**前缀本身**是编码形态时才做全串替换:
  // 正常链接里的 %7C 属于文件名的一部分, 应该留给下面 name 的 percent_decode 处理, 提前换成 '|'
  // 反而会多切出一段。
  std::string norm(in);
  if(norm.compare(0, 10, "ed2k://%7C")==0 || norm.compare(0, 10, "ed2k://%7c")==0){
    for(std::size_t p=norm.find('%'); p!=std::string::npos; p=norm.find('%', p+1)){
      if(p+2<norm.size() && norm[p+1]=='7' && (norm[p+2]=='C'||norm[p+2]=='c'))
        norm.replace(p, 3, 1, '|');
    }
  }
  if(std::string_view(norm).substr(0,pfx.size())!=pfx) return bad();
  auto parts=split(norm, '|');
  // parts[0]="ed2k://", parts[1]=type, ...
  if(parts.size()<2) return bad();
  const std::string& type=parts[1];
  if(type=="file"){
    // ed2k://|file|name|size|hash|[opt...]|/
    if(parts.size()<6) return bad();
    Ed2kFileLink f; f.name=sanitize_name(percent_decode(parts[2]));
    // 空名的链接没法落盘, 也没法向用户展示, 直接拒收。
    if(f.name.empty()) return bad();
    auto& szs=parts[3];
    if(std::from_chars(szs.data(),szs.data()+szs.size(),f.size).ec!=std::errc{}) return bad();
    auto h=FileHash::from_hex(parts[4]); if(!h) return bad(); f.hash=*h;
    // 从第 5 段起全是可选项; "/" 与空段(末尾 "|/" 切出来的)跳过即可。
    // (旧代码用 i+1<parts.size() 排除末段, 副作用是没有 "|/" 收尾的链接会把最后一个 p=/h= 也丢掉。)
    for(std::size_t i=5;i<parts.size();++i){
      std::string_view seg=parts[i];
      if(seg.empty() || seg=="/") continue;
      if(seg.rfind("h=",0)==0){ auto a=AICHHash::from_base32(seg.substr(2)); if(a) f.aich=*a; }
      else if(seg.rfind("s=",0)==0){ f.sources.emplace_back(seg.substr(2)); }
      else if(seg.rfind("sources,",0)==0){
        // eMule "复制含源的 ED2K 链接" 产出的直连源提示。冷门文件的链接内嵌源常常是**唯一**可用
        // 源(服务器/Kad 查无结果), 丢掉它等于任务永远停在 0 源。
        // 单条非法只跳过该条(而不是像 p= 那样整段作废): 源之间彼此独立, 一个坏条目不会让其它源
        // 错位; 若改成整条链接作废, "9 个好源 + 1 个坏源"的链接就彻底不可用了。
        for(const auto& one:split(seg.substr(8), ',')){
          if(auto ep=parse_link_endpoint(one)) f.peer_sources.push_back(std::move(*ep));
        }
      }
      else if(seg.rfind("p=",0)==0){
        // p= 是**按 part 序号排列**的 MD4 列表, 位置即语义: 中间任何一项解析失败, 其后所有 part
        // 的下标都会整体前移, 得到一份与文件不对应的 hashset —— 那比没有 hashset 危险得多(会把
        // 好数据判成坏块并反复重下)。故任一项非法即整段作废, part_hashes 保持空, 走正常的"向对端
        // 要 hashset"路径。
        std::vector<PartHash> phs; bool ok = seg.size()>2;
        for(const auto& ph:split(seg.substr(2), ':')){
          auto x=PartHash::from_hex(ph); if(!x){ ok=false; break; } phs.push_back(*x); }
        if(ok) f.part_hashes=std::move(phs);
      }
    }
    return Ed2kLink{f};
  }
  if(type=="server"){
    if(parts.size()<5) return bad();
    // host 同样可能是编码过的(整条链接被 URL 编码时点分 IP 不受影响, 但保持与 name 一致的口径)。
    auto ip=IPv4::from_dotted(percent_decode(parts[2])); if(!ip) return bad();
    ServerLink s; s.ip=*ip;
    if(std::from_chars(parts[3].data(),parts[3].data()+parts[3].size(),s.port).ec!=std::errc{}) return bad();
    return Ed2kLink{s};
  }
  if(type=="serverlist"){
    if(parts.size()<4) return bad();
    return Ed2kLink{ServerListLink{parts[2]}};
  }
  return bad();
}
std::string to_string(const Ed2kFileLink& f){
  std::string s="ed2k://|file|"; s+=percent_encode(f.name); s+='|'; s+=std::to_string(f.size); s+='|';
  s+=f.hash.to_hex(); s+='|';
  // 段序照抄 eMule 的 CreateED2kLink: p= -> h= -> sources,。
  // p= 此前完全不输出, 于是"导出/分享链接"这条路把 hashset 整份丢掉, 拿到链接的一方只能再向对端
  // 重新索要(冷门文件可能压根要不到)。
  if(!f.part_hashes.empty()){
    s+="p=";
    for(std::size_t i=0;i<f.part_hashes.size();++i){ if(i) s+=':'; s+=f.part_hashes[i].to_hex(); }
    s+='|';
  }
  if(f.aich){ s+="h="; s+=f.aich->to_base32(); s+='|'; }
  for(auto& src:f.sources){ s+="s="; s+=src; s+='|'; }
  if(!f.peer_sources.empty()){
    s+="sources,";
    for(std::size_t i=0;i<f.peer_sources.size();++i){ if(i) s+=','; s+=f.peer_sources[i]; }
    s+='|';
  }
  s+='/'; return s;
}
}
