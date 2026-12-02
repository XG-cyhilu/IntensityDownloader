#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/util/error.hpp"
namespace ed2k {
struct Ed2kFileLink {
  std::string name; std::uint64_t size=0; FileHash hash;
  std::optional<AICHHash> aich; std::vector<PartHash> part_hashes;
  // "s=" 段。eMule 链接规范里这是**备用 HTTP 源 URL**(ed2k://|file|..|s=http://host/path|/),
  // 原样保留字符串, 不做协议语义转换。
  std::vector<std::string> sources;
  // "sources,host:port[,host:port...]" 段 —— eMule "复制含源的 ED2K 链接" 产出的**直连 eD2k 对端**
  // 提示, 与上面的 s= 完全是两回事(一个是 HTTP URL, 一个是 eD2k peer), 因此必须分开存放: 混在同一
  // 个 vector 里, to_string 就只能二选一地把它们全按 s= 或全按 sources, 写出去, 生成的链接对 eMule
  // 而言是坏的。
  // 每项已规格化为 "host:port"(host 已 percent-decode, port 已校验 1..65535), 可直接被
  // session.cpp 的 parse_link_source_hint 消费。链接里可选的 :cryptopts:userhash 后缀会被校验
  // 但**不保留** —— 当前没有任何下游能用它们(链接源走的是普通明文拨号路径)。
  std::vector<std::string> peer_sources;
};
struct ServerLink { IPv4 ip; std::uint16_t port=0; };
struct ServerListLink { std::string url; };
using Ed2kLink = std::variant<Ed2kFileLink,ServerLink,ServerListLink>;
tl::expected<Ed2kLink,std::error_code> parse_link(std::string_view);
std::string to_string(const Ed2kFileLink&);
}
