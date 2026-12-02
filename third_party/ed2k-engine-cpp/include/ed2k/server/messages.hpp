#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"        // UserHash / FileHash / MD4Hash / IPv4
#include "ed2k/codec/tag.hpp"        // codec::Tag
#include "ed2k/server/opcodes.hpp"   // srvflag::* / offerfile::*
#include "ed2k/server/search_query.hpp"
#include "ed2k/share/known_file.hpp"
namespace ed2k::server {

struct LoginParams {
  UserHash user_hash;
  std::uint16_t client_port = 0;
  std::string nickname;
  std::uint32_t version = 0x3C;            // eDonkey 60
  // 服务器完全按 CT_SERVER_FLAGS 决定回给我们什么格式: 不通告能力位就被当成远古 eDonkey 客户端 ——
  // 不发 zlib 压缩包、改发老式 1 字节名 tag、不返 >4GiB 的结果、把 28 字节的大文件 GETSOURCES 当畸形包。
  // 因此默认值必须是"全都支持", 而不是 0(生产调用方从不显式设置它)。
  // 对照 aMule CServerSocket 登录固定发 CAPABLE_ZLIB|AUXPORT|NEWTAGS|UNICODE|LARGEFILES
  // (我方对应位为 srvflag::UTF8), 合起来正是下面这个 0x011d。
  std::uint32_t server_flags =
      srvflag::ZLIB | srvflag::AUXPORT | srvflag::NEWTAGS | srvflag::UTF8 | srvflag::LARGEFILES;
};

// C2S encoding: returns payload (caller sets opcode on net::Packet)
std::vector<std::byte> encode_login(const LoginParams&);
std::vector<std::byte> encode_search(const SearchExpr&);                       // = serialize_search
std::vector<std::byte> encode_get_sources(const FileHash&, std::uint64_t size);
std::vector<std::byte> encode_callback_request(std::uint32_t client_id);
std::vector<std::byte> encode_get_server_list();
// client_id/port 写在每条目的 hash 之后, 缺了整包就错位(服务器会把 tagcount 当 client_id)。
// 默认取 eMule "完整文件"哨兵, 调用方拿到登录结果后应改传真实的 client_id/tcp_port。
std::vector<std::byte> encode_offer_files(std::span<const ed2k::share::KnownFile>,
                                          std::uint32_t client_id = offerfile::COMPLETE_ID,
                                          std::uint16_t client_port = offerfile::COMPLETE_PORT);

// S2C decode structures
struct IdChange        { std::uint32_t id=0, flags=0; bool high_id() const { return id>=0x1000000u; } };
struct ServerStatus    { std::uint32_t users=0, files=0; };
struct ServerIdent     { MD4Hash hash; IPv4 ip; std::uint16_t port=0; std::string name, description; };
struct CallbackRequested{ IPv4 ip; std::uint16_t port=0; };
struct SourceEndpoint  { std::uint32_t id=0; std::uint16_t port=0;
                         bool low_id() const { return id<0x1000000u; } };
struct FoundSources    { FileHash hash; std::vector<SourceEndpoint> sources; };
struct SearchResultItem{
  FileHash hash; std::uint32_t client_id=0; std::uint16_t port=0;
  std::string name; std::uint64_t size=0;
  std::uint32_t sources=0;            // FT_SOURCES(0x15) 提取, 无 tag 时为 0
  std::uint32_t complete_sources=0;   // FT_COMPLETE_SOURCES(0x30) 提取, 无 tag 时为 0
  std::vector<codec::Tag> tags;
};

tl::expected<IdChange,std::error_code>                      decode_id_change(std::span<const std::byte>);
tl::expected<ServerStatus,std::error_code>                  decode_server_status(std::span<const std::byte>);
tl::expected<std::string,std::error_code>                   decode_server_message(std::span<const std::byte>);
tl::expected<ServerIdent,std::error_code>                   decode_server_ident(std::span<const std::byte>);
tl::expected<std::vector<std::pair<IPv4,std::uint16_t>>,std::error_code>
                                                            decode_server_list(std::span<const std::byte>);
tl::expected<CallbackRequested,std::error_code>             decode_callback_requested(std::span<const std::byte>);
tl::expected<std::vector<SearchResultItem>,std::error_code> decode_search_result(std::span<const std::byte>);
tl::expected<FoundSources,std::error_code>                  decode_found_sources(std::span<const std::byte>);
}
