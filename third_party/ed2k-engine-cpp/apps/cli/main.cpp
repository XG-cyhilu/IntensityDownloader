#ifdef _WIN32
// argv 的 ANSI->UTF-8 转换需要 CommandLineToArgvW/WideCharToMultiByte(见 main 里的注释)。
// LEAN_AND_MEAN + NOMINMAX: 挡掉 winsock1 与 min/max 宏, 它们会和 asio/std 打架。
#  define WIN32_LEAN_AND_MEAN
#  define NOMINMAX
#  include <windows.h>
#  include <shellapi.h>
#endif
#include <cstdio>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <span>
#include <string>
#include <random>
#include <string_view>
#include <vector>
#include <fstream>
#include <chrono>
#include <optional>
#include <cstddef>
#include <memory>
#include "ed2k/version.hpp"
#include "ed2k/hash/ed2k_hasher.hpp"
#include "ed2k/hash/aich_hasher.hpp"
#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/app/server_session.hpp"
#include "ed2k/infra/collection.hpp"
#include "ed2k/infra/http_download.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/infra/preferences.hpp"
#include "ed2k/infra/proxy.hpp"
#include "ed2k/infra/scheduler.hpp"
#include "ed2k/infra/statistics.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/peer/c2c_connection.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/server/connection.hpp"
#include "ed2k/server/search_query.hpp"
#include "ed2k/server/udp_connection.hpp"
#include "ed2k/share/known_file.hpp"
#include "ed2k/kad/keywords.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/kad/nodes_dat.hpp"
#include "ed2k/session/session.hpp"
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
namespace asio = boost::asio;
using namespace ed2k;
static constexpr std::size_t k_kad_bootstrap_seed_limit = 256;
static constexpr std::chrono::milliseconds k_kad_bootstrap_timeout{1500};
static constexpr std::chrono::milliseconds k_kad_request_timeout{60000};
static int usage(){ std::puts("usage: ed2k-tool hash <file> [--aich] [--red]\n"
  "       ed2k-tool [--config <preferences.dat>] [--ipfilter <ipfilter.dat>] [--proxy <uri>] [--obfuscation]\n"
  "                 [--diag[:trace|debug|info|warn|error]] <command> ...\n"
  "       ed2k-tool serverlist <server.met>\n"
  "       ed2k-tool parse <ed2k-link>\n"
  "       ed2k-tool login <server.met> [--ip:x.x.x.x] [--port:n]\n"
  "       ed2k-tool get-serverlist <server.met>\n"
  "       ed2k-tool search <server.met> <keyword>\n"
  "       ed2k-tool search-udp <server.met> <keyword> [--timeout:ms]\n"
  "       ed2k-tool session-search <keyword> [--server:server.met] [--data-dir:PATH] [--timeout:SECONDS]\n"
  "       ed2k-tool sources <server.met> <ed2k-link>\n"
  "       ed2k-tool sources-udp <server.met> <ed2k-link> [--timeout:ms]\n"
  "       ed2k-tool publish <dir> [--server:server.met] [--ip:x.x.x.x] [--port:n]\n"
  "       ed2k-tool comment <ed2k-link> --rating:n --comment:text [--peer:ip:port] [--peer-hash:32hex]\n"
  "       ed2k-tool ipfilter <ipfilter.dat> [--block-check:ip] [--level:n]\n"
  "       ed2k-tool config <preferences.dat> [--set:key=value]\n"
  "       ed2k-tool stats <statistics.dat>\n"
  "       ed2k-tool collection list <collection> | collection create <collection> <ed2k-link>...\n"
  "       ed2k-tool schedule list <rules.txt> | schedule add <rules.txt> <rule>\n"
  "       ed2k-tool update-serverlist <url> <dest>\n"
  "       ed2k-tool kad-bootstrap <nodes.dat>\n"
  "       ed2k-tool kad-search <nodes.dat> <keyword>\n"
  "       ed2k-tool kad-find-sources <nodes.dat> <ed2k-link>\n"
  "       ed2k-tool kad-publish <nodes.dat> <dir> [--port:n]\n"
  "       ed2k-tool download <ed2k-link> [--out:PATH] [--server:server.met] [--nodes:nodes.dat]\n"
  "       ed2k-tool session-download <ed2k-link> [--out:DIR] [--server:server.met] [--nodes:nodes.dat]\n"
  "                 [--data-dir:PATH] [--timeout:SECONDS] [--pause-at:PERCENT] [--resume-after:SECONDS]\n"
  "                 [--peer-reask-ms:MS]\n"
  "\n"
  "  --diag[:level]  print engine diagnostic events to stderr (default level: debug).\n"
  "                  Lines look like: <ms> <LEVEL> [<category>] <message>, where category is\n"
  "                  one of server/peer/download/kad/sx/queue. Use debug to trace why a\n"
  "                  download stalls (per-source lifecycle), trace for per-block detail.\n"
  "\n"
  "  session-download runs the download through ed2k::session::Session -- the very object the\n"
  "                  GDownload desktop app drives. Prefer it over `download` for end-to-end\n"
  "                  checks: `download` (app::download_link) has no multi-server UDP\n"
  "                  GLOBGETSOURCES2 leg, so it sees far fewer HighID candidates than the\n"
  "                  product path does.\n"
  "    --out:DIR         save directory, created if missing (default: current directory). The session\n"
  "                      always names the file after the link, so there is no way to rename it here;\n"
  "                      a path ending in the link's own file name is accepted and its parent used.\n"
  "    --server/--nodes  copied into the data dir, which is where the session reads them from.\n"
  "                      --nodes also switches Kad on.\n"
  "    --data-dir:PATH   session data dir (default ./.ed2k-tool-data): server.met, nodes.dat and the\n"
  "                      persistent user_hash.dat live here.\n"
  "    --timeout:SECONDS give up after this long (default 300). Session itself never times a task\n"
  "                      out; this bound is CLI-side only.\n"
  "    --pause-at:PERCENT pause once progress reaches PERCENT, resume --resume-after:SECONDS later\n"
  "                      (default 5). Exercises the session-scoped anti-ban ledger; watch it with\n"
  "                      --diag:debug (category `queue`).\n"
  "    --peer-reask-ms:MS override the anti-ban re-request interval. TESTS ONLY -- anything below\n"
  "                      590000 gets us banned by real eMule/aMule peers."); return 2; }
static std::vector<std::byte> read_all(const char* p){
  std::ifstream f(p,std::ios::binary); std::vector<std::byte> v;
  f.seekg(0,std::ios::end); auto n=f.tellg(); f.seekg(0);
  if(n>0){ v.resize(std::size_t(n)); f.read(reinterpret_cast<char*>(v.data()),n); } return v;
}
static bool write_all_bytes(const std::filesystem::path& path, std::span<const std::byte> bytes){
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if(!f) return false;
  f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  return static_cast<bool>(f);
}
static std::string read_text_file(const std::filesystem::path& path){
  std::ifstream f(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}
static bool write_text_file(const std::filesystem::path& path, std::string_view text, bool append = false){
  std::ofstream f(path, std::ios::binary | (append ? std::ios::app : std::ios::trunc));
  if(!f) return false;
  f.write(text.data(), static_cast<std::streamsize>(text.size()));
  return static_cast<bool>(f);
}
static std::string hex_bytes(std::span<const std::byte> data){
  static constexpr char d[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for(auto b : data){
    auto v = std::to_integer<unsigned>(b);
    out.push_back(d[(v >> 4) & 0x0f]);
    out.push_back(d[v & 0x0f]);
  }
  return out;
}
static std::optional<std::pair<IPv4, std::uint16_t>> parse_peer(std::string_view s){
  auto colon = s.rfind(':');
  if(colon == std::string_view::npos) return std::nullopt;
  auto ip = IPv4::from_dotted(s.substr(0, colon));
  if(!ip) return std::nullopt;
  return std::pair{*ip, static_cast<std::uint16_t>(std::stoi(std::string(s.substr(colon + 1))))};
}
static ed2k::UserHash cli_user_hash();
static ed2k::peer::HelloInfo cli_hello(
    ed2k::peer::ObfuscationPolicy policy = ed2k::peer::ObfuscationPolicy::disabled){
  ed2k::peer::HelloInfo h;
  h.nickname = "ed2k-tool";
  h.version = 0x3C;
  h.port = 4662;
  h.user_hash = cli_user_hash();
  h.supports_obfuscation = policy != ed2k::peer::ObfuscationPolicy::disabled;
  h.requests_obfuscation = policy != ed2k::peer::ObfuscationPolicy::disabled;
  h.requires_obfuscation = policy == ed2k::peer::ObfuscationPolicy::required;
  return h;
}
static ed2k::UserHash cli_user_hash(){
  // 每进程随机 + eMule 客户端标记字节(bytes[5]=0x0E, bytes[14]=0x6F, 与 aMule
  // CreateUserHash 一致)。旧实现是全球固定值且无标记 —— 所有实例共享同一身份,
  // 远端 credit/队列记录互相污染, 且缺标记会被当作古董 eDonkey 客户端降级处理。
  static const ed2k::UserHash h = []{
    std::array<std::byte,16> b{};
    std::random_device rd;
    for(auto& x : b) x = static_cast<std::byte>(rd() & 0xFF);
    b[5]  = std::byte{0x0E};
    b[14] = std::byte{0x6F};
    return ed2k::UserHash::from_bytes(b);
  }();
  return h;
}
static ed2k::kad::KadID kad_id_from_hash(const ed2k::FileHash& hash){
  return ed2k::kad::KadID::from_bytes(hash.bytes());
}
static ed2k::kad::KadID cli_kad_user_hash(){
  auto hash = cli_user_hash();
  return ed2k::kad::KadID::from_bytes(hash.bytes());
}
static ed2k::server::LoginParams cli_login_params(const ed2k::infra::Preferences& prefs){
  ed2k::server::LoginParams p;
  p.nickname = prefs.nickname;
  p.client_port = prefs.tcp_port;
  p.user_hash = cli_user_hash();
  return p;
}
static ed2k::peer::ObfuscationPolicy cli_obfuscation_policy(const ed2k::infra::Preferences& prefs) {
  if(prefs.require_obfuscation) return ed2k::peer::ObfuscationPolicy::required;
  if(prefs.enable_obfuscation && prefs.request_obfuscation)
    return ed2k::peer::ObfuscationPolicy::preferred;
  return ed2k::peer::ObfuscationPolicy::disabled;
}
static ed2k::kad::KadNetworkOptions cli_kad_options(
    std::uint16_t tcp_port,
    std::shared_ptr<const ed2k::infra::IPFilter> ip_filter = nullptr,
    std::uint8_t ip_filter_level = 127){
  auto user_hash = cli_user_hash();
  return ed2k::kad::KadNetworkOptions{
    .id = ed2k::kad::KadID::from_user_hash(user_hash, 1),
    .ip = ed2k::IPv4::from_dotted("0.0.0.0").value(),
    .tcp_port = tcp_port,
    .version = ed2k::kad::kad2_version,
    .user_hash = ed2k::kad::KadID::from_bytes(user_hash.bytes()),
    .ip_filter = std::move(ip_filter),
    .ip_filter_level = ip_filter_level,
  };
}
static codec::Tag kad_int_tag(std::uint8_t name_id, std::uint64_t value){
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = value;
  return tag;
}
static codec::Tag kad_string_tag(std::uint8_t name_id, std::string value){
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = std::move(value);
  return tag;
}
static ed2k::kad::KadSearchEntry kad_file_entry(const ed2k::share::KnownFile& file){
  return ed2k::kad::KadSearchEntry{
    .answer_id = kad_id_from_hash(file.hash),
    .tags = {
      kad_string_tag(ed2k::kad::tag::filename, file.name),
      kad_int_tag(ed2k::kad::tag::file_size, file.size),
    },
  };
}
static ed2k::kad::KadSearchEntry kad_source_entry(const ed2k::share::KnownFile& file,
                                                  std::uint16_t tcp_port,
                                                  std::uint16_t udp_port){
  return ed2k::kad::KadSearchEntry{
    .answer_id = cli_kad_user_hash(),
    .tags = {
      kad_int_tag(ed2k::kad::tag::source_type, 1),
      kad_int_tag(ed2k::kad::tag::source_port, tcp_port),
      kad_int_tag(ed2k::kad::tag::source_udp_port, udp_port),
      kad_int_tag(ed2k::kad::tag::file_size, file.size),
    },
  };
}
static bool parse_bool_arg(std::string_view value){
  return value == "1" || value == "true" || value == "yes" || value == "on";
}
static bool apply_preference_set(ed2k::infra::Preferences& prefs, std::string_view assignment){
  auto eq = assignment.find('=');
  if(eq == std::string_view::npos) return false;
  auto key = assignment.substr(0, eq);
  auto value = assignment.substr(eq + 1);
  auto number = [&] { return static_cast<std::uint32_t>(std::stoul(std::string(value))); };
  if(key == "nickname") prefs.nickname = std::string(value);
  else if(key == "tcp_port") prefs.tcp_port = static_cast<std::uint16_t>(number());
  else if(key == "udp_port") prefs.udp_port = static_cast<std::uint16_t>(number());
  else if(key == "server_udp_port") prefs.server_udp_port = static_cast<std::uint16_t>(number());
  else if(key == "upload_limit_bps") prefs.upload_limit_bps = number();
  else if(key == "download_limit_bps") prefs.download_limit_bps = number();
  else if(key == "upload_slots") prefs.upload_slots = number();
  else if(key == "max_connections") prefs.max_connections = number();
  else if(key == "max_sources_per_file") prefs.max_sources_per_file = number();
  else if(key == "ip_filter_level") prefs.ip_filter_level = static_cast<std::uint8_t>(number());
  else if(key == "incoming_dir") prefs.incoming_dir = std::string(value);
  else if(key == "temp_dir") prefs.temp_dir = std::string(value);
  else if(key == "server_met_path") prefs.server_met_path = std::string(value);
  else if(key == "nodes_dat_path") prefs.nodes_dat_path = std::string(value);
  else if(key == "ipfilter_dat_path") prefs.ipfilter_dat_path = std::string(value);
  else if(key == "enable_kad") prefs.enable_kad = parse_bool_arg(value);
  else if(key == "enable_ip_filter") prefs.enable_ip_filter = parse_bool_arg(value);
  else if(key == "enable_obfuscation") prefs.enable_obfuscation = parse_bool_arg(value);
  else if(key == "request_obfuscation") prefs.request_obfuscation = parse_bool_arg(value);
  else if(key == "require_obfuscation") prefs.require_obfuscation = parse_bool_arg(value);
  else return false;
  return true;
}
struct CliGlobals {
  std::optional<std::filesystem::path> config_path;
  std::optional<std::filesystem::path> ipfilter_path;
  std::optional<ed2k::infra::ProxyConfig> proxy;
  bool obfuscation = false;
  // --diag / --diag:level。诊断事件打到 **stderr**(不是 stdout): 各命令的结果全部走 stdout,
  // 混在一起会破坏 `ed2k-tool ... > out.txt` 这类用法, 也让 download 的进度条(同样是 stderr)
  // 与事件流保持在同一路。默认级别取 debug 而非 info —— 会特意加 --diag 的场合就是在排查,
  // info 太粗(只有里程碑, 看不到逐个源的去向)。
  bool diag = false;
  ed2k::DiagLevel diag_level = ed2k::DiagLevel::debug;
  bool valid = true;
  std::vector<std::string> args;
};

// 构造 CLI 的诊断落点: 事件按 "<自进程启动的毫秒> <LEVEL> [<category>] <message>" 一行写 stderr。
// 相对时间戳而非墙钟: 排查看的是"第几秒发生了什么"以及各阶段间隔, 相对值直接可读且与日志里
// 其它耗时数字(setup race won ... after Nms)同一坐标系。
// 满足 DiagFn 契约: 不抛异常(fprintf/fflush 不抛)、不回调引擎、尽快返回。
// 回调本体单独拆出来: app::DownloadOpts::diag 要的是 DiagSink(自带级别), 而
// session::SessionConfig 要的是裸 DiagFn + 独立的 diag_level 字段(见 session.hpp), 两条路都得用
// 同一份格式化逻辑。空回调(未加 --diag)一律返回空 function, 由消费方退化为完全关闭。
static ed2k::DiagFn make_cli_diag_fn(const CliGlobals& g){
  if(!g.diag) return {};
  const auto t0 = std::chrono::steady_clock::now();
  return [t0](ed2k::DiagLevel level, std::string_view category, std::string message){
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
    std::fprintf(stderr, "%8lld %-5s [%.*s] %s\n", static_cast<long long>(ms),
                 ed2k::to_string(level), static_cast<int>(category.size()), category.data(),
                 message.c_str());
    std::fflush(stderr);
  };
}
static ed2k::DiagSink make_cli_diag(const CliGlobals& g){
  if(!g.diag) return {};
  return ed2k::DiagSink(make_cli_diag_fn(g), g.diag_level);
}
static CliGlobals parse_cli_globals(int argc, char** argv){
  CliGlobals out;
  for(int i=1;i<argc;++i){
    std::string a=argv[i];
    if(a=="--config"){
      if(i+1>=argc){ out.valid=false; return out; }
      out.config_path = argv[++i];
    } else if(a.rfind("--config:",0)==0) {
      out.config_path = a.substr(9);
    } else if(a=="--ipfilter"){
      if(i+1>=argc){ out.valid=false; return out; }
      out.ipfilter_path = argv[++i];
    } else if(a.rfind("--ipfilter:",0)==0) {
      out.ipfilter_path = a.substr(11);
    } else if(a=="--proxy"){
      if(i+1>=argc){ out.valid=false; return out; }
      auto parsed = ed2k::infra::ProxyConfig::parse(argv[++i]);
      if(!parsed){ out.valid=false; return out; }
      out.proxy = *parsed;
    } else if(a.rfind("--proxy:",0)==0) {
      auto parsed = ed2k::infra::ProxyConfig::parse(a.substr(8));
      if(!parsed){ out.valid=false; return out; }
      out.proxy = *parsed;
    } else if(a=="--obfuscation") {
      out.obfuscation = true;
    } else if(a=="--diag") {
      out.diag = true;
    } else if(a.rfind("--diag:",0)==0) {
      // 级别名不认识时按 usage 处理, 而不是静默退回默认 —— 静默退回会让 `--diag:dbg` 这种
      // 手误变成"日志比预期少", 排查时最不该出现的就是这种沉默。
      const auto name = a.substr(7);
      if(ed2k::parse_diag_level(name, ed2k::DiagLevel::off) == ed2k::DiagLevel::off && name != "off"){
        out.valid = false; return out;
      }
      out.diag = true;
      out.diag_level = ed2k::parse_diag_level(name, ed2k::DiagLevel::debug);
    } else {
      out.args.push_back(std::move(a));
    }
  }
  return out;
}
static bool looks_like_option(std::string_view text){
  return text.rfind("--", 0) == 0;
}
// "--flag:123" 的整数取值。非法/越界/带尾随垃圾一律返回 nullopt, 由调用方明确报错 ——
// 静默退回默认值会让 `--timeout:30s` 这种手误变成"参数没生效", 排查时最不该出现的就是沉默。
static std::optional<long long> parse_int_option(std::string_view value){
  long long out = 0;
  const char* first = value.data();
  const char* last = first + value.size();
  auto [ptr, ec] = std::from_chars(first, last, out);
  if(ec != std::errc{} || ptr != last) return std::nullopt;
  return out;
}
// 任务状态名。与桌面 Ed2kDownloadManager::TaskStateToString 用同一套字符串, 便于把 CLI 输出
// 与 gdownload.log 直接对照。
static const char* session_state_name(ed2k::session::TaskState state){
  using ed2k::session::TaskState;
  switch(state){
    case TaskState::queued:      return "queued";
    case TaskState::connecting:  return "connecting";
    case TaskState::downloading: return "downloading";
    case TaskState::paused:      return "paused";
    case TaskState::completed:   return "completed";
    case TaskState::failed:      return "failed";
    case TaskState::cancelled:   return "cancelled";
  }
  return "unknown";
}
// 持久 UserHash: 桌面端把它存在 <data_dir>/user_hash.dat 并跨启动复用(见 GDownload 的
// browser_manager.cxx: 随机 16 字节 + eMule 标记字节, 写文件, 传给 SessionConfig::user_hash)。
// session-download 照做而不是直接用 cli_user_hash() 的进程内随机值 —— 远端按 UserHash 记上传
// 队列等待与 credit, 同一个 IP 每跑一次就换一个身份正是 eMule/aMule 判定"身份跳变"的封禁条件,
// 而这条命令的用途恰恰是反复跑同一条链接做验证。
// 生成逻辑复用 cli_user_hash()(已含 bytes[5]=0x0E / bytes[14]=0x6F 标记字节), 只是把结果落盘;
// 读写失败退化为进程内随机值(仅提示, 不影响下载)。
static ed2k::UserHash session_user_hash(const std::filesystem::path& data_dir){
  const auto path = data_dir / "user_hash.dat";
  auto text = read_text_file(path);
  while(!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  if(auto parsed = ed2k::UserHash::from_hex(text)) return *parsed;
  auto fresh = cli_user_hash();
  if(!write_text_file(path, fresh.to_hex())){
    std::fprintf(stderr, "warning: cannot persist user hash to %s; identity changes every run\n",
                 path.string().c_str());
  }
  return fresh;
}
static std::string join_args(char** argv, int first, int argc){
  std::string out;
  for(int i=first;i<argc;++i){
    if(i != first) out.push_back(' ');
    out += argv[i];
  }
  return out;
}
static tl::expected<ed2k::infra::Preferences, std::error_code>
load_cli_preferences(const CliGlobals& globals){
  auto prefs = ed2k::infra::Preferences::defaults();
  if(globals.config_path && std::filesystem::exists(*globals.config_path)){
    auto loaded = ed2k::infra::Preferences::load(*globals.config_path);
    if(!loaded) return tl::unexpected(loaded.error());
    prefs = std::move(*loaded);
  }
  if(globals.obfuscation){
    prefs.enable_obfuscation = true;
    prefs.request_obfuscation = true;
  }
  return prefs;
}
static tl::expected<std::shared_ptr<const ed2k::infra::IPFilter>, std::error_code>
load_cli_ip_filter(const CliGlobals& globals, const ed2k::infra::Preferences& prefs){
  std::optional<std::filesystem::path> path = globals.ipfilter_path;
  if(!path && prefs.enable_ip_filter && !prefs.ipfilter_dat_path.empty() &&
     std::filesystem::exists(prefs.ipfilter_dat_path)){
    path = prefs.ipfilter_dat_path;
  }
  if(!path) return std::shared_ptr<const ed2k::infra::IPFilter>{};
  auto filter = ed2k::infra::IPFilter::load(*path);
  if(!filter) return tl::unexpected(filter.error());
  return std::make_shared<ed2k::infra::IPFilter>(std::move(*filter));
}
static tl::expected<std::vector<ed2k::kad::Contact>, std::error_code>
load_kad_nodes(const char* path){
  return ed2k::kad::parse_nodes_dat(read_all(path));
}
static asio::awaitable<tl::expected<void, std::error_code>>
bootstrap_if_needed(ed2k::kad::KadNetwork& network,
                    const std::vector<ed2k::kad::Contact>& contacts,
                    std::chrono::milliseconds timeout){
  if(contacts.empty()) co_return tl::expected<void, std::error_code>{};
  const auto seed_count = std::min(contacts.size(), k_kad_bootstrap_seed_limit);
  co_return co_await network.bootstrap(std::span<const ed2k::kad::Contact>(contacts.data(), seed_count), timeout);
}
#ifdef _WIN32
// Windows 下 main 的 argv 是**ANSI 代码页**(中文环境常见 GBK)编码的, 而 eD2k 线协议里的字符串
// 一律 UTF-8。把 argv 的字节原样塞进搜索请求, 中文关键词到服务器就是乱码, 结果恒为空: 实测
// `ed2k-tool search server.met 教程` -> 0 条, 同一个关键词按 UTF-8 发出去, 单台服务器就回 18 条。
// GDownload 走 QString::toStdString()(即 toUtf8), 本来就是 UTF-8, 不受这条影响 —— 这纯粹是 CLI
// 入口的缺陷。但 CLI 同时是排查工具, 带着它去比对"为什么我们搜不到"只会得出错误结论, 必须修。
// 从宽字符命令行重建一份 UTF-8 argv, 之后所有代码路径照旧按 std::string(UTF-8) 处理。
static std::vector<std::string> utf8_args_from_command_line(){
  std::vector<std::string> out;
  int n = 0;
  wchar_t** wargv = ::CommandLineToArgvW(::GetCommandLineW(), &n);
  if(!wargv) return out;
  for(int i = 0; i < n; ++i){
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
    if(len <= 1){ out.emplace_back(); continue; }
    std::string s(static_cast<std::size_t>(len - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), len, nullptr, nullptr);
    out.push_back(std::move(s));
  }
  ::LocalFree(wargv);
  return out;
}
#endif

int main(int argc,char** argv){
#ifdef _WIN32
  // 必须在 parse_cli_globals 之前替换: --config/--ipfilter 的路径同样可能含非 ASCII 字符。
  auto utf8_argv_storage = utf8_args_from_command_line();
  std::vector<char*> utf8_argv_ptrs;
  if(static_cast<int>(utf8_argv_storage.size()) == argc){
    for(auto& a : utf8_argv_storage) utf8_argv_ptrs.push_back(a.data());
    argv = utf8_argv_ptrs.data();
  }
  // 控制台按 UTF-8 输出, 否则上面修好的 UTF-8 结果打到 GBK 终端上仍是乱码, 等于没修。
  ::SetConsoleOutputCP(CP_UTF8);
#endif
  auto globals = parse_cli_globals(argc, argv);
  if(!globals.valid) return usage();
  std::vector<std::string> arg_storage = std::move(globals.args);
  std::vector<char*> arg_ptrs;
  arg_ptrs.push_back(argv[0]);
  for(auto& arg : arg_storage) arg_ptrs.push_back(arg.data());
  argc = static_cast<int>(arg_ptrs.size());
  argv = arg_ptrs.data();
  if(argc<2) return usage();
  std::string cmd=argv[1];
  auto startup_prefs = load_cli_preferences(globals);
  if(!startup_prefs){ std::printf("error: %s\n", startup_prefs.error().message().c_str()); return 1; }
  if(cmd=="hash"){
    if(argc<3) return usage();
    bool red=false, aich=false;
    for(int i=3;i<argc;++i){ std::string a=argv[i]; if(a=="--red")red=true; else if(a=="--aich")aich=true; }
    auto r=hash_file(argv[2], red?HashVariant::Red:HashVariant::Blue);
    if(!r){ std::printf("error: %s\n", r.error().message().c_str()); return 1; }
    Ed2kFileLink link; link.name=argv[2];
    { std::error_code ec; link.size=std::filesystem::file_size(argv[2],ec); }
    link.hash=r->file_hash;
    if(aich){ auto a=aich_hash_file(argv[2]); if(a) link.aich=*a; }
    std::printf("%s\n", to_string(link).c_str());
    return 0;
  }
  if(cmd=="serverlist"){
    if(argc<3) return usage();
    auto bytes=read_all(argv[2]);
    auto list=parse_server_met(bytes);
    if(!list){ std::printf("error: %s\n", list.error().message().c_str()); return 1; }
    std::printf("%-22s %-6s %-8s %s\n","IP","PORT","MAXUSER","NAME");
    for(auto& s:list->servers)
      std::printf("%-22s %-6u %-8u %s\n",(s.ip.to_dotted()).c_str(),s.port,s.max_users,s.name.c_str());
    std::printf("(%zu servers)\n", list->servers.size());
    return 0;
  }
  if(cmd=="get-serverlist"){
    if(argc<3) return usage();
    const std::filesystem::path met_path = argv[2];
    auto metbytes = read_all(argv[2]);
    auto existing = parse_server_met(metbytes);
    if(!existing){ std::printf("error: %s\n", existing.error().message().c_str()); return 1; }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt;
    auto p = cli_login_params(*startup_prefs);
    std::optional<std::vector<std::pair<IPv4, std::uint16_t>>> fetched;
    int rc = 0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto login = co_await ed2k::app::login_with_rotation(
        rt.executor(), metbytes, std::nullopt, p,
        std::chrono::milliseconds(startup_prefs->connect_timeout_ms),
        globals.proxy, *global_filter, startup_prefs->ip_filter_level);
      if(!login){
        std::printf("error: %s\n", login.error().message().c_str());
        rc = 1;
        rt.stop();
        co_return;
      }
      auto list = co_await login->conn.get_server_list(std::chrono::milliseconds(startup_prefs->connect_timeout_ms));
      login->conn.close();
      if(!list){
        std::printf("error: %s\n", list.error().message().c_str());
        rc = 1;
      } else {
        fetched = std::move(*list);
      }
      rt.stop();
      co_return;
    }, asio::detached);
    rt.run();
    if(rc != 0 || !fetched) return 1;
    auto merged = merge_server_list(std::move(*existing), std::span<const std::pair<IPv4, std::uint16_t>>(*fetched));
    auto out = write_server_met(merged);
    if(!write_all_bytes(met_path, out)){ std::printf("error: io error\n"); return 1; }
    std::printf("updated %s (%zu servers)\n", met_path.string().c_str(), merged.servers.size());
    return 0;
  }
  if(cmd=="parse"){
    if(argc<3) return usage();
    auto r=parse_link(argv[2]);
    if(!r){ std::printf("error: %s\n", r.error().message().c_str()); return 1; }
    if(auto* f=std::get_if<Ed2kFileLink>(&*r))
      std::printf("file: name=%s size=%llu hash=%s aich=%s sources=%zu\n",
        f->name.c_str(),(unsigned long long)f->size,f->hash.to_hex().c_str(),
        f->aich?f->aich->to_base32().c_str():"-", f->sources.size());
    else if(auto* s=std::get_if<ServerLink>(&*r))
      std::printf("server: %s:%u\n", s->ip.to_dotted().c_str(), s->port);
    else if(auto* sl=std::get_if<ServerListLink>(&*r))
      std::printf("serverlist: %s\n", sl->url.c_str());
    return 0;
  }
  if(cmd=="ipfilter"){
    if(argc<3 && !globals.ipfilter_path) return usage();
    std::filesystem::path path;
    int option_start = 3;
    if(globals.ipfilter_path && (argc<3 || looks_like_option(argv[2]))){
      path = *globals.ipfilter_path;
      option_start = 2;
    } else {
      path = argv[2];
    }
    auto filter = ed2k::infra::IPFilter::load(path);
    if(!filter){ std::printf("error: %s\n", filter.error().message().c_str()); return 1; }
    std::optional<IPv4> check_ip;
    std::uint8_t level = 127;
    for(int i=option_start;i<argc;++i){
      std::string a=argv[i];
      if(a.rfind("--block-check:",0)==0){
        auto ip = IPv4::from_dotted(a.substr(14));
        if(!ip){ std::printf("error: invalid block-check ip\n"); return 1; }
        check_ip = *ip;
      } else if(a.rfind("--level:",0)==0){
        auto v = std::stoul(a.substr(8));
        if(v > 255){ std::printf("error: level must be 0..255\n"); return 1; }
        level = static_cast<std::uint8_t>(v);
      }
    }
    if(check_ip){
      std::printf("%s: %s\n", check_ip->to_dotted().c_str(),
                  filter->blocked(*check_ip, level) ? "blocked" : "allowed");
    } else {
      std::printf("ipfilter ranges: %zu\n", filter->ranges().size());
    }
    return 0;
  }
  if(cmd=="config"){
    if(argc<3 && !globals.config_path) return usage();
    std::filesystem::path path;
    int option_start = 3;
    if(globals.config_path && (argc<3 || looks_like_option(argv[2]))){
      path = *globals.config_path;
      option_start = 2;
    } else {
      path = argv[2];
    }
    ed2k::infra::Preferences prefs = ed2k::infra::Preferences::defaults();
    if(std::filesystem::exists(path)){
      auto loaded = ed2k::infra::Preferences::load(path);
      if(!loaded){ std::printf("error: %s\n", loaded.error().message().c_str()); return 1; }
      prefs = std::move(*loaded);
    }
    bool changed = false;
    for(int i=option_start;i<argc;++i){
      std::string a=argv[i];
      if(a.rfind("--set:",0)==0){
        if(!apply_preference_set(prefs, a.substr(6))){
          std::printf("error: invalid preference assignment\n");
          return 1;
        }
        changed = true;
      }
    }
    if(changed){
      auto saved = prefs.save(path);
      if(!saved){ std::printf("error: %s\n", saved.error().message().c_str()); return 1; }
    }
    std::printf("nickname=%s tcp=%u udp=%u kad=%d ipfilter_level=%u\n",
                prefs.nickname.c_str(), prefs.tcp_port, prefs.udp_port,
                prefs.enable_kad ? 1 : 0, prefs.ip_filter_level);
    return 0;
  }
  if(cmd=="collection"){
    if(argc<4) return usage();
    std::string sub = argv[2];
    const std::filesystem::path path = argv[3];
    if(sub=="create"){
      if(argc<5) return usage();
      ed2k::infra::Collection collection;
      for(int i=4;i<argc;++i){
        auto parsed = parse_link(argv[i]);
        if(!parsed){ std::printf("error: %s\n", parsed.error().message().c_str()); return 1; }
        auto* file = std::get_if<Ed2kFileLink>(&*parsed);
        if(!file){ std::printf("error: not a file link\n"); return 1; }
        collection.files.push_back(*file);
      }
      if(!write_text_file(path, ed2k::infra::write_collection_text(collection))){
        std::printf("error: io error\n");
        return 1;
      }
      std::printf("collection files=%zu\n", collection.files.size());
      return 0;
    }
    if(sub=="list"){
      auto text = read_text_file(path);
      auto collection = ed2k::infra::parse_collection_text(text);
      if(!collection){
        auto bytes = read_all(path.string().c_str());
        collection = ed2k::infra::parse_collection_binary(bytes);
      }
      if(!collection){ std::printf("error: %s\n", collection.error().message().c_str()); return 1; }
      for(const auto& file : collection->files) std::printf("%s\n", to_string(file).c_str());
      std::printf("(%zu files)\n", collection->files.size());
      return 0;
    }
    return usage();
  }
  if(cmd=="schedule"){
    if(argc<4) return usage();
    std::string sub = argv[2];
    const std::filesystem::path path = argv[3];
    if(sub=="add"){
      if(argc<5) return usage();
      auto rule = join_args(argv, 4, argc);
      auto parsed = ed2k::infra::SchedulerRule::parse(rule);
      if(!parsed){ std::printf("error: %s\n", parsed.error().message().c_str()); return 1; }
      if(!write_text_file(path, rule + "\n", true)){
        std::printf("error: io error\n");
        return 1;
      }
      std::printf("schedule added\n");
      return 0;
    }
    if(sub=="list"){
      auto text = read_text_file(path);
      std::printf("%s", text.c_str());
      return 0;
    }
    return usage();
  }
  if(cmd=="update-serverlist"){
    if(argc<4) return usage();
    ed2k::net::IoRuntime rt;
    int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::infra::HTTPDownload http(rt.executor());
      auto r = co_await http.fetch(argv[2], argv[3], std::chrono::milliseconds(15000));
      if(!r){ std::printf("error: %s\n", r.error().message().c_str()); rc=1; }
      else std::printf("updated %s\n", argv[3]);
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="stats"){
    if(argc<3) return usage();
    auto stats = ed2k::infra::Statistics::load(argv[2]);
    if(!stats){ std::printf("error: %s\n", stats.error().message().c_str()); return 1; }
    const auto& s = stats->cumulative();
    std::printf("uploaded=%llu downloaded=%llu server_connections=%llu failed_connections=%llu kad_packets=%llu sources=%llu files=%llu\n",
                static_cast<unsigned long long>(s.uploaded_bytes),
                static_cast<unsigned long long>(s.downloaded_bytes),
                static_cast<unsigned long long>(s.server_connections),
                static_cast<unsigned long long>(s.failed_connections),
                static_cast<unsigned long long>(s.kad_packets_sent),
                static_cast<unsigned long long>(s.sources_seen),
                static_cast<unsigned long long>(s.files_completed));
    return 0;
  }
  if(cmd=="login"){
    if(argc<3) return usage();
    std::optional<ed2k::app::ServerTarget> ov;
    std::string metpath = argv[2];
    for(int i=3;i<argc;++i){ std::string a=argv[i]; if(a.rfind("--ip:",0)==0){ auto ip=IPv4::from_dotted(a.substr(4)); if(ip){ ed2k::app::ServerTarget t; t.ip=*ip; ov=t; } } else if(a.rfind("--port:",0)==0 && ov){ ov->port=std::uint16_t(std::stoi(a.substr(7))); } }
    auto metbytes = read_all(metpath.c_str());
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt;
    auto p = cli_login_params(*startup_prefs);
    std::optional<ed2k::server::LoginResult> res;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto r = co_await ed2k::app::login_with_rotation(
        rt.executor(), metbytes, ov, p,
        std::chrono::milliseconds(startup_prefs->connect_timeout_ms),
        globals.proxy, *global_filter, startup_prefs->ip_filter_level);
      if(r) res = r->result;
      else std::printf("error: %s\n", r.error().message().c_str());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run();
    if(!res) return 1;
    std::printf("client_id=0x%08X high_id=%d flags=0x%X\n", res->client_id, res->high_id?1:0, res->flags);
    return 0;
  }
  if(cmd=="search"){
    if(argc<4) return usage();
    auto metbytes = read_all(argv[2]);
    std::string kw = argv[3];
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt;
    int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto lg = co_await ed2k::app::login_with_rotation(
        rt.executor(), metbytes, std::nullopt, cli_login_params(*startup_prefs),
        std::chrono::milliseconds(startup_prefs->connect_timeout_ms),
        globals.proxy, *global_filter, startup_prefs->ip_filter_level);
      if(!lg){ std::printf("error: %s\n", lg.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto sr = co_await lg->conn.search(ed2k::server::parse_keyword_query(kw),
                                         std::chrono::milliseconds(15000));
      if(!sr){ std::printf("error: %s\n", sr.error().message().c_str()); rc=1; rt.stop(); co_return; }
      for(const auto& it : *sr)
        std::printf("%s  %12llu  %s\n", it.hash.to_hex().c_str(), (unsigned long long)it.size, it.name.c_str());
      std::printf("(%zu results)\n", sr->size());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="sources"){
    if(argc<4) return usage();
    auto metbytes = read_all(argv[2]);
    auto pl = parse_link(argv[3]);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto lg = co_await ed2k::app::login_with_rotation(
        rt.executor(), metbytes, std::nullopt, cli_login_params(*startup_prefs),
        std::chrono::milliseconds(startup_prefs->connect_timeout_ms),
        globals.proxy, *global_filter, startup_prefs->ip_filter_level);
      if(!lg){ std::printf("error: %s\n", lg.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto gs = co_await lg->conn.get_sources(f->hash, f->size, std::chrono::milliseconds(15000));
      if(!gs){ std::printf("error: %s\n", gs.error().message().c_str()); rc=1; rt.stop(); co_return; }
      for(const auto& s : gs->sources)
        std::printf("%s  id=0x%08X  port=%u  %s\n", IPv4::from_wire(s.id).to_dotted().c_str(), s.id, s.port, s.low_id()?"LowID":"HighID");
      std::printf("(%zu sources)\n", gs->sources.size());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  // 诊断: 逐台服务器发 UDP GLOBSEARCHREQ2, 打印每台各自返回多少条、其中多少是新的, 以及并集。
  // 与 sources-udp 同一存在理由, 只是换成搜索索引: eD2k 每台服务器的**文件名索引**同样互相独立,
  // 只搜登录到的那一台会漏掉其余服务器上的结果(实测差 52 条 vs 724 条, 见 session.hpp 的
  // SearchResultsEvent 注释)。
  // 本命令的实测结论: 用户 server.met 里 8 台服务器对 UDP 全局搜索**全部零应答**(同样的 UDP
  // 端口 sources-udp 是通的, 265~363ms), lugdunum 普遍把 GLOBSEARCHREQ 关了。所以引擎侧的
  // 多服务器搜索走的是 TCP(见 Impl::search_other_servers), 这个命令留作复现该结论的证据。
  if(cmd=="search-udp"){
    if(argc<4) return usage();
    auto metbytes = read_all(argv[2]);
    auto list = parse_server_met(metbytes);
    if(!list){ std::printf("error: %s\n", list.error().message().c_str()); return 1; }
    const std::string kw = argv[3];
    std::chrono::milliseconds probe_timeout{8000};
    for(int i=4;i<argc;++i){ std::string a=argv[i];
      if(a.rfind("--timeout:",0)==0) probe_timeout = std::chrono::milliseconds(std::stoi(a.substr(10)));
    }
    ed2k::net::IoRuntime rt;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      const auto expr = ed2k::server::parse_keyword_query(kw);
      std::vector<ed2k::server::SearchResultItem> merged;
      // 逐台顺序(不并行): 与 sources-udp 同理, 要的是"哪台给了多少"的归因。
      for(const auto& srv : list->servers){
        const auto ip = srv.ip.to_dotted();
        if(srv.port == 0 || srv.port > 65531){
          std::printf("%-18s tcp:%-6u  skipped (port would overflow)\n", ip.c_str(), srv.port);
          continue;
        }
        const auto udp_port = static_cast<std::uint16_t>(srv.port + 4);
        ed2k::server::UdpServerConnection conn(rt.executor(), srv.ip, udp_port);
        const auto t0 = std::chrono::steady_clock::now();
        auto r = co_await conn.global_search(expr, probe_timeout);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count();
        conn.close();
        if(!r){
          std::printf("%-18s udp:%-6u  -  (%s, %lldms)\n", ip.c_str(), udp_port,
                      r.error().message().c_str(), static_cast<long long>(ms));
          continue;
        }
        std::size_t added = 0;
        for(const auto& it : r->items){
          const bool dup = std::any_of(merged.begin(), merged.end(),
            [&](const ed2k::server::SearchResultItem& e){ return e.hash == it.hash; });
          if(dup) continue;
          merged.push_back(it);
          ++added;
        }
        std::printf("%-18s udp:%-6u  %zu items, %zu new  %lldms\n", ip.c_str(), udp_port,
                    r->items.size(), added, static_cast<long long>(ms));
      }
      std::printf("union: %zu items across %zu servers\n", merged.size(), list->servers.size());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return 0;
  }
  // 诊断: 逐台服务器发 UDP GLOBGETSOURCES2, 打印每台各自返回多少源、其中多少是新的, 以及并集。
  // 存在的理由: eD2k 每台服务器的源索引互相独立, 只问登录到的那一台会严重低估可用源数, 而
  // "到底低估多少"此前无法量化 —— 只能靠 GUI 截图猜。这个命令把它变成一个可复现的数字。
  // 同时它是 "服务器 UDP 端口 = TCP 端口 + 4" 这条换算的回归护栏: 此前 session.cpp 直接拿
  // server.met 里的 TCP 端口发 UDP 包, 对真实服务器一个源都拿不回来, 而单测因为把 mock 的 UDP
  // 端口直接 add_server 进去, 完全看不到这个缺陷。
  if(cmd=="sources-udp"){
    if(argc<4) return usage();
    auto metbytes = read_all(argv[2]);
    auto list = parse_server_met(metbytes);
    if(!list){ std::printf("error: %s\n", list.error().message().c_str()); return 1; }
    auto pl = parse_link(argv[3]);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    // 单台超时可调, 因为这个命令的用途之一就是**标定**引擎该用多大的超时: barrier 的总耗时等于
    // 最慢那个子查询的超时, 而"答得上的服务器普遍多快回"只能实测, 不能拍脑袋。
    std::chrono::milliseconds probe_timeout{8000};
    for(int i=4;i<argc;++i){ std::string a=argv[i];
      if(a.rfind("--timeout:",0)==0) probe_timeout = std::chrono::milliseconds(std::stoi(a.substr(10)));
    }
    ed2k::net::IoRuntime rt;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      std::vector<ed2k::server::SourceEndpoint> merged;
      std::size_t high_id = 0;
      // 逐台顺序询问(不并行): 这里要的是"哪台给了多少"的分解, 并行会让输出与耗时都失去归属。
      for(const auto& srv : list->servers){
        const auto ip = srv.ip.to_dotted();
        if(srv.port == 0 || srv.port > 65531){
          std::printf("%-18s tcp:%-6u  skipped (port would overflow)\n", ip.c_str(), srv.port);
          continue;
        }
        const auto udp_port = static_cast<std::uint16_t>(srv.port + 4);
        ed2k::server::UdpServerConnection conn(rt.executor(), srv.ip, udp_port);
        const auto t0 = std::chrono::steady_clock::now();
        // 按该服务器通告的能力位分流(与引擎同一逻辑); 把实际用的 opcode 打出来, 恒不应答的
        // 服务器是"不支持 ext2 却被发了 0x94"还是真死, 这一列直接分开。
        const bool ext2 = (srv.udp_flags & ed2k::server::udpflag::EXT_GETSOURCES2) != 0;
        auto r = co_await conn.get_sources(f->hash, f->size, probe_timeout, srv.udp_flags);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count();
        conn.close();
        if(!r){
          std::printf("%-18s udp:%-6u %s  -  (%s, %lldms)\n", ip.c_str(), udp_port,
                      ext2 ? "GETSOURCES2" : "GETSOURCES ",
                      r.error().message().c_str(), static_cast<long long>(ms));
          continue;
        }
        std::size_t added = 0, added_high = 0;
        for(const auto& s : r->sources){
          const bool dup = std::any_of(merged.begin(), merged.end(),
            [&](const ed2k::server::SourceEndpoint& e){ return e.id == s.id && e.port == s.port; });
          if(dup) continue;
          merged.push_back(s);
          ++added;
          if(!s.low_id()){ ++high_id; ++added_high; }
        }
        std::printf("%-18s udp:%-6u  %zu sources, %zu new (%zu new HighID)  %lldms\n",
                    ip.c_str(), udp_port, r->sources.size(), added, added_high,
                    static_cast<long long>(ms));
      }
      std::printf("union: %zu sources (%zu HighID) across %zu servers\n",
                  merged.size(), high_id, list->servers.size());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return 0;
  }
  if(cmd=="publish"){
    if(argc<3) return usage();
    std::filesystem::path dir = argv[2];
    std::vector<std::byte> metbytes;
    std::optional<ed2k::app::ServerTarget> ov;
    for(int i=3;i<argc;++i){
      std::string a=argv[i];
      if(a.rfind("--server:",0)==0){
        metbytes = read_all(a.substr(9).c_str());
      } else if(a.rfind("--ip:",0)==0){
        auto ip=IPv4::from_dotted(a.substr(5));
        if(ip){ ed2k::app::ServerTarget t; t.ip=*ip; ov=t; }
      } else if(a.rfind("--port:",0)==0){
        if(ov) ov->port=std::uint16_t(std::stoi(a.substr(7)));
      }
    }
    ed2k::share::KnownFileDB db;
    auto scan = db.scan_dir(dir);
    if(!scan){ std::printf("error: %s\n", scan.error().message().c_str()); return 1; }
    if(db.files().empty()){ std::printf("error: no regular files in %s\n", dir.string().c_str()); return 1; }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto lg = co_await ed2k::app::login_with_rotation(
        rt.executor(), metbytes, ov, cli_login_params(*startup_prefs),
        std::chrono::milliseconds(startup_prefs->connect_timeout_ms),
        globals.proxy, *global_filter, startup_prefs->ip_filter_level);
      if(!lg){ std::printf("error: %s\n", lg.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto pr = co_await lg->conn.publish_files(db.files());
      if(!pr){ std::printf("error: %s\n", pr.error().message().c_str()); rc=1; }
      else std::printf("published %zu files\n", db.files().size());
      lg->conn.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="comment"){
    if(argc<3) return usage();
    auto pl = parse_link(argv[2]);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    std::optional<unsigned> rating;
    std::string comment;
    std::optional<std::pair<IPv4, std::uint16_t>> peer;
    std::optional<UserHash> peer_hash;
    bool invalid_peer_hash = false;
    bool missing_peer_hash_value = false;
    for(int i=3;i<argc;++i){
      std::string a=argv[i];
      if(a=="--rating" && i+1<argc) rating = static_cast<unsigned>(std::stoul(argv[++i]));
      else if(a.rfind("--rating:",0)==0) rating = static_cast<unsigned>(std::stoul(a.substr(9)));
      else if(a=="--comment" && i+1<argc) comment = argv[++i];
      else if(a.rfind("--comment:",0)==0) comment = a.substr(10);
      else if(a.rfind("--peer:",0)==0) peer = parse_peer(a.substr(7));
      else if(a=="--peer-hash") {
        if(i+1>=argc) missing_peer_hash_value = true;
        else {
          auto parsed = UserHash::from_hex(argv[++i]);
          if(parsed) peer_hash = *parsed; else invalid_peer_hash = true;
        }
      }
      else if(a.rfind("--peer-hash:",0)==0) {
        auto parsed = UserHash::from_hex(a.substr(12));
        if(parsed) peer_hash = *parsed; else invalid_peer_hash = true;
      }
    }
    if(!rating || *rating > 5){ std::printf("error: rating must be 0..5\n"); return 1; }
    if(comment.empty()){ std::printf("error: comment required\n"); return 1; }
    if(missing_peer_hash_value){ std::printf("error: --peer-hash requires a value\n"); return 1; }
    if(invalid_peer_hash){ std::printf("error: --peer-hash must be a 32-hex user hash\n"); return 1; }
    auto payload = ed2k::peer::encode_file_desc(static_cast<std::uint8_t>(*rating), comment);
    if(!peer){
      std::printf("file=%s rating=%u comment=%s payload=%s\n",
        f->hash.to_hex().c_str(), *rating, comment.c_str(), hex_bytes(payload).c_str());
      return 0;
    }
    const auto obfuscation_policy = cli_obfuscation_policy(*startup_prefs);
    if(obfuscation_policy != ed2k::peer::ObfuscationPolicy::disabled && !peer_hash){
      std::printf("error: obfuscation for comment peer requires --peer-hash:<32-hex-user-hash>\n");
      return 1;
    }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::peer::C2CConnection c(rt.executor());
      c.set_ip_filter(*global_filter, startup_prefs->ip_filter_level);
      const auto host = peer->first.host();
      const auto wire = ((host & 0xFFu) << 24) | ((host & 0xFF00u) << 8) |
                        ((host & 0xFF0000u) >> 8) | ((host & 0xFF000000u) >> 24);
      auto cr = co_await c.connect(
        ed2k::peer::PeerIdentity{{wire, peer->second}, peer_hash},
        obfuscation_policy, std::chrono::milliseconds(15000));
      if(!cr){ std::printf("error: %s\n", cr.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto hs = co_await c.handshake(cli_hello(obfuscation_policy),
                                     std::chrono::milliseconds(15000));
      if(!hs){ std::printf("error: %s\n", hs.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto fs = co_await c.request_file(f->hash, std::chrono::milliseconds(15000));
      if(!fs){ std::printf("error: %s\n", fs.error().message().c_str()); rc=1; rt.stop(); co_return; }
      auto sr = co_await c.send_file_desc(static_cast<std::uint8_t>(*rating), comment);
      if(!sr){ std::printf("error: %s\n", sr.error().message().c_str()); rc=1; }
      else std::printf("sent comment for %s\n", f->hash.to_hex().c_str());
      c.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="kad-bootstrap"){
    if(argc<3) return usage();
    auto contacts = load_kad_nodes(argv[2]);
    if(!contacts){ std::printf("error: %s\n", contacts.error().message().c_str()); return 1; }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::kad::KadNetwork network(rt.executor(), cli_kad_options(
        startup_prefs->tcp_port, *global_filter, startup_prefs->ip_filter_level));
      auto bootstrapped = co_await bootstrap_if_needed(network, *contacts, k_kad_bootstrap_timeout);
      if(!bootstrapped){ std::printf("error: %s\n", bootstrapped.error().message().c_str()); rc=1; }
      else {
        std::printf("kad contacts: loaded=%zu routing=%zu udp_port=%u\n",
          contacts->size(), network.routing_table().size(), network.self_contact().udp_port);
      }
      network.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="kad-search"){
    if(argc<4) return usage();
    auto contacts = load_kad_nodes(argv[2]);
    if(!contacts){ std::printf("error: %s\n", contacts.error().message().c_str()); return 1; }
    // 多词: 最长词定位 + 其余词本地过滤(与 Session::kad_search 同口径)
    const auto query = ed2k::kad::build_keyword_query(argv[3]);
    const auto key = query.valid ? query.target : ed2k::kad::keyword_id(argv[3]);
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::kad::KadNetwork network(rt.executor(), cli_kad_options(
        startup_prefs->tcp_port, *global_filter, startup_prefs->ip_filter_level));
      auto bootstrapped = co_await bootstrap_if_needed(network, *contacts, k_kad_bootstrap_timeout);
      if(!bootstrapped){ std::printf("error: %s\n", bootstrapped.error().message().c_str()); rc=1; network.close(); rt.stop(); co_return; }
      // include_unconfirmed=true: **我方自己发起**的查找必须把未验证联系人也用上。bootstrap 只把
      // 应答者本身记成已验证, 从 BOOTSTRAP_RES 学来的一整批联系人都是未验证的 —— 用缺省口径
      // (只给已验证的)取, 刚引导完的种子集合就从最多 10 个收窄成 1 个, 查找第一步就瞎了。
      // 守住已验证口径的是**外发方向**(应答别人的 KADEMLIA2_REQ), 见 routing_table.hpp 的注释。
      auto peers = network.routing_table().closest_to(key, ed2k::kad::KBucket::capacity, true);
      if(peers.empty()){
        std::printf("(0 results)\n");
        network.close(); rt.stop(); co_return;
      }
      auto results = co_await network.search_keyword(peers, key, k_kad_request_timeout);
      if(!results){ std::printf("error: %s\n", results.error().message().c_str()); rc=1; }
      else {
        std::size_t shown = 0;
        for(const auto& entry : *results){
          if(query.valid && !ed2k::kad::name_contains_all(ed2k::kad::file_name(entry), query.filters))
            continue;
          std::printf("%s  %12llu  %s\n", entry.answer_id.to_hex().c_str(),
            (unsigned long long)ed2k::kad::file_size(entry), ed2k::kad::file_name(entry).c_str());
          ++shown;
        }
        std::printf("(%zu results)\n", shown);
      }
      network.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="kad-find-sources"){
    if(argc<4) return usage();
    auto contacts = load_kad_nodes(argv[2]);
    if(!contacts){ std::printf("error: %s\n", contacts.error().message().c_str()); return 1; }
    auto pl = parse_link(argv[3]);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    const auto file_id = kad_id_from_hash(f->hash);
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::kad::KadNetwork network(rt.executor(), cli_kad_options(
        startup_prefs->tcp_port, *global_filter, startup_prefs->ip_filter_level));
      auto bootstrapped = co_await bootstrap_if_needed(network, *contacts, k_kad_bootstrap_timeout);
      if(!bootstrapped){ std::printf("error: %s\n", bootstrapped.error().message().c_str()); rc=1; network.close(); rt.stop(); co_return; }
      // 同 kad-search: 自己发起的查找要把未验证联系人一并用上(缺省口径只给已验证的)。
      auto peers = network.routing_table().closest_to(file_id, ed2k::kad::KBucket::capacity, true);
      if(peers.empty()){
        std::printf("(0 sources)\n");
        network.close(); rt.stop(); co_return;
      }
      auto sources = co_await network.find_sources(peers, file_id, f->size, k_kad_request_timeout);
      if(!sources){ std::printf("error: %s\n", sources.error().message().c_str()); rc=1; }
      else {
        for(const auto& entry : *sources){
          auto ip = ed2k::kad::source_ip(entry);
          std::printf("%s  tcp=%u udp=%u type=%u id=%s\n",
            ip ? ip->to_dotted().c_str() : "-",
            ed2k::kad::source_tcp_port(entry),
            ed2k::kad::source_udp_port(entry),
            ed2k::kad::source_type(entry),
            entry.answer_id.to_hex().c_str());
        }
        std::printf("(%zu sources)\n", sources->size());
      }
      network.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="kad-publish"){
    if(argc<4) return usage();
    auto contacts = load_kad_nodes(argv[2]);
    if(!contacts){ std::printf("error: %s\n", contacts.error().message().c_str()); return 1; }
    std::filesystem::path dir = argv[3];
    std::uint16_t tcp_port = startup_prefs->tcp_port;
    for(int i=4;i<argc;++i){
      std::string a=argv[i];
      if(a.rfind("--port:",0)==0) tcp_port=std::uint16_t(std::stoi(a.substr(7)));
    }
    ed2k::share::KnownFileDB db;
    auto scan = db.scan_dir(dir);
    if(!scan){ std::printf("error: %s\n", scan.error().message().c_str()); return 1; }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::kad::KadNetwork network(rt.executor(), cli_kad_options(
        tcp_port, *global_filter, startup_prefs->ip_filter_level));
      auto bootstrapped = co_await bootstrap_if_needed(network, *contacts, k_kad_bootstrap_timeout);
      if(!bootstrapped){ std::printf("error: %s\n", bootstrapped.error().message().c_str()); rc=1; network.close(); rt.stop(); co_return; }
      std::size_t packets = 0;
      for(const auto& file : db.files()){
        const auto file_id = kad_id_from_hash(file.hash);
        auto source = kad_source_entry(file, tcp_port, network.self_contact().udp_port);
        // publish 也是我方自己发起的一轮定位, 口径同 kad-search: 未验证联系人照用。
        auto source_peers = network.routing_table().closest_to(file_id, ed2k::kad::KBucket::capacity, true);
        for(const auto& peer : source_peers){
          auto sent = co_await network.publish_source(peer, file_id, source, k_kad_request_timeout);
          if(sent) ++packets;
        }

        for(const auto& keyword : ed2k::kad::keywords_for_name(file.name)){
          const auto key = ed2k::kad::keyword_id(keyword);
          std::vector<ed2k::kad::KadSearchEntry> entries{kad_file_entry(file)};
          auto key_peers = network.routing_table().closest_to(key, ed2k::kad::KBucket::capacity, true);
          for(const auto& peer : key_peers){
            auto sent = co_await network.publish_keyword(peer, key, entries, k_kad_request_timeout);
            if(sent) ++packets;
          }
        }
      }
      std::printf("kad published files=%zu packets=%zu\n", db.files().size(), packets);
      network.close();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  if(cmd=="download"){
    if(argc<3) return usage();
    auto link_s = std::string(argv[2]);
    auto pl = parse_link(link_s);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    std::filesystem::path out = f->name.empty() ? "download.bin" : f->name;
    std::optional<ed2k::app::ServerTarget> ov;
    // --server:PATH reads server.met bytes; empty (default) -> download_link
    // falls back to its internal fallback server list.
    // --nodes:PATH loads nodes.dat to bootstrap Kad as a second source-discovery
    // leg (server GETSOURCES is only one leg; Kad often doubles the source count).
    std::vector<std::byte> metbytes;
    std::string nodes_path;
    for(int i=3;i<argc;++i){ std::string a=argv[i];
      if(a.rfind("--out:",0)==0) out = a.substr(6);
      else if(a.rfind("--server:",0)==0){ metbytes = read_all(a.substr(9).c_str()); }
      else if(a.rfind("--nodes:",0)==0){ nodes_path = a.substr(8); }
    }
    auto global_filter = load_cli_ip_filter(globals, *startup_prefs);
    if(!global_filter){ std::printf("error: %s\n", global_filter.error().message().c_str()); return 1; }
    ed2k::net::IoRuntime rt; int rc=0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      ed2k::app::DownloadOpts o;
      o.out_path=out;
      o.per_server_timeout=std::chrono::milliseconds(startup_prefs->connect_timeout_ms);
      o.total_timeout=std::chrono::seconds(300);
      o.client_port=startup_prefs->tcp_port;
      o.proxy=globals.proxy;
      o.ip_filter=*global_filter;
      o.ip_filter_level=startup_prefs->ip_filter_level;
      o.obfuscation_policy=cli_obfuscation_policy(*startup_prefs);
      o.local_user_hash=cli_user_hash();
      o.diag=make_cli_diag(globals);   // --diag[:level]: 引擎诊断事件 -> stderr
      // (b) Kad 接入: 提供 --nodes 才启用。CLI 无常驻 kad_run 单读者, 单实例即可(与
      //     Session 的 ephemeral 拓扑不同)。kad 声明在此、活到 co_return, 覆盖 download_link
      //     整个 run()。引导失败不致命: 服务器腿仍在, Kad 腿本轮为空。
      std::optional<ed2k::kad::KadNetwork> kad;
      if(!nodes_path.empty()){
        auto contacts = load_kad_nodes(nodes_path.c_str());
        if(contacts){
          kad.emplace(rt.executor(), cli_kad_options(
              startup_prefs->tcp_port, *global_filter, startup_prefs->ip_filter_level));
          (void)co_await bootstrap_if_needed(*kad, *contacts, k_kad_bootstrap_timeout);
          o.kad_network = std::ref(*kad);   // download_link 从其路由表快照 peers
        } else {
          std::fprintf(stderr, "warning: bad nodes.dat: %s\n", contacts.error().message().c_str());
        }
      }
      // (c) 进度回调: 网络线程触发, CLI 单线程 fprintf 安全。按整数百分比节流, \r 原地刷新。
      // 源统计一并显示在同一行(下载全程只有这一行在刷新): 服务器周期重问/Kad 周期查源/SX2 源
      // 交换到底有没有把源集合做大, 从这两个数字直接可见, 不必再靠日志推断。
      auto last_pct = std::make_shared<int>(-1);
      // 四个数字缺一不可: known 高而 conn 低 = 源多但连不上(或名额被占死); conn 低而 queued 高
      // = 全在对端的上传队列里等; workers 与 conn 的差值 = 正堵在等名额/退避里的源数。
      // 只报 known/workers 时这三种截然不同的处境长得一模一样。
      auto stats = std::make_shared<ed2k::download::DownloadStats>();
      const auto print_progress = [last_pct, stats](std::uint64_t done, std::uint64_t total){
        // last_pct 初值 -1 表示"还没有过进度回调"(源统计可能先到), 显示成 0%
        std::fprintf(stderr,
                     "\rprogress: %d%% (%llu/%llu bytes) sources: %zu known / %zu workers / "
                     "%zu conn / %zu queued   ",
                     *last_pct < 0 ? 0 : *last_pct, static_cast<unsigned long long>(done),
                     static_cast<unsigned long long>(total), stats->known_sources, stats->workers,
                     stats->connections, stats->queued);
        std::fflush(stderr);
      };
      auto last_bytes = std::make_shared<std::pair<std::uint64_t, std::uint64_t>>(0, 0);
      o.on_progress = [last_pct, last_bytes, print_progress](std::uint64_t done, std::uint64_t total){
        *last_bytes = {done, total};
        const int pct = total ? static_cast<int>(done * 100 / total) : 0;
        if(pct != *last_pct){
          *last_pct = pct;
          print_progress(done, total);
        }
      };
      o.on_stats = [stats, last_bytes, print_progress](const ed2k::download::DownloadStats& s){
        // 未变化不刷屏(DownloadStats 无 operator==, 逐字段比)
        if(stats->known_sources == s.known_sources && stats->workers == s.workers &&
           stats->connections == s.connections && stats->queued == s.queued) return;
        *stats = s;
        print_progress(last_bytes->first, last_bytes->second);
      };
      auto r = co_await ed2k::app::download_link(rt.executor(), *f, metbytes, ov, o);
      if(kad) kad->close();
      std::fprintf(stderr, "\n");   // 收尾换行, 与进度行分开
      if(!r){ std::printf("error: %s\n", r.error().message().c_str()); rc=1; }
      else std::printf("downloaded %s\n", out.string().c_str());
      rt.stop(); co_return;
    }, asio::detached);
    rt.run(); return rc;
  }
  // 走真实产品路径的下载: 用 ed2k::session::Session 驱动, 与桌面端 GDownload 完全同源
  // (参照 GDownload/src/App/Ed2kEngine/ed2k_download_manager.cxx 的 InitEd2kEngine/AddEd2kTask)。
  //
  // 为什么不能只用上面的 download 命令做验证: 两条路确实共用 download::MultiSourceDownload::run(),
  // 但**源发现完全不同**。app::download_link 只有"登录的那一台服务器 TCP GETSOURCES"(+ 可选 Kad)
  // 两条腿; Session::run_task 在此之上还并行问已知服务器表里的前 N 台 UDP GLOBGETSOURCES2 取并集
  // (src/session/session.cpp 的 udp_global_sources), 这条腿只存在于产品路径上。实测差别是数量级的:
  // 只问一台常常只拿到几个源且全是 LowID(setup 竞速无候选可探, 干等到 Kad 回来才开工), 而多服务器
  // 并集能给出几十个 HighID 候选。用 download 命令验证会恰好绕开这个差异。
  // 走 ed2k::session::Session 的搜索(与 session-download 同一定位: 桌面端驱动的就是这个对象)。
  // 存在的理由: 多服务器搜索那条腿只在 Session 里, `search` 命令走的是 app::login_with_rotation
  // + 单连接, 测不到它。这里把首屏(已登录那台的返回值)与后续经 SearchResultsEvent 追加的批次
  // 分开打印, 于是"多问几台到底多捞回多少条"是个可复现的数字, 而不是推断。
  if(cmd=="session-search"){
    if(argc<3) return usage();
    const std::string keyword = argv[2];
    std::string server_met_arg, data_dir_arg;
    long long timeout_s = 60;
    for(int i=3;i<argc;++i){
      std::string a=argv[i];
      if(a.rfind("--server:",0)==0) server_met_arg = a.substr(9);
      else if(a.rfind("--data-dir:",0)==0) data_dir_arg = a.substr(11);
      else if(a.rfind("--timeout:",0)==0){
        auto n = parse_int_option(std::string_view(a).substr(10));
        if(!n){ std::printf("error: bad --timeout\n"); return 1; }
        timeout_s = *n;
      }
      else { std::printf("error: unknown option %s\n", a.c_str()); return usage(); }
    }
    const std::filesystem::path data_dir =
      data_dir_arg.empty() ? std::filesystem::path(".ed2k-tool-data") : std::filesystem::path(data_dir_arg);
    std::error_code mkec; std::filesystem::create_directories(data_dir, mkec);
    if(!server_met_arg.empty()){
      std::error_code cpec;
      std::filesystem::copy_file(server_met_arg, data_dir / "server.met",
                                 std::filesystem::copy_options::overwrite_existing, cpec);
      if(cpec){ std::printf("error: copy server.met: %s\n", cpec.message().c_str()); return 1; }
    }
    ed2k::session::SessionConfig scfg;
    scfg.nickname = startup_prefs->nickname;
    scfg.tcp_port = startup_prefs->tcp_port;
    scfg.data_dir = data_dir;
    scfg.enable_kad = false;                              // 本命令只测服务器侧搜索
    scfg.user_hash = session_user_hash(data_dir);
    scfg.diag = make_cli_diag_fn(globals);
    scfg.diag_level = globals.diag ? globals.diag_level : ed2k::DiagLevel::off;

    ed2k::net::IoRuntime rt; int rc = 0;
    ed2k::session::Session session(rt, scfg);
    std::size_t appended = 0;
    bool finished = false;
    const auto t0 = std::chrono::steady_clock::now();
    // 事件回调契约: 不抛异常、不反调 Session(同 session-download 处的长注释)。这里只打印与计数。
    session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
      try {
        if(const auto* se = std::get_if<ed2k::session::ServerStateEvent>(&ev)){
          if(se->connected)
            std::printf("已连接 %s:%u name='%s'\n", se->ip.to_dotted().c_str(), se->port,
                        se->name.c_str());
          return;
        }
        const auto* sr = std::get_if<ed2k::session::SearchResultsEvent>(&ev);
        if(!sr) return;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count();
        if(sr->final){ finished = true; std::printf("--- 全部服务器收尾 (+%lldms)\n", (long long)ms); }
        else {
          appended += sr->items.size();
          std::printf("+%zu 条 <- %s:%u (+%lldms)\n", sr->items.size(),
                      sr->ip.to_dotted().c_str(), sr->port, (long long)ms);
          for(const auto& it : sr->items)
            std::printf("    %s  %12llu  %s\n", it.hash.to_hex().c_str(),
                        (unsigned long long)it.size, it.name.c_str());
        }
        std::fflush(stdout);
      } catch(...) {}
    });
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      auto lg = co_await session.connect_server(std::nullopt);
      if(!lg){ std::printf("error: %s\n", lg.error().message().c_str()); rc=1; rt.stop(); co_return; }
      // LoginResult 不带服务器端点(它是连接层的结果), 登录到哪一台由上面的 ServerStateEvent 打出。
      std::printf("已登录 (high_id=%d, client_id=0x%08X)\n", lg->high_id ? 1 : 0, lg->client_id);
      auto r = co_await session.search(keyword, {});
      if(!r){ std::printf("error: %s\n", r.error().message().c_str()); rc=1; rt.stop(); co_return; }
      const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0).count();
      std::printf("首屏 %zu 条 <- 已登录那台 (+%lldms)\n", r->size(), (long long)ms);
      for(const auto& it : *r)
        std::printf("    %s  %12llu  %s\n", it.hash.to_hex().c_str(),
                    (unsigned long long)it.size, it.name.c_str());
      std::fflush(stdout);
      const std::size_t first_screen = r->size();
      // 等后台腿收尾或到达 CLI 侧上限。Session 自己不给整轮搜索设总时限, 这个上限只在 CLI 侧。
      asio::steady_timer timer(rt.context());
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
      while(!finished && std::chrono::steady_clock::now() < deadline){
        timer.expires_after(std::chrono::milliseconds(200));
        co_await timer.async_wait(asio::use_awaitable);
      }
      std::printf("\n合计 %zu 条 = 首屏 %zu + 其余服务器追加 %zu\n",
                  first_screen + appended, first_screen, appended);
      session.shutdown();
      rt.stop(); co_return;
    }, asio::detached);
    rt.run();
    return rc;
  }
  if(cmd=="session-download"){
    if(argc<3) return usage();
    auto link_s = std::string(argv[2]);
    auto pl = parse_link(link_s);
    if(!pl){ std::printf("error: %s\n", pl.error().message().c_str()); return 1; }
    auto* f = std::get_if<Ed2kFileLink>(&*pl);
    if(!f){ std::printf("error: not a file link\n"); return 1; }
    std::string out_arg, server_met_arg, nodes_arg, data_dir_arg;
    std::optional<long long> pause_at, resume_after, peer_reask_ms;
    long long timeout_s = 300;
    for(int i=3;i<argc;++i){
      std::string a=argv[i];
      const auto number = [&](std::size_t prefix){ return parse_int_option(std::string_view(a).substr(prefix)); };
      if(a.rfind("--out:",0)==0) out_arg = a.substr(6);
      else if(a.rfind("--server:",0)==0) server_met_arg = a.substr(9);
      else if(a.rfind("--nodes:",0)==0) nodes_arg = a.substr(8);
      else if(a.rfind("--data-dir:",0)==0) data_dir_arg = a.substr(11);
      else if(a.rfind("--pause-at:",0)==0){
        pause_at = number(11);
        if(!pause_at || *pause_at < 0 || *pause_at > 100){
          std::printf("error: --pause-at expects a percentage in 0..100\n"); return 1; }
      } else if(a.rfind("--resume-after:",0)==0){
        resume_after = number(15);
        if(!resume_after || *resume_after < 0){ std::printf("error: --resume-after expects seconds >= 0\n"); return 1; }
      } else if(a.rfind("--timeout:",0)==0){
        auto v = number(10);
        if(!v || *v <= 0){ std::printf("error: --timeout expects seconds > 0\n"); return 1; }
        timeout_s = *v;
      } else if(a.rfind("--peer-reask-ms:",0)==0){
        peer_reask_ms = number(16);
        if(!peer_reask_ms || *peer_reask_ms <= 0){ std::printf("error: --peer-reask-ms expects milliseconds > 0\n"); return 1; }
      } else {
        std::printf("error: unknown option %s\n", a.c_str());
        return usage();
      }
    }
    if(resume_after && !pause_at){ std::printf("error: --resume-after requires --pause-at\n"); return 1; }
    // Session::add_download 只收"保存目录"(引擎内部 out_path = save_dir / link.name), 没有
    // app::DownloadOpts::out_path 那样的整路径覆盖能力 —— 桌面端同理(AddEd2kTask 传的就是目录)。
    // 故 --out 一律当保存目录用(尚不存在也照建, 不去猜"最后一段像不像文件名"), 只有一个例外:
    // 末段恰好就是链接里的文件名时取其父目录 —— 那是从 download 命令的 `--out:<目录>/<文件名>`
    // 直接抄过来的写法, 两种写法落到同一个结果才不至于凭空多出一层目录。
    std::filesystem::path save_dir = std::filesystem::current_path();
    if(!out_arg.empty()){
      std::filesystem::path out_path(out_arg);
      if(!std::filesystem::is_directory(out_path) &&
         out_path.filename() == std::filesystem::path(f->name)){
        save_dir = out_path.parent_path().empty() ? std::filesystem::current_path() : out_path.parent_path();
      } else {
        save_dir = out_path;
      }
    }
    std::error_code fs_ec;
    std::filesystem::create_directories(save_dir, fs_ec);
    if(fs_ec){
      std::printf("error: cannot create save dir %s: %s\n", save_dir.string().c_str(), fs_ec.message().c_str());
      return 1;
    }
    std::filesystem::path data_dir = data_dir_arg.empty()
        ? std::filesystem::current_path() / ".ed2k-tool-data"
        : std::filesystem::path(data_dir_arg);
    std::filesystem::create_directories(data_dir, fs_ec);
    if(fs_ec){
      std::printf("error: cannot create data dir %s: %s\n", data_dir.string().c_str(), fs_ec.message().c_str());
      return 1;
    }
    // Session 只在构造期从 <data_dir>/server.met 与 <data_dir>/nodes.dat 读种子数据(session.cpp:
    // Impl 构造读 server.met, Session 构造读 nodes.dat), 公开接口里**没有**"用本地文件灌服务器
    // 列表"的入口: update_server_met 只收 URL, add_server 只收单条 (ip,port,name)。桌面端走的也是
    // 这条路 —— 它 data_dir 里那份 server.met 是上一次运行/更新落盘的结果。所以这里把
    // --server/--nodes 指定的文件拷进 data_dir 再构造 Session, 复用的正是桌面启动时的加载路径。
    const auto seed_file = [&](const std::string& src, const char* name){
      if(src.empty()) return true;
      std::filesystem::path from(src);
      if(!std::filesystem::exists(from)){ std::printf("error: %s not found: %s\n", name, src.c_str()); return false; }
      const auto to = data_dir / name;
      std::error_code ec;
      if(std::filesystem::equivalent(from, to, ec)) return true;   // 已经就是 data_dir 里那一份
      ec.clear();
      std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, ec);
      if(ec){ std::printf("error: cannot copy %s into %s: %s\n", src.c_str(), to.string().c_str(), ec.message().c_str()); return false; }
      return true;
    };
    if(!seed_file(server_met_arg, "server.met")) return 1;
    if(!seed_file(nodes_arg, "nodes.dat")) return 1;
    {
      // 服务器条数直接决定 UDP GLOBGETSOURCES2 能问几台 —— 它是这条命令与 download 命令的核心差异,
      // 开跑前先把这个数字亮出来, 免得事后对着"源怎么这么少"猜是链接问题还是列表是空的。
      const auto met_path = (data_dir / "server.met").string();
      auto parsed_met = parse_server_met(read_all(met_path.c_str()));
      if(parsed_met) std::fprintf(stderr, "server list: %zu server(s) in %s\n", parsed_met->servers.size(), met_path.c_str());
      else std::fprintf(stderr, "warning: no usable server.met in %s (%s); the session falls back to "
                                "its built-in server list\n", met_path.c_str(), parsed_met.error().message().c_str());
    }
    // SessionConfig 里没有 ip_filter / proxy / 限速字段(见 include/ed2k/session/session.hpp), 也就是
    // 说这几项在产品路径上根本不生效(app::DownloadOpts 有 ip_filter/proxy, Session 没有)。全局开关
    // 在这条命令下会被静默忽略, 明说出来, 免得验证时误以为已经生效。
    if(globals.proxy) std::fprintf(stderr, "warning: --proxy is ignored by session-download (SessionConfig has no proxy field)\n");
    if(globals.ipfilter_path) std::fprintf(stderr, "warning: --ipfilter is ignored by session-download (SessionConfig has no ip_filter field)\n");

    // 以下逐项对照 GDownload 的 InitEd2kEngine(ed2k_download_manager.cxx:173-204):
    ed2k::session::SessionConfig scfg;
    scfg.nickname = startup_prefs->nickname;              // 桌面: 设置页的 ed2k 昵称
    scfg.tcp_port = startup_prefs->tcp_port;              // 桌面: config.tcp_port
    scfg.kad_udp_port = startup_prefs->udp_port;          // 桌面: config.udp_port
    scfg.data_dir = data_dir;                             // 桌面: <appdata>/gdownload/ed2k
    scfg.max_concurrent_tasks = 5;                        // 桌面 Ed2kEngineConfig 的默认值(本命令只加 1 个任务, 取值无实际影响)
    scfg.enable_kad = !nodes_arg.empty();                 // 偏差: 桌面按设置项开关, CLI 绑定到 --nodes(没有种子就没必要占 UDP 端口)
    // 下载编排预算: 桌面显式覆盖默认的 60s。60s 会压缩 setup/排队窗口, 必须一致, 否则 CLI 验证的
    // 就是另一套超时行为。
    scfg.task_io_timeout = std::chrono::seconds(300);
    scfg.user_hash = session_user_hash(data_dir);         // 桌面: data_dir/user_hash.dat, 同款持久化
    // 上行限速与上传槽数。此前这两项在本宿主里根本没往 Session 里填 —— 用户在 preferences.dat 里
    // 设了限速, 引擎侧却恒为"不限速", 上行打满会挤压 TCP ACK 从而拖垮自己的下载。
    // 桌面宿主是同一形状(逐字段手抄), 接上这两项也是给它一份可照抄的样板。
    scfg.upload_limit_bps = startup_prefs->upload_limit_bps;
    if(startup_prefs->upload_slots > 0)
      scfg.max_upload_slots = static_cast<std::size_t>(startup_prefs->upload_slots);
    // 桌面是 enable_obfuscation ? preferred : disabled(required 会拒绝所有非混淆对端, 过于激进);
    // CLI 沿用既有的 cli_obfuscation_policy: --obfuscation / preferences.dat 决定, 且允许 required。
    scfg.obfuscation = cli_obfuscation_policy(*startup_prefs);
    scfg.diag = make_cli_diag_fn(globals);                // 桌面: 转发进 gdownload.log; CLI: stderr
    scfg.diag_level = globals.diag ? globals.diag_level : ed2k::DiagLevel::off;
    // 防封禁账本(Session 级)的重问间隔。默认 600s 是 eMule MIN_REQUESTTIME(590s)之上的安全值,
    // 生产/真实网络绝不能调低; 仅测试用它把 pause->resume 之后那段等待压缩到秒级。
    if(peer_reask_ms) scfg.peer_reask_interval = std::chrono::milliseconds(*peer_reask_ms);

    ed2k::net::IoRuntime rt; int rc=0;
    // Session 契约第 1 条: 必须在网络线程构造/使用。CLI 是单线程模型 —— rt.run() 就跑在本线程,
    // 所以"本线程"即网络线程; 在 run() 之前构造与桌面"worker 线程启动前构造"是同一个道理(此刻无并发)。
    ed2k::session::Session session(rt, scfg);
    // 事件回调契约(session.hpp 第 2 条 / diag.hpp DiagFn 第 2 条): 不得抛异常, 更不得在回调里反调
    // Session 的任何方法 —— 引擎内部状态无锁, 回调里重入等于在自己的调用栈中间改自己的状态。
    // 这里回调只做两件事: 写几个普通局部变量 + 往 stderr 打一行, 一次都不碰 session。所有 Session
    // 调用(query/pause/resume/shutdown)集中在下面那个轮询协程里, 由它按状态决定动作。这与桌面把
    // 动作 asio::post 到回调之后再执行(ed2k_download_manager.cxx 的终态清理)是同一条规则的两种
    // 写法。若将来这里真的需要在事件到达的那一刻动 Session, 必须照桌面那样
    // asio::post(rt.executor(), ...) 延迟, 绝不能直接调。
    session.set_event_handler([&](const ed2k::session::SessionEvent& ev){
      try {
        if(const auto* te = std::get_if<ed2k::session::TaskStateEvent>(&ev)){
          // 不按 task_id 过滤: 本命令只有一个任务, 且 add_download 在**返回之前**就同步发出了
          // queued 事件(此刻外面的 task_id 还是 0), 按 id 过滤反而会把第一条事件吃掉。
          const auto msg = te->error ? te->error.message() : std::string();
          std::fprintf(stderr, "\nevent: task -> %s%s%s\n", session_state_name(te->state),
                       msg.empty() ? "" : " : ", msg.c_str());
        } else if(const auto* se = std::get_if<ed2k::session::ServerStateEvent>(&ev)){
          // high_id 是"源看着不少却一个都用不上"的头号成因, 必须在输出里一眼可见。
          std::fprintf(stderr, "\nevent: server %s %s:%u name='%s' high_id=%d users=%u files=%u\n",
                       se->connected ? "connected" : "disconnected", se->ip.to_dotted().c_str(),
                       se->port, se->name.c_str(), se->high_id ? 1 : 0, se->users, se->files);
        }
        std::fflush(stderr);
      } catch(...) {
        // 契约: 事件回调绝不允许抛出(在 detached 协程内触发, 抛出会 std::terminate)
      }
    });
    std::uint64_t task_id = 0;
    asio::co_spawn(rt.context(), [&]() -> asio::awaitable<void>{
      // 收尾时是否还可能有在途的下载协程(决定要不要给排空时间, 见下方 shutdown 处注释)
      bool task_in_flight = false;
      try {
        // 桌面端启动时就会自动 ConnectServer, 而 Session::run_task 优先复用这条已连接的服务器连接
        // 取源(B2: 搜索所在服务器最可能有该文件的源)。不连也能跑(run_task 回退到独立轮换登录),
        // 但那就与桌面的实际路径不同了。前台请求契约第 3 条要求同一连接上的前台请求串行 —— 这里
        // 只有这一个, 且 co_await 完成之后才 add_download。
        auto lg = co_await session.connect_server(std::nullopt);
        if(!lg){
          std::fprintf(stderr, "warning: connect_server failed: %s; the task will fall back to its own "
                               "rotating login\n", lg.error().message().c_str());
        } else {
          std::fprintf(stderr, "server login: client_id=%u high_id=%d\n", lg->client_id, lg->high_id ? 1 : 0);
        }
        task_id = session.add_download(*f, save_dir);
        if(task_id == 0){
          std::printf("error: add_download rejected the link (empty name or zero size)\n");
          rc = 1;
        } else {
          task_in_flight = true;
          asio::steady_timer timer(rt.context());
          const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
          // 进度行与 download 命令逐字节同格式, 便于两条路径的输出直接对拍。四个数字缺一不可:
          // known 高而 conn 低 = 源多但连不上; conn 低而 queued 高 = 全堵在对端上传队列里;
          // workers 与 conn 的差 = 正在等名额/退避的源数。
          int last_pct = -1;
          std::size_t last_known = 0, last_workers = 0, last_conn = 0, last_queued = 0;
          bool printed = false, timed_out = false, did_pause = false, did_resume = false;
          std::chrono::steady_clock::time_point pause_time{};
          ed2k::session::TaskSnapshot last_snap{};
          for(;;){
            auto snap = session.query(task_id);
            // 只有 cancel 会把任务移出注册表, 本命令不 cancel, 故不该发生; 真发生就当场收尾。
            if(!snap) break;
            last_snap = *snap;
            const int pct = snap->total_size
                ? static_cast<int>(snap->bytes_done * 100 / snap->total_size) : 0;
            if(!printed || pct != last_pct || snap->known_sources != last_known ||
               snap->active_sources != last_workers || snap->connected_peers != last_conn ||
               snap->queued_sources != last_queued){
              printed = true;
              last_pct = pct; last_known = snap->known_sources; last_workers = snap->active_sources;
              last_conn = snap->connected_peers; last_queued = snap->queued_sources;
              std::fprintf(stderr,
                           "\rprogress: %d%% (%llu/%llu bytes) sources: %zu known / %zu workers / "
                           "%zu conn / %zu queued   ",
                           pct, static_cast<unsigned long long>(snap->bytes_done),
                           static_cast<unsigned long long>(snap->total_size), snap->known_sources,
                           snap->active_sources, snap->connected_peers, snap->queued_sources);
              std::fflush(stderr);
            }
            if(snap->state == ed2k::session::TaskState::completed ||
               snap->state == ed2k::session::TaskState::failed ||
               snap->state == ed2k::session::TaskState::cancelled){
              // 终态意味着 run_task 已经退出(状态是它退出前置的), 收尾无需再等排空
              task_in_flight = false;
              break;
            }
            // 只在 downloading 态触发暂停: pause() 对 queued/connecting 也成立, 但那样验证到的
            // 是"还没开工就停了", 与用户实际会做的操作(下到一半停一下)不是同一条路径。
            if(pause_at && !did_pause && snap->state == ed2k::session::TaskState::downloading &&
               pct >= static_cast<int>(*pause_at)){
              if(session.pause(task_id)){
                did_pause = true;
                pause_time = std::chrono::steady_clock::now();
                std::fprintf(stderr, "\npause requested at %d%%\n", pct);
              }
            }
            if(did_pause && !did_resume && snap->state == ed2k::session::TaskState::paused &&
               std::chrono::steady_clock::now() - pause_time >=
                   std::chrono::seconds(resume_after.value_or(5))){
              if(session.resume(task_id)){
                did_resume = true;
                // 提醒: resume 之后对同一个对端的第一发 STARTUPLOADREQ 要等满 peer_reask_interval
                // (Session 级防封禁账本, 生产默认 600s), 这段静默是设计如此, 不是卡住了。
                std::fprintf(stderr, "\nresume requested after %llds paused\n",
                             static_cast<long long>(resume_after.value_or(5)));
              }
            }
            if(std::chrono::steady_clock::now() >= deadline){ timed_out = true; break; }
            timer.expires_after(std::chrono::milliseconds(250));
            co_await timer.async_wait(asio::use_awaitable);
          }
          std::fprintf(stderr, "\n");   // 收尾换行, 与进度行分开
          if(timed_out){
            // Session 不会因为墙钟超时把任务判失败(它按 eMule 惯例无限重查), 这个上限纯粹是 CLI 侧的。
            std::printf("error: timed out after %llds (state=%s, %llu/%llu bytes)\n", timeout_s,
                        session_state_name(last_snap.state),
                        static_cast<unsigned long long>(last_snap.bytes_done),
                        static_cast<unsigned long long>(last_snap.total_size));
            rc = 1;
          } else if(last_snap.state == ed2k::session::TaskState::completed){
            std::printf("downloaded %s\n", last_snap.out_path.string().c_str());
          } else {
            std::printf("error: %s (state=%s)\n",
                        last_snap.error ? last_snap.error.message().c_str() : "task ended without completing",
                        session_state_name(last_snap.state));
            rc = 1;
          }
        }
        session.shutdown();
        if(task_in_flight){
          // 桌面 ShutdownEngine 的做法: shutdown() 只置停标志, 下载协程要等自己从在途等待里醒来才会
          // 把块级进度 save_met() 落盘, 所以那边留了一段有上限(3s)的排空时间再强制 stop。这里同构 ——
          // 任务已到终态时协程早就退出了(直接 stop, 不白等); 因超时/暂停中提前收尾时才等这 3s,
          // 尽量保住已下载的进度(续传靠的就是这份 .part.met)。
          asio::steady_timer drain(rt.context());
          drain.expires_after(std::chrono::seconds(3));
          co_await drain.async_wait(asio::use_awaitable);
        }
      } catch(const std::exception& e){
        // 本协程是 detached 的, 逃逸异常会直接 terminate 掉整个进程 —— 验证工具崩在这儿比返回
        // 错误码难查得多, 统一兜底。
        std::printf("error: session-download aborted: %s\n", e.what());
        rc = 1;
      } catch(...){
        std::printf("error: session-download aborted: unknown exception\n");
        rc = 1;
      }
      rt.stop();
      co_return;
    }, asio::detached);
    rt.run();
    return rc;
  }
  return usage();
}
