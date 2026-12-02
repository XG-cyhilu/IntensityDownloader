#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include "ed2k/core/hash.hpp"          // MD4Hash/IPv4/FileHash
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/infra/proxy.hpp"
#include "ed2k/server/messages.hpp"    // LoginParams/SearchResultItem/FoundSources/decode_*
#include "ed2k/server/search_query.hpp"// SearchExpr
#include "ed2k/share/known_file.hpp"
namespace ed2k::server {

struct LoginResult {
  std::uint32_t client_id=0, flags=0; bool high_id=false;
  // P3(GAP_AUDIT): 登录窗口内服务器推送的 OP_SERVERMESSAGE 文本, 按到达顺序。
  // 【为什么必须带出来】on_event 的订阅发生在 connect_and_login **之后**(Session 拿到
  // LoginSession 才能订阅它的 conn), 于是服务器在 IDCHANGE 之前发的那几条最有价值的文本
  // ——"server full" / "you are banned" / "this server requires eMule 0.50+"——全部落在无人
  // 订阅的窗口里被静默丢弃, 用户只看到一个 timed_out/login_rejected。这里在登录期间就地缓存,
  // 成功时随结果带出; 失败时留在连接对象上, 由 login_messages() 取。
  std::vector<std::string> messages;
};

struct ServerStatusEvent      { std::uint32_t users=0, files=0; };
struct ServerMessageEvent     { std::string text; };
struct ServerIdentEvent       { MD4Hash hash; IPv4 ip; std::uint16_t port=0; std::string name, description; };
struct ServerListEvent        { std::vector<std::pair<IPv4,std::uint16_t>> servers; };
struct CallbackRequestedEvent { IPv4 ip; std::uint16_t port=0; };
// P3(GAP_AUDIT): OP_CALLBACK_FAIL(0x36) —— 我方发过 OP_CALLBACKREQUEST 之后, 服务器发现那个
// LowID 客户端已离线/不可达时立刻回这一帧(载荷 = 被请求的 client_id)。没有它, 每一个这样的
// LowID 源都要白等满一整个 accept 超时(30s)才放弃: 收到本帧就该立刻把那个 client_id 从"等回连"
// 的表里摘掉并判为失败, 而不是等超时。
// 注: 消费方(download.cpp 的回调等待腿)尚未接线, 本事件目前只保证"出得来"。
struct CallbackFailedEvent    { std::uint32_t client_id=0; };
// 新增的取值一律追加在**末尾**: 消费方用 get_if/holds_alternative 按类型取, 追加是兼容的,
// 但插入到中间会改变既有 alternative 的 index(有人按 index 取就会静默走样)。
using ServerEvent = std::variant<ServerStatusEvent, ServerMessageEvent, ServerIdentEvent,
                                 ServerListEvent, CallbackRequestedEvent, CallbackFailedEvent>;

class ServerConnection {
  struct SubscriptionState;
 public:
  class Subscription {
   public:
    Subscription() noexcept = default;
    ~Subscription();
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    Subscription(Subscription&& other) noexcept;
    Subscription& operator=(Subscription&& other) noexcept;

   private:
    friend class ServerConnection;
    Subscription(std::weak_ptr<SubscriptionState> state, std::size_t id) noexcept;
    void reset() noexcept;

    std::weak_ptr<SubscriptionState> state_;
    std::size_t id_ = 0;
  };

  explicit ServerConnection(boost::asio::any_io_executor ex);
  ~ServerConnection();
  ServerConnection(const ServerConnection&) = delete;
  ServerConnection& operator=(const ServerConnection&) = delete;
  ServerConnection(ServerConnection&&) noexcept;
  ServerConnection& operator=(ServerConnection&&) noexcept;

  [[nodiscard]] Subscription on_event(std::function<void(const ServerEvent&)> sink);
  void set_ip_filter(std::shared_ptr<const infra::IPFilter> filter, std::uint8_t level = 127);

  boost::asio::awaitable<tl::expected<LoginResult,std::error_code>>
    connect_and_login(IPv4 ip, std::uint16_t port, const LoginParams&, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<LoginResult,std::error_code>>
    connect_and_login_via_proxy(const infra::ProxyConfig& proxy,
                                IPv4 ip,
                                std::uint16_t port,
                                const LoginParams&,
                                std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<std::vector<SearchResultItem>,std::error_code>>
    search(const SearchExpr&, std::chrono::milliseconds timeout);
  // 请求上一次 search 的后续批次结果(eMule OP_QUERY_MORE_RESULT)。
  // 必须在同一连接上 search 成功之后串行调用; 服务器端到底时通常直接超时或回空列表。
  boost::asio::awaitable<tl::expected<std::vector<SearchResultItem>,std::error_code>>
    search_more(std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<FoundSources,std::error_code>>
    get_sources(const FileHash&, std::uint64_t size, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<std::vector<std::pair<IPv4,std::uint16_t>>,std::error_code>>
    get_server_list(std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    callback_request(std::uint32_t client_id, std::chrono::milliseconds timeout);
  // P0-1 余留: OFFERFILES 的每条目 client_id/port 现在由本连接**自己**从登录结果里填
  // (connect_and_login 记下 IDCHANGE 给的 client_id/high_id 与 LoginParams::client_port),
  // 调用方无需也不应再传 —— 见 .cpp 里的取值规则与对照。
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    publish_files(std::span<const ed2k::share::KnownFile> files);
  // P3: 最近一次 connect_and_login* 期间收到的服务器文本消息(成功时同 LoginResult::messages)。
  // 登录**失败**时结果对象根本没构造出来, 只能从这里取原因文本。
  [[nodiscard]] const std::vector<std::string>& login_messages() const noexcept;
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    receive_events(std::chrono::milliseconds timeout);
  void close() noexcept;
  bool is_open() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}
