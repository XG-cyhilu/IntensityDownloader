#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef _WIN32
#  include <sys/wait.h>
#endif

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>

#include "ed2k/codec/tag.hpp"
#include "ed2k/kad/keywords.hpp"
#include "ed2k/kad/messages.hpp"
#include "ed2k/kad/network.hpp"
#include "ed2k/kad/nodes_dat.hpp"
#include "ed2k/kad/udp_crypto.hpp"
#include "ed2k/infra/ip_filter.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/net/udp_framing.hpp"
#include "ed2k/net/udp_socket.hpp"
#include "ed2k/util/error.hpp"

using namespace ed2k;
using namespace ed2k::kad;
namespace asio = boost::asio;
using udp = asio::ip::udp;
using namespace std::chrono_literals;

namespace {
template <class F>
void run_coro(net::IoRuntime& rt, F&& body) {
  bool done = false;
  asio::co_spawn(
      rt.context(),
      [&]() -> asio::awaitable<void> {
        co_await body();
        done = true;
        co_return;
      },
      [&](std::exception_ptr e) {
        rt.stop();
        if (e) {
          std::rethrow_exception(e);
        }
      });
  rt.run();
  rt.restart();
  EXPECT_TRUE(done);
}

KadID kid(const char* hex) {
  return *KadID::from_hex(hex);
}

IPv4 loopback_ip() {
  return *IPv4::from_dotted("127.0.0.1");
}

KadNetworkOptions options(const char* id_hex, std::uint16_t tcp_port) {
  return KadNetworkOptions{
      .id = kid(id_hex),
      .ip = loopback_ip(),
      .tcp_port = tcp_port,
      .version = kad2_version,
  };
}

udp::endpoint endpoint_for(const KadNetwork& network) {
  return udp::endpoint(asio::ip::address_v4::loopback(), network.local_endpoint().port());
}

Contact contact(const char* id_hex, std::uint16_t udp_port, std::uint16_t tcp_port) {
  return Contact{
      .id = kid(id_hex),
      .ip = loopback_ip(),
      .udp_port = udp_port,
      .tcp_port = tcp_port,
      .version = kad2_version,
  };
}

codec::Tag string_tag(std::uint8_t name_id, std::string value) {
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = std::move(value);
  return tag;
}

codec::Tag int_tag(std::uint8_t name_id, std::uint64_t value) {
  codec::Tag tag;
  tag.name_str = std::string(1, static_cast<char>(name_id));
  tag.value = value;
  return tag;
}

KadSearchEntry file_entry(const char* file_hex, std::string name, std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(file_hex),
      .tags = {string_tag(tag::filename, std::move(name)), int_tag(tag::file_size, size)},
  };
}

KadSearchEntry source_entry(const char* source_hex, std::uint16_t tcp_port, std::uint16_t udp_port,
                            std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(source_hex),
      .tags = {int_tag(tag::source_type, 1), int_tag(tag::source_port, tcp_port),
               int_tag(tag::source_udp_port, udp_port), int_tag(tag::file_size, size)},
  };
}

// 生成 103 个互不相同的 answer_id(append_or_replace 按 answer_id 去重, 重复的会被合并掉)。
std::string indexed_source_hex(std::size_t index) {
  static const char digits[] = "0123456789abcdef";
  std::string hex(32, 'b');
  hex[28] = digits[(index >> 12) & 0xfu];
  hex[29] = digits[(index >> 8) & 0xfu];
  hex[30] = digits[(index >> 4) & 0xfu];
  hex[31] = digits[index & 0xfu];
  return hex;
}

KadSearchEntry note_entry(const char* source_hex, std::string description, std::uint64_t size) {
  return KadSearchEntry{
      .answer_id = kid(source_hex),
      .tags = {string_tag(tag::description, std::move(description)), int_tag(tag::file_rating, 4),
               int_tag(tag::file_size, size)},
  };
}

// 下面三个是给"真的把 ed2k-tool 跑起来"的用例用的: 这一批要锁的是**生产路径**, 而 CLI 的查找
// 候选取法只有把命令实际执行一遍才算数(库里再怎么测也只是测了库自己的调用)。
std::optional<std::filesystem::path> find_ed2k_tool() {
#ifdef _WIN32
  constexpr const char* exe = "ed2k-tool.exe";
#else
  constexpr const char* exe = "ed2k-tool";
#endif
  const auto cwd = std::filesystem::current_path();
  const std::filesystem::path candidates[] = {
      cwd / exe,
      cwd / "Debug" / exe,
      cwd / "Release" / exe,
      cwd / "build" / "default" / "Debug" / exe,
      cwd / "build" / "default" / "Release" / exe,
      cwd.parent_path() / exe,
      cwd.parent_path() / "Debug" / exe,
      cwd.parent_path() / "Release" / exe,
  };
  for (const auto& candidate : candidates) {
    if (std::filesystem::exists(candidate)) {
      return candidate;
    }
  }
  return std::nullopt;
}

// 命令名与位置参数按原样给(cmd.exe 认不了被引号包住的正斜杠路径), 只有重定向目标加引号。
std::string shell_path(const std::filesystem::path& path) {
  return path.generic_string();
}

std::string shell_quoted(const std::filesystem::path& path) {
#ifdef _WIN32
  return "\"" + path.generic_string() + "\"";
#else
  return "'" + path.generic_string() + "'";
#endif
}

int process_exit_code(int rc) {
#ifdef _WIN32
  return rc;
#else
  return WIFEXITED(rc) ? WEXITSTATUS(rc) : rc;
#endif
}

std::string read_text_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

asio::awaitable<void> serve_n(KadNetwork& network, int count) {
  for (int i = 0; i < count; ++i) {
    (void)co_await network.serve_once(500ms);
  }
  co_return;
}

asio::awaitable<void> serve_legacy_bootstrap(net::UdpSocket& socket, Contact self, Contact known) {
  // 2s(原 500ms): bootstrap 改成分批探测后, 晚序 seed 的引导包与 HELLO 回落包分别落在两个
  // timeout 窗口的靠后位置, mock 侧的等待窗口必须覆盖整段节律。
  auto bootstrap = co_await socket.recv_from(2s);
  EXPECT_TRUE(bootstrap.has_value());
  if (!bootstrap) {
    co_return;
  }
  EXPECT_EQ(bootstrap->first.protocol, kad_protocol);
  EXPECT_EQ(bootstrap->first.opcode, opcode::kad2_bootstrap_req);

  auto hello = co_await socket.recv_from(2s);
  EXPECT_TRUE(hello.has_value());
  if (!hello) {
    co_return;
  }
  EXPECT_EQ(hello->first.protocol, kad_protocol);
  EXPECT_EQ(hello->first.opcode, opcode::kad2_hello_req);

  auto sent_hello = co_await socket.send_to(hello->second, encode_kad2_hello_res(self));
  EXPECT_TRUE(sent_hello.has_value());
  if (!sent_hello) {
    co_return;
  }

  auto request = co_await socket.recv_from(2s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  auto decoded = decode_kad2_req(request->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }

  std::vector<Contact> contacts{known};
  auto sent_contacts = co_await socket.send_to(request->second, encode_kad2_res(decoded->target, contacts));
  EXPECT_TRUE(sent_contacts.has_value());
  co_return;
}

asio::awaitable<void> serve_closest_without_search_response(net::UdpSocket& socket, Contact known) {
  auto request = co_await socket.recv_from(1s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  auto decoded = decode_kad2_req(request->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }

  std::vector<Contact> contacts{known};
  auto sent_contacts = co_await socket.send_to(request->second, encode_kad2_res(decoded->target, contacts));
  EXPECT_TRUE(sent_contacts.has_value());

  auto search = co_await socket.recv_from(1s);
  if (search) {
    EXPECT_EQ(search->first.protocol, kad_protocol);
    EXPECT_EQ(search->first.opcode, opcode::kad2_search_key_req);
  }
  co_return;
}

asio::awaitable<void> serve_far_closest_without_search_request(net::UdpSocket& socket, Contact known) {
  auto request = co_await socket.recv_from(1s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  auto decoded = decode_kad2_req(request->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }

  std::vector<Contact> contacts{known};
  auto sent_contacts = co_await socket.send_to(request->second, encode_kad2_res(decoded->target, contacts));
  EXPECT_TRUE(sent_contacts.has_value());

  auto search = co_await socket.recv_from(100ms);
  EXPECT_FALSE(search.has_value());
  if (!search) {
    EXPECT_EQ(search.error(), make_error_code(errc::timed_out));
  }
  co_return;
}

// 模仿 eMule 索引侧 CIndexed::SendValidSourceResult 的分片下发: 命中结果按每 fragment_size 条
// 切成多封 KADEMLIA2_SEARCH_RES 连续发出。
asio::awaitable<void> serve_source_search_in_fragments(net::UdpSocket& socket, KadID sender_id,
                                                       std::vector<KadSearchEntry> entries,
                                                       std::size_t fragment_size) {
  auto request = co_await socket.recv_from(2s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  auto closest = decode_kad2_req(request->first);
  EXPECT_TRUE(closest.has_value());
  if (!closest) {
    co_return;
  }
  const std::vector<Contact> none;
  auto sent_closest = co_await socket.send_to(request->second, encode_kad2_res(closest->target, none));
  EXPECT_TRUE(sent_closest.has_value());
  if (!sent_closest) {
    co_return;
  }

  auto search = co_await socket.recv_from(2s);
  EXPECT_TRUE(search.has_value());
  if (!search) {
    co_return;
  }
  EXPECT_EQ(search->first.protocol, kad_protocol);
  EXPECT_EQ(search->first.opcode, opcode::kad2_search_source_req);
  auto decoded = decode_kad2_search_source_req(search->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }

  for (std::size_t offset = 0; offset < entries.size(); offset += fragment_size) {
    const auto count = std::min(fragment_size, entries.size() - offset);
    auto fragment = std::span<const KadSearchEntry>(entries.data() + offset, count);
    auto sent = co_await socket.send_to(search->second,
                                        encode_kad2_search_res(sender_id, decoded->target, fragment));
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      co_return;
    }
  }
  co_return;
}

// K3: 裸 socket 扮演一个在 HELLO_RES 里置了 requestsACK 的节点(eMule 在"还没验证过对方 IP"时
// 一定会置这一位), 然后核对我方是否补上了三次握手的第三程 KADEMLIA2_HELLO_RES_ACK(0x22)。
asio::awaitable<void> serve_hello_requesting_ack(net::UdpSocket& socket, Contact self,
                                                 bool& saw_misc_options_tag, bool& saw_ack,
                                                 KadID& ack_id) {
  auto request = co_await socket.recv_from(1s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  EXPECT_EQ(request->first.opcode, opcode::kad2_hello_req);
  // 我方 HELLO 必须带 TAG_KADMISCOPTIONS: payload = 16B id + 2B tcp + 1B version + 1B tagcount。
  saw_misc_options_tag = request->first.payload.size() > 19 &&
                         std::to_integer<unsigned>(request->first.payload[19]) == 1u;

  // 具名变量: co_await 表达式里带花括号初始化会踩 GCC 13 的协程 ICE(见仓库记录)。
  KadHelloOptions ack_requested;
  ack_requested.request_ack = true;
  auto response = encode_kad2_hello_res(self, ack_requested);
  auto sent = co_await socket.send_to(request->second, response);
  EXPECT_TRUE(sent.has_value());
  if (!sent) {
    co_return;
  }

  auto ack = co_await socket.recv_from(1s);
  EXPECT_TRUE(ack.has_value()) << "K3: HELLO_RES 里的 requestsACK 必须换来一封 0x22";
  if (!ack) {
    co_return;
  }
  EXPECT_EQ(ack->first.opcode, opcode::kad2_hello_res_ack);
  auto decoded = decode_kad2_hello_res_ack(ack->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }
  saw_ack = true;
  ack_id = *decoded;
  co_return;
}

// 裸 socket 扮演一个"愿意当 buddy"的开放节点: 收到 FIND_BUDDY_REQ 后原样回送 buddy_id
// (请求方要校验 ~response.buddy_id == 自己的 KadID)。我方 KadNetwork 自己已经不再应答该请求
// (见 BuddyRequestIsNotAnsweredWhileCallbackRelayIsMissing), 所以请求方一侧的路径只能这样测。
asio::awaitable<void> serve_buddy_handshake(net::UdpSocket& socket, KadID user_hash,
                                            std::uint16_t tcp_port) {
  auto request = co_await socket.recv_from(1s);
  EXPECT_TRUE(request.has_value());
  if (!request) {
    co_return;
  }
  EXPECT_EQ(request->first.opcode, opcode::kademlia_find_buddy_req);
  auto decoded = decode_kademlia_find_buddy_req(request->first);
  EXPECT_TRUE(decoded.has_value());
  if (!decoded) {
    co_return;
  }
  auto sent = co_await socket.send_to(request->second,
                                      encode_kademlia_find_buddy_res(decoded->buddy_id, user_hash,
                                                                     tcp_port));
  EXPECT_TRUE(sent.has_value());
  co_return;
}

// W4-1: 裸 socket 扮演一个"帮你看外网端口"的节点。reported_port 故意不等于请求方的本地绑定端口 ——
// 那正是经过 NAT 端口映射之后的真实样子, 也是本地端口不能当唯一判据的原因。
asio::awaitable<void> serve_ping_reporting_port(net::UdpSocket& socket, std::uint16_t reported_port) {
  auto ping = co_await socket.recv_from(1s);
  EXPECT_TRUE(ping.has_value());
  if (!ping) {
    co_return;
  }
  EXPECT_EQ(ping->first.protocol, kad_protocol);
  EXPECT_EQ(ping->first.opcode, opcode::kad2_ping);
  EXPECT_TRUE(ping->first.payload.empty());
  auto sent = co_await socket.send_to(ping->second, encode_kad2_pong(reported_port));
  EXPECT_TRUE(sent.has_value());
  co_return;
}
} // namespace

TEST(KadNetwork, HelloRoundTripUpdatesRoutingTables) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork a(rt.executor(), options("00000000000000000000000000000001", 5501));
    KadNetwork b(rt.executor(), options("00000000000000000000000000000002", 5502));

    asio::co_spawn(rt.context(), serve_n(b, 1), asio::detached);

    auto remote = co_await a.send_hello(endpoint_for(b), 1s);
    EXPECT_TRUE(remote.has_value());
    if (!remote) {
      co_return;
    }

    EXPECT_EQ(remote->id, b.self_contact().id);
    EXPECT_EQ(remote->tcp_port, 5502);
    EXPECT_NE(a.routing_table().find(b.self_contact().id), nullptr);
    EXPECT_NE(b.routing_table().find(a.self_contact().id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, IpFilterRejectsOutboundUdpBeforeSend) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    auto filter = std::make_shared<ed2k::infra::IPFilter>();
    filter->add(ed2k::infra::IPRange{
        .start = loopback_ip(),
        .end = loopback_ip(),
        .level = 200,
        .name = "loopback",
    });
    auto opts = options("00000000000000000000000000000001", 5591);
    opts.ip_filter = filter;
    opts.ip_filter_level = 127;
    KadNetwork network(rt.executor(), opts);

    auto r = co_await network.send_hello(udp::endpoint(asio::ip::address_v4::loopback(), 5592), 50ms);
    EXPECT_FALSE(r.has_value());
    if (!r) {
      EXPECT_EQ(r.error(), make_error_code(errc::ip_filtered));
    }
    co_return;
  });
}

TEST(KadNetwork, ReqReturnsClosestContactsAndRejectsWrongReceiverCheck) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork requester(rt.executor(), options("00000000000000000000000000000001", 5601));
    KadNetwork responder(rt.executor(), options("00000000000000000000000000000002", 5602));
    auto close_contact = contact("00000000000000000000000000000003", 5603, 6603);
    auto far_contact = contact("80000000000000000000000000000000", 5604, 6604);
    EXPECT_TRUE(responder.routing_table().add_or_update(close_contact));
    EXPECT_TRUE(responder.routing_table().add_or_update(far_contact));

    asio::co_spawn(rt.context(), serve_n(responder, 1), asio::detached);
    auto contacts = co_await requester.request_closest(responder.self_contact(),
                                                       kid("00000000000000000000000000000000"), 1, 1s);
    EXPECT_TRUE(contacts.has_value());
    if (!contacts) {
      co_return;
    }
    EXPECT_EQ(contacts->size(), 1u);
    if (contacts->empty()) {
      co_return;
    }
    EXPECT_EQ((*contacts)[0].id, close_contact.id);
    EXPECT_NE(requester.routing_table().find(close_contact.id), nullptr);

    net::UdpSocket probe(rt.executor());
    asio::co_spawn(rt.context(), serve_n(responder, 1), asio::detached);
    auto bad_req = encode_kad2_req(kid("00000000000000000000000000000000"),
                                   kid("ffffffffffffffffffffffffffffffff"), 1);
    auto sent = co_await probe.send_to(endpoint_for(responder), bad_req);
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      co_return;
    }
    auto response = co_await probe.recv_from(150ms);
    EXPECT_FALSE(response.has_value());
    if (!response) {
      EXPECT_EQ(response.error(), make_error_code(errc::timed_out));
    }
    probe.close();
    co_return;
  });
}

TEST(KadNetwork, BootstrapFromSeedLearnsReturnedContacts) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5701));
    KadNetwork seed(rt.executor(), options("00000000000000000000000000000002", 5702));
    KadNetwork known(rt.executor(), options("00000000000000000000000000000003", 5703));
    EXPECT_TRUE(seed.routing_table().add_or_update(known.self_contact()));

    asio::co_spawn(rt.context(), serve_n(seed, 2), asio::detached);
    std::vector<Contact> seeds{seed.self_contact()};
    auto bootstrapped = co_await joining.bootstrap(seeds, 1s);
    EXPECT_TRUE(bootstrapped.has_value());
    if (!bootstrapped) {
      co_return;
    }

    EXPECT_NE(joining.routing_table().find(seed.self_contact().id), nullptr);
    EXPECT_NE(joining.routing_table().find(known.self_contact().id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, BootstrapUsesKad2BootstrapRequestResponse) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5711));
    KadNetwork seed(rt.executor(), options("00000000000000000000000000000002", 5712));
    KadNetwork known(rt.executor(), options("00000000000000000000000000000003", 5713));
    EXPECT_TRUE(seed.routing_table().add_or_update(known.self_contact()));

    asio::co_spawn(rt.context(), serve_n(seed, 1), asio::detached);
    std::vector<Contact> seeds{seed.self_contact()};
    auto bootstrapped = co_await joining.bootstrap(seeds, 1s);
    EXPECT_TRUE(bootstrapped.has_value());
    if (!bootstrapped) {
      co_return;
    }

    EXPECT_NE(joining.routing_table().find(seed.self_contact().id), nullptr);
    EXPECT_NE(joining.routing_table().find(known.self_contact().id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, BootstrapFanoutReachesLaterLiveSeedWithinOneTimeoutWindow) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5721));
    KadNetwork live_seed(rt.executor(), options("00000000000000000000000000000002", 5722));
    KadNetwork known(rt.executor(), options("00000000000000000000000000000003", 5723));
    EXPECT_TRUE(live_seed.routing_table().add_or_update(known.self_contact()));

    std::vector<std::unique_ptr<net::UdpSocket>> silent_sockets;
    std::vector<Contact> seeds;
    for (int i = 0; i < 6; ++i) {
      silent_sockets.push_back(std::make_unique<net::UdpSocket>(rt.executor()));
      seeds.push_back(contact("10000000000000000000000000000000",
                              silent_sockets.back()->local_endpoint().port(),
                              static_cast<std::uint16_t>(6700 + i)));
    }
    seeds.push_back(live_seed.self_contact());

    asio::co_spawn(rt.context(), serve_n(live_seed, 1), asio::detached);
    const auto started = std::chrono::steady_clock::now();
    // K6 之后 bootstrap 按小批次串行探测(每批 3 个 seed, 批的等待窗口 = 剩余预算 / 预留批数),
    // 所以要让 7 个 seed 都在一个 timeout 窗口里被轮到, 预算必须够切成 3 批 —— 原先的 50ms
    // 会被 Windows 15.6ms 的定时器粒度啃掉大半, 与"晚序 seed 仍能被试到"这个断言意图无关。
    auto bootstrapped = co_await joining.bootstrap(seeds, 300ms);
    const auto elapsed = std::chrono::steady_clock::now() - started;

    EXPECT_TRUE(bootstrapped.has_value());
    if (!bootstrapped) {
      co_return;
    }
    EXPECT_LT(elapsed, 1s);
    EXPECT_NE(joining.routing_table().find(known.self_contact().id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, BootstrapHelloFallbackFansOutToLaterLegacySeedWithinOneTimeoutWindow) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5731));
    net::UdpSocket legacy_socket(rt.executor());
    auto legacy_contact = contact("00000000000000000000000000000002",
                                  legacy_socket.local_endpoint().port(), 5732);
    legacy_contact.version = 5;
    auto known_contact = contact("00000000000000000000000000000003", 5733, 6733);
    known_contact.version = 5;

    std::vector<std::unique_ptr<net::UdpSocket>> silent_sockets;
    std::vector<Contact> seeds;
    for (int i = 0; i < 6; ++i) {
      silent_sockets.push_back(std::make_unique<net::UdpSocket>(rt.executor()));
      auto silent = contact("10000000000000000000000000000000",
                            silent_sockets.back()->local_endpoint().port(),
                            static_cast<std::uint16_t>(6800 + i));
      silent.version = 5;
      seeds.push_back(silent);
    }
    seeds.push_back(legacy_contact);

    asio::co_spawn(rt.context(), serve_legacy_bootstrap(legacy_socket, legacy_contact, known_contact),
                   asio::detached);
    const auto started = std::chrono::steady_clock::now();
    // 同上: 预算要够把 7 个 seed 切成 3 批。HELLO 回落轮是第二个 timeout 窗口(引导轮先整轮
    // 打空), 所以 elapsed 的上界按两轮预算给。
    auto bootstrapped = co_await joining.bootstrap(seeds, 300ms);
    const auto elapsed = std::chrono::steady_clock::now() - started;

    EXPECT_TRUE(bootstrapped.has_value());
    if (!bootstrapped) {
      co_return;
    }
    EXPECT_LT(elapsed, 1500ms);
    EXPECT_NE(joining.routing_table().find(known_contact.id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, BootstrapStopsProbingRemainingSeedsAfterFirstAnswer) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5761));
    KadNetwork live_seed(rt.executor(), options("00000000000000000000000000000002", 5762));

    std::vector<std::unique_ptr<net::UdpSocket>> silent_sockets;
    std::vector<Contact> seeds{live_seed.self_contact()};
    for (int i = 0; i < 5; ++i) {
      silent_sockets.push_back(std::make_unique<net::UdpSocket>(rt.executor()));
      seeds.push_back(contact("10000000000000000000000000000000",
                              silent_sockets.back()->local_endpoint().port(),
                              static_cast<std::uint16_t>(6900 + i)));
    }
    net::UdpSocket tail_socket(rt.executor());
    seeds.push_back(contact("00000000000000000000000000000003", tail_socket.local_endpoint().port(), 5763));

    asio::co_spawn(rt.context(), serve_n(live_seed, 1), asio::detached);
    auto bootstrapped = co_await joining.bootstrap(seeds, 300ms);
    EXPECT_TRUE(bootstrapped.has_value());

    // K6: 第一批(前 3 个 seed)里就有活节点应答后, 第 7 个 seed 属于第 3 批, 不该再被打扰。
    // 旧实现把全部 seeds 一次性广播, 应答与否都照发, 失败还要再全量打一遍 HELLO。
    auto probe = co_await tail_socket.recv_from(100ms);
    EXPECT_FALSE(probe.has_value());
    if (!probe) {
      EXPECT_EQ(probe.error(), make_error_code(errc::timed_out));
    }
    tail_socket.close();
    co_return;
  });
}

TEST(KadNetwork, BootstrapDoesNotAddUnansweredSeedToRoutingTable) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5771));
    net::UdpSocket silent_socket(rt.executor());
    auto seed = contact("00000000000000000000000000000002", silent_socket.local_endpoint().port(), 5772);

    std::vector<Contact> seeds{seed};
    auto bootstrapped = co_await joining.bootstrap(seeds, 60ms);
    EXPECT_FALSE(bootstrapped.has_value());

    // K6: nodes.dat 里的条目没经过任何往返验证, 应答之前不得进路由表 —— 旧实现无条件
    // add_or_update, 一份陈旧文件就能单方面决定我们路由表的内容。
    EXPECT_EQ(joining.routing_table().find(seed.id), nullptr);
    silent_socket.close();
    co_return;
  });
}

TEST(KadNetwork, PublishKeywordThenSearchFindsFile) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5801));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5802));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5803));
    const auto key = kid("00000000000000000000000000000000");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), key, files, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto results = co_await searcher.search_keyword(peers, key, 1s);
    EXPECT_TRUE(results.has_value());
    if (!results) {
      co_return;
    }
    EXPECT_EQ(results->size(), 1u);
    if (results->empty()) {
      co_return;
    }
    EXPECT_EQ((*results)[0].answer_id, files[0].answer_id);
    EXPECT_EQ(file_name((*results)[0]), "ubuntu.iso");
    EXPECT_EQ(file_size((*results)[0]), 123456789ull);
    co_return;
  });
}

TEST(KadNetwork, SearchKeywordIgnoresStaleBootstrapResponse) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5804));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5805));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5806));
    const auto key = kid("00000000000000000000000000000000");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), key, files, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    net::UdpSocket stale_sender(rt.executor());
    auto stale = co_await stale_sender.send_to(endpoint_for(searcher),
                                               encode_kad2_bootstrap_res(indexer.self_contact(), {}));
    EXPECT_TRUE(stale.has_value());
    if (!stale) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto results = co_await searcher.search_keyword(peers, key, 1s);
    EXPECT_TRUE(results.has_value()) << (results ? "" : results.error().message());
    if (!results) {
      co_return;
    }
    EXPECT_EQ(results->size(), 1u);
    if (results->empty()) {
      co_return;
    }
    EXPECT_EQ((*results)[0].answer_id, files[0].answer_id);
    stale_sender.close();
    co_return;
  });
}

TEST(KadNetwork, SearchKeywordExpandsWhenSeedHasNoIndexedResponse) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5807));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5808));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5809));
    net::UdpSocket seed_socket(rt.executor());
    auto seed = contact("00000000000000000000000000000004",
                        seed_socket.local_endpoint().port(), 5810);
    seed.version = 5;
    const auto key = kid("00000000000000000000000000000000");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), key, files, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    asio::co_spawn(rt.context(), serve_closest_without_search_response(seed_socket, indexer.self_contact()),
                   asio::detached);
    std::vector<Contact> peers{seed};
    auto results = co_await searcher.search_keyword(peers, key, 2s);
    EXPECT_TRUE(results.has_value()) << (results ? "" : results.error().message());
    if (!results) {
      co_return;
    }
    EXPECT_EQ(results->size(), 1u);
    if (results->empty()) {
      co_return;
    }
    EXPECT_EQ((*results)[0].answer_id, files[0].answer_id);
    seed_socket.close();
    co_return;
  });
}

TEST(KadNetwork, SearchKeywordDoesNotQueryFarSeedForIndexedValues) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5815));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5816));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5817));
    net::UdpSocket seed_socket(rt.executor());
    auto seed = contact("40000000000000000000000000000000",
                        seed_socket.local_endpoint().port(), 5818);
    seed.version = 5;
    const auto key = kid("00000000000000000000000000000000");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), key, files, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    asio::co_spawn(rt.context(), serve_far_closest_without_search_request(seed_socket, indexer.self_contact()),
                   asio::detached);
    std::vector<Contact> peers{seed};
    auto results = co_await searcher.search_keyword(peers, key, 2s);
    EXPECT_TRUE(results.has_value()) << (results ? "" : results.error().message());
    if (!results) {
      seed_socket.close();
      co_return;
    }
    EXPECT_EQ(results->size(), 1u);
    seed_socket.close();
    co_return;
  });
}

TEST(KadNetwork, SearchKeywordDiscoversIndexerThroughClosestNode) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5811));
    KadNetwork seed(rt.executor(), options("00000000000000000000000000000002", 5812));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000003", 5813));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000004", 5814));
    const auto key = kid("00000000000000000000000000000000");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};
    EXPECT_TRUE(seed.routing_table().add_or_update(indexer.self_contact()));

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    asio::co_spawn(rt.context(), serve_n(seed, 2), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), key, files, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    std::vector<Contact> peers{seed.self_contact()};
    auto results = co_await searcher.search_keyword(peers, key, 1s);
    EXPECT_TRUE(results.has_value());
    if (!results) {
      co_return;
    }
    EXPECT_EQ(results->size(), 1u);
    if (results->empty()) {
      co_return;
    }
    EXPECT_EQ((*results)[0].answer_id, files[0].answer_id);
    EXPECT_NE(searcher.routing_table().find(indexer.self_contact().id), nullptr);
    co_return;
  });
}

TEST(KadNetwork, PublishSourceThenFindSourcesDeduplicates) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5901));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5902));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5903));
    const auto file = kid("00000000000000000000000000000000");
    const auto first = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);
    const auto updated = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4663, 4666, 123456789ull);

    asio::co_spawn(rt.context(), serve_n(indexer, 4), asio::detached);
    auto publish_first = co_await publisher.publish_source(indexer.self_contact(), file, first, 1s);
    EXPECT_TRUE(publish_first.has_value());
    if (!publish_first) {
      co_return;
    }
    auto publish_updated = co_await publisher.publish_source(indexer.self_contact(), file, updated, 1s);
    EXPECT_TRUE(publish_updated.has_value());
    if (!publish_updated) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources) {
      co_return;
    }
    EXPECT_EQ(sources->size(), 1u);
    if (sources->empty()) {
      co_return;
    }
    EXPECT_EQ((*sources)[0].answer_id, updated.answer_id);
    EXPECT_EQ(source_tcp_port((*sources)[0]), 4663);
    EXPECT_EQ(source_udp_port((*sources)[0]), 4666);
    co_return;
  });
}

TEST(KadNetwork, PublishSourceIndexesSenderIpForSearchResults) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5904));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5905));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5906));
    const auto file = kid("00000000000000000000000000000000");
    const auto source = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);

    asio::co_spawn(rt.context(), serve_n(indexer, 3), asio::detached);
    auto publish = co_await publisher.publish_source(indexer.self_contact(), file, source, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources || sources->empty()) {
      co_return;
    }

    auto ip = source_ip((*sources)[0]);
    EXPECT_TRUE(ip.has_value());
    if (!ip) {
      co_return;
    }
    EXPECT_EQ(ip->to_dotted(), "127.0.0.1");
    EXPECT_EQ(source_tcp_port((*sources)[0]), 4662);
    EXPECT_EQ(source_udp_port((*sources)[0]), 4665);
    co_return;
  });
}

TEST(KadNetwork, FindSourcesAggregatesAndDeduplicatesAcrossPeers) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5911));
    KadNetwork first_indexer(rt.executor(), options("00000000000000000000000000000002", 5912));
    KadNetwork second_indexer(rt.executor(), options("00000000000000000000000000000003", 5913));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000004", 5914));
    const auto file = kid("00000000000000000000000000000000");
    const auto first = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);
    const auto updated = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4663, 4666, 123456789ull);

    asio::co_spawn(rt.context(), serve_n(first_indexer, 3), asio::detached);
    asio::co_spawn(rt.context(), serve_n(second_indexer, 3), asio::detached);
    auto publish_first = co_await publisher.publish_source(first_indexer.self_contact(), file, first, 1s);
    EXPECT_TRUE(publish_first.has_value());
    if (!publish_first) {
      co_return;
    }
    auto publish_updated = co_await publisher.publish_source(second_indexer.self_contact(), file, updated, 1s);
    EXPECT_TRUE(publish_updated.has_value());
    if (!publish_updated) {
      co_return;
    }

    std::vector<Contact> peers{first_indexer.self_contact(), second_indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources) {
      co_return;
    }
    EXPECT_EQ(sources->size(), 1u);
    if (sources->empty()) {
      co_return;
    }
    EXPECT_EQ((*sources)[0].answer_id, updated.answer_id);
    EXPECT_EQ(source_tcp_port((*sources)[0]), 4663);
    EXPECT_EQ(source_udp_port((*sources)[0]), 4666);
    co_return;
  });
}

TEST(KadNetwork, FindSourcesAccumulatesFragmentedSearchResponses) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000001", 5991));
    net::UdpSocket indexer_socket(rt.executor());
    auto indexer = contact("00000000000000000000000000000002",
                           indexer_socket.local_endpoint().port(), 5992);
    indexer.version = 5;   // < 6 => 明文收发, 裸 socket 才能直接解析/构造分片
    const auto file = kid("00000000000000000000000000000000");

    std::vector<KadSearchEntry> published;
    published.reserve(103);
    for (std::size_t i = 0; i < 103; ++i) {
      published.push_back(source_entry(indexed_source_hex(i).c_str(), 4662, 4665, 123456789ull));
    }

    asio::co_spawn(rt.context(),
                   serve_source_search_in_fragments(indexer_socket, indexer.id, published, 50),
                   asio::detached);
    std::vector<Contact> peers{indexer};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 2s);
    EXPECT_TRUE(sources.has_value()) << (sources ? "" : sources.error().message());
    if (!sources) {
      indexer_socket.close();
      co_return;
    }

    // K1: eMule 索引侧按每包 50 条分片(单次查询最多 300 条), 50+50+3 三封必须全部累积。
    // 旧实现在第一封之后无条件 break, 只能拿到 50 条, 而且该 peer 已进 searched 集合,
    // 后续分片落进下一轮 request_closest 的 recv 循环被 decode 判失败丢弃, 不可补。
    EXPECT_EQ(sources->size(), 103u);
    indexer_socket.close();
    co_return;
  });
}

TEST(KadNetwork, PublishNotesThenSearchNotesFindsComment) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5921));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5922));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5923));
    const auto file = kid("00000000000000000000000000000000");
    const auto note = note_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "works", 123456789ull);

    asio::co_spawn(rt.context(), serve_n(indexer, 3), asio::detached);
    auto publish = co_await publisher.publish_notes(indexer.self_contact(), file, note, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto notes = co_await searcher.search_notes(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(notes.has_value());
    if (!notes) {
      co_return;
    }
    EXPECT_EQ(notes->size(), 1u);
    if (notes->empty()) {
      co_return;
    }
    EXPECT_EQ((*notes)[0].answer_id, note.answer_id);
    EXPECT_EQ(file_size((*notes)[0]), 123456789ull);
    co_return;
  });
}

TEST(KadNetwork, KadUdpKeyDefaultsToRandomNonZeroPerInstance) {
  net::IoRuntime rt;
  KadNetwork first(rt.executor(), options("00000000000000000000000000000001", 5981));
  KadNetwork second(rt.executor(), options("00000000000000000000000000000002", 5982));

  // K5: verify key = f(kad_udp_key, 对端 IP)。key 是编译期常量时这个函数全世界都能算, 谁都可以
  // 构造带正确 senderVerifyKey 的伪造包, 把受害者路由表里我们那条记录改到任意 IP:port。
  // eMule/aMule 的这把 key 是每个节点各自随机生成的 4 字节私有秘密。
  EXPECT_NE(first.kad_udp_key(), 0u);
  EXPECT_NE(second.kad_udp_key(), 0u);
  EXPECT_NE(first.kad_udp_key(), second.kad_udp_key());

  auto restored_options = options("00000000000000000000000000000003", 5983);
  restored_options.kad_udp_key = 0x10203040;
  KadNetwork restored(rt.executor(), restored_options);
  // 非 0 = 调用方从持久化状态恢复的那把 key, 必须原样生效(跨进程保持同一把 key 是 eMule
  // 在 preferencesKad.dat 里做的事)。
  EXPECT_EQ(restored.kad_udp_key(), 0x10203040u);

  first.close();
  second.close();
  restored.close();
}

TEST(KadNetwork, FirewallUdpResultUpdatesReachabilityState) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork checker(rt.executor(), options("00000000000000000000000000000001", 5931));
    KadNetwork reporter(rt.executor(), options("00000000000000000000000000000002", 5932));

    auto sent_open = co_await reporter.send_udp_firewall_result(checker.self_contact(),
                                                                checker.self_contact().udp_port, 0);
    EXPECT_TRUE(sent_open.has_value());
    if (!sent_open) {
      co_return;
    }
    auto served_open = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_open.has_value());
    if (!served_open) {
      co_return;
    }

    EXPECT_EQ(checker.udp_firewall_state(), KadFirewallState::open);
    EXPECT_TRUE(checker.last_udp_firewall_result().has_value());
    if (!checker.last_udp_firewall_result()) {
      co_return;
    }
    EXPECT_TRUE(checker.last_udp_firewall_result()->reachable);
    EXPECT_EQ(checker.last_udp_firewall_result()->incoming_port, checker.self_contact().udp_port);

    auto sent_bad_port = co_await reporter.send_udp_firewall_result(checker.self_contact(),
                                                                    checker.self_contact().udp_port + 1, 0);
    EXPECT_TRUE(sent_bad_port.has_value());
    if (!sent_bad_port) {
      co_return;
    }
    auto served_bad_port = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_bad_port.has_value());
    if (!served_bad_port) {
      co_return;
    }

    EXPECT_EQ(checker.udp_firewall_state(), KadFirewallState::firewalled);
    EXPECT_TRUE(checker.last_udp_firewall_result().has_value());
    if (!checker.last_udp_firewall_result()) {
      co_return;
    }
    EXPECT_FALSE(checker.last_udp_firewall_result()->reachable);
    EXPECT_EQ(checker.last_udp_firewall_result()->sender_ip.to_dotted(), "127.0.0.1");
    co_return;
  });
}

// W4-1: KADEMLIA2_PING(0x60) 以前只有常量没有 handler, 真收到会掉进 default 判成 protocol_error。
// 在 eMule/aMule 里这一封不是保活, 而是"帮我看一下我的外网 UDP 端口是多少": 应答方必须把**收到
// PING 的那个数据报的源端口**原样写进 PONG。不应答 = 我方纯消费该协议却不提供服务, 且对端会把
// 我们记成不响应的节点。
TEST(KadNetwork, Kad2PingIsAnsweredWithPongCarryingTheSenderSourcePort) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork responder(rt.executor(), options("00000000000000000000000000000002", 5992));
    net::UdpSocket peer_socket(rt.executor());
    const auto peer_port = peer_socket.local_endpoint().port();

    asio::co_spawn(rt.context(), serve_n(responder, 1), asio::detached);

    auto sent = co_await peer_socket.send_to(endpoint_for(responder), encode_kad2_ping());
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      peer_socket.close();
      co_return;
    }

    auto pong = co_await peer_socket.recv_from(1s);
    EXPECT_TRUE(pong.has_value()) << "W4-1: KADEMLIA2_PING 必须换来一封 KADEMLIA2_PONG";
    if (!pong) {
      peer_socket.close();
      co_return;
    }
    EXPECT_EQ(pong->first.protocol, kad_protocol);
    EXPECT_EQ(pong->first.opcode, opcode::kad2_pong);
    auto observed = decode_kad2_pong(pong->first);
    EXPECT_TRUE(observed.has_value());
    if (observed) {
      // 载荷必须是**我们这个数据报的源端口**, 而不是应答方自己的端口 —— 它是对端探测自身外网
      // UDP 端口的唯一信息来源, 回错了等于什么都没告诉它。
      EXPECT_EQ(*observed, peer_port);
      EXPECT_NE(*observed, responder.local_endpoint().port());
    }
    peer_socket.close();
    co_return;
  });
}

// W4-1: 请求方一侧 —— PONG 里的端口必须被记住(SetExternKadPort 的对应物)。
TEST(KadNetwork, ProbeExternalUdpPortRemembersPortReportedByPong) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork prober(rt.executor(), options("00000000000000000000000000000001", 6001));
    net::UdpSocket peer_socket(rt.executor());
    // version 5 = 我方按明文发包, 裸 socket 才能直接解出 PING 并回 PONG。
    auto peer = contact("00000000000000000000000000000002", peer_socket.local_endpoint().port(), 6002);
    peer.version = 5;

    const auto mapped_port = static_cast<std::uint16_t>(prober.local_endpoint().port() ^ 0x0400u);
    asio::co_spawn(rt.context(), serve_ping_reporting_port(peer_socket, mapped_port), asio::detached);

    auto probed = co_await prober.probe_external_udp_port(peer, 1s);
    EXPECT_TRUE(probed.has_value()) << (probed ? "" : probed.error().message());
    if (probed) {
      EXPECT_EQ(*probed, mapped_port);
    }
    EXPECT_TRUE(prober.external_udp_port().has_value());
    if (prober.external_udp_port()) {
      EXPECT_EQ(*prober.external_udp_port(), mapped_port);
    }
    peer_socket.close();
    co_return;
  });
}

// W4-1 的真正后果: KADEMLIA2_FIREWALL_UDP 的可达性判定只比本地绑定端口时, 但凡中间有 NAT/端口
// 映射, 检查方报回来的源端口就永远对不上, 我们把自己恒判成 firewalled —— 而 firewalled 会经
// hello_options() 如实上报, 于是谁都不再把我们放进路由表, 等于自己把自己从 Kad 里摘掉。
// 判定必须像 aMule Process2FirewallUDP 那样接受 extern 或 intern 任一端口。
TEST(KadNetwork, FirewallUdpAcceptsExternalPortLearnedFromPongNotOnlyTheBoundPort) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork checker(rt.executor(), options("00000000000000000000000000000001", 6011));
    KadNetwork reporter(rt.executor(), options("00000000000000000000000000000002", 6012));
    net::UdpSocket ping_peer(rt.executor());
    auto peer = contact("00000000000000000000000000000003", ping_peer.local_endpoint().port(), 6013);
    peer.version = 5;

    const auto mapped_port = static_cast<std::uint16_t>(checker.local_endpoint().port() ^ 0x0400u);
    EXPECT_NE(mapped_port, checker.local_endpoint().port());
    EXPECT_NE(mapped_port, 0);

    // 还没学到 extern 端口时: 只有本地绑定端口这一条判据, 检查结果只能是 firewalled。
    auto sent_before = co_await reporter.send_udp_firewall_result(checker.self_contact(), mapped_port, 0);
    EXPECT_TRUE(sent_before.has_value());
    if (!sent_before) {
      ping_peer.close();
      co_return;
    }
    auto served_before = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_before.has_value());
    EXPECT_EQ(checker.udp_firewall_state(), KadFirewallState::firewalled);

    // 学一次外网端口。
    asio::co_spawn(rt.context(), serve_ping_reporting_port(ping_peer, mapped_port), asio::detached);
    auto probed = co_await checker.probe_external_udp_port(peer, 1s);
    EXPECT_TRUE(probed.has_value()) << (probed ? "" : probed.error().message());
    if (!probed) {
      ping_peer.close();
      co_return;
    }

    // 一模一样的一封 FIREWALL_UDP, 现在必须判成 open。
    auto sent_after = co_await reporter.send_udp_firewall_result(checker.self_contact(), mapped_port, 0);
    EXPECT_TRUE(sent_after.has_value());
    if (!sent_after) {
      ping_peer.close();
      co_return;
    }
    auto served_after = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_after.has_value());
    EXPECT_EQ(checker.udp_firewall_state(), KadFirewallState::open);
    EXPECT_TRUE(checker.last_udp_firewall_result().has_value());
    if (checker.last_udp_firewall_result()) {
      EXPECT_TRUE(checker.last_udp_firewall_result()->reachable);
      EXPECT_FALSE(checker.last_udp_firewall_result()->remote_error);
    }

    // extern 相符但对端回了错误码 ⇒ 这才是真的"远端报错", 而不是端口对不上。
    auto sent_error = co_await reporter.send_udp_firewall_result(checker.self_contact(), mapped_port, 1);
    EXPECT_TRUE(sent_error.has_value());
    if (sent_error) {
      auto served_error = co_await checker.serve_once(1s);
      EXPECT_TRUE(served_error.has_value());
      EXPECT_EQ(checker.udp_firewall_state(), KadFirewallState::firewalled);
      if (checker.last_udp_firewall_result()) {
        EXPECT_TRUE(checker.last_udp_firewall_result()->remote_error);
      }
    }
    ping_peer.close();
    co_return;
  });
}

// W4-1: 没人在等的那一封 PONG 门槛必须更高。receiverVerifyKey = f(我方私钥, 对方 IP), 只有被我们
// 主动发过包的节点才知道; 不设这道门, 任何人都能凭一封伪造的 PONG 把我方外网端口改成任意值,
// 而这个值随后要参与 KADEMLIA2_FIREWALL_UDP 的可达性判定。
TEST(KadNetwork, UnsolicitedPongIsOnlyTrustedWithValidReceiverVerifyKey) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork checker(rt.executor(), options("00000000000000000000000000000001", 6021));
    net::UdpSocket stranger(rt.executor());

    auto forged = co_await stranger.send_to(endpoint_for(checker), encode_kad2_pong(40021));
    EXPECT_TRUE(forged.has_value());
    if (!forged) {
      stranger.close();
      co_return;
    }
    auto served_forged = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_forged.has_value());
    EXPECT_FALSE(checker.external_udp_port().has_value())
        << "W4-1: 没带 receiverVerifyKey 的 PONG 不得改写我方外网端口";

    // 带对了 key 的那一封才作数。
    KadUdpEncryptOptions keyed;
    keyed.receiver_verify_key = kad_udp_verify_key(checker.kad_udp_key(), loopback_ip());
    auto datagram = encode_kad_obfuscated_datagram(net::encode_udp_packet(encode_kad2_pong(40022)),
                                                   keyed);
    EXPECT_TRUE(datagram.has_value());
    if (!datagram) {
      stranger.close();
      co_return;
    }
    auto keyed_sent = co_await stranger.send_datagram(endpoint_for(checker), *datagram);
    EXPECT_TRUE(keyed_sent.has_value());
    if (!keyed_sent) {
      stranger.close();
      co_return;
    }
    auto served_keyed = co_await checker.serve_once(1s);
    EXPECT_TRUE(served_keyed.has_value());
    EXPECT_TRUE(checker.external_udp_port().has_value());
    if (checker.external_udp_port()) {
      EXPECT_EQ(*checker.external_udp_port(), 40022);
    }
    stranger.close();
    co_return;
  });
}

// W4-2: type 6(direct callback)源的唯一可达手段。这一封走的是 eMule 的**客户端 UDP 协议**
// (0xC5)而不是 Kad 协议(0xE4/0xE5) —— 用 0xE4 发出去只会被对端当成未知 Kad opcode 丢掉, 源永远
// 不会回连。载荷 = 我方 tcpPort + 客户端 hash + connectOptions。
TEST(KadNetwork, DirectCallbackRequestUsesEmuleUdpProtocolAndCarriesOurTcpPort) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    const auto user_hash = kid("0123456789abcdeffedcba9876543210");
    auto with_hash = options("00000000000000000000000000000001", 6031);
    with_hash.user_hash = user_hash;
    KadNetwork requester(rt.executor(), with_hash);

    // 扮演 type 6 源自己的 UDP 端口(Kad 源条目里的 TAG_SOURCEUPORT)。
    net::UdpSocket source_socket(rt.executor());
    const auto source_port = source_socket.local_endpoint().port();

    auto sent = co_await requester.send_direct_callback_request(loopback_ip(), source_port, 0x03);
    EXPECT_TRUE(sent.has_value()) << (sent ? "" : sent.error().message());
    if (!sent) {
      source_socket.close();
      co_return;
    }

    auto received = co_await source_socket.recv_from(1s);
    EXPECT_TRUE(received.has_value());
    if (!received) {
      source_socket.close();
      co_return;
    }
    EXPECT_EQ(received->first.protocol, emule_udp::protocol);
    EXPECT_EQ(received->first.opcode, emule_udp::direct_callback_req);
    auto decoded = decode_direct_callback_req(received->first);
    EXPECT_TRUE(decoded.has_value());
    if (decoded) {
      // 源回连的正是我方 TCP 监听端口。
      EXPECT_EQ(decoded->tcp_port, 6031);
      EXPECT_EQ(decoded->user_hash, user_hash);
      EXPECT_EQ(decoded->connect_options, 0x03);
    }
    // 16 字节 hash 必须**原样直写**: 对端拿它与回连 HELLO 里的 user hash 逐字节比对来认出这次
    // 请求, 换成 Kad 的 uint128 线序就永远对不上号。
    EXPECT_GE(received->first.payload.size(), 19u);
    if (received->first.payload.size() >= 19) {
      const std::vector<std::byte> on_wire(received->first.payload.begin() + 2,
                                           received->first.payload.begin() + 18);
      const std::vector<std::byte> expected(user_hash.bytes().begin(), user_hash.bytes().end());
      EXPECT_EQ(on_wire, expected);
    }
    source_socket.close();
    co_return;
  });
}

// W4-2: 我方没有 TCP 监听口时这一封没有意义 —— 对端只会拿到端口 0 并去连它。宁可失败也不发。
TEST(KadNetwork, DirectCallbackRequestIsRefusedWithoutOurOwnTcpPort) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork requester(rt.executor(), options("00000000000000000000000000000001", 0));
    net::UdpSocket source_socket(rt.executor());

    auto sent = co_await requester.send_direct_callback_request(
        loopback_ip(), source_socket.local_endpoint().port(), 0);
    EXPECT_FALSE(sent.has_value());
    if (!sent) {
      EXPECT_EQ(sent.error(), make_error_code(errc::both_lowid));
    }
    auto received = co_await source_socket.recv_from(100ms);
    EXPECT_FALSE(received.has_value()) << "W4-2: 拿不到回连入口时不能把包发出去";
    source_socket.close();
    co_return;
  });
}

// K-P2(行为反转): KADEMLIA_FIREWALLED(2)_REQ 要的不是"告诉我 IP", 而是"请回连我的 TCP 端口";
// FIREWALLED_RES 在 eMule 语义里等于"我已经连上你了"。旧实现只回 IP、从不回连, 于是每个把检查
// 请求发给我们的节点都白白消耗一个检查名额(eMule 一轮只问有限几个节点), 既等不到 TCP 连接也
// 就无法判定自己 HighID/LowID, 反而更容易被误判成 LowID。
// 对照 aMule KademliaUDPListener.cpp:1365-1409: RequestTCP 失败就什么都不回。
// KadNetwork 这一层只有 UDP socket、拿不到 TCP 拨号能力, 因此按"能力真值"一律不应答;
// 等这一层能发起 TCP 连接后再恢复应答(见 network.cpp 该 case 的恢复条件注释)。
TEST(KadNetwork, TcpFirewalledRequestIsNotAnsweredWithoutTcpDialCapability) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork requester(rt.executor(), options("00000000000000000000000000000001", 5941));
    KadNetwork checker(rt.executor(), options("00000000000000000000000000000002", 5942));

    asio::co_spawn(rt.context(), serve_n(checker, 1), asio::detached);
    auto external_ip = co_await requester.check_tcp_firewall(checker.self_contact(), 300ms);
    EXPECT_FALSE(external_ip.has_value());
    if (external_ip) {
      co_return;
    }
    EXPECT_EQ(external_ip.error(), make_error_code(errc::timed_out));
    EXPECT_FALSE(requester.observed_external_ip().has_value());
    co_return;
  });
}

// K-P2(行为反转): 无条件接受 buddy 角色 + CALLBACK_REQ 是黑洞 = 主动废掉一个真实源。
// 我们一旦回 FIND_BUDDY_RES, 对方就把我们写进它发布的 Kad 源条目(TAG_SERVERIP/SERVERPORT/
// BUDDYHASH), 此后所有想连它的下载者都把 CALLBACK_REQ 发给我们 —— 而我们只记录不转发, 那个
// LowID 节点从此对全网不可达, 且 20 分钟内不会另找 buddy。旧实现连自己是否在 NAT 后都不看。
// 对照 aMule KademliaUDPListener.cpp:1448-1459,1512-1540。恢复条件见 network.cpp 该 case 注释。
TEST(KadNetwork, BuddyRequestIsNotAnsweredWhileCallbackRelayIsMissing) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork firewalled(rt.executor(), options("00000000000000000000000000000001", 5951));
    KadNetwork open(rt.executor(), options("00000000000000000000000000000002", 5952));

    asio::co_spawn(rt.context(), serve_n(open, 1), asio::detached);
    auto buddy = co_await firewalled.request_buddy(open.self_contact(), 300ms);
    EXPECT_FALSE(buddy.has_value());

    // 不承诺 = 不记录: 被请求方不得把自己置成 active buddy。
    EXPECT_EQ(open.buddy_state(), KadBuddyState::inactive);
    EXPECT_FALSE(open.buddy().has_value());
    // 请求方这一侧照常按超时收束(request_buddy 失败路径会 deactivate)。
    EXPECT_EQ(firewalled.buddy_state(), KadBuddyState::inactive);
    co_return;
  });
}

TEST(KadNetwork, BuddyCanBeMarkedInactive) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork firewalled(rt.executor(), options("00000000000000000000000000000001", 5961));
    // 对端换成裸 socket: 我方 KadNetwork 已经不再应答 FIND_BUDDY_REQ, 请求方一侧的成功路径
    // 只能由一个"愿意当 buddy"的第三方来构造(明文, 所以 version 设成 5)。
    net::UdpSocket buddy_socket(rt.executor());
    auto buddy_contact = contact("00000000000000000000000000000002",
                                 buddy_socket.local_endpoint().port(), 5962);
    buddy_contact.version = 5;

    asio::co_spawn(rt.context(),
                   serve_buddy_handshake(buddy_socket, kid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 5962),
                   asio::detached);
    auto buddy = co_await firewalled.request_buddy(buddy_contact, 1s);
    EXPECT_TRUE(buddy.has_value()) << (buddy ? "" : buddy.error().message());
    if (!buddy) {
      buddy_socket.close();
      co_return;
    }
    EXPECT_EQ(firewalled.buddy_state(), KadBuddyState::active);
    EXPECT_EQ(firewalled.buddy()->contact.tcp_port, 5962);

    firewalled.deactivate_buddy();
    EXPECT_EQ(firewalled.buddy_state(), KadBuddyState::inactive);
    EXPECT_FALSE(firewalled.buddy().has_value());
    buddy_socket.close();
    co_return;
  });
}

TEST(KadNetwork, BuddyRecordsKadCallbackRequest) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork open(rt.executor(), options("00000000000000000000000000000002", 5972));
    const auto file = kid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const auto buddy_id = kid("00000000000000000000000000000009");
    // CALLBACK_REQ 由裸 socket 直接发出: buddy 握手已不再成立(见上一个用例), 但 callback 的
    // **记账**行为本身没变, 仍然要覆盖。
    net::UdpSocket requester_socket(rt.executor());

    auto sent_callback = co_await requester_socket.send_to(
        endpoint_for(open), encode_kademlia_callback_req(buddy_id, file, 5971));
    EXPECT_TRUE(sent_callback.has_value());
    if (!sent_callback) {
      requester_socket.close();
      co_return;
    }
    auto served_callback = co_await open.serve_once(1s);
    EXPECT_TRUE(served_callback.has_value());
    if (!served_callback) {
      requester_socket.close();
      co_return;
    }

    EXPECT_TRUE(open.last_callback().has_value());
    if (!open.last_callback()) {
      requester_socket.close();
      co_return;
    }
    EXPECT_EQ(open.last_callback()->buddy_id, buddy_id);
    EXPECT_EQ(open.last_callback()->file_id, file);
    EXPECT_EQ(open.last_callback()->requester_ip.to_dotted(), "127.0.0.1");
    EXPECT_EQ(open.last_callback()->requester_tcp_port, 5971);
    requester_socket.close();
    co_return;
  });
}

// K-P2(最高优先级): 采信发布者自报的 TAG_SOURCEIP 会把我方变成**源注入反射器** —— 攻击者批量
// publish 指向受害者 IP:port 的条目, 之后每个向我们查该 hash 的下载者都会拿到一整批指向受害者
// 的"源"并去拨号。必须无条件用数据报的真实来源覆盖(不是"缺了才补")。
// 对照 aMule KademliaUDPListener.cpp:1140,1151-1155。
TEST(KadNetwork, PublishSourceOverridesSpoofedSourceIp) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5907));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5908));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5909));
    const auto file = kid("00000000000000000000000000000000");
    // 自报一个"受害者"地址: TAG_SOURCEIP=203.0.113.7(TEST-NET-3)与 TAG_SOURCEUPORT=4665,
    // 两者都与数据报真实来源(127.0.0.1: publisher 的实际绑定端口)不符。
    auto spoofed = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);
    spoofed.tags.push_back(int_tag(tag::source_ip, IPv4::from_dotted("203.0.113.7")->host()));

    asio::co_spawn(rt.context(), serve_n(indexer, 3), asio::detached);
    auto publish = co_await publisher.publish_source(indexer.self_contact(), file, spoofed, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources) {
      co_return;
    }
    EXPECT_EQ(sources->size(), 1u);
    if (sources->empty()) {
      co_return;
    }

    auto ip = source_ip((*sources)[0]);
    EXPECT_TRUE(ip.has_value());
    if (!ip) {
      co_return;
    }
    EXPECT_EQ(ip->to_dotted(), "127.0.0.1") << "spoofed TAG_SOURCEIP must be overwritten, not kept";
    // 两个端口都保留自报值 —— 反射面由"IP 必须是发送者本人"这一条独力封死, 端口再怎么伪造也只能
    // 指向发布者自己。反过来若用 Kad 数据报的源端口顶替 TAG_SOURCEUPORT, 在"Kad 与 eD2k 客户端
    // UDP 各用一个 socket"的实现上(本引擎的 cfg.kad_udp_port 就是独立的)会把下载者的
    // REASKFILEPING 指到一个不监听该协议的口上, 排队保活静默失效。
    EXPECT_EQ(source_udp_port((*sources)[0]), 4665);
    EXPECT_EQ(source_tcp_port((*sources)[0]), 4662);
    co_return;
  });
}

// 缺 TAG_SOURCETYPE 的条目整条丢弃(且不应答): 没有类型就无从判断它是可拨号源还是 buddy/回调源,
// 存下来只会变成下载侧的垃圾。对照 aMule Process2PublishSourceRequest 解析不到 sourceType 时
// delete entry + return。
TEST(KadNetwork, PublishSourceWithoutSourceTypeIsDropped) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5915));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5916));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5917));
    const auto file = kid("00000000000000000000000000000000");
    auto typeless = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);
    typeless.tags.erase(typeless.tags.begin());   // source_entry 的第 0 个标签就是 TAG_SOURCETYPE

    asio::co_spawn(rt.context(), serve_n(indexer, 3), asio::detached);
    auto publish = co_await publisher.publish_source(indexer.self_contact(), file, typeless, 300ms);
    EXPECT_FALSE(publish.has_value());

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources) {
      co_return;
    }
    EXPECT_TRUE(sources->empty());
    co_return;
  });
}

// publish 前的 SEARCHTOLERANCE 距离检查: 我方 KadID 离 target 太远就不是这个 key 的合理存储
// 节点, 直接不收也不应答 —— 否则任意远端都能把任意内容堆到我们这里(内存无界增长的入口)。
// 对照 aMule KademliaUDPListener.cpp:1113-1132 distance.Get32BitChunk(0) > SEARCHTOLERANCE 时 return。
TEST(KadNetwork, PublishFarFromSelfIsRejectedWithoutResponse) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5918));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5919));
    // indexer 的 KadID 在 0x00…, key 在 0xff… ⇒ XOR 距离最高 32 位远超 SEARCHTOLERANCE(2^24)。
    const auto far_key = kid("ffffffffffffffffffffffffffffffff");
    const std::vector<KadSearchEntry> files{
        file_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "ubuntu.iso", 123456789ull)};

    asio::co_spawn(rt.context(), serve_n(indexer, 1), asio::detached);
    auto publish = co_await publisher.publish_keyword(indexer.self_contact(), far_key, files, 300ms);
    EXPECT_FALSE(publish.has_value());
    if (publish) {
      co_return;
    }
    EXPECT_EQ(publish.error(), make_error_code(errc::timed_out));
    co_return;
  });
}

// 容量上限 + 真实 load 回填: 恒回 load=0 等于对全网广播"我这里完全空闲", 主动把发布流量吸引到
// 一个毫无上限的节点上。对照 aMule Constants.h:44-47 与 eMule CIndexed::Add*(…, uint8& load)。
// 这里用 index_limits 把每文件源上限收紧到 2, 免得测试要发上千个 publish。
TEST(KadNetwork, PublishBeyondCapacityIsRejectedAndReportsFullLoad) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5925));
    auto indexer_opts = options("00000000000000000000000000000002", 5926);
    indexer_opts.index_limits.max_sources_per_file = 2;
    KadNetwork indexer(rt.executor(), indexer_opts);
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5927));
    const auto file = kid("00000000000000000000000000000000");

    asio::co_spawn(rt.context(), serve_n(indexer, 5), asio::detached);
    std::vector<std::uint8_t> loads;
    for (std::size_t i = 0; i < 3; ++i) {
      auto entry = source_entry(indexed_source_hex(i).c_str(), 4662, 4665, 123456789ull);
      auto publish = co_await publisher.publish_source(indexer.self_contact(), file, entry, 1s);
      EXPECT_TRUE(publish.has_value());
      if (!publish) {
        co_return;
      }
      loads.push_back(publish->load);
    }

    // 协程体里不能用 ASSERT_*(它展开成 return, 协程只允许 co_return), 所以显式守卫。
    EXPECT_EQ(loads.size(), 3u);
    if (loads.size() != 3u) {
      co_return;
    }
    EXPECT_EQ(loads[0], 50u);    // 1/2 已用
    EXPECT_EQ(loads[1], 100u);   // 2/2 已用
    EXPECT_EQ(loads[2], 100u);   // 满了: 拒收, 且必须回非 0 的 load

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 1s);
    EXPECT_TRUE(sources.has_value());
    if (!sources) {
      co_return;
    }
    EXPECT_EQ(sources->size(), 2u);
    co_return;
  });
}

// K-P2(发送侧对称修复): 应答 SEARCH_RES 必须按 50 条切包。单包塞满 300 条时, 一个 hash 只要有
// 二三十个源就超过常见路径 MTU 被 IP 分片, 而大量 NAT/家用路由器丢弃分片 UDP ⇒ 我方索引"有内容
// 之后反而对外失效"。对照 aMule Indexed.cpp:815-857 与 KademliaUDPListener.cpp:1606-1612。
// (第一批已把接收侧改成累积多封, 见 FindSourcesAccumulatesFragmentedSearchResponses。)
TEST(KadNetwork, SearchResponseIsSplitIntoFiftyEntryPackets) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5993));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5994));
    net::UdpSocket seeker(rt.executor());   // 明文裸 socket, 直接数应答包
    const auto file = kid("00000000000000000000000000000000");
    constexpr std::size_t total = 60;

    asio::co_spawn(rt.context(), serve_n(indexer, static_cast<int>(total) + 1), asio::detached);
    for (std::size_t i = 0; i < total; ++i) {
      auto entry = source_entry(indexed_source_hex(i).c_str(), 4662, 4665, 123456789ull);
      auto publish = co_await publisher.publish_source(indexer.self_contact(), file, entry, 1s);
      EXPECT_TRUE(publish.has_value());
      if (!publish) {
        seeker.close();
        co_return;
      }
    }

    auto sent = co_await seeker.send_to(endpoint_for(indexer),
                                        encode_kad2_search_source_req(file, 0, 123456789ull));
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      seeker.close();
      co_return;
    }

    std::vector<std::size_t> fragments;
    for (int i = 0; i < 2; ++i) {
      auto received = co_await seeker.recv_from(1s);
      EXPECT_TRUE(received.has_value());
      if (!received) {
        seeker.close();
        co_return;
      }
      auto response = decode_kad2_search_res(received->first);
      EXPECT_TRUE(response.has_value());
      if (!response) {
        seeker.close();
        co_return;
      }
      EXPECT_EQ(response->target, file);
      fragments.push_back(response->entries.size());
    }

    EXPECT_EQ(fragments.size(), 2u);
    if (fragments.size() != 2u) {
      seeker.close();
      co_return;
    }
    EXPECT_EQ(fragments[0], 50u) << "one packet must never carry more than 50 entries";
    EXPECT_EQ(fragments[1], 10u) << "the remainder must arrive as its own packet";
    // 短包(<50)就是最后一封, 后面不该再有第三封。
    auto extra = co_await seeker.recv_from(100ms);
    EXPECT_FALSE(extra.has_value());
    seeker.close();
    co_return;
  });
}

// K3: 三次握手的第三程。对端在 HELLO_RES 里置 requestsACK 是"我还没验证过你的 IP, 请证明一下"
// 的意思; 不回这一封, 对方永远不把我们标成 IP-verified, 于是**永远不会在 KADEMLIA2_RES 里把
// 我们交给第三方** —— 没有人向我们 publish 源, 也没人把我们当查询目标(我们在 Kad 里实质隐身)。
// 顺带核对我方发出的 HELLO 确实带上了 TAG_KADMISCOPTIONS(旧实现 tag count 写死 0)。
// 对照 aMule AddContact2 解出 requestsACK + ProcessHelloResponse 里的 KADEMLIA2_HELLO_RES_ACK。
TEST(KadNetwork, HelloResponseRequestingAckIsAnsweredWithHelloResAck) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5341));
    net::UdpSocket peer_socket(rt.executor());
    auto peer = contact("00000000000000000000000000000002", peer_socket.local_endpoint().port(), 5342);
    peer.version = 5;   // < 6 => 明文, 裸 socket 才能直接读写

    bool saw_misc_options_tag = false;
    bool saw_ack = false;
    KadID ack_id;
    asio::co_spawn(rt.context(),
                   serve_hello_requesting_ack(peer_socket, peer, saw_misc_options_tag, saw_ack, ack_id),
                   asio::detached);

    auto remote = co_await joining.send_hello(
        udp::endpoint(asio::ip::address_v4::loopback(), peer_socket.local_endpoint().port()), 1s);
    EXPECT_TRUE(remote.has_value()) << (remote ? "" : remote.error().message());
    // send_hello 返回时 ACK 已经发出, 但 mock 还需要一个调度回合才能收到它。
    (void)co_await joining.serve_once(200ms);

    EXPECT_TRUE(saw_misc_options_tag) << "我方 HELLO 必须带 TAG_KADMISCOPTIONS(tag count = 1)";
    EXPECT_TRUE(saw_ack);
    EXPECT_EQ(ack_id, joining.self_contact().id);
    peer_socket.close();
    co_return;
  });
}

// K3: UDP 被墙的联系人一律不进路由表 —— 它收不到任何人的查询, 留在表里只是个占位的死格子,
// 还会被我们当成查找结果外发给第三方。应答照给(对方需要知道我们在)。
// 对照 aMule AddContact2 结尾: `if (!bUDPFirewalled) GetRoutingZone()->Add(...)`。
TEST(KadNetwork, UdpFirewalledHelloSenderIsAnsweredButNotRouted) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork responder(rt.executor(), options("00000000000000000000000000000001", 5351));
    net::UdpSocket peer_socket(rt.executor());
    auto peer = contact("00000000000000000000000000000002", peer_socket.local_endpoint().port(), 5352);
    peer.version = 5;

    asio::co_spawn(rt.context(), serve_n(responder, 1), asio::detached);
    KadHelloOptions firewalled;
    firewalled.udp_firewalled = true;
    auto request = encode_kad2_hello_req(peer, firewalled);
    auto sent = co_await peer_socket.send_to(endpoint_for(responder), request);
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      peer_socket.close();
      co_return;
    }

    auto response = co_await peer_socket.recv_from(1s);
    EXPECT_TRUE(response.has_value());
    if (response) {
      EXPECT_EQ(response->first.opcode, opcode::kad2_hello_res);
    }
    EXPECT_EQ(responder.routing_table().find(peer.id), nullptr);
    peer_socket.close();
    co_return;
  });
}

// K4: 收到的 senderVerifyKey 必须存进联系人, 并在下一封发给它的包里当 receiverVerifyKey 用。
// 旧实现 receiverVerifyKey 恒为 0 ⇒ 对端 validReceiverKey 恒 false ⇒ 我们永远被当成"未验证",
// 于是永远不会被交给第三方。eMule/aMule 把对端给的 udpKey 存在联系人上, 下次发包时当
// receiverVerifyKey 回填。
TEST(KadNetwork, ReceivedSenderVerifyKeyIsEchoedAsReceiverVerifyKey) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork requester(rt.executor(), options("00000000000000000000000000000001", 5361));
    net::UdpSocket peer_socket(rt.executor());
    auto peer = contact("00000000000000000000000000000002", peer_socket.local_endpoint().port(), 5362);
    peer.version = kad2_version;   // >= 6 => 我方发包走混淆, 才有 verify key 可言

    constexpr std::uint32_t peer_udp_key = 0x11223344;
    const auto target = kid("00000000000000000000000000000000");
    bool first_encrypted = false;
    bool second_valid_receiver_key = false;

    asio::co_spawn(
        rt.context(),
        [&]() -> asio::awaitable<void> {
          // 第一封: 以我方 KadID 为混淆基, 从中取出我们给它的 senderVerifyKey。
          auto first = co_await peer_socket.recv_datagram(1s);
          EXPECT_TRUE(first.has_value());
          if (!first) {
            co_return;
          }
          auto decoded = decode_kad_obfuscated_datagram(first->first, peer.id, 0);
          EXPECT_TRUE(decoded.has_value());
          if (!decoded) {
            co_return;
          }
          first_encrypted = decoded->encrypted;
          const auto our_key_for_peer = decoded->sender_verify_key;

          // 回一封 KADEMLIA2_RES, 带上"我们自己的" senderVerifyKey。
          const std::vector<Contact> none;
          KadUdpEncryptOptions reply_options;
          reply_options.target_id = requester.self_contact().id;
          reply_options.receiver_verify_key = our_key_for_peer;
          reply_options.sender_verify_key = peer_udp_key;
          auto reply = encode_kad_obfuscated_datagram(
              net::encode_udp_packet(encode_kad2_res(target, none)), reply_options);
          EXPECT_TRUE(reply.has_value());
          if (!reply) {
            co_return;
          }
          auto sent = co_await peer_socket.send_datagram(first->second, *reply);
          EXPECT_TRUE(sent.has_value());
          if (!sent) {
            co_return;
          }

          // 第二封: 必须带上我们刚给它的那把 key。
          auto second = co_await peer_socket.recv_datagram(1s);
          EXPECT_TRUE(second.has_value());
          if (!second) {
            co_return;
          }
          auto second_decoded = decode_kad_obfuscated_datagram(second->first, peer.id, peer_udp_key);
          EXPECT_TRUE(second_decoded.has_value());
          if (!second_decoded) {
            co_return;
          }
          second_valid_receiver_key = second_decoded->valid_receiver_key;
          co_return;
        },
        asio::detached);

    auto first_query = co_await requester.request_closest(peer, target, KBucket::capacity, 1s);
    EXPECT_TRUE(first_query.has_value()) << (first_query ? "" : first_query.error().message());
    const auto* stored = requester.routing_table().find(peer.id);
    EXPECT_NE(stored, nullptr);
    if (stored == nullptr) {
      peer_socket.close();
      co_return;
    }
    EXPECT_EQ(stored->udp_key, peer_udp_key);

    // 第二次查询: 联系人身上已经有 key, 发出去的包必须带 receiverVerifyKey。
    (void)co_await requester.request_closest(peer, target, KBucket::capacity, 300ms);
    EXPECT_TRUE(first_encrypted);
    EXPECT_TRUE(second_valid_receiver_key)
        << "K4: 发往已知联系人的包必须带上它给过我们的 receiverVerifyKey";
    peer_socket.close();
    co_return;
  });
}

// K2: 查询超时必须记进路由表。旧实现 RoutingTable::remove() 全仓没有调用者, 死节点永不淘汰 ——
// 一份陈旧 nodes.dat 灌满某个 bucket 之后, 该 bucket 就再也接纳不了活节点。
// eMule/aMule 的路由表对每个联系人记失败次数, 超过阈值就把它从 bucket 里摘掉。
TEST(KadNetwork, TimedOutQueryEvictsContactFromRoutingTable) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork requester(rt.executor(), options("00000000000000000000000000000001", 5371));
    net::UdpSocket silent_socket(rt.executor());
    auto dead = contact("00000000000000000000000000000002", silent_socket.local_endpoint().port(), 5372);

    auto answered = co_await requester.request_closest(dead, kid("00000000000000000000000000000000"),
                                                       KBucket::capacity, 60ms);
    EXPECT_FALSE(answered.has_value());
    EXPECT_EQ(requester.routing_table().find(dead.id), nullptr);
    silent_socket.close();
    co_return;
  });
}

// K7: alpha=3 并行。三个失联候选比活节点更近, 串行实现里它们各自独占整整一秒(request_closest
// 500ms + 等 SEARCH_RES 500ms), 2 秒预算根本轮不到第四个候选; 并行之后三个死候选共用同一个
// 500ms 窗口, 活节点在第二轮就被问到。
// eMule/aMule 同样按 alpha 并行发查询, 只有在飞数量达到 alpha 时才停止继续扩张候选。
TEST(KadNetwork, DeadCandidatesShareOneStepWindowSoLiveCandidateIsStillReached) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5381));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000022", 5382));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5383));
    const auto file = kid("00000000000000000000000000000000");
    const auto source = source_entry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 4662, 4665, 123456789ull);

    asio::co_spawn(rt.context(), serve_n(indexer, 6), asio::detached);
    auto publish = co_await publisher.publish_source(indexer.self_contact(), file, source, 1s);
    EXPECT_TRUE(publish.has_value());
    if (!publish) {
      co_return;
    }

    // 三个不应答的候选, KadID 都比 indexer(0x…22)更靠近 target, 所以一定先被问到。
    std::vector<std::unique_ptr<net::UdpSocket>> silent_sockets;
    std::vector<Contact> peers;
    for (int i = 0; i < 3; ++i) {
      silent_sockets.push_back(std::make_unique<net::UdpSocket>(rt.executor()));
      char id[33]{};
      std::snprintf(id, sizeof(id), "0000000000000000000000000000000%x", i + 1);
      peers.push_back(contact(id, silent_sockets.back()->local_endpoint().port(),
                              static_cast<std::uint16_t>(6380 + i)));
    }
    peers.push_back(indexer.self_contact());

    const auto started = std::chrono::steady_clock::now();
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 2s);
    const auto elapsed = std::chrono::steady_clock::now() - started;

    EXPECT_TRUE(sources.has_value()) << (sources ? "" : sources.error().message());
    if (!sources) {
      co_return;
    }
    EXPECT_EQ(sources->size(), 1u);
    // 串行实现下这一步要 3 秒以上(实际会先撞上 2s 的 deadline 直接失败)。
    EXPECT_LT(elapsed, 1500ms);
    co_return;
  });
}

// S5: 长包必须以 0xE5 KADEMLIA_PACKED_PROT 发出。收包侧一直认 0xE5, 发包侧却从不发 —— 于是一封
// 50 条的 KADEMLIA2_SEARCH_RES(明文约 2.8KB)超过常见路径 MTU 被 IP 分片, 而大量 NAT/家用路由器
// 直接丢弃分片 UDP: 我方索引"一旦真有内容, 对外服务反而失效"。
// 对照 aMule src/kademlia/net/KademliaUDPListener.cpp CKademliaUDPListener::SendPacket 的
// `if (uLenPacket > 200)` 压缩分支。
TEST(KadNetwork, LargeSearchResponseIsSentAsPackedProtocol) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5995));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5996));
    net::UdpSocket seeker(rt.executor());   // 明文裸 socket, 直接看线上的头一个字节
    const auto file = kid("00000000000000000000000000000000");
    constexpr std::size_t total = 50;

    asio::co_spawn(rt.context(), serve_n(indexer, static_cast<int>(total) + 1), asio::detached);
    for (std::size_t i = 0; i < total; ++i) {
      auto entry = source_entry(indexed_source_hex(i).c_str(), 4662, 4665, 123456789ull);
      auto publish = co_await publisher.publish_source(indexer.self_contact(), file, entry, 1s);
      EXPECT_TRUE(publish.has_value());
      if (!publish) {
        seeker.close();
        co_return;
      }
    }

    auto sent = co_await seeker.send_to(endpoint_for(indexer),
                                        encode_kad2_search_source_req(file, 0, 123456789ull));
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      seeker.close();
      co_return;
    }

    auto received = co_await seeker.recv_datagram(1s);
    EXPECT_TRUE(received.has_value());
    if (!received) {
      seeker.close();
      co_return;
    }
    const auto& datagram = received->first;
    EXPECT_GE(datagram.size(), 2u);
    if (datagram.size() < 2) {
      seeker.close();
      co_return;
    }
    EXPECT_EQ(std::to_integer<std::uint8_t>(datagram[0]), kad_packed_protocol);
    EXPECT_EQ(std::to_integer<std::uint8_t>(datagram[1]), opcode::kad2_search_res);
    // 压完必须真的塞得进一个以太网 MTU —— 这条断言才是整件事的目的, 只看包型不看长度等于没测。
    EXPECT_LT(datagram.size(), 1400u);

    // 对端(用同一份线协议解码)能原样解开: 归一化回 0xE4, 50 条一条不少。
    auto parsed = net::parse_udp_datagram(datagram);
    EXPECT_TRUE(parsed.has_value());
    if (!parsed) {
      seeker.close();
      co_return;
    }
    EXPECT_EQ(parsed->protocol, kad_protocol);
    auto response = decode_kad2_search_res(*parsed);
    EXPECT_TRUE(response.has_value());
    if (response) {
      EXPECT_EQ(response->target, file);
      EXPECT_EQ(response->entries.size(), total);
    }
    seeker.close();
    co_return;
  });
}

// S5 的另一条线: 压缩发生在混淆**之前**, 所以走加密的那条发包路径(version >= 6 的联系人)同样
// 会发 0xE5, 收方必须能一路解回来。这里两端都是真的 KadNetwork, 走的就是生产解码路径。
TEST(KadNetwork, PackedSearchResponseSurvivesObfuscatedRoundTrip) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork publisher(rt.executor(), options("00000000000000000000000000000001", 5981));
    KadNetwork indexer(rt.executor(), options("00000000000000000000000000000002", 5982));
    KadNetwork searcher(rt.executor(), options("00000000000000000000000000000003", 5983));
    const auto file = kid("00000000000000000000000000000000");
    constexpr std::size_t total = 60;

    asio::co_spawn(rt.context(), serve_n(indexer, static_cast<int>(total) + 2), asio::detached);
    for (std::size_t i = 0; i < total; ++i) {
      auto entry = source_entry(indexed_source_hex(i).c_str(), 4662, 4665, 123456789ull);
      auto publish = co_await publisher.publish_source(indexer.self_contact(), file, entry, 1s);
      EXPECT_TRUE(publish.has_value());
      if (!publish) {
        co_return;
      }
    }

    std::vector<Contact> peers{indexer.self_contact()};
    auto sources = co_await searcher.find_sources(peers, file, 123456789ull, 3s);
    EXPECT_TRUE(sources.has_value()) << (sources ? "" : sources.error().message());
    if (sources) {
      EXPECT_EQ(sources->size(), total);
    }
    co_return;
  });
}

// S5 的另一半: 阈值以下的包照旧明文发。压缩不是无条件的 —— 几十字节的载荷压完反而更长, 而且
// 每个包都过一遍 deflate 是纯浪费(eMule 同样只在 uLenPacket > 200 时才压)。
TEST(KadNetwork, ShortKadResponseStaysUnpacked) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork responder(rt.executor(), options("00000000000000000000000000000002", 5997));
    EXPECT_TRUE(responder.routing_table().add_or_update(contact("00000000000000000000000000000003",
                                                                5998, 6998)));
    net::UdpSocket probe(rt.executor());

    asio::co_spawn(rt.context(), serve_n(responder, 1), asio::detached);
    const auto target = kid("00000000000000000000000000000000");
    auto sent = co_await probe.send_to(endpoint_for(responder),
                                       encode_kad2_req(target, responder.self_contact().id, 1));
    EXPECT_TRUE(sent.has_value());
    if (!sent) {
      probe.close();
      co_return;
    }

    auto received = co_await probe.recv_datagram(1s);
    EXPECT_TRUE(received.has_value());
    if (!received) {
      probe.close();
      co_return;
    }
    const auto& datagram = received->first;
    EXPECT_GE(datagram.size(), 2u);
    if (datagram.size() < 2) {
      probe.close();
      co_return;
    }
    EXPECT_LE(datagram.size(), 200u) << "这一封本来就在阈值以下, 否则用例证明不了想证明的事";
    EXPECT_EQ(std::to_integer<std::uint8_t>(datagram[0]), kad_protocol);
    EXPECT_EQ(std::to_integer<std::uint8_t>(datagram[1]), opcode::kad2_res);
    probe.close();
    co_return;
  });
}

// S4 的成因锁: bootstrap 只把**应答的种子本身**记成已验证, 从 BOOTSTRAP_RES 学来的一整批联系人
// 一律是未验证的(它们只是"听说", 没经过任何往返)。所以 closest_to 的缺省口径(只给已验证的)在
// 刚引导完的这一刻只剩种子一个 —— 我方自己发起的查找必须显式带上未验证联系人, 否则第一步就瞎。
TEST(KadNetwork, BootstrapLearnedContactsAreUnconfirmedSoLookupsMustOptIn) {
  net::IoRuntime rt;
  run_coro(rt, [&]() -> asio::awaitable<void> {
    KadNetwork joining(rt.executor(), options("00000000000000000000000000000001", 5991));
    KadNetwork seed(rt.executor(), options("00000000000000000000000000000002", 5992));
    KadNetwork known(rt.executor(), options("00000000000000000000000000000003", 5993));
    EXPECT_TRUE(seed.routing_table().add_or_update(known.self_contact()));

    asio::co_spawn(rt.context(), serve_n(seed, 1), asio::detached);
    std::vector<Contact> seeds{seed.self_contact()};
    auto bootstrapped = co_await joining.bootstrap(seeds, 1s);
    EXPECT_TRUE(bootstrapped.has_value());
    if (!bootstrapped) {
      co_return;
    }

    const auto target = kid("00000000000000000000000000000000");
    auto confirmed_only = joining.routing_table().closest_to(target, KBucket::capacity);
    auto with_unconfirmed = joining.routing_table().closest_to(target, KBucket::capacity, true);
    EXPECT_EQ(confirmed_only.size(), 1u);
    EXPECT_EQ(with_unconfirmed.size(), 2u);
    if (confirmed_only.size() == 1) {
      EXPECT_EQ(confirmed_only[0].id, seed.self_contact().id);
    }
    co_return;
  });
}

// S4 的生产路径锁: 真的把 `ed2k-tool kad-search` 跑起来。
// 场景取自线上最常见的那一种 —— 引导节点只答 BOOTSTRAP 不答查询(它把自己的邻居告诉你就够了)。
// 于是唯一有索引的节点只能从 BOOTSTRAP_RES 的联系人列表里得到, 而那一批全是未验证联系人:
// CLI 若按 closest_to 的缺省口径取候选, 引导完当场只剩种子一个候选, 整轮查找空手而归。
TEST(CliKadSearch, LookupUsesContactsLearnedFromBootstrapResponse) {
  auto tool = find_ed2k_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const std::string word = "kadseamword";
  const std::string file_name = word + ".bin";
  const auto key = keyword_id(word);

  net::IoRuntime rt;
  auto indexer_options = options("00000000000000000000000000000002", 6002);
  indexer_options.id = key;   // 索引节点就坐在这个 keyword 的 DHT 位置上(距离 0)
  KadNetwork indexer(rt.executor(), indexer_options);
  KadNetwork seed(rt.executor(), options("00000000000000000000000000000009", 6009));
  KadNetwork publisher(rt.executor(), options("00000000000000000000000000000008", 6008));

  // 先把一条关键词记录发布进索引节点。
  run_coro(rt, [&]() -> asio::awaitable<void> {
    asio::co_spawn(rt.context(), serve_n(indexer, 1), asio::detached);
    std::vector<KadSearchEntry> entries{
        file_entry("cccccccccccccccccccccccccccccccc", file_name, 4096)};
    auto published = co_await publisher.publish_keyword(indexer.self_contact(), key, entries, 1s);
    EXPECT_TRUE(published.has_value()) << (published ? "" : published.error().message());
    co_return;
  });

  // 种子只认识索引节点, 且只答一次(serve_n(seed, 1) 之后闭嘴)。
  EXPECT_TRUE(seed.routing_table().add_or_update(indexer.self_contact()));
  const auto dir = std::filesystem::temp_directory_path();
  const auto nodes_path = dir / "ed2k_kad_seam_nodes.dat";
  {
    std::vector<Contact> seeds{seed.self_contact()};
    const auto bytes = write_nodes_dat(seeds);
    std::ofstream out(nodes_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

  asio::co_spawn(rt.context(), serve_n(seed, 1), asio::detached);
  asio::co_spawn(rt.context(), serve_n(indexer, 40), asio::detached);
  std::thread io_thread([&] { rt.run(); });

  const auto output_path = dir / "ed2k_kad_seam_search.txt";
  const auto command = shell_path(*tool) + " kad-search " + shell_path(nodes_path) + " " + word +
                       " > " + shell_quoted(output_path) + " 2>&1";
  const int rc = process_exit_code(std::system(command.c_str()));

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }

  const auto log = read_text_file(output_path);
  EXPECT_EQ(rc, 0) << log;
  EXPECT_NE(log.find(file_name), std::string::npos)
      << "kad-search 必须用上从 BOOTSTRAP_RES 学来的(未验证)联系人, 否则查不到任何东西\n" << log;
  EXPECT_EQ(log.find("(0 results)"), std::string::npos) << log;
  std::error_code ec;
  std::filesystem::remove(nodes_path, ec);
  std::filesystem::remove(output_path, ec);
}
