#include <gtest/gtest.h>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#ifndef _WIN32
#  include <sys/wait.h>
#endif
#include <boost/asio/steady_timer.hpp>
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/core/hash.hpp"
#include "ed2k/kad/nodes_dat.hpp"
#include "ed2k/infra/preferences.hpp"
#include "ed2k/infra/statistics.hpp"
#include "ed2k/metfile/server_met.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/packet.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/util/log.hpp"
#include "crypto/md4.hpp"
#include "mock_peer.hpp"
#include "mock_server.hpp"

namespace asio = boost::asio;
using tcp = asio::ip::tcp;

namespace {
std::optional<std::filesystem::path> find_tool() {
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

int shell_exit_code(int rc) {
#ifdef _WIN32
  return rc;
#else
  if (WIFEXITED(rc)) {
    return WEXITSTATUS(rc);
  }
  return rc;
#endif
}

std::string shell_path(const std::filesystem::path& path) {
  return path.generic_string();
}

std::string shell_arg(std::string value) {
#ifdef _WIN32
  return "\"" + value + "\"";
#else
  return "'" + value + "'";
#endif
}

std::string quiet_redirect() {
#ifdef _WIN32
  return " > NUL";
#else
  return " > /dev/null";
#endif
}

std::string read_text(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::vector<std::byte> read_bytes(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  const auto size = static_cast<std::size_t>(in.tellg());
  in.seekg(0);
  std::vector<std::byte> bytes(size);
  in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  return bytes;
}

void write_bytes(const std::filesystem::path& path, std::span<const std::byte> bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::vector<std::byte> idchange_payload(std::uint32_t id, std::uint32_t flags) {
  ed2k::codec::ByteWriter w;
  w.u32(id);
  w.u32(flags);
  return w.take();
}

asio::awaitable<bool> read_ed2k_frame(tcp::socket& s) {
  std::array<std::byte, 5> hdr{};
  auto [h_ec, h_n] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)h_n;
  if (h_ec) co_return false;
  auto header = ed2k::net::parse_header(hdr);
  if (!header) co_return false;
  std::vector<std::byte> body(header->size);
  auto [b_ec, b_n] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)b_n;
  co_return !b_ec;
}

asio::awaitable<std::vector<std::byte>> read_ed2k_body(tcp::socket& s) {
  std::array<std::byte, 5> hdr{};
  auto [h_ec, h_n] = co_await asio::async_read(s, asio::buffer(hdr), asio::as_tuple(asio::use_awaitable));
  (void)h_n;
  if (h_ec) co_return std::vector<std::byte>{};
  auto header = ed2k::net::parse_header(hdr);
  if (!header) co_return std::vector<std::byte>{};
  std::vector<std::byte> body(header->size);
  auto [b_ec, b_n] = co_await asio::async_read(s, asio::buffer(body), asio::as_tuple(asio::use_awaitable));
  (void)b_n;
  if (b_ec) co_return std::vector<std::byte>{};
  co_return body;
}

std::vector<std::byte> tcp_server_list_payload(std::initializer_list<std::pair<std::uint32_t, std::uint16_t>> entries) {
  ed2k::codec::ByteWriter w;
  w.u8(static_cast<std::uint8_t>(entries.size()));
  for (auto [ip, port] : entries) {
    w.u32_be(ip);
    w.u16(port);
  }
  return w.take();
}
} // namespace

TEST(CliLog, LogHandlerReceivesMessages){
  bool called = false;
  ed2k::set_log_handler([&](ed2k::log_level, std::string_view msg){
    if (msg.find("cli smoke") != std::string_view::npos) called = true;
  });
  ed2k::log_message(ed2k::log_level::info, "cli smoke");
  EXPECT_TRUE(called);
  ed2k::set_log_handler(nullptr);
}

TEST(CliKad, BootstrapAcceptsNodesDatFile) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_kad_nodes.dat";
  const auto bytes = ed2k::kad::write_nodes_dat({});
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }

#ifdef _WIN32
  const std::string redirect = " > NUL";
#else
  const std::string redirect = " > /dev/null";
#endif
  const auto command = shell_path(*tool) + " kad-bootstrap " + shell_path(path) + redirect;
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);
  std::filesystem::remove(path);
}

TEST(CliIPFilter, BlockCheckAcceptsIpfilterDat) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_ipfilter.dat";
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << "1.2.3.0,1.2.3.255,128,bad range\n";
  }

#ifdef _WIN32
  const std::string redirect = " > NUL";
#else
  const std::string redirect = " > /dev/null";
#endif
  const auto command = shell_path(*tool) + " ipfilter " + shell_path(path) +
                       " --block-check:1.2.3.4 --level:127" + redirect;
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);
  std::filesystem::remove(path);
}

TEST(CliConfig, SetWritesPreferencesFile) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_preferences.dat";
  std::filesystem::remove(path);

#ifdef _WIN32
  const std::string redirect = " > NUL";
#else
  const std::string redirect = " > /dev/null";
#endif
  const auto command = shell_path(*tool) + " config " + shell_path(path) +
                       " --set:tcp_port=5555 --set:nickname=cli" + redirect;
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);

  auto loaded = ed2k::infra::Preferences::load(path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().message();
  EXPECT_EQ(loaded->tcp_port, 5555);
  EXPECT_EQ(loaded->nickname, "cli");
  std::filesystem::remove(path);
}

TEST(CliObfuscation, CommentRejectsHashlessPeerWithActionableError) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto output = std::filesystem::temp_directory_path() / "ed2k_cli_comment_obfuscation.txt";
  std::filesystem::remove(output);
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " --obfuscation comment " + shell_arg(link) +
      " --rating:1 --comment:test --peer:127.0.0.1:9 > " +
      shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  EXPECT_NE(read_text(output).find("--peer-hash"), std::string::npos);
  std::filesystem::remove(output);
}

TEST(CliObfuscation, CommentRejectsInvalidPeerHashActionably) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto output = std::filesystem::temp_directory_path() / "ed2k_cli_comment_bad_hash.txt";
  std::filesystem::remove(output);
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " --obfuscation comment " + shell_arg(link) +
      " --rating:1 --comment:test --peer:127.0.0.1:9 --peer-hash:not-a-hash > " +
      shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  EXPECT_NE(read_text(output).find("32-hex"), std::string::npos);
  std::filesystem::remove(output);
}

TEST(CliObfuscation, CommentRejectsPeerHashWithoutValue) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto output = std::filesystem::temp_directory_path() / "ed2k_cli_comment_missing_hash.txt";
  std::filesystem::remove(output);
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " comment " + shell_arg(link) +
      " --rating:1 --comment:test --peer:127.0.0.1:9 --peer-hash > " +
      shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  EXPECT_NE(read_text(output).find("requires a value"), std::string::npos);
  std::filesystem::remove(output);
}

TEST(CliObfuscation, CommentAcceptsValidPeerHashIntoConnectionPath) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto output = std::filesystem::temp_directory_path() / "ed2k_cli_comment_valid_hash.txt";
  std::filesystem::remove(output);
  asio::io_context context;
  tcp::acceptor unused(context, tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const auto unused_port = unused.local_endpoint().port();
  unused.close();
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " --obfuscation comment " + shell_arg(link) +
      " --rating:1 --comment:test --peer:127.0.0.1:" + std::to_string(unused_port) + " " +
      "--peer-hash:00112233445566778899aabbccddeeff > " +
      shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  const auto text = read_text(output);
  EXPECT_NE(text.find("connect failed"), std::string::npos);
  EXPECT_EQ(text.find("requires --peer-hash"), std::string::npos);
  std::filesystem::remove(output);
}

TEST(CliConfig, GlobalConfigOptionSuppliesPreferencesPath) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_global_preferences.dat";
  std::filesystem::remove(path);

  const auto command = shell_path(*tool) + " --config " + shell_path(path) +
                       " config --set:nickname=global --set:tcp_port=5556" + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);

  auto loaded = ed2k::infra::Preferences::load(path);
  ASSERT_TRUE(loaded.has_value()) << loaded.error().message();
  EXPECT_EQ(loaded->nickname, "global");
  EXPECT_EQ(loaded->tcp_port, 5556);
  std::filesystem::remove(path);
}

TEST(CliIPFilter, GlobalIpfilterOptionSuppliesFilterPath) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_global_ipfilter.dat";
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << "2.3.4.0,2.3.4.255,128,bad range\n";
  }

  const auto command = shell_path(*tool) + " --ipfilter " + shell_path(path) +
                       " ipfilter --block-check:2.3.4.5 --level:127" + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);
  std::filesystem::remove(path);
}

TEST(CliCollection, CreateAndListRoundTrip) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_collection.emulecollection";
  std::filesystem::remove(path);
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";

  auto create = shell_path(*tool) + " collection create " + shell_path(path) + " " +
                shell_arg(link) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(create.c_str())), 0);

  auto list = shell_path(*tool) + " collection list " + shell_path(path) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(list.c_str())), 0);
  EXPECT_NE(read_text(path).find(link), std::string::npos);
  std::filesystem::remove(path);
}

TEST(CliSchedule, AddAndListRule) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_schedule.txt";
  std::filesystem::remove(path);
  const std::string rule = "daily 08:00-18:00 upload=1024 download=2048";

  auto add = shell_path(*tool) + " schedule add " + shell_path(path) + " " + rule + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(add.c_str())), 0);
  auto list = shell_path(*tool) + " schedule list " + shell_path(path) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(list.c_str())), 0);
  EXPECT_NE(read_text(path).find(rule), std::string::npos);
  std::filesystem::remove(path);
}

TEST(CliUpdate, ServerlistFetchesHttpUrl) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  ed2k::net::IoRuntime rt;
  ed2k::test::MockPeer server(rt.context());
  server.serve([](tcp::socket s) -> asio::awaitable<void> {
    asio::streambuf request;
    auto [read_ec, read_n] = co_await asio::async_read_until(
      s, request, "\r\n\r\n", asio::as_tuple(asio::use_awaitable));
    (void)read_n;
    if (read_ec) co_return;
    const std::string body = "server-list";
    const std::string response =
      "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    co_await asio::async_write(s, asio::buffer(response), asio::as_tuple(asio::use_awaitable));
    co_return;
  });
  std::thread io_thread([&] { rt.run(); });

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_update_server.met";
  std::filesystem::remove(path);
  const std::string url = "http://127.0.0.1:" + std::to_string(server.port()) + "/server.met";
  const auto command = shell_path(*tool) + " update-serverlist " + url + " " +
                       shell_path(path) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }
  EXPECT_EQ(read_text(path), "server-list");
  std::filesystem::remove(path);
}

TEST(CliServerList, GetServerlistFetchesTcpListAndUpdatesMetFile) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  ed2k::net::IoRuntime rt;
  ed2k::test::MockPeer server(rt.context());
  std::uint8_t captured_opcode = 0;
  std::size_t captured_payload_size = 0;
  server.serve([&](tcp::socket s) -> asio::awaitable<void> {
    (void)co_await read_ed2k_body(s); // LOGINREQUEST
    co_await ed2k::test::send_packet(s, ed2k::server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    auto request = co_await read_ed2k_body(s);
    if (!request.empty()) {
      captured_opcode = std::to_integer<std::uint8_t>(request[0]);
      captured_payload_size = request.size() - 1u;
    }
    co_await ed2k::test::send_packet(
      s,
      ed2k::server::op::SERVERLIST,
      tcp_server_list_payload({{0x7F000001u, server.port()}, {0x0A000002u, 4242}}));
    co_return;
  });
  std::thread io_thread([&] { rt.run(); });

  ed2k::ServerList list;
  ed2k::ServerEntry seed;
  seed.ip = *ed2k::IPv4::from_dotted("127.0.0.1");
  seed.port = server.port();
  seed.name = "seed";
  list.servers = {seed};
  const auto met_path = std::filesystem::temp_directory_path() / "ed2k_cli_get_serverlist.met";
  write_bytes(met_path, ed2k::write_server_met(list));

  const auto command = shell_path(*tool) + " get-serverlist " + shell_arg(shell_path(met_path)) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }

  auto merged = ed2k::parse_server_met(read_bytes(met_path));
  ASSERT_TRUE(merged.has_value()) << merged.error().message();
  ASSERT_EQ(merged->servers.size(), 2u);
  EXPECT_EQ(merged->servers[0].name, "seed");
  EXPECT_EQ(merged->servers[1].ip, *ed2k::IPv4::from_dotted("10.0.0.2"));
  EXPECT_EQ(merged->servers[1].port, 4242u);
  EXPECT_EQ(captured_opcode, ed2k::server::op::GETSERVERLIST);
  EXPECT_EQ(captured_payload_size, 0u);
  std::filesystem::remove(met_path);
}

TEST(CliProxy, GlobalProxyRoutesLoginThroughSocks5) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  ed2k::net::IoRuntime rt;
  ed2k::test::MockPeer proxy(rt.context());
  std::vector<std::byte> greeting;
  std::vector<std::byte> connect_request;
  bool saw_login = false;

  proxy.serve([&](tcp::socket s) -> asio::awaitable<void> {
    greeting.resize(3);
    auto [g_ec, g_n] = co_await asio::async_read(s, asio::buffer(greeting), asio::as_tuple(asio::use_awaitable));
    (void)g_n;
    if (g_ec) co_return;

    if (greeting == std::vector<std::byte>{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}}) {
      std::array<std::byte, 2> greet_ok{std::byte{0x05}, std::byte{0x00}};
      co_await asio::async_write(s, asio::buffer(greet_ok), asio::as_tuple(asio::use_awaitable));

      connect_request.resize(10);
      auto [c_ec, c_n] = co_await asio::async_read(s, asio::buffer(connect_request), asio::as_tuple(asio::use_awaitable));
      (void)c_n;
      if (c_ec) co_return;
      std::array<std::byte, 10> connect_ok{
        std::byte{0x05}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00}};
      co_await asio::async_write(s, asio::buffer(connect_ok), asio::as_tuple(asio::use_awaitable));
      saw_login = co_await read_ed2k_frame(s);
    }

    co_await ed2k::test::send_packet(s, ed2k::server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    co_return;
  });
  std::thread io_thread([&] { rt.run(); });

  ed2k::ServerList list;
  ed2k::ServerEntry entry;
  entry.ip = *ed2k::IPv4::from_dotted("127.0.0.1");
  entry.port = proxy.port();
  list.servers = {entry};
  const auto met_path = std::filesystem::temp_directory_path() / "ed2k_cli_proxy_login_server.met";
  write_bytes(met_path, ed2k::write_server_met(list));

  const std::string proxy_uri = "socks5://127.0.0.1:" + std::to_string(proxy.port());
  const auto command = shell_path(*tool) + " --proxy " + proxy_uri + " login " +
                       shell_arg(shell_path(met_path)) + quiet_redirect();
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }
  std::filesystem::remove(met_path);

  EXPECT_EQ(greeting, (std::vector<std::byte>{std::byte{0x05}, std::byte{0x01}, std::byte{0x00}}));
  ASSERT_EQ(connect_request.size(), 10u);
  EXPECT_EQ(connect_request[0], std::byte{0x05});
  EXPECT_EQ(connect_request[1], std::byte{0x01});
  EXPECT_EQ(connect_request[3], std::byte{0x01});
  EXPECT_EQ(connect_request[4], std::byte{0x7F});
  EXPECT_EQ(connect_request[5], std::byte{0x00});
  EXPECT_EQ(connect_request[6], std::byte{0x00});
  EXPECT_EQ(connect_request[7], std::byte{0x01});
  EXPECT_EQ(connect_request[8], static_cast<std::byte>((proxy.port() >> 8) & 0xffu));
  EXPECT_EQ(connect_request[9], static_cast<std::byte>(proxy.port() & 0xffu));
  EXPECT_TRUE(saw_login);
}

TEST(CliIPFilter, GlobalIpfilterBlocksLoginBeforeConnect) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  ed2k::net::IoRuntime rt;
  ed2k::test::MockPeer server(rt.context());
  bool saw_login = false;
  server.serve([&](tcp::socket s) -> asio::awaitable<void> {
    saw_login = co_await read_ed2k_frame(s);
    co_await ed2k::test::send_packet(s, ed2k::server::op::IDCHANGE, idchange_payload(0x01000000u, 0x0119u));
    co_return;
  });
  std::thread io_thread([&] { rt.run(); });

  ed2k::ServerList list;
  ed2k::ServerEntry entry;
  entry.ip = *ed2k::IPv4::from_dotted("127.0.0.1");
  entry.port = server.port();
  list.servers = {entry};
  const auto met_path = std::filesystem::temp_directory_path() / "ed2k_cli_ipfilter_login_server.met";
  write_bytes(met_path, ed2k::write_server_met(list));

  const auto filter_path = std::filesystem::temp_directory_path() / "ed2k_cli_block_all_ipfilter.dat";
  {
    std::ofstream out(filter_path, std::ios::binary | std::ios::trunc);
    out << "0.0.0.0,255.255.255.255,200,block all\n";
  }

  const auto command = shell_path(*tool) + " --ipfilter " + shell_arg(shell_path(filter_path)) +
                       " login " + shell_arg(shell_path(met_path)) + quiet_redirect();
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }
  std::filesystem::remove(met_path);
  std::filesystem::remove(filter_path);
  EXPECT_FALSE(saw_login);
}

TEST(CliStats, PrintsStatisticsFile) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }

  const auto path = std::filesystem::temp_directory_path() / "ed2k_cli_statistics.dat";
  ed2k::infra::Statistics stats;
  stats.add_uploaded_bytes(123);
  auto saved = stats.save(path);
  ASSERT_TRUE(saved.has_value()) << saved.error().message();

#ifdef _WIN32
  const std::string redirect = " > NUL";
#else
  const std::string redirect = " > /dev/null";
#endif
  const auto command = shell_path(*tool) + " stats " + shell_path(path) + redirect;
  EXPECT_EQ(shell_exit_code(std::system(command.c_str())), 0);
  std::filesystem::remove(path);
}

// --- session-download: 走真实产品路径(ed2k::session::Session)的下载命令 -----------------------
//
// 为什么不在 tests/session_test.cpp 里验证: 那里是进程内直接驱动 Session, 覆盖不到 CLI 这一层 ——
// 参数解析、把 --server/--nodes 灌进 data_dir 再由 Session 构造期读回、进度轮询、pause/resume 的
// 触发时机、退出码。而这条命令的存在意义恰恰是"用它端到端调通再出包", 这些都必须是真的。
//
// mock 协议序列逐字沿用 tests/session_test.cpp 的 serve_full_peer_slow / serve_login_and_one_source
// (它们又沿用 tests/download_test.cpp), 只有两处刻意的改动:
//   ① 每块延迟 10ms -> 25ms: 把"下载中"的窗口拉长到 ~2.5s, 使 CLI 那个 250ms 一次的轮询能稳定
//      地观察到 downloading 态并在中途触发 --pause-at(10ms 时整份文件约 1s 就跑完了, 轮询有可能
//      一次都没赶上下载中)。
//   ② 服务器端改成循环应答 GETSOURCES: CLI 先 connect_server(与桌面同款), run_task 复用这条已
//      连接的服务器连接取源, pause->resume 之后的新一代任务还会在同一条连接上再问一次。
//
// 注意(与既有 session_test 同): app::build_targets 总会在候选表尾部追加内建 fallback 服务器,
// 而登录是 8 路并发竞速, 因此本用例仍会向那几台公网服务器发出会被立刻关闭的 TCP 连接; 本机
// mock 必然先胜出。这是既有测试套件的固有行为, 不是本用例引入的。
namespace {
constexpr std::uint64_t kSessionPart = 9728000;

asio::awaitable<void> session_send_pkt(tcp::socket& s, std::uint8_t opcode,
                                       std::span<const std::byte> payload,
                                       std::uint8_t protocol = ed2k::net::proto::eDonkey) {
  ed2k::net::Packet p;
  p.protocol = protocol;
  p.opcode = opcode;
  p.payload.assign(payload.begin(), payload.end());
  auto frame = ed2k::net::encode_frame(p);
  auto [ec, n] = co_await asio::async_write(s, asio::buffer(frame), asio::as_tuple(asio::use_awaitable));
  (void)ec;
  (void)n;
  co_return;
}

asio::awaitable<void> session_keep_alive(tcp::socket& s) {
  std::array<std::byte, 1> tail{};
  auto [ec, n] = co_await asio::async_read(s, asio::buffer(tail), asio::as_tuple(asio::use_awaitable));
  (void)ec;
  (void)n;
  co_return;
}

// SX2 源交换: 下载侧在 setup 之后、STARTUPLOADREQ 之前会发一个 OP_REQUESTSOURCES2(包在
// OP_MULTIPACKET 里)。必须消费并应答, 否则它会被当成 STARTUPLOADREQ 吃掉, 整个会话错位。
asio::awaitable<std::vector<std::byte>> session_read_frame_answering_sx2(tcp::socket& s,
                                                                        const ed2k::FileHash& fhash) {
  for (;;) {
    auto body = co_await read_ed2k_body(s);
    if (body.empty()) co_return body;
    if (std::to_integer<std::uint8_t>(body[0]) != ed2k::peer::op::MULTIPACKET) co_return body;
    ed2k::codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::uint8_t requested_version = 4;
    if (r.u8() == ed2k::peer::op::REQUESTSOURCES2) {
      requested_version = r.u8();
      (void)r.u16();
    }
    co_await session_send_pkt(
        s, ed2k::peer::op::ANSWERSOURCES2,
        ed2k::peer::encode_answer_sources2(fhash, {}, std::min<std::uint8_t>(requested_version, 4)),
        ed2k::net::proto::eMule);
  }
}

struct SessionMockFile {
  std::vector<std::byte> d0, d1;
  ed2k::PartHash h0, h1;
  ed2k::FileHash fhash;
};

SessionMockFile make_session_mock_file(std::uint8_t f0, std::uint8_t f1) {
  SessionMockFile mf;
  mf.d0.assign(kSessionPart, std::byte(f0));
  mf.d1.assign(kSessionPart, std::byte(f1));
  ed2k::crypto::MD4 m;
  m.update(mf.d0);
  mf.h0 = ed2k::PartHash::from_bytes(m.finish());
  m = {};
  m.update(mf.d1);
  mf.h1 = ed2k::PartHash::from_bytes(m.finish());
  m = {};
  m.update(mf.h0.bytes());
  m.update(mf.h1.bytes());
  mf.fhash = ed2k::FileHash::from_bytes(m.finish());
  return mf;
}

// 每块回送前延迟 25ms 的完整对端(见本节顶部注释②的理由)。
asio::awaitable<void> serve_session_peer_slow(tcp::socket s, const SessionMockFile& mf) {
  using namespace ed2k::peer;
  std::vector<std::byte> full;
  full.insert(full.end(), mf.d0.begin(), mf.d0.end());
  full.insert(full.end(), mf.d1.begin(), mf.d1.end());
  (void)co_await read_ed2k_body(s);  // HELLO
  {
    HelloInfo h;
    h.nickname = "peer";
    h.user_hash = *ed2k::UserHash::from_hex("00112233445566778899aabbccddeeff");
    co_await session_send_pkt(s, op::HELLOANSWER, encode_hello(h));
  }
  (void)co_await read_ed2k_body(s);  // EMULEINFO
  {
    MuleInfo mi;
    mi.udp_port = 4672;
    co_await session_send_pkt(s, op::EMULEINFOANSWER, encode_mule_info(mi), ed2k::net::proto::eMule);
  }
  (void)co_await read_ed2k_body(s);  // SETREQFILEID
  {
    ed2k::codec::ByteWriter w;
    w.hash16(mf.fhash);
    w.u16(2);
    w.u8(0xFF);
    w.u8(0x03);
    co_await session_send_pkt(s, op::FILESTATUS, w.take());
  }
  (void)co_await read_ed2k_body(s);  // HASHSETREQUEST
  {
    ed2k::codec::ByteWriter w;
    w.hash16(mf.fhash);
    w.u16(2);
    w.hash16(mf.h0);
    w.hash16(mf.h1);
    co_await session_send_pkt(s, op::HASHSETANSWER, w.take());
  }
  (void)co_await session_read_frame_answering_sx2(s, mf.fhash);  // SX2 + REQUESTFILENAME
  {
    ed2k::codec::ByteWriter w;
    w.hash16(mf.fhash);
    w.u32(4);
    const std::array<std::byte, 4> name{std::byte{'n'}, std::byte{'a'}, std::byte{'m'}, std::byte{'e'}};
    w.blob(name);
    co_await session_send_pkt(s, op::REQFILENAMEANSWER, w.take());
  }
  (void)co_await read_ed2k_body(s);  // STARTUPLOADREQ
  co_await session_send_pkt(s, op::ACCEPTUPLOADREQ, {});
  for (;;) {
    auto body = co_await read_ed2k_body(s);  // REQUESTPARTS
    if (body.empty()) {
      co_await session_keep_alive(s);
      co_return;
    }
    ed2k::codec::ByteReader r(std::span<const std::byte>(body).subspan(1));
    (void)r.hash16();
    std::array<std::uint32_t, 3> rs{}, re{};
    for (auto& v : rs) v = r.u32();
    for (auto& v : re) v = r.u32();
    if (rs[0] == 0 && re[0] == 0) {
      co_await session_keep_alive(s);
      co_return;
    }
    for (std::size_t i = 0; i < 3; ++i) {
      if (rs[i] == 0 && re[i] == 0) continue;
      asio::steady_timer delay(s.get_executor());
      delay.expires_after(std::chrono::milliseconds(25));
      co_await delay.async_wait(asio::use_awaitable);
      ed2k::codec::ByteWriter w;
      w.hash16(mf.fhash);
      w.u32(rs[i]);
      w.u32(re[i]);
      w.blob(std::span<const std::byte>(full).subspan(static_cast<std::size_t>(rs[i]),
                                                      static_cast<std::size_t>(re[i] - rs[i])));
      co_await session_send_pkt(s, op::SENDINGPART, w.take());
    }
  }
}

// LOGIN -> IDCHANGE(HighID), 之后**每一个** GETSOURCES 都回一个 127.0.0.1 的 HighID 源。
asio::awaitable<void> serve_session_server_loop(tcp::socket s, const SessionMockFile& mf,
                                                std::uint16_t peer_port) {
  (void)co_await read_ed2k_body(s);  // LOGINREQUEST
  {
    ed2k::codec::ByteWriter w;
    w.u32(0x01000000u);
    w.u32(0x0119u);
    co_await session_send_pkt(s, ed2k::server::op::IDCHANGE, w.take());
  }
  for (;;) {
    auto body = co_await read_ed2k_body(s);  // GETSOURCES(每一代任务各问一次)
    if (body.empty()) co_return;
    ed2k::codec::ByteWriter w;
    w.hash16(mf.fhash);
    w.u8(1);
    w.u32(0x0100007Fu);
    w.u16(peer_port);
    co_await session_send_pkt(s, ed2k::server::op::FOUNDSOURCES, w.take());
  }
}

// 反复 accept 的监听器(MockPeer/MockServer 只 accept 一次, 而 pause->resume 会再连一次对端)。
void serve_accept_loop(tcp::acceptor& acceptor,
                       std::function<asio::awaitable<void>(tcp::socket)> handler) {
  asio::co_spawn(
      acceptor.get_executor(),
      [&acceptor, handler = std::move(handler)]() -> asio::awaitable<void> {
        for (;;) {
          auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
          if (ec) co_return;
          {
            boost::system::error_code ndc;
            sock.set_option(tcp::no_delay(true), ndc);
          }
          asio::co_spawn(
              acceptor.get_executor(),
              [sock = std::move(sock), handler]() mutable -> asio::awaitable<void> {
                try {
                  co_await handler(std::move(sock));
                } catch (...) {
                }
                co_return;
              },
              asio::detached);
        }
      },
      asio::detached);
}

std::string session_link(const SessionMockFile& mf, const std::string& name) {
  return "ed2k://|file|" + name + "|" + std::to_string(kSessionPart * 2) + "|" + mf.fhash.to_hex() + "|/";
}

std::filesystem::path make_clean_dir(const std::string& name) {
  const auto dir = std::filesystem::temp_directory_path() / name;
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

std::filesystem::path write_single_server_met(const std::filesystem::path& dir, std::uint16_t port) {
  ed2k::ServerList list;
  ed2k::ServerEntry entry;
  entry.ip = *ed2k::IPv4::from_dotted("127.0.0.1");
  entry.port = port;
  entry.name = "mock";
  list.servers = {entry};
  const auto path = dir / "seed-server.met";
  write_bytes(path, ed2k::write_server_met(list));
  return path;
}
}  // namespace

TEST(CliSessionDownload, RejectsResumeAfterWithoutPauseAt) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto output = std::filesystem::temp_directory_path() / "ed2k_cli_session_resume_arg.txt";
  std::filesystem::remove(output);
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " session-download " + shell_arg(link) +
                       " --resume-after:3 > " + shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  EXPECT_NE(read_text(output).find("--resume-after requires --pause-at"), std::string::npos);
  std::filesystem::remove(output);
}

TEST(CliSessionDownload, RejectsMissingServerMetBeforeTouchingTheNetwork) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  const auto dir = make_clean_dir("ed2k_cli_session_missing_met");
  const auto output = dir / "out.txt";
  const std::string link = "ed2k://|file|one.bin|123|00112233445566778899aabbccddeeff|/";
  const auto command = shell_path(*tool) + " session-download " + shell_arg(link) + " --server:" +
                       shell_path(dir / "nope.met") + " --data-dir:" + shell_path(dir / "data") +
                       " > " + shell_arg(shell_path(output)) + " 2>&1";
  EXPECT_NE(shell_exit_code(std::system(command.c_str())), 0);
  EXPECT_NE(read_text(output).find("server.met not found"), std::string::npos);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

TEST(CliSessionDownload, CompletesThroughTheSessionPath) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  auto mf = make_session_mock_file(0x55, 0x66);
  ed2k::net::IoRuntime rt;
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  serve_accept_loop(peer_acceptor, [&mf](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_peer_slow(std::move(s), mf);
  });
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t srv_port = srv_acceptor.local_endpoint().port();
  serve_accept_loop(srv_acceptor, [&mf, peer_port](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_server_loop(std::move(s), mf, peer_port);
  });
  std::thread io_thread([&] { rt.run(); });

  const auto dir = make_clean_dir("ed2k_cli_session_download");
  const auto met = write_single_server_met(dir, srv_port);
  const auto output = dir / "log.txt";
  const auto command = shell_path(*tool) + " session-download " + shell_arg(session_link(mf, "cli.bin")) +
                       " --out:" + shell_path(dir / "save") + " --server:" + shell_path(met) +
                       " --data-dir:" + shell_path(dir / "data") + " --timeout:120 > " +
                       shell_arg(shell_path(output)) + " 2>&1";
  const int rc = shell_exit_code(std::system(command.c_str()));

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }

  const auto log = read_text(output);
  EXPECT_EQ(rc, 0) << log;
  const auto downloaded = dir / "save" / "cli.bin";
  ASSERT_TRUE(std::filesystem::exists(downloaded)) << log;
  EXPECT_EQ(std::filesystem::file_size(downloaded), kSessionPart * 2);
  // 产品路径的三个可观测标志: 登录走的是 Session::connect_server(桌面同款自动连接),
  // 进度行带着四个源计数, 终态由 Session 的状态事件报出。
  EXPECT_NE(log.find("server login:"), std::string::npos) << log;
  EXPECT_NE(log.find("progress:"), std::string::npos) << log;
  EXPECT_NE(log.find("event: task -> completed"), std::string::npos) << log;
  // 持久 UserHash 落盘在 data_dir(桌面 user_hash.dat 同款), 下一次运行复用同一身份。
  EXPECT_TRUE(std::filesystem::exists(dir / "data" / "user_hash.dat"));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// --nodes 既是"把文件灌进 data_dir"的第二条路径, 也是 CLI 侧唯一的 Kad 开关(scfg.enable_kad)。
// 这里只断言"带上它照样跑完 + 文件确实进了 data_dir": Kad 是否真的起来取决于 UDP 端口能否绑上
// (被本机 eMule/并发测试占用时 Session 会降级为不启用, 见 session.cpp 构造函数), 不能作为断言。
TEST(CliSessionDownload, NodesDatSeedsTheDataDirAndKeepsTheDownloadWorking) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  auto mf = make_session_mock_file(0x11, 0x22);
  ed2k::net::IoRuntime rt;
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  serve_accept_loop(peer_acceptor, [&mf](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_peer_slow(std::move(s), mf);
  });
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t srv_port = srv_acceptor.local_endpoint().port();
  serve_accept_loop(srv_acceptor, [&mf, peer_port](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_server_loop(std::move(s), mf, peer_port);
  });
  std::thread io_thread([&] { rt.run(); });

  const auto dir = make_clean_dir("ed2k_cli_session_nodes");
  const auto met = write_single_server_met(dir, srv_port);
  const auto nodes = dir / "seed-nodes.dat";
  write_bytes(nodes, ed2k::kad::write_nodes_dat({}));
  const auto output = dir / "log.txt";
  const auto command = shell_path(*tool) + " session-download " + shell_arg(session_link(mf, "kad.bin")) +
                       " --out:" + shell_path(dir / "save") + " --server:" + shell_path(met) +
                       " --nodes:" + shell_path(nodes) + " --data-dir:" + shell_path(dir / "data") +
                       " --timeout:120 > " + shell_arg(shell_path(output)) + " 2>&1";
  const int rc = shell_exit_code(std::system(command.c_str()));

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }

  const auto log = read_text(output);
  EXPECT_EQ(rc, 0) << log;
  EXPECT_TRUE(std::filesystem::exists(dir / "data" / "nodes.dat")) << log;
  EXPECT_TRUE(std::filesystem::exists(dir / "save" / "kad.bin")) << log;
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

TEST(CliSessionDownload, PauseAtAndResumeAfterCompleteTheDownload) {
  auto tool = find_tool();
  if (!tool) {
    GTEST_SKIP() << "ed2k-tool executable not built";
  }
  auto mf = make_session_mock_file(0x77, 0x88);
  ed2k::net::IoRuntime rt;
  tcp::acceptor peer_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t peer_port = peer_acceptor.local_endpoint().port();
  serve_accept_loop(peer_acceptor, [&mf](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_peer_slow(std::move(s), mf);
  });
  tcp::acceptor srv_acceptor(rt.context(), tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
  const std::uint16_t srv_port = srv_acceptor.local_endpoint().port();
  serve_accept_loop(srv_acceptor, [&mf, peer_port](tcp::socket s) -> asio::awaitable<void> {
    co_await serve_session_server_loop(std::move(s), mf, peer_port);
  });
  std::thread io_thread([&] { rt.run(); });

  const auto dir = make_clean_dir("ed2k_cli_session_pause");
  const auto met = write_single_server_met(dir, srv_port);
  const auto output = dir / "log.txt";
  // --peer-reask-ms: Session 级防封禁账本要求 resume 之后对同一对端的第一发 STARTUPLOADREQ
  // 等满 peer_reask_interval(生产默认 600s)。不压缩它这个用例要跑十分钟 —— 与 session_test.cpp
  // 的 PauseResumeCancelLifecycle 用 200ms 是同一处理。
  const auto command = shell_path(*tool) + " session-download " + shell_arg(session_link(mf, "prc.bin")) +
                       " --out:" + shell_path(dir / "save") + " --server:" + shell_path(met) +
                       " --data-dir:" + shell_path(dir / "data") +
                       " --pause-at:5 --resume-after:1 --peer-reask-ms:300 --timeout:180 > " +
                       shell_arg(shell_path(output)) + " 2>&1";
  const int rc = shell_exit_code(std::system(command.c_str()));

  rt.stop();
  if (io_thread.joinable()) {
    io_thread.join();
  }

  const auto log = read_text(output);
  EXPECT_EQ(rc, 0) << log;
  EXPECT_NE(log.find("pause requested at"), std::string::npos) << log;
  EXPECT_NE(log.find("event: task -> paused"), std::string::npos) << log;
  EXPECT_NE(log.find("resume requested after"), std::string::npos) << log;
  EXPECT_NE(log.find("event: task -> completed"), std::string::npos) << log;
  const auto downloaded = dir / "save" / "prc.bin";
  ASSERT_TRUE(std::filesystem::exists(downloaded)) << log;
  EXPECT_EQ(std::filesystem::file_size(downloaded), kSessionPart * 2);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}
