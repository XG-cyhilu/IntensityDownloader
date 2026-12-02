#pragma once
#include <cstdint>
#include <functional>
#include <span>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include "ed2k/net/packet.hpp"
namespace ed2k::test {
class MockUdpServer {
 public:
  explicit MockUdpServer(boost::asio::io_context& ctx);
  std::uint16_t port() const;
  void serve(std::function<boost::asio::awaitable<void>(boost::asio::ip::udp::socket&,
              const ed2k::net::Packet&, const boost::asio::ip::udp::endpoint&)> handler);
 private:
  boost::asio::ip::udp::socket socket_;
};
// proto: 应答的协议标记。服务器 UDP 系列(GLOBFOUNDSOURCES2 等)是 eDonkey(默认); eMule 扩展
// 系列(REASKACK/QUEUEFULL 等 >=0x90 的 opcode)必须是 eMule, 否则接收端(peer_reask.cpp
// reask_source)会按"协议标记不对"静默忽略并一直等到超时。
boost::asio::awaitable<void> send_packet_to(boost::asio::ip::udp::socket& s, boost::asio::ip::udp::endpoint to,
                                            std::uint8_t opcode, std::span<const std::byte> payload = {},
                                            std::uint8_t proto = ed2k::net::proto::eDonkey);
boost::asio::awaitable<void> send_zlib_packet_to(boost::asio::ip::udp::socket& s, boost::asio::ip::udp::endpoint to,
                                                 std::uint8_t opcode, std::span<const std::byte> plain);
}
