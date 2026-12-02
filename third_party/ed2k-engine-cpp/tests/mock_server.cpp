#include "mock_server.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/packet.hpp"
#include <array>
#include <utility>
#include <vector>
#include <zlib.h>
#include <boost/asio/read.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
namespace ed2k::test {
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

MockServer::MockServer(asio::io_context& ctx)
  : acceptor_(ctx, tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0)) {}
std::uint16_t MockServer::port() const { return acceptor_.local_endpoint().port(); }
void MockServer::serve(std::function<asio::awaitable<void>(tcp::socket)> handler,
                       std::size_t max_connections){
  asio::co_spawn(acceptor_.get_executor(),
    [this, handler=std::move(handler), max_connections]() -> asio::awaitable<void> {
      // 逐条串行服务(不并发): 上一条走完才 accept 下一条。对 mock 来说够用, 而且省掉了
      // "多个 handler 同时跑"带来的时序不确定性。
      for(std::size_t i = 0; i < max_connections; ++i){
        auto [ec, sock] = co_await acceptor_.async_accept(asio::as_tuple(asio::use_awaitable));
        if(ec) co_return;
        try { co_await handler(std::move(sock)); } catch(...) {}
      }
      co_return;
    }, asio::detached);
}
asio::awaitable<void> send_packet(tcp::socket& s, std::uint8_t opcode, std::span<const std::byte> payload){
  ed2k::net::Packet p; p.protocol = ed2k::net::proto::eDonkey; p.opcode = opcode;
  p.payload.assign(payload.begin(), payload.end());
  auto frame = ed2k::net::encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame.data(), frame.size()), asio::as_tuple(asio::use_awaitable));
  (void)e;(void)n; co_return;
}
asio::awaitable<void> keep_alive(tcp::socket& s){
  // 非阻塞探测(理由见头文件): 对端已经 FIN 过就不能再发起 async_read, 否则 Linux 上永不完成。
  boost::system::error_code probe_ec;
  s.non_blocking(true, probe_ec);
  std::array<std::byte,1> probe{};
  s.read_some(asio::buffer(probe), probe_ec);
  const bool peer_still_open =
      (probe_ec == asio::error::would_block || probe_ec == asio::error::try_again);
  boost::system::error_code restore_ec;
  s.non_blocking(false, restore_ec);
  // 探测已经读到数据或已经 EOF/出错: 两种情况下这个"等对端动静"的读都已经有了结果, 直接收尾。
  if(!peer_still_open) co_return;
  std::array<std::byte,1> t;
  auto [e,n] = co_await asio::async_read(s, asio::buffer(t), asio::as_tuple(asio::use_awaitable));
  (void)e;(void)n; co_return;
}
asio::awaitable<void> send_zlib_packet(tcp::socket& s, std::uint8_t opcode, std::span<const std::byte> plain){
  std::vector<std::byte> compressed;
  compressed.resize(compressBound(static_cast<uLong>(plain.size())));
  uLongf outlen = compressed.size();
  compress(reinterpret_cast<Bytef*>(compressed.data()), &outlen,
           reinterpret_cast<const Bytef*>(plain.data()), static_cast<uLong>(plain.size()));
  compressed.resize(outlen);
  ed2k::net::Packet p; p.protocol = ed2k::net::proto::zlib; p.opcode = opcode;
  p.payload = std::move(compressed);
  auto frame = ed2k::net::encode_frame(p);
  auto [e,n] = co_await asio::async_write(s, asio::buffer(frame.data(), frame.size()), asio::as_tuple(asio::use_awaitable));
  (void)e;(void)n; co_return;
}
}
