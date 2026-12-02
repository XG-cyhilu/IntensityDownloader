#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
namespace ed2k::test {
class MockServer {
 public:
  explicit MockServer(boost::asio::io_context& ctx);
  std::uint16_t port() const;
  // max_connections: 依次服务这么多条连接后停止 accept(默认 1, 与改动前行为一致)。
  // 需要大于 1 的场景: login_with_rotation 是并行竞速, build_targets 会把 server.met 全表(外加
  // 内建 fallback)一起排进候选, 所以 connect_server 会对表里**每一台** mock 都建一次连接, 落败
  // 的那条随即被关掉 —— 这就把只 accept 一次的 mock 名额用光了, 之后真正要测的那次连接无人接收,
  // 只能干等到超时。**不**做成无限循环: 常驻挂着的 async_accept 会让 io_context 永远排不干,
  // 用例的 rt.run() 就再也不返回。
  void serve(std::function<boost::asio::awaitable<void>(boost::asio::ip::tcp::socket)> handler,
             std::size_t max_connections = 1);
 private:
  boost::asio::ip::tcp::acceptor acceptor_;
};
// 在 handler 协程里发一个 eD2k 帧（0xE3 + size + opcode + payload）；payload 默认空
boost::asio::awaitable<void> send_packet(boost::asio::ip::tcp::socket& s, std::uint8_t opcode,
                                         std::span<const std::byte> payload = {});
// 发 zlib 压缩帧（0xD4）：把明文 payload 压缩后发出，P2 recv 透明解压
boost::asio::awaitable<void> send_zlib_packet(boost::asio::ip::tcp::socket& s, std::uint8_t opcode,
                                              std::span<const std::byte> plain);

// mock 服务端/对端"把连接一直开着, 等客户端先关"的收尾动作: 挂一个 1 字节读, 客户端关连接时
// 它以 EOF 醒来, handler 随即结束、socket 析构。
//
// 为什么不能直接写 async_read(见 git 历史里各 test 文件的本地副本): 对端已经关过连接、**前一个
// 读已经拿到过 EOF** 时, 再发起这个 async_read 在 Linux 上会永远不完成 —— epoll 是边沿触发的,
// 读到 0 字节那次会让 asio 把该 socket 的 try_speculative_[read] 置为 false, 之后的 async_read
// 不再做推测性 read(), 只等下一次 EPOLLET 边沿, 而 FIN 的那次边沿已经被消费掉了, 不会再来。
// io_context 于是永远排不干, 用例表现为 ctest 超时挂死。Windows 的 IOCP 上同样的读会立刻以 EOF
// 完成, 所以这个缺陷只在 Linux CI 上暴露(v2.11.0 起 SessionSearch 用例挂死即此)。
// 这里先做一次非阻塞探测: FIN 之后 recv 恒定返回 0(eof), 连接仍活着时是 would_block, 两者可靠
// 可分 —— 已经 EOF 就直接返回, 不去发那个永远不会完成的读。
boost::asio::awaitable<void> keep_alive(boost::asio::ip::tcp::socket& s);
}
