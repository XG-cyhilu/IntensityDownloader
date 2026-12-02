#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <tl/expected.hpp>

#include "ed2k/core/hash.hpp"
#include "ed2k/crypto/rc4.hpp"
#include "ed2k/net/framing.hpp"
#include "ed2k/net/packet.hpp"

namespace ed2k::net {

struct TcpObfuscationOptions {
  std::optional<std::byte> marker;
  std::optional<std::uint32_t> random_key_part;
  bool random_padding = true;
  std::vector<std::byte> padding;
};

class EncryptedStreamSocket {
 public:
  explicit EncryptedStreamSocket(boost::asio::any_io_executor ex);
  explicit EncryptedStreamSocket(boost::asio::ip::tcp::socket&& socket);

  EncryptedStreamSocket(EncryptedStreamSocket&&) noexcept = default;
  EncryptedStreamSocket& operator=(EncryptedStreamSocket&&) noexcept = default;

  boost::asio::awaitable<tl::expected<void, std::error_code>>
    connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout);

  boost::asio::awaitable<tl::expected<void, std::error_code>>
    handshake_initiator(const UserHash& target_hash, std::chrono::milliseconds timeout,
                        const TcpObfuscationOptions& options = {});

  boost::asio::awaitable<tl::expected<void, std::error_code>>
    handshake_acceptor(const UserHash& local_hash, std::chrono::milliseconds timeout,
                       const TcpObfuscationOptions& options = {});

  boost::asio::awaitable<tl::expected<void, std::error_code>> send(const Packet& packet);
  boost::asio::awaitable<tl::expected<Packet, std::error_code>> recv(std::chrono::milliseconds timeout);

  boost::asio::any_io_executor executor() { return socket_.get_executor(); }
  void close() noexcept;
  bool is_open() const noexcept;
  bool encrypted() const noexcept { return encrypted_; }

 private:
  // 把 buffer 从 filled 处续读满; 每一轮新到的字节**立刻**过 rc4(可为空 = 明文段)。
  // 出错(含超时)返回时 filled 已经算上真正到手的字节, 调用方可以原地重试, 语义见 .cpp 里的注释。
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    fill(std::span<std::byte> buffer, std::size_t& filled, std::chrono::milliseconds timeout,
         crypto::RC4* rc4);
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    read_exact(std::span<std::byte> out, std::chrono::milliseconds timeout);
  boost::asio::awaitable<tl::expected<void, std::error_code>>
    write_all(std::span<const std::byte> data);
  boost::asio::awaitable<tl::expected<std::vector<std::byte>, std::error_code>>
    read_decrypted(std::size_t size, std::chrono::milliseconds timeout, crypto::RC4& rc4);

  // 半读帧的续读状态, 与明文侧 Connection 的 PartialFrame 同构(见 src/net/connection.cpp),
  // 挂在连接上而不是某次 recv 的栈上。语义见 recv 的长注释。
  struct PartialFrame {
    std::array<std::byte, 5> hdr{};
    std::size_t hdr_filled = 0;
    bool have_header = false;
    FrameHeader header{};
    std::vector<std::byte> body;
    std::size_t body_filled = 0;
    void reset() {
      hdr_filled = 0;
      have_header = false;
      body.clear();
      body_filled = 0;
    }
  };

  boost::asio::ip::tcp::socket socket_;
  std::optional<crypto::RC4> send_rc4_;
  std::optional<crypto::RC4> receive_rc4_;
  PartialFrame partial_;
  bool encrypted_ = false;
};

} // namespace ed2k::net
