#include "ed2k/net/encrypted_stream_socket.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <random>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include "ed2k/crypto/md5.hpp"
#include "ed2k/net/connection.hpp"   // kSendTimeout: 与明文连接共用同一个写超时口径
#include "ed2k/net/framing.hpp"
#include "ed2k/util/error.hpp"

namespace ed2k::net {
namespace {
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

constexpr std::uint8_t k_magic_requester = 34;
constexpr std::uint8_t k_magic_server = 203;
constexpr std::uint32_t k_magic_sync = 0x835e6fc4u;
constexpr std::uint8_t k_method_obfuscation = 0x00;
constexpr std::size_t k_rc4_discard = 1024;
constexpr std::uint8_t k_default_max_padding = 16;
using clock_type = std::chrono::steady_clock;

std::optional<std::chrono::milliseconds> remaining(clock_type::time_point deadline) {
  auto value = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock_type::now());
  if (value.count() <= 0) return std::nullopt;
  return value;
}

bool is_plain_protocol_marker(std::byte value) noexcept {
  const auto marker = std::to_integer<std::uint8_t>(value);
  return marker == proto::eDonkey || marker == proto::zlib || marker == proto::eMule;
}

std::mt19937& rng() {
  static thread_local std::mt19937 engine{std::random_device{}()};
  return engine;
}

std::uint8_t random_u8() {
  return static_cast<std::uint8_t>(std::uniform_int_distribution<unsigned>(0, 0xff)(rng()));
}

std::uint32_t random_u32() {
  return std::uniform_int_distribution<std::uint32_t>()(rng());
}

std::byte random_marker() {
  for (int attempt = 0; attempt < 128; ++attempt) {
    const auto marker = std::byte{random_u8()};
    if (!is_plain_protocol_marker(marker)) {
      return marker;
    }
  }
  return std::byte{0x01};
}

std::vector<std::byte> padding_for(const TcpObfuscationOptions& options) {
  if (!options.random_padding) {
    return options.padding;
  }

  const auto len = std::uniform_int_distribution<unsigned>(0, k_default_max_padding)(rng());
  std::vector<std::byte> padding;
  padding.reserve(len);
  for (unsigned i = 0; i < len; ++i) {
    padding.push_back(std::byte{random_u8()});
  }
  return padding;
}

void append_u32_le(std::vector<std::byte>& out, std::uint32_t value) {
  out.push_back(std::byte(value & 0xffu));
  out.push_back(std::byte((value >> 8) & 0xffu));
  out.push_back(std::byte((value >> 16) & 0xffu));
  out.push_back(std::byte((value >> 24) & 0xffu));
}

std::uint32_t read_u32_le(std::span<const std::byte> data) noexcept {
  return std::to_integer<std::uint32_t>(data[0]) |
         (std::to_integer<std::uint32_t>(data[1]) << 8) |
         (std::to_integer<std::uint32_t>(data[2]) << 16) |
         (std::to_integer<std::uint32_t>(data[3]) << 24);
}

crypto::RC4 make_tcp_rc4(const UserHash& hash, std::uint8_t role_magic, std::uint32_t random_key_part) {
  std::array<std::byte, 21> key_data{};
  std::copy(hash.bytes().begin(), hash.bytes().end(), key_data.begin());
  key_data[16] = std::byte{role_magic};
  key_data[17] = std::byte(random_key_part & 0xffu);
  key_data[18] = std::byte((random_key_part >> 8) & 0xffu);
  key_data[19] = std::byte((random_key_part >> 16) & 0xffu);
  key_data[20] = std::byte((random_key_part >> 24) & 0xffu);

  crypto::RC4 rc4(crypto::md5(key_data));
  rc4.discard(k_rc4_discard);
  return rc4;
}
} // namespace

EncryptedStreamSocket::EncryptedStreamSocket(asio::any_io_executor ex) : socket_(ex) {}

EncryptedStreamSocket::EncryptedStreamSocket(tcp::socket&& socket) : socket_(std::move(socket)) {
  boost::system::error_code ignored;
  socket_.set_option(tcp::no_delay(true), ignored);
}

void EncryptedStreamSocket::close() noexcept {
  boost::system::error_code ignored;
  socket_.cancel(ignored);
  socket_.close(ignored);
  // 半帧只对**那条**已经关掉的流有意义 —— 它的字节是拿这条流的 RC4 keystream 解出来的,
  // 留到下一条流上既拼错帧边界又对不上新的 keystream。
  partial_.reset();
}

bool EncryptedStreamSocket::is_open() const noexcept {
  return socket_.is_open();
}

asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::connect(IPv4 ip, std::uint16_t port, std::chrono::milliseconds timeout) {
  // 新流 = 全新的每流状态。今天调用方总是 emplace 一个全新对象再 connect, 但 close() 并非这条
  // 流唯一的出路(write_all 写失败时直接 socket.close() 自救), 一旦有谁复用了本对象, 残留的半帧
  // 和上一条流的 keystream 会把新流第一帧解成垃圾 —— 在这里无条件清干净, 该缝就堵死了。
  // 握手随后会重新 emplace 两个方向的 RC4 并在成功时置 encrypted_, 因此清理不影响正常流程。
  partial_.reset();
  send_rc4_.reset();
  receive_rc4_.reset();
  encrypted_ = false;

  tcp::endpoint endpoint(asio::ip::address_v4(ip.host()), port);
  auto [ec] = co_await socket_.async_connect(
      endpoint, asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
  if (ec) {
    if (ec == asio::error::operation_aborted) {
      co_return tl::unexpected(make_error_code(errc::timed_out));
    }
    co_return tl::unexpected(make_error_code(errc::connect_failed));
  }

  boost::system::error_code ignored;
  socket_.set_option(tcp::no_delay(true), ignored);
  co_return tl::expected<void, std::error_code>{};
}

// 续读原语: 把 buffer[filled..] 读满, 并对**本轮新到的那 n 个字节**当场解密。
//
// 【为什么解密必须在这里、必须只对 n 个字节做】RC4 是流密码, 它的 keystream 位置只有一个正确
// 含义: "这条 TCP 流上已经被我方取走的字节数"。从内核 socket 缓冲区取走的字节对端不会重发,
// 所以每一个到手的字节都必须**恰好一次**地消耗掉它对应的那段 keystream。以前是"整块读成功之后
// 再对整块 process": 一旦中途超时, 已经搬进缓冲区的 n 个字节连同它们那段 keystream 一起被丢掉,
// 之后 keystream 就与流位置永久错开 n —— 症状是此后每个包都解成垃圾, 而且看上去像是对端在乱发,
// 根本指不到加密错位上。
//
// 因此这里的顺序是"先解密再记账再判错": 出错(含 cancel_after 的取消)时 asio 的 composed read
// 同样会把已搬运的 n 报回来, filled 与 keystream 一起前进正好 n, 调用方原地重试即可续上。
asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::fill(std::span<std::byte> buffer, std::size_t& filled,
                            std::chrono::milliseconds timeout, crypto::RC4* rc4) {
  while (filled < buffer.size()) {
    auto [ec, n] = co_await asio::async_read(
        socket_, asio::buffer(buffer.data() + filled, buffer.size() - filled),
        asio::cancel_after(timeout, asio::as_tuple(asio::use_awaitable)));
    if (rc4 != nullptr && n > 0) {
      rc4->process(std::span<std::byte>(buffer.data() + filled, n));
    }
    filled += n;
    if (ec) {
      // operation_aborted 有两个来源: cancel_after 到点(真超时, 连接还在, 调用方原地续读)与
      // close() 取消挂起的读(连接没了)。只能靠 socket 是否还开着区分 —— 否则按超时语义重试会在
      // 已关闭的 socket 上立即返回、不挂起, 退化成忙等自旋。明文侧同一处修复见 net/connection.cpp。
      if (ec == asio::error::operation_aborted && socket_.is_open()) {
        co_return tl::unexpected(make_error_code(errc::timed_out));
      }
      co_return tl::unexpected(make_error_code(errc::connection_closed));
    }
  }
  co_return tl::expected<void, std::error_code>{};
}

// 握手专用的一次性读: 断点留在栈上是刻意的 —— 握手失败的连接一律被调用方丢弃(见
// peer/c2c_connection.cpp 协商失败后的 close + 重建), 没有"下一次从断点续读"这回事。
asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::read_exact(std::span<std::byte> out, std::chrono::milliseconds timeout) {
  std::size_t filled = 0;
  co_return co_await fill(out, filled, timeout, nullptr);
}

asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::write_all(std::span<const std::byte> data) {
  if (data.empty()) {
    co_return tl::expected<void, std::error_code>{};
  }

  auto [ec, n] = co_await asio::async_write(
      socket_, asio::buffer(data.data(), data.size()),
      asio::cancel_after(kSendTimeout, asio::as_tuple(asio::use_awaitable)));
  (void)n;
  if (ec) {
    // 与 Connection::send 完全同一条理由(见那里的长注释): 写失败之后必须立刻关掉这条连接,
    // 否则 Linux 上下一次 async_write 会永久排在一个再也不会到来的 EPOLLOUT 边沿上。
    // 混淆连接的每一次外发都经由本函数, 因此这里是该路径唯一需要加固的写出口。
    boost::system::error_code ignored;
    socket_.close(ignored);
    if (ec == asio::error::operation_aborted) {
      co_return tl::unexpected(make_error_code(errc::timed_out));
    }
    co_return tl::unexpected(make_error_code(errc::connection_closed));
  }
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<std::vector<std::byte>, std::error_code>>
EncryptedStreamSocket::read_decrypted(std::size_t size, std::chrono::milliseconds timeout, crypto::RC4& rc4) {
  std::vector<std::byte> data(size);
  std::size_t filled = 0;
  auto read = co_await fill(data, filled, timeout, &rc4);
  if (!read) {
    co_return tl::unexpected(read.error());
  }
  co_return data;
}

asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::handshake_initiator(const UserHash& target_hash, std::chrono::milliseconds timeout,
                                           const TcpObfuscationOptions& options) {
  const auto deadline = clock_type::now() + timeout;
  const auto random_key_part = options.random_key_part.value_or(random_u32());
  send_rc4_.emplace(make_tcp_rc4(target_hash, k_magic_requester, random_key_part));
  receive_rc4_.emplace(make_tcp_rc4(target_hash, k_magic_server, random_key_part));

  const auto padding = padding_for(options);
  if (padding.size() > 255) {
    co_return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  std::vector<std::byte> request;
  request.reserve(12 + padding.size());
  request.push_back(options.marker.value_or(random_marker()));
  append_u32_le(request, random_key_part);
  append_u32_le(request, k_magic_sync);
  request.push_back(std::byte{k_method_obfuscation});
  request.push_back(std::byte{k_method_obfuscation});
  request.push_back(std::byte(padding.size()));
  request.insert(request.end(), padding.begin(), padding.end());
  send_rc4_->process(std::span<std::byte>(request.data() + 5, request.size() - 5));

  auto written = co_await write_all(request);
  if (!written) {
    co_return tl::unexpected(written.error());
  }

  auto budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto magic = co_await read_decrypted(4, *budget, *receive_rc4_);
  if (!magic) {
    co_return tl::unexpected(magic.error());
  }
  if (read_u32_le(*magic) != k_magic_sync) {
    co_return tl::unexpected(make_error_code(errc::bad_magic));
  }

  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto method_and_padding = co_await read_decrypted(2, *budget, *receive_rc4_);
  if (!method_and_padding) {
    co_return tl::unexpected(method_and_padding.error());
  }
  if ((*method_and_padding)[0] != std::byte{k_method_obfuscation}) {
    co_return tl::unexpected(make_error_code(errc::unsupported_version));
  }
  const auto padding_len = std::to_integer<std::uint8_t>((*method_and_padding)[1]);
  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto ignored_padding = co_await read_decrypted(padding_len, *budget, *receive_rc4_);
  if (!ignored_padding) {
    co_return tl::unexpected(ignored_padding.error());
  }

  encrypted_ = true;
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::handshake_acceptor(const UserHash& local_hash, std::chrono::milliseconds timeout,
                                          const TcpObfuscationOptions& options) {
  const auto deadline = clock_type::now() + timeout;
  std::array<std::byte, 1> marker{};
  auto budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto marker_read = co_await read_exact(marker, *budget);
  if (!marker_read) {
    co_return tl::unexpected(marker_read.error());
  }
  if (is_plain_protocol_marker(marker[0])) {
    co_return tl::unexpected(make_error_code(errc::bad_magic));
  }

  std::array<std::byte, 4> random_bytes{};
  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto random_read = co_await read_exact(random_bytes, *budget);
  if (!random_read) {
    co_return tl::unexpected(random_read.error());
  }
  const auto random_key_part = read_u32_le(random_bytes);

  receive_rc4_.emplace(make_tcp_rc4(local_hash, k_magic_requester, random_key_part));
  send_rc4_.emplace(make_tcp_rc4(local_hash, k_magic_server, random_key_part));

  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto magic = co_await read_decrypted(4, *budget, *receive_rc4_);
  if (!magic) {
    co_return tl::unexpected(magic.error());
  }
  if (read_u32_le(*magic) != k_magic_sync) {
    co_return tl::unexpected(make_error_code(errc::bad_magic));
  }

  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto methods = co_await read_decrypted(3, *budget, *receive_rc4_);
  if (!methods) {
    co_return tl::unexpected(methods.error());
  }
  if ((*methods)[1] != std::byte{k_method_obfuscation}) {
    co_return tl::unexpected(make_error_code(errc::unsupported_version));
  }
  const auto request_padding_len = std::to_integer<std::uint8_t>((*methods)[2]);
  budget = remaining(deadline);
  if (!budget) co_return tl::unexpected(make_error_code(errc::timed_out));
  auto ignored_padding = co_await read_decrypted(request_padding_len, *budget, *receive_rc4_);
  if (!ignored_padding) {
    co_return tl::unexpected(ignored_padding.error());
  }

  const auto padding = padding_for(options);
  if (padding.size() > 255) {
    co_return tl::unexpected(make_error_code(errc::server_protocol_error));
  }

  std::vector<std::byte> response;
  response.reserve(6 + padding.size());
  append_u32_le(response, k_magic_sync);
  response.push_back(std::byte{k_method_obfuscation});
  response.push_back(std::byte(padding.size()));
  response.insert(response.end(), padding.begin(), padding.end());
  send_rc4_->process(response);

  auto written = co_await write_all(response);
  if (!written) {
    co_return tl::unexpected(written.error());
  }

  encrypted_ = true;
  co_return tl::expected<void, std::error_code>{};
}

asio::awaitable<tl::expected<void, std::error_code>>
EncryptedStreamSocket::send(const Packet& packet) {
  auto frame = encode_frame(packet);
  if (encrypted_ && send_rc4_) {
    send_rc4_->process(frame);
  }
  co_return co_await write_all(frame);
}

// 可续读的收帧, 混淆流版本。超时只意味着"这一轮没读完", 已经到手的字节和它们对应的 keystream
// 位置都原样留着, 下一次 recv 从断点接着读。
//
// 【为什么必须做到帧一级, 而不只是"别丢字节"】断点若只存在于一次读的内部, body 读到一半超时
// 之后, 下一次 recv 会重新去读 5 字节帧头 —— 可流位置正卡在 body 中间, 于是既拼错帧边界又白白
// 推进 keystream。所以 header/body/已读计数整体挂在连接上, 由 have_header 决定这次该续哪一段。
//
// 【比明文侧更毒】明文流错位至少还可能被 parse_header 的协议字节校验拦下一次; 混淆流一旦
// keystream 与流位置错开, 之后每个字节都是随机数, 表现只是"包一直解不对", 看不出根因在加密。
// 带短超时反复 recv 是本仓库最常见的读法(各 pump_until: 等某个 opcode, 顺手处理其余帧),
// 只要对端一帧被 TCP 分段而边界落在窗口里就必然踩中。
//
// 【前提】单读者。同一 socket 上并发 recv 本来就是 UB, 断点状态只是把这条既有约束的后果从
// "两个协程抢字节"变成"两个协程抢同一个断点"。
asio::awaitable<tl::expected<Packet, std::error_code>>
EncryptedStreamSocket::recv(std::chrono::milliseconds timeout) {
  auto& pf = partial_;
  // 握手成功之前(以及协商失败后被当明文用的连接)流上是明文, 传 nullptr 让 fill 原样搬字节。
  crypto::RC4* const rc4 = (encrypted_ && receive_rc4_) ? &*receive_rc4_ : nullptr;

  if (!pf.have_header) {
    auto header_read = co_await fill(pf.hdr, pf.hdr_filled, timeout, rc4);
    if (!header_read) {
      co_return tl::unexpected(header_read.error());
    }
    auto parsed_header = parse_header(pf.hdr);
    // 帧头非法 = 这条流已经废了(协议字节不对/size 越界, 混淆流上通常意味着 keystream 已失配),
    // 续读毫无意义, 清干净让调用方断连。
    if (!parsed_header) {
      pf.reset();
      co_return tl::unexpected(parsed_header.error());
    }
    pf.header = *parsed_header;
    pf.have_header = true;
    pf.body.assign(parsed_header->size, std::byte{0});
    pf.body_filled = 0;
  }

  auto body_read = co_await fill(pf.body, pf.body_filled, timeout, rc4);
  if (!body_read) {
    co_return tl::unexpected(body_read.error());
  }

  auto packet = assemble(pf.header.protocol, pf.body);
  // 一整帧的字节已经消费完, 无论 assemble 成功还是解压失败, 流的边界都对齐在下一帧头上。
  pf.reset();
  co_return packet;
}

} // namespace ed2k::net
