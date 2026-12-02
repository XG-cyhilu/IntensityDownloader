#include "ed2k/net/framing.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/util/error.hpp"
#include "net/inflate.hpp"
namespace ed2k::net {
std::vector<std::byte> encode_frame(const Packet& p){
  codec::ByteWriter w;
  w.u8(p.protocol);
  w.u32(static_cast<std::uint32_t>(1 + p.payload.size()));   // size 含 opcode
  w.u8(p.opcode);
  w.blob(p.payload);
  return w.take();
}
tl::expected<FrameHeader,std::error_code> parse_header(std::span<const std::byte,5> hdr){
  codec::ByteReader r(hdr);
  FrameHeader h{};
  h.protocol = r.u8();
  h.size = r.u32();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  // TCP 帧的协议字节只可能是这三个之一(eD2k 0xE3 / eMule 扩展 0xC5 / zlib 压缩 0xD4)。
  // 不校验的后果不是"多解析一种包", 而是**永远认不出流已经废了**: 对端错位、RC4 解密失配, 或者
  // 干脆撞上一个非 eD2k 服务(HTTP 等)时, 我方会拿垃圾字节当 size(≤8MiB)一帧一帧吞下去直到超时,
  // 期间各 pump_until 还可能被随机字节撞出一个假 opcode 匹配, 把垃圾当应答去 decode。
  // 对照 eMule CEMSocket: 协议字节不在这三个之内立刻判为坏流并断连, 而不是试着往下解析。
  // 【为什么放在 parse_header】Connection::recv / EncryptedStreamSocket::recv 都是拿到 header 就
  // 按 h.size 去读 body, 只有在这里拦下才不会先把那 8MiB 垃圾读进来; 两个调用方现有语义都是
  // "parse_header 返回错误 = 本次 recv 失败", 上层据此断连, 无需改动。
  // 【为什么不含 Kad 的 0xE4/0xE5】那两个只走 UDP, 由 net/udp_framing.cpp 单独解析, 不经过本函数。
  if(h.protocol != proto::eDonkey && h.protocol != proto::eMule && h.protocol != proto::zlib)
    return tl::unexpected(make_error_code(errc::server_protocol_error));
  if(h.size == 0) return tl::unexpected(make_error_code(errc::buffer_underflow));
  if(h.size > MAX_PACKET_SIZE) return tl::unexpected(make_error_code(errc::packet_too_large));
  return h;
}
tl::expected<Packet,std::error_code> assemble(std::uint8_t protocol, std::span<const std::byte> body){
  if(body.empty()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  Packet p;
  p.opcode = std::to_integer<std::uint8_t>(body[0]);
  auto rest = body.subspan(1);
  if(protocol == proto::zlib){
    auto dec = zlib_inflate(rest, MAX_PACKET_SIZE);
    if(!dec) return tl::unexpected(dec.error());
    p.protocol = proto::eMule;                 // 归一化
    p.payload = std::move(*dec);
    return p;
  }
  p.protocol = protocol;
  p.payload.assign(rest.begin(), rest.end());
  return p;
}
}
