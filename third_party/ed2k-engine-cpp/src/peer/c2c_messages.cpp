#include "ed2k/peer/c2c_messages.hpp"
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/codec/tag.hpp"
#include "ed2k/net/packet.hpp"   // net::MAX_PACKET_SIZE
#include "net/inflate.hpp"       // P2 net::zlib_inflate / zlib_deflate_level1（私有头，经 src PRIVATE include）
namespace ed2k::peer {
namespace tag = ed2k::server::tag;   // CT_NAME/CT_VERSION 复用 server 的 tag-ID
using codec::ByteWriter;
using codec::ByteReader;
using codec::Tag;
namespace {
Tag string_tag(std::uint8_t id, std::string_view v){ Tag t; t.name_id=id; t.value=std::string(v); return t; }
Tag u32_tag(std::uint8_t id, std::uint32_t v){ Tag t; t.name_id=id; t.value=std::uint64_t(v); return t; }
constexpr std::uint8_t CT_EMULECOMPAT_OPTIONS = 0xEF;
constexpr std::uint8_t CT_EMULE_UDPPORTS = 0xF9;   // (kad_udp_port << 16) | client_udp_port
constexpr std::uint8_t CT_EMULE_MISCOPTIONS1 = 0xFA;
constexpr std::uint8_t CT_EMULE_VERSION = 0xFB;
constexpr std::uint8_t CT_EMULE_MISCOPTIONS2 = 0xFE;
constexpr std::uint8_t ET_COMPRESSION = 0x20;
constexpr std::uint8_t ET_UDPPORT = 0x21;
constexpr std::uint8_t ET_UDPVER = 0x22;
constexpr std::uint8_t ET_SOURCEEXCHANGE = 0x23;
constexpr std::uint8_t ET_COMMENTS = 0x24;
constexpr std::uint8_t ET_EXTENDEDREQUEST = 0x25;
constexpr std::uint8_t ET_COMPATIBLECLIENT = 0x26;
constexpr std::uint8_t ET_FEATURES = 0x27;
constexpr std::uint8_t ET_MOD_VERSION = 0x55;
constexpr std::uint8_t ET_OS_INFO = 0x94;
constexpr std::uint32_t SO_AMULE = 3;
constexpr std::uint32_t SOURCEEXCHANGE2_VERSION = 4;

constexpr std::uint32_t emule_version_2_3_3() {
  return (SO_AMULE << 24) | (2u << 17) | (3u << 10) | (3u << 7);
}

std::uint32_t misc_options1(const HelloInfo& h) {
  const std::uint32_t aich = 1;
  const std::uint32_t unicode = 1;
  // F4: UDP 版本必须与我方实际实现一致 —— 对端用**我们通告的**这个版本来决定既如何解析我们发出的
  // REASKFILEPING, 也如何格式化回给我们的 REASKACK(aMule src/ClientUDPSocket.cpp OP_REASKFILEPING
  // 分支全都取 sender->GetUDPVersion())。我们现在按 v4 收发 REASKACK(前置 part 状态, 见
  // encode_reask_ack_v4/decode_reask_ack), 故这里与 OP_EMULEINFO 的 ET_UDPVER 一起通告 4;
  // 修复前 HELLO 通告 0 而 EMULEINFO 通告 2, 两处自相矛盾, 且都与实现对不上。
  const std::uint32_t udp = 4;
  const std::uint32_t compression = h.supports_compression ? 1u : 0u;
  const std::uint32_t secure_ident = 0;
  // SX1(OP_REQUESTSOURCES 0x81 / OP_ANSWERSOURCES 0x82)在本引擎里完全不存在 —— c2c_opcodes.hpp
  // 没有这两个 opcode, 上传侧只答 SX2(0x83), 下载侧也只发 SX2。通告 3 是在招来我们答不了的 0x81。
  // 补源不受影响: 对端选版本时先看下面 misc_options2 第 10 位的 SX2(aMule
  // CPartFile::CreateSrcInfoPacket 中 SupportsSourceExchange2() 为真即走 SX2, 只有为假才回落
  // SX1), 代价仅是只支持 SX1 的老客户端不再向我们要源。与 MuleInfo::source_exchange_version
  // (c2c_messages.hpp)是同一件事的两个通告口, 必须同为 0。
  const std::uint32_t source_exchange = 0;
  // **必须保持 0**: extended requests 的含义是"我发出的 OP_SETREQFILEID / multipacket
  // OP_REQUESTFILENAME 会在文件 hash 之后附带我方的 part 状态"。aMule 的接收端
  // CUpDownClient::ProcessExtendedInfo(src/UploadClient.cpp)在通告版本 !=0 时, 对"只有 16 字节
  // 的裸 hash"直接 `throw CInvalidPacket` —— 而我们的 encode_set_req_file 正是裸 16 字节
  // (ClientTCPSocket.cpp OP_SETREQFILEID 分支会调 ProcessExtendedInfo)。所以在扩展 SETREQFILEID
  // 的载荷之前, 通告任何 >0 的值都会让每一次文件请求当场把连接打掉。UDP reask 不受影响: v4 分支
  // 里 ProcessExtendedInfo 在 GetExtendedRequestsVersion()==0 时原样早退, 不读也不抛, 之后照常
  // 回 v4 REASKACK, 且 SetLastUpRequest() 在此之前就已执行(排队位置照常刷新)。
  const std::uint32_t extended_requests = 0;
  const std::uint32_t comments = 1;
  const std::uint32_t multipacket = 1;
  return (aich << 29) |
         (unicode << 28) |
         (udp << 24) |
         (compression << 20) |
         (secure_ident << 16) |
         (source_exchange << 12) |
         (extended_requests << 8) |
         (comments << 4) |
         (multipacket << 1);
}

std::uint32_t misc_options2(const HelloInfo& h) {
  const std::uint32_t source_exchange2 = 1;
  const std::uint32_t ext_multipacket = 1;
  const std::uint32_t large_files = 1;
  const std::uint32_t crypt_support = h.supports_obfuscation ? 1u : 0u;
  const std::uint32_t crypt_request = h.requests_obfuscation ? 1u : 0u;
  const std::uint32_t crypt_require = h.requires_obfuscation ? 1u : 0u;
  return (source_exchange2 << 10) |
         (crypt_require << 9) |
         (crypt_request << 8) |
         (crypt_support << 7) |
         (ext_multipacket << 5) |
         (large_files << 4);
}
}
ClientSoftware MuleInfo::client_software() const {
  switch(compatible_client){
    case static_cast<std::uint32_t>(ClientSoftware::EMule): return ClientSoftware::EMule;
    case static_cast<std::uint32_t>(ClientSoftware::AMule): return ClientSoftware::AMule;
    case static_cast<std::uint32_t>(ClientSoftware::Lphant): return ClientSoftware::Lphant;
    default: return ClientSoftware::Unknown;
  }
}

std::vector<std::byte> encode_hello(const HelloInfo& h){
  ByteWriter w;
  w.hash16(h.user_hash);
  w.u32(h.client_id);
  w.u16(h.port);
  std::vector<Tag> tags;
  tags.push_back(string_tag(tag::CT_NAME, h.nickname));
  tags.push_back(u32_tag(tag::CT_VERSION, h.version));
  // F4: CT_EMULE_UDPPORTS —— aMule 在 HELLO/HELLOANSWER 里无条件写这个 tag
  // (src/BaseClient.cpp SendHelloTypePacket), 值 = (kad_udp_port << 16) | client_udp_port。
  // 对端据此知道往哪个 UDP 端口发/收 reask; 修复前我们完全不发它, 只在 OP_EMULEINFO 的 ET_UDPPORT
  // 里给, 对只解析 HELLO 的对端等于没通告。本引擎不跑独立 Kad UDP 端口, 高 16 位写 0。
  tags.push_back(u32_tag(CT_EMULE_UDPPORTS, static_cast<std::uint32_t>(h.udp_port)));
  tags.push_back(u32_tag(CT_EMULE_VERSION, emule_version_2_3_3()));
  tags.push_back(u32_tag(CT_EMULE_MISCOPTIONS1, misc_options1(h)));
  tags.push_back(u32_tag(CT_EMULE_MISCOPTIONS2, misc_options2(h)));
  tags.push_back(u32_tag(CT_EMULECOMPAT_OPTIONS, 0));
  w.u32(static_cast<std::uint32_t>(tags.size()));
  codec::write_taglist(w, tags);
  // 尾部 server_ip(4 BE)+server_port(2 LE) — aMule SendHelloTypePacket 末尾无条件写入(0/0 若未连服务器)。
  w.u32_be(h.server_ip ? h.server_ip->host() : 0);
  w.u16(h.server_port ? *h.server_port : 0);
  return w.take();
}
std::vector<std::byte> encode_hello_packet(const HelloInfo& h){
  // OP_HELLO payload = [0x10 hashsize] + body(aMule SendHelloPacket: data.WriteUInt8(16) 后 SendHelloTypePacket)。
  auto body = encode_hello(h);
  body.insert(body.begin(), std::byte{0x10});
  return body;
}
std::vector<std::byte> encode_mule_info(const MuleInfo& info){
  ByteWriter w;
  w.u8(info.version);
  w.u8(info.protocol_version);
  std::vector<Tag> tags;
  tags.push_back(u32_tag(ET_COMPRESSION, info.compression ? 1u : 0u));
  tags.push_back(u32_tag(ET_UDPVER, info.udp_version));
  tags.push_back(u32_tag(ET_UDPPORT, info.udp_port));
  tags.push_back(u32_tag(ET_SOURCEEXCHANGE, info.source_exchange_version));
  tags.push_back(u32_tag(ET_COMMENTS, info.comments ? 1u : 0u));
  tags.push_back(u32_tag(ET_EXTENDEDREQUEST, info.extended_requests_version));
  tags.push_back(u32_tag(ET_FEATURES, info.features));
  tags.push_back(u32_tag(ET_COMPATIBLECLIENT, info.compatible_client));
  tags.push_back(string_tag(ET_MOD_VERSION, info.mod_version));
  w.u32(static_cast<std::uint32_t>(tags.size()));
  codec::write_taglist(w, tags);
  return w.take();
}
std::vector<std::byte> encode_set_req_file(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
std::vector<std::byte> encode_hashset_request(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
std::vector<std::byte> encode_request_filename(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
tl::expected<FileHash,std::error_code> decode_file_hash_request(std::span<const std::byte> data){
  ByteReader r(data);
  FileHash h = r.hash16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return h;
}
// OP_REQFILENAMEANSWER 的名字长度字段是 **u16**: aMule CUpDownClient::ProcessFileInfo 用
// CFileDataIO::ReadString(), 其长度前缀就是 2 字节, 故整个载荷 = file_hash(16) + u16 长度 + 名字。
// 写成 u32 时对端读到的 L 仍是低 2 字节的真值, 但随后从多出来的两个 0x00 处开始取 L 字节 ——
// 真实客户端侧每次拿到的都是"两个 NUL + 被截断的名字"。
std::vector<std::byte> encode_req_filename_answer(const FileHash& h, std::string_view name){
  ByteWriter w;
  w.hash16(h);
  w.u16(static_cast<std::uint16_t>(name.size()));
  w.blob(std::as_bytes(std::span{name.data(), name.size()}));
  return w.take();
}
std::vector<std::byte> encode_file_status(const FileHash& h, std::span<const bool> parts){
  ByteWriter w;
  w.hash16(h);
  w.u16(static_cast<std::uint16_t>(parts.size()));
  const std::size_t bytes_needed = (parts.size() + 7) / 8;
  for(std::size_t byte_i = 0; byte_i < bytes_needed; ++byte_i){
    std::uint8_t v = 0;
    for(std::size_t bit = 0; bit < 8; ++bit){
      const std::size_t idx = byte_i * 8 + bit;
      if(idx < parts.size() && parts[idx]) v |= static_cast<std::uint8_t>(1u << bit);
    }
    w.u8(v);
  }
  return w.take();
}
std::vector<std::byte> encode_hashset_answer(const FileHash& h, std::span<const PartHash> part_hashes){
  ByteWriter w;
  w.hash16(h);
  w.u16(static_cast<std::uint16_t>(part_hashes.size()));
  for(const auto& ph : part_hashes) w.hash16(ph);
  return w.take();
}
std::vector<std::byte> encode_start_upload(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
// F3 (P0): TCP OP_QUEUERANKING(0x60) 的载荷是 **12 字节**, 不是裸的 2 字节排名。
// aMule 发送端 CUpDownClient::SendRankingInfo (src/UploadClient.cpp):
//     data.WriteUInt16(nRank); data.WriteUInt32(0); data.WriteUInt32(0); data.WriteUInt16(0);
//     new CPacket(data, OP_EMULEPROT, OP_QUEUERANKING);
// aMule 接收端 CClientTCPSocket::ProcessExtPacket (src/ClientTCPSocket.cpp) 强校验:
//     if (size != 12) throw wxString("Invalid size (OP_QUEUERANKING)");
// 且该 case 只存在于 **OP_EMULEPROT(0xC5)** 的分派表里 —— 在 eDonkey(0xE3) 命名空间下 0x60 是
// OP_ASKSHAREDFILESDIRANS(对方会拿它去 ReadString(), 2 字节缓冲直接 CEOFException -> Disconnect())。
// 三个补零字段 eMule 自己也没给出含义(源码里就是 "what are these zero bytes for"), 但长度是被
// 强校验的, 必须逐字节照发。
std::vector<std::byte> encode_queue_ranking(std::uint16_t rank){
  ByteWriter w;
  w.u16(rank);
  w.u32(0); w.u32(0); w.u16(0);
  return w.take();
}
std::vector<std::byte> encode_reask_file_ping(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
// UDP OP_REASKACK 与 TCP OP_QUEUERANKING 是两套格式, 不能复用同一个编码器(F3 修正前它们共用一个):
// aMule CClientUDPSocket 对 REASKACK 只写 `data_out.WriteUInt16(GetUploadQueueWaitingPosition())`
// (UDP 版本 >3 时还在前面加一段 part 状态, 见 encode_reask_ack_v4), 没有 QUEUERANKING 那三个补零
// 字段, 也没有长度强校验。
std::vector<std::byte> encode_reask_ack(std::uint16_t rank){
  ByteWriter w;
  w.u16(rank);
  return w.take();
}
namespace {
// aMule CPartFile::WritePartStatus (src/PartFile.cpp): u16 部件数 + ceil(n/8) 位图字节(bit i = 第
// i 个 part 已完整)。完整共享文件走的是另一支 `data_out.WriteUInt16(0)` —— 传空 parts 即等价。
void write_part_status(ByteWriter& w, const std::vector<bool>& parts){
  w.u16(static_cast<std::uint16_t>(parts.size()));
  const std::size_t bytes_needed = (parts.size() + 7) / 8;
  for(std::size_t byte_i = 0; byte_i < bytes_needed; ++byte_i){
    std::uint8_t v = 0;
    for(std::size_t bit = 0; bit < 8; ++bit){
      const std::size_t idx = byte_i * 8 + bit;
      if(idx < parts.size() && parts[idx]) v |= static_cast<std::uint8_t>(1u << bit);
    }
    w.u8(v);
  }
}
}
// F4 (P0): UDP OP_REASKACK 的 v4 载荷 = part 状态 + u16 排名。对端用**我们(应答方)通告的**
// UDP 版本来解析这个应答(aMule CClientUDPSocket OP_REASKACK 分支: `if (sender->GetUDPVersion() > 3)
// ProcessFileStatus(...)` 之后才 ReadUInt16 取排名), 而我们在 HELLO/EMULEINFO 里通告 4 —— 修复前
// 却只回 2 字节裸排名, 对端于是把排名当成 part 计数去比对、然后从越界处读排名, 拿到的是垃圾。
// 发送端对照 aMule ClientUDPSocket.cpp:214-222:
//     if (reqfile->IsPartFile()) WritePartStatus(&data_out); else data_out.WriteUInt16(0);
//     data_out.WriteUInt16(GetUploadQueueWaitingPosition());
// 我们共享的都是完整文件, 故 parts 传空(= WriteUInt16(0))。
std::vector<std::byte> encode_reask_ack_v4(const std::vector<bool>& parts, std::uint16_t rank){
  ByteWriter w;
  write_part_status(w, parts);
  w.u16(rank);
  return w.take();
}
// 解析 REASKACK, 对 v4(前置 part 状态)与 v<=3(裸 u16 排名)自适应。修复前直接复用
// decode_queue_ranking, 于是把 v4 应答里的 part 计数当成了排名。
tl::expected<std::uint16_t,std::error_code> decode_reask_ack(std::span<const std::byte> data){
  if(data.size() == 2){                       // v<=3: 裸排名
    ByteReader r(data);
    const auto rank = r.u16();
    if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
    return rank;
  }
  ByteReader r(data);
  const auto part_count = r.u16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  const std::size_t bitmap = (static_cast<std::size_t>(part_count) + 7) / 8;
  if(data.size() == 2 + bitmap + 2){          // v4: u16 计数 + 位图 + u16 排名
    (void)r.blob(bitmap);
    const auto rank = r.u16();
    if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
    return rank;
  }
  // 既不是 v4 布局也不是 2 字节: 尽力而为按首个 u16 当排名(与 decode_queue_ranking 同样宽松)。
  return part_count;
}
std::vector<std::byte> encode_request_parts(const FileHash& h, std::array<std::uint32_t,3> starts, std::array<std::uint32_t,3> ends){
  ByteWriter w; w.hash16(h);
  for(auto s : starts) w.u32(s);
  for(auto e : ends) w.u32(e);
  return w.take();
}
tl::expected<RequestParts,std::error_code> decode_request_parts(std::span<const std::byte> data){
  ByteReader r(data);
  RequestParts req;
  req.hash = r.hash16();
  for(auto& s : req.starts) s = r.u32();
  for(auto& e : req.ends) e = r.u32();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return req;
}
std::vector<std::byte> encode_sending_part(const FileHash& h, std::uint64_t start, std::span<const std::byte> data){
  ByteWriter w;
  w.hash16(h);
  w.u32(static_cast<std::uint32_t>(start));
  w.u32(static_cast<std::uint32_t>(start + data.size()));
  w.blob(data);
  return w.take();
}
std::vector<std::byte> encode_compressed_part(const FileHash& h, std::uint64_t start, std::span<const std::byte> data){
  auto compressed = ed2k::net::zlib_deflate_level1(data);
  ByteWriter w;
  w.hash16(h);
  w.u32(static_cast<std::uint32_t>(start));
  w.u32(static_cast<std::uint32_t>(compressed.size()));
  w.blob(compressed);
  return w.take();
}
std::vector<std::byte> encode_end_of_download(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }
std::vector<std::byte> encode_cancel_transfer(){ return {}; }

tl::expected<HelloInfo,std::error_code> decode_hello(std::span<const std::byte> data){
  // OP_HELLO payload 首字节 = 0x10 hashsize(aMule ProcessHelloPacket: ReadUInt8(); if(16!=hashsize) throw)。
  if(data.empty() || std::to_integer<std::uint8_t>(data.front()) != 0x10)
    return tl::unexpected(make_error_code(errc::unsupported_version));
  return decode_hello_answer(data.subspan(1));
}
tl::expected<HelloInfo,std::error_code> decode_hello_answer(std::span<const std::byte> data){
  ByteReader r(data);
  HelloInfo h;
  h.supports_compression = false;
  h.user_hash = r.hash16();
  h.client_id = r.u32();
  h.port = r.u16();
  std::uint32_t tc = r.u32();
  auto tags = codec::read_taglist(r, tc);
  if(!tags) return tl::unexpected(tags.error());
  for(auto& t : *tags){
    if(t.name_id == tag::CT_NAME && std::holds_alternative<std::string>(t.value)) h.nickname = std::get<std::string>(t.value);
    else if(t.name_id == tag::CT_VERSION && std::holds_alternative<std::uint64_t>(t.value)) h.version = static_cast<std::uint32_t>(std::get<std::uint64_t>(t.value));
    // F4: (kad_udp_port << 16) | client_udp_port, 低 16 位才是对端的 C2C UDP(reask)端口。
    else if(t.name_id == CT_EMULE_UDPPORTS && std::holds_alternative<std::uint64_t>(t.value))
      h.udp_port = static_cast<std::uint16_t>(std::get<std::uint64_t>(t.value) & 0xFFFFu);
    else if(t.name_id == CT_EMULE_MISCOPTIONS1 && std::holds_alternative<std::uint64_t>(t.value)){
      const auto options = std::get<std::uint64_t>(t.value);
      h.supports_aich = ((options >> 29) & 0x07u) != 0;
      h.supports_compression = ((options >> 20) & 0x0fu) != 0;
      h.source_exchange_version = static_cast<std::uint32_t>((options >> 12) & 0x0fu);
      h.supports_comments = ((options >> 4) & 0x0fu) != 0;
      h.supports_multipacket = ((options >> 1) & 0x01u) != 0;
    }
    else if(t.name_id == CT_EMULE_MISCOPTIONS2 && std::holds_alternative<std::uint64_t>(t.value)){
      const auto options = std::get<std::uint64_t>(t.value);
      h.supports_obfuscation = ((options >> 7) & 0x01u) != 0;
      h.requests_obfuscation = ((options >> 8) & 0x01u) != 0;
      h.requires_obfuscation = ((options >> 9) & 0x01u) != 0;
      h.supports_source_exchange2 = ((options >> 10) & 0x01u) != 0;
      h.supports_ext_multipacket = ((options >> 5) & 0x01u) != 0;
      h.supports_large_files = ((options >> 4) & 0x01u) != 0;
    }
  }
  if(r.remaining() >= 6){ h.server_ip = IPv4::from_host(r.u32_be()); h.server_port = r.u16(); }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return h;
}
tl::expected<MuleInfo,std::error_code> decode_mule_info(std::span<const std::byte> data){
  ByteReader r(data);
  MuleInfo info;
  info.compression = false;
  info.udp_version = 0;
  info.udp_port = 0;
  info.source_exchange_version = 0;
  info.comments = false;
  info.extended_requests_version = 0;
  info.features = 0;
  info.compatible_client = static_cast<std::uint32_t>(ClientSoftware::Unknown);
  info.mod_version.clear();
  info.os_info.clear();
  info.version = r.u8();
  info.protocol_version = r.u8();
  const auto tag_count = r.u32();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  if(info.protocol_version != 0x01 && info.protocol_version != 0xFF)
    return tl::unexpected(make_error_code(errc::unsupported_version));
  auto tags = codec::read_taglist(r, tag_count);
  if(!tags) return tl::unexpected(tags.error());
  for(const auto& t : *tags){
    if(t.name_id == ET_MOD_VERSION && std::holds_alternative<std::string>(t.value)) {
      info.mod_version = std::get<std::string>(t.value);
    } else if(t.name_id == ET_OS_INFO && std::holds_alternative<std::string>(t.value)) {
      info.os_info = std::get<std::string>(t.value);
    } else if(std::holds_alternative<std::uint64_t>(t.value)) {
      const auto value = std::get<std::uint64_t>(t.value);
      switch(t.name_id){
        case ET_COMPRESSION: info.compression = value != 0; break;
        case ET_UDPVER: info.udp_version = static_cast<std::uint32_t>(value); break;
        case ET_UDPPORT: info.udp_port = static_cast<std::uint16_t>(value); break;
        case ET_SOURCEEXCHANGE: info.source_exchange_version = static_cast<std::uint32_t>(value); break;
        case ET_COMMENTS: info.comments = value != 0; break;
        case ET_EXTENDEDREQUEST: info.extended_requests_version = static_cast<std::uint32_t>(value); break;
        case ET_FEATURES: info.features = static_cast<std::uint32_t>(value); break;
        case ET_COMPATIBLECLIENT: info.compatible_client = static_cast<std::uint32_t>(value); break;
        default: break;
      }
    }
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return info;
}
tl::expected<FileStatus,std::error_code> decode_file_status(std::span<const std::byte> data){
  ByteReader r(data);
  FileStatus fs; fs.hash = r.hash16();
  std::uint16_t count = r.u16();
  std::size_t bytes_needed = (static_cast<std::size_t>(count) + 7) / 8;
  auto bitspan = r.blob(bytes_needed);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  fs.parts.resize(count, false);
  for(std::uint16_t i=0;i<count && i/8 < bitspan.size();++i){
    std::uint8_t b = std::to_integer<std::uint8_t>(bitspan[i/8]);
    fs.parts[i] = ((b >> (i%8)) & 1u) != 0;
  }
  return fs;
}
// aMule SendHashsetPacket (UploadClient.cpp) 线序: [file_hash:16][part_count:2 LE][part_hash:16]×count。
// 对照 aMule ProcessHashsetAnswer: 先读 file_hash 校验 == 请求 hash (不符即丢弃), 再读 count + 各 part hash。
tl::expected<std::vector<PartHash>,std::error_code> decode_hashset_answer(const FileHash& expected, std::span<const std::byte> data){
  ByteReader r(data);
  FileHash got = r.hash16();              // 前导 16 字节文件 hash
  std::uint16_t count = r.u16();
  std::vector<PartHash> out; out.reserve(count);
  for(std::uint16_t i=0;i<count && r.ok();++i) out.push_back(r.hash16());
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  if(!(got == expected)) return tl::unexpected(make_error_code(errc::hash_mismatch));
  return out;
}
// 线格式的长度字段是 u16(见 encode_req_filename_answer)。这里先试 u32 只是为了继续吃下本引擎
// v2.10.0 及更早版本自己发出的 u32 形式, 不是对线协议的理解 —— 对合法的 u16 载荷这条分支永远不
// 会误触发: u32 分支要求 len32 = len16 | (name[0]<<16) | (name[1]<<24) <= rest.size()-4 = len16-2,
// 对任意 name[0..1] 都无解。
tl::expected<FileNameAnswer,std::error_code> decode_req_filename_answer(std::span<const std::byte> data){
  if(data.size() < 18) return tl::unexpected(make_error_code(errc::buffer_underflow));
  ByteReader r(data);
  FileNameAnswer a;
  a.hash = r.hash16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));

  auto rest = data.subspan(16);
  auto byte_at = [](std::span<const std::byte> s, std::size_t i) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(s[i]));
  };

  if(rest.size() >= 4) {
    const auto len32 = byte_at(rest, 0) |
                       (byte_at(rest, 1) << 8) |
                       (byte_at(rest, 2) << 16) |
                       (byte_at(rest, 3) << 24);
    if(static_cast<std::uint64_t>(len32) <= rest.size() - 4u) {
      const auto len = static_cast<std::size_t>(len32);
      auto b = rest.subspan(4, len);
      a.name.assign(reinterpret_cast<const char*>(b.data()), len);
      return a;
    }
  }

  const auto len = static_cast<std::uint16_t>(byte_at(rest, 0) | (byte_at(rest, 1) << 8));
  if(static_cast<std::size_t>(len) > rest.size() - 2u) return tl::unexpected(make_error_code(errc::buffer_underflow));
  auto b = rest.subspan(2, len);
  a.name.assign(reinterpret_cast<const char*>(b.data()), len);
  return a;
}
// 解码保持宽松(只读前 2 字节, 多余字节忽略): 既能吃 aMule 的 12 字节 TCP OP_QUEUERANKING, 也能吃
// UDP OP_REASKACK 的 2 字节形式, 以及旧版本本引擎发出的 2 字节 QUEUERANKING。发送侧必须严格
// (见 encode_queue_ranking), 接收侧宽松 —— 长度强校验只会让互通变差而没有任何安全收益。
tl::expected<std::uint16_t,std::error_code> decode_queue_ranking(std::span<const std::byte> data){
  ByteReader r(data);
  std::uint16_t rank = r.u16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return rank;
}
tl::expected<FileHash,std::error_code> decode_reask_file_ping(std::span<const std::byte> data){
  // REASKFILEPING(UDP 0x90) payload 与 decode_file_hash_request 解出的裸 16 字节 hash 位级相同,直接复用。
  return decode_file_hash_request(data);
}
tl::expected<Block,std::error_code> decode_sending_part(std::span<const std::byte> data){
  ByteReader r(data);
  Block b; b.hash = r.hash16(); b.start = r.u32(); b.end = r.u32();
  std::size_t dlen = data.size() - r.pos();
  auto blob = r.blob(dlen);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  b.data.assign(blob.begin(), blob.end());
  return b;
}
tl::expected<CompressedPartSegment,std::error_code> decode_compressed_part_segment(std::span<const std::byte> data){
  ByteReader r(data);
  CompressedPartSegment b;
  b.hash = r.hash16();
  b.start = r.u32();
  b.compressed_size = r.u32();
  std::size_t clen = data.size() - r.pos();
  auto comp = r.blob(clen);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  b.data.assign(comp.begin(), comp.end());
  return b;
}
tl::expected<Block,std::error_code> inflate_compressed_part_segment(const CompressedPartSegment& seg){
  if(seg.data.size() != seg.compressed_size) return tl::unexpected(make_error_code(errc::decompress_failed));
  auto comp = std::span<const std::byte>(seg.data.data(), seg.data.size());
  auto dec = ed2k::net::zlib_inflate(comp, ed2k::net::MAX_PACKET_SIZE);
  if(!dec) return tl::unexpected(dec.error());
  Block b;
  b.hash = seg.hash;
  b.start = seg.start;
  b.end = seg.start + dec->size();
  b.data = std::move(*dec);
  return b;
}
tl::expected<Block,std::error_code> decode_compressed_part(std::span<const std::byte> data){
  auto seg = decode_compressed_part_segment(data);
  if(!seg) return tl::unexpected(seg.error());
  return inflate_compressed_part_segment(*seg);
}
tl::expected<FileHash,std::error_code> decode_file_req_ans_no_fil(std::span<const std::byte> data){
  ByteReader r(data);
  FileHash h = r.hash16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return h;
}

std::vector<std::byte> encode_shared_files_answer(std::span<const SharedFileEntry> files){
  ByteWriter w;
  w.u32(static_cast<std::uint32_t>(files.size()));
  for(const auto& f : files) {
    w.hash16(f.hash);
    w.u32(f.client_id);
    w.u16(f.port);
    w.u32(0); // empty tag set
  }
  return w.take();
}

tl::expected<std::vector<SharedFileEntry>, std::error_code>
decode_shared_files_answer(std::span<const std::byte> data){
  ByteReader r(data);
  const auto count = r.u32();
  if(count > 1000000) return tl::unexpected(make_error_code(errc::count_too_large));
  std::vector<SharedFileEntry> out;
  out.reserve(count);
  for(std::uint32_t i = 0; i < count; ++i) {
    SharedFileEntry e;
    e.hash = r.hash16();
    e.client_id = r.u32();
    e.port = r.u16();
    const auto tags = r.u32();
    if(tags != 0) return tl::unexpected(make_error_code(errc::unsupported_version));
    if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
    out.push_back(e);
  }
  return out;
}

std::vector<std::byte> encode_request_sources2(const FileHash& h){ ByteWriter w; w.hash16(h); return w.take(); }

std::vector<std::byte> encode_multipacket_request_sources2(const FileHash& h, std::uint8_t version, std::uint16_t options){
  ByteWriter w;
  w.hash16(h);
  w.u8(op::REQUESTSOURCES2);
  w.u8(version);
  w.u16(options);
  return w.take();
}

tl::expected<SourceExchangeRequest, std::error_code> decode_request_sources2(std::span<const std::byte> data){
  SourceExchangeRequest out;
  // 裸 16 字节 hash 的旧式请求: 载荷里没有版本字段, version 留 0 交给应答方按自身上限决定。
  if(data.size() == 16) {
    auto h = decode_file_hash_request(data);
    if(!h) return tl::unexpected(h.error());
    out.hash = *h;
    return out;
  }
  if(data.size() != 19) return tl::unexpected(make_error_code(errc::buffer_underflow));
  ByteReader r(data);
  // 版本/选项此前被 (void) 丢弃, 应答侧因此无从得知对端的 SX2 上限, 只能走 encode_answer_sources2
  // 的默认形参 4 —— 对上限为 2/3 的对端等于把整个源表发进黑洞(见 SourceExchangeRequest 注释)。
  out.version = r.u8();
  out.options = r.u16();
  out.hash = r.hash16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}

// SourceExchange 应答的每源条目字节数(对照 aMule PartFile.cpp:2958-2991 AddClientSources 的
// 逐版本 size 校验): v1 = ID+port+serverIP+serverPort; v2/v3 追加 user_hash; v4 再追加
// crypt_options。v2 与 v3 的条目布局完全相同, 唯一区别是 ID 字段的字节序(见 sx2_wire_id)。
constexpr std::size_t sx_entry_size(std::uint8_t version){
  if(version <= 1) return 4 + 2 + 4 + 2;
  if(version <= 3) return 4 + 2 + 4 + 2 + 16;
  return 4 + 2 + 4 + 2 + 16 + 1;
}
// SourceExchange 条目里 ID 字段的字节序在 v3 变了(对照 aMule PartFile.cpp:3011-3015 解码侧
// `if (uPacketSXVersion >= 3) dwIDED2K = SWAP(dwID); else dwIDED2K = dwID;` 与 KnownFile.cpp:1104
// 编码侧的对偶)。本引擎统一把 PeerSource::client_id 保存为 v3+ 的线上约定(与 server GETSOURCES
// 应答里的 SourceEndpoint::id 同一约定, 可直接喂 IPv4::from_wire), 故只在 v<3 时做一次字节交换,
// v3/v4(实际唯一会协商到的版本)原样透传——保证既有 v4 行为逐位不变。
constexpr std::uint32_t sx2_wire_id(std::uint32_t id, std::uint8_t version){
  if(version >= 3) return id;
  return ((id & 0x000000ffu) << 24) | ((id & 0x0000ff00u) << 8) |
         ((id & 0x00ff0000u) >> 8)  | ((id & 0xff000000u) >> 24);
}

std::vector<std::byte> encode_answer_sources2(const FileHash& h, std::span<const PeerSource> sources, std::uint8_t version){
  ByteWriter w;
  w.u8(version);
  w.hash16(h);
  w.u16(static_cast<std::uint16_t>(sources.size()));
  for(const auto& s : sources) {
    // 按协商到的版本裁剪条目布局: 此前无论 version 形参是多少都固定写 v4 布局, 与开头写入的
    // version 字节自相矛盾——对端按 version 校验 size 会整包丢弃(aMule PartFile.cpp:2977-2984
    // 的 bError 分支)。upload_session 的 multipacket 应答路径会把版本 clamp 到对端请求值,
    // 因此这条路径在对端请求 v<4 时此前是发出去就被丢的。
    w.u32(sx2_wire_id(s.client_id, version));
    w.u16(s.port);
    w.u32(s.server_ip);
    w.u16(s.server_port);
    if(version >= 2) w.hash16(s.user_hash);
    if(version >= 4) w.u8(s.crypt_options);
  }
  return w.take();
}

tl::expected<SourceExchangeAnswer, std::error_code> decode_answer_sources2(std::span<const std::byte> data){
  ByteReader r(data);
  SourceExchangeAnswer out;
  out.version = r.u8();
  out.hash = r.hash16();
  const auto count = r.u16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  // 版本合法性(对照 aMule PartFile.cpp:2959-2962): SX2 只接受 1..4, 0 或 >4 一律整包拒绝。
  // 我方在 encode_multipacket_request_sources2 里请求 SOURCEEXCHANGE2_VERSION=4, 对端按
  // min(requested, 自身上限) 应答, 因此实际收到的几乎总是 4; 但 clamp 更低的实现确实存在,
  // 必须按包内 version 字节(SX2 的版本以包内字节为准, 不是 HELLO 通告值——见 aMule
  // ClientTCPSocket.cpp:1487-1494)选择条目布局, 否则会按 v4 的 29 字节去切 v3 的 28 字节条目,
  // 整个源列表错位成垃圾 IP。这正是 UDP reask "通告一个版本、按另一个版本解析"那类事故。
  if(out.version == 0 || out.version > 4) return tl::unexpected(make_error_code(errc::unsupported_version));
  // 长度必须与 count*条目大小 精确相符(对照 aMule 的 bError 校验): 不足会读出垃圾, 有余则说明
  // 我们对版本布局的理解与对端不一致, 两种情况都不该把结果当成可信源列表。
  if(r.remaining() != static_cast<std::size_t>(count) * sx_entry_size(out.version))
    return tl::unexpected(make_error_code(errc::buffer_underflow));
  out.sources.reserve(count);
  for(std::uint16_t i = 0; i < count && r.ok(); ++i) {
    PeerSource s;
    s.client_id = sx2_wire_id(r.u32(), out.version);
    s.port = r.u16();
    s.server_ip = r.u32();
    s.server_port = r.u16();
    if(out.version >= 2) s.user_hash = r.hash16();
    if(out.version >= 4) s.crypt_options = r.u8();
    out.sources.push_back(s);
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}

std::vector<std::byte> encode_file_desc(std::uint8_t rating, std::string_view comment){
  ByteWriter w;
  w.u8(rating);
  w.u32(static_cast<std::uint32_t>(comment.size()));
  w.blob(std::as_bytes(std::span{comment.data(), comment.size()}));
  return w.take();
}

tl::expected<FileDesc, std::error_code> decode_file_desc(std::span<const std::byte> data){
  ByteReader r(data);
  FileDesc out;
  out.rating = r.u8();
  const auto len = r.u32();
  auto blob = r.blob(len);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  if(out.rating > 5) out.rating = 0;
  out.comment.assign(reinterpret_cast<const char*>(blob.data()), blob.size());
  return out;
}

std::vector<std::byte> encode_preview_request(const FileHash& h){
  ByteWriter w;
  w.hash16(h);
  return w.take();
}

std::vector<std::byte> encode_preview_answer(const FileHash& h, std::span<const std::span<const std::byte>> frames){
  ByteWriter w;
  w.hash16(h);
  w.u8(static_cast<std::uint8_t>(frames.size()));
  for(auto frame : frames) {
    w.u32(static_cast<std::uint32_t>(frame.size()));
    w.blob(frame);
  }
  return w.take();
}

tl::expected<PreviewAnswer, std::error_code> decode_preview_answer(std::span<const std::byte> data){
  ByteReader r(data);
  PreviewAnswer out;
  out.hash = r.hash16();
  const auto count = r.u8();
  out.frames.reserve(count);
  for(std::uint8_t i = 0; i < count && r.ok(); ++i) {
    const auto size = r.u32();
    auto frame = r.blob(size);
    out.frames.emplace_back(frame.begin(), frame.end());
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}

std::vector<std::byte> encode_chat_message(std::string_view text){
  ByteWriter w;
  w.string16(text);
  return w.take();
}

tl::expected<std::string, std::error_code> decode_chat_message(std::span<const std::byte> data){
  ByteReader r(data);
  auto text = r.string16();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return text;
}

std::vector<std::byte> encode_aich_file_hash_req(const FileHash& h){
  ByteWriter w;
  w.hash16(h);
  return w.take();                       // file_hash(16) — aMule CPacket(OP_AICHFILEHASHREQ,16,OP_EMULEPROT)
}
std::vector<std::byte> encode_aich_file_hash_ans(const FileHash& h, const AICHHash& master){
  ByteWriter w;
  w.hash16(h);
  w.hash20(master.bytes());
  return w.take();
}
tl::expected<AICHHash,std::error_code> decode_aich_file_hash_ans(std::span<const std::byte> data){
  ByteReader r(data);
  (void)r.hash16();                      // file_hash(16) — 调用方已知请求的文件,此处丢弃
  auto master = r.hash20();              // aich_master_hash(20)
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return AICHHash::from_bytes(master);
}
std::vector<std::byte> encode_aich_answer(const FileHash& h, const AICHHash& master, std::uint16_t part_index,
                                          std::span<const AICHProofHash> proof){
  ByteWriter w;
  w.hash16(h);
  w.u16(part_index);
  w.hash20(master.bytes());
  std::uint16_t count16 = 0, count32 = 0;
  for(const auto& p : proof) {
    if(p.identifier <= 0xFFFFu) ++count16;
    else ++count32;
  }
  w.u16(count16);
  for(const auto& p : proof){
    if(p.identifier > 0xFFFFu) continue;
    w.u16(static_cast<std::uint16_t>(p.identifier));
    w.hash20(p.hash);
  }
  w.u16(count32);
  for(const auto& p : proof){
    if(p.identifier <= 0xFFFFu) continue;
    w.u32(p.identifier);
    w.hash20(p.hash);
  }
  return w.take();
}

std::vector<std::byte> encode_aich_request(const FileHash& h, const AICHHash& master, std::uint16_t part_index){
  // aMule SendAICHRequest 顺序: file_hash(16) -> part_index(u16) -> master_hash(20) = 38B
  ByteWriter w;
  w.hash16(h);
  w.u16(part_index);
  w.hash20(master.bytes());
  return w.take();
}
tl::expected<AICHRecoveryData,std::error_code> decode_aich_answer(std::span<const std::byte> data){
  // eMule 生成不出 recovery data 时的标准应答就是**只含 file_hash 的 16 字节** OP_AICHANSWER。
  // 载荷长度恰为 HASH_LENGTH 就是这一形态: 置 failed=true 并正常返回, 调用方整段跳过该次 AICH
  // 恢复即可, 不当错误、连接照常保留。此前这里
  // 无条件要求 hash16+u16+hash20+count16 全部在场, 16 字节载荷必 underflow, 调用方归入"校验
  // 失败"→ requeue 计入 max_retries, 三次后 block_corrupt 把一个健康源整个丢弃。
  if(data.size() == 16){
    AICHRecoveryData out;
    out.failed = true;
    return out;
  }
  ByteReader r(data);
  (void)r.hash16();                      // file_hash(16)
  (void)r.u16();                         // part_index(u16) — 回显请求的 part,校验由 C2CConnection 负责
  (void)r.hash20();                      // master_hash(20) — 校验由 C2CConnection 负责
  // V2 recovery data (aMule ReadRecoveryData)
  std::uint16_t count16 = r.u16();       // 16-bit 标识符 hash 数
  AICHRecoveryData out;
  out.hashes.reserve(128);               // 单 part 全 hashset ≤ ~113 节点; 避免 untrusted count 驱动分配
  for(std::uint16_t i=0;i<count16 && r.ok();++i){
    AICHProofHash p; p.identifier = r.u16(); p.hash = r.hash20();
    out.hashes.push_back(std::move(p));
  }
  // 32-bit 标识符段(大文件路径)在 V1 形态里根本不存在——载荷读完 16 位段就到头了, 尾部没有那
  // 两个零字节。故读完 16 位段后必须先判断还有没有剩余字节, 有才去读 count32。
  // 此前无条件 r.u16() 会把合法的 V1 recovery 包整包拒收。
  std::uint16_t count32 = 0;
  if(r.remaining() >= 2) count32 = r.u16();
  for(std::uint16_t i=0;i<count32 && r.ok();++i){
    AICHProofHash p; p.identifier = r.u32(); p.hash = r.hash20();
    out.hashes.push_back(std::move(p));
  }
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return out;
}

std::vector<std::byte> encode_request_parts_i64(const FileHash& h, std::array<std::uint64_t, 3> starts, std::array<std::uint64_t, 3> ends){
  ByteWriter w;
  w.hash16(h);
  for(auto s : starts) w.u64(s);
  for(auto e : ends) w.u64(e);
  return w.take();
}
// F5: >4GiB 文件的 OP_REQUESTPARTS_I64(0xA3) 请求 —— 与 REQUESTPARTS 同结构, 6 个偏移是 u64。
tl::expected<RequestParts,std::error_code> decode_request_parts_i64(std::span<const std::byte> data){
  ByteReader r(data);
  RequestParts req;
  req.hash = r.hash16();
  for(auto& s : req.starts) s = r.u64();
  for(auto& e : req.ends) e = r.u64();
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  return req;
}
// F5: OP_SENDINGPART_I64(0xA2) —— 偏移用 u64。发送端按**每个包的实际偏移**决定用宽还是窄
// (aMule CUploadDiskIOThread::CreateStandardPackets: bLargeBlocks = startpos>0xFFFFFFFF ||
// endpos>0xFFFFFFFF), 不是按整个文件的大小一次性锁定。
std::vector<std::byte> encode_sending_part_i64(const FileHash& h, std::uint64_t start, std::span<const std::byte> data){
  ByteWriter w;
  w.hash16(h);
  w.u64(start);
  w.u64(start + data.size());
  w.blob(data);
  return w.take();
}
std::vector<std::byte> encode_compressed_part_i64(const FileHash& h, std::uint64_t start, std::span<const std::byte> data){
  auto compressed = ed2k::net::zlib_deflate_level1(data);
  ByteWriter w;
  w.hash16(h);
  w.u64(start);
  w.u32(static_cast<std::uint32_t>(compressed.size()));
  w.blob(compressed);
  return w.take();
}
tl::expected<Block,std::error_code> decode_sending_part_i64(std::span<const std::byte> data){
  ByteReader r(data);
  Block b; b.hash = r.hash16(); b.start = r.u64(); b.end = r.u64();
  std::size_t dlen = data.size() - r.pos();
  auto blob = r.blob(dlen);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  b.data.assign(blob.begin(), blob.end());
  return b;
}
tl::expected<CompressedPartSegment,std::error_code> decode_compressed_part_i64_segment(std::span<const std::byte> data){
  ByteReader r(data);
  CompressedPartSegment b;
  b.hash = r.hash16();
  b.start = r.u64();
  b.compressed_size = r.u32();
  std::size_t clen = data.size() - r.pos();
  auto comp = r.blob(clen);
  if(!r.ok()) return tl::unexpected(make_error_code(errc::buffer_underflow));
  b.data.assign(comp.begin(), comp.end());
  return b;
}
tl::expected<Block,std::error_code> decode_compressed_part_i64(std::span<const std::byte> data){
  auto seg = decode_compressed_part_i64_segment(data);
  if(!seg) return tl::unexpected(seg.error());
  return inflate_compressed_part_segment(*seg);
}
}
