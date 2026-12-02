#include <gtest/gtest.h>
#include <array>
#include <optional>
#include "ed2k/codec/byte_io.hpp"
#include "ed2k/codec/tag.hpp"
#include "crypto/sha1.hpp"
#include "ed2k/peer/c2c_messages.hpp"
using namespace ed2k; using namespace ed2k::peer; using namespace ed2k::server;
using ed2k::codec::ByteWriter;

static std::vector<std::byte> bytes(std::initializer_list<int> xs){
  std::vector<std::byte> v;
  for(int x: xs) v.push_back(std::byte(x));
  return v;
}
static std::vector<std::byte> hex(std::string_view h){
  std::vector<std::byte> v;
  auto val=[&](char c)->int{ return c<='9'? c-'0' : (c|0x20)-'a'+10; };
  for(std::size_t i=0;i+1<h.size();i+=2)
    v.push_back(std::byte(val(h[i])*16+val(h[i+1])));
  return v;
}
static std::array<std::byte, 20> sha1_from_hex(std::string_view h){
  std::array<std::byte, 20> out{};
  auto val=[&](char c)->int{ return c<='9'? c-'0' : (c|0x20)-'a'+10; };
  for(std::size_t b=0;b<20 && 2*b+1<h.size();++b){
    out[b] = std::byte(val(h[2*b])*16 + val(h[2*b+1]));
  }
  return out;
}

TEST(C2CMessages, EncodeHello){
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.client_id=0x01020304u;
  h.port=0x1234u;
  h.nickname="u";
  h.version=0x3C;
  auto out=encode_hello(h);
  std::vector<std::byte> want;
  auto app=[&](const std::vector<std::byte>& b){ want.insert(want.end(), b.begin(), b.end()); };
  app(hex("0123456789abcdeffedcba9876543210"));
  app(bytes({0x04,0x03,0x02,0x01}));
  app(bytes({0x34,0x12}));
  app(bytes({7,0,0,0}));
  app(bytes({0x82,tag::CT_NAME, 0x01,0x00,'u'}));
  app(bytes({0x83,tag::CT_VERSION, 0x3c,0x00,0x00,0x00}));
  // F4: CT_EMULE_UDPPORTS = (kad_udp_port << 16) | client_udp_port; aMule SendHelloTypePacket
  // 无条件写入。本例 h.udp_port 为默认 0。
  app(bytes({0x83,0xF9, 0x00,0x00,0x00,0x00}));
  app(bytes({0x83,0xFB, 0x80,0x0D,0x04,0x03})); // CT_EMULE_VERSION: aMule 2.3.3 compatible id.
  // F4: UDP 版本字段(bits 24-27)由 0 改为 4, 与 OP_EMULEINFO 的 ET_UDPVER 及我方 v4 REASKACK
  // 收发实现三者一致(修复前 HELLO 说 0 / EMULEINFO 说 2 / 实现是另一回事)。
  // SX1 字段(bits 12-15)由 3 改为 0: 本引擎没有 0x81/0x82 的编解码, 通告 3 是招来答不了的请求。
  // 原期望 0x30 的第二字节因此变成 0x00。
  app(bytes({0x83,0xFA, 0x12,0x00,0x10,0x34})); // CT_EMULE_MISCOPTIONS1: UDP v4 + comments + multipacket + AICH.
  app(bytes({0x83,0xFE, 0x30,0x04,0x00,0x00})); // CT_EMULE_MISCOPTIONS2: SX2 + ext multipacket + large files.
  app(bytes({0x83,0xEF, 0x00,0x00,0x00,0x00})); // CT_EMULECOMPAT_OPTIONS.
  // 尾部 server_ip(4 BE)+server_port(2 LE),未连服务器为 0(aMule SendHelloTypePacket 末尾无条件写入)。
  app(bytes({0,0,0,0, 0,0}));
  EXPECT_EQ(out, want);
}
TEST(C2CMessages, EncodeHelloAdvertisesEmuleSourceExchange2){
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.client_id=0x01020304u;
  h.port=0x1234u;
  h.nickname="u";
  h.version=0x3C;
  auto out=encode_hello(h);

  ed2k::codec::ByteReader r(out);
  (void)r.hash16();
  (void)r.u32();
  (void)r.u16();
  const auto tag_count = r.u32();
  auto tags = ed2k::codec::read_taglist(r, tag_count);
  ASSERT_TRUE(tags.has_value());

  std::optional<std::uint64_t> misc1;
  std::optional<std::uint64_t> misc2;
  for(const auto& tag : *tags) {
    if(!std::holds_alternative<std::uint64_t>(tag.value)) continue;
    if(tag.name_id == 0xFA) misc1 = std::get<std::uint64_t>(tag.value);
    if(tag.name_id == 0xFE) misc2 = std::get<std::uint64_t>(tag.value);
  }

  ASSERT_TRUE(misc1.has_value());
  ASSERT_TRUE(misc2.has_value());
  EXPECT_EQ((*misc1 >> 24) & 0x0Fu, 4u);  // F4: UDP v4, matching ET_UDPVER and our v4 REASKACK.
  // 原期望 3 固化了错误行为: 全库没有 OP_REQUESTSOURCES(0x81)/OP_ANSWERSOURCES(0x82), 只实现了
  // SX2。SX1 必须如实通告 0; 要源仍靠下面 misc2 第 10 位的 SX2 位。
  EXPECT_EQ((*misc1 >> 12) & 0x0Fu, 0u);  // SourceExchange v1: not implemented, advertised as 0.
  // Must stay 0: OP_SETREQFILEID is a bare 16-byte hash, and aMule's ProcessExtendedInfo throws
  // CInvalidPacket on a 16-byte buffer whenever the advertised version is non-zero.
  EXPECT_EQ((*misc1 >> 8) & 0x0Fu, 0u);   // No extended request payloads in multipacket.
  EXPECT_EQ((*misc1 >> 4) & 0x0Fu, 1u);   // Comments v1.
  EXPECT_EQ((*misc1 >> 1) & 0x01u, 1u);   // Multipacket.
  EXPECT_EQ((*misc2 >> 10) & 0x01u, 1u);  // SourceExchange2 supported.
  EXPECT_EQ((*misc2 >> 5) & 0x01u, 1u);   // Extended multipacket.
  EXPECT_EQ((*misc2 >> 4) & 0x01u, 1u);   // Large files.
}
TEST(C2CMessages, EncodeHelloAdvertisesObfuscationBitsWhenEnabled){
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.client_id=0x01020304u;
  h.port=0x1234u;
  h.nickname="u";
  h.supports_obfuscation = true;
  h.requests_obfuscation = true;
  h.requires_obfuscation = true;

  auto out=encode_hello(h);
  ed2k::codec::ByteReader r(out);
  (void)r.hash16();
  (void)r.u32();
  (void)r.u16();
  const auto tag_count = r.u32();
  auto tags = ed2k::codec::read_taglist(r, tag_count);
  ASSERT_TRUE(tags.has_value());

  std::optional<std::uint64_t> misc2;
  for(const auto& tag : *tags) {
    if(tag.name_id == 0xFE && std::holds_alternative<std::uint64_t>(tag.value)) {
      misc2 = std::get<std::uint64_t>(tag.value);
    }
  }
  ASSERT_TRUE(misc2.has_value());
  EXPECT_EQ((*misc2 >> 7) & 0x01u, 1u);
  EXPECT_EQ((*misc2 >> 8) & 0x01u, 1u);
  EXPECT_EQ((*misc2 >> 9) & 0x01u, 1u);
}
TEST(C2CMessages, EncodeMuleInfoUsesAmuleTagOrderAndTypes){
  MuleInfo info;
  info.version = 0x3C;
  info.udp_port = 4672;
  info.features = 0x83;
  info.mod_version = "ed2k-engine-cpp";

  auto out = encode_mule_info(info);
  std::vector<std::byte> want;
  auto app=[&](const std::vector<std::byte>& b){ want.insert(want.end(), b.begin(), b.end()); };
  app(bytes({0x3C, 0x01}));
  app(bytes({9,0,0,0}));
  app(bytes({0x83,0x20, 1,0,0,0}));              // ET_COMPRESSION
  app(bytes({0x83,0x22, 4,0,0,0}));              // ET_UDPVER
  app(bytes({0x83,0x21, 0x40,0x12,0,0}));        // ET_UDPPORT = 4672
  // ET_SOURCEEXCHANGE / ET_EXTENDEDREQUEST 的原期望(3 / 2)固化了错误行为: 前者通告了未实现的
  // SX1, 后者与同一连接上 HELLO misc_options1 里写死的 0 自相矛盾(见 MuleInfo 字段注释)。
  app(bytes({0x83,0x23, 0,0,0,0}));              // ET_SOURCEEXCHANGE
  app(bytes({0x83,0x24, 1,0,0,0}));              // ET_COMMENTS
  app(bytes({0x83,0x25, 0,0,0,0}));              // ET_EXTENDEDREQUEST
  app(bytes({0x83,0x27, 0x83,0,0,0}));           // ET_FEATURES: crypto + preview
  app(bytes({0x83,0x26, 3,0,0,0}));              // ET_COMPATIBLECLIENT = aMule
  app(bytes({0x82,0x55, 15,0,'e','d','2','k','-','e','n','g','i','n','e','-','c','p','p'}));
  EXPECT_EQ(out, want);
}
TEST(C2CMessages, DecodeMuleInfoRecognizesClientAndFeatures){
  MuleInfo info;
  info.version = 0x3C;
  info.udp_port = 4672;
  info.features = 0x83;
  info.mod_version = "ed2k-engine-cpp";

  auto decoded = decode_mule_info(encode_mule_info(info));
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->version, 0x3Cu);
  EXPECT_EQ(decoded->protocol_version, 0x01u);
  EXPECT_EQ(decoded->udp_version, 4u);
  EXPECT_EQ(decoded->udp_port, 4672u);
  // 跟随 MuleInfo 默认值的修正: 未实现的 SX1 与"必须保持 0"的扩展请求都如实通告 0。
  EXPECT_EQ(decoded->source_exchange_version, 0u);
  EXPECT_EQ(decoded->extended_requests_version, 0u);
  EXPECT_EQ(decoded->compatible_client, 3u);
  EXPECT_EQ(decoded->mod_version, "ed2k-engine-cpp");
  EXPECT_EQ(decoded->client_software(), ClientSoftware::AMule);
  // 原来这里断言 supports_obfuscation(): ET_FEATURES 低 2 位是 SecIdent 版本, 不是混淆能力
  //(混淆在 CT_EMULE_MISCOPTIONS2 的 bit7-9)。features=0x83 的低 2 位就是 SecIdent v3。
  EXPECT_EQ(decoded->secure_ident_version(), 3u);
  EXPECT_TRUE(decoded->supports_preview());
}
// 能力真值三条不变量: 只通告已实现 send/receive/state/error/fallback 全路径的能力位。上传侧
// EMULEINFOANSWER 用的就是默认构造的 MuleInfo(upload_session.cpp), 默认值本身即协议不变量。
TEST(C2CMessages, MuleInfoDefaultsOnlyAdvertiseImplementedCapabilities){
  MuleInfo info;
  // ET_FEATURES 低 2 位 = SecureIdent 版本。全库无 OP_SECIDENTSTATE/PUBLICKEY/SIGNATURE
  //(0x85/0x86/0x87), 通告 3 会被对端发起安全识别后记 IS_IDFAILED, 上传信用加成作废。
  // 没有实现安全识别的客户端, 这两位就该老实通告 0。
  EXPECT_EQ(info.features, 0u);
  EXPECT_EQ(info.secure_ident_version(), 0u);
  // multipacket 解析器不跳过 0x58 子操作后的附加 part status, 且 OP_SETREQFILEID 是裸 16 字节。
  EXPECT_EQ(info.extended_requests_version, 0u);
  // 无 OP_REQUESTSOURCES(0x81)/OP_ANSWERSOURCES(0x82) 实现。
  EXPECT_EQ(info.source_exchange_version, 0u);

  // 三条不变量都要真正落到线上 —— 默认构造直接 encode 出来的 tag 值必须是 0。
  auto out = encode_mule_info(info);
  ed2k::codec::ByteReader r(out);
  (void)r.u8(); (void)r.u8();
  const auto tag_count = r.u32();
  auto tags = ed2k::codec::read_taglist(r, tag_count);
  ASSERT_TRUE(tags.has_value());
  std::optional<std::uint64_t> features, ext_req, sx1;
  for(const auto& tag : *tags) {
    if(!std::holds_alternative<std::uint64_t>(tag.value)) continue;
    if(tag.name_id == 0x27) features = std::get<std::uint64_t>(tag.value);   // ET_FEATURES
    if(tag.name_id == 0x25) ext_req  = std::get<std::uint64_t>(tag.value);   // ET_EXTENDEDREQUEST
    if(tag.name_id == 0x23) sx1      = std::get<std::uint64_t>(tag.value);   // ET_SOURCEEXCHANGE
  }
  ASSERT_TRUE(features.has_value());
  ASSERT_TRUE(ext_req.has_value());
  ASSERT_TRUE(sx1.has_value());
  EXPECT_EQ(*features, 0u);
  EXPECT_EQ(*ext_req, 0u);
  EXPECT_EQ(*sx1, 0u);
}
TEST(C2CMessages, EncodeHelloPacket){
  // OP_HELLO payload = [0x10 hashsize] + encode_hello body(aMule SendHelloPacket: WriteUInt8(16) 后 SendHelloTypePacket)。
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.client_id=0x01020304u;
  h.port=0x1234u;
  h.nickname="u";
  h.version=0x3C;
  auto body=encode_hello(h);
  auto out=encode_hello_packet(h);
  ASSERT_GE(out.size(), 1u);
  EXPECT_EQ(std::to_integer<int>(out[0]), 0x10);
  EXPECT_EQ(std::vector<std::byte>(out.begin()+1, out.end()), body);
}
TEST(C2CMessages, EncodeSetReqFile){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_set_req_file(h), hex("00112233445566778899aabbccddeeff"));
}
TEST(C2CMessages, EncodeHashsetRequest){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_hashset_request(h), hex("00112233445566778899aabbccddeeff"));
}
TEST(C2CMessages, EncodeRequestFilename){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_request_filename(h), hex("00112233445566778899aabbccddeeff"));
}
TEST(C2CMessages, DecodeFileHashRequest){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=decode_file_hash_request(hex("00112233445566778899aabbccddeeff"));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, h);
  EXPECT_FALSE(decode_file_hash_request(bytes({1,2,3})).has_value());
}
TEST(C2CMessages, EncodeReqFilenameAnswerForUpload){
  // 原期望 w.u32(8) 固化了错误行为: eMule 线格式的名字长度前缀是 u16(aMule ProcessFileInfo 走
  // CFileDataIO::ReadString(), 读的就是 u16 前缀)。写 u32 时对端读到正确的 L 后会从多出来的
  // 两个 0x00 处开始取名字。
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=encode_req_filename_answer(h, "file.bin");
  ByteWriter w;
  w.hash16(h);
  w.u16(8);
  w.blob(bytes({'f','i','l','e','.','b','i','n'}));
  EXPECT_EQ(out, w.take());
  // 逐字节钉住长度字段宽度: 载荷总长 = 16 + 2 + 8, 且第 18 字节已经是名字首字符而不是长度高位零。
  ASSERT_EQ(out.size(), 26u);
  EXPECT_EQ(std::to_integer<int>(out[16]), 8);
  EXPECT_EQ(std::to_integer<int>(out[17]), 0);
  EXPECT_EQ(std::to_integer<int>(out[18]), 'f');
}
TEST(C2CMessages, EncodeFileStatusCompleteFileAsCountZero){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=encode_file_status(h, {});
  ByteWriter w;
  w.hash16(h);
  w.u16(0);
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeHashsetAnswerIncludesFileHashPrefix){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::array parts{
    *PartHash::from_hex("11111111111111111111111111111111"),
    *PartHash::from_hex("22222222222222222222222222222222")
  };
  auto out=encode_hashset_answer(h, parts);
  ByteWriter w;
  w.hash16(h);
  w.u16(2);
  w.hash16(parts[0]);
  w.hash16(parts[1]);
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeStartUpload){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_start_upload(h), hex("00112233445566778899aabbccddeeff"));
}
// F3 (P0): TCP OP_QUEUERANKING 的载荷是 12 字节 —— u16 rank + u32 0 + u32 0 + u16 0
// (aMule CUpDownClient::SendRankingInfo, src/UploadClient.cpp), 且接收端强校验
// `if (size != 12) throw` (src/ClientTCPSocket.cpp)。修复前这里只发 2 字节, 真实 aMule 对端会
// 直接把我们断开。本用例把 12 字节布局逐字节钉死。
TEST(C2CMessages, EncodeQueueRankingIsTwelveBytesLikeAmule){
  auto out=encode_queue_ranking(42);
  ASSERT_EQ(out.size(), 12u);
  EXPECT_EQ(out, bytes({42,0, 0,0,0,0, 0,0,0,0, 0,0}));
}
// 接收侧保持宽松: 12 字节(aMule TCP)与 2 字节(UDP REASKACK / 旧版本)都要能解出排名。
TEST(C2CMessages, DecodeQueueRankingAcceptsBothTwelveAndTwoByteForms){
  auto twelve=decode_queue_ranking(encode_queue_ranking(7));
  ASSERT_TRUE(twelve.has_value());
  EXPECT_EQ(*twelve, 7u);
  auto two=decode_queue_ranking(bytes({7,0}));
  ASSERT_TRUE(two.has_value());
  EXPECT_EQ(*two, 7u);
}
TEST(C2CMessages, EncodeUdpReaskFilePing){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_reask_file_ping(h), hex("00112233445566778899aabbccddeeff"));
}
// UDP OP_REASKACK 保持 2 字节裸排名(aMule CClientUDPSocket 只 WriteUInt16(waiting position)) ——
// 它与 TCP OP_QUEUERANKING 是两套格式, F3 把两者的编码器拆开后必须各自保持本来的样子。
TEST(C2CMessages, EncodeUdpReaskAck){
  auto out=encode_reask_ack(42);
  EXPECT_EQ(out, bytes({42,0}));
}
TEST(C2CMessages, DecodeUdpReaskFilePingRoundTrip){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=decode_reask_file_ping(encode_reask_file_ping(h));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, h);
}
TEST(C2CMessages, DecodeUdpReaskFilePingTooShortIsBufferUnderflow){
  auto out=decode_reask_file_ping(bytes({1,2,3}));
  ASSERT_FALSE(out.has_value());
  EXPECT_EQ(out.error(), make_error_code(errc::buffer_underflow));
}
TEST(C2CMessages, DecodeUdpReaskAckRoundTripsThroughQueueRanking){
  auto out=decode_queue_ranking(encode_reask_ack(42));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, 42u);
}

// === F4 (P0): UDP reask 的 v4 应答格式 ===
// 我方在 HELLO(CT_EMULE_MISCOPTIONS1 的 UDP 字段)与 OP_EMULEINFO(ET_UDPVER)里通告 UDP v4, 对端就
// 按 v4 收发: aMule ClientUDPSocket.cpp 的 OP_REASKACK 分支先 ProcessFileStatus(读 u16 part 计数 +
// 位图)再 ReadUInt16 取排名。修复前我们两边都只用裸 2 字节: 发出去的 ACK 让对端把排名当成 part
// 计数(排队保活对真实客户端形同虚设), 收进来的 v4 ACK 又让我们把 part 计数当成排名。
TEST(C2CMessages, EncodeReaskAckV4PrefixesPartStatus){
  // 完整共享文件 = aMule 的 `data_out.WriteUInt16(0)` 分支: 计数 0, 无位图, 然后排名。
  EXPECT_EQ(encode_reask_ack_v4({}, 9), bytes({0,0, 9,0}));
  // part 文件: u16 计数 + ceil(n/8) 位图字节(bit i = 第 i 个 part 完整) + u16 排名。
  const std::vector<bool> parts{true,false,true,false, false,false,false,false, true};
  EXPECT_EQ(encode_reask_ack_v4(parts, 0x0102), bytes({9,0, 0x05, 0x01, 0x02,0x01}));
}
TEST(C2CMessages, DecodeReaskAckHandlesV4AndLegacyForms){
  // v4(完整文件): 计数 0 + 排名
  auto complete = decode_reask_ack(encode_reask_ack_v4({}, 7));
  ASSERT_TRUE(complete.has_value());
  EXPECT_EQ(*complete, 7u);
  // v4(part 文件, 带位图)
  const std::vector<bool> parts(9, true);
  auto partial = decode_reask_ack(encode_reask_ack_v4(parts, 1234));
  ASSERT_TRUE(partial.has_value());
  EXPECT_EQ(*partial, 1234u);
  // v<=3: 裸 2 字节排名
  auto legacy = decode_reask_ack(encode_reask_ack(42));
  ASSERT_TRUE(legacy.has_value());
  EXPECT_EQ(*legacy, 42u);
}
TEST(C2CMessages, DecodeReaskAckDoesNotMistakePartCountForRank){
  // 回归钉子: 修复前直接用 decode_queue_ranking, 于是 v4 应答里的 part 计数(这里 3)被当成排名。
  const std::vector<bool> parts(3, true);
  auto rank = decode_reask_ack(encode_reask_ack_v4(parts, 11));
  ASSERT_TRUE(rank.has_value());
  EXPECT_EQ(*rank, 11u);
  // 把修复前的错误行为一并钉住: 旧实现直接用 decode_queue_ranking 读首个 u16, 在同一份 v4 载荷上
  // 拿到的是 part 计数(3)而不是排名(11)。
  auto legacy_misread = decode_queue_ranking(encode_reask_ack_v4(parts, 11));
  ASSERT_TRUE(legacy_misread.has_value());
  EXPECT_EQ(*legacy_misread, 3u);
}
// F4: HELLO 必须带 CT_EMULE_UDPPORTS(低 16 位 = C2C UDP reask 端口), 且解码端要取回来 ——
// 只解析 HELLO 而不发 OP_EMULEINFO 的对端此前根本不知道该往哪个端口 reask。
TEST(C2CMessages, HelloCarriesEmuleUdpPortsRoundTrip){
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.nickname="u";
  h.udp_port = 0x1234;
  auto decoded = decode_hello_answer(encode_hello(h));
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->udp_port, 0x1234u);
}
TEST(C2CMessages, EncodeSharedFilesAnswer){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  SharedFileEntry entry{h, 0x0100007Fu, 4662};
  auto out=encode_shared_files_answer(std::array{entry});
  ByteWriter w;
  w.u32(1);
  w.hash16(h);
  w.u32(0x0100007Fu);
  w.u16(4662);
  w.u32(0);
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeRequestSources2){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_request_sources2(h), hex("00112233445566778899aabbccddeeff"));
}
TEST(C2CMessages, DecodeRequestSources2){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=decode_request_sources2(hex("00112233445566778899aabbccddeeff"));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, h);
  EXPECT_EQ(out->version, 0u);   // 裸 hash 请求不带版本字段
  EXPECT_EQ(out->options, 0u);
  EXPECT_FALSE(decode_request_sources2(bytes({4,0,0,1,2,3})).has_value());
}
TEST(C2CMessages, DecodeRequestSources2WithVersionOptions){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  // 载荷 = [version:1][options:2][hash:16]。版本与选项此前被解码器丢弃, 应答侧因此永远回 v4。
  auto out=decode_request_sources2(hex("03002100112233445566778899aabbccddeeff"));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, h);
  EXPECT_EQ(out->version, 3u);
  EXPECT_EQ(out->options, 0x2100u);
}
TEST(C2CMessages, EncodeAndDecodeAnswerSources2){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  PeerSource src{0x0100007Fu, 4662, 0, 0, *UserHash::from_hex("11111111111111111111111111111111"), 0};
  auto out=encode_answer_sources2(h, std::array{src});
  ByteWriter w;
  w.u8(4);
  w.hash16(h);
  w.u16(1);
  w.u32(0x0100007Fu);
  w.u16(4662);
  w.u32(0);
  w.u16(0);
  w.hash16(src.user_hash);
  w.u8(0);
  EXPECT_EQ(out, w.take());
  auto decoded=decode_answer_sources2(out);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->hash, h);
  ASSERT_EQ(decoded->sources.size(), 1u);
  EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
  EXPECT_EQ(decoded->sources[0].port, 4662u);
  EXPECT_EQ(decoded->sources[0].user_hash, src.user_hash);
}
// === SX2 应答的逐版本布局 ===
// 对照 aMule CPartFile::AddClientSources(src/PartFile.cpp:2958-2991): SX2 的版本以包内首字节
// 为准(不是 HELLO 通告值), 条目布局随版本变化 —— v1 无 user_hash 无 crypt 字节(12 B),
// v2/v3 有 user_hash 无 crypt(28 B), v4 两者都有(29 B); 且长度必须与 count*条目大小精确相符,
// 否则整包丢弃。此前本引擎读了 version 字节却一律按 v4 的 29 B 切条目 —— 对端只要 clamp 到
// 更低版本(aMule 应答用 min(requested, 自身上限)), 整个源列表就会错位成垃圾 IP。
TEST(C2CMessages, AnswerSources2DecodesVersion3Layout){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto uh=*UserHash::from_hex("11111111111111111111111111111111");
  ByteWriter w;
  w.u8(3);            // 版本
  w.hash16(h);
  w.u16(1);           // count
  w.u32(0x0100007Fu); w.u16(4662); w.u32(0); w.u16(0); w.hash16(uh);   // v3: 28 字节, 无 crypt
  auto decoded=decode_answer_sources2(w.take());
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->version, 3u);
  ASSERT_EQ(decoded->sources.size(), 1u);
  EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
  EXPECT_EQ(decoded->sources[0].port, 4662u);
  EXPECT_EQ(decoded->sources[0].user_hash, uh);
  EXPECT_EQ(decoded->sources[0].crypt_options, 0u);   // v3 无该字段, 保持默认
}
TEST(C2CMessages, AnswerSources2DecodesVersion1Layout){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  ByteWriter w;
  w.u8(1);
  w.hash16(h);
  w.u16(1);
  w.u32(0x7F000001u); w.u16(4662); w.u32(0); w.u16(0);   // v1: 12 字节, 无 user_hash 无 crypt
  auto decoded=decode_answer_sources2(w.take());
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->version, 1u);
  ASSERT_EQ(decoded->sources.size(), 1u);
  // v<3 的 ID 字段字节序与 v3+ 相反(aMule PartFile.cpp:3011-3015), 解码时归一到 v3+ 约定。
  EXPECT_EQ(decoded->sources[0].client_id, 0x0100007Fu);
}
TEST(C2CMessages, AnswerSources2RejectsUnsupportedVersion){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  for(std::uint8_t v : {std::uint8_t{0}, std::uint8_t{5}}){
    ByteWriter w; w.u8(v); w.hash16(h); w.u16(0);
    EXPECT_FALSE(decode_answer_sources2(w.take()).has_value()) << "version " << unsigned(v);
  }
}
TEST(C2CMessages, AnswerSources2RejectsSizeMismatch){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto uh=*UserHash::from_hex("11111111111111111111111111111111");
  // 声明 v4 (29 B/条) 却只给出 v3 (28 B) 的条目体: 必须整包拒绝, 而不是把后续字节错位读进来。
  ByteWriter w;
  w.u8(4); w.hash16(h); w.u16(1);
  w.u32(0x0100007Fu); w.u16(4662); w.u32(0); w.u16(0); w.hash16(uh);
  EXPECT_FALSE(decode_answer_sources2(w.take()).has_value());
}
TEST(C2CMessages, EncodeAnswerSources2HonoursNegotiatedVersion){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  PeerSource src{0x0100007Fu, 4662, 0, 0, *UserHash::from_hex("11111111111111111111111111111111"), 0x03};
  // 编码侧必须按 version 形参裁剪条目, 否则会写出"首字节声明 v3 / 条目却是 v4 布局"的自相矛盾
  // 包 —— upload_session 的 multipacket 应答路径会把版本 clamp 到对端请求值, 正是这条路径。
  auto v3=encode_answer_sources2(h, std::array{src}, 3);
  EXPECT_EQ(v3.size(), 1u + 16u + 2u + 28u);
  auto back=decode_answer_sources2(v3);
  ASSERT_TRUE(back.has_value());
  EXPECT_EQ(back->version, 3u);
  ASSERT_EQ(back->sources.size(), 1u);
  EXPECT_EQ(back->sources[0].client_id, src.client_id);
  EXPECT_EQ(back->sources[0].user_hash, src.user_hash);
  auto v1=encode_answer_sources2(h, std::array{src}, 1);
  EXPECT_EQ(v1.size(), 1u + 16u + 2u + 12u);
  auto back1=decode_answer_sources2(v1);
  ASSERT_TRUE(back1.has_value());
  ASSERT_EQ(back1->sources.size(), 1u);
  EXPECT_EQ(back1->sources[0].client_id, src.client_id);   // 字节序往返一致
}
TEST(C2CMessages, EncodeAndDecodeFileDesc){
  auto out=encode_file_desc(5, "verified");
  EXPECT_EQ(out, bytes({5,8,0,0,0,'v','e','r','i','f','i','e','d'}));
  auto decoded=decode_file_desc(out);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->rating, 5u);
  EXPECT_EQ(decoded->comment, "verified");
}
TEST(C2CMessages, PreviewRequestAndAnswerRoundTrip){
  const auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto req=encode_preview_request(h);
  auto decoded_req=decode_file_hash_request(req);
  ASSERT_TRUE(decoded_req.has_value());
  EXPECT_EQ(*decoded_req, h);

  auto frame=bytes({1,2,3});
  auto answer=encode_preview_answer(h, std::array<std::span<const std::byte>, 1>{std::span<const std::byte>(frame)});
  auto decoded=decode_preview_answer(answer);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->hash, h);
  ASSERT_EQ(decoded->frames.size(), 1u);
  EXPECT_EQ(decoded->frames[0], frame);
}
TEST(C2CMessages, ChatMessageUsesAmuleString16Payload){
  auto payload=encode_chat_message("hello");
  EXPECT_EQ(payload, bytes({5,0,'h','e','l','l','o'}));
  auto decoded=decode_chat_message(payload);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(*decoded, "hello");
}
TEST(C2CMessages, EncodeRequestParts){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=encode_request_parts(h, {100,200,300}, {150,250,350});
  std::vector<std::byte> want=hex("00112233445566778899aabbccddeeff");
  for(int s : {100,200,300}) {
    auto b=bytes({s&0xff,(s>>8)&0xff,0,0});
    want.insert(want.end(), b.begin(), b.end());
  }
  for(int e : {150,250,350}) {
    auto b=bytes({e&0xff,(e>>8)&0xff,0,0});
    want.insert(want.end(), b.begin(), b.end());
  }
  EXPECT_EQ(out, want);
}
TEST(C2CMessages, DecodeRequestParts){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=decode_request_parts(encode_request_parts(h, {100,200,300}, {150,250,350}));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, h);
  EXPECT_EQ(out->starts, (std::array<std::uint64_t,3>{100,200,300}));
  EXPECT_EQ(out->ends, (std::array<std::uint64_t,3>{150,250,350}));
}
TEST(C2CMessages, EncodeSendingPart){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto data=bytes({1,2,3});
  auto out=encode_sending_part(h, 100, data);
  ByteWriter w;
  w.hash16(h);
  w.u32(100);
  w.u32(103);
  w.blob(data);
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeAichFileHashAns){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = AICHHash::from_bytes(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  auto out=encode_aich_file_hash_ans(h, master);
  ByteWriter w;
  w.hash16(h);
  w.hash20(master.bytes());
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeAichAnswerV2RecoveryData){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = AICHHash::from_bytes(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  AICHProofHash p;
  p.identifier = 7;
  p.hash = sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd");
  auto out=encode_aich_answer(h, master, 2, std::array{p});
  ByteWriter w;
  w.hash16(h);
  w.u16(2);
  w.hash20(master.bytes());
  w.u16(1);
  w.u16(7);
  w.hash20(p.hash);
  w.u16(0);
  EXPECT_EQ(out, w.take());
}
TEST(C2CMessages, EncodeEndOfDownload){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  EXPECT_EQ(encode_end_of_download(h), hex("00112233445566778899aabbccddeeff"));
}
TEST(C2CMessages, EncodeCancelTransfer){
  EXPECT_TRUE(encode_cancel_transfer().empty());
}

#include <zlib.h>
static std::vector<std::byte> zlib_compress(std::span<const std::byte> in){
  uLongf bound = compressBound(static_cast<uLong>(in.size()));
  std::vector<std::byte> out(bound);
  uLongf outlen = bound;
  compress(reinterpret_cast<Bytef*>(out.data()),&outlen,
           reinterpret_cast<const Bytef*>(in.data()), static_cast<uLong>(in.size()));
  out.resize(outlen);
  return out;
}
TEST(C2CMessages, DecodeHelloAnswer){
  ByteWriter w;
  w.hash16(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  w.u32(0x01020304u);
  w.u16(0x1234u);
  w.u32(2);
  w.u8(0x82);
  w.u8(tag::CT_NAME);
  w.string16("peer");
  w.u8(0x83);
  w.u8(tag::CT_VERSION);
  w.u32(0x3C);
  w.u32(0x0100007Fu);
  w.u16(0x4662u);
  auto out=decode_hello_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->nickname, "peer");
  EXPECT_EQ(out->version, 0x3Cu);
  EXPECT_TRUE(out->server_ip.has_value());
  EXPECT_EQ(out->server_ip->host(), 0x7F000001u);
  EXPECT_EQ(out->server_port, 0x4662u);
  EXPECT_FALSE(out->supports_compression);
}
TEST(C2CMessages, DecodeHelloAnswerReadsObfuscationBits){
  ByteWriter w;
  w.hash16(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  w.u32(0x01020304u);
  w.u16(0x1234u);
  w.u32(1);
  w.u8(0x83);
  w.u8(0xFE);
  w.u32((1u << 7) | (1u << 8) | (1u << 9));
  w.u32(0);
  w.u16(0);

  auto out=decode_hello_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_TRUE(out->supports_obfuscation);
  EXPECT_TRUE(out->requests_obfuscation);
  EXPECT_TRUE(out->requires_obfuscation);
}
TEST(C2CMessages, DecodeHelloAnswerReadsEmuleFeatureBits){
  ByteWriter w;
  w.hash16(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  w.u32(0x01020304u);
  w.u16(0x1234u);
  w.u32(2);
  w.u8(0x83); w.u8(0xFA);
  w.u32((1u << 29) | (3u << 12) | (1u << 4) | (1u << 1));
  w.u8(0x83); w.u8(0xFE);
  w.u32((1u << 10) | (1u << 5) | (1u << 4));
  w.u32(0);
  w.u16(0);

  auto out=decode_hello_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_TRUE(out->supports_aich);
  EXPECT_EQ(out->source_exchange_version, 3u);
  EXPECT_TRUE(out->supports_comments);
  EXPECT_TRUE(out->supports_multipacket);
  EXPECT_TRUE(out->supports_source_exchange2);
  EXPECT_TRUE(out->supports_ext_multipacket);
  EXPECT_TRUE(out->supports_large_files);
}
TEST(C2CMessages, DecodeHelloAnswerReadsDisabledCompressionBit){
  HelloInfo h;
  h.user_hash=*UserHash::from_hex("0123456789abcdeffedcba9876543210");
  h.client_id=0x01020304u;
  h.port=0x1234u;
  h.nickname="u";
  h.version=0x3C;
  h.supports_compression = false;

  auto out = decode_hello_answer(encode_hello(h));

  ASSERT_TRUE(out.has_value());
  EXPECT_FALSE(out->supports_compression);
}
TEST(C2CMessages, DecodeHello){
  // OP_HELLO 帧 = [0x10] + body(hash+id+port+tagcount+tags+server_ip+server_port)。
  ByteWriter w;
  w.u8(0x10);
  w.hash16(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  w.u32(0x01020304u);
  w.u16(0x1234u);
  w.u32(2);
  w.u8(0x82); w.u8(tag::CT_NAME); w.string16("peer");
  w.u8(0x83); w.u8(tag::CT_VERSION); w.u32(0x3C);
  w.u32(0x0100007Fu);   // server_ip 127.0.0.1: aMule WriteUInt32(LE of a-LOW-byte 0x0100007F) → 线字节 [7F,00,00,01]
  w.u16(0x4662u);
  auto out=decode_hello(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->nickname, "peer");
  EXPECT_EQ(out->version, 0x3Cu);
  EXPECT_TRUE(out->server_ip.has_value());
  EXPECT_EQ(out->server_ip->host(), 0x7F000001u);
  EXPECT_EQ(out->server_port, 0x4662u);
}
TEST(C2CMessages, DecodeHelloRejectsBadHashsize){
  // 首字节非 0x10 → aMule ProcessHelloPacket 抛出(if(16!=hashsize));我们返回 unsupported_version。
  ByteWriter w;
  w.u8(0x11);
  w.hash16(*UserHash::from_hex("0123456789abcdeffedcba9876543210"));
  auto out=decode_hello(w.take());
  EXPECT_FALSE(out.has_value());
}
TEST(C2CMessages, DecodeFileStatus){
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  w.u16(9);
  w.u8(0xFF);
  w.u8(0x01);
  auto out=decode_file_status(w.take());
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->parts.size(), 9u);
  for(int i=0;i<9;++i) EXPECT_TRUE(out->parts[i]) << "part " << i;
}
TEST(C2CMessages, DecodeHashsetAnswer){
  ByteWriter w;
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(fh);                       // aMule SendHashsetPacket 前导文件 hash
  w.u16(2);
  w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
  w.hash16(*PartHash::from_hex("22222222222222222222222222222222"));
  auto out=decode_hashset_answer(fh, w.take());
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 2u);
}
TEST(C2CMessages, DecodeHashsetAnswerSinglePart){
  ByteWriter w;
  auto fh = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(fh);
  w.u16(0);
  auto out=decode_hashset_answer(fh, w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_TRUE(out->empty());
}
TEST(C2CMessages, DecodeHashsetAnswerHashMismatch){
  // aMule ProcessHashsetAnswer: 前导 file_hash 与请求不符即丢弃。引擎返回 hash_mismatch。
  ByteWriter w;
  w.hash16(*FileHash::from_hex("ffffffffffffffffffffffffffffffff"));
  w.u16(1);
  w.hash16(*PartHash::from_hex("11111111111111111111111111111111"));
  auto expected = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=decode_hashset_answer(expected, w.take());
  ASSERT_FALSE(out.has_value());
  EXPECT_EQ(out.error(), make_error_code(errc::hash_mismatch));
}
TEST(C2CMessages, DecodeReqFilenameAnswer){
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  w.u32(3);
  w.blob(bytes({'a','b','c'}));
  auto out=decode_req_filename_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->name, "abc");
}
TEST(C2CMessages, DecodeReqFilenameAnswerWithAmuleU16String){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  ByteWriter w;
  w.hash16(h);
  w.u16(23);
  w.blob(bytes({'e','d','2','k','_','p','5','_','l','i','v','e','_','s','o','u','r','c','e','.','b','i','n'}));
  auto out=decode_req_filename_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, h);
  EXPECT_EQ(out->name, "ed2k_p5_live_source.bin");
}
TEST(C2CMessages, DecodeQueueRanking){
  ByteWriter w;
  w.u16(42);
  auto out=decode_queue_ranking(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, 42u);
}
TEST(C2CMessages, DecodeSendingPart){
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  w.u32(100);
  w.u32(200);
  w.blob(bytes({1,2,3}));
  auto out=decode_sending_part(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->start, 100u);
  EXPECT_EQ(out->end, 200u);
  EXPECT_EQ(out->data, bytes({1,2,3}));
}
TEST(C2CMessages, LargeBlockOpcodesMatchAmuleTcp){
  EXPECT_EQ(ed2k::peer::op::COMPRESSEDPART_I64, 0xA1u);
  EXPECT_EQ(ed2k::peer::op::SENDINGPART_I64, 0xA2u);
  EXPECT_EQ(ed2k::peer::op::REQUESTPARTS_I64, 0xA3u);
}
TEST(C2CMessages, EncodeCompressedPartUsesAmulePackedHeader){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> plain(4096, std::byte{0x2A});

  auto out = encode_compressed_part(h, 100, plain);

  ed2k::codec::ByteReader r(out);
  EXPECT_EQ(r.hash16(), h);
  EXPECT_EQ(r.u32(), 100u);
  const auto packed_size = r.u32();
  EXPECT_TRUE(r.ok());
  EXPECT_EQ(packed_size, out.size() - 24u);
  EXPECT_LT(packed_size, plain.size());

  auto decoded = decode_compressed_part(out);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->hash, h);
  EXPECT_EQ(decoded->start, 100u);
  EXPECT_EQ(decoded->end, 100u + plain.size());
  EXPECT_EQ(decoded->data, plain);
}
TEST(C2CMessages, DecodeCompressedPart){
  auto plain = bytes({10,20,30,40,50});
  auto comp = zlib_compress(plain);
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  w.u32(100);
  w.u32(static_cast<std::uint32_t>(comp.size()));
  w.blob(comp);
  auto out=decode_compressed_part(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->start, 100u);
  EXPECT_EQ(out->end, 105u);
  EXPECT_EQ(out->data, plain);
}
TEST(C2CMessages, DecodeFileReqAnsNoFil){
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  auto out=decode_file_req_ans_no_fil(w.take());
  ASSERT_TRUE(out.has_value());
}
TEST(C2CMessages, DecodeSendingPartTruncated){
  EXPECT_FALSE(decode_sending_part(bytes({1,2,3})).has_value());
}

TEST(C2CMessages, EncodeAichFileHashReq){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=encode_aich_file_hash_req(h);
  EXPECT_EQ(out, hex("00112233445566778899aabbccddeeff"));
  EXPECT_EQ(out.size(), 16u);
}
TEST(C2CMessages, DecodeAichFileHashAns){
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h);
  w.hash20(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  auto out=decode_aich_file_hash_ans(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->bytes(), sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
}
TEST(C2CMessages, EncodeAichRequest){
  // aMule SendAICHRequest 顺序: file_hash(16) + part_index(u16 LE) + master_hash(20) = 38B
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = AICHHash::from_bytes(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  auto out=encode_aich_request(h, master, 42);
  std::vector<std::byte> want=hex("00112233445566778899aabbccddeeff");
  want.push_back(std::byte(42)); want.push_back(std::byte(0));   // part_index LE
  auto m = hex("00112233445566778899aabbccddeeff00112233");
  want.insert(want.end(), m.begin(), m.end());
  EXPECT_EQ(out.size(), 38u);
  EXPECT_EQ(out, want);
}
TEST(C2CMessages, DecodeAichAnswerV2RecoveryData){
  // 帧 = file_hash(16) + part_index(2) + master_hash(20) + V2(count16 + [ident16+hash]×n + count32(0))
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = AICHHash::from_bytes(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  w.hash16(h); w.u16(7); w.hash20(master.bytes());
  w.u16(2);                                                // count16 = 2
  w.u16(0x0001); w.hash20(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  w.u16(0x0002); w.hash20(sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd"));
  w.u16(0);                                                // count32 = 0 (非大文件)
  auto out=decode_aich_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_FALSE(out->failed);
  ASSERT_EQ(out->hashes.size(), 2u);
  EXPECT_EQ(out->hashes[0].identifier, 0x0001u);
  EXPECT_EQ(out->hashes[1].identifier, 0x0002u);
  EXPECT_EQ(out->hashes[0].hash, sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  EXPECT_EQ(out->hashes[1].hash, sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd"));
}
TEST(C2CMessages, DecodeAichAnswerTruncated){
  // 缺 master_hash/ V2 头 → buffer_underflow (18 字节,不是下面那条 16 字节的失败形态)
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  w.u16(0);   // 仅 part_index,缺 master_hash
  EXPECT_FALSE(decode_aich_answer(w.take()).has_value());
}
TEST(C2CMessages, DecodeAichAnswerSixteenByteFormIsFailedNotUnderflow){
  // eMule 生成不出 recovery data 时就回"只含 file_hash 的 16 字节" OP_AICHANSWER —— 这是一次
  // 正常的拒绝, 必须与 underflow 区分开: 解码成 failed=true, 调用方据此静默跳过本次 AICH 校验
  // 并保留该源。归入解码错误会让调用方按"块校验失败"重试, 三次后 block_corrupt 把一个健康源
  // 整个丢弃。
  ByteWriter w;
  w.hash16(*FileHash::from_hex("00112233445566778899aabbccddeeff"));
  auto payload = w.take();
  ASSERT_EQ(payload.size(), 16u);
  auto out=decode_aich_answer(payload);
  ASSERT_TRUE(out.has_value());
  EXPECT_TRUE(out->failed);
  EXPECT_TRUE(out->hashes.empty());
}
TEST(C2CMessages, DecodeAichAnswerAcceptsV1FormWithoutTrailingCount32){
  // V1 形态只有 16 位标识符段, 载荷读完就到头, 尾部没有 count32 那两个零字节。正确形状: 只在
  // 载荷确实还有剩余字节时才去读 count32。此前无条件读会把这种合法的 recovery 包整包拒收。
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  AICHHash master = AICHHash::from_bytes(sha1_from_hex("00112233445566778899aabbccddeeff00112233"));
  w.hash16(h); w.u16(7); w.hash20(master.bytes());
  w.u16(1);                                                // count16 = 1
  w.u16(0x0005); w.hash20(sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd"));
  // 无尾部 count32
  auto out=decode_aich_answer(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_FALSE(out->failed);
  ASSERT_EQ(out->hashes.size(), 1u);
  EXPECT_EQ(out->hashes[0].identifier, 0x0005u);
  EXPECT_EQ(out->hashes[0].hash, sha1_from_hex("aabbccddeeff00112233445566778899aabbccdd"));
}
TEST(C2CMessages, EncodeRequestPartsI64){
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out=encode_request_parts_i64(h, {100, 200, 300}, {150, 250, 350});
  std::vector<std::byte> want=hex("00112233445566778899aabbccddeeff");
  for(uint64_t s : {100,200,300}) {
    want.push_back(std::byte(s&0xff)); want.push_back(std::byte((s>>8)&0xff));
    want.push_back(std::byte((s>>16)&0xff)); want.push_back(std::byte((s>>24)&0xff)); want.push_back(std::byte((s>>32)&0xff));
    want.push_back(std::byte((s>>40)&0xff)); want.push_back(std::byte((s>>48)&0xff)); want.push_back(std::byte((s>>56)&0xff));
  }
  for(uint64_t e : {150,250,350}) {
    want.push_back(std::byte(e&0xff)); want.push_back(std::byte((e>>8)&0xff));
    want.push_back(std::byte((e>>16)&0xff)); want.push_back(std::byte((e>>24)&0xff));
    want.push_back(std::byte((e>>32)&0xff)); want.push_back(std::byte((e>>40)&0xff));
    want.push_back(std::byte((e>>48)&0xff)); want.push_back(std::byte((e>>56)&0xff));
  }
  EXPECT_EQ(out, want);
}
TEST(C2CMessages, DecodeSendingPartI64){
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h);
  w.u64(100);
  w.u64(200);
  w.blob(bytes({1,2,3,4,5}));
  auto out=decode_sending_part_i64(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->start, 100u);
  EXPECT_EQ(out->end, 200u);
  EXPECT_EQ(out->data, bytes({1,2,3,4,5}));
}
// P4c-3-3: peer::Block is now u64. Offsets beyond 4 GiB must survive decode
// without the silent u32 narrowing decode_sending_part_i64 had when
// Block.start/end were u32 (the >4GiB corruption root cause, P4c-3 spec §3.1).
// Full >4GiB block-offset e2e is exercised in M4.
TEST(C2CMessages, DecodeSendingPartI64Beyond4GiB){
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h);
  w.u64(0x100000000ULL);                 // exactly 4 GiB
  w.u64(0x100000000ULL + 184320);        // one AICH block past 4 GiB
  w.blob(bytes({1,2,3}));
  auto out=decode_sending_part_i64(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->start, 0x100000000ULL);
  EXPECT_EQ(out->end,   0x100000000ULL + 184320);
}
TEST(C2CMessages, DecodeCompressedPartI64){
  auto plain = bytes({10,20,30,40,50});
  auto comp = zlib_compress(plain);
  ByteWriter w;
  auto h=*FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h);
  w.u64(0x100000000ULL);
  w.u32(static_cast<std::uint32_t>(comp.size()));
  w.blob(comp);
  auto out=decode_compressed_part_i64(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->start, 0x100000000ULL);
  EXPECT_EQ(out->end, 0x100000005ULL);
  EXPECT_EQ(out->data, plain);
}
TEST(C2CMessages, EncodeCompressedPartI64UsesAmulePackedHeader){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> plain(4096, std::byte{0x7B});

  auto out = encode_compressed_part_i64(h, 0x100000000ULL, plain);

  ed2k::codec::ByteReader r(out);
  EXPECT_EQ(r.hash16(), h);
  EXPECT_EQ(r.u64(), 0x100000000ULL);
  const auto packed_size = r.u32();
  EXPECT_TRUE(r.ok());
  EXPECT_EQ(packed_size, out.size() - 28u);
  EXPECT_LT(packed_size, plain.size());

  auto decoded = decode_compressed_part_i64(out);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->hash, h);
  EXPECT_EQ(decoded->start, 0x100000000ULL);
  EXPECT_EQ(decoded->end, 0x100001000ULL);
  EXPECT_EQ(decoded->data, plain);
}
TEST(C2CMessages, DecodeSendingPartI64Truncated){
  EXPECT_FALSE(decode_sending_part_i64(bytes({1,2,3,4})).has_value());
}
