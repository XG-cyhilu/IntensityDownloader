#include <gtest/gtest.h>
#include "ed2k/server/udp_messages.hpp"
#include "ed2k/server/search_query.hpp"
using namespace ed2k; using namespace ed2k::server;
static std::vector<std::byte> bytes(std::initializer_list<int> xs){
  std::vector<std::byte> v; for(int x:xs) v.push_back(std::byte(x)); return v;
}
static std::vector<std::byte> hex(std::string_view h){
  std::vector<std::byte> v;
  auto val=[&](char c)->int{ return c<='9'? c-'0' : (c|0x20)-'a'+10; };
  for(std::size_t i=0;i+1<h.size();i+=2) v.push_back(std::byte(val(h[i])*16+val(h[i+1])));
  return v;
}
// GLOBGETSOURCES2 的 size 字段与 TCP GETSOURCES 完全同一套约定: 32 位 size 字段紧跟 hash,
// 只有 size > 0xFFFFFFFF 时才写 0 哨兵 + 真实的 64 位 size(eMule 的 GETSOURCES 与
// GLOBGETSOURCES2 用的是同一套布局)。
// 修复前这里恒写 hash16 + LE u64(size)(24 字节): <4GiB 的文件因为前 4 字节恰好等于正确的 u32 而
// 侥幸可用, >4GiB 的文件则前 4 字节非 0(服务器读到截断后的 size 且看不到大文件哨兵)、尾部还多
// 出 4 字节无法解析 —— 大文件取源必然落空。
TEST(UdpMessages, EncodeGetSourcesReq){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto s = bytes({100,0,0,0}); want.insert(want.end(), s.begin(), s.end());
  EXPECT_EQ(encode_get_sources_req(h, 100), want);
  EXPECT_EQ(encode_get_sources_req(h, 100).size(), 16u + 4u);   // 紧凑形式, 无 64 位扩展
}
TEST(UdpMessages, P9OpcodesExposeV2FoundSourcesAndServerIdent){
  EXPECT_EQ(udpop::GLOBFOUNDSOURCES2, 0x95u);
  EXPECT_EQ(udpop::SERVER_IDENT, 0x56u);
}
TEST(UdpMessages, EncodeGetSourcesReqBeyond4GiBUsesZeroSentinelPlus64BitSize){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto sentinel = bytes({0,0,0,0});             // 32 位 size 字段固定写 0(大文件哨兵)
  want.insert(want.end(), sentinel.begin(), sentinel.end());
  auto size64 = bytes({1,0,0,0, 1,0,0,0});      // 紧跟 0x100000001 的小端 u64
  want.insert(want.end(), size64.begin(), size64.end());
  EXPECT_EQ(encode_get_sources_req(h, 0x100000001ull), want);
  EXPECT_EQ(encode_get_sources_req(h, 0x100000001ull).size(), 16u + 4u + 8u);
  // 修复前的布局(hash16 + LE u64)前 4 字节是 0x00000001 而非哨兵 0 —— 明确钉死不得回退。
  std::vector<std::byte> old_u64_form = hex("00112233445566778899aabbccddeeff");
  auto le64 = bytes({1,0,0,0, 1,0,0,0});
  old_u64_form.insert(old_u64_form.end(), le64.begin(), le64.end());
  EXPECT_NE(encode_get_sources_req(h, 0x100000001ull), old_u64_form);
}
// 边界: 恰好 0xFFFFFFFF 仍是紧凑 32 位形式, 只有严格大于才切换(与 TCP 版同一条边界)。
TEST(UdpMessages, EncodeGetSourcesReqAtUint32MaxStaysCompact){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto s = bytes({0xFF,0xFF,0xFF,0xFF});
  want.insert(want.end(), s.begin(), s.end());
  EXPECT_EQ(encode_get_sources_req(h, 0xFFFFFFFFull), want);
}
// UDP 版与 TCP 版是同一条 eD2k 约定的两个载体, 必须逐字节一致 —— 本仓库此前只有 TCP 版跟上了
// 大文件哨兵约定, UDP 版落后。用等价断言把两者钉在一起, 以后再改只会同时改。
TEST(UdpMessages, EncodeGetSourcesReqMatchesTcpEncoderByteForByte){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  for(std::uint64_t size : {std::uint64_t(0), std::uint64_t(100), std::uint64_t(0xFFFFFFFEull),
                            std::uint64_t(0xFFFFFFFFull), std::uint64_t(0x100000000ull),
                            std::uint64_t(0x140000000ull)}){
    EXPECT_EQ(encode_get_sources_req(h, size), encode_get_sources(h, size))
        << "UDP GLOBGETSOURCES2 payload must match the TCP GETSOURCES payload for size=" << size;
  }
}
TEST(UdpMessages, EncodeServerStatusReq){
  EXPECT_EQ(encode_server_status_req(0x12345678u), bytes({0x78,0x56,0x34,0x12}));
}
TEST(UdpMessages, EncodeServerListReq){
  EXPECT_EQ(encode_server_list_req(IPv4::from_host(0x01020304u), 0x1234u),
            bytes({0x01,0x02,0x03,0x04, 0x34,0x12}));
}
TEST(UdpMessages, EncodeServerDescReq){
  EXPECT_EQ(encode_server_desc_req(0xF0FF1234u), bytes({0x34,0x12,0xFF,0xF0}));
}
TEST(UdpMessages, EncodeGlobSearchReqDelegates){
  SearchExpr k = Keyword{"foo"};
  EXPECT_EQ(encode_glob_search_req(k), serialize_search(k));
}

#include "ed2k/codec/byte_io.hpp"
using ed2k::codec::ByteWriter;

static std::vector<std::byte> search_item(std::string_view name){
  ByteWriter w;
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h); w.u32(0xDDCCBBAAu); w.u16(0x1234u); w.u32(1);
  w.u8(0x82); w.u8(tag::FT_FILENAME); w.string16(name);
  return w.take();
}
TEST(UdpMessages, DecodeGlobSearchResConcat){
  std::vector<std::byte> d = search_item("foo");
  d.push_back(std::byte(0xE3)); d.push_back(std::byte(udpop::GLOBSEARCHRES));
  auto it2 = search_item("bar"); d.insert(d.end(), it2.begin(), it2.end());
  auto out = decode_glob_search_res(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->items.size(), 2u);
  EXPECT_EQ(out->items[0].name, "foo");
  EXPECT_EQ(out->items[1].name, "bar");
}
TEST(UdpMessages, DecodeGlobSearchResSingle){
  auto d = search_item("solo");
  auto out = decode_glob_search_res(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->items.size(), 1u);
  EXPECT_EQ(out->items[0].name, "solo");
}
TEST(UdpMessages, DecodeGlobFoundSourcesConcat){
  ByteWriter w;
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h); w.u8(1); w.u32(0x01000000u); w.u16(0x1234u);          // 组1: HighID 源
  w.u8(0xE3); w.u8(udpop::GLOBFOUNDSOURCES);
  w.hash16(h); w.u8(1); w.u32(5u); w.u16(0x5678u);                     // 组2: LowID 源
  auto out = decode_glob_found_sources(w.take());
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 2u);
  EXPECT_FALSE((*out)[0].sources[0].low_id());
  EXPECT_TRUE((*out)[1].sources[0].low_id());
}
TEST(UdpMessages, DecodeGlobFoundSourcesConcatV2){
  ByteWriter w;
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  w.hash16(h); w.u8(1); w.u32(0x01000000u); w.u16(0x1234u);
  w.u8(0xE3); w.u8(udpop::GLOBFOUNDSOURCES2);
  w.hash16(h); w.u8(1); w.u32(5u); w.u16(0x5678u);
  auto out = decode_glob_found_sources(w.take());
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 2u);
  EXPECT_FALSE((*out)[0].sources[0].low_id());
  EXPECT_TRUE((*out)[1].sources[0].low_id());
}
TEST(UdpMessages, DecodeServerStatMinimal){
  ByteWriter w; w.u32(0xCAFEBABEu); w.u32(100); w.u32(5000);          // challenge + users + files (12B)
  auto out = decode_server_stat(w.take(), 0xCAFEBABEu);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->users, 100u); EXPECT_EQ(out->files, 5000u);
  EXPECT_EQ(out->max_users, 0u);                                      // 可选字段未发
}
TEST(UdpMessages, DecodeServerStatFull){
  ByteWriter w;
  w.u32(0xCAFEBABEu); w.u32(100); w.u32(5000);                        // 12
  w.u32(2000);                                                        // max_users (16)
  w.u32(100); w.u32(50000);                                           // soft/hard (24)
  w.u32(0x18);                                                        // udp_flags (28)
  w.u32(5);                                                           // low_id_users (32)
  w.u16(4672); w.u16(0); w.u32(0xABCDEF01u);                          // obf ports + udp_key (40)
  auto out = decode_server_stat(w.take(), 0xCAFEBABEu);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->max_users, 2000u);
  EXPECT_EQ(out->udp_flags, 0x18u);
  EXPECT_EQ(out->udp_key, 0xABCDEF01u);
}
TEST(UdpMessages, DecodeServerStatChallengeMismatch){
  ByteWriter w; w.u32(0xCAFEBABEu); w.u32(1); w.u32(2);
  auto out = decode_server_stat(w.take(), 0xDEADBEEFu);
  EXPECT_FALSE(out.has_value());
  EXPECT_EQ(out.error(), make_error_code(errc::server_protocol_error));
}
TEST(UdpMessages, DecodeServerList){
  ByteWriter w; w.u8(2);
  w.u32_be(0x01020304u); w.u16(0x1234u);
  w.u32_be(0x05060708u); w.u16(0x5678u);
  auto out = decode_server_list(w.take());
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 2u);
  EXPECT_EQ((*out)[0].first.host(), 0x01020304u);
  EXPECT_EQ((*out)[1].second, 0x5678u);
}
TEST(UdpMessages, DecodeServerDescNewFormat){
  std::uint32_t challenge = 0x1234F0FFu;                              // 低2字节=0xF0FF
  ByteWriter w;
  w.u32(challenge);                                                   // data[0..1]=0xFF,0xF0 → len=0xF0FF
  w.u32(2);                                                           // tagcount
  w.u8(0x82); w.u8(tag::ST_SERVERNAME);    w.string16("n");
  w.u8(0x82); w.u8(tag::ST_DESCRIPTION);   w.string16("d");
  auto out = decode_server_desc(w.take(), challenge);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->name, "n");
  EXPECT_EQ(out->description, "d");
}
TEST(UdpMessages, DecodeServerDescOldFormat){
  ByteWriter w;
  w.string16("des");                                                  // desc 在前 (data[0..1]=0x0003, !=0xF0FF)
  w.string16("nm");                                                   // name 在后
  auto out = decode_server_desc(w.take(), 0);                        // 旧格式不用 challenge
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->description, "des");
  EXPECT_EQ(out->name, "nm");
}
TEST(UdpMessages, DecodeServerDescChallengeMismatch){
  std::uint32_t sent = 0x1234F0FFu;
  ByteWriter w; w.u32(sent); w.u32(0);
  auto out = decode_server_desc(w.take(), 0x9999F0FFu);              // 低2字节同为 0xF0FF → 新格式
  EXPECT_FALSE(out.has_value());
  EXPECT_EQ(out.error(), make_error_code(errc::server_protocol_error));
}
TEST(UdpMessages, DecodeUdpServerIdentUsesServerIdentLayout){
  std::vector<std::byte> d = hex("00112233445566778899aabbccddeeff");
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({0x7F,0,0,1});
  app({0x34,0x12});
  app({2,0,0,0});
  app({0x82,tag::ST_SERVERNAME,  0x04,0x00,'n','a','m','e'});
  app({0x82,tag::ST_DESCRIPTION, 0x04,0x00,'d','e','s','c'});
  auto out = decode_udp_server_ident(d);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, *MD4Hash::from_hex("00112233445566778899aabbccddeeff"));
  EXPECT_EQ(out->ip.host(), 0x7F000001u);
  EXPECT_EQ(out->port, 0x1234u);
  EXPECT_EQ(out->name, "name");
  EXPECT_EQ(out->description, "desc");
}
TEST(UdpMessages, DecodeInvalidLowId){
  ByteWriter w; w.u32(0x00001234u);
  auto out = decode_invalid_low_id(w.take());
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, 0x00001234u);
}
TEST(UdpMessages, DecodeGlobSearchResTruncated){
  EXPECT_FALSE(decode_glob_search_res(bytes({0,0,0})).has_value());  // 不完整条目
}
