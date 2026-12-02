#include <gtest/gtest.h>
#include <array>
#include "ed2k/server/messages.hpp"
#include "ed2k/server/opcodes.hpp"
#include "ed2k/server/search_query.hpp"
#include "ed2k/share/known_file.hpp"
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

TEST(ServerMessages, EncodeLogin){
  LoginParams p;
  p.user_hash = *UserHash::from_hex("0123456789abcdeffedcba9876543210");
  p.client_port = 0x1234;
  p.nickname = "test";
  p.version = 0x3C;
  p.server_flags = srvflag::ZLIB|srvflag::NEWTAGS|srvflag::UTF8|srvflag::LARGEFILES;  // 0x0119
  auto out = encode_login(p);
  std::vector<std::byte> want;
  auto app=[&](const std::vector<std::byte>& b){ want.insert(want.end(), b.begin(), b.end()); };
  app(hex("0123456789abcdeffedcba9876543210"));  // userhash
  app(bytes({0,0,0,0}));                          // clientID = 0
  app(bytes({0x34,0x12}));                        // port 0x1234 LE
  app(bytes({4,0,0,0}));                          // tagcount = 4
  app(bytes({0x82,tag::CT_NAME, 0x04,0x00,'t','e','s','t'}));            // string tag CT_NAME
  app(bytes({0x83,tag::CT_VERSION, 0x3c,0x00,0x00,0x00}));               // u32 tag CT_VERSION
  app(bytes({0x83,tag::CT_SERVER_FLAGS, 0x19,0x01,0x00,0x00}));          // u32 tag CT_SERVER_FLAGS
  // CT_EMULE_VERSION = (3<<24)|(2<<17)|(3<<10)|(3<<7) = 0x03040D80, 与 HELLO 通告的版本同源
  app(bytes({0x83,tag::CT_EMULE_VERSION, 0x80,0x0D,0x04,0x03}));         // u32 tag CT_EMULE_VERSION
  EXPECT_EQ(out, want);
}
// S1: server_flags 的默认值原来是 0, 而生产调用方(session/app 层)一个都不显式设置它 —— 服务器
// 据此把我们当远古 eDonkey 客户端(不发 zlib、改发老式 1 字节名 tag、不返 >4GiB 结果)。能力位必须
// 默认全开, 对照 aMule 登录固定发 CAPABLE_ZLIB|AUXPORT|NEWTAGS|UNICODE|LARGEFILES(我方对应位为
// srvflag::UTF8), 合起来正是 0x011d。
TEST(ServerMessages, LoginDefaultsAdvertiseServerCapabilities){
  LoginParams p;                                   // 刻意不设 server_flags: 复现生产路径
  EXPECT_TRUE(p.server_flags & srvflag::ZLIB);
  EXPECT_TRUE(p.server_flags & srvflag::NEWTAGS);
  EXPECT_TRUE(p.server_flags & srvflag::UTF8);
  EXPECT_TRUE(p.server_flags & srvflag::LARGEFILES);
  EXPECT_EQ(p.server_flags, 0x011Du);

  p.user_hash = *UserHash::from_hex("0123456789abcdeffedcba9876543210");
  p.nickname = "d";
  auto payload = encode_login(p);
  codec::ByteReader r(payload);
  (void)r.hash16(); (void)r.u32(); (void)r.u16();
  auto tags = codec::read_taglist(r, r.u32());
  ASSERT_TRUE(tags.has_value());
  ASSERT_EQ(tags->size(), 4u);
  EXPECT_EQ((*tags)[2].name_id, tag::CT_SERVER_FLAGS);
  EXPECT_EQ(std::get<std::uint64_t>((*tags)[2].value), 0x011Dull);
  EXPECT_EQ((*tags)[3].name_id, tag::CT_EMULE_VERSION);
  EXPECT_EQ(std::get<std::uint64_t>((*tags)[3].value), 0x03040D80ull);
}
TEST(ServerMessages, EncodeGetSources){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out = encode_get_sources(h, 100);
  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto s = bytes({100,0,0,0});
  want.insert(want.end(), s.begin(), s.end());
  EXPECT_EQ(out, want);
}
// B5: 文件 > 4GiB(0xFFFFFFFF)时, GETSOURCES 的 32 位 size 字段截断会环绕成一个很小的值,
// 导致服务器按错误的(极小)文件大小去查源。eD2k 大文件约定: 32 位 size 字段写 0,
// 紧跟真实的 64 位 size(而非把 size 截断塞进 32 位字段)。
TEST(ServerMessages, EncodeGetSourcesBeyond4GiBUses64BitSizeForm){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  const std::uint64_t large_size = 0x100000001ULL;              // 4GiB + 1 字节, 截断成 32 位会环绕成 1
  auto out = encode_get_sources(h, large_size);

  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto zero_field = bytes({0,0,0,0});                            // 32 位 size 字段固定写 0(大文件哨兵)
  want.insert(want.end(), zero_field.begin(), zero_field.end());
  auto size64 = bytes({1,0,0,0, 1,0,0,0});                       // 0x100000001 的小端 u64 编码, 紧跟真实的 64 位 size
  want.insert(want.end(), size64.begin(), size64.end());

  EXPECT_EQ(out, want);
  EXPECT_EQ(out.size(), 16u + 4u + 8u);                           // hash16 + u32(0) + u64(size) = 28 字节
  // 明确断言不会环绕成被截断的小值: 若仍是旧的 32 位截断实现, 第 17-20 字节会是 {1,0,0,0}(0x100000001 截断)
  std::vector<std::byte> wrapped_20_bytes = hex("00112233445566778899aabbccddeeff");
  auto wrapped_size = bytes({1,0,0,0});
  wrapped_20_bytes.insert(wrapped_20_bytes.end(), wrapped_size.begin(), wrapped_size.end());
  EXPECT_NE(out, wrapped_20_bytes);
}
// 边界: 恰好 0xFFFFFFFF(4GiB - 1 字节)可以无损塞进 32 位字段, 不需要 64 位扩展形式,
// 只有严格大于 0xFFFFFFFF 才切换到 64 位形式。
TEST(ServerMessages, EncodeGetSourcesAtUint32MaxStaysInCompact32BitForm){
  auto h = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  auto out = encode_get_sources(h, 0xFFFFFFFFULL);

  std::vector<std::byte> want = hex("00112233445566778899aabbccddeeff");
  auto s = bytes({0xFF,0xFF,0xFF,0xFF});
  want.insert(want.end(), s.begin(), s.end());
  EXPECT_EQ(out, want);
  EXPECT_EQ(out.size(), 16u + 4u);                                // 紧凑形式, 无 64 位扩展
}
TEST(ServerMessages, EncodeCallbackRequest){
  EXPECT_EQ(encode_callback_request(0x12345678), bytes({0x78,0x56,0x34,0x12}));
}
TEST(ServerMessages, EncodeGetServerList){
  EXPECT_EQ(op::GETSERVERLIST, 0x14u);
  EXPECT_EQ(op::SERVERLIST, 0x32u);
  EXPECT_TRUE(encode_get_server_list().empty());
}
// P0-1: 原期望(hash 后紧跟 tagcount, 外加一个 0x11 "AICH" 字符串 tag)把错误的线格式固化了 ——
// eMule/aMule 的 OFFERFILES 条目是 hash16 + u32 client_id + u16 port + u32 tagcount + taglist,
// 少了 id/port 服务器会把 tagcount 当 client_id、把首个 tag 的头 2 字节当 port, 整包解析失败;
// 且服务器的文件 tag 空间里根本没有 AICH 这一项。
// 故改为逐字节断言完整布局。
TEST(ServerMessages, EncodeOfferFilesWireLayoutHasClientIdAndPortBeforeTagcount){
  share::KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  f.name = "big.bin";
  f.size = 0x100000001ull;

  auto out = encode_offer_files(std::array<share::KnownFile, 1>{f});
  std::vector<std::byte> want;
  auto app=[&](const std::vector<std::byte>& b){ want.insert(want.end(), b.begin(), b.end()); };
  app(bytes({1,0,0,0}));                                     // 文件数 = 1
  app(hex("00112233445566778899aabbccddeeff"));              // hash16
  app(bytes({0xFB,0xFB,0xFB,0xFB}));                         // client_id: 完整文件哨兵 0xFBFBFBFB
  app(bytes({0xFB,0xFB}));                                   // port: 完整文件哨兵 0xFBFB
  app(bytes({2,0,0,0}));                                     // tagcount = 2(无 AICH tag)
  app(bytes({0x82,tag::FT_FILENAME, 0x07,0x00,'b','i','g','.','b','i','n'}));
  app(bytes({0x8B,tag::FT_FILESIZE, 1,0,0,0, 1,0,0,0}));     // >4GiB: UINT64 tag
  EXPECT_EQ(out, want);
}
TEST(ServerMessages, EncodeOfferFilesUsesCallerSuppliedClientIdAndPort){
  share::KnownFile f;
  f.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  f.name = "a.bin";
  f.size = 1;

  auto out = encode_offer_files(std::array<share::KnownFile, 1>{f}, 0x0A0B0C0Du, 4662);
  codec::ByteReader r(out);
  EXPECT_EQ(r.u32(), 1u);
  EXPECT_EQ(r.hash16(), f.hash);
  EXPECT_EQ(r.u32(), 0x0A0B0C0Du);
  EXPECT_EQ(r.u16(), 4662u);
  auto tags = codec::read_taglist(r, r.u32());
  ASSERT_TRUE(tags.has_value());
  ASSERT_EQ(tags->size(), 2u);
  EXPECT_TRUE(r.ok());
  EXPECT_EQ(r.remaining(), 0u);
}
TEST(ServerMessages, EncodeOfferFilesMultipleFilesPreservesCountAndOrder){
  share::KnownFile a;
  a.hash = *FileHash::from_hex("00112233445566778899aabbccddeeff");
  a.aich_root = *AICHHash::from_base32("A2IU2MP7W3D2Q3E2VJPHADW6T5S4HJE3");
  a.name = "a.bin";
  a.size = 1;
  share::KnownFile b;
  b.hash = *FileHash::from_hex("ffeeddccbbaa99887766554433221100");
  b.aich_root = *AICHHash::from_base32("CI2FM6EQUPY5GRRHUKFTKW6DBQ6TNNKZ");
  b.name = "b.bin";
  b.size = 2;

  std::array files{a, b};
  auto out = encode_offer_files(files);
  codec::ByteReader r(out);
  EXPECT_EQ(r.u32(), 2u);
  EXPECT_EQ(r.hash16(), a.hash);
  EXPECT_EQ(r.u32(), offerfile::COMPLETE_ID);
  EXPECT_EQ(r.u16(), offerfile::COMPLETE_PORT);
  auto tags_a = codec::read_taglist(r, r.u32());
  ASSERT_TRUE(tags_a.has_value());
  ASSERT_EQ(tags_a->size(), 2u);
  EXPECT_EQ(std::get<std::string>((*tags_a)[0].value), "a.bin");
  EXPECT_EQ(r.hash16(), b.hash);
  EXPECT_EQ(r.u32(), offerfile::COMPLETE_ID);
  EXPECT_EQ(r.u16(), offerfile::COMPLETE_PORT);
  auto tags_b = codec::read_taglist(r, r.u32());
  ASSERT_TRUE(tags_b.has_value());
  ASSERT_EQ(tags_b->size(), 2u);
  EXPECT_EQ(std::get<std::string>((*tags_b)[0].value), "b.bin");
  EXPECT_TRUE(r.ok());
  EXPECT_EQ(r.remaining(), 0u);
}
TEST(ServerMessages, EncodeSearchDelegates){
  SearchExpr k = Keyword{"foo"};
  EXPECT_EQ(encode_search(k), serialize_search(k));
}

TEST(ServerMessages, DecodeIdChangeHighId){
  auto out = decode_id_change(bytes({0,0,0,0x01, 0x19,0x01,0x00,0x00}));   // id=0x01000000, flags=0x0119
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->id, 0x01000000u);
  EXPECT_EQ(out->flags, 0x0119u);
  EXPECT_TRUE(out->high_id());
}
TEST(ServerMessages, DecodeIdChangeLowIdNoFlags){
  auto out = decode_id_change(bytes({5,0,0,0}));                            // id=5, 无 flags
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->id, 5u);
  EXPECT_EQ(out->flags, 0u);
  EXPECT_FALSE(out->high_id());
}
TEST(ServerMessages, DecodeIdChangeTruncated){
  EXPECT_FALSE(decode_id_change(bytes({1,2,3})).has_value());
}
TEST(ServerMessages, DecodeServerStatus){
  auto out = decode_server_status(bytes({16,0,0,0, 32,0,0,0}));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->users, 16u);
  EXPECT_EQ(out->files, 32u);
}
TEST(ServerMessages, DecodeServerMessage){
  auto out = decode_server_message(bytes({5,0,'h','e','l','l','o'}));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(*out, "hello");
}
TEST(ServerMessages, DecodeServerList){
  auto out = decode_server_list(bytes({2, 1,2,3,4, 0x34,0x12, 5,6,7,8, 0x78,0x56}));
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 2u);
  EXPECT_EQ((*out)[0].first.host(), 0x01020304u);
  EXPECT_EQ((*out)[0].second, 0x1234u);
  EXPECT_EQ((*out)[1].first.host(), 0x05060708u);
}
TEST(ServerMessages, DecodeCallbackRequested){
  auto out = decode_callback_requested(bytes({0x7F,0,0,1, 0x34,0x12}));
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->ip.host(), 0x7F000001u);
  EXPECT_EQ(out->port, 0x1234u);
}
TEST(ServerMessages, DecodeFoundSources){
  std::vector<std::byte> d = hex("00112233445566778899aabbccddeeff");
  d.push_back(std::byte(2));
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({0,0,0,0x01, 0x34,0x12});        // HighID 源
  app({5,0,0,0, 0x78,0x56});           // LowID 源
  auto out = decode_found_sources(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->sources.size(), 2u);
  EXPECT_FALSE(out->sources[0].low_id());
  EXPECT_TRUE(out->sources[1].low_id());
}
TEST(ServerMessages, DecodeSearchResult){
  std::vector<std::byte> d;
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({1,0,0,0});                                          // count=1
  auto h = hex("00112233445566778899aabbccddeeff");
  d.insert(d.end(), h.begin(), h.end());                   // hash
  app({0xAA,0xBB,0xCC,0xDD});                              // client_id
  app({0x34,0x12});                                         // port
  app({2,0,0,0});                                           // tagcount=2
  app({0x82,tag::FT_FILENAME, 0x03,0x00,'f','o','o'});     // string tag "foo"
  app({0x83,tag::FT_FILESIZE, 100,0,0,0});                 // u32 tag size=100
  auto out = decode_search_result(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 1u);
  EXPECT_EQ((*out)[0].name, "foo");
  EXPECT_EQ((*out)[0].size, 100u);
  EXPECT_EQ((*out)[0].client_id, 0xDDCCBBAAu);
  EXPECT_EQ((*out)[0].tags.size(), 2u);
}
// P2: >4GiB 的结果服务器拆成 FT_FILESIZE(低 32 位) + FT_FILESIZE_HI(高 32 位)两个 u32 tag,
// 只认 0x02 会把 5GiB 读成 1GiB(模 4GiB 截断), 用户据此建的任务分 part/校验全错。
// 解码侧必须把 FT_FILESIZE_HI 左移 32 位并进 FT_FILESIZE 才得到真实大小。
TEST(ServerMessages, DecodeSearchResultCombinesFileSizeHi){
  std::vector<std::byte> d;
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({1,0,0,0});                                          // count=1
  auto h = hex("00112233445566778899aabbccddeeff");
  d.insert(d.end(), h.begin(), h.end());
  app({0xAA,0xBB,0xCC,0xDD});                              // client_id
  app({0x34,0x12});                                        // port
  app({3,0,0,0});                                          // tagcount=3
  app({0x82,tag::FT_FILENAME, 0x03,0x00,'b','i','g'});
  app({0x83,tag::FT_FILESIZE, 0x00,0x00,0x00,0x40});       // 低 32 位 = 0x40000000 (1GiB)
  app({0x83,tag::FT_FILESIZE_HI, 0x01,0x00,0x00,0x00});    // 高 32 位 = 1
  auto out = decode_search_result(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 1u);
  EXPECT_EQ((*out)[0].size, 0x140000000ull);               // 5GiB, 不是被截断的 1GiB
  EXPECT_NE((*out)[0].size, 0x40000000ull);
}
// 无 FT_FILESIZE_HI 时 UINT64 形式的 FT_FILESIZE 仍原样取用(不能被高位合成逻辑破坏)
TEST(ServerMessages, DecodeSearchResultUint64FileSizeWithoutHiTag){
  std::vector<std::byte> d;
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({1,0,0,0});
  auto h = hex("00112233445566778899aabbccddeeff");
  d.insert(d.end(), h.begin(), h.end());
  app({0,0,0,0});
  app({0,0});
  app({1,0,0,0});                                          // tagcount=1
  app({0x8B,tag::FT_FILESIZE, 0,0,0,0x40, 1,0,0,0});       // UINT64 tag = 0x140000000
  auto out = decode_search_result(d);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->size(), 1u);
  EXPECT_EQ((*out)[0].size, 0x140000000ull);
}
TEST(ServerMessages, DecodeSearchResultTruncated){
  EXPECT_FALSE(decode_search_result(bytes({1,0,0,0, 0,0,0})).has_value());
}
TEST(ServerMessages, LoginRoundTrip){
  LoginParams p;
  p.user_hash = *UserHash::from_hex("0123456789abcdeffedcba9876543210");
  p.client_port = 4662; p.nickname = "rt"; p.version = 0x3C;
  p.server_flags = srvflag::ZLIB|srvflag::UTF8;
  auto payload = encode_login(p);
  codec::ByteReader r(payload);
  (void)r.hash16(); (void)r.u32(); (void)r.u16();
  auto tags = codec::read_taglist(r, r.u32());
  ASSERT_TRUE(tags.has_value());
  ASSERT_EQ(tags->size(), 4u);      // CT_NAME/CT_VERSION/CT_SERVER_FLAGS/CT_EMULE_VERSION
  EXPECT_EQ(std::get<std::string>((*tags)[0].value), "rt");
}

TEST(ServerMessages, DecodeServerIdent){
  std::vector<std::byte> d = hex("00112233445566778899aabbccddeeff");   // MD4Hash(16)
  auto app=[&](std::initializer_list<int> xs){ for(int x:xs) d.push_back(std::byte(x)); };
  app({0x7F,0,0,1});                                                       // ip 127.0.0.1 线序 (a.b.c.d)
  app({0x34,0x12});                                                        // port 0x1234 LE
  app({2,0,0,0});                                                          // tagcount = 2
  app({0x82,tag::ST_SERVERNAME,  0x04,0x00,'n','a','m','e'});             // string tag "name"
  app({0x82,tag::ST_DESCRIPTION, 0x04,0x00,'d','e','s','c'});             // string tag "desc"
  auto out = decode_server_ident(d);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(out->hash, *MD4Hash::from_hex("00112233445566778899aabbccddeeff"));
  EXPECT_EQ(out->ip.host(), 0x7F000001u);
  EXPECT_EQ(out->port, 0x1234u);
  EXPECT_EQ(out->name, "name");
  EXPECT_EQ(out->description, "desc");
}
