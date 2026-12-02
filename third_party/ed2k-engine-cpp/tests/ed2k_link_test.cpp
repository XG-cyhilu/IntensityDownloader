#include <gtest/gtest.h>
#include <array>
#include <string>
#include "ed2k/link/ed2k_link.hpp"
using namespace ed2k;
TEST(Link, ParseFileLink){
  auto r=parse_link("ed2k://|file|test.bin|12345|31d6cfe0d16ae931b73c59d7e0c089c0|/");
  ASSERT_TRUE(r.has_value());
  auto* f=std::get_if<Ed2kFileLink>(&*r); ASSERT_NE(f,nullptr);
  EXPECT_EQ(f->name,"test.bin"); EXPECT_EQ(f->size,12345u);
  EXPECT_EQ(f->hash.to_hex(),"31d6cfe0d16ae931b73c59d7e0c089c0");
}
TEST(Link, FileLinkRoundTrip){
  Ed2kFileLink f; f.name="a b.dat"; f.size=9728000;
  f.hash=*FileHash::from_hex("4127a47867b6110f0f86f2d9845fb374");
  auto s=to_string(f);
  auto r=parse_link(s); ASSERT_TRUE(r.has_value());
  auto* g=std::get_if<Ed2kFileLink>(&*r); ASSERT_NE(g,nullptr);
  EXPECT_EQ(g->name,f.name); EXPECT_EQ(g->size,f.size); EXPECT_EQ(g->hash,f.hash);
}
TEST(Link, ParseServerLink){
  auto r=parse_link("ed2k://|server|192.168.0.1|4661|/");
  ASSERT_TRUE(r.has_value());
  auto* s=std::get_if<ServerLink>(&*r); ASSERT_NE(s,nullptr);
  EXPECT_EQ(s->ip.to_dotted(),"192.168.0.1"); EXPECT_EQ(s->port,4661);
}
TEST(Link, RejectsMalformed){
  EXPECT_FALSE(parse_link("http://x").has_value());
  EXPECT_FALSE(parse_link("ed2k://|file|onlyname|/").has_value());
}

namespace {
const Ed2kFileLink* as_file(const tl::expected<Ed2kLink,std::error_code>& r){
  if(!r) return nullptr;
  return std::get_if<Ed2kFileLink>(&*r);
}
}

// eMule "复制含源的 ED2K 链接" 产出的形态。冷门文件的链接内嵌源常常是**唯一**可用源(服务器/Kad
// 查无结果), 此前整段被忽略, 任务永远停在 0 源。
TEST(Link, ParsesSourcesSegment){
  auto r=parse_link("ed2k://|file|movie.avi|733278208|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|"
                    "sources,80.5.1.2:4662,10.0.0.7:5000|/");
  auto* f=as_file(r); ASSERT_NE(f,nullptr);
  ASSERT_EQ(f->peer_sources.size(), 2u);
  EXPECT_EQ(f->peer_sources[0], "80.5.1.2:4662");
  EXPECT_EQ(f->peer_sources[1], "10.0.0.7:5000");
  EXPECT_TRUE(f->sources.empty());          // "s=" 是另一回事(HTTP 源 URL), 不能混进同一个表
}
// 可选的 :cryptopts[:userhash] 后缀要被接受(校验后丢弃, 下游用不上); 单条坏源只跳过自己 ——
// 源之间彼此独立, 不像 p= 那样会错位, "9 个好源 + 1 个坏源"的链接必须仍然可用。
TEST(Link, SourcesSegmentTolerantPerEntry){
  auto r=parse_link("ed2k://|file|x.bin|100|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|"
                    "sources,1.2.3.4:4662:0:31d6cfe0d16ae931b73c59d7e0c089c0,"
                    "1.2.3.5:notaport,1.2.3.6:0,1.2.3.7:99999,nohostport,5.6.7.8:4663|/");
  auto* f=as_file(r); ASSERT_NE(f,nullptr);
  ASSERT_EQ(f->peer_sources.size(), 2u);
  EXPECT_EQ(f->peer_sources[0], "1.2.3.4:4662");   // cryptopts/userhash 已剥离
  EXPECT_EQ(f->peer_sources[1], "5.6.7.8:4663");
}

// 从浏览器/网页复制的链接整条是 URL 编码的, 竖线成了 %7C; 此前整条被判 malformed_link 拒收。
// 顺带: 文件名里的 %20 之类必须解码, 否则会生成 'a%20b.mkv' 这种错误文件名。
// 分两步: 整条链接先做前缀归一化(把 %7C 还原成分隔符), 再对 name 段单独 percent-decode 并拒收空名。
TEST(Link, AcceptsPercentEncodedLinkAndDecodesName){
  auto r=parse_link("ed2k://%7Cfile%7CMy%20Movie%20%5B2024%5D.mkv%7C733278208"
                    "%7C3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a%7C/");
  auto* f=as_file(r); ASSERT_NE(f,nullptr);
  EXPECT_EQ(f->name, "My Movie [2024].mkv");
  EXPECT_EQ(f->size, 733278208u);
}
TEST(Link, DecodesNameInPlainLink){
  auto r=parse_link("ed2k://|file|a%20b%2Bc.mkv|1|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|/");
  auto* f=as_file(r); ASSERT_NE(f,nullptr);
  EXPECT_EQ(f->name, "a b+c.mkv");
}
// 解码之后才需要消毒: 编码形态下 '/'、'\\'、控制字符落不到文件名里, 一旦解码 "%2E%2E%2F" 就是
// 真的 "../"。故文件名消毒必须发生在解码**之后**。
TEST(Link, SanitizesDecodedNameAndRejectsEmpty){
  auto r=parse_link("ed2k://|file|%2E%2E%2Fetc%2Fpasswd|1|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|/");
  auto* f=as_file(r); ASSERT_NE(f,nullptr);
  EXPECT_EQ(f->name, ".._etc_passwd");
  EXPECT_FALSE(parse_link("ed2k://|file||1|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|/").has_value());
}

// p= 是按 part 序号排列的列表, 位置即语义: 静默跳过坏项会让其后所有 part 的下标整体前移, 得到
// 一份与文件不对应的 hashset —— 比没有 hashset 更危险。任一项非法即整段作废。
TEST(Link, PartHashListIsAllOrNothing){
  const std::string good_a="4127a47867b6110f0f86f2d9845fb374";
  const std::string good_b="31d6cfe0d16ae931b73c59d7e0c089c0";
  auto ok=parse_link("ed2k://|file|x.bin|19456000|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|"
                     "p="+good_a+":"+good_b+"|/");
  auto* f=as_file(ok); ASSERT_NE(f,nullptr);
  ASSERT_EQ(f->part_hashes.size(), 2u);
  EXPECT_EQ(f->part_hashes[0].to_hex(), good_a);
  EXPECT_EQ(f->part_hashes[1].to_hex(), good_b);

  // 中间一项坏掉: 旧行为是留下一份少一项、下标全错的 hashset; 现在整段作废。
  auto broken=parse_link("ed2k://|file|x.bin|19456000|3b0f1e1c0a5e2d4c6b8a9f0e1d2c3b4a|"
                         "p="+good_a+":zzzz:"+good_b+"|/");
  auto* g=as_file(broken); ASSERT_NE(g,nullptr);
  EXPECT_TRUE(g->part_hashes.empty());
}

// to_string 此前既不输出 p= 也不编码文件名: 导出/分享链接丢整份 hashset, 名字含 '|' 或空格时
// 产出的链接谁也解析不回来。to_string 必须是 parse_link 的逆运算。
TEST(Link, ToStringEmitsPartHashesAndEncodesName){
  Ed2kFileLink f; f.name="a b|c.dat"; f.size=19456000;
  f.hash=*FileHash::from_hex("4127a47867b6110f0f86f2d9845fb374");
  f.part_hashes={*PartHash::from_hex("4127a47867b6110f0f86f2d9845fb374"),
                 *PartHash::from_hex("31d6cfe0d16ae931b73c59d7e0c089c0")};
  std::array<std::byte,20> aich_raw{}; for(int i=0;i<20;++i) aich_raw[i]=std::byte(i+3);
  f.aich=AICHHash::from_bytes(aich_raw);
  f.peer_sources={"80.5.1.2:4662"};

  auto s=to_string(f);
  EXPECT_NE(s.find("|p=4127a47867b6110f0f86f2d9845fb374:31d6cfe0d16ae931b73c59d7e0c089c0|"),
            std::string::npos);
  EXPECT_NE(s.find("|sources,80.5.1.2:4662|"), std::string::npos);
  EXPECT_EQ(s.find("a b|c.dat"), std::string::npos);      // 裸名字不能出现在链接里

  auto r=parse_link(s);
  auto* g=as_file(r); ASSERT_NE(g,nullptr);
  EXPECT_EQ(g->name, f.name);                              // '|' 与空格都原样回来
  EXPECT_EQ(g->size, f.size);
  EXPECT_EQ(g->hash, f.hash);
  EXPECT_EQ(g->part_hashes, f.part_hashes);
  ASSERT_TRUE(g->aich.has_value());
  EXPECT_EQ(g->aich->bytes(), aich_raw);
  EXPECT_EQ(g->peer_sources, f.peer_sources);
}
