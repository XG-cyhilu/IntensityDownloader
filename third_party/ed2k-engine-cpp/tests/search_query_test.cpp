#include <gtest/gtest.h>
#include "ed2k/server/search_query.hpp"
using namespace ed2k::server;
static std::vector<std::byte> bytes(std::initializer_list<int> xs){
  std::vector<std::byte> v; for(int x:xs) v.push_back(std::byte(x)); return v;
}
TEST(SearchQuery, KeywordLeaf){
  SearchExpr k = Keyword{"foo"};
  EXPECT_EQ(serialize_search(k), bytes({0x01, 0x03,0x00, 'f','o','o'}));  // 0x01 + u16(3) + "foo"
}
TEST(SearchQuery, TypeIsLeaf){
  SearchExpr t = TypeIs{FileType::Audio};
  EXPECT_EQ(serialize_search(t), bytes({0x02, 0x05,0x00,'A','u','d','i','o', 0x01,0x00, tag::FT_FILETYPE}));
}
TEST(SearchQuery, ExtensionIsLeaf){
  SearchExpr e = ExtensionIs{"mp3"};
  EXPECT_EQ(serialize_search(e), bytes({0x02, 0x03,0x00,'m','p','3', 0x01,0x00, tag::FT_FILEFORMAT}));
}
TEST(SearchQuery, SizeAtLeastLeaf){
  SearchExpr s = SizeAtLeast{100};
  // 0x03 + u32(100) + GREATER(1) + u16(1) + FT_FILESIZE(0x02)
  EXPECT_EQ(serialize_search(s), bytes({0x03, 100,0,0,0, searchop::GREATER, 0x01,0x00, tag::FT_FILESIZE}));
}
TEST(SearchQuery, SizeAtMostLeaf){
  SearchExpr s = SizeAtMost{200};
  EXPECT_EQ(serialize_search(s), bytes({0x03, 200,0,0,0, searchop::LESS, 0x01,0x00, tag::FT_FILESIZE}));
}
// P3: 数值约束原来一律 0x03 + static_cast<uint32_t>, 那是取模而非饱和 —— "大小 ≥ 5GiB"
// (0x140000000)会被发成 "≥ 1GiB"(0x40000000), "≤ 5GiB" 更会漏掉 1~5GiB 的全部结果。
// 超 u32 时改用 ED2Kv2 的 0x08 + u64 形式(我方登录固定通告 NEWTAGS|LARGEFILES)。
TEST(SearchQuery, SizeAtLeastBeyond4GiBUses64BitNumericForm){
  SearchExpr s = SizeAtLeast{0x140000000ull};                 // 5GiB
  // 0x08 + u64(0x140000000) + GREATER + u16(1) + FT_FILESIZE
  EXPECT_EQ(serialize_search(s), bytes({0x08, 0x00,0x00,0x00,0x40,0x01,0x00,0x00,0x00,
                                        searchop::GREATER, 0x01,0x00, tag::FT_FILESIZE}));
  // 旧的截断形式会把 5GiB 发成 1GiB
  EXPECT_NE(serialize_search(s), bytes({0x03, 0x00,0x00,0x00,0x40,
                                        searchop::GREATER, 0x01,0x00, tag::FT_FILESIZE}));
}
TEST(SearchQuery, SizeAtMostBeyond4GiBUses64BitNumericForm){
  SearchExpr s = SizeAtMost{0x140000000ull};
  EXPECT_EQ(serialize_search(s), bytes({0x08, 0x00,0x00,0x00,0x40,0x01,0x00,0x00,0x00,
                                        searchop::LESS, 0x01,0x00, tag::FT_FILESIZE}));
}
// 边界: 恰好 0xFFFFFFFF 仍能无损塞进 32 位, 保持紧凑的 0x03 形式(与老服务器兼容)
TEST(SearchQuery, SizeAtUint32MaxStaysIn32BitNumericForm){
  SearchExpr s = SizeAtLeast{0xFFFFFFFFull};
  EXPECT_EQ(serialize_search(s), bytes({0x03, 0xFF,0xFF,0xFF,0xFF,
                                        searchop::GREATER, 0x01,0x00, tag::FT_FILESIZE}));
}
TEST(SearchQuery, AvailAtLeastLeaf){
  SearchExpr s = AvailAtLeast{5};
  EXPECT_EQ(serialize_search(s), bytes({0x03, 5,0,0,0, searchop::GREATER, 0x01,0x00, tag::FT_SOURCES}));
}
TEST(SearchQuery, AndTree){
  SearchExpr e = Keyword{"a"} & Keyword{"b"};
  // 0x00 AND(0x00) + [0x01 01 00 'a'] + [0x01 01 00 'b']
  EXPECT_EQ(serialize_search(e), bytes({0x00,0x00, 0x01,0x01,0x00,'a', 0x01,0x01,0x00,'b'}));
}
TEST(SearchQuery, OrTree){
  SearchExpr e = Keyword{"a"} | Keyword{"b"};
  EXPECT_EQ(serialize_search(e), bytes({0x00,0x01, 0x01,0x01,0x00,'a', 0x01,0x01,0x00,'b'}));
}
TEST(SearchQuery, AndNotTree){
  SearchExpr e = and_not(Keyword{"a"}, Keyword{"b"});
  EXPECT_EQ(serialize_search(e), bytes({0x00,0x02, 0x01,0x01,0x00,'a', 0x01,0x01,0x00,'b'}));
}
TEST(SearchQuery, NestedTree){
  // (a AND b) OR c
  SearchExpr e = (Keyword{"a"} & Keyword{"b"}) | Keyword{"c"};
  EXPECT_EQ(serialize_search(e),
    bytes({0x00,0x01,                              // OR
           0x00,0x00, 0x01,0x01,0x00,'a', 0x01,0x01,0x00,'b',  // AND(a,b)
           0x01,0x01,0x00,'c'}));                  // keyword c
}
TEST(SearchQuery, ParseSingleKeyword){
  // 单 token: 与直接构造 Keyword 序列化一致
  EXPECT_EQ(serialize_search(parse_keyword_query("windows")),
            serialize_search(SearchExpr(Keyword{"windows"})));
}
TEST(SearchQuery, ParseSpaceSeparatedAnds){
  // "windows 10" -> Keyword(windows) AND Keyword(10)
  EXPECT_EQ(serialize_search(parse_keyword_query("windows 10")),
            bytes({0x00,0x00, 0x01,0x07,0x00,'w','i','n','d','o','w','s', 0x01,0x02,0x00,'1','0'}));
}
TEST(SearchQuery, ParseUnderscoreSeparated){
  // 下划线同样是分隔符: "windows_10" 与 "windows 10" 等价
  EXPECT_EQ(serialize_search(parse_keyword_query("windows_10")),
            serialize_search(parse_keyword_query("windows 10")));
}
TEST(SearchQuery, ParseCollapsesConsecutiveDelims){
  // 连续/首尾分隔符不产生空 token
  EXPECT_EQ(serialize_search(parse_keyword_query("  a . b  ")),
            bytes({0x00,0x00, 0x01,0x01,0x00,'a', 0x01,0x01,0x00,'b'}));
}
TEST(SearchQuery, ParseAllDelimsFallsBackToWholeString){
  // 全是分隔符(无有效 token): 回退为整串单 Keyword, 不抛异常/不产生空表达式
  EXPECT_EQ(serialize_search(parse_keyword_query("___")),
            serialize_search(SearchExpr(Keyword{"___"})));
}
