#pragma once
#include <cstdint>
#include <string_view>
namespace ed2k::server {

// Opcodes (cross-referenced with aMule Client2Server/TCP.h OP_ClientToServerTCP, byte-level locked)
namespace op {
constexpr std::uint8_t LOGINREQUEST     = 0x01;
constexpr std::uint8_t REJECT            = 0x05;
constexpr std::uint8_t GETSERVERLIST     = 0x14;
constexpr std::uint8_t OFFERFILES        = 0x15;
constexpr std::uint8_t SEARCHREQUEST     = 0x16;
constexpr std::uint8_t GETSOURCES        = 0x19;
constexpr std::uint8_t CALLBACKREQUEST   = 0x1C;
constexpr std::uint8_t QUERYMORERESULTS  = 0x21;  // 请求上一次搜索的下一批结果(无 payload)
constexpr std::uint8_t SERVERLIST        = 0x32;
constexpr std::uint8_t SEARCHRESULT      = 0x33;
constexpr std::uint8_t SERVERSTATUS      = 0x34;
constexpr std::uint8_t CALLBACKREQUESTED = 0x35;
constexpr std::uint8_t SERVERMESSAGE     = 0x38;
constexpr std::uint8_t IDCHANGE          = 0x40;
constexpr std::uint8_t SERVERIDENT       = 0x41;
constexpr std::uint8_t FOUNDSOURCES      = 0x42;
constexpr std::uint8_t NONE              = 0xFF;   // pump_until sentinel: no target opcode
}

// Tag IDs (cross-referenced with aMule ClientTags.h / FileTags.h / ServerTags.h, byte-level locked)
namespace tag {
constexpr std::uint8_t CT_NAME          = 0x01;
constexpr std::uint8_t CT_PORT          = 0x0F;
constexpr std::uint8_t CT_VERSION       = 0x11;
constexpr std::uint8_t CT_SERVER_FLAGS  = 0x20;
constexpr std::uint8_t CT_EMULE_VERSION = 0xFB;    // eMule 版式版本号(aMule ClientTags.h 同值)
constexpr std::uint8_t FT_FILENAME      = 0x01;
constexpr std::uint8_t FT_FILESIZE      = 0x02;
constexpr std::uint8_t FT_FILETYPE      = 0x03;
constexpr std::uint8_t FT_FILEFORMAT    = 0x04;
constexpr std::uint8_t FT_FILESIZE_HI   = 0x3A;    // >4GiB 时大小的高 32 位(aMule FileTags.h 同值)
constexpr std::uint8_t FT_SOURCES       = 0x15;
constexpr std::uint8_t FT_COMPLETE_SOURCES = 0x30;  // 完整源数(aMule FileTags.h 同值)
constexpr std::uint8_t ST_SERVERNAME    = 0x01;
constexpr std::uint8_t ST_DESCRIPTION   = 0x0B;
}

// CT_SERVER_FLAGS capability bits (cross-ref aMule SRVCAP_*; same bit values as IDCHANGE flags)
namespace srvflag {
constexpr std::uint32_t ZLIB       = 0x0001;
constexpr std::uint32_t AUXPORT    = 0x0004;
constexpr std::uint32_t NEWTAGS    = 0x0008;
// 名字**刻意不叫 UNICODE**(aMule 那边是 SRVCAP_UNICODE): Windows SDK 用 UNICODE 当编译期开关宏,
// Qt 与绝大多数 Windows 工程都会定义它, 于是这一行会被预处理器展开成
// `constexpr std::uint32_t = 0x0010;` 直接语法错误。公开头里出现与常见平台宏同名的标识符, 等于
// 强迫每个消费方放弃一个标准宏(下游 GDownload 就曾被迫在整个目标上禁用 UNICODE/_UNICODE)。
// UTF8 同时也是 eMule 对 UDP 侧同一能力位的叫法(SRV_UDPFLG_SUPPORTUTF8), 见 udpflag::UTF8。
constexpr std::uint32_t UTF8       = 0x0010;
constexpr std::uint32_t LARGEFILES = 0x0100;
}

// OP_OFFERFILES 每条目 hash 之后的 id/port 字段。eMule 的惯例是: 对支持压缩的服务器不发真实
// 端点, 而是用哨兵值表明"完整文件"/"部分文件"(服务器据此把我们记成完整源还是部分源);
// 对老服务器才填登录拿到的真实 client_id/tcp_port。
// 线格式固定: hash16 之后紧跟 u32 id + u16 port; 填真实端点时 HighID 传登录拿到的 id/port,
// LowID 两个字段都传 0(LowID 的 id 出了本服务器就没有意义, 监听端口对外也不可达)。
namespace offerfile {
constexpr std::uint32_t COMPLETE_ID   = 0xFBFBFBFBu;
constexpr std::uint16_t COMPLETE_PORT = 0xFBFBu;
constexpr std::uint32_t PARTIAL_ID    = 0xFCFCFCFCu;
constexpr std::uint16_t PARTIAL_PORT  = 0xFCFCu;
}

// Numeric meta comparison operators (cross-ref aMule ED2K_SEARCH_OP_*)
namespace searchop {
constexpr std::uint8_t EQUAL         = 0;
constexpr std::uint8_t GREATER       = 1;
constexpr std::uint8_t LESS          = 2;
constexpr std::uint8_t GREATER_EQUAL = 3;
constexpr std::uint8_t LESS_EQUAL    = 4;
constexpr std::uint8_t NOTEQUAL      = 5;
}

// File types (cross-ref eMule ED2KFTSTR_*)
enum class FileType { Any, Audio, Video, Image, Program, Document, Archive, CdImage };
inline std::string_view filetype_string(FileType t){
  switch(t){
    case FileType::Audio:    return "Audio";
    case FileType::Video:    return "Video";
    case FileType::Image:    return "Image";
    case FileType::Program:  return "Pro";
    case FileType::Document: return "Doc";
    case FileType::Archive:  return "Arc";
    case FileType::CdImage:  return "Iso";
    case FileType::Any:      break;
  }
  return "";
}
}
