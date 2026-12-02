#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <array>
#include <utility>
#include <vector>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/peer/c2c_opcodes.hpp"
#include "ed2k/server/opcodes.hpp"   // tag::CT_NAME/CT_VERSION
namespace ed2k::peer {

struct HelloInfo {
  UserHash user_hash;
  std::uint32_t client_id = 0;
  std::uint16_t port = 0;
  // F4: 我方 C2C UDP(排队 reask)端口, 经 HELLO/HELLOANSWER 的 CT_EMULE_UDPPORTS tag 通告
  // (aMule SendHelloTypePacket 无条件写入)。0 = 未启用/未绑定, 对端优雅退化为纯 TCP 被动。
  std::uint16_t udp_port = 0;
  std::string nickname;
  std::uint32_t version = 0x3C;
  std::optional<IPv4> server_ip;
  std::optional<std::uint16_t> server_port;
  bool supports_obfuscation = false;
  bool requests_obfuscation = false;
  bool requires_obfuscation = false;
  bool supports_aich = false;
  bool supports_compression = true;
  std::uint32_t source_exchange_version = 0;
  bool supports_comments = false;
  bool supports_multipacket = false;
  bool supports_source_exchange2 = false;
  bool supports_ext_multipacket = false;
  bool supports_large_files = false;
};

enum class ClientSoftware : std::uint32_t {
  EMule = 0,
  AMule = 3,
  Lphant = 0x14,
  Unknown = 0x36,
};

struct MuleInfo {
  std::uint8_t version = 0x3C;
  std::uint8_t protocol_version = 0x01;
  bool compression = true;
  std::uint32_t udp_version = 4;
  std::uint16_t udp_port = 0;
  // SX1 如实通告 0: 全库没有 OP_REQUESTSOURCES(0x81)/OP_ANSWERSOURCES(0x82) 的编解码, 上传侧只
  // 答 SX2(0x83), 下载侧也只发 SX2。要源这条腿不受影响 —— 对端选版本时先看 misc_options2 第 10
  // 位的 SX2(aMule CPartFile::CreateSrcInfoPacket 里 SupportsSourceExchange2() 为真就走 SX2,
  // 只有它为假才回落到 SX1 版本), 代价只是纯 SX1 的老客户端不再向我们要源。与
  // c2c_messages.cpp misc_options1 里的 source_exchange 是同一件事的两个通告口, 必须同为 0。
  std::uint32_t source_exchange_version = 0;
  bool comments = true;
  // **必须保持 0**: 理由见 c2c_messages.cpp misc_options1 里 extended_requests 的长注释(裸 16
  // 字节 OP_SETREQFILEID + multipacket 解析器不跳过 0x58 子操作后的附加 part status)。这个默认值
  // 与 HELLO 的 misc_options1、下载侧 default_mule_info 是同一个不变量的三个出口 —— 上传侧
  // EMULEINFOANSWER 用的正是默认构造的 MuleInfo, 默认值本身就是不变量的一部分。
  std::uint32_t extended_requests_version = 0;
  // ET_FEATURES 低 2 位在 eMule 语义里是 **SecureIdent 版本**。全库不存在 OP_SECIDENTSTATE/
  // PUBLICKEY/SIGNATURE(0x85/0x86/0x87) 的任何处理, HELLO 的 misc_options1 里 secure_ident 也
  // 写死 0, 故如实通告 0(这两位就是 secureIdent 版本 & 0x03, 不支持即 0)。
  // 通告 3 会让对端(EMULEINFO 晚于 HELLO 处理, 覆盖 HELLO 的 0)把我们标成 SupportSecIdent=3
  // 并发起安全识别, 我方永不应答 → 对端记
  // IS_IDFAILED, 我们挣到的上传信用加成全部作废。
  std::uint32_t features = 0;
  std::uint32_t compatible_client = static_cast<std::uint32_t>(ClientSoftware::AMule);
  std::string mod_version;
  std::string os_info;

  ClientSoftware client_software() const;
  // ET_FEATURES 低 2 位 = SecIdent 版本。此前这个 getter 名为 supports_obfuscation() —— 位读错了
  // 对象: 混淆能力在 CT_EMULE_MISCOPTIONS2 的 bit7-9(见 decode_hello_answer), 与 ET_FEATURES 无关。
  std::uint32_t secure_ident_version() const { return features & 0x03u; }
  bool supports_preview() const { return (features & 0x80u) != 0; }
};

// C2C encoding: returns payload (caller sets opcode on net::Packet)
// aMule wire format (BYTE-COMPARE locked from BaseClient.cpp SendHelloPacket/SendHelloAnswer/SendHelloTypePacket):
//   - OP_HELLO     payload = [0x10 hashsize][hash:16][client_id:4][port:2][tagcount:4][tags][server_ip:4 BE][server_port:2]
//   - OP_HELLOANSWER payload = [hash:16][client_id:4][port:2][tagcount:4][tags][server_ip:4 BE][server_port:2]   (no 0x10 prefix)
// HELLO has one extra 0x10 prefix byte compared to HELLOANSWER; both bodies end with server_ip+server_port (0/0 if not connected).
// Send OP_HELLO via encode_hello_packet; send OP_HELLOANSWER via encode_hello. Decode likewise (decode_hello / decode_hello_answer).
std::vector<std::byte> encode_hello(const HelloInfo&);          // HELLOANSWER body (no 0x10 prefix) / HELLO body
std::vector<std::byte> encode_hello_packet(const HelloInfo&);   // OP_HELLO payload = [0x10] + encode_hello(h)
std::vector<std::byte> encode_mule_info(const MuleInfo&);
std::vector<std::byte> encode_set_req_file(const FileHash&);
std::vector<std::byte> encode_hashset_request(const FileHash&);
std::vector<std::byte> encode_request_filename(const FileHash&);
tl::expected<FileHash,std::error_code> decode_file_hash_request(std::span<const std::byte>);
std::vector<std::byte> encode_req_filename_answer(const FileHash&, std::string_view name);
std::vector<std::byte> encode_file_status(const FileHash&, std::span<const bool> parts);
std::vector<std::byte> encode_hashset_answer(const FileHash&, std::span<const PartHash> part_hashes);
std::vector<std::byte> encode_start_upload(const FileHash&);
std::vector<std::byte> encode_queue_ranking(std::uint16_t rank);
std::vector<std::byte> encode_reask_file_ping(const FileHash&);
// UDP OP_REASKACK。v<=3 形式是裸 u16 排名; v4 形式(我们在 HELLO/EMULEINFO 通告 ET_UDPVER=4, 对端
// 就按 v4 解析我们的应答)前置一段 part 状态 —— 见 c2c_messages.cpp 的 aMule 对照注释。
std::vector<std::byte> encode_reask_ack(std::uint16_t rank);
std::vector<std::byte> encode_reask_ack_v4(const std::vector<bool>& parts, std::uint16_t rank);
// 自适应解析(v4 前置 part 状态 / v<=3 裸排名), 供 reask_source 使用。
tl::expected<std::uint16_t,std::error_code> decode_reask_ack(std::span<const std::byte>);
std::vector<std::byte> encode_request_parts(const FileHash&, std::array<std::uint32_t,3> starts, std::array<std::uint32_t,3> ends);
struct RequestParts { FileHash hash; std::array<std::uint64_t,3> starts{}, ends{}; };
tl::expected<RequestParts,std::error_code> decode_request_parts(std::span<const std::byte>);
std::vector<std::byte> encode_sending_part(const FileHash&, std::uint64_t start, std::span<const std::byte> data);
std::vector<std::byte> encode_compressed_part(const FileHash&, std::uint64_t start, std::span<const std::byte> data);
std::vector<std::byte> encode_end_of_download(const FileHash&);
std::vector<std::byte> encode_cancel_transfer();

// S2C structures
struct FileStatus { FileHash hash; std::vector<bool> parts; };
struct FileNameAnswer { FileHash hash; std::string name; };
struct Block { FileHash hash; std::uint64_t start=0, end=0; std::vector<std::byte> data; };
struct SharedFileEntry { FileHash hash; std::uint32_t client_id=0; std::uint16_t port=0; };
struct PeerSource {
  std::uint32_t client_id=0;
  std::uint16_t port=0;
  std::uint32_t server_ip=0;
  std::uint16_t server_port=0;
  UserHash user_hash;
  std::uint8_t crypt_options=0;
  auto operator<=>(const PeerSource&) const = default;
};
// 独立 OP_REQUESTSOURCES2 的载荷 = [version:1][options:2][hash:16]。请求里的 version 是**对端
// 自身的 SOURCEEXCHANGE2 上限**, 应答方必须按 min(requested, 自身上限) 选择应答布局 —— 否则
// 上限为 2/3 的对端会按包内 version 校验条目宽度后整包丢弃我们的答复(对照 aMule
// PartFile.cpp:2959-2984, 以及本文件 decode_answer_sources2 的同款校验)。
// version=0 = 请求里根本没有版本字段(只有裸 16 字节 hash 的旧式请求), 由应答方按自身上限决定。
struct SourceExchangeRequest { FileHash hash; std::uint8_t version=0; std::uint16_t options=0; };
struct SourceExchangeAnswer { std::uint8_t version=0; FileHash hash; std::vector<PeerSource> sources; };
struct FileDesc { std::uint8_t rating=0; std::string comment; };
struct PreviewAnswer { FileHash hash; std::vector<std::vector<std::byte>> frames; };
struct CompressedPartSegment {
  FileHash hash;
  std::uint64_t start = 0;
  std::uint32_t compressed_size = 0;
  std::vector<std::byte> data;
};

tl::expected<HelloInfo,std::error_code>          decode_hello(std::span<const std::byte>);        // OP_HELLO (validates and skips 0x10 prefix)
tl::expected<HelloInfo,std::error_code>          decode_hello_answer(std::span<const std::byte>); // OP_HELLOANSWER (no prefix)
tl::expected<MuleInfo,std::error_code>           decode_mule_info(std::span<const std::byte>);
tl::expected<FileStatus,std::error_code>         decode_file_status(std::span<const std::byte>);
tl::expected<std::vector<PartHash>,std::error_code> decode_hashset_answer(const FileHash& expected, std::span<const std::byte>);
tl::expected<FileNameAnswer,std::error_code>     decode_req_filename_answer(std::span<const std::byte>);
tl::expected<std::uint16_t,std::error_code>      decode_queue_ranking(std::span<const std::byte>);
// UDP REASKFILEPING(0x90) payload = 裸 16 字节文件 hash,与 decode_file_hash_request 逐位相同。
// QUEUEFULL(0x93) 无 body,不需要解码函数——UDP 分发处直接比较 datagram.opcode == op::QUEUEFULL 即可
// (与既有 pkt.opcode == op::QUEUERANKING 判定同一模式,见 c2c_connection.cpp)。
tl::expected<FileHash,std::error_code>           decode_reask_file_ping(std::span<const std::byte>);
tl::expected<Block,std::error_code>              decode_sending_part(std::span<const std::byte>);
tl::expected<CompressedPartSegment,std::error_code> decode_compressed_part_segment(std::span<const std::byte>);
tl::expected<Block,std::error_code>              inflate_compressed_part_segment(const CompressedPartSegment&);
tl::expected<Block,std::error_code>              decode_compressed_part(std::span<const std::byte>);
tl::expected<FileHash,std::error_code>           decode_file_req_ans_no_fil(std::span<const std::byte>);
std::vector<std::byte> encode_shared_files_answer(std::span<const SharedFileEntry> files);
tl::expected<std::vector<SharedFileEntry>, std::error_code> decode_shared_files_answer(std::span<const std::byte>);
std::vector<std::byte> encode_request_sources2(const FileHash&);
std::vector<std::byte> encode_multipacket_request_sources2(const FileHash&, std::uint8_t version = 4, std::uint16_t options = 0);
tl::expected<SourceExchangeRequest, std::error_code> decode_request_sources2(std::span<const std::byte>);
std::vector<std::byte> encode_answer_sources2(const FileHash&, std::span<const PeerSource> sources, std::uint8_t version = 4);
tl::expected<SourceExchangeAnswer, std::error_code> decode_answer_sources2(std::span<const std::byte>);
std::vector<std::byte> encode_file_desc(std::uint8_t rating, std::string_view comment);
tl::expected<FileDesc, std::error_code> decode_file_desc(std::span<const std::byte>);
std::vector<std::byte> encode_preview_request(const FileHash&);
std::vector<std::byte> encode_preview_answer(const FileHash&, std::span<const std::span<const std::byte>> frames);
tl::expected<PreviewAnswer, std::error_code> decode_preview_answer(std::span<const std::byte>);
std::vector<std::byte> encode_chat_message(std::string_view text);
tl::expected<std::string, std::error_code> decode_chat_message(std::span<const std::byte>);

// AICH (aMule SHAHashSet) -- two-level Merkle tree recovery data. See aich_checker.hpp / design spec section 5.
// All four opcodes are under OP_EMULEPROT(0xC5), not eDonkey(0xE3).
struct AICHProofHash {
  std::uint32_t identifier;                 // 16-bit identifier zero-extended to 32-bit (aMule ReCalculateHash path)
  std::array<std::byte, 20> hash;
};
struct AICHRecoveryData {
  std::vector<AICHProofHash> hashes;        // V2 recovery data: list of 16-bit + 32-bit identifier hashes
  // eMule 生成不出 recovery data 时的标准应答是"只含 file_hash 的 16 字节" OP_AICHANSWER。
  // 那是一次**正常的拒绝**, 不是坏包也不是校验失败 —— 该形态置 failed=true, 调用方静默跳过这次
  // AICH 恢复即可, 连接与该源照常保留。
  bool failed = false;
};

// OP_AICHFILEHASHREQ(0x9E) -> OP_AICHFILEHASHANS(0x9D): exchange file AICH master hash (root)
std::vector<std::byte> encode_aich_file_hash_req(const FileHash&);
std::vector<std::byte> encode_aich_file_hash_ans(const FileHash&, const AICHHash& master);
tl::expected<AICHHash, std::error_code> decode_aich_file_hash_ans(std::span<const std::byte>);
std::vector<std::byte> encode_aich_answer(const FileHash&, const AICHHash& master, std::uint16_t part_index,
                                          std::span<const AICHProofHash> proof);

// OP_AICHREQUEST(0x9B) -> OP_AICHANSWER(0x9C): request/return V2 recovery data for a part
//   Request frame = file_hash(16) + part_index(u16) + master_hash(20) = 38B (aMule SendAICHRequest order)
//   Answer frame = file_hash(16) + part_index(u16) + master_hash(20) + V2 recovery data
std::vector<std::byte> encode_aich_request(const FileHash&, const AICHHash& master, std::uint16_t part_index);
tl::expected<AICHRecoveryData, std::error_code> decode_aich_answer(std::span<const std::byte>);

// I64 (large file >4GiB) messages
std::vector<std::byte> encode_request_parts_i64(const FileHash&, std::array<std::uint64_t,3> starts, std::array<std::uint64_t,3> ends);
tl::expected<RequestParts,std::error_code> decode_request_parts_i64(std::span<const std::byte>);
std::vector<std::byte> encode_sending_part_i64(const FileHash&, std::uint64_t start, std::span<const std::byte> data);
std::vector<std::byte> encode_compressed_part_i64(const FileHash&, std::uint64_t start, std::span<const std::byte> data);
tl::expected<Block,std::error_code>              decode_sending_part_i64(std::span<const std::byte>);
tl::expected<CompressedPartSegment,std::error_code> decode_compressed_part_i64_segment(std::span<const std::byte>);
tl::expected<Block,std::error_code>              decode_compressed_part_i64(std::span<const std::byte>);
}
