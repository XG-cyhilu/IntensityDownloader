#pragma once
#include <cstddef>
#include <span>
#include <vector>
#include <system_error>
#include <tl/expected.hpp>
namespace ed2k::net {
// zlib(RFC 1950) 解压；输出累计 > max_out → errc::decompress_failed；坏流 → errc::decompress_failed
tl::expected<std::vector<std::byte>,std::error_code>
zlib_inflate(std::span<const std::byte> in, std::size_t max_out);

// zlib(RFC 1950) 压缩, level 1(Z_BEST_SPEED)。压不动/入参过大返回空 vector, 由调用方决定
// 退回明文形式 —— eD2k 的每个压缩包型都有对应的明文包型可退(OP_COMPRESSEDPART 0x40 退
// OP_SENDINGPART 0x46; Kad 的 0xE5 KADEMLIA_PACKED_PROT 退 0xE4 KADEMLIA_PROT)。
//
// 【为什么放在 net 而不是各自的协议层】线上要压的地方不止一处, 且都受同一条约束——UDP 包一旦
// 超过 MTU 就被分片, 而大量 NAT/家用路由器直接丢弃分片 UDP:
//   - peer: OP_COMPRESSEDPART(TCP, c2c_messages.cpp encode_compressed_part*)
//   - Kad : >200 字节的包压成 0xE5 KADEMLIA_PACKED_PROT(UDP), 对照 aMule
//           src/kademlia/net/KademliaUDPListener.cpp SendPacket 的 bCompress 分支
// level 1 与 eMule/aMule 一致(CZLibBuffer / CMemFile 压缩块都用最快档): 压缩比在这种几 KB 的
// 结构化载荷上与更高档位差不了几个百分点, 而上传侧是要为每个源、每个块实时做这件事的。
std::vector<std::byte> zlib_deflate_level1(std::span<const std::byte> in);
}
