#pragma once
#include <cstddef>
#include <span>
#include <vector>
#include <filesystem>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/util/error.hpp"
namespace ed2k {
constexpr std::size_t CHUNK_SIZE = 9728000;
enum class HashVariant { Blue, Red };
struct HashResult { FileHash file_hash; std::vector<PartHash> part_hashes; };
// Default Red: aMule/eMule appends an empty trailing part MD4("") for files whose size is an
// exact multiple of PART_SIZE (byte-level match with aMule 2.3.3 SendHashsetPacket + file hash,
// see docs/RELEASE-PLAN R0-1 multi-part live). Blue is kept only for comparison/testing.
HashResult hash_bytes(std::span<const std::byte>, HashVariant = HashVariant::Red);
// hash_file 的读盘缓冲大小: 峰值内存 = 这一个缓冲, 与文件大小无关(C5)。做成参数只为让测试能
// 用 1/3/CHUNK_SIZE-1 这种畸形缓冲把 part 边界逼出来, 生产代码用默认值即可。0 视作 1 字节。
constexpr std::size_t HASH_IO_BUFFER_SIZE = 1u << 20;
tl::expected<HashResult,std::error_code> hash_file(const std::filesystem::path&, HashVariant = HashVariant::Red,
                                                   std::size_t io_buffer_size = HASH_IO_BUFFER_SIZE);
}
