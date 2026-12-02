#pragma once
#include <cstddef>
#include <span>
#include <filesystem>
#include <tl/expected.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/util/error.hpp"
namespace ed2k {
constexpr std::size_t AICH_BLOCK_SIZE = 184320;        // EMBLOCKSIZE (AICH block/leaf base)
constexpr std::uint64_t PART_SIZE = 9728000;           // PARTSIZE (top-level part base; = ed2k::CHUNK_SIZE)
AICHHash aich_hash_bytes(std::span<const std::byte>);
// aich_hash_file 的读盘缓冲大小: 峰值内存 = 这一个缓冲 + 单个 part 的块摘要, 与文件大小无关(C5)。
// 做成参数只为让测试能用极小缓冲把块/part 边界逼出来。0 视作 1 字节。
constexpr std::size_t AICH_IO_BUFFER_SIZE = 1u << 20;
tl::expected<AICHHash,std::error_code> aich_hash_file(const std::filesystem::path&,
                                                      std::size_t io_buffer_size = AICH_IO_BUFFER_SIZE);
}
