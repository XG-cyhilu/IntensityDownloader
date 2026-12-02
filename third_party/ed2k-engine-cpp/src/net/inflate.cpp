#include "net/inflate.hpp"
#include "ed2k/util/error.hpp"
#include <limits>
#include <zlib.h>
namespace ed2k::net {
tl::expected<std::vector<std::byte>,std::error_code>
zlib_inflate(std::span<const std::byte> in, std::size_t max_out){
  z_stream zs{};
  if(inflateInit(&zs) != Z_OK) return tl::unexpected(make_error_code(errc::decompress_failed));
  zs.next_in  = reinterpret_cast<Bytef*>(const_cast<std::byte*>(in.data()));
  zs.avail_in = static_cast<uInt>(in.size());
  std::vector<std::byte> out;
  std::byte buf[16384];
  int ret;
  do {
    zs.next_out  = reinterpret_cast<Bytef*>(buf);
    zs.avail_out = sizeof buf;
    ret = inflate(&zs, Z_NO_FLUSH);
    if(ret != Z_OK && ret != Z_STREAM_END){ inflateEnd(&zs); return tl::unexpected(make_error_code(errc::decompress_failed)); }
    std::size_t produced = sizeof buf - zs.avail_out;
    if(out.size() + produced > max_out){ inflateEnd(&zs); return tl::unexpected(make_error_code(errc::decompress_failed)); }
    out.insert(out.end(), buf, buf + produced);
  } while(ret != Z_STREAM_END);
  inflateEnd(&zs);
  return out;
}

// 从 src/peer/c2c_messages.cpp 原样搬来(逐字节等价, 只是换了住处), 使 Kad 的 0xE5 打包也能用到
// 同一份原语。语义与取值理由见头文件。
std::vector<std::byte> zlib_deflate_level1(std::span<const std::byte> in) {
  if(in.size() > std::numeric_limits<uLong>::max()) return {};
  std::vector<std::byte> out(compressBound(static_cast<uLong>(in.size())));
  uLongf out_len = static_cast<uLongf>(out.size());
  const auto rc = compress2(reinterpret_cast<Bytef*>(out.data()), &out_len,
                            reinterpret_cast<const Bytef*>(in.data()),
                            static_cast<uLong>(in.size()), 1);
  if(rc != Z_OK) return {};
  out.resize(static_cast<std::size_t>(out_len));
  return out;
}
}
