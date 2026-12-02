#include "ed2k/hash/ed2k_hasher.hpp"
#include "crypto/md4.hpp"
#include <algorithm>
#include <fstream>
namespace ed2k {
namespace {
// Red 空尾 part 规则 + part→file 折叠的唯一真相来源。内存路径(hash_bytes)与流式路径(hash_file)
// 都从这里出, 免得两条路径对这条规则各写一遍再漂移 —— P0-2 修的正是它: 大小恰为 PART_SIZE
// 整数倍的文件, aMule/eMule 会多挂一个 MD4("") 尾 part, 少了 file_hash 就整个对不上。
void finalize(HashResult& res, std::uint64_t n, HashVariant v){
  if(v==HashVariant::Red && n>0 && n%CHUNK_SIZE==0)
    res.part_hashes.push_back(MD4Hash::from_bytes(crypto::md4({})));
  if(res.part_hashes.size()==1){
    res.file_hash = res.part_hashes[0];
    return;
  }
  std::vector<std::byte> concat; concat.reserve(res.part_hashes.size()*16);
  for(auto& p:res.part_hashes) for(auto b:p.bytes()) concat.push_back(b);
  res.file_hash = MD4Hash::from_bytes(crypto::md4(concat));
}
} // namespace

HashResult hash_bytes(std::span<const std::byte> data, HashVariant v){
  HashResult res;
  std::size_t n=data.size(), off=0;
  // 每个 CHUNK 一个 MD4（最后一块可能不足）
  do {
    std::size_t take = std::min(CHUNK_SIZE, n-off);
    res.part_hashes.push_back(MD4Hash::from_bytes(crypto::md4(data.subspan(off,take))));
    off += take;
  } while(off < n);
  finalize(res, n, v);
  return res;
}
tl::expected<HashResult,std::error_code> hash_file(const std::filesystem::path& p, HashVariant v,
                                                   std::size_t io_buffer_size){
  std::error_code ec; auto size=std::filesystem::file_size(p,ec);
  if(ec) return tl::unexpected(make_error_code(errc::io_error));
  std::ifstream f(p, std::ios::binary);
  if(!f) return tl::unexpected(make_error_code(errc::io_error));
  // C5: 曾经是 vector<std::byte> buf(size) 一次读完整文件 —— 我们在 misc_options2 通告
  // large_files=1(c2c_messages.cpp), 却对 4GB 文件做一次 4GB 分配: 32 位构建必失败, 64 位低内存
  // 机器抛 bad_alloc, 而 tl::expected 不接异常, 进程直接死。改成固定缓冲流式喂 crypto::MD4
  // (part_file.cpp 早就这么用增量接口了), 峰值内存与文件大小无关。
  // 对照: eMule 建 hashset 就是固定小块读盘, 从不对本地文件做整文件单缓冲哈希。
  const std::size_t bufsz = io_buffer_size ? io_buffer_size : 1;
  std::vector<std::byte> buf(bufsz);
  HashResult res;
  crypto::MD4 part;             // 当前 part 的增量状态; finish() 内部已 reset
  std::uint64_t part_fill = 0;  // 当前 part 已喂入字节数
  std::uint64_t total = 0;
  while(total < size){
    auto want = static_cast<std::size_t>(std::min<std::uint64_t>(bufsz, size-total));
    f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
    auto got = static_cast<std::size_t>(f.gcount());
    // 读不满(文件在扫描途中被截断/换掉)等价于旧实现读整块后的 !f, 一律报 io_error。
    if(got == 0) return tl::unexpected(make_error_code(errc::io_error));
    total += got;
    for(std::size_t off=0; off<got; ){
      auto take = static_cast<std::size_t>(std::min<std::uint64_t>(got-off, CHUNK_SIZE-part_fill));
      part.update(std::span<const std::byte>(buf.data()+off, take));
      part_fill += take; off += take;
      if(part_fill == CHUNK_SIZE){                // 满一个 part 就落一个 part hash
        res.part_hashes.push_back(MD4Hash::from_bytes(part.finish()));
        part_fill = 0;
      }
    }
  }
  // 尾部不足一个 part 的残余; size==0 时同样要产出一个 MD4("") —— 与 hash_bytes 的 do-while
  // 至少跑一轮一致(空文件的 part_hashes 必须是 1 个而不是 0 个)。
  if(part_fill > 0 || total == 0)
    res.part_hashes.push_back(MD4Hash::from_bytes(part.finish()));
  finalize(res, total, v);
  return res;
}
}
