#include "ed2k/download/part_file.hpp"
#include "ed2k/metfile/known_part_met.hpp"
#include "crypto/md4.hpp"
#include "util/diag_fmt.hpp"
#include <algorithm>
#include <fstream>
#include <optional>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/strand.hpp>
namespace ed2k::download {
namespace {
std::filesystem::path part_met_path_for(const std::filesystem::path& path) {
  auto met = path;
  met += (path.extension() == ".part") ? ".met" : ".part.met";
  return met;
}
}

struct PartFile::Impl {
  Impl(const std::filesystem::path& path, std::uint64_t size, const FileHash& file_hash,
       std::vector<PartHash> part_hashes);

  bool open_for_write() const noexcept;
  // audit A: 唯一的落盘入口。此前 write_block/write_block_async 直接 f.seekp + f.write 且**从不检查
  // 流状态**, 紧接着无条件置位 block_done —— 而 block_done 求和就是 done_bytes()(进度的唯一来源)。
  // 于是保存目录被删/只读/盘满/介质被拔出时, 进度以完整线上速率上涨、ETA 正常收敛、停滞告警被
  // 关掉, UI 全程显示一次健康的假下载, 直到整个 part 灌满回读 MD4 失败才回落。
  // 返回 false = 本次写入没能落盘, 调用方**必须**放弃置位 block_done 并回 errc::disk_error。
  // fstream 的失败位是粘性的(一旦 fail/bad, 后续操作全是 no-op), 所以每次写都得从 clear() 起头,
  // 让判定只反映本次 I/O; 末尾 flush() 是为了把错误从流缓冲逼到真正的 write() 上(不是 fsync,
  // 不涉及持久化开销)。
  bool write_at(std::uint64_t off, std::span<const std::byte> data);
  std::vector<std::uint32_t> missing_parts_peer_has(const std::vector<bool>& peer_parts) const;
  tl::expected<void,std::error_code> write_block(std::uint64_t start, std::uint64_t end,
                                                 std::span<const std::byte> data);
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    write_block_async(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data,
                      boost::asio::any_io_executor disk_ex);
  bool is_block_done(std::size_t part, std::size_t block_in_part) const noexcept;
  std::vector<std::pair<std::size_t,std::size_t>> pending_blocks() const;
  std::uint64_t done_bytes() const;
  bool complete();
  std::vector<std::pair<std::uint64_t,std::uint64_t>> gaps() const;
  tl::expected<ed2k::share::KnownFile,std::error_code> to_known_file();
  // P1(.part 参与分享): 三者的语义/安全性论证见 part_file.hpp 对应声明处。
  std::vector<bool> verified_parts() const { return part_verified; }
  tl::expected<std::vector<std::byte>,std::error_code> read_verified(std::uint64_t start,
                                                                     std::uint64_t end) const;
  tl::expected<ed2k::share::KnownFile,std::error_code> to_partial_known_file() const;

  // 诊断落点(见 ed2k/util/diag.hpp)。MD4 的判决只在这里做得出来 —— download.cpp 那侧只能看到
  // write_block_async 返回 block_corrupt(失败), 看不到"这个 part 校验通过了"。频率 = 每 9.28MiB
  // 一次, 极低, 故通过的一条记 info、失败的记 warn。
  DiagSink diag;
  std::filesystem::path path;
  std::filesystem::path met_path;   // .part outputs use sibling .met; other outputs use .part.met
  std::uint64_t size;
  FileHash file_hash;
  std::vector<PartHash> part_hashes;
  std::vector<bool> part_done;
  // F1: part_done 的"信任来源"分离。part_done 可以来自 .part.met 的声称(未经校验, 仅用于调度:
  // 跳过已下过的 part / 生成 gaps), 而 part_verified 只在本进程内真的算出该 part 的 MD4 并与
  // part_hashes 相符时才置位(唯一置位处: write_block、write_block_async 的 MD4 通过分支、
  // rehash_all、verify_unverified_parts)。complete() 只认 part_verified —— 任何"完成"判定都必须
  // 以逐 part MD4 校验通过为准, 因为 .part.met 是磁盘上的普通文件, 旧代协程覆写、外部工具、
  // 崩溃时序都可能让它与数据文件分歧(而 try_load_met 的防截断判据只看文件长度, 在多源乱序写入
  // 下末块一落盘文件就达全长, 中间可以全是空洞)。
  std::vector<bool> part_verified;
  std::vector<std::uint64_t> part_filled;  // 每 part 已写入字节数，用于增量组装后触发 MD4 校验
  std::vector<std::vector<bool>> block_done;  // block_done[part][block_in_part]; 块不跨 part 边界
  std::fstream f;
  // audit C9: 本 PartFile 专属的 disk strand —— f 是多源并发写同一 PartFile 时共享的磁盘资源
  // (见 write_block_async 顶部注释: 多 worker 可并发对同一 PartFile 发起磁盘跳转)。经此 strand
  // 序列化全部 disk 线程侧的 f 访问(seekp/write/seekg/read/flush), 使正确性不再仅依赖"disk 线程池
  // 恒为单线程"这一契约(IoRuntime::disk_pool_thread_count, 见 DiskPoolIsSingleThreadByContract) ——
  // 纵使该池未来被配置为多线程, 落在同一 strand 上的 handler 仍严格互斥执行, 不会出现 seekp/write
  // 交叉导致的错位写入(defense in depth, 不依赖易被无意改动的常量)。write_block_async 首次调用时
  // 按传入的 disk_ex 懒初始化(该协程同步起始段发生在网络线程, 与 SharedState "仅网络线程访问"的
  // 约束一致, 无需额外加锁); 此后同一 PartFile 生命周期内的所有磁盘跳转均复用该 strand。
  // 同步路径 write_block() 不经 disk_ex 卸载(调用方线程本身就是唯一访问者), 不涉及本 strand。
  std::optional<boost::asio::strand<boost::asio::any_io_executor>> disk_strand;
  // E1: 块级落盘节流计数器 —— 每 kSaveMetBlockInterval 个新完成块调用一次 save_met(), 使 part
  // 尚未整体完成前也能定期把已下载块级进度落盘(而非只在 part 完成/显式 flush 时才落盘), 降低
  // 崩溃/异常退出时的重下代价。16 块 ≈ 16×AICH_BLOCK_SIZE ≈ 2.81MiB, 在"落盘 I/O 次数"与
  // "崩溃丢失窗口大小"间取的折中值(每 part 53 块的场景下, 一个 part 完成前大约再多出 3 次
  // 这样的中途落盘)。
  static constexpr std::size_t kSaveMetBlockInterval = 16;
  std::size_t blocks_since_save = 0;

  // 数据 part 数 = ceil(size/PART_SIZE)。aMule GetPartCount() 同此 (块分配/完成判定基准)。
  // part_hashes 可能多 1 (Red 变体: 文件恰为 PART_SIZE 整数倍时 aMule 追加空尾 part MD4(""),
  // 见 ed2k_hasher HashVariant::Red + aMule SendHashsetPacket)。空尾 part 无数据, 不参与块分配/
  // 完成判定, 仅存于 part_hashes 供 hashset/.met 保真。故 num_parts 取 size 而非 hash 计数。
  std::size_t num_parts() const { return (size + PART_SIZE - 1) / PART_SIZE; }
  std::uint64_t part_size(std::size_t part) const {
    std::uint64_t base = static_cast<std::uint64_t>(part) * PART_SIZE;
    if (base >= size) return 0;
    return std::min(PART_SIZE, size - base);
  }
  std::size_t blocks_in_part(std::size_t part) const {
    return static_cast<std::size_t>((part_size(part) + AICH_BLOCK_SIZE - 1) / AICH_BLOCK_SIZE);
  }
  // P4c-3 M2: .part.met 续传。met-first 恢复 (避整文件重哈希, D1); 失败/陈旧回退 rehash_all。
  bool try_load_met();           // 解析 .part.met → 恢复 part_done/block_done; 返回是否成功应用
  void rehash_all();             // 回退路径: 逐 part 回读 + MD4 校验 (P4a 原续传逻辑)
  void save_met() const;         // 把当前 gaps() 落盘 .part.met (part 完成时调用)
  void remove_met() const;       // 下载完成后删除 .part.met (续传记账已无意义, 留着是垃圾文件)
  // audit C1 / F1 / F2: 统一的 part 记账重置入口。任何"该 part 的字节不可信"的判定(MD4 不符、
  // 回读 I/O 失败、恢复期校验失败)都必须走这里: 清空块位图 + 归零 part_filled + 撤销 part_done/
  // part_verified, 使该 part 全部块重新可下载并能再次触发 MD4。否则 write_block 对已 done 块的
  // 幂等短路会让重下的同一批块被静默丢弃 —— 坏字节永久留盘、该 part 永不可验(死局)。
  // 只重置内存记账, 不动盘上字节(重下的块写入时自然覆盖)。
  void reset_part(std::size_t p);
  // F1: 把"记账上已无块可下、但从未真正 MD4 校验过"的 part 逐个回读校验, 让 part_verified 追上
  // part_done。触发条件是 per-part 的"块位图全 1", 它同时覆盖两种来源:
  //   (a) met 声称该 part 完成(try_load_met 据此把块位图全置 1, 但不置 part_verified);
  //   (b) 块位图全 1 而 part_done 仍为 false 的死局态(F2 的毒状态, 或外部写出的 met)。
  // 校验通过 → part_done/part_verified 置位; 失败 → reset_part(该 part 全部块重新待下载)。
  // 返回是否有任何 part 的持久化记账被改动(调用方据此决定是否 save_met)。
  bool verify_unverified_parts();
};

PartFile::Impl::Impl(const std::filesystem::path& path_arg, std::uint64_t size_arg,
                     const FileHash& file_hash_arg, std::vector<PartHash> part_hashes_arg)
  : path(path_arg), met_path(part_met_path_for(path_arg)), size(size_arg),
    file_hash(file_hash_arg), part_hashes(std::move(part_hashes_arg)) {
  // P0-2: 自合成**只对真正的单 part 文件成立**。eD2k 只在 size < PART_SIZE 时才有
  // "file_hash 就是那唯一一个 part 的 MD4"这条等式(aMule ED2KPartHashCount: size/PARTSIZE+1 > 1
  // 时才存在 hashset, 即 size >= PART_SIZE 一律有 hashset)。size 恰为 PART_SIZE 整数倍时我们自己的
  // 哈希器走 Red 变体会追加一个空尾 part(见 hash/ed2k_hasher.cpp:16-23), file_hash 因此是
  // MD4(MD4(part0) || MD4("")) —— 与 part 0 的 MD4 **不相等**。此前无条件合成 {file_hash} 的后果是:
  // part 0 一凑满就 MD4 不符 -> block_corrupt + reset_part -> 整 part 重下 -> 无限循环, 每轮烧
  // 9.28MB 且永远下不完(按上面 ED2KPartHashCount 的口径, 恰整数倍时哈希数为 2, 故必须走
  // hashset 路径)。
  // 不满足该等式时宁可让 part_hashes 保持空: 下面的校验点会以"对端 hashset 不足"如实拒绝(可诊断
  // 的失败), 而不是伪造一个必然对不上的期望值把好数据判成损坏。调用方(download.cpp 的三处 fetch)
  // 现在对 size >= PART_SIZE 一律请求 hashset, 生产上走不到这里。
  if(part_hashes.empty() && size < PART_SIZE) part_hashes.push_back(file_hash);
  // 状态向量按数据 part 数 (num_parts) 分配, 非 hash 计数 (Red 变体空尾 part 不占数据 part 槽)。
  const std::size_t np = num_parts();
  part_done.assign(np, false);
  part_verified.assign(np, false);
  part_filled.assign(np, 0);
  // per-part 块位图: 每 part ceil(part_size/AICH_BLOCK_SIZE) 块, 块不跨 part 边界。
  block_done.resize(np);
  for(std::size_t p=0;p<np;++p)
    block_done[p].assign(blocks_in_part(p), false);
  if(!std::filesystem::exists(path)) { std::ofstream c(path, std::ios::binary); }
  f.open(path, std::ios::binary | std::ios::in | std::ios::out);
  // P4c-3 M2: met-first 续传。.part.met 有效 → 恢复 part_done 无需重哈希 (D1 性能);
  //          缺失/损坏/陈旧 (hash 不匹配) → 回退 rehash_all (P4a 安全网)。
  if(!try_load_met()) rehash_all();
}
// .part.met 解析恢复。仅当 magic 有效且 hash/part_hashes 与本文件一致时应用 (否则视为陈旧)。
// 信任模型 (F1 后收紧): met 标 done 的 part 只用于**调度** —— 置 part_done/block_done, 使其不再
// 被分配下载、不出现在 gaps() 里 (这保住了 D1 "恢复时不重哈希"的性能, 也保住了续传记账不被
// 无故作废)。但**绝不**据此置 part_verified: 下面那句 file_size(data) >= part_end 只是防"文件被
// 截断", 对空洞完全无效 —— 多源乱序写入下末块一落盘文件就达全长, 中间可以全是空洞。真正的
// 完成判定推迟到 complete(): 一旦已无块可下, 就先把这些"met 受信但未校验"的 part 回读 + MD4
// (verify_unverified_parts), 通过才算完成, 不通过就退回待下载。
// partial part (met 中为 gap) → 尽量恢复块级进度 (E1), 否则重下整 part。
bool PartFile::Impl::try_load_met(){
  if(!std::filesystem::exists(met_path)) return false;
  std::ifstream m(met_path, std::ios::binary);
  if(!m.is_open()) return false;
  std::vector<char> raw((std::istreambuf_iterator<char>(m)), std::istreambuf_iterator<char>());
  std::vector<std::byte> buf(raw.size());
  for(std::size_t i=0;i<raw.size();++i) buf[i] = std::byte(static_cast<unsigned char>(raw[i]));
  auto r = ed2k::parse_part_met(buf);
  if(!r) return false;
  if(!(r->hash == file_hash) || r->part_hashes != part_hashes) return false;   // 陈旧 met (异文件)
  if(r->size != 0 && r->size != size) return false;
  std::uint64_t data_sz = std::filesystem::exists(path) ? std::filesystem::file_size(path) : 0;
  for(std::size_t i=0;i<part_done.size();++i){   // 仅数据 part (空尾 part 不在 part_done)
    std::uint64_t pstart = static_cast<std::uint64_t>(i)*PART_SIZE;
    std::uint64_t pend = std::min(static_cast<std::uint64_t>(pstart+PART_SIZE), size);
    bool gap_overlaps = false;
    for(auto& g : r->gaps){
      if(g.first < pend && g.second > pstart){ gap_overlaps = true; break; }
    }
    if(!gap_overlaps && data_sz >= pend){
      part_done[i] = true; part_filled[i] = pend - pstart;
      block_done[i].assign(blocks_in_part(i), true);
      continue;
    }
    // E1: part 未整体完成(gap 覆盖或数据被截断)→ 尝试恢复块级进度, 使 resume 不必整 part 重下。
    // 与上面整 part 分支同一截断防御阈值(data_sz>=pend): 文件曾被截短到此 part 终点之前时,
    // 已落盘的块内容无法保证仍在盘上, 保守放弃恢复(回退到当前行为: 全 pending, 触发整 part 重下)。
    // 恢复的块仅标记 done, 不置 part_done(该 part 是否真正完整仍由 part 满时的 MD4 校验决定,
    // 与"同一次运行内下载中途"的块级 done 语义完全一致, 见 write_block 顶部块状态信任模型注释)。
    if(data_sz >= pend){
      auto it = std::find_if(r->partial_blocks.begin(), r->partial_blocks.end(),
                             [i](const auto& e){ return e.first == static_cast<std::uint32_t>(i); });
      if(it != r->partial_blocks.end() && it->second.size() == blocks_in_part(i)){
        std::uint64_t filled = 0;
        for(std::size_t b=0; b<it->second.size(); ++b){
          if(!it->second[b]) continue;
          block_done[i][b] = true;
          std::uint64_t bstart = pstart + static_cast<std::uint64_t>(b) * AICH_BLOCK_SIZE;
          std::uint64_t bend = std::min(bstart + AICH_BLOCK_SIZE, pend);
          filled += (bend - bstart);
        }
        part_filled[i] = filled;
      }
    }   // else: 保持 init 的 false (partial/截断 part 且无可信块级信息 → 整 part 重下)
  }
  return true;
}
// 回退路径 (P4a 原续传): 逐 part 回读 + MD4 校验。met 缺失/损坏/陈旧时使用。
void PartFile::Impl::rehash_all(){
  for(std::size_t i=0;i<part_done.size();++i){   // 仅数据 part (空尾 part 无数据不重哈希)
    std::uint64_t pstart = i*PART_SIZE;
    std::uint64_t pend = std::min((i+1)*PART_SIZE, size);
    std::uint64_t plen = pend-pstart;
    if(plen==0) continue;
    std::vector<std::byte> buf(plen);
    f.seekg(pstart);
    f.read(reinterpret_cast<char*>(buf.data()), plen);
    if(static_cast<std::uint64_t>(f.gcount()) == plen){
      crypto::MD4 m; m.update(buf);
      if(i < part_hashes.size() && PartHash::from_bytes(m.finish()) == part_hashes[i]){
        // F1: 这里的 done 是真的算过 MD4 得来的, 故同时置 part_verified (与 met 受信路径相反)。
        part_done[i] = true; part_verified[i] = true; part_filled[i] = plen;
      }
    }
    f.clear();
  }
  // 推导 per-part block_done: 一个 part 的 MD4 校验通过 → 该 part 所有块均 done。
  for(std::size_t p=0;p<part_done.size();++p){
    if(part_done[p]) block_done[p].assign(blocks_in_part(p), true);
  }
}
// 落盘 .part.met: gaps() 为缺失整 part 区间 (part 粒度); partial_blocks 补充"未完成但已有块
// 进度"的 part 的块级位图(E1), 使 resume 能跳过已下载块而非整 part 重下。
void PartFile::Impl::save_met() const {
  ed2k::PartFileState st;
  st.hash = file_hash;
  st.part_hashes = part_hashes;
  st.size = size;
  st.gaps = gaps();
  // E1: 仅未完成且至少有一块已下载的 part 才落盘块位图(全 pending 的 part 落盘等同旧行为的
  // "不写", 保持 met 文件大小/字节内容与改动前一致 —— 常见的"整文件刚开始下载"场景不受影响)。
  for(std::size_t p=0; p<part_done.size(); ++p){
    if(part_done[p]) continue;
    bool any_done = false;
    for(bool d : block_done[p]) if(d){ any_done = true; break; }
    if(!any_done) continue;
    std::vector<std::uint8_t> bits(block_done[p].size());
    for(std::size_t b=0;b<block_done[p].size();++b) bits[b] = block_done[p][b] ? 1 : 0;
    st.partial_blocks.emplace_back(static_cast<std::uint32_t>(p), std::move(bits));
  }
  auto bytes = ed2k::write_part_met(st);
  // audit A 说明: 这里的失败**刻意**保持静默(best-effort)。.part.met 只是续传加速器, 写不出去
  // 最坏结果是下次从头重下, 不该把它升级成任务级错误; 而真正的写盘失败已经由 write_at 在数据
  // 文件那条路上如实报出 disk_error 了 —— 盘坏到 met 也写不出去时, 任务本来就已经在终止途中。
  std::ofstream m(met_path, std::ios::binary | std::ios::trunc);
  if(!m.is_open()) return;
  m.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
// 下载完成后清理续传记账文件: 它只服务于"未完成时恢复进度", 完成后留在下载目录纯属垃圾
// (用户会看到 xxx.exe 旁边多一个 xxx.exe.part.met)。删不掉不算错误——数据文件已完整, 下次
// 打开同名文件时 try_load_met 也会因 gaps 为空而无害。
//
// 例外: 输出为 aMule 风格的 xxx.part 时, met 是其兄弟文件 xxx.part.met(见 part_met_path_for),
// 属于 aMule 临时目录自身的记账约定, 且由 aMule 在完成时与 .part 一并重命名/清理。本引擎并不
// 把 xxx.part 改名为最终文件名, 此时只删 met 会留下一个没有记账的孤儿 .part, 反而破坏该目录
// 的一致性(aMule 会视其为孤儿)。故仅清理"由本引擎自己命名"的 xxx.part.met。
void PartFile::Impl::remove_met() const {
  if(path.extension() == ".part") return;
  std::error_code ec;
  std::filesystem::remove(met_path, ec);
}
// audit C1 / F1 / F2: 见声明处注释。所有"该 part 不可信"的路径共用同一份重置语义。
void PartFile::Impl::reset_part(std::size_t p){
  if(p >= part_done.size()) return;
  block_done[p].assign(blocks_in_part(p), false);
  part_filled[p] = 0;
  part_done[p] = false;
  part_verified[p] = false;
}
// F1: 见声明处注释。回读 + MD4 是唯一能把"met 声称的完成"升格为"真的完成"的手段。
bool PartFile::Impl::verify_unverified_parts(){
  bool changed = false;
  for(std::size_t p=0; p<part_done.size(); ++p){
    if(part_verified[p]) continue;
    bool all_blocks_done = true;
    for(bool d : block_done[p]) if(!d){ all_blocks_done = false; break; }
    // 仍有块可下 → 交给正常下载路径去凑满该 part 并触发 MD4, 此处不做多余 I/O
    // (保住 D1: 部分完成的文件恢复时不重哈希已下部分)。
    if(!all_blocks_done) continue;
    const std::uint64_t pstart = static_cast<std::uint64_t>(p) * PART_SIZE;
    const std::uint64_t pend = std::min(pstart + PART_SIZE, size);
    const std::uint64_t plen = pend - pstart;
    bool ok = false;
    if(plen > 0 && p < part_hashes.size()){   // p >= part_hashes.size(): 对端 hashset 不足, 无从校验
      std::vector<std::byte> buf(static_cast<std::size_t>(plen));
      f.flush();
      f.seekg(static_cast<std::streamoff>(pstart));
      f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(plen));
      const bool read_ok = (static_cast<std::uint64_t>(f.gcount()) == plen);
      f.clear();
      if(read_ok){
        crypto::MD4 m; m.update(buf);
        ok = (PartHash::from_bytes(m.finish()) == part_hashes[p]);
      }
    }
    if(ok){
      // 记账本就声称完成时, 持久化内容不变(gaps/块位图都不动) → 不计入 changed, 免去无谓落盘。
      if(!part_done[p] || part_filled[p] != plen) changed = true;
      part_done[p] = true; part_verified[p] = true; part_filled[p] = plen;
      diag.info(diag_cat::download, [&]{
        return fmt::format("part {} verified on resume (was trusted from .part.met)", p);
      });
    } else {
      reset_part(p);   // 有疑问时宁可重下: 退回"全部块待下载", 绝不把未校验的字节当成品
      changed = true;
      // 这条极有诊断价值: 用户看到的是"任务已经 100% 了却又退回去重下", 而此前完全无从解释。
      diag.warn(diag_cat::download, [&]{
        return fmt::format("part {} failed verification on resume, reset for redownload", p);
      });
    }
  }
  return changed;
}

bool PartFile::Impl::open_for_write() const noexcept { return f.is_open(); }
// audit A: 见声明处注释。
bool PartFile::Impl::write_at(std::uint64_t off, std::span<const std::byte> data){
  if(!f.is_open()) return false;          // 构造时就没打开(目录不存在/只读/无权限): 写必然是 no-op
  f.clear();                              // 清掉上一次遗留的 fail/eof 位, 使下面的判定只反映本次 I/O
  // 仅测试注入(见头文件 write_fault_hook 声明处注释): 命中即预置失败位, 让紧随其后的那次真实
  // 操作退化为"失败的那一次"(fail 态下 fstream 操作全是 no-op 且保持失败位), 于是下面三个判定
  // 分支走的都是生产代码自己的检查 —— 注入只制造状态, 不绕过逻辑。生产恒空, 判空短路零开销。
  auto inject = [&](WriteFaultStage s){
    if(write_fault_hook && write_fault_hook(s, off, data.size())) f.setstate(std::ios::failbit);
  };
  inject(WriteFaultStage::seekp);
  f.seekp(static_cast<std::streamoff>(off));
  if(!f.good()) return false;
  inject(WriteFaultStage::write);
  f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  if(!f.good()) return false;
  inject(WriteFaultStage::flush);
  f.flush();                              // 把错误从流缓冲逼到真正的 write() 上(非 fsync)
  return f.good();
}
std::vector<std::uint32_t> PartFile::Impl::missing_parts_peer_has(const std::vector<bool>& peer_parts) const {
  std::vector<std::uint32_t> out;
  for(std::size_t i=0;i<part_done.size() && i<peer_parts.size();++i)
    if(!part_done[i] && peer_parts[i]) out.push_back(static_cast<std::uint32_t>(i));
  return out;
}
// 写入一个 per-part 块 [start, end)。块绝不跨 part 边界(per-part 模型):
//   part = start/PART_SIZE, block_in_part = (start%PART_SIZE)/AICH_BLOCK_SIZE。
// 一次连续写盘, 然后按 part 边界累计 part_filled (per-part 块恒落单 part, 循环退化为单段),
// 该 part 字节满即回读整 part 做 MD4 校验。part 完成时落盘 .part.met (M2 续传持久化)。
tl::expected<void,std::error_code> PartFile::Impl::write_block(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data){
  std::size_t part = static_cast<std::size_t>(start / PART_SIZE);
  std::size_t bip  = static_cast<std::size_t>((start % PART_SIZE) / AICH_BLOCK_SIZE);
  if(part >= block_done.size() || bip >= block_done[part].size()) return {};
  if(block_done[part][bip]) return {};   // 幂等: 已置位直接成功, 不重复写盘/校验/计数
  // audit A: 写盘失败绝不置位 block_done —— 记账认的必须是"写成功了", 而不是"我调用过 write"。
  // 错误码用 disk_error 而非 io_error/block_corrupt: 后两者是"这个源有问题"的判决, 会让调用方
  // 永久丢弃该源(download.cpp is_transient 的 terminal 语义), 而磁盘故障与源无关。
  if(!write_at(start, data)){
    diag.warn(diag_cat::download, [&]{
      return fmt::format("disk write failed at offset {} ({} bytes), part {} block {} left pending",
                         start, data.size(), part, bip);
    });
    return tl::unexpected(make_error_code(errc::disk_error));
  }
  block_done[part][bip] = true;
  // E1/F3: 块级落盘节流的**计数**在此推进, 但真正的 save_met() 推迟到下面 part_filled/MD4 记账
  // 之后才做 —— 见函数末尾的落盘点注释。
  ++blocks_since_save;
  // 按 part 边界切分 [start, end) 累计 part_filled 并触发 MD4 (per-part 块恒单 part)。
  std::uint64_t cur = start;
  std::uint64_t finish = end;
  while(cur < finish){
    std::size_t p = static_cast<std::size_t>(cur / PART_SIZE);
    if(p >= part_done.size()) break;
    std::uint64_t pstart = static_cast<std::uint64_t>(p) * PART_SIZE;
    std::uint64_t pend = std::min((static_cast<std::uint64_t>(p)+1)*PART_SIZE, size);
    std::uint64_t seg_end = std::min(finish, pend);
    if(!part_done[p]) part_filled[p] += (seg_end - cur);
    cur = seg_end;
    // 该 part 字节满: 回读整 part 做 MD4 校验
    if(!part_done[p] && part_filled[p] == (pend - pstart)){
      std::vector<std::byte> buf(pend - pstart);
      f.flush();
      f.seekg(pstart);
      f.read(reinterpret_cast<char*>(buf.data()), pend - pstart);
      f.clear();
      if(static_cast<std::uint64_t>(f.gcount()) != (pend - pstart)){
        // F2: 回读失败同样意味着该 part 的字节此刻不可信/不可验。此前这里直接返回错误而不重置
        // 记账, 于是留下"块位图全 1 而 part_done=false"的死局: 幂等短路让所有块都无法重写,
        // 触发 MD4 的那一刻永不再来 —— alloc.complete() 为真而 pf.complete() 恒假, 每次 resume
        // 立刻以 0 字节失败, 且 save_met 还会把这份毒状态持久化。与 MD4 不符分支同款重置。
        // audit A: 这里**刻意仍是 io_error 而非 disk_error**。写入路径的失败是无歧义的本地故障
        // (换源没有意义, 故升级为整任务终止); 而"回读回不来"是有歧义的 —— 数据文件可能是上一次
        // 运行留下的截断/带洞文件, 此时 reset_part + 重下正是可行的恢复路径, 不该把整个任务判死。
        reset_part(p);
        save_met();
        blocks_since_save = 0;
        return tl::unexpected(make_error_code(errc::io_error));
      }
      if(p >= part_hashes.size()) return tl::unexpected(make_error_code(errc::block_corrupt));  // 对端 hashset 不足
      crypto::MD4 m; m.update(buf);
      if(PartHash::from_bytes(m.finish()) != part_hashes[p]){
        // audit C1: MD4 不符 = 已写入的字节损坏。重置该 part 的记账状态 (block_done 全 false +
        // part_filled 归零 + part_done/part_verified 撤销), 使其全部块可重新下载并再次校验;
        // 否则幂等短路会让重下同一批块被静默丢弃 —— 损坏字节永久留盘, 该 part 永不可验。
        // 仅重置内存记账, 不动盘上字节 (重下的块写入时会自然覆盖损坏数据)。
        reset_part(p);
        // E1: 立即落盘该重置, 避免此前(周期性落盘)残留的、把该 part 部分块标记为 done 的旧
        // .part.met 继续存在 —— 否则崩溃后 resume 会信任那些"实际已知损坏"的块级记录。
        save_met();
        blocks_since_save = 0;
        return tl::unexpected(make_error_code(errc::block_corrupt));
      }
      part_done[p] = true;
      part_verified[p] = true;   // F1: 本进程内真的算过 MD4 并相符 —— 唯一可信的完成来源
      save_met();   // M2: part 完成 → 持久化 .part.met (崩溃后此 part 无需重哈希)
      blocks_since_save = 0;
    }
  }
  // E1/F3: 节流落盘必须发生在 part_filled/MD4 记账之后。放在 block_done 置位之后、记账之前
  // (改动前的位置)会把"块位图全 1 而 part_done 仍 false"这一瞬时中间态写进 .part.met ——
  // 进程若恰在此刻退出, 下次 resume 读到的就是一个既无块可下、又永远无法完成的死局 met。
  // 移到这里后, 落盘看到的永远是"块位图与 part_done/part_filled 已彼此自洽"的状态。
  if(blocks_since_save >= kSaveMetBlockInterval){ save_met(); blocks_since_save = 0; }
  return {};
}
// P4c-3 M3: 异步写盘 (raccoon 路径用)。状态/I/O 分离 —
//   状态 (block_done/part_filled/part_done) 仅网络线程变更; f 写/readback + MD4 经 disk_ex 卸载。
// 两段 post: →disk 执行 I/O →net 改状态。part 满时第三段: →disk readback+MD4 →net 翻 part_done+save_met。
// audit C9: 三处磁盘跳转均经本 PartFile 专属的 disk_strand 互斥(见 disk_strand 成员声明处注释)串行
// f 访问, 不依赖 disk 线程池是否单线程; 多 worker 并发同 part 块时, readback 触发必在各块写盘完成后
// (part_filled==plen 要求各块已计数, 而计数在各自磁盘跳转完成后) → readback 见完整 part。
boost::asio::awaitable<tl::expected<void,std::error_code>>
PartFile::Impl::write_block_async(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data,
                            boost::asio::any_io_executor disk_ex){
  auto net_ex = co_await boost::asio::this_coro::executor;   // 网络线程 ex (post 前捕获)
  std::size_t part = static_cast<std::size_t>(start / PART_SIZE);
  std::size_t bip  = static_cast<std::size_t>((start % PART_SIZE) / AICH_BLOCK_SIZE);
  if(part >= block_done.size() || bip >= block_done[part].size())
    co_return tl::expected<void,std::error_code>{};
  if(block_done[part][bip]) co_return tl::expected<void,std::error_code>{};   // 幂等

  // audit C9: 懒初始化本 PartFile 的 disk strand(仅首次调用按传入 disk_ex 构造, 之后复用同一个),
  // 下面两处磁盘跳转均经该 strand 而非裸 disk_ex —— 详见 disk_strand 成员声明处注释。
  if(!disk_strand) disk_strand.emplace(disk_ex);
  auto& disk_strand_ex = *disk_strand;

  // 1) 磁盘写卸载到 disk_strand_ex (disk 线程, 经 strand 互斥)。bind_executor 强制 resume 于
  //    disk_strand_ex (默认 post(ex, use_awaitable) resume 于协程关联 ex=net, 不卸载)。
  co_await boost::asio::post(disk_strand_ex, boost::asio::bind_executor(disk_strand_ex, boost::asio::use_awaitable));
  const bool write_ok = write_at(start, data);   // audit A: 流状态判定必须在 disk 线程就地做完
  // 2) 跳回网络线程变更状态
  co_await boost::asio::post(net_ex, boost::asio::bind_executor(net_ex, boost::asio::use_awaitable));
  // audit A(镜像 sync write_block): 写盘没成功就绝不置位 block_done, 并以 disk_error 收场 ——
  // write_block_async 是 MultiSourceDownload 生产主路径实际调用的写入, 这条不修等于该 bug 在
  // 生产上依然存在。
  if(!write_ok){
    diag.warn(diag_cat::download, [&]{
      return fmt::format("disk write failed at offset {} ({} bytes), part {} block {} left pending",
                         start, data.size(), part, bip);
    });
    co_return tl::unexpected(make_error_code(errc::disk_error));
  }
  block_done[part][bip] = true;
  // E1/F3: 只推进节流计数, 真正的落盘推迟到本函数末尾(记账之后), 理由同 sync write_block。
  ++blocks_since_save;
  std::uint64_t cur = start, finish = end;
  std::optional<std::size_t> filled_part;
  while(cur < finish){
    std::size_t p = static_cast<std::size_t>(cur / PART_SIZE);
    if(p >= part_done.size()) break;
    std::uint64_t pstart = static_cast<std::uint64_t>(p) * PART_SIZE;
    std::uint64_t pend = std::min((static_cast<std::uint64_t>(p)+1)*PART_SIZE, size);
    std::uint64_t seg_end = std::min(finish, pend);
    if(!part_done[p]) part_filled[p] += (seg_end - cur);
    cur = seg_end;
    if(!part_done[p] && part_filled[p] == (pend - pstart)) filled_part = p;
  }
  // 3) 若 part 满 → disk 线程 readback + MD4
  if(filled_part){
    std::size_t p = *filled_part;
    std::uint64_t pstart = static_cast<std::uint64_t>(p) * PART_SIZE;
    std::uint64_t pend = std::min((static_cast<std::uint64_t>(p)+1)*PART_SIZE, size);
    co_await boost::asio::post(disk_strand_ex, boost::asio::bind_executor(disk_strand_ex, boost::asio::use_awaitable));   // disk 线程 (经 strand 互斥)
    std::vector<std::byte> buf(pend - pstart);
    f.flush();
    f.seekg(pstart);
    f.read(reinterpret_cast<char*>(buf.data()), pend - pstart);
    f.clear();
    bool iofail = (static_cast<std::uint64_t>(f.gcount()) != (pend - pstart));
    bool corrupt = false;
    if(!iofail){ if(p >= part_hashes.size()) corrupt = true;          // 对端 hashset 不足
                 else { crypto::MD4 m; m.update(buf);
                        if(PartHash::from_bytes(m.finish()) != part_hashes[p]) corrupt = true; } }
    co_await boost::asio::post(net_ex, boost::asio::bind_executor(net_ex, boost::asio::use_awaitable));    // 回网络线程
    if(iofail){
      // F2 (镜像 sync write_block): 回读失败也必须重置记账, 否则留下"块位图全 1 而 part_done=false"
      // 的死局(幂等短路 → 该 part 永不可重写/重验, 每次 resume 立刻以 0 字节失败), 而且 save_met
      // 会把这份毒状态持久化。write_block_async 是 MultiSourceDownload 生产主路径实际调用的写入,
      // 这条分支不修就等于该 bug 在生产路径上依然存在。
      reset_part(p);
      save_met();
      blocks_since_save = 0;
      diag.warn(diag_cat::download, [&]{
        return fmt::format("part {} readback failed after fill, part reset for redownload", p);
      });
      co_return tl::unexpected(make_error_code(errc::io_error));
    }
    if(corrupt){
      // audit C1 (镜像 sync write_block): MD4 不符 = 已写字节损坏。此刻已回到网络线程(状态仅网络线程
      // 变更, 见本函数顶部注释), 重置该 part 记账(block_done 全 false + part_filled 归零 + part_done/
      // part_verified 撤销), 使全部块可重下重验; 否则幂等短路会让重下同批块被静默丢弃 —— 损坏字节
      // 永久留盘、该 part 永不可验。仅重置内存记账, 不动盘上字节(重下块写入自然覆盖)。
      reset_part(p);
      // E1: 立即落盘该重置(镜像 sync write_block), 避免残留的旧 .part.met 继续信任这些已知损坏的块。
      save_met();
      blocks_since_save = 0;
      diag.warn(diag_cat::download, [&]{
        return fmt::format("part {} MD4 mismatch ({} bytes), part reset for redownload", p,
                           pend - pstart);
      });
      co_return tl::unexpected(make_error_code(errc::block_corrupt));
    }
    part_done[p] = true;
    part_verified[p] = true;   // F1: 本进程内真的算过 MD4 并相符
    save_met();   // M2: 网络线程同步写 met (小文件)
    blocks_since_save = 0;
    diag.info(diag_cat::download, [&]{
      return fmt::format("part {} complete, MD4 verified ({} bytes)", p, pend - pstart);
    });
  }
  // E1/F3: 节流落盘置于记账之后, 理由同 sync write_block(避免持久化"块位图全 1 而 part_done=false"
  // 的瞬时中间态, 那正是 resume 死局的来源)。
  if(blocks_since_save >= kSaveMetBlockInterval){ save_met(); blocks_since_save = 0; }
  co_return tl::expected<void,std::error_code>{};
}
bool PartFile::Impl::is_block_done(std::size_t part, std::size_t block_in_part) const noexcept {
  if(part >= block_done.size() || block_in_part >= block_done[part].size()) return false;
  return block_done[part][block_in_part];
}
std::vector<std::pair<std::size_t,std::size_t>> PartFile::Impl::pending_blocks() const {
  std::vector<std::pair<std::size_t,std::size_t>> out;
  for(std::size_t p=0; p<block_done.size(); ++p)
    for(std::size_t b=0; b<block_done[p].size(); ++b)
      if(!block_done[p][b]) out.emplace_back(p, b);
  return out;
}
// 见声明处注释。**纯导出值**: 每次都从块位图重算, 与 save_met() 落盘的是同一张表, 因此不会
// 像累加式记账那样在 reset_part 之后与真值发散(这条性质是本函数存在的全部理由, 不得为性能牺牲)。
// part_done 的 part 直接按整 part 长度计入: 它的块位图必然全 1(write_block* 只在该 part 全部块
// 落盘后才置 part_done, try_load_met/rehash_all 也是二者一起置), 该分支 O(1) 且不会多算。
// 【复杂度如实说明】这条快路径**只覆盖已完成的 part**。从未开始的 part 同样 !part_done, 要走完整的
// per-part 逐块扫描(满 part = 53 块), 而它们在下载的前中期占多数 —— 所以本函数是 O(total_blocks),
// 每写成功一块调一次(SharedState::sync_progress)⇒ 整场下载 O(total_blocks^2)。换言之开销最高的
// 是**开局**而非末期, 末期恰恰是最省的。
// 【为什么可以接受】实测 20GB 顺序填充约 45us/次(全程 ~5.3s CPU)、20GB round-robin 约 113us/次
// (~13.2s), 100GB 外推约 0.5ms/次。而 eD2k 的真实聚合速率是几百 KB/s = 每秒 1-3 块, 即约占网络
// 线程 0.03%; 相对一次 184320 字节的网络接收 + 落盘可以忽略。若将来要做增量维护(缓存 + 在每个
// 置位/清位点同步更新), 必须同时保留一个 debug 断言校验缓存与全量扫描一致, 否则就把"纯导出、
// 不会漂移"这个唯一重要的性质换成了一点用不上的性能。
std::uint64_t PartFile::Impl::done_bytes() const {
  std::uint64_t done = 0;
  for(std::size_t p=0; p<block_done.size(); ++p){
    const std::uint64_t pstart = static_cast<std::uint64_t>(p) * PART_SIZE;
    const std::uint64_t pend = std::min(pstart + PART_SIZE, size);
    if(part_done[p]){ done += (pend - pstart); continue; }
    for(std::size_t b=0; b<block_done[p].size(); ++b){
      if(!block_done[p][b]) continue;
      const std::uint64_t bstart = pstart + static_cast<std::uint64_t>(b) * AICH_BLOCK_SIZE;
      const std::uint64_t bend = std::min(bstart + AICH_BLOCK_SIZE, pend);
      done += (bend - bstart);
    }
  }
  return done;
}
// F1: 完成判定。唯一可信的判据是"每个 part 的 MD4 都真的算过并相符"(part_verified), 而不是
// "met 声称完成"(part_done)。分两级, 兼顾安全与性能:
//   1) 只要还有块没下完 → 直接判否, 不做任何 I/O。这既是最常见的调用情形, 也保住了 D1
//      "恢复部分完成的文件时不重哈希已下部分"的性能。
//   2) 已无块可下(记账上看整文件齐了)→ 在给出肯定答复之前, 必须把尚未校验的 part 回读 + MD4。
//      通过才算完成; 不通过的 part 被 reset_part 退回"全部块待下载", 于是本函数返回 false 且
//      pending_blocks() 非空 —— 调用方(Download::run / MultiSourceDownload::run)据此保留
//      .part.met 并以错误收场, 下次 resume 自然重下该 part, 绝不把残缺文件当成品交付。
// 把校验放在这里(而不是只在 MultiSourceDownload::run 的收尾处调用一次)是刻意的: complete()
// 是本类对外唯一的"完成"断言, 单源 Download::run 的兜底门与 to_known_file() 都经由它, 集中在
// 此处才能保证没有任何一条路径能绕过 MD4 就宣布成功。代价是它可能做 I/O 并修改记账 —— 因此
// 调用方必须在"该 PartFile 没有在途异步写"的静止点调用(现有调用点均满足: run() 的收尾等待已
// 确认所有 worker 退出, 单源路径本身是顺序的)。
bool PartFile::Impl::complete(){
  for(const auto& bits : block_done)
    for(bool d : bits) if(!d) return false;
  if(verify_unverified_parts()) save_met();   // 校验改动了记账(通常是失败重置)→ 立刻持久化
  for(bool v : part_verified) if(!v) return false;
  return true;
}
std::vector<std::pair<std::uint64_t,std::uint64_t>> PartFile::Impl::gaps() const {
  std::vector<std::pair<std::uint64_t,std::uint64_t>> out;
  for(std::size_t i=0;i<part_done.size();++i){
    if(!part_done[i]){
      std::uint64_t pstart = i*PART_SIZE;
      std::uint64_t pend = std::min((i+1)*PART_SIZE, size);
      out.emplace_back(pstart, pend);
    }
  }
  return out;
}
tl::expected<ed2k::share::KnownFile,std::error_code> PartFile::Impl::to_known_file(){
  if(!complete()) return tl::unexpected(make_error_code(errc::hash_mismatch));
  auto aich = aich_hash_file(path);
  if(!aich) return tl::unexpected(aich.error());
  ed2k::share::KnownFile f;
  f.hash = file_hash;
  f.aich_root = *aich;
  f.part_hashes = part_hashes;
  f.path = path;
  f.name = path.filename().string();
  f.size = size;
  return f;
}
// P1(.part 参与分享): 见 part_file.hpp read_verified 声明处的完整论证。这里只做两件事 ——
// (1) 用 part_verified 把范围拦在"MD4 已通过"的 part 之内, (2) 另开只读句柄读盘。
tl::expected<std::vector<std::byte>,std::error_code>
PartFile::Impl::read_verified(std::uint64_t start, std::uint64_t end) const {
  // 长度上限取 PART_SIZE: eD2k 的一次 REQUESTPARTS 槽位最大 ~180KiB(AICH_BLOCK_SIZE), 远小于它;
  // 有个上限是为了不让一个畸形请求把整份文件读进内存。
  if(end <= start || end > size || (end - start) > PART_SIZE)
    return tl::unexpected(make_error_code(errc::io_error));
  const std::size_t first = static_cast<std::size_t>(start / PART_SIZE);
  const std::size_t last  = static_cast<std::size_t>((end - 1) / PART_SIZE);
  for(std::size_t p = first; p <= last; ++p){
    if(p >= part_verified.size() || !part_verified[p])
      return tl::unexpected(make_error_code(errc::no_needed_parts));
  }
  const auto len = static_cast<std::size_t>(end - start);
  std::vector<std::byte> buf(len);
  std::ifstream in(path, std::ios::binary);
  if(!in.is_open()) return tl::unexpected(make_error_code(errc::disk_error));
  in.seekg(static_cast<std::streamoff>(start));
  in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(len));
  if(static_cast<std::size_t>(in.gcount()) != len) return tl::unexpected(make_error_code(errc::disk_error));
  return buf;
}
// P1(.part 参与分享): 见 part_file.hpp to_partial_known_file 声明处。刻意不调 complete() ——
// 那会触发整文件级的回读校验并可能改动记账, 而本函数是"下载途中被反复问到"的观察器。
tl::expected<ed2k::share::KnownFile,std::error_code> PartFile::Impl::to_partial_known_file() const {
  const bool any = std::any_of(part_verified.begin(), part_verified.end(), [](bool v){ return v; });
  if(!any) return tl::unexpected(make_error_code(errc::no_needed_parts));
  ed2k::share::KnownFile f;
  f.hash = file_hash;
  f.part_hashes = part_hashes;
  f.path = path;
  f.name = path.filename().string();
  f.size = size;
  f.available_parts = part_verified;
  return f;
}

PartFile::PartFile(const std::filesystem::path& path, std::uint64_t size, const FileHash& file_hash,
                   std::vector<PartHash> part_hashes)
  : impl_(std::make_unique<Impl>(path, size, file_hash, std::move(part_hashes))) {}
PartFile::~PartFile() = default;
PartFile::PartFile(PartFile&&) noexcept = default;
PartFile& PartFile::operator=(PartFile&&) noexcept = default;

void PartFile::set_diag(DiagSink sink) { impl_->diag = std::move(sink); }
bool PartFile::open_for_write() const noexcept { return impl_->open_for_write(); }
std::vector<std::uint32_t> PartFile::missing_parts_peer_has(const std::vector<bool>& peer_parts) const {
  return impl_->missing_parts_peer_has(peer_parts);
}
tl::expected<void,std::error_code> PartFile::write_block(std::uint64_t start, std::uint64_t end,
                                                         std::span<const std::byte> data) {
  return impl_->write_block(start, end, data);
}
boost::asio::awaitable<tl::expected<void,std::error_code>>
PartFile::write_block_async(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data,
                            boost::asio::any_io_executor disk_ex) {
  co_return co_await impl_->write_block_async(start, end, data, std::move(disk_ex));
}
bool PartFile::is_block_done(std::size_t part, std::size_t block_in_part) const noexcept {
  return impl_->is_block_done(part, block_in_part);
}
std::vector<std::pair<std::size_t,std::size_t>> PartFile::pending_blocks() const {
  return impl_->pending_blocks();
}
std::uint64_t PartFile::done_bytes() const noexcept { return impl_->done_bytes(); }
// F1: 见 Impl::complete() 注释 —— 它可能回读 + MD4 并修正记账, 故这里兜住一切异常(如回读缓冲
// 分配失败)并保守地判为"未完成": 宁可让调用方保留 .part.met 继续下载, 也绝不误报成功。
bool PartFile::complete() const noexcept {
  try { return impl_->complete(); } catch(...) { return false; }
}
std::vector<std::pair<std::uint64_t,std::uint64_t>> PartFile::gaps() const { return impl_->gaps(); }
void PartFile::save_met() const { impl_->save_met(); }
void PartFile::discard_met() const { impl_->remove_met(); }
tl::expected<ed2k::share::KnownFile,std::error_code> PartFile::to_known_file() const {
  return impl_->to_known_file();
}
std::vector<bool> PartFile::verified_parts() const { return impl_->verified_parts(); }
tl::expected<std::vector<std::byte>,std::error_code>
PartFile::read_verified(std::uint64_t start, std::uint64_t end) const {
  return impl_->read_verified(start, end);
}
tl::expected<ed2k::share::KnownFile,std::error_code> PartFile::to_partial_known_file() const {
  return impl_->to_partial_known_file();
}
}
