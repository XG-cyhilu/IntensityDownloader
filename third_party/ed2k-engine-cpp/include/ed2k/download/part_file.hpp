#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <vector>
#include <tl/expected.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include "ed2k/core/hash.hpp"
#include "ed2k/share/known_file.hpp"
#include "ed2k/util/error.hpp"
#include "ed2k/util/diag.hpp"
#include "ed2k/hash/aich_hasher.hpp"   // AICH_BLOCK_SIZE / PART_SIZE single source of truth
namespace ed2k::download {
class PartFile {
 public:
  PartFile(const std::filesystem::path& path, std::uint64_t size, const FileHash& file_hash, std::vector<PartHash> part_hashes);
  // 诊断落点注入(见 ed2k/util/diag.hpp)。构造之后、开始写块之前调用一次即可; 不设置 = 关闭。
  // 与 set_disk_executor 同属"后置注入", 理由相同: 不为一个可选的观测能力去膨胀构造链。
  // 报告的事件: 每个 part 凑满后的 MD4 判决(通过/不符/回读失败), 以及 resume 时对
  // "met 受信但从未校验" part 的补校验结果 —— 这些判决只在 PartFile 内部做得出来,
  // 调用方那侧只看得到一个 block_corrupt 错误码。
  void set_diag(DiagSink sink);
  ~PartFile();
  PartFile(const PartFile&) = delete;
  PartFile& operator=(const PartFile&) = delete;
  PartFile(PartFile&&) noexcept;
  PartFile& operator=(PartFile&&) noexcept;

  bool open_for_write() const noexcept;
  std::vector<std::uint32_t> missing_parts_peer_has(const std::vector<bool>& peer_parts) const;
  tl::expected<void,std::error_code> write_block(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data);
  // P4c-3 M3: async disk write. State (block_done_/part_filled_/part_done_) is only mutated on the
  // network thread; f_ write/readback + MD4 are offloaded via disk_ex.
  // audit C9: all disk-hop work for one PartFile is funneled through a strand owned by this PartFile,
  // so f_ access is serialized regardless of how many threads disk_ex's pool has (defense in depth;
  // correctness no longer depends on the disk pool staying single-threaded).
  // When disk_ex == network thread ex, degrades to post(net) synchronous equivalent (default test path).
  boost::asio::awaitable<tl::expected<void,std::error_code>>
    write_block_async(std::uint64_t start, std::uint64_t end, std::span<const std::byte> data,
                      boost::asio::any_io_executor disk_ex);
  bool is_block_done(std::size_t part, std::size_t block_in_part) const noexcept;  // per-part
  std::vector<std::pair<std::size_t,std::size_t>> pending_blocks() const;          // (part, block_in_part)
  // "此刻已落盘且被块级记账认可的字节数" = 全部 done 块的长度之和(= size 减去 pending_blocks()
  // 的长度之和, 两者是同一件事的两种算法)。这是**进度的唯一真值口径**, 也是 save_met() 写下的
  // 那份状态的标量表示 —— 二者读的是同一个块位图, 因此上报的进度与 .part.met 天然一致, 不需要
  // 任何补偿记账。
  // 关键性质(这正是它存在的理由): 整 part 的 MD4 不符时 reset_part 会把该 part 的全部块退回
  // 待下载(见 audit C1), 本函数的返回值随之**下降**。调用方必须允许进度回退 —— 那些字节确实
  // 不再被任何记账认可, 且会被重新下载; 把它们继续算作已完成, 就会在重下期间把同一批字节计
  // 两次(旧的累加式记账正是这么错的, 见 download.cpp SharedState::sync_progress 注释)。
  // audit A: "被块级记账认可"现在名副其实 —— 块只在**写盘确实成功**(流状态干净)之后才置位;
  // 写不进去的块不计入, 写入路径以 errc::disk_error 收场。此前记账认的只是"我调用过 write",
  // 于是盘写不进去时本函数照样以完整线上速率上涨, 消费方看到的是一次完全健康的假下载。
  std::uint64_t done_bytes() const noexcept;
  // F1: "全部 part 的 MD4 都真的算过并相符"。注意它并非纯粹的观察器:
  //   - 还有块没下完时立即判否, 不做 I/O(最常见情形; 保住"恢复时不重哈希"的性能);
  //   - 记账上已无块可下时, 会把"来自 .part.met 的受信但从未校验"的 part 回读 + MD4 校验;
  //     通过则升格为已校验, 不通过则把该 part 退回"全部块待下载"并立即重写 .part.met
  //     (于是 complete() 为假且 pending_blocks() 非空, 调用方保留续传记账继续下载)。
  // 因此: 必须在该 PartFile 没有在途 write_block_async 的静止点调用(所有现有调用点均满足);
  // 且它是本类对外唯一的"完成"断言 —— 任何下载路径宣布成功前都必须经由它, 绝不能改用
  // BlockAllocator 之类"块已写入"的记账代替(见 download.cpp 审计 C2 注释)。
  bool complete() const noexcept;
  std::vector<std::pair<std::uint64_t,std::uint64_t>> gaps() const;
  // E1: 显式落盘 .part.met(块级 block_done 位图 + part 粒度 gaps)。除内部节流的周期性落盘外,
  // 供暂停/取消/关闭路径在协程退出、本对象析构前调用一次, 避免仅存于内存的块级下载进度丢失
  // (否则 resume 时无法区分"整 part 未下"与"已下大半", 只能整 part 重下)。幂等、可重复调用。
  void save_met() const;
  // 下载完成后丢弃续传记账文件(.part.met): 完成后它已无意义, 留在下载目录会让用户看到
  // 数据文件旁多一个 .part.met 垃圾。幂等; 文件不存在或删除失败都不算错误。
  // 例外: 输出本身是 aMule 风格的 xxx.part 时保留其同侧 xxx.part.met —— 我们不做 aMule
  // 完成时的"重命名为最终文件名", 删掉 met 会让完整的 .part 失去身份(hash/part_hashes/size
  // 都存在 met 里)而被 aMule 当孤儿清理。完整理由见 part_file.cpp 的 remove_met 实现处。
  void discard_met() const;
  tl::expected<ed2k::share::KnownFile,std::error_code> to_known_file() const;

  // === P1(.part 参与分享): 下载中的文件对外供块所需的三个只读入口 ===
  // 背景: 我方在活跃 swarm 里此前**零上传贡献** —— 上传路径唯一的数据源是 KnownFileDB, 而它
  // 只收 scan_dir 扫到的完整文件, 于是对端向我们要正在下载的文件一律 FILEREQANSNOFIL。既减少
  // 全网源数, 也拿不到互惠 credit, 而对端恰恰就是我们的源。
  // 对照 eMule: CPartFile 本身就是 CKnownFile 的子类, 下载中的文件天然参与分享 —— 对外位图由
  // 逐 part 的完成/校验状态生成, 供块的读取先过"该区间已校验"这道门再落盘读。

  // 已通过 MD4 校验的 part 位图(长度 = 数据 part 数, 与 FILESTATUS 的 part 位图同口径)。
  // 【为什么是 part_verified 而不是 part_done】part_done 可以只是 .part.met 的**声称**(未经校验,
  // 见 part_done 声明处的信任模型注释)。对外供块只能用真的算过 MD4 并相符的 part —— 否则我们会
  // 把坏数据传播到全网, 这正是 eMule 只分享已校验 part 的原因。代价是"从 .part.met 恢复的任务在
  // 本进程内重新校验之前对外位图为空", 保守但绝不会传播坏字节。
  std::vector<bool> verified_parts() const;
  // 只读"已校验区间"的读取入口: [start,end) 必须完整落在已校验 part 内, 否则以
  // errc::no_needed_parts 拒绝(该码的语义就是"我此刻没有你要的那些块", 上传侧据此答
  // OP_OUTOFPARTREQS)。越界/长度非法返回 errc::io_error, 读盘失败返回 errc::disk_error。
  // 【为什么单独开一个只读文件句柄而不复用内部的 fstream】内部句柄由本对象的 disk strand 序列化
  // 给写入路径用, 上传侧在网络线程/上传的 disk executor 上碰它就是数据竞争。另开只读句柄之所以
  // 安全: part_verified 是**单调**的(唯一置位处都是 MD4 通过; reset_part 只作用于未校验 part),
  // 而一个 part 校验通过之后它的全部块都已 done, write_block 的幂等短路使其不再被写入 —— 已校验
  // 区间的字节在盘上是静止的。另开的句柄全程只读, 不参与写入, 也不与写入路径争用文件位置。
  // 同步阻塞 I/O: 调用方须在自己的 disk executor 上调用, 不要在网络线程直接调。
  tl::expected<std::vector<std::byte>,std::error_code> read_verified(std::uint64_t start,
                                                                     std::uint64_t end) const;
  // 供 KnownFileDB 登记的"部分文件"分享条目: available_parts = verified_parts(), path 指向
  // 下载中的数据文件。一个已校验 part 都没有时以 errc::no_needed_parts 拒绝(没有任何字节可供,
  // 通告出去只会换来一堆注定被拒的 REQUESTPARTS)。
  // 与 to_known_file() 的分工: 后者是**完成后**的成品条目, 要求 complete() 且带 AICH 根哈希;
  // 本函数刻意**不填 aich_root** —— 残缺文件算不出正确的 AICH 树根, 填一个错的比不填危险得多
  // (对端会拿它去做 recovery 校验)。
  tl::expected<ed2k::share::KnownFile,std::error_code> to_partial_known_file() const;

  // 仅测试注入(生产代码任何路径都不得设置): 模拟 write_at 真实写路径**中途**的磁盘故障 ——
  // 文件已成功打开、写到一半盘满/底层 IO 错误/介质被拔的形状, 与"构造时就打不开"(is_open 短路)
  // 互补。生产恒为空, write_at 内判空短路, 零开销、不改变任何公开行为。
  // stage 指明命中哪一步: 返回 true 时 write_at 会在该步之前预置失败位, 使紧随其后的那次
  // seekp/write/flush 退化为真实失败(fail 态下 fstream 操作全是 no-op), 三个判定分支走的都是
  // 生产代码自己的检查, 注入只制造状态、不绕过逻辑。
  // 注意: 全局注入面, 仅限测试串行使用; 设置/复位必须发生在没有在途写入的时刻(异步路径下钩子
  // 在 disk 线程被调用), 用完必须复位为空(建议 RAII guard), 否则污染同进程内的后续用例。
  enum class WriteFaultStage { seekp = 0, write = 1, flush = 2 };
  inline static std::function<bool(WriteFaultStage stage, std::uint64_t off, std::size_t len)>
      write_fault_hook;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}
