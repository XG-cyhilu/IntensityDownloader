#pragma once
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

// 诊断事件接口。
//
// 存在动机: 本引擎此前**完全没有**可观测性 —— 每一次"下载不动"的排查只能靠 DownloadStats 那四个
// 计数器倒推, 往往要反复出安装包让用户实测再从截图猜。真正的根因(setup 阶段串行、竞速败者被丢弃、
// 字节序写反)全是靠通读代码发现的, 不是靠观测。本接口的目标是: 下一次"下不动"时, 一份日志就能看出
// 卡在哪一步、哪个源、什么错误码。
//
// 为什么不是直接在引擎里用 spdlog: 引擎是被嵌入的库(GDownload 桌面端 / CLI / 未来的其它宿主),
// 日志后端、级别、落盘位置都应当由宿主决定。引擎只负责"把事件如实报出来", 用一个纯 std 的回调
// 传给宿主。src/session/session.cpp 里既有的那十几处 spdlog::warn 是历史遗留(只覆盖持久化/bind
// 失败, 不覆盖任何网络/取源/下载路径), 不在本接口的替代范围内。
//
// 与 ed2k/util/log.hpp 的关系: 那个更早的全局 log_handler 至今零调用点(只有 cli_smoke_test 在用),
// 且不满足本接口的两条硬要求 —— 它没有 category, 且每次 emit 都要抢一把全局 mutex(即便没设 handler),
// 因此无法用在"每个块、每个 peer 都会走到"的路径上。本接口刻意另起一套, 不改动它以免破坏公共 API。
namespace ed2k {

// 诊断事件级别。数值单调递增, DiagSink 用 "level >= 阈值" 过滤。
// off 只用作"关闭"的阈值, **不得**作为事件级别传给 DiagSink::log。
enum class DiagLevel : int { trace = 0, debug = 1, info = 2, warn = 3, error = 4, off = 5 };

// "trace"/"debug"/... ; 未知值返回 "?"。返回的是静态字面量, 永不失效。
const char* to_string(DiagLevel level) noexcept;
// 解析级别名("trace"/"debug"/"info"/"warn"/"error"/"off", 大小写敏感); 不认识则返回 fallback。
DiagLevel parse_diag_level(std::string_view name, DiagLevel fallback = DiagLevel::info) noexcept;

// 诊断事件回调。
//
// 契约(宿主必须遵守, 违反会导致进程终止或引擎状态损坏):
//  1. **不得抛出异常**。回调在网络线程上被同步调用, 且调用点全部位于 detached 协程内(noexcept
//     上下文) —— 抛出会 std::terminate。DiagSink::log 仍裹了 try/catch 兜底, 但那只保证引擎不崩,
//     抛异常的那条事件会被静默丢弃。
//  2. **不得反过来调用引擎的任何方法**(Session::add_download/cancel/pause、Download::run 等)。
//     引擎内部状态无锁(单网络线程模型), 从事件回调里重入等于在自己的调用栈中间改自己的状态。
//     正确做法: 把事件转投到宿主自己的日志线程 / UI 线程后再处理。
//  3. **应尽快返回**。它阻塞的是整条下载流水线所在的那唯一一个网络线程; 同步写文件是可以接受的
//     (spdlog 的 sink 有自己的缓冲), 但不要在里面做网络 IO 或等锁。
//  4. category 在引擎内部恒为指向静态字面量的 string_view(见下方 diag_cat), 但宿主若要跨线程
//     转投**必须自行拷贝**, 不得假定其生命周期 —— 这是接口契约, 不是当前实现的巧合。
//  5. message 按值移交给宿主, 宿主可以随意 move/持有。
using DiagFn = std::function<void(DiagLevel /*level*/, std::string_view /*category*/,
                                  std::string /*message*/)>;

// 事件分类(按子系统)。埋点一律用这些常量而非裸字面量, 便于宿主按 category 过滤。
namespace diag_cat {
inline constexpr std::string_view server   = "server";    // 服务器登录 / TCP GETSOURCES / UDP 全局取源
inline constexpr std::string_view peer     = "peer";      // 单个 peer worker 的生命周期
inline constexpr std::string_view download = "download";  // 编排层: setup 竞速 / 块分配 / 校验 / 收尾
inline constexpr std::string_view kad      = "kad";       // Kad(DHT) 查源
inline constexpr std::string_view sx       = "sx";        // SX2 源交换
inline constexpr std::string_view queue    = "queue";     // 并发名额 / 防封禁账本 / 上传排队
}  // namespace diag_cat

// 诊断事件落点。按值持有、可自由拷贝进协程帧(内部是 shared_ptr, 拷贝 = 一次引用计数)。
//
// **零开销契约**(本接口最硬的一条要求):
//   未设置回调时(默认构造), min_ 恒为 DiagLevel::off, 于是 enabled() 恒为 false, 每个埋点退化为
//   "一次寄存器内的整数比较 + 一次几乎总不跳转的分支"。消息串**根本不会被构造** —— log() 的第三个
//   形参是一个惰性求值的可调用对象, 只有在该级别真正开启时才会被调用。这条路径上每个块、每个 peer
//   都会走到, 绝不能因为加了日志把下载拖慢。
//
// 用法:
//   sink.debug(diag_cat::peer, [&]{ return fmt::format("{} connected", ep); });
// 而**不是**:
//   sink.debug(diag_cat::peer, fmt::format("{} connected", ep));   // 这样会无条件格式化, 违反契约
// 后者在编译期就会失败(形参必须可调用), 因此契约由类型系统兜底, 不靠自觉。
class DiagSink {
 public:
  DiagSink() = default;
  // fn 为空时等价于默认构造(恒关闭), 无论 min_level 传什么。
  // 注意 min_ 的初值判的是 **fn_** 而不是 fn: 成员按声明顺序初始化, fn_ 先于 min_, 而 fn_ 的
  // 初始化已经把 fn move 空了 —— 在这里再读 fn 恒为假, 结果是任何 sink 都被初始化成 off,
  // 整套诊断静默失效(初版就是这么写的, 由 tests/diag_test.cpp 当场逮住)。
  DiagSink(DiagFn fn, DiagLevel min_level)
      : fn_(fn ? std::make_shared<const DiagFn>(std::move(fn)) : nullptr),
        min_(fn_ ? min_level : DiagLevel::off) {}

  // 该级别是否开启。**纯整数比较**, 不解引用任何指针 —— 这是零开销契约的实现。
  // 未设置回调时 min_ == off(5), 而任何真实事件级别 <= error(4), 故恒为 false。
  [[nodiscard]] bool enabled(DiagLevel level) const noexcept { return level >= min_; }
  [[nodiscard]] bool active() const noexcept { return static_cast<bool>(fn_); }
  [[nodiscard]] DiagLevel min_level() const noexcept { return min_; }

  // 记录一条事件。make_message 是任意返回 std::string 的可调用对象, 仅在 enabled(level) 为真时
  // 被调用一次。noexcept: 宿主回调抛出的异常在此吞掉(见 DiagFn 契约第 1 条), 消息构造本身抛出
  // (如 bad_alloc)同样吞掉 —— 诊断绝不该成为下载失败的原因。
  template <class MakeMessage>
  void log(DiagLevel level, std::string_view category, MakeMessage&& make_message) const noexcept {
    if (!enabled(level)) return;
    emit_slow_(level, category, std::forward<MakeMessage>(make_message));
  }

  // 便捷包装。级别选择约定(见 docs 与各埋点处注释):
  //   trace — 每个块 / 每个包级别的高频事件, 默认不开, 只在复现具体协议问题时开。
  //   debug — 每个 peer / 每次连接尝试级别; 一次下载几百行, 是"下不动"排查的主力级别。
  //   info  — 里程碑: 登录结果、每轮取源的汇总、setup 胜出者、拿到上传槽、任务收尾。
  //   warn  — 非预期但可恢复: MD4 校验失败、源耗尽空转、被账本挡下的异常情况。
  //   error — 下载失败 / setup 全军覆没。
  template <class M> void trace(std::string_view c, M&& m) const noexcept { log(DiagLevel::trace, c, std::forward<M>(m)); }
  template <class M> void debug(std::string_view c, M&& m) const noexcept { log(DiagLevel::debug, c, std::forward<M>(m)); }
  template <class M> void info (std::string_view c, M&& m) const noexcept { log(DiagLevel::info,  c, std::forward<M>(m)); }
  template <class M> void warn (std::string_view c, M&& m) const noexcept { log(DiagLevel::warn,  c, std::forward<M>(m)); }
  template <class M> void error(std::string_view c, M&& m) const noexcept { log(DiagLevel::error, c, std::forward<M>(m)); }

 private:
  // 冷路径: 只有 enabled() 为真才会走到。刻意不 inline 进 log() 的热路径判断里, 让编译器有机会
  // 把开启判断压成单条 cmp+jcc。
  template <class MakeMessage>
  void emit_slow_(DiagLevel level, std::string_view category, MakeMessage&& make) const noexcept {
    if (!fn_) return;   // 防御: enabled() 只看级别, 理论上够, 但空指针解引用的代价太大不值得赌
    try {
      (*fn_)(level, category, std::string(std::forward<MakeMessage>(make)()));
    } catch (...) {
      // 见 DiagFn 契约第 1 条: 宿主不该抛; 真抛了就丢弃这条事件, 绝不让诊断影响下载。
    }
  }

  std::shared_ptr<const DiagFn> fn_;   // 拷贝 DiagSink = 引用计数 +1, 不复制 std::function
  DiagLevel min_ = DiagLevel::off;     // fn_ 为空时恒为 off, 使 enabled() 无需读 fn_
};

}  // namespace ed2k
