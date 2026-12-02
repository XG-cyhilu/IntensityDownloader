#pragma once
#include <system_error>
namespace ed2k {
enum class errc {
  ok = 0, buffer_underflow, bad_magic, unsupported_version,
  malformed_link, invalid_hex, invalid_base32, io_error,
  hash_mismatch, count_too_large,
  connect_failed, connection_closed, timed_out, packet_too_large, decompress_failed,
  login_rejected, server_protocol_error,
  file_not_found = 17, upload_queued, block_corrupt, ip_filtered, tls_error,
  cancelled, both_lowid,
  // F2: 对端答 OP_OUTOFPARTREQS —— "我此刻没有你要的那些块"。这**不是**坏源, 也不是磁盘 IO
  // 错误(此前它被并入 errc::io_error, 而 io_error 是 terminal, 于是该源本次下载被永久报废)。
  // 语义对齐 eMule 的 DS_NONEEDEDPARTS 生命周期: 既不占并发额度也不算死源, 短冷却后仍可复活;
  // aMule 同样只把它记作 DS_ONQUEUE。处置: 断开这次连接、稍后再来问。
  no_needed_parts,
  // 反封禁相位闸门造成的等待(非终态, 只作为"在等什么"的说明附在 connecting/downloading 上,
  // 与 file_not_found / both_lowid 同口径)。语义: 源是已知且可拨的, 只是对该对端的上一次文件
  // 请求距今还不满 peer_reask_interval(生产 600s, 下限来自 eMule MIN_REQUESTTIME=590s, 击穿
  // 会被静默 Ban 2 小时), 于是 worker 停在 await_file_request_slot 里等相位到期。
  // 【为什么必须是独立的值】用户暂停再恢复后最容易撞上它, 而此刻的快照(有源、有 worker、
  // 0 连接、0 排队、0 速度)与"全部 worker 都在重连退避"完全同形 —— 沿用 timed_out 之类的既有
  // 值等于把"刻意等待"说成"出错了", 正好把唯一能区分二者的信息抹掉。
  // 追加在末尾: 既有值的整数编码不能变(消费方按枚举值判定)。
  request_throttled,
  // 本地磁盘写入失败(打开/定位/写/刷新任一步的流状态为坏)。语义: **问题在我方磁盘, 不在对端** ——
  // 保存目录被删/只读/无权限、盘满、可移动介质被拔出。
  // 【为什么必须与 io_error / block_corrupt 分开】此前写盘失败根本不检查, 唯一能暴露它的是"整个
  // part 灌满后回读 MD4 不过", 那条路返回 block_corrupt/io_error —— 二者都是 terminal, 于是
  // peer_worker 把**源**永久丢弃, 换下一个源再灌满一个 part 再报废一次。用户看到"源一个个都坏掉",
  // 真因是自己的盘。分开之后: 磁盘错误不再归咎于任何源, 而是**终止整个任务**(见 download.cpp
  // SharedState::abort_fatal —— 一个盘坏了, 换源没有意义), 并如实上报给调用方, 使 UI 能显示
  // "磁盘写入失败" 而不是含混的 "下载失败"。
  // 【消费方契约】收到本码时: 任务已终止且**不应自动重试**(重试只会重复失败); 已下载的块级进度
  // 已尽力落盘(.part.met), 用户腾出空间/换目录/恢复介质后 resume 可续传; 提示语应指向本地存储,
  // 不要提示"更换服务器/等待更多源"。
  disk_error
};
std::error_code make_error_code(errc) noexcept;
}
template <> struct std::is_error_code_enum<ed2k::errc> : std::true_type {};
