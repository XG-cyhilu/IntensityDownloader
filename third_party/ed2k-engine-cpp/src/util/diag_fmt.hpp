#pragma once
// 诊断埋点用的内部格式化助手(**私有头**, 不随 install 导出 —— 它依赖 spdlog 自带的 fmt, 而
// fmt 绝不能出现在引擎的公共头里: 公共接口 ed2k/util/diag.hpp 只有 std::function/std::string)。
//
// 为什么用 fmt 而不是 std::format: 见 src/core/hash.cpp 顶部注释 —— libc++ 的 std::format
// 会实例化浮点分支并依赖 to_chars(float), macOS 部署目标 < 13.3 时因 availability 检查无法编译,
// 本仓库因此全局回避 std::format。fmt 由已有的 spdlog::spdlog(PUBLIC 链接, 见 CMakeLists.txt:40)
// 传递提供, **不是新增第三方依赖**。
#include <chrono>
#include <cstdint>
#include <string>
#include <system_error>
#include <spdlog/fmt/fmt.h>
#include "ed2k/core/hash.hpp"
#include "ed2k/server/messages.hpp"

namespace ed2k::diag_fmt {

// 源端点的稳定文本身份。
// HighID: id 就是 wire 序的 IPv4, 打成点分十进制。
// LowID:  id 是**服务器分配的编号而不是地址**(见 server/messages.hpp low_id()), 按点分十进制打出来
//         会是一个与该对端毫无关系的公网地址 —— 那正是排查时最容易被误导的地方, 故显式标注。
inline std::string endpoint(const server::SourceEndpoint& ep) {
  if(ep.low_id()) return fmt::format("lowid#{}:{}", ep.id, ep.port);
  return fmt::format("{}:{}", IPv4::from_wire(ep.id).to_dotted(), ep.port);
}

inline std::string ipport(IPv4 ip, std::uint16_t port) {
  return fmt::format("{}:{}", ip.to_dotted(), port);
}

// 错误码的可读形式。空 error_code(成功)统一打 "ok", 避免出现 "system:0" 这种噪声。
inline std::string ec(std::error_code e) {
  if(!e) return "ok";
  return e.message();
}

// 毫秒计时的统一呈现(整数毫秒, 不带小数——排查看的是量级, 不是精度)。
inline std::int64_t ms_since(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now() - start).count();
}

inline std::int64_t as_ms(std::chrono::milliseconds d) { return d.count(); }

}  // namespace ed2k::diag_fmt
