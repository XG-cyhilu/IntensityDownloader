// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <string>

namespace volt {
class Dispatcher;
}

namespace volt::engines {

// 运行时目录布局：所有引擎二进制都放在同一个 runtime 目录里。
struct EngineLaunchOptions {
    std::wstring runtimeDir;   // hydra.dll / aria2c.exe / got.exe / gdl.exe
    std::wstring defaultDir;   // 默认下载目录
    std::wstring stateDir;     // 预留：引擎状态文件目录
};

// 按 runtime 目录里实际存在的文件注册引擎；返回注册成功的个数。
int RegisterBuiltinEngines(Dispatcher& dispatcher, const EngineLaunchOptions& options);

}  // namespace volt::engines
