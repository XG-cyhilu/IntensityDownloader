// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <string>

#include "volt/engines/process/process_engine.h"

namespace volt::engines {

// BT 引擎：常驻 bt-agent.exe 一次性进程（anacrolix/torrent, MPL-2.0），
// 按秒吐 JSON 进度行，这里解析成 EventPayload。
class BtEngine : public ProcessEngine {
public:
    BtEngine(std::wstring agentPath, std::wstring stateDir, std::wstring defaultDir);

    bool CanHandle(const Request& request) const override;

protected:
    std::vector<std::wstring> BuildArgs(const Request& request, const std::wstring& dir,
                                        const std::wstring& name) const override;
    void OnLine(const std::string& line, Job& job) override;
    bool SelfReportsProgress() const override { return true; }
    std::wstring OutputName(const Request& request, const std::wstring& dir) const override;

private:
    std::wstring agentPath_;
    std::wstring stateDir_;
};

}  // namespace volt::engines
