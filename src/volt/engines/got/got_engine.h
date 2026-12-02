// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <string>
#include <vector>

#include "volt/engines/process/process_engine.h"

namespace volt::engines {

class GotEngine final : public ProcessEngine {
public:
    GotEngine(std::wstring gotPath, std::wstring defaultDir);

protected:
    std::vector<std::wstring> BuildArgs(const Request& request, const std::wstring& dir,
                                        const std::wstring& name) const override;
    void OnLine(const std::string& line, Job& job) override;
    JobState OnExit(Job& job, int exitCode) override;
    bool SelfReportsProgress() const override { return true; }

private:
    std::wstring gotPath_;
};

}  // namespace volt::engines
