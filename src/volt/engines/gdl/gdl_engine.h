// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <string>
#include <vector>

#include "volt/engines/process/process_engine.h"

namespace volt::engines {

class GdlEngine final : public ProcessEngine {
public:
    GdlEngine(std::wstring gdlPath, std::wstring defaultDir);

protected:
    std::vector<std::wstring> BuildArgs(const Request& request, const std::wstring& dir,
                                        const std::wstring& name) const override;
    JobState OnExit(Job& job, int exitCode) override;

private:
    std::wstring gdlPath_;
};

}  // namespace volt::engines
