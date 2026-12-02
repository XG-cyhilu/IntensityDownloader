// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/gdl/gdl_engine.h"

#include <algorithm>
#include <windows.h>
#include "volt/util/io.h"

namespace volt::engines {

GdlEngine::GdlEngine(std::wstring gdlPath, std::wstring defaultDir)
    : ProcessEngine(EngineId::Gdl, "gdl", gdlPath, defaultDir), gdlPath_(std::move(gdlPath)) {
    Capability cap;
    cap.http = true;
    cap.https = true;
    cap.range = true;
    cap.resume = true;
    cap.maxConnections = 32;
    cap.maxSplits = 32;
    SetCapability(cap);
}

std::vector<std::wstring> GdlEngine::BuildArgs(const Request& request, const std::wstring& dir,
                                               const std::wstring& name) const {
    (void)dir;
    std::vector<std::wstring> args;
    args.push_back(gdlPath_);
    // Go 的 flag 包遇到第一个位置参数就停止解析，flag 必须全部排在 URL 前面
    args.push_back(L"-o");
    args.push_back(name);

    const int conns = request.connections > 0 ? request.connections : 4;
    args.push_back(L"-c");
    args.push_back(std::to_wstring((std::min)(conns, 32)));

    args.push_back(L"-no-color");
    if (request.resume) {
        args.push_back(L"-resume");
        args.push_back(L"-continue-partial");
    }
    args.push_back(volt::util::Widen(request.source));
    return args;
}

JobState GdlEngine::OnExit(Job& job, int exitCode) {
    if (exitCode != 0) return JobState::Failed;

    // gdl 有时忽略 -o，按 URL 推断文件名落盘：这时把文件挪到我们约定的路径上。
    if (volt::engines::DiskFileSize(job.outputPath) == 0) {
        const std::wstring derived =
            volt::util::JoinPath(job.workDir, volt::util::Widen(volt::util::DeriveFilename(job.source)));
        if (derived != job.outputPath && volt::engines::DiskFileSize(derived) > 0) {
            ::MoveFileExW(derived.c_str(), job.outputPath.c_str(),
                          MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
        }
    }
    return JobState::Done;
}

}  // namespace volt::engines
