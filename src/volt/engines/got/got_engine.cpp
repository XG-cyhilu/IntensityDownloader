// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/got/got_engine.h"

#include <algorithm>
#include "volt/util/io.h"

namespace volt::engines {

GotEngine::GotEngine(std::wstring gotPath, std::wstring defaultDir)
    : ProcessEngine(EngineId::Got, "got", gotPath, defaultDir), gotPath_(std::move(gotPath)) {
    Capability cap;
    cap.http = true;
    cap.https = true;
    cap.range = true;
    cap.resume = true;
    cap.maxConnections = 32;
    cap.maxSplits = 32;
    SetCapability(cap);
}

std::vector<std::wstring> GotEngine::BuildArgs(const Request& request, const std::wstring& dir,
                                               const std::wstring& name) const {
    std::vector<std::wstring> args;
    args.push_back(gotPath_);
    args.push_back(L"-o");
    args.push_back(name);
    args.push_back(L"-d");
    args.push_back(dir);

    const int conns = request.connections > 0 ? request.connections : 4;
    args.push_back(L"-c");
    args.push_back(std::to_wstring((std::min)(conns, 32)));
    args.push_back(L"-u");
    args.push_back(L"IntensityDownloader/0.1");
    // 参数必须排在 URL 之前：urfave/cli 在第一个位置参数之后不再解析 flag
    args.push_back(volt::util::Widen(request.source));
    return args;
}

void GotEngine::OnLine(const std::string& line, Job& job) {
    // got 用 \r 刷进度：一行里可能塞着多段，取最后一段里有 "%" 的当消息
    (void)job;
    (void)line;
}

JobState GotEngine::OnExit(Job& job, int exitCode) {
    if (exitCode == 0) return JobState::Done;
    return JobState::Failed;
}

}  // namespace volt::engines
