// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/got/got_engine.h"

#include <algorithm>
#include <cstdio>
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
    // got 自己报 "INTSDL <done> <total> <speed>"：它的文件是预分配的，
    // 按磁盘大小推算会在第一秒就报满。
    if (line.rfind("INTSDL ", 0) != 0) return;
    std::int64_t done = 0;
    std::int64_t total = 0;
    std::int64_t speed = 0;
    if (std::sscanf(line.c_str() + 7, "%lld %lld %lld", &done, &total, &speed) != 3) return;

    JobSnapshot snapshot;
    snapshot.done = done;
    snapshot.total = total;
    snapshot.speed = speed;
    UpdateReported(job, snapshot);
}

JobState GotEngine::OnExit(Job& job, int exitCode) {
    if (exitCode == 0) return JobState::Done;
    return JobState::Failed;
}

}  // namespace volt::engines
