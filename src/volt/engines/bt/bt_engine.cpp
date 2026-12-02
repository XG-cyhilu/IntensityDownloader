// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/bt/bt_engine.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>

#include <windows.h>

#include "volt/util/io.h"

namespace volt::engines {

namespace {

bool FileExists(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

std::string ExtractString(const std::string& line, const std::string& key) {
    const std::string pattern = "\"" + key + "\":\"";
    const size_t pos = line.find(pattern);
    if (pos == std::string::npos) return std::string();
    const size_t start = pos + pattern.size();
    const size_t end = line.find('"', start);
    if (end == std::string::npos) return std::string();
    return line.substr(start, end - start);
}

std::int64_t ExtractNumber(const std::string& line, const std::string& key) {
    const std::string pattern = "\"" + key + "\":";
    const size_t pos = line.find(pattern);
    if (pos == std::string::npos) return 0;
    const size_t start = pos + pattern.size();
    const size_t end = line.find_first_of(",}", start);
    if (end == std::string::npos) return 0;
    return std::strtoll(line.substr(start, end - start).c_str(), nullptr, 10);
}

}  // namespace

BtEngine::BtEngine(std::wstring agentPath, std::wstring stateDir, std::wstring defaultDir)
    : ProcessEngine(EngineId::GoBt, "anacrolix-bt", agentPath, defaultDir),
      agentPath_(std::move(agentPath)),
      stateDir_(std::move(stateDir)) {
    ::CreateDirectoryW(stateDir_.c_str(), nullptr);
    Capability cap;
    cap.torrent = true;
    cap.magnet = true;
    cap.range = true;
    cap.resume = true;
    cap.maxConnections = 200;
    SetCapability(cap);
}

bool BtEngine::CanHandle(const Request& request) const {
    std::string src = request.source;
    for (auto& ch : src) ch = static_cast<char>(::tolower(ch));
    if (src.rfind("magnet:", 0) == 0) return true;
    if (src.size() > 8 && src.rfind(".torrent") == src.size() - 8) return true;
    return FileExists(volt::util::Widen(request.source));
}

std::vector<std::wstring> BtEngine::BuildArgs(const Request& request, const std::wstring& dir,
                                              const std::wstring& name) const {
    (void)name;
    std::vector<std::wstring> args;
    args.push_back(agentPath_);
    args.push_back(L"-out");
    args.push_back(dir);
    args.push_back(L"-state");
    args.push_back(stateDir_);
    args.push_back(volt::util::Widen(request.source));
    return args;
}

std::wstring BtEngine::OutputName(const Request& request, const std::wstring& dir) const {
    (void)dir;
    if (!request.filename.empty()) return request.filename;

    const std::string src = request.source;
    if (src.rfind("magnet:", 0) == 0) {
        // 磁力链拿不到名字，先用 info hash 占位；真实进度靠子进程 JSON。
        const std::size_t xt = src.find("urn:btih:");
        if (xt != std::string::npos && xt + 9 + 40 <= src.size()) {
            return L"bt-" + volt::util::Widen(src.substr(xt + 9, 40)) + L".torrent";
        }
        return L"bt-magnet.torrent";
    }
    // .torrent 的落盘名由种子元数据决定，这里只是占位。
    return L"bt-torrent.bin";
}

void BtEngine::OnLine(const std::string& line, Job& job) {
    if (line.size() < 2 || line.front() != '{') return;

    const std::string state = ExtractString(line, "state");
    JobSnapshot snap;
    snap.done = ExtractNumber(line, "done");
    snap.total = ExtractNumber(line, "total");
    snap.speed = ExtractNumber(line, "speed");
    snap.peers = static_cast<int>(ExtractNumber(line, "peers"));

    if (state.find("error") == 0) return;
    if (state.find("metadata") == 0 || state.find("running") == 0 || state.find("done") == 0) {
        UpdateReported(job, snap);
    }
}

}  // namespace volt::engines
