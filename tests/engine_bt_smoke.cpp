// SPDX-License-Identifier: AGPL-3.0-only
// BT 引擎冒烟：交给 BtEngine 一个带 webseed 的 .torrent，验证 JSON 进度与终态。

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>

#include "volt/engines/bt/bt_engine.h"
#include "xgfs/xgfs.h"

namespace {

struct Waiter {
    std::mutex m;
    std::condition_variable cv;
    volt::JobState last = volt::JobState::Queued;

    void OnEvent(const std::string& key, const volt::EventPayload& payload) {
        {
            std::lock_guard<std::mutex> lock(m);
            last = payload.state;
            std::cout << "  [" << key << "] state=" << static_cast<int>(payload.state) << " "
                      << payload.done << "/" << payload.total << " speed=" << payload.speed
                      << " peers=" << payload.peers
                      << (payload.message.empty() ? "" : " msg=" + payload.message) << "\n";
        }
        cv.notify_all();
    }

    bool WaitFor(volt::JobState terminal, int timeoutMs) {
        std::unique_lock<std::mutex> lock(m);
        return cv.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                           [this, terminal] { return last == terminal; });
    }
};

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::cout << "usage: engine-bt-smoke <runtimeDir> <targetDir> <torrentPath>\n";
        return 2;
    }

    const std::wstring runtimeDir(argv[1], argv[1] + std::strlen(argv[1]));
    const std::wstring targetDir(argv[2], argv[2] + std::strlen(argv[2]));
    const std::string torrent(argv[3]);

    std::string fsErr;
    if (!xgfs::EnsureDir(targetDir, &fsErr)) {
        std::cout << "cannot create target dir: " << fsErr << "\n";
        return 1;
    }

    volt::engines::BtEngine engine(runtimeDir + L"\\bt-agent.exe", targetDir + L"\\..\\bt-smoke-state",
                                   targetDir);

    volt::Request request;
    request.id = "bt-smoke";
    request.source = torrent;
    request.targetDir = targetDir;
    request.preferred = volt::EngineId::GoBt;
    request.autoPick = false;

    if (!engine.CanHandle(request)) {
        std::cout << "engine claims it cannot handle " << torrent << "\n";
        return 1;
    }

    Waiter waiter;
    engine.SetEventSink([&waiter](const std::string& key, const volt::EventPayload& payload) {
        waiter.OnEvent(key, payload);
    });

    volt::JobId jobId = 0;
    if (!engine.Submit(request, jobId)) {
        std::cout << "submit FAILED: " << engine.LastError() << "\n";
        return 1;
    }

    const bool completed = waiter.WaitFor(volt::JobState::Done, 120000);
    volt::JobSnapshot snap;
    engine.Snapshot(jobId, snap);
    std::cout << "final: " << snap.done << "/" << snap.total << " bytes\n";
    engine.Shutdown();

    std::cout << (completed && snap.done > 0 ? "BT CHECK PASSED" : "BT CHECK FAILED") << "\n";
    return completed && snap.done > 0 ? 0 : 1;
}
