// SPDX-License-Identifier: AGPL-3.0-only

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>

#include "volt/engines/gdl/gdl_engine.h"
#include "volt/engines/got/got_engine.h"
#include "volt/engines/hydra/hydra_engine.h"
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
                      << (payload.message.empty() ? "" : " msg=" + payload.message) << "\n";
        }
        cv.notify_all();
    }

    bool WaitFor(volt::JobState terminal, int timeoutMs) {
        std::unique_lock<std::mutex> lock(m);
        return cv.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                           [this, terminal] { return last == terminal; });
    }

    volt::JobState Last() {
        std::lock_guard<std::mutex> lock(m);
        return last;
    }
};

bool RunOne(volt::IEngine& engine, const std::string& url, const std::wstring& dir,
            const std::string& filename) {
    Waiter waiter;
    engine.SetEventSink([&waiter](const std::string& key, const volt::EventPayload& payload) {
        waiter.OnEvent(key, payload);
    });

    volt::Request request;
    request.id = "smoke-" + engine.name();
    request.source = url;
    request.targetDir = dir;
    request.filename = std::wstring(filename.begin(), filename.end());
    request.splits = 4;
    request.connections = 4;
    request.autoPick = false;
    request.preferred = engine.id();

    volt::JobId jobId = 0;
    if (!engine.Submit(request, jobId)) {
        std::cout << "  submit FAILED\n";
        return false;
    }
    std::cout << "  submitted jobId=" << jobId << "\n";

    const bool completed = waiter.WaitFor(volt::JobState::Done, 120000);
    volt::JobSnapshot snap;
    engine.Snapshot(jobId, snap);

    if (!completed) {
        std::cout << "  did not finish, last state=" << static_cast<int>(waiter.Last())
                  << " done=" << snap.done << "/" << snap.total << "\n";
        engine.Cancel(jobId);
        return false;
    }

    std::cout << "  done: " << snap.done << " bytes\n";
    return snap.done > 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cout << "usage: engine-more-smoke <runtimeDir> <targetDir> [url]\n";
        return 2;
    }

    const std::string runtime(argv[1]);
    const std::wstring runtimeDir(argv[1], argv[1] + std::strlen(argv[1]));
    const std::wstring targetDir(argv[2], argv[2] + std::strlen(argv[2]));
    const std::string url =
        argc > 3 ? argv[3]
                 : "https://ghfast.top/https://raw.githubusercontent.com/octocat/Hello-World/master/README";

    std::string fsErr;
    if (!xgfs::EnsureDir(targetDir, &fsErr)) {
        std::cout << "cannot create target dir: " << fsErr << "\n";
        return 1;
    }

    int failures = 0;

    std::cout << "[hydra] " << url << "\n";
    {
        volt::engines::HydraEngine engine(runtimeDir + L"\\hydra.dll", targetDir);
        if (!engine.Ready()) {
            std::cout << "  engine unavailable: " << engine.LastError() << "\n";
            ++failures;
        } else if (!RunOne(engine, url, targetDir, "hydra.bin")) {
            ++failures;
        }
        engine.Shutdown();
    }

    std::cout << "[got] " << url << "\n";
    {
        volt::engines::GotEngine engine(runtimeDir + L"\\got.exe", targetDir);
        if (!RunOne(engine, url, targetDir, "got.bin")) ++failures;
        engine.Shutdown();
    }

    std::cout << "[gdl] " << url << "\n";
    {
        volt::engines::GdlEngine engine(runtimeDir + L"\\gdl.exe", targetDir);
        if (!RunOne(engine, url, targetDir, "gdl.bin")) ++failures;
        engine.Shutdown();
    }

    (void)runtime;

    std::cout << (failures == 0 ? "ENGINE CHECKS PASSED" : "ENGINE CHECKS FAILED") << " ("
              << failures << ")\n";
    return failures == 0 ? 0 : 1;
}
