// SPDX-License-Identifier: AGPL-3.0-only

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>

#include "volt/engines/aria2/aria2_engine.h"
#include "volt/engines/zoe/zoe_engine.h"
#include "xgfs/xgfs.h"

#include <cstdlib>

namespace {

struct Waiter {
    std::mutex m;
    std::condition_variable cv;
    volt::JobState last = volt::JobState::Queued;

    void OnEvent(const std::string& key, const volt::EventPayload& payload) {
        {
            std::lock_guard<std::mutex> lock(m);
            last = payload.state;
            std::cout << "  [" << key << "] state=" << static_cast<int>(payload.state)
                      << " " << payload.done << "/" << payload.total << " speed=" << payload.speed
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

bool RunOne(volt::IEngine& engine, const std::string& url, const std::wstring& dir) {
    Waiter waiter;
    engine.SetEventSink([&waiter](const std::string& key, const volt::EventPayload& payload) {
        waiter.OnEvent(key, payload);
    });

    volt::Request request;
    request.id = "smoke-" + engine.name();
    request.source = url;
    request.targetDir = dir;
    request.splits = 4;
    request.connections = 4;
    request.autoPick = false;
    request.preferred = engine.id();

    volt::JobId jobId = 0;
    if (!engine.Submit(request, jobId)) {
        std::cout << "  submit FAILED\n";
        if (auto* aria = dynamic_cast<volt::engines::Aria2Engine*>(&engine)) {
            std::cout << "  aria2 error: " << aria->LastError() << "\n";
        }
        return false;
    }
    std::cout << "  submitted jobId=" << jobId << "\n";

    const long timeoutMs = [] {
        const char* env = std::getenv("INTS_SMOKE_TIMEOUT_MS");
        return env ? std::atol(env) : 180000L;
    }();

    const bool completed = waiter.WaitFor(volt::JobState::Done, static_cast<int>(timeoutMs));
    volt::JobSnapshot snap;
    engine.Snapshot(jobId, snap);

    if (!completed) {
        std::cout << "  did not finish, last state=" << static_cast<int>(waiter.Last())
                  << " done=" << snap.done << "/" << snap.total << "\n";
        if (auto* aria = dynamic_cast<volt::engines::Aria2Engine*>(&engine)) {
            std::cout << "  aria2 last error: " << aria->LastError() << "\n";
        }
        engine.Cancel(jobId);
        return false;
    }

    std::cout << "  done: " << snap.done << " bytes\n";
    return snap.done > 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cout << "usage: engine-smoke <aria2c.exe> <targetDir> [url]\n";
        return 2;
    }

    const std::wstring aria2c(argv[1], argv[1] + std::strlen(argv[1]));
    const std::wstring targetDir(argv[2], argv[2] + std::strlen(argv[2]));
    const std::string url = argc > 3 ? argv[3]
                                     : "https://ghfast.top/https://raw.githubusercontent.com/octocat/Hello-World/master/README";

    std::string fsErr;
    if (!xgfs::EnsureDir(targetDir, &fsErr)) {
        std::cout << "cannot create target dir: " << fsErr << "\n";
        return 1;
    }

    int failures = 0;

    std::cout << "[zoe] " << url << "\n";
    {
        volt::engines::ZoeEngine engine;
        if (!RunOne(engine, url, targetDir)) ++failures;
        engine.Shutdown();
    }

    std::cout << "[aria2] " << url << "\n";
    {
        volt::engines::Aria2Engine engine(aria2c, targetDir);
        if (!RunOne(engine, url, targetDir)) ++failures;
        engine.Shutdown();
    }

    std::cout << (failures == 0 ? "ENGINE CHECKS PASSED" : "ENGINE CHECKS FAILED") << " (" << failures
              << ")\n";
    return failures == 0 ? 0 : 1;
}
