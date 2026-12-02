// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "volt/engines/IEngine.h"

namespace ed2k::net { class IoRuntime; }
namespace ed2k::session { class Session; }

namespace volt::engines {

// eD2k 引擎：直接用 ed2k-engine-cpp 的 Session 门面。
// Session 的所有调用都必须在它的网络线程上，所以这里套一层 post + 阻塞取值的壳。
class Ed2kEngine final : public IEngine {
public:
    Ed2kEngine(std::wstring dataDir, std::wstring defaultDir);
    ~Ed2kEngine() override;

    EngineId id() const override;
    std::string name() const override;
    const Capability& capability() const override;

    bool CanHandle(const Request& request) const override;

    bool Submit(const Request& request, JobId& jobIdOut) override;
    bool Pause(JobId jobId) override;
    bool Resume(JobId jobId) override;
    bool Cancel(JobId jobId) override;
    bool Remove(JobId jobId) override;

    bool Snapshot(JobId jobId, JobSnapshot& out) override;

    void SetEventSink(EventSink sink) override;
    void Shutdown() override;

    bool Ready() const { return ready_; }
    std::string LastError() const;

private:
    struct Job {
        JobId id = 0;
        std::string key;
        std::uint64_t taskId = 0;
        JobSnapshot snap;
        std::int64_t lastBytes = 0;
        std::int64_t lastTickMs = 0;
    };

    void StartRuntime();
    void StartSession();
    void PollLoop();
    void HandleTaskEvent(std::uint64_t taskId, int state, std::uint64_t done, std::uint64_t total,
                         std::int64_t speed);
    void Notify(const std::string& key, const EventPayload& payload);

    std::unique_ptr<ed2k::net::IoRuntime> runtime_;
    ed2k::session::Session* session_ = nullptr;
    std::thread io_;
    std::thread poller_;
    std::atomic<bool> stop_{false};
    bool ready_ = false;

    std::wstring dataDir_;
    std::wstring defaultDir_;

    Capability cap_;
    EventSink sink_;
    mutable std::mutex mutex_;
    std::map<JobId, Job> jobs_;
    JobId nextId_ = 1;
    std::string lastError_;
};

}  // namespace volt::engines
