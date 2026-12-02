// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "volt/engines/IEngine.h"

namespace volt::engines {

// hydra 由官方预编译 hydra.dll 提供，运行时动态加载：dll 缺失时引擎标记为不可用，
// 而不是让整个 exe 因为导入表解析失败起不来。
class HydraEngine final : public IEngine {
public:
    HydraEngine(std::wstring hydraDllPath, std::wstring defaultDir);
    ~HydraEngine() override;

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
    struct Impl;
    struct Job {
        JobId id = 0;
        std::string key;
        std::uint64_t hydraId = 0;
        JobSnapshot snap;
    };

    bool Load();
    void Unload();
    bool EnsureEngine();
    void EventLoop();
    std::string LastErrorName(int code) const;

    std::unique_ptr<Impl> api_;
    std::wstring dllPath_;
    std::wstring defaultDir_;

    Capability cap_;
    bool ready_ = false;

    EventSink sink_;
    mutable std::mutex mutex_;
    std::map<JobId, Job> jobs_;
    JobId nextId_ = 1;

    std::atomic<bool> stop_{false};
    std::thread worker_;
    std::string lastError_;
};

}  // namespace volt::engines
