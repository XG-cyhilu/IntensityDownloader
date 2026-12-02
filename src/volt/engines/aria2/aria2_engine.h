// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "volt/engines/IEngine.h"

namespace xgnet { class Client; }
namespace xgcfg { class Value; }
namespace xgproc { class Process; }

namespace volt::engines {

class Aria2Engine final : public IEngine {
public:
    Aria2Engine(std::wstring aria2cPath, std::wstring defaultDir);
    ~Aria2Engine() override;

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

    std::string LastError() const;

private:
    struct Job {
        JobId id = 0;
        std::string key;
        std::string gid;
        JobSnapshot snap;
    };

    bool EnsureDaemon(std::string& err);
    bool Rpc(const std::string& method, const xgcfg::Value& params, xgcfg::Value& result,
             std::string& err);
    void PollLoop();
    void DrainDaemonOutput();

    std::wstring aria2cPath_;
    std::wstring defaultDir_;
    std::wstring workDir_;

    Capability cap_;
    EventSink sink_;
    mutable std::mutex mutex_;

    std::map<JobId, Job> jobs_;
    JobId nextId_ = 1;

    std::unique_ptr<xgnet::Client> client_;
    std::mutex rpcMutex_;
    int port_ = 0;
    std::string secret_;
    bool daemonReady_ = false;

    std::atomic<bool> stop_{false};
    std::unique_ptr<xgproc::Process> process_;
    std::thread poller_;
    std::string lastError_;
};

}  // namespace volt::engines
