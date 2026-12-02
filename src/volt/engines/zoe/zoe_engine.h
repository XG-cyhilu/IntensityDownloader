// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include <zoe/zoe.h>

#include "volt/engines/IEngine.h"

namespace volt::engines {

struct ZoeBridge;

class ZoeEngine final : public IEngine {
public:
    ZoeEngine();
    ~ZoeEngine() override;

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

private:
    void Emit(const std::string& key, const EventPayload& payload);

    Capability cap_;
    std::shared_ptr<ZoeBridge> bridge_;
    std::mutex mutex_;
    std::map<JobId, std::shared_ptr<zoe::Zoe>> jobs_;
    std::map<JobId, std::shared_future<zoe::ZoeResult>> futures_;
    JobId nextId_ = 1;
};

}  // namespace volt::engines
