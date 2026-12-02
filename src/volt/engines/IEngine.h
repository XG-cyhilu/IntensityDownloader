// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "volt/model/model.h"

namespace volt {

using JobId = std::uint64_t;

struct EventPayload {
    JobState state = JobState::Queued;
    std::int64_t done = 0;
    std::int64_t total = 0;
    std::int64_t speed = 0;
    int connections = 0;
    int peers = 0;
    std::string message;
};

using EventSink = std::function<void(const std::string& jobKey, const EventPayload&)>;

class IEngine {
public:
    virtual ~IEngine() = default;

    virtual EngineId id() const = 0;
    virtual std::string name() const = 0;
    virtual const Capability& capability() const = 0;

    virtual bool CanHandle(const Request& request) const = 0;

    virtual bool Submit(const Request& request, JobId& jobIdOut) = 0;
    virtual bool Pause(JobId jobId) = 0;
    virtual bool Resume(JobId jobId) = 0;
    virtual bool Cancel(JobId jobId) = 0;
    virtual bool Remove(JobId jobId) = 0;

    virtual bool Snapshot(JobId jobId, JobSnapshot& out) = 0;

    virtual void SetEventSink(EventSink sink) = 0;
    virtual void Shutdown() = 0;
};

using EnginePtr = std::shared_ptr<IEngine>;

}  // namespace volt
