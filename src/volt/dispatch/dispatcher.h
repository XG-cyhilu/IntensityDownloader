// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "volt/engines/IEngine.h"
#include "volt/model/model.h"

namespace volt {

struct DispatchResult {
    bool ok = false;
    int code = 0;
    std::string message;
    EngineId engine = EngineId::Mock;
    JobId jobId = 0;
};

class Dispatcher {
public:
    void Register(EnginePtr engine);
    bool Unregister(EngineId id);

    EnginePtr Pick(const Request& request, std::string* why = nullptr) const;
    std::vector<EngineId> Available() const;
    bool CapabilityOf(EngineId id, Capability& out) const;

    DispatchResult Submit(const Request& request);

    bool Pause(const std::string& jobKey);
    bool Resume(const std::string& jobKey);
    bool Cancel(const std::string& jobKey);

    void SetEventSink(EventSink sink);
    void Shutdown();

private:
    EnginePtr FindById(EngineId id) const;

    mutable std::mutex mutex_;
    std::vector<EnginePtr> engines_;
    std::map<std::string, std::pair<EnginePtr, JobId>> jobs_;
    EventSink sink_;
};

}  // namespace volt
