// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/dispatch/dispatcher.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace volt {

namespace {

bool SchemeIs(const std::string& source, const char* scheme) {
    const std::size_t n = std::strlen(scheme);
    if (source.size() < n) return false;
    for (std::size_t i = 0; i < n; ++i) {
        const char a = static_cast<char>(::tolower(source[i]));
        const char b = static_cast<char>(::tolower(scheme[i]));
        if (a != b) return false;
    }
    return source.size() == n || source[n] == ':';
}

bool SelectKind(const Request& request, const Capability& cap) {
    if (SchemeIs(request.source, "http") || SchemeIs(request.source, "https")) {
        return (SchemeIs(request.source, "https") ? cap.https : cap.http);
    }
    if (SchemeIs(request.source, "ftp")) return cap.ftp;
    if (SchemeIs(request.source, "magnet")) return cap.magnet;
    if (SchemeIs(request.source, "ed2k")) return cap.ed2k;
    return false;
}

bool Satisfies(const Request& request, const Capability& cap, std::string* why = nullptr) {
    if (!SelectKind(request, cap)) {
        if (why) *why = "不支持该链接类型";
        return false;
    }
    if (request.splits > 0 && cap.maxSplits > 0 && request.splits > cap.maxSplits) {
        if (why) {
            *why = "分段 " + std::to_string(request.splits) + " 超过上限 " +
                   std::to_string(cap.maxSplits);
        }
        return false;
    }
    if (request.connections > 0 && cap.maxConnections > 0 &&
        request.connections > cap.maxConnections) {
        if (why) {
            *why = "连接数 " + std::to_string(request.connections) + " 超过上限 " +
                   std::to_string(cap.maxConnections);
        }
        return false;
    }
    if (request.speedLimit > 0 && !cap.rateLimit) {
        if (why) *why = "不支持限速";
        return false;
    }
    if (!request.resume && !cap.resume) {
        if (why) *why = "不支持续传";
        return false;
    }
    return true;
}

}  // namespace

void Dispatcher::Register(EnginePtr engine) {
    if (!engine) return;
    std::lock_guard<std::mutex> lock(mutex_);
    engines_.push_back(std::move(engine));
}

bool Dispatcher::Unregister(EngineId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = std::find_if(engines_.begin(), engines_.end(),
                                 [id](const EnginePtr& e) { return e->id() == id; });
    if (it == engines_.end()) return false;
    (*it)->Shutdown();
    engines_.erase(it);
    return true;
}

EnginePtr Dispatcher::FindById(EngineId id) const {
    for (const auto& engine : engines_) {
        if (engine->id() == id) return engine;
    }
    return nullptr;
}

std::vector<EngineId> Dispatcher::Available() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<EngineId> ids;
    ids.reserve(engines_.size());
    for (const auto& engine : engines_) ids.push_back(engine->id());
    return ids;
}

bool Dispatcher::CapabilityOf(EngineId id, Capability& out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    EnginePtr engine = FindById(id);
    if (!engine) return false;
    out = engine->capability();
    return true;
}

EnginePtr Dispatcher::Pick(const Request& request, std::string* why) const {
    std::lock_guard<std::mutex> lock(mutex_);

    if (!request.autoPick) {
        EnginePtr preferred = FindById(request.preferred);
        if (!preferred) {
            if (why) *why = "引擎未安装";
            return nullptr;
        }
        if (!preferred->CanHandle(request)) {
            if (why) *why = "引擎不支持该链接类型";
            return nullptr;
        }
        if (!Satisfies(request, preferred->capability(), why)) return nullptr;
        return preferred;
    }

    EnginePtr best;
    int bestScore = -1;
    for (const auto& engine : engines_) {
        if (!engine->CanHandle(request)) continue;
        if (!Satisfies(request, engine->capability())) continue;

        const Capability& cap = engine->capability();
        int score = cap.maxSplits + cap.maxConnections;
        if (cap.torrent) score += 2;
        if (cap.ed2k) score += 2;
        if (score > bestScore) {
            bestScore = score;
            best = engine;
        }
    }
    return best;
}

DispatchResult Dispatcher::Submit(const Request& request) {
    DispatchResult result;
    result.engine = request.preferred;

    std::string why;
    EnginePtr engine = Pick(request, &why);
    if (!engine) {
        std::lock_guard<std::mutex> lock(mutex_);
        EnginePtr preferred = FindById(request.preferred);
        if (!request.autoPick && preferred) {
            result.code = 409;
            result.message = preferred->name() + "：" + (why.empty() ? "能力不满足请求" : why);
        } else {
            result.code = 404;
            result.message = "no engine can handle this request";
        }
        return result;
    }

    JobId jobId = 0;
    if (!engine->Submit(request, jobId)) {
        result.code = 500;
        result.message = engine->name() + "：启动失败";
        return result;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        jobs_[request.id] = std::make_pair(engine, jobId);
    }

    result.ok = true;
    result.engine = engine->id();
    result.jobId = jobId;
    return result;
}

bool Dispatcher::Pause(const std::string& jobKey) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = jobs_.find(jobKey);
    if (it == jobs_.end()) return false;
    return it->second.first->Pause(it->second.second);
}

bool Dispatcher::Resume(const std::string& jobKey) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = jobs_.find(jobKey);
    if (it == jobs_.end()) return false;
    return it->second.first->Resume(it->second.second);
}

bool Dispatcher::Cancel(const std::string& jobKey) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = jobs_.find(jobKey);
    if (it == jobs_.end()) return false;
    return it->second.first->Cancel(it->second.second);
}

void Dispatcher::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
    for (const auto& engine : engines_) engine->SetEventSink(sink_);
}

void Dispatcher::Shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& engine : engines_) engine->Shutdown();
    engines_.clear();
    jobs_.clear();
}

}  // namespace volt
