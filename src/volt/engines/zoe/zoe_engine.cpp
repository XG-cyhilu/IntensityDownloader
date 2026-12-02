// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/zoe/zoe_engine.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include <zoe/zoe.h>

#include "volt/util/io.h"

namespace volt::engines {

struct ZoeBridge {
    std::mutex m;
    std::map<JobId, JobSnapshot> snaps;
    std::map<JobId, std::string> keys;
    std::map<JobId, std::chrono::steady_clock::time_point> lastEmit;
    EventSink sink;
    bool alive = true;
};

namespace {

std::atomic<int> g_zoeUsers{0};

JobState MapState(zoe::ZoeResult result) {
    switch (result) {
        case zoe::ZoeResult::SUCCESSED: return JobState::Done;
        case zoe::ZoeResult::CANCELED: return JobState::Canceled;
        default: return JobState::Failed;
    }
}

}  // namespace

ZoeEngine::ZoeEngine() {
    if (g_zoeUsers.fetch_add(1) == 0) zoe::Zoe::GlobalInit();

    bridge_ = std::make_shared<ZoeBridge>();

    cap_.http = true;
    cap_.https = true;
    cap_.ftp = true;
    cap_.range = true;
    cap_.resume = true;
    cap_.rateLimit = true;
    cap_.checksum = true;
    cap_.maxConnections = 32;
    cap_.maxSplits = 32;
}

ZoeEngine::~ZoeEngine() {
    Shutdown();
    if (g_zoeUsers.fetch_sub(1) == 1) zoe::Zoe::GlobalUnInit();
}

EngineId ZoeEngine::id() const { return EngineId::Zoe; }
std::string ZoeEngine::name() const { return "Zoe"; }
const Capability& ZoeEngine::capability() const { return cap_; }

bool ZoeEngine::CanHandle(const Request& request) const {
    const std::string& src = request.source;
    const size_t pos = src.find("://");
    if (pos == std::string::npos) return false;
    std::string scheme = src.substr(0, pos);
    for (auto& ch : scheme) ch = static_cast<char>(::tolower(ch));
    return scheme == "http" || scheme == "https" || scheme == "ftp";
}

void ZoeEngine::Emit(const std::string& key, const EventPayload& payload) {
    EventSink sink;
    {
        std::lock_guard<std::mutex> lock(bridge_->m);
        if (!bridge_->alive) return;
        sink = bridge_->sink;
    }
    if (sink) sink(key, payload);
}

bool ZoeEngine::Submit(const Request& request, JobId& jobIdOut) {
    if (!CanHandle(request)) return false;

    std::string filename = util::Narrow(request.filename);
    if (filename.empty()) filename = util::DeriveFilename(request.source);
    const std::wstring target = util::JoinPath(request.targetDir, util::Widen(filename));

    const JobId id = nextId_++;

    auto downloader = std::make_shared<zoe::Zoe>();

    int threads = request.splits > 0 ? request.splits : request.connections;
    if (threads <= 0) threads = 8;
    threads = (std::min)(threads, 32);
    downloader->setThreadNum(threads);

    if (request.splits > 0) {
        downloader->setSlicePolicy(zoe::SlicePolicy::FixedNum, request.splits);
    }
    if (request.speedLimit > 0) {
        downloader->setMaxDownloadSpeed(static_cast<int32_t>(request.speedLimit));
    }
    if (!request.hashHex.empty()) {
        zoe::HashType type = zoe::HashType::SHA256;
        if (request.hashAlg == "md5") type = zoe::HashType::MD5;
        else if (request.hashAlg == "crc32") type = zoe::HashType::CRC32;
        downloader->setHashVerifyPolicy(zoe::HashVerifyPolicy::AlwaysVerify, type, request.hashHex);
    }

    {
        std::lock_guard<std::mutex> lock(bridge_->m);
        bridge_->snaps[id] = JobSnapshot{};
        bridge_->snaps[id].state = JobState::Connecting;
        bridge_->keys[id] = request.id;
    }

    auto bridge = bridge_;
    const std::string key = request.id;

    auto future = downloader->start(
        std::wstring(request.source.begin(), request.source.end()), target,
        [bridge, id, key](zoe::ZoeResult result) {
            JobState state = MapState(result);
            EventPayload payload;
            {
                std::lock_guard<std::mutex> lock(bridge->m);
                if (!bridge->alive) return;
                bridge->snaps[id].state = state;
                if (state == JobState::Done && bridge->snaps[id].total > 0) {
                    bridge->snaps[id].done = bridge->snaps[id].total;
                }
                payload.state = state;
                payload.done = bridge->snaps[id].done;
                payload.total = bridge->snaps[id].total;
                if (state == JobState::Failed) {
                    payload.message = zoe::Zoe::GetResultString(result);
                }
                if (state != JobState::Running) bridge->snaps[id].speed = 0;
            }
            EventSink sink;
            {
                std::lock_guard<std::mutex> lock(bridge->m);
                sink = bridge->sink;
            }
            if (sink) sink(key, payload);
        },
        [bridge, id, key](int64_t total, int64_t downloaded) {
            EventPayload payload;
            {
                std::lock_guard<std::mutex> lock(bridge->m);
                if (!bridge->alive) return;
                auto& snap = bridge->snaps[id];
                snap.total = total;
                snap.done = downloaded;
                snap.state = JobState::Running;
                payload.state = JobState::Running;
                payload.done = downloaded;
                payload.total = total;
                payload.speed = snap.speed;

                const auto now = std::chrono::steady_clock::now();
                auto it = bridge->lastEmit.find(id);
                if (it != bridge->lastEmit.end() && now - it->second < std::chrono::milliseconds(100)) {
                    return;
                }
                bridge->lastEmit[id] = now;
            }
            EventSink sink;
            {
                std::lock_guard<std::mutex> lock(bridge->m);
                sink = bridge->sink;
            }
            if (sink) sink(key, payload);
        },
        [bridge, id](int64_t bytesPerSec) {
            std::lock_guard<std::mutex> lock(bridge->m);
            if (!bridge->alive) return;
            bridge->snaps[id].speed = bytesPerSec;
        });

    {
        std::lock_guard<std::mutex> lock(mutex_);
        jobs_[id] = std::move(downloader);
        futures_[id] = future;
    }

    jobIdOut = id;
    Emit(key, EventPayload{JobState::Connecting, 0, 0, 0, threads, 0, ""});
    return true;
}

bool ZoeEngine::Pause(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    it->second->pause();
    return true;
}

bool ZoeEngine::Resume(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    it->second->resume();
    return true;
}

bool ZoeEngine::Cancel(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    it->second->stop();
    return true;
}

bool ZoeEngine::Remove(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;

    JobState state = JobState::Canceled;
    {
        std::lock_guard<std::mutex> bridgeLock(bridge_->m);
        state = bridge_->snaps[jobId].state;
    }
    if (state == JobState::Running || state == JobState::Connecting) return false;

    jobs_.erase(it);
    auto fit = futures_.find(jobId);
    if (fit != futures_.end()) futures_.erase(fit);
    return true;
}

bool ZoeEngine::Snapshot(JobId jobId, JobSnapshot& out) {
    std::lock_guard<std::mutex> lock(bridge_->m);
    auto it = bridge_->snaps.find(jobId);
    if (it == bridge_->snaps.end()) return false;
    out = it->second;
    return true;
}

void ZoeEngine::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(bridge_->m);
    bridge_->sink = std::move(sink);
}

void ZoeEngine::Shutdown() {
    std::vector<std::shared_ptr<zoe::Zoe>> downloads;
    std::vector<std::shared_future<zoe::ZoeResult>> futures;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& item : jobs_) downloads.push_back(item.second);
        for (auto& item : futures_) futures.push_back(item.second);
        jobs_.clear();
        futures_.clear();
    }

    for (auto& dl : downloads) dl->stop();

    for (auto& future : futures) {
        if (future.valid()) future.wait_for(std::chrono::milliseconds(2000));
    }

    std::lock_guard<std::mutex> lock(bridge_->m);
    bridge_->alive = false;
    bridge_->sink = nullptr;
}

}  // namespace volt::engines
