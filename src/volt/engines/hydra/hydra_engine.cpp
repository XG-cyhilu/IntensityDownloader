// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/hydra/hydra_engine.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <vector>

#include <windows.h>

#include "hydra.h"
#include "volt/util/io.h"

namespace volt::engines {

namespace {

template <typename Func>
bool BindProc(HMODULE module, const char* name, Func& fn) {
    fn = reinterpret_cast<Func>(::GetProcAddress(module, name));
    return fn != nullptr;
}

JobState MapHydraState(std::uint32_t state) {
    switch (state) {
        case HYDRA_JOB_CREATED: return JobState::Queued;
        case HYDRA_JOB_QUEUED: return JobState::Queued;
        case HYDRA_JOB_RESOLVING: return JobState::Connecting;
        case HYDRA_JOB_DOWNLOADING: return JobState::Running;
        case HYDRA_JOB_PAUSED: return JobState::Paused;
        case HYDRA_JOB_VERIFYING: return JobState::Merging;
        case HYDRA_JOB_COMPLETED: return JobState::Done;
        case HYDRA_JOB_FAILED: return JobState::Failed;
        case HYDRA_JOB_CANCELLED: return JobState::Canceled;
        default: return JobState::Queued;
    }
}

bool IsTerminal(JobState state) {
    return state == JobState::Done || state == JobState::Failed || state == JobState::Canceled;
}

}  // namespace

struct HydraEngine::Impl {
    HMODULE module = nullptr;
    hydra_engine_t* engine = nullptr;

    decltype(&hydra_ffi_abi_version) abi_version = nullptr;
    decltype(&hydra_error_name) error_name = nullptr;
    decltype(&hydra_last_error) last_error = nullptr;
    decltype(&hydra_error_free) error_free = nullptr;
    decltype(&hydra_string_free) string_free = nullptr;
    decltype(&hydra_engine_config_init) engine_config_init = nullptr;
    decltype(&hydra_job_config_init) job_config_init = nullptr;
    decltype(&hydra_engine_create) engine_create = nullptr;
    decltype(&hydra_engine_destroy) engine_destroy = nullptr;
    decltype(&hydra_engine_shutdown) engine_shutdown = nullptr;
    decltype(&hydra_engine_set_max_bytes_per_second) engine_set_rate = nullptr;
    decltype(&hydra_job_create) job_create = nullptr;
    decltype(&hydra_job_start) job_start = nullptr;
    decltype(&hydra_job_pause) job_pause = nullptr;
    decltype(&hydra_job_resume) job_resume = nullptr;
    decltype(&hydra_job_cancel) job_cancel = nullptr;
    decltype(&hydra_job_remove) job_remove = nullptr;
    decltype(&hydra_job_get_snapshot) job_get_snapshot = nullptr;
    decltype(&hydra_job_snapshot_free) job_snapshot_free = nullptr;
    decltype(&hydra_event_wait) event_wait = nullptr;
    decltype(&hydra_job_set_max_bytes_per_second) job_set_rate = nullptr;
};

HydraEngine::HydraEngine(std::wstring hydraDllPath, std::wstring defaultDir)
    : api_(std::make_unique<Impl>()),
      dllPath_(std::move(hydraDllPath)),
      defaultDir_(std::move(defaultDir)) {
    cap_.http = true;
    cap_.https = true;
    cap_.ftp = true;
    cap_.metalink = true;
    cap_.range = true;
    cap_.resume = true;
    cap_.rateLimit = true;
    cap_.checksum = true;
    cap_.maxConnections = 16;
    cap_.maxSplits = 16;

    ready_ = Load();
}

HydraEngine::~HydraEngine() { Shutdown(); }

EngineId HydraEngine::id() const { return EngineId::Hydra; }
std::string HydraEngine::name() const { return "hydra"; }
const Capability& HydraEngine::capability() const { return cap_; }

bool HydraEngine::Load() {
    api_->module = ::LoadLibraryW(dllPath_.c_str());
    if (!api_->module) {
        lastError_ = "cannot load " + util::Narrow(dllPath_);
        return false;
    }

    bool ok = BindProc(api_->module, "hydra_ffi_abi_version", api_->abi_version) &&
              BindProc(api_->module, "hydra_error_name", api_->error_name) &&
              BindProc(api_->module, "hydra_last_error", api_->last_error) &&
              BindProc(api_->module, "hydra_error_free", api_->error_free) &&
              BindProc(api_->module, "hydra_string_free", api_->string_free) &&
              BindProc(api_->module, "hydra_engine_config_init", api_->engine_config_init) &&
              BindProc(api_->module, "hydra_job_config_init", api_->job_config_init) &&
              BindProc(api_->module, "hydra_engine_create", api_->engine_create) &&
              BindProc(api_->module, "hydra_engine_destroy", api_->engine_destroy) &&
              BindProc(api_->module, "hydra_engine_shutdown", api_->engine_shutdown) &&
              BindProc(api_->module, "hydra_engine_set_max_bytes_per_second",
                       api_->engine_set_rate) &&
              BindProc(api_->module, "hydra_job_create", api_->job_create) &&
              BindProc(api_->module, "hydra_job_start", api_->job_start) &&
              BindProc(api_->module, "hydra_job_pause", api_->job_pause) &&
              BindProc(api_->module, "hydra_job_resume", api_->job_resume) &&
              BindProc(api_->module, "hydra_job_cancel", api_->job_cancel) &&
              BindProc(api_->module, "hydra_job_remove", api_->job_remove) &&
              BindProc(api_->module, "hydra_job_get_snapshot", api_->job_get_snapshot) &&
              BindProc(api_->module, "hydra_job_snapshot_free", api_->job_snapshot_free) &&
              BindProc(api_->module, "hydra_event_wait", api_->event_wait) &&
              BindProc(api_->module, "hydra_job_set_max_bytes_per_second", api_->job_set_rate);

    if (!ok) {
        lastError_ = "hydra.dll does not export the expected ABI";
        Unload();
        return false;
    }

    const std::uint32_t abi = api_->abi_version();
    if (abi != HYDRA_FFI_ABI_VERSION) {
        lastError_ = "hydra ABI mismatch: header 1, library " + std::to_string(abi);
        Unload();
        return false;
    }

    return true;
}

void HydraEngine::Unload() {
    if (api_->engine && api_->engine_shutdown && api_->engine_destroy) {
        api_->engine_shutdown(api_->engine, 1000);
        api_->engine_destroy(api_->engine);
        api_->engine = nullptr;
    }
    if (api_->module) {
        ::FreeLibrary(api_->module);
        api_->module = nullptr;
    }
    api_ = std::make_unique<Impl>();
    ready_ = false;
}

std::string HydraEngine::LastErrorName(int code) const {
    if (!api_ || !api_->error_name) return std::to_string(code);
    const char* name = api_->error_name(static_cast<std::uint32_t>(code));
    return name ? std::string(name) : std::to_string(code);
}

bool HydraEngine::CanHandle(const Request& request) const {
    const std::string& src = request.source;
    const size_t pos = src.find("://");
    if (pos == std::string::npos) return false;

    std::string scheme = src.substr(0, pos);
    for (auto& ch : scheme) ch = static_cast<char>(::tolower(ch));
    return scheme == "http" || scheme == "https" || scheme == "ftp";
}

std::string HydraEngine::LastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

bool HydraEngine::EnsureEngine() {
    if (api_->engine) return true;

    hydra_engine_config_t cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    if (api_->engine_config_init(&cfg, static_cast<std::uint32_t>(sizeof(cfg))) != HYDRA_OK) {
        lastError_ = "hydra_engine_config_init failed";
        return false;
    }
    cfg.max_jobs = 8;
    cfg.max_connections = 16;
    cfg.max_retries = 3;
    cfg.progress_interval_ms = 200;

    api_->engine = api_->engine_create(&cfg);
    if (!api_->engine) {
        lastError_ = "hydra_engine_create failed";
        return false;
    }

    stop_ = false;
    worker_ = std::thread(&HydraEngine::EventLoop, this);
    return true;
}

bool HydraEngine::Submit(const Request& request, JobId& jobIdOut) {
    if (!ready_) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "hydra engine is not available";
        return false;
    }

    if (!EnsureEngine()) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "cannot start the hydra engine";
        return false;
    }

    std::string filename = util::Narrow(request.filename);
    if (filename.empty()) filename = util::DeriveFilename(request.source);
    const std::wstring target = util::JoinPath(request.targetDir.empty() ? defaultDir_
                                                                        : request.targetDir,
                                              util::Widen(filename));

    hydra_job_config_t jobCfg;
    std::memset(&jobCfg, 0, sizeof(jobCfg));
    if (api_->job_config_init(&jobCfg, static_cast<std::uint32_t>(sizeof(jobCfg))) != HYDRA_OK) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "hydra_job_config_init failed";
        return false;
    }

    std::vector<const char*> urls;
    urls.push_back(request.source.c_str());
    std::vector<std::string> mirrors = request.mirrors;
    for (const auto& mirror : mirrors) urls.push_back(mirror.c_str());

    const std::string outputPath = util::Narrow(target);
    jobCfg.urls = urls.data();
    jobCfg.url_count = urls.size();
    jobCfg.output_path = outputPath.c_str();
    jobCfg.max_connections = static_cast<std::uint32_t>((std::max)(0, request.connections));
    jobCfg.max_bytes_per_second = static_cast<std::uint64_t>((std::max)(std::int64_t(0), request.speedLimit));
    jobCfg.resume = request.resume ? 1 : 0;
    jobCfg.auto_start = 0;

    hydra_job_id_t hydraId = 0;
    if (api_->job_create(api_->engine, &jobCfg, &hydraId) != HYDRA_OK) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "hydra_job_create failed";
        return false;
    }

    if (request.speedLimit > 0) {
        api_->job_set_rate(api_->engine, hydraId,
                           static_cast<std::uint64_t>(request.speedLimit));
    }

    if (api_->job_start(api_->engine, hydraId) != HYDRA_OK) {
        api_->job_cancel(api_->engine, hydraId, HYDRA_CANCEL_KEEP_PARTIAL);
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "hydra_job_start failed";
        return false;
    }

    const JobId id = nextId_++;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        Job job;
        job.id = id;
        job.key = request.id;
        job.hydraId = hydraId;
        job.snap.state = JobState::Connecting;
        jobs_[id] = std::move(job);
    }

    jobIdOut = id;
    return true;
}

bool HydraEngine::Pause(JobId jobId) {
    if (!ready_) return false;
    std::uint64_t hydraId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        hydraId = it->second.hydraId;
    }
    return api_->job_pause(api_->engine, hydraId) == HYDRA_OK;
}

bool HydraEngine::Resume(JobId jobId) {
    if (!ready_) return false;
    std::uint64_t hydraId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        hydraId = it->second.hydraId;
    }
    return api_->job_resume(api_->engine, hydraId) == HYDRA_OK;
}

bool HydraEngine::Cancel(JobId jobId) {
    if (!ready_) return false;
    std::uint64_t hydraId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        hydraId = it->second.hydraId;
    }
    return api_->job_cancel(api_->engine, hydraId, HYDRA_CANCEL_KEEP_PARTIAL) == HYDRA_OK;
}

bool HydraEngine::Remove(JobId jobId) {
    if (!ready_) return false;
    std::uint64_t hydraId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        if (!IsTerminal(it->second.snap.state)) return false;
        hydraId = it->second.hydraId;
        jobs_.erase(it);
    }
    api_->job_remove(api_->engine, hydraId);
    return true;
}

bool HydraEngine::Snapshot(JobId jobId, JobSnapshot& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    out = it->second.snap;
    return true;
}

void HydraEngine::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
}

void HydraEngine::EventLoop() {
    while (!stop_) {
        hydra_event_t ev;
        std::memset(&ev, 0, sizeof(ev));
        const int rc = static_cast<int>(api_->event_wait(api_->engine, 250, &ev));
        if (rc == HYDRA_ERR_AGAIN) continue;
        if (rc == HYDRA_ERR_SHUTDOWN) break;
        if (rc != HYDRA_OK) {
            std::lock_guard<std::mutex> lock(mutex_);
            lastError_ = "hydra_event_wait: " + LastErrorName(rc);
            continue;
        }
        if (ev.job_id == 0) continue;

        EventPayload payload;
        std::string key;
        bool deliver = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            Job* job = nullptr;
            for (auto& item : jobs_) {
                if (item.second.hydraId == ev.job_id) {
                    job = &item.second;
                    break;
                }
            }
            if (!job) continue;

            const JobState state = MapHydraState(ev.state);
            const bool transition = state != job->snap.state;

            job->snap.done = static_cast<std::int64_t>(ev.progress.bytes_downloaded);
            job->snap.total = static_cast<std::int64_t>(ev.progress.total_bytes);
            job->snap.speed = static_cast<std::int64_t>(ev.progress.bytes_per_second);
            job->snap.connections = static_cast<int>(ev.progress.active_connections);
            job->snap.peers = static_cast<int>(ev.progress.active_sources);
            job->snap.state = state;

            key = job->key;
            payload.state = state;
            payload.done = job->snap.done;
            payload.total = job->snap.total;
            payload.speed = job->snap.speed;
            payload.connections = job->snap.connections;
            payload.peers = job->snap.peers;
            deliver = transition || ev.kind == HYDRA_EVENT_PROGRESS;

            if (state == JobState::Failed && ev.kind == HYDRA_EVENT_FAILED) {
                payload.message = LastErrorName(static_cast<int>(ev.error));
            }
        }

        if (deliver) {
            EventSink sink;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                sink = sink_;
            }
            if (sink) sink(key, payload);
        }
    }
}

void HydraEngine::Shutdown() {
    stop_ = true;
    if (worker_.joinable()) worker_.join();

    if (ready_ && api_->engine) {
        api_->engine_shutdown(api_->engine, 2000);
        api_->engine_destroy(api_->engine);
        api_->engine = nullptr;
    }

    if (api_->module) {
        ::FreeLibrary(api_->module);
        api_->module = nullptr;
    }

    ready_ = false;

    std::lock_guard<std::mutex> lock(mutex_);
    jobs_.clear();
    sink_ = nullptr;
}

}  // namespace volt::engines
