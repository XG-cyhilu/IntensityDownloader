// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/process/process_engine.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <thread>

#include <windows.h>

#include <xgnet/xgnet.h>
#include <xgproc/xgproc.h>

#include "volt/util/io.h"

namespace volt::engines {

namespace {

bool IsTerminal(JobState state) {
    return state == JobState::Done || state == JobState::Failed || state == JobState::Canceled;
}

std::int64_t DiskSize(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!::GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) return 0;
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    return static_cast<std::int64_t>(static_cast<std::uint64_t>(data.nFileSizeHigh) << 32) |
           static_cast<std::int64_t>(data.nFileSizeLow);
}

// HEAD 一次拿 Content-Length，进程型引擎没有结构化进度，总长度只能靠这个。
std::int64_t ProbeContentLength(const std::string& url) {
    if (url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0) return 0;

    xgnet::Client client;
    xgnet::Request request;
    request.url = url;
    request.method = "HEAD";
    request.timeoutMs = 15000;
    request.connectTimeoutMs = 8000;
    request.acceptGzip = false;
    request.userAgent = "IntensityDownloader/0.1";

    xgnet::Response response;
    if (!client.Perform(request, response) || !response.IsSuccess()) return 0;

    std::string length;
    if (!response.Header("Content-Length", length) || length.empty()) return 0;
    return std::strtoll(length.c_str(), nullptr, 10);
}

}  // namespace

std::int64_t DiskFileSize(const std::wstring& path) { return DiskSize(path); }

std::wstring ProcessEngine::OutputName(const Request& request, const std::wstring& dir) const {
    (void)dir;
    std::string filename = util::Narrow(request.filename);
    if (filename.empty()) filename = util::DeriveFilename(request.source);
    return util::Widen(filename);
}

void ProcessEngine::UpdateReported(Job& job, const JobSnapshot& snapshot) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (job.cancelRequested) return;
    if (snapshot.total > 0) job.snap.total = snapshot.total;
    job.snap.done = snapshot.done;
    job.snap.speed = snapshot.speed;
    job.snap.peers = snapshot.peers;
    job.snap.connections = snapshot.peers;
}

ProcessEngine::ProcessEngine(EngineId id, std::string name, std::wstring exePath,
                             std::wstring defaultDir)
    : engineId_(id),
      engineName_(std::move(name)),
      exePath_(std::move(exePath)),
      defaultDir_(std::move(defaultDir)) {}

ProcessEngine::~ProcessEngine() { Shutdown(); }

EngineId ProcessEngine::id() const { return engineId_; }
std::string ProcessEngine::name() const { return engineName_; }
const Capability& ProcessEngine::capability() const { return cap_; }

bool ProcessEngine::CanHandle(const Request& request) const {
    const std::string& src = request.source;
    const size_t pos = src.find("://");
    if (pos == std::string::npos) return false;

    std::string scheme = src.substr(0, pos);
    for (auto& ch : scheme) ch = static_cast<char>(::tolower(ch));
    return (cap_.http && scheme == "http") || (cap_.https && scheme == "https") ||
           (cap_.ftp && scheme == "ftp") || (cap_.magnet && scheme == "magnet");
}

std::string ProcessEngine::LastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

JobState ProcessEngine::OnExit(Job& job, int exitCode) {
    (void)job;
    return exitCode == 0 ? JobState::Done : JobState::Failed;
}

void ProcessEngine::Notify(const std::string& key, const EventPayload& payload) {
    EventSink sink;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sink = sink_;
    }
    if (sink) sink(key, payload);
}

bool ProcessEngine::Submit(const Request& request, JobId& jobIdOut) {
    const std::wstring dir = request.targetDir.empty() ? defaultDir_ : request.targetDir;
    const std::wstring name = OutputName(request, dir);
    const std::wstring outputPath = util::JoinPath(dir, name);

    std::vector<std::wstring> args = BuildArgs(request, dir, name);
    xgproc::Options options;
    options.commandLine = xgproc::JoinArgs(args);
    options.workDir = dir;
    options.outputEncoding = xgproc::Encoding::Auto;

    auto process = std::make_unique<xgproc::Process>();
    if (!process->Start(options)) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "failed to start " + util::Narrow(exePath_);
        return false;
    }

    auto job = std::make_shared<Job>();
    job->id = nextId_++;
    job->key = request.id;
    job->source = request.source;
    job->outputPath = outputPath;
    job->workDir = dir;
    job->process = std::move(process);
    job->snap.state = JobState::Running;
    job->lastTick = std::chrono::steady_clock::now();

    if (!monitor_.joinable()) {
        stop_ = false;
        monitor_ = std::thread(&ProcessEngine::MonitorLoop, this);
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        jobs_[job->id] = job;
    }

    // 总长度另开一条线程去探，别让 HEAD 卡住监视循环
    std::thread([this, job] {
        const std::int64_t total = ProbeContentLength(job->source);
        if (total <= 0) return;
        EventPayload payload;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (IsTerminal(job->snap.state)) return;
            job->snap.total = total;
            payload.state = job->snap.state;
            payload.done = job->snap.done;
            payload.total = total;
        }
        Notify(job->key, payload);
    }).detach();

    jobIdOut = job->id;
    return true;
}

bool ProcessEngine::Pause(JobId jobId) {
    (void)jobId;
    return false;  // 这几款 CLI 没有暂停能力
}

bool ProcessEngine::Resume(JobId jobId) {
    (void)jobId;
    return false;
}

bool ProcessEngine::Cancel(JobId jobId) {
    std::shared_ptr<Job> job;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        job = it->second;
        job->cancelRequested = true;
        job->snap.state = JobState::Canceled;
    }
    if (job->process) job->process->Stop(800);

    EventPayload payload;
    payload.state = JobState::Canceled;
    Notify(job->key, payload);
    return true;
}

bool ProcessEngine::Remove(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    if (!IsTerminal(it->second->snap.state)) return false;
    if (it->second->process && it->second->process->IsRunning()) return false;
    jobs_.erase(it);
    return true;
}

bool ProcessEngine::Snapshot(JobId jobId, JobSnapshot& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    out = it->second->snap;
    return true;
}

void ProcessEngine::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
}

void ProcessEngine::MonitorLoop() {
    while (!stop_) {
        std::vector<std::shared_ptr<Job>> active;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& item : jobs_) {
                if (!IsTerminal(item.second->snap.state)) active.push_back(item.second);
            }
        }

        for (auto& job : active) {
            xgproc::Line line;
            while (job->process && job->process->Poll(line, 0)) {
                job->pendingMessage = line.text;
                OnLine(line.text, *job);
            }

            const std::int64_t bytes = SelfReportsProgress() ? 0 : DiskSize(job->outputPath);
            const auto now = std::chrono::steady_clock::now();

            EventPayload payload;
            bool deliver = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (job->cancelRequested) continue;

                const JobState previous = job->snap.state;
                const double seconds =
                    std::chrono::duration<double>(now - job->lastTick).count();
                const std::int64_t delta = bytes - job->lastBytes;

                job->snap.state = JobState::Running;
                if (!SelfReportsProgress()) {
                    job->snap.done = bytes;
                    if (seconds > 0.05) {
                        const double rate = static_cast<double>(delta) / seconds;
                        job->snap.speed = rate > 0 ? static_cast<std::int64_t>(rate) : 0;
                    }
                }
                job->lastBytes = bytes;
                job->lastTick = now;

                if (job->process && !job->process->IsRunning()) {
                    const int code = job->process->ExitCode();
                    const JobState final = OnExit(*job, code);
                    job->snap.state = final;
                    job->snap.speed = 0;
                    if (final == JobState::Done) {
                        if (job->snap.total > 0) job->snap.done = job->snap.total;
                        else job->snap.total = job->snap.done;
                    } else if (final == JobState::Failed) {
                        payload.message = job->pendingMessage.empty()
                                              ? "engine process exited with code " +
                                                    std::to_string(code)
                                              : job->pendingMessage;
                    }
                }

                payload.state = job->snap.state;
                payload.done = job->snap.done;
                payload.total = job->snap.total;
                payload.speed = job->snap.speed;
                payload.connections = job->snap.connections;
                deliver = payload.state != previous || !IsTerminal(payload.state);
            }

            if (deliver) Notify(job->key, payload);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
}

void ProcessEngine::Shutdown() {
    stop_ = true;
    if (monitor_.joinable()) monitor_.join();

    std::vector<std::shared_ptr<Job>> all;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& item : jobs_) all.push_back(item.second);
        jobs_.clear();
        sink_ = nullptr;
    }
    for (auto& job : all) {
        if (job->process) job->process->Stop(1000);
    }
}

}  // namespace volt::engines
