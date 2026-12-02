// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/ed2k/ed2k_engine.h"

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <future>
#include <variant>
#include <vector>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/post.hpp>

#include "ed2k/link/ed2k_link.hpp"
#include "ed2k/net/runtime.hpp"
#include "ed2k/session/session.hpp"
#include "volt/util/io.h"

namespace volt::engines {

namespace {

JobState MapTaskState(int state) {
    using ed2k::session::TaskState;
    switch (static_cast<TaskState>(state)) {
        case TaskState::queued: return JobState::Queued;
        case TaskState::connecting: return JobState::Connecting;
        case TaskState::downloading: return JobState::Running;
        case TaskState::paused: return JobState::Paused;
        case TaskState::completed: return JobState::Done;
        case TaskState::failed: return JobState::Failed;
        case TaskState::cancelled: return JobState::Canceled;
        default: return JobState::Queued;
    }
}

bool IsTerminal(JobState state) {
    return state == JobState::Done || state == JobState::Failed || state == JobState::Canceled;
}

}  // namespace

Ed2kEngine::Ed2kEngine(std::wstring dataDir, std::wstring defaultDir)
    : dataDir_(std::move(dataDir)), defaultDir_(std::move(defaultDir)) {
    cap_.ed2k = true;
    cap_.resume = true;
    cap_.maxConnections = 8;
    cap_.maxSplits = 8;

    StartRuntime();
}

Ed2kEngine::~Ed2kEngine() { Shutdown(); }

EngineId Ed2kEngine::id() const { return EngineId::Ed2k; }
std::string Ed2kEngine::name() const { return "ed2k"; }
const Capability& Ed2kEngine::capability() const { return cap_; }

bool Ed2kEngine::CanHandle(const Request& request) const {
    return request.source.rfind("ed2k://", 0) == 0;
}

std::string Ed2kEngine::LastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

void Ed2kEngine::StartRuntime() {
    try {
        runtime_ = std::make_unique<ed2k::net::IoRuntime>();
    } catch (const std::exception& e) {
        lastError_ = std::string("cannot create ed2k runtime: ") + e.what();
        return;
    }

    io_ = std::thread([this] {
        try {
            runtime_->run();
        } catch (...) {
        }
    });

    StartSession();
}

void Ed2kEngine::StartSession() {
    if (!runtime_) return;

    auto created = std::make_shared<std::promise<bool>>();
    auto future = created->get_future();

    boost::asio::post(runtime_->executor(), [this, created] {
        try {
            ed2k::session::SessionConfig config;
            config.nickname = "IntsDl";
            config.data_dir = std::filesystem::path(dataDir_);
            config.max_concurrent_tasks = 3;
            config.enable_kad = true;

            session_ = new ed2k::session::Session(*runtime_, std::move(config));
            session_->set_event_handler([this](const ed2k::session::SessionEvent& event) {
                if (const auto* task = std::get_if<ed2k::session::TaskStateEvent>(&event)) {
                    HandleTaskEvent(task->task_id, static_cast<int>(task->state),
                                    task->bytes_done, task->total_size, 0);
                }
            });

            // 内建服务器列表兜底登录，拿不到源也能靠 Kad
            boost::asio::co_spawn(
                runtime_->context(),
                [this]() -> boost::asio::awaitable<void> {
                    co_await session_->connect_server(std::nullopt);
                    co_return;
                },
                boost::asio::detached);

            created->set_value(true);
        } catch (const std::exception& e) {
            lastError_ = std::string("cannot create ed2k session: ") + e.what();
            created->set_value(false);
        }
    });

    if (future.wait_for(std::chrono::seconds(10)) != std::future_status::ready ||
        !future.get()) {
        return;
    }

    ready_ = true;
    stop_ = false;
    poller_ = std::thread(&Ed2kEngine::PollLoop, this);
}

void Ed2kEngine::Notify(const std::string& key, const EventPayload& payload) {
    EventSink sink;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sink = sink_;
    }
    if (sink) sink(key, payload);
}

void Ed2kEngine::HandleTaskEvent(std::uint64_t taskId, int state, std::uint64_t done,
                                 std::uint64_t total, std::int64_t speed) {
    EventPayload payload;
    std::string key;
    bool deliver = false;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        Job* job = nullptr;
        for (auto& item : jobs_) {
            if (item.second.taskId == taskId) {
                job = &item.second;
                break;
            }
        }
        if (!job) return;

        const JobState mapped = MapTaskState(state);
        const bool transition = mapped != job->snap.state;

        job->snap.state = mapped;
        if (done > 0) job->snap.done = static_cast<std::int64_t>(done);
        if (total > 0) job->snap.total = static_cast<std::int64_t>(total);
        if (speed > 0) job->snap.speed = speed;

        payload.state = job->snap.state;
        payload.done = job->snap.done;
        payload.total = job->snap.total;
        payload.speed = job->snap.speed;
        payload.connections = job->snap.connections;
        payload.peers = job->snap.peers;

        deliver = transition || !IsTerminal(job->snap.state);
        key = job->key;
    }

    if (deliver) Notify(key, payload);
}

void Ed2kEngine::PollLoop() {
    while (!stop_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        if (stop_ || !runtime_ || !session_) continue;

        boost::asio::post(runtime_->executor(), [this] {
            if (!session_) return;

            const auto snaps = session_->query_all();
            std::vector<std::pair<std::uint64_t, ed2k::session::TaskSnapshot>> work;
            work.reserve(snaps.size());
            for (const auto& snap : snaps) work.emplace_back(snap.id, snap);

            for (const auto& item : work) {
                HandleTaskEvent(item.first, static_cast<int>(item.second.state),
                                item.second.bytes_done, item.second.total_size,
                                static_cast<std::int64_t>(item.second.speed_bps));
            }
        });
    }
}

bool Ed2kEngine::Submit(const Request& request, JobId& jobIdOut) {
    if (!ready_ || !runtime_ || !session_) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "ed2k engine is not available";
        return false;
    }

    const auto parsed = ed2k::parse_link(request.source);
    if (!parsed.has_value()) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "not an ed2k link";
        return false;
    }
    const auto* fileLink = std::get_if<ed2k::Ed2kFileLink>(&parsed.value());
    if (!fileLink) {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = "only ed2k://|file| links are supported";
        return false;
    }

    const std::wstring dir = request.targetDir.empty() ? defaultDir_ : request.targetDir;
    const std::filesystem::path saveDir(dir);

    std::promise<std::uint64_t> result;
    auto future = result.get_future();

    boost::asio::post(runtime_->executor(), [this, link = *fileLink, saveDir, &result] {
        try {
            result.set_value(session_->add_download(link, saveDir));
        } catch (const std::exception& e) {
            lastError_ = std::string("add_download failed: ") + e.what();
            result.set_value(0);
        }
    });

    std::uint64_t taskId = 0;
    if (future.wait_for(std::chrono::seconds(15)) == std::future_status::ready) {
        taskId = future.get();
    }

    if (taskId == 0) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (lastError_.empty()) lastError_ = "add_download returned no task";
        return false;
    }

    const JobId id = nextId_++;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        Job job;
        job.id = id;
        job.key = request.id;
        job.taskId = taskId;
        job.snap.state = JobState::Queued;
        jobs_[id] = job;
    }

    jobIdOut = id;
    return true;
}

bool Ed2kEngine::Pause(JobId jobId) {
    if (!ready_ || !session_) return false;
    std::uint64_t taskId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        taskId = it->second.taskId;
    }

    std::promise<bool> done;
    auto future = done.get_future();
    boost::asio::post(runtime_->executor(), [this, taskId, &done] {
        done.set_value(session_ && session_->pause(taskId));
    });
    return future.wait_for(std::chrono::seconds(5)) == std::future_status::ready && future.get();
}

bool Ed2kEngine::Resume(JobId jobId) {
    if (!ready_ || !session_) return false;
    std::uint64_t taskId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        taskId = it->second.taskId;
    }

    std::promise<bool> done;
    auto future = done.get_future();
    boost::asio::post(runtime_->executor(), [this, taskId, &done] {
        done.set_value(session_ && session_->resume(taskId));
    });
    return future.wait_for(std::chrono::seconds(5)) == std::future_status::ready && future.get();
}

bool Ed2kEngine::Cancel(JobId jobId) {
    if (!ready_ || !session_) return false;
    std::uint64_t taskId = 0;
    std::string key;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        taskId = it->second.taskId;
        key = it->second.key;
        it->second.snap.state = JobState::Canceled;
    }

    std::promise<bool> done;
    auto future = done.get_future();
    boost::asio::post(runtime_->executor(), [this, taskId, &done] {
        done.set_value(session_ && session_->cancel(taskId, false));
    });
    const bool ok = future.wait_for(std::chrono::seconds(5)) == std::future_status::ready && future.get();

    EventPayload payload;
    payload.state = JobState::Canceled;
    Notify(key, payload);
    return ok;
}

bool Ed2kEngine::Remove(JobId jobId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    if (!IsTerminal(it->second.snap.state)) return false;
    jobs_.erase(it);
    return true;
}

bool Ed2kEngine::Snapshot(JobId jobId, JobSnapshot& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    out = it->second.snap;
    return true;
}

void Ed2kEngine::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
}

void Ed2kEngine::Shutdown() {
    stop_ = true;
    if (poller_.joinable()) poller_.join();

    if (runtime_ && session_) {
        auto* session = session_;
        auto runtime = runtime_.get();
        std::promise<void> done;
        auto future = done.get_future();
        boost::asio::post(runtime->executor(), [session, &done, this] {
            session->shutdown();
            delete session;
            session_ = nullptr;
            done.set_value();
        });
        future.wait_for(std::chrono::seconds(5));
    }

    if (runtime_) runtime_->stop();
    if (io_.joinable()) io_.join();

    session_ = nullptr;
    ready_ = false;

    std::lock_guard<std::mutex> lock(mutex_);
    jobs_.clear();
    sink_ = nullptr;
}

}  // namespace volt::engines
