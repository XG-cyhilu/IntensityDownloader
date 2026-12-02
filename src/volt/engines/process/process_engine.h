// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "volt/engines/IEngine.h"

namespace xgproc { class Process; }

namespace volt::engines {

// 磁盘上已有文件的大小（不存在算 0），供派生引擎在对账/改名时判定
std::int64_t DiskFileSize(const std::wstring& path);

// 子进程型引擎的公共骨架：一行命令、一个进程、按输出文件大小报进度。
// got / gdl / gobt-agent 都走这套。
class ProcessEngine : public IEngine {
public:
    ProcessEngine(EngineId id, std::string name, std::wstring exePath, std::wstring defaultDir);
    ~ProcessEngine() override;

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

protected:
    struct Job {
        JobId id = 0;
        std::string key;
        std::string source;
        std::wstring outputPath;
        std::wstring workDir;
        std::unique_ptr<xgproc::Process> process;
        JobSnapshot snap;
        std::int64_t lastBytes = 0;
        std::chrono::steady_clock::time_point lastTick;
        bool cancelRequested = false;
        std::string pendingMessage;
    };

    // 生成命令行参数（含 exe 自身），dir 为工作目录、name 为输出文件名。
    virtual std::vector<std::wstring> BuildArgs(const Request& request, const std::wstring& dir,
                                               const std::wstring& name) const = 0;

    // 可选：解析子进程输出行（stderr 行也会进来）。
    virtual void OnLine(const std::string& line, Job& job) { (void)line; (void)job; }

    // 可选：子进程退出码 → 终态；默认 code==0 为成功。
    virtual JobState OnExit(Job& job, int exitCode);

    // 可选：子进程自己上报结构化进度（如 bt-agent 的 JSON 行），此时不按文件大小推算。
    virtual bool SelfReportsProgress() const { return false; }

    // 可选：子进程自己报的进度（在监视线程里调用，内部加锁）。
    void UpdateReported(Job& job, const JobSnapshot& snapshot);

    // 可选：约定输出路径用的文件名；BT 这类拿不到远端文件名的可以覆盖。
    virtual std::wstring OutputName(const Request& request, const std::wstring& dir) const;

    void SetCapability(const Capability& cap) { cap_ = cap; }

private:
    void MonitorLoop();
    void Notify(const std::string& key, const EventPayload& payload);

    EngineId engineId_;
    std::string engineName_;
    std::wstring exePath_;
    std::wstring defaultDir_;
    Capability cap_;

    EventSink sink_;
    mutable std::mutex mutex_;
    std::map<JobId, std::shared_ptr<Job>> jobs_;
    JobId nextId_ = 1;

    std::atomic<bool> stop_{false};
    std::thread monitor_;
    std::string lastError_;
};

}  // namespace volt::engines
