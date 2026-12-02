// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/aria2/aria2_engine.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>

#include <xgcfg/xgcfg.h>
#include <xgnet/xgnet.h>
#include <xgproc/xgproc.h>

#include "volt/util/io.h"

namespace volt::engines {

namespace {

int PickFreePort() {
    WSADATA data{};
    if (::WSAStartup(MAKEWORD(2, 2), &data) != 0) return 0;

    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        ::WSACleanup();
        return 0;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::inet_addr("127.0.0.1");
    addr.sin_port = 0;

    int port = 0;
    if (::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
        sockaddr_in bound{};
        int len = sizeof(bound);
        if (::getsockname(sock, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
            port = ::ntohs(bound.sin_port);
        }
    }

    ::closesocket(sock);
    ::WSACleanup();
    return port;
}

std::string RandomSecret() {
    std::string secret(16, '0');
    for (std::size_t i = 0; i < secret.size(); ++i) {
        secret[i] = static_cast<char>('a' + (std::rand() % 26));
    }
    return secret;
}

JobState MapAriaStatus(const std::string& status) {
    if (status == "active") return JobState::Running;
    if (status == "waiting") return JobState::Queued;
    if (status == "paused") return JobState::Paused;
    if (status == "complete") return JobState::Done;
    if (status == "error") return JobState::Failed;
    if (status == "removed") return JobState::Canceled;
    return JobState::Queued;
}

std::string HexToken(const std::string& secret) { return "token:" + secret; }

// aria2 的数字在 JSON 里是字符串（"totalLength":"13"），这里统一宽松取值
std::int64_t NumberLoose(const xgcfg::Value* value, std::int64_t fallback = 0) {
    if (!value) return fallback;
    if (value->IsNumber()) return value->AsInt();
    if (value->IsString()) {
        const std::string text = value->AsString();
        if (text.empty()) return fallback;
        return std::strtoll(text.c_str(), nullptr, 10);
    }
    return fallback;
}

}  // namespace

Aria2Engine::Aria2Engine(std::wstring aria2cPath, std::wstring defaultDir)
    : aria2cPath_(std::move(aria2cPath)), defaultDir_(std::move(defaultDir)) {
    workDir_ = defaultDir_;
    cap_.http = true;
    cap_.https = true;
    cap_.ftp = true;
    cap_.metalink = true;
    cap_.torrent = true;
    cap_.magnet = true;
    cap_.range = true;
    cap_.resume = true;
    cap_.rateLimit = true;
    cap_.checksum = true;
    cap_.maxConnections = 16;
    cap_.maxSplits = 64;

    client_ = std::make_unique<xgnet::Client>();
    std::srand(static_cast<unsigned>(std::time(nullptr)));
}

Aria2Engine::~Aria2Engine() { Shutdown(); }

EngineId Aria2Engine::id() const { return EngineId::Aria2; }
std::string Aria2Engine::name() const { return "aria2"; }
const Capability& Aria2Engine::capability() const { return cap_; }

bool Aria2Engine::CanHandle(const Request& request) const {
    const std::string& src = request.source;
    if (src.rfind("magnet:", 0) == 0) return true;

    const size_t pos = src.find("://");
    if (pos == std::string::npos) return false;

    std::string scheme = src.substr(0, pos);
    for (auto& ch : scheme) ch = static_cast<char>(::tolower(ch));
    return scheme == "http" || scheme == "https" || scheme == "ftp";
}

void Aria2Engine::DrainDaemonOutput() {
    if (!process_) return;
    xgproc::Line line;
    int budget = 64;
    while (budget-- > 0 && process_->Poll(line, 0)) {
        if (!line.text.empty()) lastError_ = line.text;
    }
}

bool Aria2Engine::Rpc(const std::string& method, const xgcfg::Value& params, xgcfg::Value& result,
                      std::string& err) {
    if (!client_) {
        err = "rpc client not initialized";
        return false;
    }

    xgcfg::Value request;
    request.EnsureObject();
    request.SetPath("jsonrpc", std::string("2.0"));
    request.SetPath("id", std::string("intsdl"));
    request.SetPath("method", method);
    request.SetPath("params", params);

    const std::string body = xgcfg::Dump(request, false);

    if (std::getenv("INTS_RPC_TRACE")) {
        std::fprintf(stderr, "[rpc] %s\n", body.c_str());
    }

    xgnet::Response response;
    {
        std::lock_guard<std::mutex> lock(rpcMutex_);
        client_->PostJson("http://127.0.0.1:" + std::to_string(port_) + "/jsonrpc", body, response, 5000);
    }

    if (!response.TransportOk()) {
        err = response.error.empty() ? "rpc transport failed" : response.error;
        return false;
    }

    xgcfg::Value reply;
    std::string parseErr;
    if (!xgcfg::Parse(response.body, reply, &parseErr, true)) {
        err = "rpc reply is not json: " + parseErr;
        return false;
    }

    const xgcfg::Value* error = reply.Find("error");
    if (error && error->IsObject()) {
        const xgcfg::Value* message = error->Find("message");
        err = message && message->IsString() ? message->AsString() : "rpc error";
        return false;
    }

    const xgcfg::Value* res = reply.Find("result");
    if (!res) {
        err = "rpc reply missing result";
        return false;
    }

    result = *res;
    return true;
}

bool Aria2Engine::EnsureDaemon(std::string& err) {
    if (daemonReady_ && process_ && process_->IsRunning()) return true;

    daemonReady_ = false;
    port_ = PickFreePort();
    if (port_ == 0) {
        err = "cannot pick a free local port";
        return false;
    }
    secret_ = RandomSecret();

    std::vector<std::wstring> args;
    args.push_back(aria2cPath_);
    args.push_back(L"--enable-rpc=true");
    args.push_back(L"--rpc-listen-all=false");
    args.push_back(L"--rpc-listen-port=" + std::to_wstring(port_));
    args.push_back(L"--rpc-secret=" + std::wstring(secret_.begin(), secret_.end()));
    args.push_back(L"--dir=" + defaultDir_);
    args.push_back(L"--continue=true");
    args.push_back(L"--file-allocation=none");
    args.push_back(L"--auto-file-renaming=true");
    args.push_back(L"--max-concurrent-downloads=8");
    args.push_back(L"--console-log-level=warn");
    args.push_back(L"--log-level=warn");

    process_ = std::make_unique<xgproc::Process>();
    xgproc::Options options;
    options.commandLine = xgproc::JoinArgs(args);
    options.workDir = workDir_;
    options.outputEncoding = xgproc::Encoding::Utf8;

    if (!process_->Start(options)) {
        process_.reset();
        err = "failed to start aria2c: " + util::Narrow(aria2cPath_);
        return false;
    }

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));

    for (int attempt = 0; attempt < 60; ++attempt) {
        xgcfg::Value result;
        std::string rpcErr;
        if (Rpc("aria2.getVersion", params, result, rpcErr)) {
            daemonReady_ = true;
            stop_ = false;
            poller_ = std::thread(&Aria2Engine::PollLoop, this);
            return true;
        }

        if (!process_->IsRunning()) {
            DrainDaemonOutput();
            process_.reset();
            err = "aria2c exited during startup: " + lastError_;
            return false;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    process_->Stop(500);
    process_.reset();
    err = "aria2c did not answer rpc in time";
    return false;
}

bool Aria2Engine::Submit(const Request& request, JobId& jobIdOut) {
    std::string err;
    if (!EnsureDaemon(err)) {
        lastError_ = err;
        return false;
    }

    std::string filename = util::Narrow(request.filename);
    if (filename.empty()) filename = util::DeriveFilename(request.source);

    xgcfg::Value options;
    options.EnsureObject();
    if (!request.targetDir.empty()) {
        options.SetPath("dir", util::Narrow(request.targetDir));
    }
    options.SetPath("out", filename);
    options.SetPath("continue", std::string("true"));
    options.SetPath("auto-file-renaming", std::string("true"));

    if (request.splits > 0) options.SetPath("split", std::to_string((std::min)(request.splits, 64)));
    if (request.connections > 0) {
        options.SetPath("max-connection-per-server",
                        std::to_string((std::min)(request.connections, 16)));
    }
    if (request.speedLimit > 0) {
        options.SetPath("max-download-limit", std::to_string(request.speedLimit));
    }
    if (!request.hashHex.empty()) {
        std::string alg = request.hashAlg.empty() ? "sha-256" : request.hashAlg;
        if (alg == "sha256") alg = "sha-256";
        if (alg == "sha1") alg = "sha-1";
        options.SetPath("checksum", alg + ":" + request.hashHex);
    }

    std::vector<std::string> uris;
    uris.push_back(request.source);
    for (const auto& mirror : request.mirrors) uris.push_back(mirror);

    xgcfg::Value urisValue;
    urisValue.EnsureArray();
    for (const auto& uri : uris) urisValue.Push(xgcfg::Value(uri));

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));
    params.Push(urisValue);
    params.Push(options);

    xgcfg::Value result;
    if (!Rpc("aria2.addUri", params, result, err)) {
        lastError_ = err;
        return false;
    }
    if (!result.IsString()) return false;

    const std::string gid = result.AsString();
    const JobId id = nextId_++;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        Job job;
        job.id = id;
        job.key = request.id;
        job.gid = gid;
        job.snap.state = JobState::Connecting;
        jobs_[id] = std::move(job);
    }

    jobIdOut = id;
    return true;
}

bool Aria2Engine::Pause(JobId jobId) {
    std::string gid;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        gid = it->second.gid;
    }

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));
    params.Push(xgcfg::Value(gid));

    xgcfg::Value result;
    std::string err;
    return Rpc("aria2.pause", params, result, err);
}

bool Aria2Engine::Resume(JobId jobId) {
    std::string gid;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        gid = it->second.gid;
    }

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));
    params.Push(xgcfg::Value(gid));

    xgcfg::Value result;
    std::string err;
    return Rpc("aria2.unpause", params, result, err);
}

bool Aria2Engine::Cancel(JobId jobId) {
    std::string gid;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        gid = it->second.gid;
    }

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));
    params.Push(xgcfg::Value(gid));

    xgcfg::Value result;
    std::string err;
    return Rpc("aria2.remove", params, result, err);
}

bool Aria2Engine::Remove(JobId jobId) {
    std::string gid;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = jobs_.find(jobId);
        if (it == jobs_.end()) return false;
        gid = it->second.gid;
        if (it->second.snap.state == JobState::Running ||
            it->second.snap.state == JobState::Connecting) {
            return false;
        }
        jobs_.erase(it);
    }

    xgcfg::Value params;
    params.EnsureArray();
    params.Push(xgcfg::Value(HexToken(secret_)));
    params.Push(xgcfg::Value(gid));

    xgcfg::Value result;
    std::string err;
    Rpc("aria2.removeDownloadResult", params, result, err);
    return true;
}

bool Aria2Engine::Snapshot(JobId jobId, JobSnapshot& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = jobs_.find(jobId);
    if (it == jobs_.end()) return false;
    out = it->second.snap;
    return true;
}

void Aria2Engine::SetEventSink(EventSink sink) {
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
}

void Aria2Engine::PollLoop() {
    const std::vector<std::string> keyList = {"gid", "status", "totalLength", "completedLength",
                                              "downloadSpeed", "connections", "errorCode",
                                              "errorMessage"};

    while (!stop_) {
        std::vector<std::pair<JobId, std::string>> targets;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& item : jobs_) {
                const JobState state = item.second.snap.state;
                if (state == JobState::Done || state == JobState::Failed ||
                    state == JobState::Canceled) {
                    continue;
                }
                targets.emplace_back(item.first, item.second.gid);
            }
        }

        for (const auto& target : targets) {
            xgcfg::Value params;
            params.EnsureArray();
            params.Push(xgcfg::Value(HexToken(secret_)));
            params.Push(xgcfg::Value(target.second));

            xgcfg::Value keys;
            keys.EnsureArray();
            for (const auto& key : keyList) keys.Push(xgcfg::Value(key));
            params.Push(keys);

            xgcfg::Value result;
            std::string err;
            if (!Rpc("aria2.tellStatus", params, result, err)) {
                std::lock_guard<std::mutex> lock(mutex_);
                lastError_ = "tellStatus: " + err;
                continue;
            }

            const xgcfg::Value* status = result.Find("status");
            if (!status || !status->IsString()) continue;

            const JobState state = MapAriaStatus(status->AsString());

            EventPayload payload;
            std::string key;
            bool transition = false;
            bool changed = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                auto it = jobs_.find(target.first);
                if (it == jobs_.end()) continue;

                Job& job = it->second;
                const JobState previous = job.snap.state;
                transition = previous != state;
                const std::int64_t previousDone = job.snap.done;
                const std::int64_t previousTotal = job.snap.total;
                const std::int64_t previousSpeed = job.snap.speed;
                const int previousConnections = job.snap.connections;

                const xgcfg::Value* total = result.Find("totalLength");
                const xgcfg::Value* done = result.Find("completedLength");
                const xgcfg::Value* speed = result.Find("downloadSpeed");
                const xgcfg::Value* conns = result.Find("connections");

                if (total) job.snap.total = NumberLoose(total);
                if (done) job.snap.done = NumberLoose(done);
                if (speed) job.snap.speed = NumberLoose(speed);
                if (conns) job.snap.connections = static_cast<int>(NumberLoose(conns));
                job.snap.state = state;

                key = job.key;
                payload.state = state;
                payload.done = job.snap.done;
                payload.total = job.snap.total;
                payload.speed = job.snap.speed;
                payload.connections = job.snap.connections;
                /* aria2 的 tellStatus 是轮询：状态不变但字节在涨，也得推 */
                changed = transition || payload.done != previousDone ||
                          payload.total != previousTotal || payload.speed != previousSpeed ||
                          payload.connections != previousConnections;

                if (state == JobState::Failed) {
                    const xgcfg::Value* message = result.Find("errorMessage");
                    if (message && message->IsString()) payload.message = message->AsString();
                }
            }

            if (changed) {
                EventSink sink;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    sink = sink_;
                }
                if (sink) sink(key, payload);
            }
        }

        DrainDaemonOutput();
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

std::string Aria2Engine::LastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

void Aria2Engine::Shutdown() {    stop_ = true;
    if (poller_.joinable()) poller_.join();

    if (daemonReady_ && process_ && process_->IsRunning()) {
        xgcfg::Value params;
        params.EnsureArray();
        params.Push(xgcfg::Value(HexToken(secret_)));
        xgcfg::Value result;
        std::string err;
        Rpc("aria2.shutdown", params, result, err);
    }

    if (process_) {
        process_->Stop(1500);
        process_.reset();
    }

    daemonReady_ = false;

    std::lock_guard<std::mutex> lock(mutex_);
    jobs_.clear();
    sink_ = nullptr;
}

}  // namespace volt::engines
