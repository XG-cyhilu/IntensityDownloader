// SPDX-License-Identifier: AGPL-3.0-only
// Intensity Downloader / Volt core

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace volt {

enum class EngineId : std::uint8_t {
    Zoe = 0,
    Hydra,
    Aria2,
    Got,
    Gdl,
    GoBt,
    Ed2k,
    Mock,
};

enum class JobState : std::uint8_t {
    Queued = 0,
    Connecting,
    Running,
    Paused,
    Merging,
    Done,
    Failed,
    Canceled,
};

struct Capability {
    bool http = false;
    bool https = false;
    bool ftp = false;
    bool metalink = false;
    bool torrent = false;
    bool magnet = false;
    bool ed2k = false;
    bool range = false;
    bool resume = false;
    bool rateLimit = false;
    bool checksum = false;
    int  maxConnections = 0;
    int  maxSplits = 0;
};

struct Request {
    std::string id;
    std::string source;
    std::vector<std::string> mirrors;

    std::wstring targetDir;
    std::wstring filename;

    EngineId preferred = EngineId::Zoe;
    bool autoPick = true;

    int splits = 0;
    int connections = 0;
    std::int64_t speedLimit = 0;

    bool resume = true;

    std::string hashAlg;
    std::string hashHex;

    int priority = 0;
};

struct JobSnapshot {
    JobState state = JobState::Queued;
    std::int64_t done = 0;
    std::int64_t total = 0;
    std::int64_t speed = 0;
    int connections = 0;
    int peers = 0;
};

struct DispatchError {
    int code = 0;
    std::string message;
};

}  // namespace volt
