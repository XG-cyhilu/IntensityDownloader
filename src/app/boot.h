// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "xgcfg/xgcfg.h"

namespace ints::app {

struct Paths {
    std::wstring exeDir;
    std::wstring root;
    std::wstring runtime;
    std::wstring config;
    std::wstring logs;
    std::wstring downloads;
};

struct ManifestEntry {
    std::wstring rel;
    uint64_t size = 0;
    uint32_t crc = 0;
};

struct Manifest {
    bool valid = false;
    std::string version;
    std::vector<ManifestEntry> files;
};

enum class RuntimeState { Ready, Repaired, Failed };

enum class DirCheck { Ok, Missing, NotWritable };

Paths ResolvePaths();

Manifest LoadEmbeddedManifest();

bool VerifyRuntime(const std::wstring& runtimeDir, const Manifest& manifest, std::wstring* err);

RuntimeState EnsureRuntime(const Paths& paths, std::wstring* err);

bool LoadOrCreateConfig(const Paths& paths, xgcfg::Config& config, std::wstring* err);

std::wstring ResolveDownloadDir(const Paths& paths, const xgcfg::Config& config);

DirCheck CheckDownloadsDir(const std::wstring& dir, std::wstring* reason);

bool PromptRepickDownloads(HWND owner, const std::wstring& badDir, const std::wstring& defaultDir,
                           bool& useDefault);

enum class BootPhase { WebView2, Config, Runtime };

enum class BootPhaseState { Running, Done, Failed };

using BootProgressFn = std::function<void(BootPhase, BootPhaseState, const std::wstring&)>;

struct BootResult {
    bool ok = false;
    RuntimeState runtime = RuntimeState::Failed;
    bool configOk = false;
    Paths paths;
    std::wstring downloadsDir;
    std::wstring message;
    xgcfg::Config config;
};

bool DetectWebView2Runtime(std::wstring* version);

BootResult Boot(HWND owner, const BootProgressFn& progress = {});

}  // namespace ints::app
