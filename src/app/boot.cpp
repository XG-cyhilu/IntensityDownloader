// SPDX-License-Identifier: AGPL-3.0-only

#include "app/boot.h"

#include <charconv>
#include <cstdlib>

#include "xgfs/xgfs.h"
#include "xgzip/xgzip.h"

namespace ints::app {

namespace {

constexpr int kPayloadResId = 1;
constexpr int kManifestResId = 2;
constexpr wchar_t kPayloadResType[] = L"INTSDL_PAYLOAD";
constexpr wchar_t kManifestResType[] = L"INTSDL_MANIFEST";

constexpr wchar_t kRootDirName[] = L".ints-dl";
constexpr wchar_t kRuntimeDirName[] = L"runtime";
constexpr wchar_t kConfigName[] = L"ints.dl.config.json";
constexpr wchar_t kLogsDirName[] = L"logs";
constexpr wchar_t kDownloadsDirName[] = L"ints.dl.downloads";
constexpr wchar_t kManifestName[] = L"manifest.json";

bool ReadResource(int resId, const wchar_t* resType, std::vector<uint8_t>& out) {
    HINSTANCE module = ::GetModuleHandleW(nullptr);
    HRSRC res = ::FindResourceW(module, MAKEINTRESOURCEW(resId), resType);
    if (!res) return false;

    HGLOBAL handle = ::LoadResource(module, res);
    if (!handle) return false;

    const void* data = ::LockResource(handle);
    const DWORD size = ::SizeofResource(module, res);
    if (!data || size == 0) return false;

    out.assign(static_cast<const uint8_t*>(data), static_cast<const uint8_t*>(data) + size);
    return true;
}

std::vector<uint8_t> ReadResourceBytes(int resId, const wchar_t* resType) {
    std::vector<uint8_t> bytes;
    ReadResource(resId, resType, bytes);
    return bytes;
}

std::wstring ToNativeSeparators(std::wstring path) {
    for (auto& ch : path) {
        if (ch == L'/') ch = L'\\';
    }
    return path;
}

// 清单里的条目名必须是相对 runtime 的路径：去掉前导分隔符与盘符，拒绝 .. 穿越
bool SanitizeEntryPath(std::wstring raw, std::wstring& out) {
    out = ToNativeSeparators(std::move(raw));
    while (!out.empty() && (out.front() == L'\\' || out.front() == L'/')) out.erase(out.begin());

    if (out.empty()) return false;
    if (out.size() >= 2 && out[1] == L':') return false;

    std::wstring cleaned;
    cleaned.reserve(out.size());
    size_t start = 0;
    while (start <= out.size()) {
        const size_t sep = out.find(L'\\', start);
        const std::wstring segment =
            sep == std::wstring::npos ? out.substr(start) : out.substr(start, sep - start);
        if (segment == L"..") return false;
        if (!segment.empty() && segment != L".") {
            if (!cleaned.empty()) cleaned.push_back(L'\\');
            cleaned += segment;
        }
        if (sep == std::wstring::npos) break;
        start = sep + 1;
    }

    if (cleaned.empty()) return false;
    out = cleaned;
    return true;
}

bool ParseManifestText(const std::string& text, Manifest& out) {
    xgcfg::Value root;
    std::string err;
    if (!xgcfg::Parse(text, root, &err, true)) return false;
    if (!root.IsObject()) return false;

    const xgcfg::Value* version = root.Find("version");
    if (!version || !version->IsString()) return false;
    out.version = version->AsString();

    const xgcfg::Value* files = root.Find("files");
    if (!files || !files->IsArray()) return false;

    out.files.clear();
    for (size_t i = 0; i < files->Size(); ++i) {
        const xgcfg::Value& item = files->At(i);
        const xgcfg::Value* rel = item.Find("path");
        if (!rel || !rel->IsString()) return false;

        ManifestEntry entry;
        const std::string relText = rel->AsString();
        if (!SanitizeEntryPath(std::wstring(relText.begin(), relText.end()), entry.rel)) return false;

        const xgcfg::Value* size = item.Find("size");
        entry.size = size && size->IsNumber() ? static_cast<uint64_t>(size->AsInt()) : 0;

        const xgcfg::Value* crc = item.Find("crc32");
        if (crc && crc->IsString()) {
            const std::string hex = crc->AsString();
            char* end = nullptr;
            entry.crc = static_cast<uint32_t>(::strtoul(hex.c_str(), &end, 16));
        } else if (crc && crc->IsNumber()) {
            entry.crc = static_cast<uint32_t>(crc->AsInt());
        }

        out.files.push_back(std::move(entry));
    }

    out.valid = !out.files.empty();
    return out.valid;
}

bool ReadManifestFile(const std::wstring& path, Manifest& out) {
    std::string text;
    if (!xgfs::ReadFile(path, text)) return false;
    return ParseManifestText(text, out);
}

bool Crc32File(const std::wstring& path, uint32_t& crc) {
    std::string data;
    if (!xgfs::ReadFile(path, data)) return false;
    crc = xgzip::Crc32(0, data.data(), data.size());
    return true;
}

std::wstring ExeDirectory() {
    wchar_t buffer[MAX_PATH * 4] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, buffer, static_cast<DWORD>(std::size(buffer)));
    if (len == 0) return L".";

    std::wstring full(buffer, len);
    const size_t cut = full.find_last_of(L"\\/");
    if (cut == std::wstring::npos) return L".";
    return full.substr(0, cut);
}

bool IsAbsolutePath(const std::wstring& path) {
    if (path.size() >= 2 && path[1] == L':') return true;
    if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\') return true;
    if (!path.empty() && path[0] == L'\\') return true;
    return false;
}

std::wstring MaterializePayload(const Paths& paths, bool& isTemp, std::wstring* err) {
    isTemp = false;

    std::vector<uint8_t> payload = ReadResourceBytes(kPayloadResId, kPayloadResType);
    if (!payload.empty()) {
        const std::wstring target = xgfs::Join(paths.root, L"payload.boot.zip");
        std::string writeErr;
        if (!xgfs::WriteFile(target, payload.data(), payload.size(), &writeErr)) {
            if (err) *err = L"无法写出内嵌运行时包：" + std::wstring(writeErr.begin(), writeErr.end());
            return {};
        }
        isTemp = true;
        return target;
    }

    const std::wstring diskZip = xgfs::Join(paths.exeDir, L"payload.zip");
    if (xgfs::IsFile(diskZip)) return diskZip;

    if (err) *err = L"exe 既没有内嵌运行时包，也没有找到同目录的 payload.zip";
    return {};
}

bool PayloadVersionMatches(const std::wstring& runtimeDir, const Manifest& expected) {
    Manifest current;
    if (!ReadManifestFile(xgfs::Join(runtimeDir, kManifestName), current)) return false;
    return current.version == expected.version;
}

xgcfg::Value DefaultConfigValue() {
    xgcfg::Value root;
    root.EnsureObject();
    root.SetPath("schema", 1);
    root.SetPath("downloads.dir", std::string("ints.dl.downloads"));
    root.SetPath("dispatch.engine", std::string("auto"));
    root.SetPath("dispatch.splits", 16);
    root.SetPath("dispatch.connections", 8);
    root.SetPath("dispatch.maxSpeed", 0);
    root.SetPath("ui.theme", std::string("system"));
    root.SetPath("ui.closeToTray", true);
    root.SetPath("log.level", std::string("info"));
    root.SetPath("log.keepDays", 7);
    return root;
}

bool DrivePresent(const std::wstring& path) {
    if (path.size() < 2 || path[1] != L':') return true;
    wchar_t letter = static_cast<wchar_t>(::toupper(static_cast<int>(path[0])));
    const DWORD mask = ::GetLogicalDrives();
    const int index = letter - L'A';
    if (index < 0 || index > 25) return true;
    return (mask & (1u << index)) != 0;
}

bool ReadRegistryString(HKEY root, const wchar_t* subKey, const wchar_t* valueName,
                        std::wstring& out) {
    HKEY key = nullptr;
    if (::RegOpenKeyExW(root, subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return false;

    wchar_t buffer[256]{};
    DWORD size = sizeof(buffer) - sizeof(wchar_t);
    DWORD type = 0;
    const LONG rc = ::RegQueryValueExW(key, valueName, nullptr, &type,
                                       reinterpret_cast<LPBYTE>(buffer), &size);
    ::RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ) return false;

    out.assign(buffer, size / sizeof(wchar_t));
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return !out.empty();
}

}  // namespace

bool DetectWebView2Runtime(std::wstring* version) {
    const wchar_t* subKeys[] = {
        L"Software\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\"
        L"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    };

    for (const wchar_t* subKey : subKeys) {
        std::wstring pv;
        if (ReadRegistryString(HKEY_CURRENT_USER, subKey, L"pv", pv) && pv != L"0.0.0.0") {
            if (version) *version = pv;
            return true;
        }
        if (ReadRegistryString(HKEY_LOCAL_MACHINE, subKey, L"pv", pv) && pv != L"0.0.0.0") {
            if (version) *version = pv;
            return true;
        }
    }
    return false;
}

Paths ResolvePaths() {
    Paths paths;
    paths.exeDir = xgfs::Normalize(ExeDirectory());
    paths.root = xgfs::Join(paths.exeDir, kRootDirName);
    paths.runtime = xgfs::Join(paths.root, kRuntimeDirName);
    paths.config = xgfs::Join(paths.root, kConfigName);
    paths.logs = xgfs::Join(paths.root, kLogsDirName);
    paths.downloads = xgfs::Join(paths.root, kDownloadsDirName);
    return paths;
}

Manifest LoadEmbeddedManifest() {
    Manifest manifest;

    std::vector<uint8_t> bytes = ReadResourceBytes(kManifestResId, kManifestResType);
    if (!bytes.empty()) {
        ParseManifestText(std::string(bytes.begin(), bytes.end()), manifest);
        return manifest;
    }

    ReadManifestFile(xgfs::Join(xgfs::Normalize(ExeDirectory()), L"manifest.json"), manifest);
    return manifest;
}

bool VerifyRuntime(const std::wstring& runtimeDir, const Manifest& manifest, std::wstring* err) {
    if (!manifest.valid) {
        if (err) *err = L"清单无效或为空";
        return false;
    }

    for (const auto& entry : manifest.files) {
        const std::wstring path = xgfs::Join(runtimeDir, entry.rel);
        if (!xgfs::IsFile(path)) {
            if (err) *err = L"缺少文件：" + entry.rel;
            return false;
        }

        uint64_t size = 0;
        if (entry.size > 0) {
            if (!xgfs::Size(path, size) || size != entry.size) {
                if (err) *err = L"大小不符：" + entry.rel;
                return false;
            }
        }

        if (entry.crc != 0) {
            uint32_t crc = 0;
            if (!Crc32File(path, crc) || crc != entry.crc) {
                if (err) *err = L"校验不符：" + entry.rel;
                return false;
            }
        }
    }
    return true;
}

RuntimeState EnsureRuntime(const Paths& paths, std::wstring* err) {
    std::string fsErr;
    if (!xgfs::EnsureDir(paths.root, &fsErr) || !xgfs::EnsureDir(paths.logs, &fsErr)) {
        if (err) *err = L"无法创建工作目录：" + std::wstring(fsErr.begin(), fsErr.end());
        return RuntimeState::Failed;
    }

    const Manifest expected = LoadEmbeddedManifest();
    if (expected.valid && VerifyRuntime(paths.runtime, expected, nullptr) &&
        PayloadVersionMatches(paths.runtime, expected)) {
        return RuntimeState::Ready;
    }

    /* 开发态：没有内嵌 payload 时，POST_BUILD 已经往 runtime 放过引擎二进制，
       直接复用，别按“缺包”判死 */
    if (!expected.valid && xgfs::IsDir(paths.runtime)) {
        return RuntimeState::Ready;
    }

    bool isTemp = false;
    std::wstring zipPath = MaterializePayload(paths, isTemp, err);
    if (zipPath.empty()) return RuntimeState::Failed;

    const std::wstring staging = xgfs::Join(paths.root, L"runtime.staging");
    xgfs::RemoveWithRetry(staging, true, 5, 80, nullptr);
    if (!xgfs::EnsureDir(staging, &fsErr)) {
        if (isTemp) xgfs::Remove(zipPath, false, nullptr);
        if (err) *err = L"无法创建解压暂存目录";
        return RuntimeState::Failed;
    }

    xgzip::ExtractOptions options;
    options.overwrite = true;
    options.keepPaths = true;

    xgzip::Result result;
    if (!xgzip::Extract(zipPath, staging, options, result, nullptr) || result.files == 0) {
        if (isTemp) xgfs::Remove(zipPath, false, nullptr);
        xgfs::RemoveWithRetry(staging, true, 5, 80, nullptr);
        std::string reason = result.error.empty() ? std::string("解压失败") : result.error;
        if (err) *err = std::wstring(reason.begin(), reason.end());
        return RuntimeState::Failed;
    }

    if (isTemp) xgfs::Remove(zipPath, false, nullptr);

    Manifest staged;
    if (!ReadManifestFile(xgfs::Join(staging, kManifestName), staged)) {
        xgfs::RemoveWithRetry(staging, true, 5, 80, nullptr);
        if (err) *err = L"解压结果缺少可用的 manifest.json";
        return RuntimeState::Failed;
    }

    std::wstring verifyErr;
    if (!VerifyRuntime(staging, staged, &verifyErr)) {
        xgfs::RemoveWithRetry(staging, true, 5, 80, nullptr);
        if (err) *err = L"解压结果校验失败：" + verifyErr;
        return RuntimeState::Failed;
    }

    if (!xgfs::ReplaceDirectory(staging, paths.runtime, &fsErr)) {
        xgfs::RemoveWithRetry(staging, true, 5, 80, nullptr);
        if (err) {
            *err = L"无法替换 runtime 目录（可能仍有进程占用）：" +
                   std::wstring(fsErr.begin(), fsErr.end());
        }
        return RuntimeState::Failed;
    }

    return RuntimeState::Repaired;
}

bool LoadOrCreateConfig(const Paths& paths, xgcfg::Config& config, std::wstring* err) {
    std::string cfgErr;

    if (!xgfs::IsFile(paths.config)) {
        config.Clear();
        config.Merge(DefaultConfigValue(), true);
        if (!config.SaveAs(paths.config, true, &cfgErr)) {
            if (err) *err = L"无法写出默认配置：" + std::wstring(cfgErr.begin(), cfgErr.end());
            return false;
        }
        return true;
    }

    if (!config.Load(paths.config, &cfgErr)) {
        const std::wstring backup = paths.config + L".bad";
        xgfs::Move(paths.config, backup, true, nullptr);

        config.Clear();
        config.Merge(DefaultConfigValue(), true);
        if (!config.SaveAs(paths.config, true, &cfgErr)) {
            if (err) *err = L"配置文件损坏且无法重建：" + std::wstring(cfgErr.begin(), cfgErr.end());
            return false;
        }
        return true;
    }

    config.Merge(DefaultConfigValue(), false);
    return true;
}

std::wstring ResolveDownloadDir(const Paths& paths, const xgcfg::Config& config) {
    const std::string raw = config.GetString("downloads.dir");
    if (raw.empty()) return paths.downloads;

    std::wstring dir = ToNativeSeparators(std::wstring(raw.begin(), raw.end()));
    if (IsAbsolutePath(dir)) return xgfs::Normalize(dir);
    return xgfs::Normalize(xgfs::Join(paths.root, dir));
}

DirCheck CheckDownloadsDir(const std::wstring& dir, std::wstring* reason) {
    if (!DrivePresent(dir)) {
        if (reason) *reason = L"目标所在磁盘未连接：" + dir;
        return DirCheck::Missing;
    }

    std::string err;
    if (!xgfs::IsDir(dir)) {
        if (!xgfs::EnsureDir(dir, &err)) {
            if (reason) *reason = L"下载目录不存在且无法创建：" + dir;
            return DirCheck::Missing;
        }
    }

    std::wstring probe;
    if (!xgfs::CreateTempFile(dir, probe, &err)) {
        if (reason) *reason = L"下载目录不可写：" + dir;
        return DirCheck::NotWritable;
    }
    xgfs::Remove(probe, false, nullptr);
    return DirCheck::Ok;
}

bool PromptRepickDownloads(HWND owner, const std::wstring& badDir, const std::wstring& defaultDir,
                           bool& useDefault) {
    const std::wstring text = L"上次使用的下载目录现在不可用：\n" + badDir +
                              L"\n\n是否改用默认目录？\n" + defaultDir +
                              L"\n\n选择“是”使用默认目录，选择“否”保持原设置并退出。";

    const int choice = ::MessageBoxW(owner, text.c_str(), L"Intensity Downloader 启动检查",
                                     MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON1 | MB_SETFOREGROUND);
    if (choice == IDYES) {
        useDefault = true;
        return true;
    }
    useDefault = false;
    return false;
}

BootResult Boot(HWND owner, const BootProgressFn& progress) {
    BootResult result;
    result.paths = ResolvePaths();

    auto report = [&](BootPhase phase, BootPhaseState state, const std::wstring& detail) {
        if (progress) progress(phase, state, detail);
    };

    /* 第一步：WebView2 Runtime 是否装了（查 EdgeUpdate 注册表里的 pv） */
    report(BootPhase::WebView2, BootPhaseState::Running, L"检查 EdgeUpdate 注册表…");
    std::wstring webviewVersion;
    if (!DetectWebView2Runtime(&webviewVersion)) {
        report(BootPhase::WebView2, BootPhaseState::Failed, L"未检测到 WebView2 Runtime");
        result.message = L"未安装 Microsoft Edge WebView2 Runtime，界面无法启动。\n"
                         L"请从 https://developer.microsoft.com/microsoft-edge/webview2/ 安装后重试。";
        ::MessageBoxW(owner, result.message.c_str(), L"Intensity Downloader 启动失败",
                      MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
        return result;
    }
    report(BootPhase::WebView2, BootPhaseState::Done, L"已安装 " + webviewVersion);

    /* 第二步：读配置（首次运行生成默认配置），顺带校验下载目录 */
    report(BootPhase::Config, BootPhaseState::Running, L"读取 ints.dl.config.json…");
    std::wstring err;
    std::string dirErr;
    if (!xgfs::EnsureDir(result.paths.root, &dirErr)) {
        err = L"无法创建数据目录：" + std::wstring(dirErr.begin(), dirErr.end());
        report(BootPhase::Config, BootPhaseState::Failed, err);
        result.message = err;
        ::MessageBoxW(owner, (L"配置初始化失败：\n" + err).c_str(),
                      L"Intensity Downloader 启动失败", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
        return result;
    }
    const bool configExisted = xgfs::IsFile(result.paths.config);
    result.configOk = LoadOrCreateConfig(result.paths, result.config, &err);
    if (!result.configOk) {
        report(BootPhase::Config, BootPhaseState::Failed, err);
        result.message = err;
        ::MessageBoxW(owner, (L"配置初始化失败：\n" + err).c_str(),
                      L"Intensity Downloader 启动失败", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
        return result;
    }

    result.downloadsDir = ResolveDownloadDir(result.paths, result.config);

    std::wstring reason;
    const DirCheck check = CheckDownloadsDir(result.downloadsDir, &reason);
    if (check != DirCheck::Ok) {
        bool useDefault = false;
        if (!PromptRepickDownloads(owner, result.downloadsDir, result.paths.downloads, useDefault)) {
            report(BootPhase::Config, BootPhaseState::Failed, L"下载目录不可用，用户中止");
            result.message = L"用户中止：下载目录不可用";
            return result;
        }

        if (useDefault) {
            result.downloadsDir = result.paths.downloads;
            std::string fsErr;
            if (!xgfs::EnsureDir(result.downloadsDir, &fsErr) ||
                CheckDownloadsDir(result.downloadsDir, nullptr) != DirCheck::Ok) {
                report(BootPhase::Config, BootPhaseState::Failed, L"默认下载目录也无法使用");
                result.message = L"默认下载目录也无法使用";
                ::MessageBoxW(owner, result.message.c_str(), L"Intensity Downloader 启动失败",
                              MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
                return result;
            }

            result.config.Set("downloads.dir", std::string("ints.dl.downloads"));
            result.config.Save(nullptr, true);
        }
    }
    report(BootPhase::Config, BootPhaseState::Done,
           configExisted ? L"配置已加载" : L"首次运行，已生成默认配置");

    /* 第三步：运行时组件（内嵌 payload 解压/校验），引擎注册在 UI 线程接着做 */
    report(BootPhase::Runtime, BootPhaseState::Running, L"校验并解压运行时组件…");
    result.runtime = EnsureRuntime(result.paths, &err);
    if (result.runtime == RuntimeState::Failed) {
        report(BootPhase::Runtime, BootPhaseState::Failed, err);
        result.message = err;
        ::MessageBoxW(owner, (L"运行时组件准备失败：\n" + err).c_str(),
                      L"Intensity Downloader 启动失败", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
        return result;
    }
    report(BootPhase::Runtime, BootPhaseState::Done,
           result.runtime == RuntimeState::Repaired ? L"运行时组件已重新解压"
                                                    : L"运行时组件已就绪");

    result.ok = true;
    return result;
}

}  // namespace ints::app
