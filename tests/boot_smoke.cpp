// SPDX-License-Identifier: AGPL-3.0-only

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

#include "app/boot.h"
#include "xgcfg/xgcfg.h"
#include "xgfs/xgfs.h"
#include "xgzip/xgzip.h"

namespace {

const char* kDemoFileName = "demo.txt";
const char* kDemoContent = "Intensity Downloader runtime payload fixture\n";

std::string U8(const std::wstring& text) {
    if (text.empty()) return std::string();
    std::string out;
    out.resize(text.size() * 3);
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                         out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    if (len <= 0) return std::string();
    out.resize(static_cast<size_t>(len));
    return out;
}

void Say(const std::wstring& text) { std::cout << U8(text) << "\n"; }

int MakePayload() {
    const std::wstring exeDir = xgfs::Normalize(L".");
    const std::wstring zipPath = xgfs::Join(exeDir, L"payload.zip");
    const std::wstring manifestPath = xgfs::Join(exeDir, L"manifest.json");

    xgfs::Remove(zipPath, false, nullptr);

    xgzip::WriteOptions opt;
    opt.method = xgzip::WriteMethod::Deflate;

    std::string err;
    xgzip::Writer writer(zipPath, opt);
    if (!writer.Begin(err)) {
        std::cerr << "writer begin failed: " << err << "\n";
        return 1;
    }

    if (!writer.AddMemory(L"demo.txt", kDemoContent, std::strlen(kDemoContent), err)) {
        std::cerr << "add demo.txt failed: " << err << "\n";
        writer.Abort();
        return 1;
    }

    const uint32_t crc = xgzip::Crc32(0, kDemoContent, std::strlen(kDemoContent));
    std::char_traits<char>::char_type crcHex[16] = {};
    std::snprintf(crcHex, sizeof(crcHex), "%08x", crc);

    xgcfg::Value manifest;
    manifest.EnsureObject();
    manifest.SetPath("version", std::string("fixture-1"));
    xgcfg::Value& files = manifest["files"];
    files.EnsureArray();
    xgcfg::Value item;
    item.EnsureObject();
    item.SetPath("path", std::string(kDemoFileName));
    item.SetPath("size", static_cast<int64_t>(std::strlen(kDemoContent)));
    item.SetPath("crc32", std::string(crcHex));
    files.Push(item);

    const std::string manifestText = xgcfg::Dump(manifest, true, 2);
    if (!writer.AddMemory(L"manifest.json", manifestText.data(), manifestText.size(), err)) {
        std::cerr << "add manifest.json failed: " << err << "\n";
        writer.Abort();
        return 1;
    }

    if (!writer.Commit(err)) {
        std::cerr << "commit failed: " << err << "\n";
        return 1;
    }

    if (!xgfs::WriteFileAtomic(manifestPath, manifestText)) {
        std::cerr << "write manifest.json failed\n";
        return 1;
    }

    Say(L"payload written: " + zipPath);
    Say(L"manifest written: " + manifestPath);
    return 0;
}

const char* StateName(ints::app::RuntimeState state) {
    switch (state) {
        case ints::app::RuntimeState::Ready: return "Ready";
        case ints::app::RuntimeState::Repaired: return "Repaired";
        case ints::app::RuntimeState::Failed: return "Failed";
    }
    return "?";
}

const char* DirCheckName(ints::app::DirCheck check) {
    switch (check) {
        case ints::app::DirCheck::Ok: return "Ok";
        case ints::app::DirCheck::Missing: return "Missing";
        case ints::app::DirCheck::NotWritable: return "NotWritable";
    }
    return "?";
}

int Run() {
    int failures = 0;

    const ints::app::Paths paths = ints::app::ResolvePaths();
    Say(L"exeDir : " + paths.exeDir);
    Say(L"root   : " + paths.root);
    Say(L"runtime: " + paths.runtime);
    Say(L"config : " + paths.config);

    const ints::app::Manifest manifest = ints::app::LoadEmbeddedManifest();
    std::cout << "manifest: valid=" << manifest.valid << " version=" << manifest.version
              << " files=" << manifest.files.size() << "\n";
    if (!manifest.valid) {
        std::cout << "  (no embedded manifest, fallback to exe-dir manifest.json)\n";
        ++failures;
    }

    std::wstring err;
    const ints::app::RuntimeState first = ints::app::EnsureRuntime(paths, &err);
    std::cout << "runtime pass1: " << StateName(first) << "\n";
    if (first == ints::app::RuntimeState::Failed) {
        Say(L"  error: " + err);
        ++failures;
    }

    err.clear();
    const ints::app::RuntimeState second = ints::app::EnsureRuntime(paths, &err);
    std::cout << "runtime pass2: " << StateName(second) << " (expect Ready, proves verification path)\n";
    if (second != ints::app::RuntimeState::Ready) ++failures;

    xgcfg::Config config;
    err.clear();
    const bool configOk = ints::app::LoadOrCreateConfig(paths, config, &err);
    std::cout << "config: " << (configOk ? "ok" : "failed") << "\n";
    if (!configOk) {
        Say(L"  error: " + err);
        ++failures;
    }

    const std::wstring downloads = ints::app::ResolveDownloadDir(paths, config);
    Say(L"downloads: " + downloads);

    std::wstring reason;
    const ints::app::DirCheck check = ints::app::CheckDownloadsDir(downloads, &reason);
    std::cout << "downloads check: " << DirCheckName(check) << "\n";
    if (check != ints::app::DirCheck::Ok) {
        Say(L"  reason: " + reason);
        ++failures;
    }

    std::cout << (failures == 0 ? "ALL CHECKS PASSED" : "CHECKS FAILED") << " (" << failures << ")\n";
    return failures == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--make-payload") == 0) return MakePayload();
    return Run();
}
