// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <string>

#include <windows.h>

namespace volt::util {

inline std::string DeriveFilename(const std::string& source, const std::string& fallback = "download.bin") {
    std::string path = source;
    const size_t scheme = path.find("://");
    if (scheme != std::string::npos) path = path.substr(scheme + 3);

    const size_t query = path.find_first_of("?#");
    if (query != std::string::npos) path = path.substr(0, query);

    const size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return path.empty() ? fallback : path;

    std::string name = path.substr(slash + 1);
    return name.empty() ? fallback : name;
}

inline std::wstring JoinPath(const std::wstring& dir, const std::wstring& name) {
    if (dir.empty()) return name;
    std::wstring out = dir;
    if (out.back() != L'\\' && out.back() != L'/') out.push_back(L'\\');
    out += name;
    return out;
}

inline std::wstring Widen(const std::string& text) {
    if (text.empty()) return std::wstring();
    std::wstring out;
    out.resize(text.size() * 2 + 1);
    const int len = ::MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                         out.data(), static_cast<int>(out.size()));
    if (len <= 0) return std::wstring();
    out.resize(static_cast<size_t>(len));
    return out;
}

inline std::string Narrow(const std::wstring& text) {
    if (text.empty()) return std::string();
    std::string out;
    out.resize(text.size() * 4 + 1);
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                          out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    if (len <= 0) return std::string();
    out.resize(static_cast<size_t>(len));
    return out;
}

}  // namespace volt::util
