// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <windows.h>

#include <functional>
#include <memory>
#include <string>

namespace ints::app {

class WebViewHost {
public:
    using MessageHandler = std::function<void(const std::string& json)>;

    WebViewHost();
    ~WebViewHost();

    bool Create(HWND parent, const std::wstring& assetDir, const std::wstring& userDataDir);
    void Resize(int width, int height);
    void PostJson(const std::string& json);
    void SetMessageHandler(MessageHandler handler);
    void SetTransparent(bool transparent);
    void SendMouse(int eventKind, unsigned virtualKeys, unsigned mouseData, POINT point);
    void Focus();
    HCURSOR Cursor() const;
    bool Ready() const;
    void Close();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}  // namespace ints::app
