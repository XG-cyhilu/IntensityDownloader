// SPDX-License-Identifier: AGPL-3.0-only

#include "app/webview_host.h"

#include <cstdio>
#include <functional>
#include <string>
#include <utility>

#include <windows.h>
#include <dcomp.h>

#include <wrl/client.h>

#include "WebView2.h"

#pragma comment(lib, "dcomp.lib")

namespace ints::app {

namespace {

void PhaseLog(const char* tag) {
    wchar_t temp[MAX_PATH]{};
    ::GetTempPathW(MAX_PATH, temp);
    std::wstring path(temp);
    path += L"intsdl-boot.log";
    const std::string line = std::string(tag) + " " + std::to_string(::GetTickCount64()) + "\r\n";
    HANDLE file = ::CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    ::WriteFile(file, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
    ::CloseHandle(file);
}

constexpr wchar_t kVirtualHost[] = L"intsdl.local";

std::string WideToUtf8(const std::wstring& text) {
    if (text.empty()) return std::string();
    std::string out;
    out.resize(text.size() * 4 + 1);
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                          out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    if (len <= 0) return std::string();
    out.resize(static_cast<size_t>(len));
    return out;
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return std::wstring();
    std::wstring out;
    out.resize(text.size() * 2 + 1);
    const int len = ::MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                          out.data(), static_cast<int>(out.size()));
    if (len <= 0) return std::wstring();
    out.resize(static_cast<size_t>(len));
    return out;
}

template <typename TInterface>
class RefCounted : public TInterface {
public:
    RefCounted() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** value) override {
        if (!value) return E_POINTER;
        if (riid == __uuidof(TInterface) || riid == IID_IUnknown) {
            *value = static_cast<TInterface*>(this);
            AddRef();
            return S_OK;
        }
        *value = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(::InterlockedIncrement(&refs_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const LONG refs = ::InterlockedDecrement(&refs_);
        if (refs == 0) delete this;
        return static_cast<ULONG>(refs);
    }

protected:
    virtual ~RefCounted() = default;

private:
    LONG refs_ = 1;
};

class EnvironmentCallback final
    : public RefCounted<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler> {
public:
    explicit EnvironmentCallback(std::function<HRESULT(HRESULT, ICoreWebView2Environment*)> fn)
        : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE Invoke(HRESULT result, ICoreWebView2Environment* env) override {
        return fn_(result, env);
    }

private:
    std::function<HRESULT(HRESULT, ICoreWebView2Environment*)> fn_;
};

class ControllerCallback final
    : public RefCounted<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler> {
public:
    explicit ControllerCallback(std::function<HRESULT(HRESULT, ICoreWebView2Controller*)> fn)
        : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE Invoke(HRESULT result, ICoreWebView2Controller* controller) override {
        return fn_(result, controller);
    }

private:
    std::function<HRESULT(HRESULT, ICoreWebView2Controller*)> fn_;
};

class MessageCallback final : public RefCounted<ICoreWebView2WebMessageReceivedEventHandler> {
public:
    explicit MessageCallback(
        std::function<HRESULT(ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*)> fn)
        : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender,
                                     ICoreWebView2WebMessageReceivedEventArgs* args) override {
        return fn_(sender, args);
    }

private:
    std::function<HRESULT(ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*)> fn_;
};

class CompositionCallback final
    : public RefCounted<ICoreWebView2CreateCoreWebView2CompositionControllerCompletedHandler> {
public:
    explicit CompositionCallback(
        std::function<HRESULT(HRESULT, ICoreWebView2CompositionController*)> fn)
        : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE Invoke(HRESULT result,
                                     ICoreWebView2CompositionController* controller) override {
        return fn_(result, controller);
    }

private:
    std::function<HRESULT(HRESULT, ICoreWebView2CompositionController*)> fn_;
};

}  // namespace

struct WebViewHost::Impl {
    HWND hwnd = nullptr;
    std::wstring assetDir;
    std::wstring userDataDir;
    MessageHandler onMessage;

    Microsoft::WRL::ComPtr<ICoreWebView2Environment> env;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> controller;
    Microsoft::WRL::ComPtr<ICoreWebView2> webview;
    Microsoft::WRL::ComPtr<ICoreWebView2CompositionController> composition;
    Microsoft::WRL::ComPtr<IDCompositionDevice> dcompDevice;
    Microsoft::WRL::ComPtr<IDCompositionTarget> dcompTarget;
    Microsoft::WRL::ComPtr<IDCompositionVisual> rootVisual;

    bool ready = false;
    int width = 0;
    int height = 0;

    void ApplyBounds() const {
        if (!controller || width <= 0 || height <= 0) return;
        RECT bounds{0, 0, width, height};
        controller->put_Bounds(bounds);
    }

    void Attach(ICoreWebView2Controller* created) {
        PhaseLog("controller-attach");
        CompleteSetup(created);
    }

    void AttachComposition(ICoreWebView2CompositionController* created) {
        PhaseLog("composition-attach");
        composition = created;

        Microsoft::WRL::ComPtr<ICoreWebView2Controller> ctrl;
        if (FAILED(composition.As(&ctrl)) || !ctrl) {
            PhaseLog("composition-no-controller");
            return;
        }

        if (SUCCEEDED(::DCompositionCreateDevice(nullptr, IID_PPV_ARGS(&dcompDevice))) && dcompDevice) {
            if (SUCCEEDED(dcompDevice->CreateTargetForHwnd(hwnd, TRUE, &dcompTarget)) && dcompTarget) {
                dcompDevice->CreateVisual(&rootVisual);
                if (rootVisual) {
                    dcompTarget->SetRoot(rootVisual.Get());
                    composition->put_RootVisualTarget(rootVisual.Get());
                }
            }
            dcompDevice->Commit();
            PhaseLog("composition-visual-ok");
        } else {
            PhaseLog("composition-dcomp-fail");
        }

        CompleteSetup(ctrl.Get());
    }

    void CompleteSetup(ICoreWebView2Controller* created) {
        controller = created;

        controller->get_CoreWebView2(&webview);
        if (!webview) return;

        /* 首次导航前就设为全透明，避免合成器先分配了不透明交换链 */
        COREWEBVIEW2_COLOR transparent{0, 0, 0, 0};
        Microsoft::WRL::ComPtr<ICoreWebView2Controller2> controller2;
        if (SUCCEEDED(controller->QueryInterface(IID_PPV_ARGS(&controller2)) && controller2)) {
            controller2->put_DefaultBackgroundColor(transparent);
        }
        controller->put_IsVisible(TRUE);
        ApplyBounds();

        Microsoft::WRL::ComPtr<ICoreWebView2Settings> settings;
        if (SUCCEEDED(webview->get_Settings(&settings)) && settings) {
            settings->put_IsStatusBarEnabled(FALSE);
            settings->put_AreDefaultContextMenusEnabled(FALSE);
            settings->put_IsZoomControlEnabled(FALSE);
            settings->put_AreDevToolsEnabled(TRUE);
        }

        Microsoft::WRL::ComPtr<ICoreWebView2_3> webview3;
        if (SUCCEEDED(webview->QueryInterface(IID_PPV_ARGS(&webview3)) && webview3)) {
            webview3->SetVirtualHostNameToFolderMapping(
                kVirtualHost, assetDir.c_str(), COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW);
        }

        auto* messageHandler = new MessageCallback(
            [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                LPWSTR json = nullptr;
                if (SUCCEEDED(args->get_WebMessageAsJson(&json)) && json) {
                    if (onMessage) onMessage(WideToUtf8(std::wstring(json)));
                    ::CoTaskMemFree(json);
                }
                return S_OK;
            });
        webview->add_WebMessageReceived(messageHandler, nullptr);
        messageHandler->Release();

        PhaseLog("navigate");
        webview->Navigate((std::wstring(L"https://") + kVirtualHost + L"/index.html").c_str());
        ready = true;
    }
};

WebViewHost::WebViewHost() : impl_(std::make_shared<Impl>()) {}

WebViewHost::~WebViewHost() { Close(); }

bool WebViewHost::Create(HWND parent, const std::wstring& assetDir, const std::wstring& userDataDir) {
    if (!parent) return false;

    impl_->hwnd = parent;
    impl_->assetDir = assetDir;
    impl_->userDataDir = userDataDir;

    RECT client{};
    ::GetClientRect(parent, &client);
    impl_->width = client.right - client.left;
    impl_->height = client.bottom - client.top;

    auto impl = impl_;

        auto* envCallback = new EnvironmentCallback(
        [impl](HRESULT result, ICoreWebView2Environment* env) -> HRESULT {
            PhaseLog("environment");
            if (FAILED(result) || !env) return S_OK;
            impl->env = env;

            auto* controllerCallback = new CompositionCallback(
                [impl](HRESULT controllerResult,
                       ICoreWebView2CompositionController* controller) -> HRESULT {
                    if (FAILED(controllerResult) || !controller) {
                        PhaseLog("composition-create-fail");
                        /* 合成控制器拿不到（旧系统 / 配置目录被占用）时退回普通控制器，
                           否则窗口只剩白底 */
                        auto* fallback = new ControllerCallback(
                            [impl](HRESULT result2, ICoreWebView2Controller* created) -> HRESULT {
                                if (FAILED(result2) || !created) {
                                    PhaseLog("controller-create-fail");
                                    return S_OK;
                                }
                                PhaseLog("controller-fallback");
                                impl->CompleteSetup(created);
                                return S_OK;
                            });
                        impl->env->CreateCoreWebView2Controller(impl->hwnd, fallback);
                        fallback->Release();
                        return S_OK;
                    }
                    impl->AttachComposition(controller);
                    return S_OK;
                });

            Microsoft::WRL::ComPtr<ICoreWebView2Environment3> env3;
            if (FAILED(impl->env.As(&env3)) || !env3) {
                PhaseLog("no-environment3");
                controllerCallback->Release();
                return S_OK;
            }
            env3->CreateCoreWebView2CompositionController(impl->hwnd, controllerCallback);
            controllerCallback->Release();
            return S_OK;
        });

    const HRESULT hr = ::CreateCoreWebView2EnvironmentWithOptions(
        nullptr, userDataDir.c_str(), nullptr, envCallback);
    envCallback->Release();

    return SUCCEEDED(hr);
}

void WebViewHost::Resize(int width, int height) {
    impl_->width = width;
    impl_->height = height;
    impl_->ApplyBounds();
}

void WebViewHost::PostJson(const std::string& json) {
    if (!impl_->webview) return;
    impl_->webview->PostWebMessageAsJson(Utf8ToWide(json).c_str());
}

void WebViewHost::SetTransparent(bool transparent) {
    if (!impl_->controller) return;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller2> controller2;
    if (FAILED(impl_->controller.As(&controller2)) || !controller2) return;
    /* 稳定模式也保持透明：页面自己不透明时视觉上等价，但合成器不会再退回不透明交换链 */
    COREWEBVIEW2_COLOR color{0, 0, 0, 0};
    (void)transparent;
    const HRESULT hr = controller2->put_DefaultBackgroundColor(color);
    COREWEBVIEW2_COLOR readback{};
    controller2->get_DefaultBackgroundColor(&readback);
    char info[64];
    ::sprintf_s(info,
                SUCCEEDED(hr) ? "bg=%u,%u,%u,%u" : "bg-fail=%u,%u,%u,%u",
                readback.A, readback.R, readback.G, readback.B);
    PhaseLog(info);
}

void WebViewHost::SendMouse(int eventKind, unsigned virtualKeys, unsigned mouseData, POINT point) {
    if (!impl_->composition) return;
    impl_->composition->SendMouseInput(
        static_cast<COREWEBVIEW2_MOUSE_EVENT_KIND>(eventKind),
        static_cast<COREWEBVIEW2_MOUSE_EVENT_VIRTUAL_KEYS>(virtualKeys),
        static_cast<UINT32>(mouseData), point);
}

void WebViewHost::Focus() {
    if (!impl_->controller) return;
    impl_->controller->MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
}

HCURSOR WebViewHost::Cursor() const {
    HCURSOR cursor = nullptr;
    if (impl_->composition) impl_->composition->get_Cursor(&cursor);
    return cursor;
}

void WebViewHost::SetMessageHandler(MessageHandler handler) { impl_->onMessage = std::move(handler); }

bool WebViewHost::Ready() const { return impl_->ready; }

void WebViewHost::Close() {
    if (impl_->controller) {
        impl_->controller->Close();
        impl_->controller.Reset();
    }
    impl_->webview.Reset();
    impl_->env.Reset();
    impl_->ready = false;
}

}  // namespace ints::app
