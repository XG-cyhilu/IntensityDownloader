// SPDX-License-Identifier: AGPL-3.0-only

#include <windows.h>
#include <windowsx.h>
#include <winternl.h>

#include <dwmapi.h>
#include <objbase.h>
#include <string>

#include "app/boot.h"
#include "app/webview_host.h"
#include "volt/dispatch/dispatcher.h"
#include "volt/engines/registry.h"
#include "xgfs/xgfs.h"

#pragma comment(lib, "dwmapi.lib")

namespace {

constexpr DWORD kDarkModeAttribute = 20;    // DWMWA_USE_IMMERSIVE_DARK_MODE
constexpr DWORD kBackdropAttribute = 38;    // DWMWA_SYSTEMBACKDROP_TYPE
constexpr DWORD kBackdropMainWindow = 2;  // DWMSBT_MAINWINDOW = Mica
constexpr DWORD kBackdropTransient = 3;   // DWMSBT_TRANSIENTWINDOW = Acrylic

constexpr wchar_t kWindowClass[] = L"IntsDlMainWindow";
constexpr int kMinWidth = 960;
constexpr int kMinHeight = 620;

ints::app::WebViewHost* g_host = nullptr;
bool g_lightTheme = false;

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


bool g_backdropSupported = false;

bool IsWindowsEleven() {
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    const auto query = reinterpret_cast<RtlGetVersionFn>(::GetProcAddress(ntdll, "RtlGetVersion"));
    if (!query) return false;
    RTL_OSVERSIONINFOW info{};
    info.dwOSVersionInfoSize = sizeof(info);
    if (query(&info) != 0) return false;
    return info.dwMajorVersion >= 10 && info.dwBuildNumber >= 22000;
}

bool ApplyBackdrop(HWND hwnd, bool dark, bool acrylic) {
    const DWORD backdrop = acrylic ? kBackdropTransient : kBackdropMainWindow;
    const HRESULT hr = ::DwmSetWindowAttribute(hwnd, kBackdropAttribute, &backdrop, sizeof(backdrop));

    const BOOL enableDark = dark ? TRUE : FALSE;
    ::DwmSetWindowAttribute(hwnd, kDarkModeAttribute, &enableDark, sizeof(enableDark));
    return SUCCEEDED(hr);
}

/* ---- Win10 整窗毛玻璃（SetWindowCompositionAttribute） ---- */

struct AccentPolicy {
    int state;
    int flags;
    int gradientColor;
    int animationId;
};

struct WindowCompositionData {
    int attribute;
    void* data;
    size_t size;
};

constexpr int kWcaAccentPolicy = 19;
constexpr int kAccentDisabled = 0;
constexpr int kAccentBlurBehind = 3;
constexpr int kAccentAcrylicBlurBehind = 4;

using SetWindowCompositionAttributeFn = BOOL(WINAPI*)(HWND, WindowCompositionData*);

bool g_acrylicMode = false;

SetWindowCompositionAttributeFn ResolveAccentApi() {
    static SetWindowCompositionAttributeFn fn = [] {
        HMODULE user32 = ::GetModuleHandleW(L"user32.dll");
        return reinterpret_cast<SetWindowCompositionAttributeFn>(
            ::GetProcAddress(user32, "SetWindowCompositionAttribute"));
    }();
    return fn;
}

/* tint 用 COLORREF，alpha 控制整窗模糊的透明度 */
void ApplyWindowBlur(HWND hwnd, bool enable, COLORREF tint, BYTE alpha) {
    const auto setAccent = ResolveAccentApi();
    if (setAccent) {
        AccentPolicy policy{};
        policy.state = enable ? kAccentAcrylicBlurBehind : kAccentDisabled;
        policy.flags = 0;
        policy.gradientColor = enable
            ? (static_cast<int>(alpha) << 24) | (GetBValue(tint) << 16) | (GetGValue(tint) << 8) | GetRValue(tint)
            : 0;
        WindowCompositionData data{kWcaAccentPolicy, &policy, sizeof(policy)};
        const BOOL ok = setAccent(hwnd, &data);
        PhaseLog(ok ? (enable ? "accent-on-ok" : "accent-off-ok") : "accent-fail");
    }

    MARGINS margins = enable ? MARGINS{-1, -1, -1, -1} : MARGINS{0, 0, 0, 0};
    ::DwmExtendFrameIntoClientArea(hwnd, &margins);
    ::InvalidateRect(hwnd, nullptr, TRUE);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_SIZE: {
            if (g_host && wParam != SIZE_MINIMIZED) {
                const int width = LOWORD(lParam);
                const int height = HIWORD(lParam);
                g_host->Resize(width, height);
            }
            return 0;
        }
        case WM_ERASEBKGND: {
            RECT area{};
            ::GetClientRect(hwnd, &area);
            /* Aero 玻璃的老规矩：玻璃区涂黑，DWM 会把它换成模糊背景 */
            const COLORREF color = g_acrylicMode
                ? RGB(0, 0, 0)
                : (g_lightTheme ? RGB(243, 243, 243) : RGB(31, 31, 31));
            HBRUSH brush = ::CreateSolidBrush(color);
            ::FillRect(reinterpret_cast<HDC>(wParam), &area, brush);
            ::DeleteObject(brush);
            return 1;
        }
        case WM_PAINT: {
            if (g_acrylicMode) {
                PAINTSTRUCT ps{};
                HDC dc = ::BeginPaint(hwnd, &ps);
                RECT area = ps.rcPaint;
                HBRUSH brush = ::CreateSolidBrush(RGB(0, 0, 0));
                ::FillRect(dc, &area, brush);
                ::DeleteObject(brush);
                ::EndPaint(hwnd, &ps);
                return 0;
            }
            if (g_host && g_host->Ready()) break;
            PAINTSTRUCT ps{};
            HDC dc = ::BeginPaint(hwnd, &ps);
            RECT area = ps.rcPaint;
            const COLORREF back = g_lightTheme ? RGB(243, 243, 243) : RGB(31, 31, 31);
            const COLORREF ink = g_lightTheme ? RGB(27, 27, 27) : RGB(255, 255, 255);
            const COLORREF mute = g_lightTheme ? RGB(138, 138, 138) : RGB(154, 154, 154);
            HBRUSH brush = ::CreateSolidBrush(back);
            ::FillRect(dc, &area, brush);
            ::DeleteObject(brush);

            RECT client{};
            ::GetClientRect(hwnd, &client);
            const int cx = (client.right - client.left) / 2;
            const int cy = (client.bottom - client.top) / 2;

            ::SetBkMode(dc, TRANSPARENT);
            LOGFONTW lf{};
            lf.lfHeight = -32;
            lf.lfWeight = FW_SEMIBOLD;
            ::wcscpy_s(lf.lfFaceName, L"Segoe UI");
            HFONT title = ::CreateFontIndirectW(&lf);
            HFONT old = static_cast<HFONT>(::SelectObject(dc, title));
            ::SetTextColor(dc, ink);
            const wchar_t* name = L"Intensity Downloader";
            RECT titleRect{0, cy - 40, client.right, cy + 4};
            ::DrawTextW(dc, name, -1, &titleRect, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

            lf.lfHeight = -15;
            lf.lfWeight = FW_NORMAL;
            HFONT sub = ::CreateFontIndirectW(&lf);
            ::SelectObject(dc, sub);
            ::SetTextColor(dc, mute);
            RECT subRect{0, cy + 6, client.right, cy + 40};
            ::DrawTextW(dc, L"正在启动下载核心…", -1, &subRect, DT_CENTER | DT_SINGLELINE | DT_TOP);

            ::SelectObject(dc, old);
            ::DeleteObject(title);
            ::DeleteObject(sub);
            ::EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_ENTERSIZEMOVE:
            /* 拖动/缩放期间先关掉整窗模糊，HD4000 这类老核显顶着 DWM 实时模糊会明显掉帧 */
            if (g_acrylicMode) ApplyWindowBlur(hwnd, false, RGB(0, 0, 0), 0);
            return 0;
        case WM_EXITSIZEMOVE:
            if (g_acrylicMode) {
                ApplyWindowBlur(hwnd, true, g_lightTheme ? RGB(243, 243, 243) : RGB(31, 31, 31), 0x66);
            }
            return 0;
        case WM_MOUSEMOVE:
        case WM_MOUSELEAVE:
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONUP:
        case WM_MBUTTONDOWN:
        case WM_MBUTTONUP:
        case WM_MOUSEWHEEL: {
            if (!g_host) break;
            static bool tracking = false;
            POINT pt{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            if (message == WM_MOUSEWHEEL) {
                pt.x = GET_X_LPARAM(lParam);
                pt.y = GET_Y_LPARAM(lParam);
                ::ScreenToClient(hwnd, &pt);
            }

            unsigned keys = 0;
            if (::GetKeyState(VK_LBUTTON) & 0x8000) keys |= 0x1;
            if (::GetKeyState(VK_RBUTTON) & 0x8000) keys |= 0x2;
            if (::GetKeyState(VK_MBUTTON) & 0x8000) keys |= 0x10;
            if (::GetKeyState(VK_SHIFT) & 0x8000) keys |= 0x4;
            if (::GetKeyState(VK_CONTROL) & 0x8000) keys |= 0x8;

            int kind = 512;
            switch (message) {
                case WM_MOUSEMOVE:
                    if (!tracking) {
                        TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
                        ::TrackMouseEvent(&track);
                        tracking = true;
                    }
                    kind = 512;
                    break;
                case WM_MOUSELEAVE: tracking = false; kind = 675; break;
                case WM_LBUTTONDOWN: kind = 513; break;
                case WM_LBUTTONUP: kind = 514; break;
                case WM_RBUTTONDOWN: kind = 516; break;
                case WM_RBUTTONUP: kind = 517; break;
                case WM_MBUTTONDOWN: kind = 519; break;
                case WM_MBUTTONUP: kind = 520; break;
                case WM_MOUSEWHEEL: kind = 522; break;
                default: break;
            }

            if (message == WM_LBUTTONDOWN || message == WM_RBUTTONDOWN || message == WM_MBUTTONDOWN) {
                ::SetFocus(hwnd);
                g_host->Focus();
            }

            const unsigned data = message == WM_MOUSEWHEEL
                ? static_cast<unsigned>(GET_WHEEL_DELTA_WPARAM(wParam))
                : 0;
            g_host->SendMouse(kind, keys, data, pt);
            return 0;
        }
        case WM_SETCURSOR: {
            if (LOWORD(lParam) == HTCLIENT && g_host) {
                HCURSOR cursor = g_host->Cursor();
                if (cursor) {
                    ::SetCursor(cursor);
                    return TRUE;
                }
            }
            break;
        }
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
            info->ptMinTrackSize.x = kMinWidth;
            info->ptMinTrackSize.y = kMinHeight;
            return 0;
        }
        case WM_DESTROY:
            ::PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    ::SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    /* 让 WebView2 从第一帧就以全透明合成，避免交换链被建成不透明 */
    ::SetEnvironmentVariableW(L"WEBVIEW2_DEFAULT_BACKGROUND_COLOR", L"0x00000000");

    const ints::app::BootResult boot = ints::app::Boot(nullptr);
    if (!boot.ok) return 1;
    PhaseLog("boot-done");

    /* Volt：按 runtime 目录里实际存在的二进制注册引擎 */
    volt::Dispatcher dispatcher;
    {
        volt::engines::EngineLaunchOptions options;
        options.runtimeDir = boot.paths.runtime;
        options.defaultDir = boot.downloadsDir;
        options.stateDir = boot.paths.root;
        const int count = volt::engines::RegisterBuiltinEngines(dispatcher, options);
        PhaseLog(("engines=" + std::to_string(count)).c_str());
    }

    const std::wstring frontendDir = xgfs::Join(boot.paths.exeDir, L"frontend");
    const std::wstring webviewData = xgfs::Join(boot.paths.runtime, L"webview2");
    std::string dirErr;
    xgfs::EnsureDir(webviewData, &dirErr);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kWindowClass;
    wc.hIcon = ::LoadIconW(nullptr, IDI_APPLICATION);
    if (!::RegisterClassExW(&wc)) return 1;

    RECT frame{0, 0, 1280, 840};
    ::AdjustWindowRectEx(&frame, WS_OVERLAPPEDWINDOW, FALSE, 0);
    const int width = frame.right - frame.left;
    const int height = frame.bottom - frame.top;

    HWND hwnd = ::CreateWindowExW(0, kWindowClass, L"Intensity Downloader", WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, width, height, nullptr, nullptr,
                                  instance, nullptr);
    if (!hwnd) return 1;

    g_backdropSupported = IsWindowsEleven() && ApplyBackdrop(hwnd, true, false);

    ints::app::WebViewHost host;
    g_host = &host;

    host.SetMessageHandler([&host, hwnd](const std::string& json) {
        if (json.find("\"ui.ready\"") != std::string::npos) {
            PhaseLog("ui-ready");
            PhaseLog(g_backdropSupported ? "mica-supported" : "mica-unsupported");
            const std::string reply = g_backdropSupported
                ? "{\"type\":\"host.hello\",\"mica\":true,\"runtime\":\"webview2\"}"
                : "{\"type\":\"host.hello\",\"mica\":false,\"runtime\":\"webview2\"}";
            host.PostJson(reply);
            return;
        }

        if (json.find("\"ui.shell\"") != std::string::npos) {
            PhaseLog(json.c_str());
            const bool light = json.find("\"light\"") != std::string::npos;

            /* 材质只走纯色：亚克力路径（accent / DComp 合成）在本机实测无法透出，
               暂时整体关闭，等后续换渲染方案再谈。 */
            g_lightTheme = light;
            const BOOL darkTitle = light ? FALSE : TRUE;
            ::DwmSetWindowAttribute(hwnd, kDarkModeAttribute, &darkTitle, sizeof(darkTitle));

            g_acrylicMode = false;
            host.SetTransparent(false);
            ApplyWindowBlur(hwnd, false, RGB(0, 0, 0), 0);

            PhaseLog("shell-solid");
            ::InvalidateRect(hwnd, nullptr, TRUE);
            return;
        }
    });

    if (!host.Create(hwnd, frontendDir, webviewData)) {
        ::MessageBoxW(hwnd, L"WebView2 初始化失败，请确认已安装 WebView2 运行时。",
                      L"Intensity Downloader", MB_OK | MB_ICONERROR);
        return 1;
    }

    ::ShowWindow(hwnd, SW_SHOW);
    ::UpdateWindow(hwnd);

    MSG msg{};
    while (::GetMessageW(&msg, nullptr, 0, 0)) {
        ::TranslateMessage(&msg);
        ::DispatchMessageW(&msg);
    }

    g_host = nullptr;
    host.Close();
    ::CoUninitialize();
    return 0;
}
