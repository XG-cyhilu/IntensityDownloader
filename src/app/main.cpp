// SPDX-License-Identifier: AGPL-3.0-only

#include <windows.h>
#include <windowsx.h>
#include <winternl.h>

#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>
#include <cstdlib>
#include <atomic>
#include <cmath>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "app/boot.h"
#include "app/webview_host.h"
#include "volt/dispatch/dispatcher.h"
#include "volt/engines/registry.h"
#include "volt/util/io.h"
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


int g_backdropSupported = false;

/* ---- 引擎事件 → UI 线程的消息队列 ---- */

constexpr UINT kUiDispatchMessage = WM_APP + 1;

std::mutex g_outMutex;
std::vector<std::string> g_outQueue;
HWND g_uiHwnd = nullptr;

void QueueToUi(const std::string& json) {
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        g_outQueue.push_back(json);
    }
    if (g_uiHwnd) ::PostMessageW(g_uiHwnd, kUiDispatchMessage, 0, 0);
}

/* ---- 极简 JSON 取值（消息体是我们自己前后端约定的小对象） ---- */

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char ch : text) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) out += ' ';
                else out += ch;
        }
    }
    return out;
}

std::string JsonString(const std::string& json, const std::string& key,
                       const std::string& fallback = "") {
    const std::string pattern = "\"" + key + "\":\"";
    const size_t pos = json.find(pattern);
    if (pos == std::string::npos) return fallback;
    size_t start = pos + pattern.size();
    std::string out;
    for (size_t i = start; i < json.size(); ++i) {
        const char ch = json[i];
        if (ch == '\\' && i + 1 < json.size()) {
            const char next = json[++i];
            if (next == 'n') out += '\n';
            else if (next == 'r') out += '\r';
            else if (next == 't') out += '\t';
            else out += next;
            continue;
        }
        if (ch == '"') break;
        out += ch;
    }
    return out;
}

std::int64_t JsonNumber(const std::string& json, const std::string& key, std::int64_t fallback = 0) {
    const std::string pattern = "\"" + key + "\":";
    const size_t pos = json.find(pattern);
    if (pos == std::string::npos) return fallback;
    const size_t start = pos + pattern.size();
    const size_t end = json.find_first_of(",}", start);
    if (end == std::string::npos) return fallback;
    return std::strtoll(json.substr(start, end - start).c_str(), nullptr, 10);
}

std::string EngineLabel(volt::EngineId id) {
    switch (id) {
        case volt::EngineId::Zoe: return "zoe";
        case volt::EngineId::Hydra: return "hydra";
        case volt::EngineId::Aria2: return "aria2";
        case volt::EngineId::Got: return "got";
        case volt::EngineId::Gdl: return "gdl";
        case volt::EngineId::GoBt: return "gobt";
        case volt::EngineId::Ed2k: return "ed2k";
        default: return "auto";
    }
}

bool ParseEngine(const std::string& name, volt::EngineId& out, bool& autoPick) {
    autoPick = name.empty() || name == "auto";
    if (autoPick) { out = volt::EngineId::Zoe; return true; }
    if (name == "zoe") out = volt::EngineId::Zoe;
    else if (name == "aria2") out = volt::EngineId::Aria2;
    else if (name == "hydra") out = volt::EngineId::Hydra;
    else if (name == "got") out = volt::EngineId::Got;
    else if (name == "gdl") out = volt::EngineId::Gdl;
    else if (name == "gobt" || name == "bt") out = volt::EngineId::GoBt;
    else if (name == "ed2k") out = volt::EngineId::Ed2k;
    else return false;
    return true;
}

// 前端给的目录可能是相对路径，统一落到 exe 目录下；空则用默认下载目录。
std::wstring ResolveTargetDir(const ints::app::BootResult& boot, const std::string& dir) {
    if (dir.empty()) return boot.downloadsDir;
    const std::wstring wide = volt::util::Widen(dir);
    if (wide.size() >= 2 && wide[1] == L':') return wide;
    if (!wide.empty() && (wide[0] == L'\\' || wide[0] == L'/')) return wide;
    return volt::util::JoinPath(boot.paths.exeDir, wide);
}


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

/* ---- 启动页：C++ 原生绘制 ---- */

constexpr UINT kBootPhaseMessage = WM_APP + 3;
constexpr UINT kBootDoneMessage = WM_APP + 4;
constexpr UINT_PTR kSplashTimer = 7;

enum class StepState { Pending, Running, Done, Failed };

struct SplashStep {
    std::wstring label;
    std::wstring detail;
    StepState state = StepState::Pending;
};

SplashStep g_steps[3] = {
    {L"检测 WebView2 Runtime", L"等待", StepState::Pending},
    {L"读取配置", L"等待", StepState::Pending},
    {L"启动下载核心", L"等待", StepState::Pending},
};

int g_spinAngle = 0;
bool g_splashTimerOn = false;
std::atomic<bool> g_bootDone{false};

struct BootPhaseMessage {
    int step = 0;
    int state = 0;
    std::wstring detail;
};

void DrawSpinner(HDC dc, int cx, int cy, COLORREF color) {
    const int radius = 18;
    const int segments = 28;
    const double start = g_spinAngle * 3.14159265358979323846 / 180.0;
    const double sweep = 300.0 * 3.14159265358979323846 / 180.0;
    POINT points[segments + 1]{};
    for (int i = 0; i <= segments; ++i) {
        const double angle = start + sweep * i / segments;
        points[i].x = cx + static_cast<int>(std::lround(std::cos(angle) * radius));
        points[i].y = cy + static_cast<int>(std::lround(std::sin(angle) * radius));
    }
    HPEN pen = ::CreatePen(PS_SOLID, 3, color);
    HGDIOBJ oldPen = ::SelectObject(dc, pen);
    ::Polyline(dc, points, segments + 1);
    ::SelectObject(dc, oldPen);
    ::DeleteObject(pen);
}

void DrawStepIcon(HDC dc, int cx, int cy, StepState state, COLORREF mute, COLORREF accent,
                  COLORREF green, COLORREF red) {
    if (state == StepState::Pending) {
        HPEN pen = ::CreatePen(PS_SOLID, 1, mute);
        HGDIOBJ old = ::SelectObject(dc, pen);
        HGDIOBJ oldBrush = ::SelectObject(dc, ::GetStockObject(NULL_BRUSH));
        ::Ellipse(dc, cx - 6, cy - 6, cx + 6, cy + 6);
        ::SelectObject(dc, oldBrush);
        ::SelectObject(dc, old);
        ::DeleteObject(pen);
        return;
    }
    if (state == StepState::Running) {
        HBRUSH brush = ::CreateSolidBrush(accent);
        HGDIOBJ old = ::SelectObject(dc, brush);
        HGDIOBJ oldPen = ::SelectObject(dc, ::GetStockObject(NULL_PEN));
        ::Ellipse(dc, cx - 5, cy - 5, cx + 5, cy + 5);
        ::SelectObject(dc, oldPen);
        ::SelectObject(dc, old);
        ::DeleteObject(brush);
        return;
    }

    const COLORREF color = state == StepState::Failed ? red : green;
    HPEN pen = ::CreatePen(PS_SOLID, 2, color);
    HGDIOBJ old = ::SelectObject(dc, pen);
    if (state == StepState::Done) {
        POINT p[] = {{cx - 6, cy}, {cx - 2, cy + 4}, {cx + 7, cy - 5}};
        ::Polyline(dc, p, 3);
    } else {
        POINT p1[] = {{cx - 5, cy - 5}, {cx + 5, cy + 5}};
        POINT p2[] = {{cx + 5, cy - 5}, {cx - 5, cy + 5}};
        ::Polyline(dc, p1, 2);
        ::Polyline(dc, p2, 2);
    }
    ::SelectObject(dc, old);
    ::DeleteObject(pen);
}

void DrawSplash(HDC dc, const RECT& client) {
    const COLORREF back = g_lightTheme ? RGB(243, 243, 243) : RGB(31, 31, 31);
    const COLORREF ink = g_lightTheme ? RGB(27, 27, 27) : RGB(255, 255, 255);
    const COLORREF mute = g_lightTheme ? RGB(138, 138, 138) : RGB(154, 154, 154);
    const COLORREF accent = g_lightTheme ? RGB(15, 108, 189) : RGB(96, 165, 250);
    const COLORREF green = g_lightTheme ? RGB(16, 124, 16) : RGB(108, 203, 95);
    const COLORREF red = g_lightTheme ? RGB(196, 43, 28) : RGB(255, 153, 164);

    HBRUSH brush = ::CreateSolidBrush(back);
    ::FillRect(dc, &client, brush);
    ::DeleteObject(brush);
    ::SetBkMode(dc, TRANSPARENT);

    const int width = client.right - client.left;
    const int cx = client.left + width / 2;
    const int cy = client.top + (client.bottom - client.top) / 2;

    LOGFONTW lf{};
    lf.lfHeight = -30;
    lf.lfWeight = FW_SEMIBOLD;
    wcscpy_s(lf.lfFaceName, L"Segoe UI");
    HFONT title = ::CreateFontIndirectW(&lf);
    HGDIOBJ oldFont = ::SelectObject(dc, title);
    ::SetTextColor(dc, ink);
    RECT titleRect{client.left, cy - 190, client.right, cy - 148};
    ::DrawTextW(dc, L"Intensity Downloader", -1, &titleRect,
                DT_CENTER | DT_SINGLELINE | DT_VCENTER);

    DrawSpinner(dc, cx, cy - 100, accent);

    const int blockWidth = 470;
    const int left = cx - blockWidth / 2;
    const int rowHeight = 54;
    const int top = cy - 56;

    for (int i = 0; i < 3; ++i) {
        const int rowTop = top + i * rowHeight;
        DrawStepIcon(dc, left + 9, rowTop + 13, g_steps[i].state, mute, accent, green, red);

        LOGFONTW labelFont{};
        labelFont.lfHeight = -15;
        labelFont.lfWeight = g_steps[i].state == StepState::Pending ? FW_NORMAL : FW_SEMIBOLD;
        wcscpy_s(labelFont.lfFaceName, L"Segoe UI");
        HFONT label = ::CreateFontIndirectW(&labelFont);
        ::SelectObject(dc, label);
        ::SetTextColor(dc, g_steps[i].state == StepState::Pending ? mute : ink);
        RECT labelRect{left + 28, rowTop, client.right - 24, rowTop + 24};
        ::DrawTextW(dc, g_steps[i].label.c_str(), -1, &labelRect,
                    DT_LEFT | DT_SINGLELINE | DT_VCENTER);

        LOGFONTW detailFont{};
        detailFont.lfHeight = -12;
        detailFont.lfWeight = FW_NORMAL;
        wcscpy_s(detailFont.lfFaceName, L"Segoe UI");
        HFONT detail = ::CreateFontIndirectW(&detailFont);
        ::SelectObject(dc, detail);
        ::SetTextColor(dc, mute);
        RECT detailRect{left + 28, rowTop + 22, client.right - 24, rowTop + 46};
        ::DrawTextW(dc, g_steps[i].detail.c_str(), -1, &detailRect,
                    DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        ::DeleteObject(detail);
        ::DeleteObject(label);
    }

    ::SelectObject(dc, oldFont);
    ::DeleteObject(title);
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
        case WM_TIMER:
            if (wParam == kSplashTimer && g_splashTimerOn) {
                g_spinAngle = (g_spinAngle + 14) % 360;
                ::InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case kBootPhaseMessage: {
            auto* msg = reinterpret_cast<BootPhaseMessage*>(lParam);
            if (msg && msg->step >= 0 && msg->step < 3) {
                StepState state = StepState::Pending;
                switch (static_cast<ints::app::BootPhaseState>(msg->state)) {
                    case ints::app::BootPhaseState::Running: state = StepState::Running; break;
                    case ints::app::BootPhaseState::Done: state = StepState::Done; break;
                    case ints::app::BootPhaseState::Failed: state = StepState::Failed; break;
                }
                g_steps[msg->step].state = state;
                if (!msg->detail.empty()) g_steps[msg->step].detail = msg->detail;
                ::InvalidateRect(hwnd, nullptr, FALSE);
            }
            delete msg;
            return 0;
        }
        case kBootDoneMessage:
            g_bootDone.store(true);
            return 0;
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
            if (g_host && g_host->Ready()) {
                if (g_splashTimerOn) {
                    ::KillTimer(hwnd, kSplashTimer);
                    g_splashTimerOn = false;
                }
                break;
            }
            PAINTSTRUCT ps{};
            HDC dc = ::BeginPaint(hwnd, &ps);
            RECT client{};
            ::GetClientRect(hwnd, &client);
            DrawSplash(dc, client);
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
        case kUiDispatchMessage: {
            std::vector<std::string> pending;
            {
                std::lock_guard<std::mutex> lock(g_outMutex);
                pending.swap(g_outQueue);
            }
            if (g_host) {
                for (const auto& json : pending) g_host->PostJson(json);
            }
            return 0;
        }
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

    /* 先建窗口，让启动检查的每一步都能实时画出来 */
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

    g_uiHwnd = hwnd;
    g_backdropSupported = IsWindowsEleven() && ApplyBackdrop(hwnd, true, false);
    ::ShowWindow(hwnd, SW_SHOW);
    ::UpdateWindow(hwnd);
    ::SetTimer(hwnd, kSplashTimer, 40, nullptr);
    g_splashTimerOn = true;

    ints::app::BootResult boot;
    std::thread bootThread([hwnd, &boot] {
        auto progress = [hwnd](ints::app::BootPhase phase, ints::app::BootPhaseState state,
                               const std::wstring& detail) {
            auto* msg = new BootPhaseMessage{static_cast<int>(phase), static_cast<int>(state),
                                             detail};
            if (!::PostMessageW(hwnd, kBootPhaseMessage, 0, reinterpret_cast<LPARAM>(msg))) {
                delete msg;
            }
        };
        boot = ints::app::Boot(hwnd, progress);
        ::PostMessageW(hwnd, kBootDoneMessage, 0, 0);
    });

    bool quitDuringBoot = false;
    MSG bootMsg{};
    while (!g_bootDone.load()) {
        if (::PeekMessageW(&bootMsg, nullptr, 0, 0, PM_REMOVE)) {
            if (bootMsg.message == WM_QUIT) {
                quitDuringBoot = true;
                break;
            }
            ::TranslateMessage(&bootMsg);
            ::DispatchMessageW(&bootMsg);
        } else {
            ::Sleep(10);
        }
    }
    if (quitDuringBoot) {
        bootThread.detach();
        return 0;
    }
    bootThread.join();

    if (!boot.ok) return 1;
    PhaseLog("boot-done");

    /* WebView2Loader.dll 不随 exe 分发：延迟加载，首次启动由 payload 解到 runtime */
    ::SetDllDirectoryW(boot.paths.runtime.c_str());
    PhaseLog("dll-dir runtime");

    /* Volt：按 runtime 目录里实际存在的二进制注册引擎 */
    volt::Dispatcher dispatcher;
    {
        volt::engines::EngineLaunchOptions options;
        options.runtimeDir = boot.paths.runtime;
        options.defaultDir = boot.downloadsDir;
        options.stateDir = boot.paths.root;
        const int count = volt::engines::RegisterBuiltinEngines(dispatcher, options);
        PhaseLog(("engines=" + std::to_string(count)).c_str());
        g_steps[2].state = count > 0 ? StepState::Done : StepState::Failed;
        g_steps[2].detail = count > 0
            ? (L"下载核心已启动，引擎 " + std::to_wstring(count) + L" 个")
            : L"没有找到任何引擎二进制";
        if (g_uiHwnd) ::InvalidateRect(g_uiHwnd, nullptr, FALSE);
    }

    const std::wstring frontendDir = xgfs::Join(boot.paths.runtime, L"frontend");
    const std::wstring webviewData = xgfs::Join(boot.paths.root, L"webview2");
    std::string dirErr;
    xgfs::EnsureDir(webviewData, &dirErr);

    ints::app::WebViewHost host;
    g_host = &host;
    g_uiHwnd = hwnd;

    /* 引擎事件统一回到 UI 线程再发给 WebView */
    dispatcher.SetEventSink([](const std::string& key, const volt::EventPayload& payload) {
        std::string json = "{\"type\":\"task.update\",\"id\":\"" + JsonEscape(key) +
                           "\",\"state\":" + std::to_string(static_cast<int>(payload.state)) +
                           ",\"done\":" + std::to_string(payload.done) +
                           ",\"total\":" + std::to_string(payload.total) +
                           ",\"speed\":" + std::to_string(payload.speed) +
                           ",\"connections\":" + std::to_string(payload.connections) +
                           ",\"peers\":" + std::to_string(payload.peers);
        if (!payload.message.empty()) json += ",\"message\":\"" + JsonEscape(payload.message) + "\"";
        json += "}";
        if (std::getenv("INTSDL_TRACE_EVENTS")) PhaseLog(("task-update " + json).c_str());
        QueueToUi(json);
    });

    auto submitTask = [&](const std::string& id, const std::string& source, const std::string& name,
                          const std::string& engineName, const std::string& dir, int splits) -> bool {
        if (source.empty()) {
            host.PostJson("{\"type\":\"task.error\",\"id\":\"" + JsonEscape(id) +
                          "\",\"message\":\"链接为空\"}");
            return false;
        }

        volt::EngineId preferred = volt::EngineId::Zoe;
        bool autoPick = true;
        if (!ParseEngine(engineName, preferred, autoPick)) {
            host.PostJson("{\"type\":\"task.error\",\"id\":\"" + JsonEscape(id) +
                          "\",\"message\":\"未知引擎：" + JsonEscape(engineName) + "\"}");
            return false;
        }

        volt::Request request;
        request.id = id.empty() ? ("job-" + std::to_string(::GetTickCount64())) : id;
        request.source = source;
        request.filename = volt::util::Widen(name);
        request.targetDir = ResolveTargetDir(boot, dir);
        /* 手动指定引擎时把分段/连接数压到它的上限，避免 32 段配 hydra 这种必然失败 */
        volt::Capability cap;
        if (!autoPick && dispatcher.CapabilityOf(preferred, cap) && cap.maxSplits > 0 &&
            splits > cap.maxSplits) {
            PhaseLog(("splits-clamped " + std::to_string(splits) + "->" +
                      std::to_string(cap.maxSplits))
                         .c_str());
            splits = cap.maxSplits;
        }
        request.splits = splits;
        request.connections = splits;
        request.preferred = preferred;
        request.autoPick = autoPick;

        const volt::DispatchResult result = dispatcher.Submit(request);
        if (!result.ok) {
            PhaseLog(("task-add-fail " + result.message).c_str());
            host.PostJson("{\"type\":\"task.error\",\"id\":\"" + JsonEscape(request.id) +
                          "\",\"message\":\"" + JsonEscape(result.message) + "\"}");
            return false;
        }

        PhaseLog(("task-add " + EngineLabel(result.engine)).c_str());
        host.PostJson("{\"type\":\"task.queued\",\"id\":\"" + JsonEscape(request.id) +
                      "\",\"engine\":\"" + EngineLabel(result.engine) + "\"}");
        return true;
    };

    host.SetMessageHandler([&host, hwnd, &dispatcher, &boot, &submitTask](const std::string& json) {
        const std::string type = JsonString(json, "type");

        if (type == "ui.ready") {
            PhaseLog("ui-ready");
            PhaseLog(g_backdropSupported ? "mica-supported" : "mica-unsupported");

            std::string engines;
            for (const auto id : dispatcher.Available()) {
                if (!engines.empty()) engines += ",";
                engines += "\"" + EngineLabel(id) + "\"";
            }
            const std::string downloads = JsonEscape(volt::util::Narrow(boot.downloadsDir));
            const std::string reply =
                std::string("{\"type\":\"host.hello\"") +
                (g_backdropSupported ? ",\"mica\":true" : ",\"mica\":false") +
                ",\"runtime\":\"webview2\""
                ",\"downloads\":\"" + downloads + "\""
                ",\"engines\":[" + engines + "]}";
            host.PostJson(reply);

            /* 无头自测入口：INTSDL_SMOKE_URL 指向一个 URL 时自动提交一次，走与前端完全相同的路径 */
            static bool smokeStarted = false;
            wchar_t smoke[2048]{};
            const DWORD smokeLen = ::GetEnvironmentVariableW(L"INTSDL_SMOKE_URL", smoke, 2047);
            if (smokeLen > 0 && !smokeStarted) {
                smokeStarted = true;
                wchar_t engine[64]{};
                const DWORD engineLen =
                    ::GetEnvironmentVariableW(L"INTSDL_SMOKE_ENGINE", engine, 63);
                wchar_t splits[32]{};
                const DWORD splitsLen =
                    ::GetEnvironmentVariableW(L"INTSDL_SMOKE_SPLITS", splits, 31);
                std::string engineName = engineLen > 0 ? volt::util::Narrow(engine) : "aria2";
                int splitCount = splitsLen > 0 ? std::stoi(std::wstring(splits)) : 8;
                submitTask("smoke-1", volt::util::Narrow(smoke), "smoke-sample.bin", engineName,
                           "", splitCount);
            }
            return;
        }

        if (type == "ui.shell") {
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

        if (type == "task.add") {
            submitTask(JsonString(json, "id"), JsonString(json, "url"), JsonString(json, "name"),
                       JsonString(json, "engine", "auto"), JsonString(json, "dir"),
                       static_cast<int>(JsonNumber(json, "splits", 0)));
            return;
        }

        if (type == "task.pause" || type == "task.resume" || type == "task.cancel") {
            const std::string id = JsonString(json, "id");
            bool ok = false;
            if (type == "task.pause") ok = dispatcher.Pause(id);
            else if (type == "task.resume") ok = dispatcher.Resume(id);
            else ok = dispatcher.Cancel(id);

            const std::string action = type.substr(5);
            host.PostJson("{\"type\":\"task.op\",\"id\":\"" + JsonEscape(id) + "\",\"action\":\"" +
                          action + "\",\"ok\":" + (ok ? "true" : "false") + "}");
            return;
        }

        if (type == "shell.openDir" || type == "task.reveal") {
            std::wstring dir = ResolveTargetDir(boot, JsonString(json, "dir"));
            ::ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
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
