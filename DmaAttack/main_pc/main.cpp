#pragma execution_character_set("utf-8")

#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

#include "resource.h"
#include "FileEncryption.h"
#include <intrin.h>

namespace {

//-----------------------------------------------------------------------------
// Version
//-----------------------------------------------------------------------------

static const wchar_t* APP_VERSION = L"1.0.0.1";
static const wchar_t* APP_TITLE = L"HDC - 主机 v1.0.0.1";

//-----------------------------------------------------------------------------
// Control IDs
//-----------------------------------------------------------------------------

#define IDC_NOTE       101
#define IDC_GENERATE   102
#define IDC_OUTPUT     103

//-----------------------------------------------------------------------------
// CPU and System Information Detection
//-----------------------------------------------------------------------------

enum class CpuVendor { Unknown, Intel, AMD };

struct SystemInfo {
    CpuVendor cpuVendor = CpuVendor::Unknown;
    std::wstring cpuVendorString;
    std::wstring cpuBrandString;
    uint64_t totalPhysicalMemoryGB = 0;
    uint64_t totalPhysicalMemoryBytes = 0;
};

SystemInfo GetSystemInfo() {
    SystemInfo info;

    // Get CPU vendor using CPUID
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 0);

    char vendor[13] = {0};
    memcpy(vendor, &cpuInfo[1], 4);      // EBX
    memcpy(vendor + 4, &cpuInfo[3], 4);  // EDX
    memcpy(vendor + 8, &cpuInfo[2], 4);  // ECX

    if (strcmp(vendor, "AuthenticAMD") == 0 || strcmp(vendor, "AMDisbetter!") == 0) {
        info.cpuVendor = CpuVendor::AMD;
        info.cpuVendorString = L"AMD";
    } else if (strcmp(vendor, "GenuineIntel") == 0) {
        info.cpuVendor = CpuVendor::Intel;
        info.cpuVendorString = L"Intel";
    } else {
        info.cpuVendor = CpuVendor::Unknown;
        info.cpuVendorString = L"Unknown";
    }

    // Get CPU brand string (CPUID 0x80000002-0x80000004)
    char brand[49] = {0};
    __cpuid(cpuInfo, 0x80000000);
    if ((unsigned int)cpuInfo[0] >= 0x80000004) {
        __cpuid(cpuInfo, 0x80000002);
        memcpy(brand, cpuInfo, 16);
        __cpuid(cpuInfo, 0x80000003);
        memcpy(brand + 16, cpuInfo, 16);
        __cpuid(cpuInfo, 0x80000004);
        memcpy(brand + 32, cpuInfo, 16);

        // Trim leading spaces
        char* p = brand;
        while (*p == ' ') p++;

        int wlen = MultiByteToWideChar(CP_UTF8, 0, p, -1, nullptr, 0);
        if (wlen > 0) {
            std::wstring wbrand(wlen, 0);
            MultiByteToWideChar(CP_UTF8, 0, p, -1, &wbrand[0], wlen);
            wbrand.resize(wcslen(wbrand.c_str()));
            info.cpuBrandString = wbrand;
        }
    }

    // Get physical memory size
    MEMORYSTATUSEX memStatus = {0};
    memStatus.dwLength = sizeof(memStatus);
    if (GlobalMemoryStatusEx(&memStatus)) {
        info.totalPhysicalMemoryBytes = memStatus.ullTotalPhys;
        info.totalPhysicalMemoryGB = (memStatus.ullTotalPhys + (1ULL << 29)) / (1ULL << 30);  // Round to nearest GB
    }

    return info;
}

// Global system info (cached)
static SystemInfo g_systemInfo;

//-----------------------------------------------------------------------------
// Utility Functions
//-----------------------------------------------------------------------------

void TryEnableImmersiveDarkMode(HWND hwnd) {
    constexpr DWORD DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    BOOL on = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &on, sizeof(on));
}

std::wstring GetLastErrorMessage(DWORD error) {
    wchar_t* buffer = nullptr;
    DWORD size = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        error,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&buffer),
        0,
        nullptr);

    std::wstring message;
    if (size && buffer) {
        message.assign(buffer, buffer + size);
        while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n')) {
            message.pop_back();
        }
    }
    if (buffer) {
        LocalFree(buffer);
    }
    if (message.empty()) {
        message = L"(无错误信息)";
    }
    return message;
}

std::wstring JsonEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 16);
    for (wchar_t ch : s) {
        switch (ch) {
            case L'"': out += L"\\\""; break;
            case L'\\': out += L"\\\\"; break;
            case L'\b': out += L"\\b"; break;
            case L'\f': out += L"\\f"; break;
            case L'\n': out += L"\\n"; break;
            case L'\r': out += L"\\r"; break;
            case L'\t': out += L"\\t"; break;
            default:
                if (ch >= 0 && ch < 0x20) {
                    wchar_t buf[7] = {};
                    swprintf_s(buf, L"\\u%04X", (unsigned int)ch);
                    out += buf;
                } else {
                    out += ch;
                }
                break;
        }
    }
    return out;
}

std::wstring JsonStringOrNull(const std::wstring& s) {
    if (s.empty()) return L"null";
    return L"\"" + JsonEscape(s) + L"\"";
}

std::wstring GetExeDirectory() {
    std::wstring path(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, path.data(), (DWORD)path.size());
    if (len == 0) return L".";
    path.resize(len);
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return L".";
    return path.substr(0, pos);
}

std::optional<std::wstring> WriteUtf8File(const std::wstring& fullPath, const std::wstring& content) {
    int bytesNeeded = WideCharToMultiByte(CP_UTF8, 0, content.c_str(), (int)content.size(), nullptr, 0, nullptr, nullptr);
    if (bytesNeeded <= 0) {
        return std::nullopt;
    }

    std::string utf8(bytesNeeded, '\0');
    WideCharToMultiByte(CP_UTF8, 0, content.c_str(), (int)content.size(), utf8.data(), (int)utf8.size(), nullptr, nullptr);

    HANDLE h = CreateFileW(fullPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(h, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
    CloseHandle(h);

    if (!ok || written != utf8.size()) {
        return std::nullopt;
    }
    return fullPath;
}

//-----------------------------------------------------------------------------
// JSON Generation - System info only, PCI set to invalid (0xFF)
//-----------------------------------------------------------------------------

std::wstring BuildJson(const SystemInfo& sysInfo) {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    wchar_t iso[32] = {};
    swprintf_s(
        iso,
        L"%04u-%02u-%02uT%02u:%02u:%02uZ",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond);

    // Convert CPU vendor enum to string for JSON
    std::wstring cpuTypeStr;
    switch (sysInfo.cpuVendor) {
        case CpuVendor::AMD:   cpuTypeStr = L"AMD"; break;
        case CpuVendor::Intel: cpuTypeStr = L"Intel"; break;
        default:               cpuTypeStr = L"Unknown"; break;
    }

    std::wostringstream ss;
    ss << L"{\n";
    ss << L"  \"generatedUtc\": " << JsonStringOrNull(iso) << L",\n";

    // System information
    ss << L"  \"cpuType\": " << JsonStringOrNull(cpuTypeStr) << L",\n";
    ss << L"  \"cpuBrand\": " << JsonStringOrNull(sysInfo.cpuBrandString) << L",\n";
    ss << L"  \"ramSizeGB\": " << sysInfo.totalPhysicalMemoryGB << L",\n";
    ss << L"  \"ramSizeBytes\": " << sysInfo.totalPhysicalMemoryBytes << L",\n";

    // PCI device information - set to invalid (0xFF = 255)
    // These will be filled in by the DMA PC software after auto-detection
    ss << L"  \"bus\": 255,\n";
    ss << L"  \"device\": 255,\n";
    ss << L"  \"function\": 255\n";
    ss << L"}\n";
    return ss.str();
}

std::optional<std::wstring> SaveJsonNearExe(const std::wstring& json) {
    std::wstring dir = GetExeDirectory();
    std::wstring tempPath = dir + L"\\device_temp.json";
    std::wstring encryptedPath = dir + L"\\device.info";

    // First write the plain JSON to a temp file
    auto written = WriteUtf8File(tempPath, json);
    if (!written.has_value()) {
        return std::nullopt;
    }

    // Encrypt the temp file to the final encrypted file
    FileEncryption enc;
    if (!enc.EncryptFile(tempPath, encryptedPath)) {
        DeleteFileW(tempPath.c_str());
        return std::nullopt;
    }

    // Delete the temporary plain file
    DeleteFileW(tempPath.c_str());

    return encryptedPath;
}

//-----------------------------------------------------------------------------
// UI State
//-----------------------------------------------------------------------------

struct UiState {
    HWND output = nullptr;
};

//-----------------------------------------------------------------------------
// Window Procedure
//-----------------------------------------------------------------------------

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    UiState* state = reinterpret_cast<UiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(lParam);
            state = reinterpret_cast<UiState*>(create->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

            TryEnableImmersiveDarkMode(hwnd);

            // Initialize system info (CPU type, RAM size)
            g_systemInfo = GetSystemInfo();

            HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

            // Note label
            HWND note = CreateWindowExW(
                0,
                L"STATIC",
                L"点击'生成'按钮收集系统信息并生成配置文件。",
                WS_CHILD | WS_VISIBLE,
                16, 16, 600, 24,
                hwnd,
                (HMENU)IDC_NOTE,
                create->hInstance,
                nullptr);
            SendMessageW(note, WM_SETFONT, (WPARAM)font, TRUE);

            // Generate button
            HWND btn = CreateWindowExW(
                0,
                L"BUTTON",
                L"生成",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                16, 52, 200, 40,
                hwnd,
                (HMENU)IDC_GENERATE,
                create->hInstance,
                nullptr);
            SendMessageW(btn, WM_SETFONT, (WPARAM)font, TRUE);

            // Output text box
            state->output = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_EDITW,
                L"",
                WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                16, 108, 548, 220,
                hwnd,
                (HMENU)IDC_OUTPUT,
                create->hInstance,
                nullptr);
            SendMessageW(state->output, WM_SETFONT, (WPARAM)font, TRUE);

            // Show system info
            std::wostringstream ss;
            ss << L"[系统信息]\r\n";
            ss << L"CPU: " << g_systemInfo.cpuVendorString << L" - " << g_systemInfo.cpuBrandString << L"\r\n";
            ss << L"内存: " << g_systemInfo.totalPhysicalMemoryGB << L" GB\r\n\r\n";

            if (g_systemInfo.cpuVendor == CpuVendor::AMD) {
                ss << L"✓ 检测到 AMD CPU，支持 AMD-Vi (IOMMU)\r\n\r\n";
                ss << L"请点击'生成'按钮创建配置文件。\r\n";
            } else if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
                ss << L"✓ 检测到 Intel CPU，支持 VT-d\r\n\r\n";
                ss << L"请点击'生成'按钮创建配置文件。\r\n";
            } else {
                ss << L"⚠ 无法识别CPU类型\r\n\r\n";
                ss << L"请确认系统配置。\r\n";
            }

            SetWindowTextW(state->output, ss.str().c_str());

            return 0;
        }
        case WM_COMMAND: {
            if (LOWORD(wParam) == IDC_GENERATE && HIWORD(wParam) == BN_CLICKED) {
                if (!state) return 0;

                auto json = BuildJson(g_systemInfo);
                auto saved = SaveJsonNearExe(json);

                if (saved.has_value()) {
                    std::wstring message = L"已保存配置文件:\r\n";
                    message += *saved;
                    message += L"\r\n\r\n";
                    message += L"[文件内容]\r\n";
                    message += L"CPU: " + g_systemInfo.cpuVendorString + L"\r\n";
                    message += L"内存: " + std::to_wstring(g_systemInfo.totalPhysicalMemoryGB) + L" GB\r\n";
                    message += L"PCI总线: 待检测 (将由副机自动检测)\r\n";
                    SetWindowTextW(state->output, message.c_str());

                    // Show message box
                    MessageBoxW(
                        hwnd,
                        L"配置文件已生成！\n\n请将 device.info 文件复制到副机。",
                        APP_TITLE,
                        MB_OK | MB_ICONINFORMATION);

                    // Open Windows Explorer to the file location
                    std::wstring explorerCmd = L"/select,\"" + *saved + L"\"";
                    ShellExecuteW(hwnd, L"open", L"explorer.exe", explorerCmd.c_str(), nullptr, SW_SHOW);
                } else {
                    DWORD err = GetLastError();
                    std::wstring message = L"写入配置文件失败。\r\n";
                    message += L"错误: ";
                    message += std::to_wstring(err);
                    message += L" ";
                    message += GetLastErrorMessage(err);
                    message += L"\r\n";
                    SetWindowTextW(state->output, message.c_str());
                }

                return 0;
            }
            break;
        }
        case WM_SIZE: {
            if (!state) break;
            RECT rc{};
            GetClientRect(hwnd, &rc);
            int width = rc.right - rc.left;
            int height = rc.bottom - rc.top;

            int margin = 16;

            MoveWindow(GetDlgItem(hwnd, IDC_NOTE), margin, 16, width - margin * 2, 24, TRUE);
            MoveWindow(GetDlgItem(hwnd, IDC_GENERATE), margin, 52, 200, 40, TRUE);

            int outputTop = 108;
            int outputHeight = height - outputTop - margin;
            if (outputHeight < 100) outputHeight = 100;
            MoveWindow(state->output, margin, outputTop, width - margin * 2, outputHeight, TRUE);

            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    const wchar_t* className = L"MainPcInfoUI.MainWindow";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = className;
    RegisterClassExW(&wc);

    UiState state{};
    HWND hwnd = CreateWindowExW(
        0,
        className,
        APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 600, 400,
        nullptr,
        nullptr,
        hInstance,
        &state);

    if (!hwnd) return 1;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
