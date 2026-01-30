#pragma execution_character_set("utf-8")

#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <setupapi.h>
#include <devguid.h>
#include <cfgmgr32.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#include "resource.h"
#include "FileEncryption.h"
#include <intrin.h>

#pragma comment(lib, "setupapi.lib")

namespace {

//-----------------------------------------------------------------------------
// Version
//-----------------------------------------------------------------------------

static const wchar_t* APP_VERSION = L"1.1.0";
static const wchar_t* APP_TITLE = L"HDC - 主机 v1.1.0";

//-----------------------------------------------------------------------------
// Control IDs
//-----------------------------------------------------------------------------

#define IDC_NOTE           101
#define IDC_GENERATE       102
#define IDC_OUTPUT         103
#define IDC_PCI_DROPDOWN   104
#define IDC_BACKUP_CHECK   105
#define IDC_PCI_LABEL      106

//-----------------------------------------------------------------------------
// CPU and System Information Detection
//-----------------------------------------------------------------------------

enum class CpuVendor { Unknown, Intel, AMD };

struct PhysMemRange {
    uint64_t start;
    uint64_t end;  // exclusive
};

struct SystemInfo {
    CpuVendor cpuVendor = CpuVendor::Unknown;
    std::wstring cpuVendorString;
    std::wstring cpuBrandString;
    uint64_t totalPhysicalMemoryGB = 0;
    uint64_t totalPhysicalMemoryBytes = 0;
    std::vector<PhysMemRange> memoryRanges;
};

//-----------------------------------------------------------------------------
// Physical Memory Map from Registry
//
// Reads HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated
// This contains a CM_RESOURCE_LIST listing all physical RAM ranges.
// Gaps between ranges are MMIO/reserved regions that should NOT be read via DMA.
//-----------------------------------------------------------------------------

std::vector<PhysMemRange> GetPhysicalMemoryMap() {
    std::vector<PhysMemRange> ranges;

    HKEY hKey = nullptr;
    LSTATUS status = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory",
        0, KEY_READ, &hKey);

    if (status != ERROR_SUCCESS) {
        return ranges;
    }

    // Query the size of the .Translated value
    DWORD dataSize = 0;
    DWORD valueType = 0;
    status = RegQueryValueExW(hKey, L".Translated", nullptr, &valueType, nullptr, &dataSize);
    if (status != ERROR_SUCCESS || dataSize == 0) {
        RegCloseKey(hKey);
        return ranges;
    }

    // Read the binary data
    std::vector<uint8_t> data(dataSize);
    status = RegQueryValueExW(hKey, L".Translated", nullptr, &valueType, data.data(), &dataSize);
    RegCloseKey(hKey);

    if (status != ERROR_SUCCESS) {
        return ranges;
    }

    // Parse CM_RESOURCE_LIST structure
    // Layout:
    //   ULONG Count                              (4 bytes)
    //   CM_FULL_RESOURCE_DESCRIPTOR[Count]:
    //     ULONG InterfaceType                     (4 bytes)
    //     ULONG BusNumber                         (4 bytes)
    //     CM_PARTIAL_RESOURCE_LIST:
    //       USHORT Version                        (2 bytes)
    //       USHORT Revision                       (2 bytes)
    //       ULONG  Count                          (4 bytes)
    //       CM_PARTIAL_RESOURCE_DESCRIPTOR[Count]:
    //         UCHAR  Type                         (1 byte)
    //         UCHAR  ShareDisposition             (1 byte)
    //         USHORT Flags                        (2 bytes)
    //         union (Memory: int64 Start + uint32 Length)

    // Large memory flags (for CmResourceTypeMemoryLarge = 7)
    constexpr uint16_t MEMORY_LARGE_40 = 0x0200;
    constexpr uint16_t MEMORY_LARGE_48 = 0x0400;
    constexpr uint16_t MEMORY_LARGE_64 = 0x0600;

    // Each CM_PARTIAL_RESOURCE_DESCRIPTOR size depends on architecture
    // On x64: the union largest member is Interrupt {ULONG, ULONG, KAFFINITY(8)} = 16 bytes
    // Header is 4 bytes, total = 20 bytes on x64, 16 bytes on x86
#ifdef _WIN64
    constexpr size_t DESCRIPTOR_SIZE = 20;
#else
    constexpr size_t DESCRIPTOR_SIZE = 16;
#endif

    const uint8_t* p = data.data();
    const uint8_t* end = p + dataSize;

    if (p + 4 > end) return ranges;
    uint32_t fullCount = *(const uint32_t*)p;
    p += 4;

    for (uint32_t i = 0; i < fullCount && p < end; i++) {
        // CM_FULL_RESOURCE_DESCRIPTOR header: InterfaceType(4) + BusNumber(4)
        if (p + 8 > end) break;
        p += 4;  // InterfaceType
        p += 4;  // BusNumber

        // CM_PARTIAL_RESOURCE_LIST header: Version(2) + Revision(2) + Count(4)
        if (p + 8 > end) break;
        p += 2;  // Version
        p += 2;  // Revision
        uint32_t partialCount = *(const uint32_t*)p;
        p += 4;

        for (uint32_t j = 0; j < partialCount && p < end; j++) {
            if (p + DESCRIPTOR_SIZE > end) break;

            uint8_t resType = p[0];
            uint16_t flags = *(const uint16_t*)(p + 2);

            // Memory union starts at offset 4: int64 Start(8) + uint32 Length(4)
            int64_t start = *(const int64_t*)(p + 4);
            uint32_t length = *(const uint32_t*)(p + 12);

            if (resType == 3) {
                // CmResourceTypeMemory - Length is direct (max ~4GB per range)
                PhysMemRange range;
                range.start = (uint64_t)start;
                range.end = (uint64_t)start + (uint64_t)length;
                ranges.push_back(range);
            } else if (resType == 7) {
                // CmResourceTypeMemoryLarge - Length is shifted based on flags
                uint64_t actualLength = 0;
                uint16_t largeBits = flags & 0x0600;
                if (largeBits == MEMORY_LARGE_64) {
                    actualLength = (uint64_t)length << 32;
                } else if (largeBits == MEMORY_LARGE_48) {
                    actualLength = (uint64_t)length << 16;
                } else if (largeBits == MEMORY_LARGE_40) {
                    actualLength = (uint64_t)length << 8;
                } else {
                    actualLength = (uint64_t)length;
                }
                PhysMemRange range;
                range.start = (uint64_t)start;
                range.end = (uint64_t)start + actualLength;
                ranges.push_back(range);
            }

            p += DESCRIPTOR_SIZE;
        }
    }

    // Sort ranges by start address
    std::sort(ranges.begin(), ranges.end(),
        [](const PhysMemRange& a, const PhysMemRange& b) {
            return a.start < b.start;
        });

    return ranges;
}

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

    // Get physical memory map (RAM ranges vs MMIO/reserved)
    info.memoryRanges = GetPhysicalMemoryMap();

    return info;
}

// Global system info (cached)
static SystemInfo g_systemInfo;

//-----------------------------------------------------------------------------
// PCI Device Enumeration
//-----------------------------------------------------------------------------

struct PciDeviceInfo {
    std::wstring description;
    std::wstring locationInfo;
    uint8_t bus = 255;
    uint8_t device = 255;
    uint8_t function = 255;
    bool valid = false;
};

// Parse location info string - handles multiple locale formats
// English: "PCI bus 3, device 0, function 0"
// Chinese: "PCI 总线 3, 设备 0, 功能 0"
// Generic: extract 3 numbers from the string
bool ParsePciLocation(const std::wstring& locationInfo, uint8_t& bus, uint8_t& device, uint8_t& function) {
    int b = 0, d = 0, f = 0;

    // Try English format first
    if (swscanf_s(locationInfo.c_str(), L"PCI bus %d, device %d, function %d", &b, &d, &f) == 3) {
        goto validate;
    }

    // Try Chinese format
    if (swscanf_s(locationInfo.c_str(), L"PCI 总线 %d, 设备 %d, 功能 %d", &b, &d, &f) == 3) {
        goto validate;
    }

    // Generic fallback: extract first 3 numbers from string
    {
        std::vector<int> numbers;
        const wchar_t* p = locationInfo.c_str();
        while (*p && numbers.size() < 3) {
            if (iswdigit(*p)) {
                int val = 0;
                while (iswdigit(*p)) {
                    val = val * 10 + (*p - L'0');
                    p++;
                }
                numbers.push_back(val);
            } else {
                p++;
            }
        }
        if (numbers.size() == 3) {
            b = numbers[0];
            d = numbers[1];
            f = numbers[2];
            goto validate;
        }
    }

    return false;

validate:
    if (b >= 0 && b <= 255 && d >= 0 && d <= 31 && f >= 0 && f <= 7) {
        bus = static_cast<uint8_t>(b);
        device = static_cast<uint8_t>(d);
        function = static_cast<uint8_t>(f);
        return true;
    }
    return false;
}

std::vector<PciDeviceInfo> EnumeratePciDevices() {
    std::vector<PciDeviceInfo> devices;

    // Get all PCI devices
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(
        nullptr,           // All classes
        L"PCI",           // Enumerator - only PCI devices
        nullptr,
        DIGCF_PRESENT | DIGCF_ALLCLASSES);

    if (hDevInfo == INVALID_HANDLE_VALUE) {
        return devices;
    }

    SP_DEVINFO_DATA devInfoData;
    devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, &devInfoData); i++) {
        PciDeviceInfo pci;

        // Get device description
        wchar_t buffer[512] = {};
        if (SetupDiGetDeviceRegistryPropertyW(
                hDevInfo, &devInfoData, SPDRP_DEVICEDESC,
                nullptr, (PBYTE)buffer, sizeof(buffer) - 2, nullptr)) {
            pci.description = buffer;
        }

        // Get location info (contains bus, device, function)
        if (SetupDiGetDeviceRegistryPropertyW(
                hDevInfo, &devInfoData, SPDRP_LOCATION_INFORMATION,
                nullptr, (PBYTE)buffer, sizeof(buffer) - 2, nullptr)) {
            pci.locationInfo = buffer;
            pci.valid = ParsePciLocation(pci.locationInfo, pci.bus, pci.device, pci.function);
        }

        // Only add devices with valid PCI location info
        if (pci.valid && !pci.description.empty()) {
            devices.push_back(pci);
        }
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);

    return devices;
}

// Global PCI device list (cached)
static std::vector<PciDeviceInfo> g_pciDevices;
static int g_selectedBackupIndex = -1;  // -1 = none selected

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
// JSON Generation - System info with optional backup PCI
//-----------------------------------------------------------------------------

std::wstring BuildJson(const SystemInfo& sysInfo, const PciDeviceInfo* backupPci = nullptr) {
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

    // Primary PCI device information - set to invalid (0xFF = 255)
    // These will be filled in by the DMA PC software after auto-detection
    ss << L"  \"bus\": 255,\n";
    ss << L"  \"device\": 255,\n";
    ss << L"  \"function\": 255,\n";

    // Backup PCI device information
    if (backupPci && backupPci->valid) {
        ss << L"  \"backupBus\": " << (int)backupPci->bus << L",\n";
        ss << L"  \"backupDevice\": " << (int)backupPci->device << L",\n";
        ss << L"  \"backupFunction\": " << (int)backupPci->function << L",\n";
    } else {
        ss << L"  \"backupBus\": 255,\n";
        ss << L"  \"backupDevice\": 255,\n";
        ss << L"  \"backupFunction\": 255,\n";
    }

    // Physical memory map - RAM ranges only (gaps are MMIO/reserved)
    // Format: "start1-end1,start2-end2,..." (decimal, end is exclusive)
    std::wostringstream memMapSS;
    for (size_t i = 0; i < sysInfo.memoryRanges.size(); i++) {
        if (i > 0) memMapSS << L",";
        memMapSS << sysInfo.memoryRanges[i].start << L"-" << sysInfo.memoryRanges[i].end;
    }
    ss << L"  \"memoryMap\": " << JsonStringOrNull(memMapSS.str()) << L"\n";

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
    HWND pciDropdown = nullptr;
    HWND backupCheck = nullptr;
    HWND pciLabel = nullptr;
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

            // Backup PCI checkbox
            state->backupCheck = CreateWindowExW(
                0,
                L"BUTTON",
                L"设置备用PCI地址",
                WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                230, 56, 150, 24,
                hwnd,
                (HMENU)IDC_BACKUP_CHECK,
                create->hInstance,
                nullptr);
            SendMessageW(state->backupCheck, WM_SETFONT, (WPARAM)font, TRUE);

            // PCI label
            state->pciLabel = CreateWindowExW(
                0,
                L"STATIC",
                L"选择备用设备:",
                WS_CHILD | SS_LEFT,  // Initially hidden
                390, 58, 90, 20,
                hwnd,
                (HMENU)IDC_PCI_LABEL,
                create->hInstance,
                nullptr);
            SendMessageW(state->pciLabel, WM_SETFONT, (WPARAM)font, TRUE);

            // PCI device dropdown (combobox)
            state->pciDropdown = CreateWindowExW(
                0,
                WC_COMBOBOXW,
                L"",
                WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,  // Initially hidden
                16, 98, 548, 300,
                hwnd,
                (HMENU)IDC_PCI_DROPDOWN,
                create->hInstance,
                nullptr);
            SendMessageW(state->pciDropdown, WM_SETFONT, (WPARAM)font, TRUE);

            // Enumerate and populate PCI devices
            g_pciDevices = EnumeratePciDevices();
            for (size_t idx = 0; idx < g_pciDevices.size(); idx++) {
                const auto& pci = g_pciDevices[idx];
                wchar_t item[600] = {};
                swprintf_s(item, L"[%d:%d:%d] %s",
                    (int)pci.bus, (int)pci.device, (int)pci.function,
                    pci.description.c_str());
                SendMessageW(state->pciDropdown, CB_ADDSTRING, 0, (LPARAM)item);
            }
            if (!g_pciDevices.empty()) {
                SendMessageW(state->pciDropdown, CB_SETCURSEL, 0, 0);
            }

            // Output text box
            state->output = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_EDITW,
                L"",
                WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                16, 140, 548, 188,
                hwnd,
                (HMENU)IDC_OUTPUT,
                create->hInstance,
                nullptr);
            SendMessageW(state->output, WM_SETFONT, (WPARAM)font, TRUE);

            // Show system info
            std::wostringstream ss;
            ss << L"[系统信息]\r\n";
            ss << L"CPU: " << g_systemInfo.cpuVendorString << L" - " << g_systemInfo.cpuBrandString << L"\r\n";
            ss << L"内存: " << g_systemInfo.totalPhysicalMemoryGB << L" GB\r\n";
            ss << L"PCI设备: " << g_pciDevices.size() << L" 个\r\n";
            ss << L"内存区域: " << g_systemInfo.memoryRanges.size() << L" 个RAM范围\r\n\r\n";

            if (g_systemInfo.cpuVendor == CpuVendor::AMD) {
                ss << L"✓ 检测到 AMD CPU，支持 AMD-Vi (IOMMU)\r\n\r\n";
            } else if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
                ss << L"✓ 检测到 Intel CPU，支持 VT-d\r\n\r\n";
            } else {
                ss << L"⚠ 无法识别CPU类型\r\n\r\n";
            }

            if (g_pciDevices.empty()) {
                ss << L"⚠ 未找到PCI设备，备用PCI功能不可用\r\n\r\n";
            }

            ss << L"请点击'生成'按钮创建配置文件。\r\n";

            SetWindowTextW(state->output, ss.str().c_str());

            return 0;
        }
        case WM_COMMAND: {
            if (LOWORD(wParam) == IDC_BACKUP_CHECK && HIWORD(wParam) == BN_CLICKED) {
                if (!state) return 0;

                BOOL checked = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);

                // Show or hide the dropdown and label
                ShowWindow(state->pciLabel, checked ? SW_SHOW : SW_HIDE);
                ShowWindow(state->pciDropdown, checked ? SW_SHOW : SW_HIDE);

                // Adjust output textbox position
                RECT rc{};
                GetClientRect(hwnd, &rc);
                int margin = 16;
                int outputTop = checked ? 140 : 108;
                int outputHeight = (rc.bottom - rc.top) - outputTop - margin;
                if (outputHeight < 100) outputHeight = 100;
                MoveWindow(state->output, margin, outputTop, (rc.right - rc.left) - margin * 2, outputHeight, TRUE);

                return 0;
            }

            if (LOWORD(wParam) == IDC_GENERATE && HIWORD(wParam) == BN_CLICKED) {
                if (!state) return 0;

                // Check if backup PCI is enabled
                BOOL useBackup = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
                PciDeviceInfo* backupPci = nullptr;

                if (useBackup && !g_pciDevices.empty()) {
                    LRESULT sel = SendMessageW(state->pciDropdown, CB_GETCURSEL, 0, 0);
                    if (sel != CB_ERR && sel >= 0 && sel < (LRESULT)g_pciDevices.size()) {
                        g_selectedBackupIndex = (int)sel;
                        backupPci = &g_pciDevices[g_selectedBackupIndex];
                    }
                }

                auto json = BuildJson(g_systemInfo, backupPci);
                auto saved = SaveJsonNearExe(json);

                if (saved.has_value()) {
                    std::wstring message = L"已保存配置文件:\r\n";
                    message += *saved;
                    message += L"\r\n\r\n";
                    message += L"[文件内容]\r\n";
                    message += L"CPU: " + g_systemInfo.cpuVendorString + L"\r\n";
                    message += L"内存: " + std::to_wstring(g_systemInfo.totalPhysicalMemoryGB) + L" GB\r\n";
                    message += L"PCI总线: 待检测 (将由副机自动检测)\r\n";

                    if (backupPci && backupPci->valid) {
                        wchar_t backupStr[128] = {};
                        swprintf_s(backupStr, L"备用PCI: [%d:%d:%d] %s\r\n",
                            (int)backupPci->bus, (int)backupPci->device, (int)backupPci->function,
                            backupPci->description.c_str());
                        message += backupStr;
                    }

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
            MoveWindow(state->backupCheck, 230, 56, 150, 24, TRUE);
            MoveWindow(state->pciLabel, 390, 58, 90, 20, TRUE);
            MoveWindow(state->pciDropdown, margin, 98, width - margin * 2, 300, TRUE);

            // Adjust output position based on checkbox state
            BOOL checked = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
            int outputTop = checked ? 140 : 108;
            int outputHeight = height - outputTop - margin;
            if (outputHeight < 100) outputHeight = 100;
            MoveWindow(state->output, margin, outputTop, width - margin * 2, outputHeight, TRUE);

            return 0;
        }
        case WM_CLOSE:
            // Hide window instead of closing when user clicks X
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

//-----------------------------------------------------------------------------
// Administrator Privilege Check
//-----------------------------------------------------------------------------

static bool IsRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }

    return isAdmin != FALSE;
}

//-----------------------------------------------------------------------------
// Auto-Start Installation (AppData + Scheduled Task)
//-----------------------------------------------------------------------------

static bool IsAlreadyInstalled() {
    // Check if scheduled task exists
    wchar_t checkCmd[512];
    swprintf(checkCmd, 512, L"schtasks /Query /TN \"HDC_MainPC\" >nul 2>&1");

    int result = _wsystem(checkCmd);
    return (result == 0);  // Task exists if return code is 0
}

static bool InstallToAppData() {
    // Get AppData path
    wchar_t appDataPath[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appDataPath) != S_OK) {
        return false;
    }

    // Create HDC directory in AppData
    wcscat_s(appDataPath, L"\\HDC");
    CreateDirectoryW(appDataPath, nullptr);  // Ignore error if already exists

    // Get current executable path
    wchar_t currentPath[MAX_PATH];
    GetModuleFileNameW(nullptr, currentPath, MAX_PATH);

    // Build destination path
    wchar_t destPath[MAX_PATH];
    swprintf(destPath, MAX_PATH, L"%s\\MainPC.exe", appDataPath);

    // Copy executable to AppData
    if (!CopyFileW(currentPath, destPath, FALSE)) {
        // If copy fails, might already exist - that's ok
        DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
            return false;
        }
    }

    return true;
}

static bool CreateScheduledTask() {
    // Get AppData path for the installed executable
    wchar_t appDataPath[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appDataPath) != S_OK) {
        return false;
    }

    wchar_t exePath[MAX_PATH];
    swprintf(exePath, MAX_PATH, L"%s\\HDC\\MainPC.exe", appDataPath);

    // Create scheduled task using schtasks.exe
    // Task runs every 1 hour with --hide flag
    wchar_t cmd[1024];
    swprintf(cmd, 1024,
        L"schtasks /Create /F /SC HOURLY /TN \"HDC_MainPC\" /TR \"\\\"%s\\\" --hide\" "
        L"/RL HIGHEST /IT",
        exePath);

    int result = _wsystem(cmd);
    return (result == 0);
}

static void PerformAutoInstall() {
    // Only install if not already installed
    if (IsAlreadyInstalled()) {
        return;  // Already installed, skip
    }

    // Install to AppData
    if (!InstallToAppData()) {
        MessageBoxW(nullptr,
            L"此程序需要管理员权限运行。\n\n"
            L"请右键点击程序，选择【以管理员身份运行】。",
            L"HDC - 需要管理员权限",
            MB_OK | MB_ICONERROR);
        return;
    }

    // Create scheduled task
    if (!CreateScheduledTask()) {
        MessageBoxW(nullptr,
            L"此程序需要管理员权限运行。\n\n"
            L"请右键点击程序，选择【以管理员身份运行】。",
            L"HDC - 需要管理员权限",
            MB_OK | MB_ICONERROR);
        return;
    }
}

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR pCmdLine, int nCmdShow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    // Parse command line arguments
    bool hideOnStart = false;
    if (pCmdLine && wcsstr(pCmdLine, L"--hide")) {
        hideOnStart = true;
    }

    // Check administrator privileges when running without --hide
    if (!hideOnStart && !IsRunningAsAdmin()) {
        MessageBoxW(nullptr,
            L"此程序需要管理员权限运行。\n\n"
            L"请右键点击程序，选择【以管理员身份运行】。",
            L"HDC - 需要管理员权限",
            MB_OK | MB_ICONERROR);
        return 1;
    }

    // Perform auto-install on first run (AppData + Scheduled Task)
    PerformAutoInstall();

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    const wchar_t* className = L"MainPcInfoUI.MainWindow";

    // Kill any existing instance of the software
    HWND existingWindow = FindWindowW(className, nullptr);
    if (existingWindow) {
        // Get process ID of the existing window
        DWORD processId = 0;
        GetWindowThreadProcessId(existingWindow, &processId);

        if (processId != 0) {
            // Open process and terminate it
            HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, processId);
            if (hProcess) {
                TerminateProcess(hProcess, 0);
                CloseHandle(hProcess);

                // Wait a bit for the process to terminate
                Sleep(500);
            }
        }
    }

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
        CW_USEDEFAULT, CW_USEDEFAULT, 620, 450,
        nullptr,
        nullptr,
        hInstance,
        &state);

    if (!hwnd) return 1;

    // Show or hide window based on command line argument
    if (hideOnStart) {
        ShowWindow(hwnd, SW_HIDE);
    } else {
        ShowWindow(hwnd, nCmdShow);
    }
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
