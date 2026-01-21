#pragma execution_character_set("utf-8")

#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <setupapi.h>
#include <shellapi.h>

#include <cfgmgr32.h>
#include <initguid.h>
#include <devpkey.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "resource.h"
#include "FileEncryption.h"
#include "AllowedDevices.h"
#include <intrin.h>

namespace {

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
// PCI Device Structure
//-----------------------------------------------------------------------------

struct PciDevice {
    std::wstring name;
    std::wstring instanceId;
    std::wstring hardwareId;
    std::wstring locationInfo;
    std::optional<uint32_t> bus;
    std::optional<uint32_t> device;
    std::optional<uint32_t> function;
    std::optional<uint32_t> busNumber;
    std::optional<uint32_t> address;
    std::optional<uint32_t> vendorId;
    std::optional<uint32_t> deviceId;
    std::optional<uint32_t> subsysVendorId;
    std::optional<uint32_t> subsysId;
    std::optional<uint32_t> revision;
    const AllowedDevice* allowedDevice = nullptr;  // Pointer to matched allowed device (null if not allowed)
};

std::optional<std::wstring> GetDeviceInstanceId(HDEVINFO hDevInfo, SP_DEVINFO_DATA& devInfoData) {
    DWORD required = 0;
    SetupDiGetDeviceInstanceIdW(hDevInfo, &devInfoData, nullptr, 0, &required);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        return std::nullopt;
    }
    std::wstring buffer(required, L'\0');
    if (!SetupDiGetDeviceInstanceIdW(hDevInfo, &devInfoData, buffer.data(), required, nullptr)) {
        return std::nullopt;
    }
    if (!buffer.empty() && buffer.back() == L'\0') buffer.pop_back();
    return buffer;
}

std::optional<std::wstring> GetRegPropertyString(HDEVINFO hDevInfo, SP_DEVINFO_DATA& devInfoData, DWORD property) {
    DWORD dataType = 0;
    DWORD required = 0;

    SetupDiGetDeviceRegistryPropertyW(hDevInfo, &devInfoData, property, &dataType, nullptr, 0, &required);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        return std::nullopt;
    }

    std::vector<BYTE> buffer(required);
    if (!SetupDiGetDeviceRegistryPropertyW(
            hDevInfo,
            &devInfoData,
            property,
            &dataType,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr)) {
        return std::nullopt;
    }

    if (dataType != REG_SZ && dataType != REG_EXPAND_SZ) {
        return std::nullopt;
    }

    auto ws = reinterpret_cast<wchar_t*>(buffer.data());
    return std::wstring(ws ? ws : L"");
}

std::optional<std::wstring> GetRegPropertyMultiSzFirst(HDEVINFO hDevInfo, SP_DEVINFO_DATA& devInfoData, DWORD property) {
    DWORD dataType = 0;
    DWORD required = 0;

    SetupDiGetDeviceRegistryPropertyW(hDevInfo, &devInfoData, property, &dataType, nullptr, 0, &required);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        return std::nullopt;
    }

    std::vector<BYTE> buffer(required);
    if (!SetupDiGetDeviceRegistryPropertyW(
            hDevInfo,
            &devInfoData,
            property,
            &dataType,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr)) {
        return std::nullopt;
    }

    if (dataType != REG_MULTI_SZ) {
        return std::nullopt;
    }

    const wchar_t* multi = reinterpret_cast<const wchar_t*>(buffer.data());
    if (!multi || *multi == L'\0') {
        return std::nullopt;
    }
    return std::wstring(multi);
}

std::optional<std::wstring> GetDevPropertyString(HDEVINFO hDevInfo, SP_DEVINFO_DATA& devInfoData, const DEVPROPKEY& key) {
    DEVPROPTYPE type = 0;
    DWORD required = 0;

    SetupDiGetDevicePropertyW(hDevInfo, &devInfoData, &key, &type, nullptr, 0, &required, 0);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        return std::nullopt;
    }

    std::vector<BYTE> buffer(required);
    if (!SetupDiGetDevicePropertyW(
            hDevInfo,
            &devInfoData,
            &key,
            &type,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr,
            0)) {
        return std::nullopt;
    }

    if (type != DEVPROP_TYPE_STRING) {
        return std::nullopt;
    }

    const wchar_t* ws = reinterpret_cast<const wchar_t*>(buffer.data());
    return std::wstring(ws ? ws : L"");
}

std::optional<uint32_t> GetDevPropertyUInt32(HDEVINFO hDevInfo, SP_DEVINFO_DATA& devInfoData, const DEVPROPKEY& key) {
    DEVPROPTYPE type = 0;
    DWORD required = 0;

    SetupDiGetDevicePropertyW(hDevInfo, &devInfoData, &key, &type, nullptr, 0, &required, 0);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        return std::nullopt;
    }

    std::vector<BYTE> buffer(required);
    if (!SetupDiGetDevicePropertyW(
            hDevInfo,
            &devInfoData,
            &key,
            &type,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr,
            0)) {
        return std::nullopt;
    }

    if (type != DEVPROP_TYPE_UINT32 || buffer.size() < sizeof(uint32_t)) {
        return std::nullopt;
    }

    uint32_t value = 0;
    memcpy(&value, buffer.data(), sizeof(value));
    return value;
}

void ParseLocationInfo(const std::wstring& loc, std::optional<uint32_t>& bus, std::optional<uint32_t>& dev, std::optional<uint32_t>& fn) {
    // LocationInfo is localized (e.g. Chinese: "PCI 总线 3, 设备 0, 功能 0"), so avoid depending on English commas/labels.
    // Strategy:
    //  1) Try keyword-based capture (English + Chinese).
    //  2) Fallback: extract integers and use the last three numbers.
    {
        static const std::wregex reKw(
            L"(?:bus|\\x603B\\x7EBF)\\D*(\\d+).*?(?:device|\\x8BBE\\x5907)\\D*(\\d+).*?(?:function|\\x529F\\x80FD)\\D*(\\d+)",
            std::regex::icase);
        std::wsmatch m;
        if (std::regex_search(loc, m, reKw)) {
            try {
                bus = static_cast<uint32_t>(std::stoul(m[1].str(), nullptr, 10));
                dev = static_cast<uint32_t>(std::stoul(m[2].str(), nullptr, 10));
                fn = static_cast<uint32_t>(std::stoul(m[3].str(), nullptr, 10));
                return;
            } catch (...) {
            }
        }
    }

    static const std::wregex reInt(L"(\\d+)");
    std::vector<uint32_t> nums;
    for (std::wsregex_iterator it(loc.begin(), loc.end(), reInt), end; it != end; ++it) {
        try {
            nums.push_back(static_cast<uint32_t>(std::stoul((*it)[1].str(), nullptr, 10)));
        } catch (...) {
        }
    }

    if (nums.size() >= 3) {
        bus = nums[nums.size() - 3];
        dev = nums[nums.size() - 2];
        fn = nums[nums.size() - 1];
    }
}

std::optional<uint32_t> ParseHex16(std::wstring_view s) {
    try {
        size_t idx = 0;
        unsigned long v = std::stoul(std::wstring(s), &idx, 16);
        if (idx != s.size() || v > 0xFFFF) return std::nullopt;
        return static_cast<uint32_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<uint32_t> ParseHex8(std::wstring_view s) {
    try {
        size_t idx = 0;
        unsigned long v = std::stoul(std::wstring(s), &idx, 16);
        if (idx != s.size() || v > 0xFF) return std::nullopt;
        return static_cast<uint32_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

void ParseIds(const std::wstring& s, PciDevice& d) {
    static const std::wregex venRe(L"VEN_([0-9A-Fa-f]{4})");
    static const std::wregex devRe(L"DEV_([0-9A-Fa-f]{4})");
    static const std::wregex subsysRe(L"SUBSYS_([0-9A-Fa-f]{8})");
    static const std::wregex revRe(L"REV_([0-9A-Fa-f]{2})");

    std::wsmatch m;
    if (std::regex_search(s, m, venRe)) d.vendorId = ParseHex16(m[1].str());
    if (std::regex_search(s, m, devRe)) d.deviceId = ParseHex16(m[1].str());
    if (std::regex_search(s, m, subsysRe)) {
        auto s8 = m[1].str();
        auto top = ParseHex16(std::wstring_view(s8).substr(0, 4));
        auto bot = ParseHex16(std::wstring_view(s8).substr(4, 4));
        if (top && bot) {
            d.subsysVendorId = top;
            d.subsysId = bot;
        }
    }
    if (std::regex_search(s, m, revRe)) d.revision = ParseHex8(m[1].str());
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

std::wstring HexOrUnknown(const std::optional<uint32_t>& v, int width) {
    if (!v.has_value()) return L"????";
    std::wostringstream ss;
    ss << std::uppercase << std::hex << std::setw(width) << std::setfill(L'0') << *v;
    return ss.str();
}

std::wstring DecOrUnknown(const std::optional<uint32_t>& v) {
    if (!v.has_value()) return L"?";
    return std::to_wstring(*v);
}

std::vector<PciDevice> EnumeratePciDevices() {
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (hDevInfo == INVALID_HANDLE_VALUE) {
        return {};
    }

    std::vector<PciDevice> out;
    for (DWORD index = 0;; index++) {
        SP_DEVINFO_DATA devInfoData{};
        devInfoData.cbSize = sizeof(devInfoData);
        if (!SetupDiEnumDeviceInfo(hDevInfo, index, &devInfoData)) {
            break;
        }

        PciDevice d;
        if (auto iid = GetDeviceInstanceId(hDevInfo, devInfoData)) d.instanceId = *iid;

        if (d.instanceId.rfind(L"PCI\\VEN_", 0) != 0) {
            continue;
        }

        if (auto friendly = GetRegPropertyString(hDevInfo, devInfoData, SPDRP_FRIENDLYNAME)) {
            d.name = *friendly;
        } else if (auto desc = GetRegPropertyString(hDevInfo, devInfoData, SPDRP_DEVICEDESC)) {
            d.name = *desc;
        } else {
            d.name = L"(未知设备)";
        }

        if (auto hwid = GetRegPropertyMultiSzFirst(hDevInfo, devInfoData, SPDRP_HARDWAREID)) {
            d.hardwareId = *hwid;
        }

        if (auto loc = GetDevPropertyString(hDevInfo, devInfoData, DEVPKEY_Device_LocationInfo)) {
            d.locationInfo = *loc;
        } else if (auto loc2 = GetRegPropertyString(hDevInfo, devInfoData, SPDRP_LOCATION_INFORMATION)) {
            d.locationInfo = *loc2;
        }

        d.busNumber = GetDevPropertyUInt32(hDevInfo, devInfoData, DEVPKEY_Device_BusNumber);
        d.address = GetDevPropertyUInt32(hDevInfo, devInfoData, DEVPKEY_Device_Address);

        if (!d.locationInfo.empty()) {
            ParseLocationInfo(d.locationInfo, d.bus, d.device, d.function);
        }
        if (!d.bus.has_value() && d.busNumber.has_value()) {
            d.bus = d.busNumber;
        }

        if (!d.hardwareId.empty()) {
            ParseIds(d.hardwareId, d);
        } else {
            ParseIds(d.instanceId, d);
        }

        // Check if this device is in the allowed list
        d.allowedDevice = FindAllowedDevice(d.vendorId, d.deviceId, d.subsysVendorId, d.subsysId, d.revision);

        // Only add devices that are in the allowed list
        if (d.allowedDevice != nullptr) {
            out.push_back(std::move(d));
        }
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);

    std::sort(out.begin(), out.end(), [](const PciDevice& a, const PciDevice& b) {
        auto ab = a.bus.value_or(0xFFFFFFFF);
        auto bb = b.bus.value_or(0xFFFFFFFF);
        if (ab != bb) return ab < bb;
        auto ad = a.device.value_or(0xFFFFFFFF);
        auto bd = b.device.value_or(0xFFFFFFFF);
        if (ad != bd) return ad < bd;
        auto af = a.function.value_or(0xFFFFFFFF);
        auto bf = b.function.value_or(0xFFFFFFFF);
        if (af != bf) return af < bf;
        return a.name < b.name;
    });

    return out;
}

void TryEnableImmersiveDarkMode(HWND hwnd) {
    // Best-effort: enable dark titlebar on Win10+.
    // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE on recent Windows 10/11.
    constexpr DWORD DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    BOOL on = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &on, sizeof(on));
}

struct UiState {
    std::vector<PciDevice> devices;
    HWND combo = nullptr;
    HWND output = nullptr;
};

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

std::wstring JsonHexOrNull(const std::optional<uint32_t>& v, int width) {
    if (!v.has_value()) return L"null";
    return L"\"" + HexOrUnknown(v, width) + L"\"";
}

std::wstring JsonUintOrNull(const std::optional<uint32_t>& v) {
    if (!v.has_value()) return L"null";
    return std::to_wstring(*v);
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

std::wstring BuildJson(const PciDevice& d, const SystemInfo& sysInfo) {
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

    // PCI device information
    ss << L"  \"name\": " << JsonStringOrNull(d.name) << L",\n";
    ss << L"  \"vendorId\": " << JsonHexOrNull(d.vendorId, 4) << L",\n";
    ss << L"  \"deviceId\": " << JsonHexOrNull(d.deviceId, 4) << L",\n";
    ss << L"  \"subsystemVendorId\": " << JsonHexOrNull(d.subsysVendorId, 4) << L",\n";
    ss << L"  \"subsystemId\": " << JsonHexOrNull(d.subsysId, 4) << L",\n";
    ss << L"  \"revision\": " << JsonHexOrNull(d.revision, 2) << L",\n";
    ss << L"  \"bus\": " << JsonUintOrNull(d.bus) << L",\n";
    ss << L"  \"device\": " << JsonUintOrNull(d.device) << L",\n";
    ss << L"  \"function\": " << JsonUintOrNull(d.function) << L",\n";
    ss << L"  \"busNumber\": " << JsonUintOrNull(d.busNumber) << L",\n";
    ss << L"  \"address\": " << JsonUintOrNull(d.address) << L",\n";
    ss << L"  \"locationInfo\": " << JsonStringOrNull(d.locationInfo) << L",\n";
    ss << L"  \"instanceId\": " << JsonStringOrNull(d.instanceId) << L",\n";
    ss << L"  \"hardwareId\": " << JsonStringOrNull(d.hardwareId) << L"\n";
    ss << L"}\n";
    return ss.str();
}

std::optional<std::wstring> SaveJsonNearExe(const PciDevice& d, const std::wstring& json) {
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

std::wstring BuildDisplayName(const PciDevice& d) {
    std::wostringstream ss;
    ss << L"总线 " << DecOrUnknown(d.bus)
       << L" 设备 " << DecOrUnknown(d.device)
       << L" 功能 " << DecOrUnknown(d.function)
       << L"  |  ";

    // Use the allowed device's friendly name if available, otherwise use detected name
    if (d.allowedDevice != nullptr && d.allowedDevice->friendlyName != nullptr) {
        ss << d.allowedDevice->friendlyName;
    } else {
        ss << d.name;
    }

    ss << L"  (VEN_" << HexOrUnknown(d.vendorId, 4) << L" DEV_" << HexOrUnknown(d.deviceId, 4) << L")";
    return ss.str();
}

std::wstring BuildDetails(const PciDevice& d) {
    std::wostringstream ss;
    ss << L"PCI 设备信息\r\n";
    ss << L"============\r\n";
    ss << L"名称:           " << d.name << L"\r\n";
    ss << L"厂商/设备:      VEN_" << HexOrUnknown(d.vendorId, 4) << L"  DEV_" << HexOrUnknown(d.deviceId, 4) << L"\r\n";
    if (d.subsysVendorId.has_value() || d.subsysId.has_value()) {
        ss << L"子系统:        " << HexOrUnknown(d.subsysVendorId, 4) << L" / " << HexOrUnknown(d.subsysId, 4) << L"\r\n";
    }
    if (d.revision.has_value()) {
        ss << L"版本:          " << HexOrUnknown(d.revision, 2) << L"\r\n";
    }
    ss << L"总线/设备/功能: " << DecOrUnknown(d.bus) << L":" << DecOrUnknown(d.device) << L"." << DecOrUnknown(d.function) << L"\r\n";
    if (d.busNumber.has_value()) {
        ss << L"总线号:        " << *d.busNumber << L"\r\n";
    }
    if (d.address.has_value()) {
        ss << L"地址:          0x" << std::hex << std::uppercase << *d.address << std::dec << L"\r\n";
    }
    if (!d.locationInfo.empty()) {
        ss << L"位置:          " << d.locationInfo << L"\r\n";
    }
    if (!d.instanceId.empty()) {
        ss << L"实例ID:        " << d.instanceId << L"\r\n";
    }
    if (!d.hardwareId.empty()) {
        ss << L"硬件ID:        " << d.hardwareId << L"\r\n";
    }
    return ss.str();
}

// Define DEVPKEY_Device_DmaRemappingPolicy if not available
// GUID: {83da6326-97a6-4088-9453-a1923f573b29}, PID: 20
DEFINE_DEVPROPKEY(DEVPKEY_Device_DmaRemappingPolicy, 0x83da6326, 0x97a6, 0x4088, 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 20);

std::wstring CheckDeviceDmaProtection(const PciDevice& device) {
    std::wostringstream ss;
    ss << L"设备 DMA 保护状态\r\n";
    ss << L"==================\r\n\r\n";

    ss << L"[选中设备]\r\n";
    ss << L"名称: " << device.name << L"\r\n";
    ss << L"位置: 总线 " << DecOrUnknown(device.bus) << L", 设备 " << DecOrUnknown(device.device)
       << L", 功能 " << DecOrUnknown(device.function) << L"\r\n";
    ss << L"硬件ID: VEN_" << HexOrUnknown(device.vendorId, 4) << L" DEV_" << HexOrUnknown(device.deviceId, 4) << L"\r\n\r\n";

    // Query per-device DMA Remapping Policy
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (hDevInfo != INVALID_HANDLE_VALUE) {
        bool found = false;
        for (DWORD index = 0; !found; index++) {
            SP_DEVINFO_DATA devInfoData{};
            devInfoData.cbSize = sizeof(devInfoData);
            if (!SetupDiEnumDeviceInfo(hDevInfo, index, &devInfoData)) {
                break;
            }

            // Check if this is our device by instance ID
            auto instanceId = GetDeviceInstanceId(hDevInfo, devInfoData);
            if (!instanceId.has_value() || *instanceId != device.instanceId) {
                continue;
            }

            found = true;

            // Query DEVPKEY_Device_DmaRemappingPolicy
            DEVPROPTYPE propType = 0;
            int32_t dmaPolicy = 0;
            DWORD propSize = sizeof(dmaPolicy);

            if (SetupDiGetDevicePropertyW(
                    hDevInfo,
                    &devInfoData,
                    &DEVPKEY_Device_DmaRemappingPolicy,
                    &propType,
                    (PBYTE)&dmaPolicy,
                    propSize,
                    nullptr,
                    0)) {

                ss << L"[DMA 重映射策略]\r\n";
                ss << L"值: " << dmaPolicy << L"\r\n";
                ss << L"状态: ";

                switch (dmaPolicy) {
                    case 0:
                        ss << L"未指定 (DMA重映射不强制)\r\n";
                        ss << L"结果: 设备可以自由访问内存\r\n";
                        break;
                    case 1:
                        ss << L"已启用 (驱动支持DMA重映射)\r\n";
                        ss << L"结果: 设备内存访问受IOMMU限制\r\n";
                        break;
                    case 2:
                        ss << L"已禁用 (驱动选择退出DMA重映射)\r\n";
                        ss << L"结果: 设备可以自由访问内存\r\n";
                        break;
                    default:
                        ss << L"未知值 (" << dmaPolicy << L")\r\n";
                        break;
                }
            } else {
                DWORD err = GetLastError();
                ss << L"[DMA 重映射策略]\r\n";
                ss << L"状态: 无法查询 (错误: " << err << L")\r\n";
                ss << L"说明: 该设备可能不支持DMA重映射查询，或系统不支持此功能\r\n";
            }

            ss << L"\r\n";

            // Also check DEVPKEY_Device_Numa_Node and other relevant properties
            // Try to get security descriptor or other DMA-related properties
            uint32_t busNum = 0;
            propSize = sizeof(busNum);
            if (SetupDiGetDevicePropertyW(
                    hDevInfo,
                    &devInfoData,
                    &DEVPKEY_Device_BusNumber,
                    &propType,
                    (PBYTE)&busNum,
                    propSize,
                    nullptr,
                    0)) {
                ss << L"[PCI 总线信息]\r\n";
                ss << L"总线号: " << busNum << L"\r\n";
            }

            uint32_t address = 0;
            propSize = sizeof(address);
            if (SetupDiGetDevicePropertyW(
                    hDevInfo,
                    &devInfoData,
                    &DEVPKEY_Device_Address,
                    &propType,
                    (PBYTE)&address,
                    propSize,
                    nullptr,
                    0)) {
                uint32_t devNum = (address >> 16) & 0xFFFF;
                uint32_t funcNum = address & 0xFFFF;
                ss << L"设备号: " << devNum << L"\r\n";
                ss << L"功能号: " << funcNum << L"\r\n";
            }
        }

        SetupDiDestroyDeviceInfoList(hDevInfo);

        if (!found) {
            ss << L"[错误]\r\n";
            ss << L"无法找到选中的设备\r\n";
        }
    } else {
        ss << L"[错误]\r\n";
        ss << L"无法枚举 PCI 设备\r\n";
    }

    ss << L"\r\n========================================\r\n";
    ss << L"[DMA 保护说明]\r\n";
    ss << L"- 策略值 0: 驱动未声明DMA重映射支持，系统不强制限制\r\n";
    ss << L"- 策略值 1: 驱动支持DMA重映射，内存访问受IOMMU保护\r\n";
    ss << L"- 策略值 2: 驱动明确选择退出DMA重映射\r\n";
    ss << L"- 如果无法查询: 系统可能不支持Kernel DMA Protection\r\n";

    return ss.str();
}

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

            HWND note = CreateWindowExW(
                0,
                L"STATIC",
                L"\u8BF7\u9009\u62E9\u6B63\u786E\u7684DMA\u786C\u4EF6\uFF0C\u9009\u62E9\u9519\u8BEF\u4F1A\u5BFC\u81F4\u64CD\u4F5C\u5931\u8D25\u3002",
                WS_CHILD | WS_VISIBLE,
                16, 16, 900, 24,
                hwnd,
                (HMENU)IDC_NOTE,
                create->hInstance,
                nullptr);
            SendMessageW(note, WM_SETFONT, (WPARAM)font, TRUE);

            state->combo = CreateWindowExW(
                0,
                WC_COMBOBOXW,
                L"",
                WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                16, 52, 740, 320,
                hwnd,
                (HMENU)IDC_DEVICES,
                create->hInstance,
                nullptr);
            SendMessageW(state->combo, WM_SETFONT, (WPARAM)font, TRUE);

            HWND btn = CreateWindowExW(
                0,
                L"BUTTON",
                L"生成",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                770, 52, 160, 32,
                hwnd,
                (HMENU)IDC_GENERATE,
                create->hInstance,
                nullptr);
            SendMessageW(btn, WM_SETFONT, (WPARAM)font, TRUE);

            // Add memory protection check button
            //HWND btnCheck = CreateWindowExW(
            //    0,
            //    L"BUTTON",
            //    L"检查保护",
            //    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            //    770, 92, 160, 32,
            //    hwnd,
            //    (HMENU)IDC_CHECK_PROTECTION,
            //    create->hInstance,
            //    nullptr);
            //SendMessageW(btnCheck, WM_SETFONT, (WPARAM)font, TRUE);

            // Small text box to show file location and message
            state->output = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_EDITW,
                L"",
                WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                16, 136, 914, 300,
                hwnd,
                (HMENU)IDC_OUTPUT,
                create->hInstance,
                nullptr);
            SendMessageW(state->output, WM_SETFONT, (WPARAM)font, TRUE);

            state->devices = EnumeratePciDevices();
            for (size_t i = 0; i < state->devices.size(); i++) {
                auto text = BuildDisplayName(state->devices[i]);
                int idx = (int)SendMessageW(state->combo, CB_ADDSTRING, 0, (LPARAM)text.c_str());
                SendMessageW(state->combo, CB_SETITEMDATA, idx, (LPARAM)i);
            }

            HWND btnGenerate = GetDlgItem(hwnd, IDC_GENERATE);
            if (!state->devices.empty()) {
                SendMessageW(state->combo, CB_SETCURSEL, 0, 0);
                EnableWindow(btnGenerate, TRUE);

                // Show system and device info
                const auto& dev = state->devices[0];
                std::wostringstream ss;

                // System information
                ss << L"[系统信息]\r\n";
                ss << L"CPU: " << g_systemInfo.cpuVendorString << L" - " << g_systemInfo.cpuBrandString << L"\r\n";
                ss << L"内存: " << g_systemInfo.totalPhysicalMemoryGB << L" GB\r\n\r\n";

                // Device info
                ss << L"[已找到支持的 DMA 设备]\r\n";
                ss << BuildDisplayName(dev) << L"\r\n";
                if (dev.allowedDevice && dev.allowedDevice->notes) {
                    ss << L"说明: " << dev.allowedDevice->notes << L"\r\n";
                }
                ss << L"\r\n请确认设备正确后点击'生成'按钮。\r\n";
                SetWindowTextW(state->output, ss.str().c_str());
            } else {
                EnableWindow(btnGenerate, FALSE);

                // Show system info even when no device found
                std::wostringstream ss;
                ss << L"[系统信息]\r\n";
                ss << L"CPU: " << g_systemInfo.cpuVendorString << L" - " << g_systemInfo.cpuBrandString << L"\r\n";
                ss << L"内存: " << g_systemInfo.totalPhysicalMemoryGB << L" GB\r\n\r\n";
                ss << L"!!! 未找到支持的 DMA 设备。\r\n\r\n";
                ss << L"请检查:\r\n";
                ss << L"1. DMA 设备是否已正确安装\r\n";
                ss << L"2. 设备是否在系统中可见 (设备管理器)\r\n";
                ss << L"3. 设备驱动有没有安装\r\n\r\n";
                SetWindowTextW(state->output, ss.str().c_str());
            }

            return 0;
        }
        case WM_COMMAND: {
            if (LOWORD(wParam) == IDC_GENERATE && HIWORD(wParam) == BN_CLICKED) {
                if (!state) return 0;
                int sel = (int)SendMessageW(state->combo, CB_GETCURSEL, 0, 0);
                if (sel == CB_ERR) return 0;
                size_t idx = (size_t)SendMessageW(state->combo, CB_GETITEMDATA, sel, 0);
                if (idx >= state->devices.size()) return 0;
                const auto& dev = state->devices[idx];

                auto json = BuildJson(dev, g_systemInfo);
                auto saved = SaveJsonNearExe(dev, json);

                if (saved.has_value()) {
                    std::wstring message = L"已保存 JSON 文件:\r\n";
                    message += *saved;
                    SetWindowTextW(state->output, message.c_str());

                    // Show message box with Chinese warning
                    MessageBoxW(
                        hwnd,
                        L"对DMA板子进行检测制定策略，同时开启保护通道，用户请勿操作，稍后将生成文件移动到副机",
                        L"HDC - 主机",
                        MB_OK | MB_ICONINFORMATION);

                    // Open Windows Explorer to the file location after user clicks OK
                    std::wstring explorerCmd = L"/select,\"" + *saved + L"\"";
                    ShellExecuteW(hwnd, L"open", L"explorer.exe", explorerCmd.c_str(), nullptr, SW_SHOW);
                } else {
                    DWORD err = GetLastError();
                    std::wstring message = L"写入 JSON 文件失败。\r\n";
                    message += L"错误: ";
                    message += std::to_wstring(err);
                    message += L" ";
                    message += GetLastErrorMessage(err);
                    message += L"\r\n";
                    SetWindowTextW(state->output, message.c_str());
                }

                return 0;
            }

            if (LOWORD(wParam) == IDC_CHECK_PROTECTION && HIWORD(wParam) == BN_CLICKED) {
                if (!state) return 0;

                // Get currently selected device
                int sel = (int)SendMessageW(state->combo, CB_GETCURSEL, 0, 0);
                if (sel == CB_ERR) {
                    SetWindowTextW(state->output, L"请先选择一个设备。\r\n");
                    return 0;
                }

                size_t idx = (size_t)SendMessageW(state->combo, CB_GETITEMDATA, sel, 0);
                if (idx >= state->devices.size()) {
                    SetWindowTextW(state->output, L"无效的设备选择。\r\n");
                    return 0;
                }

                const auto& dev = state->devices[idx];
                std::wstring protectionStatus = CheckDeviceDmaProtection(dev);
                SetWindowTextW(state->output, protectionStatus.c_str());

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
            int top = 16;
            int noteHeight = 24;
            int comboTop = top + noteHeight + 12;
            int comboHeight = 32;
            int buttonWidth = 160;
            int buttonHeight = 32;
            int buttonSpacing = 8;

            int comboWidth = width - margin * 2 - 12 - buttonWidth;
            if (comboWidth < 200) comboWidth = 200;

            MoveWindow(GetDlgItem(hwnd, IDC_NOTE), margin, top, width - margin * 2, noteHeight, TRUE);
            MoveWindow(state->combo, margin, comboTop, comboWidth, 320, TRUE);

            // Position buttons vertically on the right side
            int buttonX = margin + comboWidth + 12;
            MoveWindow(GetDlgItem(hwnd, IDC_GENERATE), buttonX, comboTop, buttonWidth, buttonHeight, TRUE);
            MoveWindow(GetDlgItem(hwnd, IDC_CHECK_PROTECTION), buttonX, comboTop + buttonHeight + buttonSpacing, buttonWidth, buttonHeight, TRUE);

            // Position output box below buttons - grow with window
            /*int outputTop = comboTop + buttonHeight + buttonSpacing + buttonHeight + 12;*/
            int outputTop = comboTop + buttonHeight + buttonSpacing + 12;
            int outputHeight = height - outputTop - margin;
            if (outputHeight < 100) outputHeight = 100; // Minimum height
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
    // Avoid relying on a custom app.manifest; request modern DPI behavior in code.
    // Best-effort: this API exists on Windows 10+.
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    const wchar_t* className = L"PciDeviceInfoUI.MainWindow";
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
        L"HDC - 主机",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 980, 550,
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
