/**
 * =============================================================================
 * HDC MainPC - System Information Collector and License Enforcer
 * =============================================================================
 *
 * Purpose:
 *   This application collects system hardware information (CPU, RAM, PCI devices,
 *   memory map) and communicates with a secondary PC (AMD) for license validation.
 *   It enforces license expiration by forcing system shutdown when the license
 *   expires.
 *
 * Features:
 *   - CPU detection (Intel/AMD) via CPUID instruction
 *   - Physical memory map extraction from Windows registry
 *   - PCI device enumeration via SetupAPI
 *   - Encrypted communication with AMD PC via TCP socket
 *   - License expiration storage in Windows Registry
 *   - Periodic license validation (every 1 hour)
 *   - Multi-method forced shutdown on license expiration
 *   - Auto-installation to AppData with scheduled task
 *
 * Communication Protocol:
 *   - Port: 23762 (TCP)
 *   - Message format: [4-byte type][4-byte length][N-byte data]
 *   - All multi-byte values in network byte order (big-endian)
 *
 * Security:
 *   - Data encrypted with AES-256-GCM before transmission
 *   - License expiration stored as Unix timestamp in registry
 *   - Multiple shutdown methods to prevent bypass
 *
 * Version: 1.2.1
 * =============================================================================
 */

#pragma execution_character_set("utf-8")

//=============================================================================
// INCLUDES
//=============================================================================

// Windows headers (order matters - winsock2 must come before windows.h)
#include <winsock2.h>       // Windows Sockets 2 (TCP/IP networking)
#include <ws2tcpip.h>       // TCP/IP extensions (InetPtonA, etc.)
#include <windows.h>        // Core Windows API
#include <commctrl.h>       // Common controls (ComboBox, etc.)
#include <dwmapi.h>         // Desktop Window Manager (dark mode)
#include <shellapi.h>       // Shell API (command execution)
#include <shlobj.h>         // Shell objects (folder paths)
#include <setupapi.h>       // Device setup API (PCI enumeration)
#include <devguid.h>        // Device GUIDs
#include <cfgmgr32.h>       // Configuration Manager
#include <psapi.h>          // GetPerformanceInfo

// C++ standard library
#include <algorithm>        // std::sort
#include <cstdint>          // Fixed-width integers (uint8_t, int64_t, etc.)
#include <ctime>            // Time functions
#include <fstream>          // File I/O streams
#include <iomanip>          // I/O manipulators
#include <sstream>          // String streams
#include <string>           // std::wstring
#include <vector>           // std::vector
#include <optional>         // std::optional (C++17)

// Project headers
#include "resource.h"       // Resource IDs (IDI_APP_ICON)
#include "FileEncryption.h" // AES-256-GCM encryption
#include "VtdInfoProvider.h" // Intel VT-d config collection

// Intrinsics
#include <intrin.h>         // __cpuid intrinsic

//=============================================================================
// LINKER DIRECTIVES
//=============================================================================

#pragma comment(lib, "setupapi.lib")  // SetupAPI for PCI enumeration
#pragma comment(lib, "ws2_32.lib")    // Winsock2 for networking

//=============================================================================
// ANONYMOUS NAMESPACE - Internal Implementation
//=============================================================================

namespace {

//-----------------------------------------------------------------------------
// APPLICATION CONSTANTS
//-----------------------------------------------------------------------------

// Version information
constexpr const wchar_t* APP_VERSION = L"1.2.1";
constexpr const wchar_t* APP_TITLE   = L"HDC - 主机 v1.2.1";

// Window class name (unique identifier for FindWindow)
constexpr const wchar_t* WINDOW_CLASS_NAME = L"HDC.MainPc.MainWindow";

//-----------------------------------------------------------------------------
// UI CONTROL IDS
//
// These IDs are used to identify controls in the main window.
// Range 101-199 reserved for main window controls.
//-----------------------------------------------------------------------------

constexpr UINT IDC_NOTE_LABEL     = 101;  // Instructions text at top
constexpr UINT IDC_SEND_DATA_BTN  = 102;  // "发送数据" button
constexpr UINT IDC_LOG_OUTPUT     = 103;  // Multi-line output log
constexpr UINT IDC_PCI_DROPDOWN   = 104;  // Backup PCI device selection
constexpr UINT IDC_BACKUP_CHECK   = 105;  // "设置备用PCI地址" checkbox
constexpr UINT IDC_PCI_LABEL      = 106;  // "选择备用设备:" label
constexpr UINT IDC_IP_EDIT        = 107;  // IP address input field
constexpr UINT IDC_PORT_EDIT      = 108;  // Port number input field
constexpr UINT IDC_CONNECT_BTN    = 109;  // "连接副机" button
constexpr UINT IDC_STATUS_LABEL   = 110;  // Connection status display
constexpr UINT IDC_IP_LABEL       = 111;  // "副机IP:" label
constexpr UINT IDC_PORT_LABEL     = 112;  // "端口:" label
constexpr UINT IDC_MONITOR_BTN    = 113;  // "刷新监控" button (IOMMU fault detection)

//-----------------------------------------------------------------------------
// TIMER IDS
//-----------------------------------------------------------------------------

constexpr UINT_PTR IDT_LICENSE_CHECK = 1001;  // Periodic license check timer

//-----------------------------------------------------------------------------
// TIMING CONSTANTS
//-----------------------------------------------------------------------------

// License check interval: 1 hour (in milliseconds)
// The application checks if the license has expired every hour.
constexpr DWORD LICENSE_CHECK_INTERVAL_MS = 3 * 60 * 60 * 1000;  // 3 * 3,600,000 ms (3 hours)

// Socket connection timeout (in milliseconds)
constexpr DWORD SOCKET_TIMEOUT_MS = 5000;  // 5 seconds

// Delay between shutdown methods (in milliseconds)
constexpr DWORD SHUTDOWN_RETRY_DELAY_MS = 1000;  // 1 second

// Time constants for date calculations
constexpr int64_t SECONDS_PER_DAY = 86400;  // 60 * 60 * 24

//-----------------------------------------------------------------------------
// NETWORK CONSTANTS
//-----------------------------------------------------------------------------

// Default communication port for MainPC <-> AMD communication
constexpr int DEFAULT_SOCKET_PORT = 23762;

// Socket message types (used in protocol header)
// These values are sent in network byte order (big-endian)
constexpr uint32_t MSG_TYPE_PING         = 0x01;  // Connection test (ping/pong)
constexpr uint32_t MSG_TYPE_DEVICE_INFO  = 0x02;  // Encrypted device.info payload
constexpr uint32_t MSG_TYPE_EXPIRATION   = 0x03;  // License expiration timestamp
constexpr uint32_t MSG_TYPE_ERROR        = 0x04;  // Error response from AMD

//-----------------------------------------------------------------------------
// REGISTRY CONSTANTS
//-----------------------------------------------------------------------------

// Registry key path for storing application settings
// Location: HKEY_CURRENT_USER\SOFTWARE\HDC\MainPC
constexpr const wchar_t* REGISTRY_KEY_PATH = L"SOFTWARE\\HDC\\MainPC";

// Registry value names
constexpr const wchar_t* REG_VALUE_SECONDPC_IP     = L"SecondPC_IP";     // AMD PC IP address
constexpr const wchar_t* REG_VALUE_SECONDPC_PORT   = L"SecondPC_Port";   // AMD PC port
constexpr const wchar_t* REG_VALUE_EXPIRATION      = L"ExpirationDate";  // Unix timestamp
constexpr const wchar_t* REG_VALUE_SHUTDOWN_STATUS = L"ShutdownStatus";  // 1 = shutdown executed

//-----------------------------------------------------------------------------
// PCI CONSTANTS
//-----------------------------------------------------------------------------

// Invalid PCI address marker (0xFF = 255)
// Used to indicate "not set" or "auto-detect" for PCI bus/device/function
constexpr uint8_t PCI_INVALID_ADDRESS = 255;

// PCI address limits (per PCI specification)
constexpr int PCI_MAX_BUS      = 255;  // 8-bit bus number (0-255)
constexpr int PCI_MAX_DEVICE   = 31;   // 5-bit device number (0-31)
constexpr int PCI_MAX_FUNCTION = 7;    // 3-bit function number (0-7)

//-----------------------------------------------------------------------------
// WINDOW LAYOUT CONSTANTS
//-----------------------------------------------------------------------------

constexpr int UI_MARGIN         = 16;   // Default margin from window edges
constexpr int UI_ROW_SPACING    = 8;    // Vertical spacing between rows
constexpr int UI_MIN_OUTPUT_HEIGHT = 100; // Minimum height for output log

//=============================================================================
// DATA STRUCTURES
//=============================================================================

/**
 * CPU vendor enumeration
 * Determined via CPUID instruction at application startup.
 */
enum class CpuVendor {
    Unknown,  // Unrecognized CPU vendor
    Intel,    // GenuineIntel - supports VT-d
    AMD       // AuthenticAMD - supports AMD-Vi (IOMMU)
};

/**
 * Physical memory range structure
 * Represents a contiguous region of physical RAM.
 * Gaps between ranges are MMIO or reserved regions that should NOT be
 * accessed via DMA to avoid system instability.
 */
struct PhysMemRange {
    uint64_t start;  // Start address (inclusive)
    uint64_t end;    // End address (exclusive)
};

/**
 * System information structure
 * Contains all hardware information collected about the system.
 * This data is serialized to JSON and sent to the AMD PC.
 */
struct SystemInfo {
    CpuVendor    cpuVendor             = CpuVendor::Unknown;
    std::wstring cpuVendorString;                           // "Intel", "AMD", or "Unknown"
    std::wstring cpuBrandString;                            // Full CPU model name
    uint64_t     totalPhysicalMemoryGB = 0;                 // RAM size rounded to GB
    uint64_t     totalPhysicalMemoryBytes = 0;              // RAM size in bytes
    std::vector<PhysMemRange> memoryRanges;                 // Physical RAM regions
};

/**
 * PCI device information structure
 * Represents a single PCI device detected on the system.
 */
struct PciDeviceInfo {
    std::wstring description;           // Human-readable device name
    std::wstring locationInfo;          // Raw location string from Windows
    uint8_t      bus      = PCI_INVALID_ADDRESS;   // PCI bus number (0-255)
    uint8_t      device   = PCI_INVALID_ADDRESS;   // PCI device number (0-31)
    uint8_t      function = PCI_INVALID_ADDRESS;   // PCI function number (0-7)
    bool         valid    = false;                  // true if bus/device/function parsed OK
};

/**
 * Socket message header structure
 * All messages between MainPC and AMD use this header format.
 * Multi-byte values are in network byte order (big-endian).
 */
struct SocketMessageHeader {
    uint32_t type;    // Message type (MSG_TYPE_*)
    uint32_t length;  // Length of data following this header
};

/**
 * UI state structure
 * Holds handles to all window controls for easy access.
 * Stored in window user data (GWLP_USERDATA) during WM_CREATE.
 */
struct UiState {
    HWND output       = nullptr;  // Log output edit control
    HWND pciDropdown  = nullptr;  // PCI device combobox
    HWND backupCheck  = nullptr;  // Backup PCI checkbox
    HWND pciLabel     = nullptr;  // "选择备用设备" label
    HWND ipEdit       = nullptr;  // IP address edit control
    HWND portEdit     = nullptr;  // Port number edit control
    HWND connectBtn   = nullptr;  // Connect test button
    HWND statusLabel  = nullptr;  // Connection status label
    HWND ipLabel      = nullptr;  // IP label
    HWND portLabel    = nullptr;  // Port label
    HWND monitorBtn   = nullptr;  // Monitoring refresh button
};

//=============================================================================
// GLOBAL STATE
//=============================================================================

// Cached system information (populated once at startup)
static SystemInfo g_systemInfo;

// Cached list of PCI devices (populated once at startup)
static std::vector<PciDeviceInfo> g_pciDevices;

// Currently selected backup PCI device index (-1 = none)
static int g_selectedBackupIndex = -1;

//=============================================================================
// PHYSICAL MEMORY MAP FUNCTIONS
//=============================================================================

/**
 * GetPhysicalMemoryMap - Reads physical memory ranges from Windows Registry
 *
 * This function parses the CM_RESOURCE_LIST structure stored at:
 *   HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated
 *
 * The registry contains information about physical RAM regions. Gaps between
 * these regions are MMIO (Memory-Mapped I/O) or reserved areas that should
 * NOT be accessed via DMA.
 *
 * Structure Layout (CM_RESOURCE_LIST):
 *   - ULONG Count (number of CM_FULL_RESOURCE_DESCRIPTOR entries)
 *   - CM_FULL_RESOURCE_DESCRIPTOR[Count]:
 *       - ULONG InterfaceType
 *       - ULONG BusNumber
 *       - CM_PARTIAL_RESOURCE_LIST:
 *           - USHORT Version
 *           - USHORT Revision
 *           - ULONG Count
 *           - CM_PARTIAL_RESOURCE_DESCRIPTOR[Count]:
 *               - UCHAR Type (3=Memory, 7=MemoryLarge)
 *               - UCHAR ShareDisposition
 *               - USHORT Flags
 *               - Union: Memory{int64 Start, uint32 Length}
 *
 * @return Vector of PhysMemRange structures, sorted by start address
 */
std::vector<PhysMemRange> GetPhysicalMemoryMap() {
    std::vector<PhysMemRange> ranges;

    // Open the Physical Memory registry key
    HKEY hKey = nullptr;
    LSTATUS status = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory",
        0,
        KEY_READ,
        &hKey);

    if (status != ERROR_SUCCESS) {
        return ranges;  // Registry key not found (unusual)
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

    // Memory resource type flags for CmResourceTypeMemoryLarge (type 7)
    // These flags indicate how to interpret the Length field
    constexpr uint16_t CM_RESOURCE_MEMORY_LARGE_40 = 0x0200;  // Length << 8
    constexpr uint16_t CM_RESOURCE_MEMORY_LARGE_48 = 0x0400;  // Length << 16
    constexpr uint16_t CM_RESOURCE_MEMORY_LARGE_64 = 0x0600;  // Length << 32

    // Resource types
    constexpr uint8_t CmResourceTypeMemory      = 3;  // Standard memory (up to 4GB per range)
    constexpr uint8_t CmResourceTypeMemoryLarge = 7;  // Large memory (>4GB ranges)

    // CM_PARTIAL_RESOURCE_DESCRIPTOR size varies by architecture
    // On x64: header(4) + union(16) = 20 bytes
    // On x86: header(4) + union(12) = 16 bytes
#ifdef _WIN64
    constexpr size_t DESCRIPTOR_SIZE = 20;
#else
    constexpr size_t DESCRIPTOR_SIZE = 16;
#endif

    // Parse the CM_RESOURCE_LIST structure
    const uint8_t* p = data.data();
    const uint8_t* end = p + dataSize;

    // Read CM_RESOURCE_LIST.Count
    if (p + 4 > end) return ranges;
    uint32_t fullDescriptorCount = *reinterpret_cast<const uint32_t*>(p);
    p += 4;

    // Iterate through each CM_FULL_RESOURCE_DESCRIPTOR
    for (uint32_t i = 0; i < fullDescriptorCount && p < end; i++) {
        // Skip CM_FULL_RESOURCE_DESCRIPTOR header (InterfaceType + BusNumber)
        if (p + 8 > end) break;
        p += 8;

        // Read CM_PARTIAL_RESOURCE_LIST header
        if (p + 8 > end) break;
        p += 4;  // Skip Version and Revision
        uint32_t partialDescriptorCount = *reinterpret_cast<const uint32_t*>(p);
        p += 4;

        // Iterate through each CM_PARTIAL_RESOURCE_DESCRIPTOR
        for (uint32_t j = 0; j < partialDescriptorCount && p < end; j++) {
            if (p + DESCRIPTOR_SIZE > end) break;

            uint8_t resourceType = p[0];
            uint16_t flags = *reinterpret_cast<const uint16_t*>(p + 2);

            // Memory union starts at offset 4: int64 Start(8) + uint32 Length(4)
            int64_t start = *reinterpret_cast<const int64_t*>(p + 4);
            uint32_t rawLength = *reinterpret_cast<const uint32_t*>(p + 12);

            if (resourceType == CmResourceTypeMemory) {
                // Standard memory resource - length is direct value
                PhysMemRange range;
                range.start = static_cast<uint64_t>(start);
                range.end = static_cast<uint64_t>(start) + static_cast<uint64_t>(rawLength);
                ranges.push_back(range);
            }
            else if (resourceType == CmResourceTypeMemoryLarge) {
                // Large memory resource - length is shifted based on flags
                uint64_t actualLength = 0;
                uint16_t largeBits = flags & 0x0600;

                if (largeBits == CM_RESOURCE_MEMORY_LARGE_64) {
                    actualLength = static_cast<uint64_t>(rawLength) << 32;
                }
                else if (largeBits == CM_RESOURCE_MEMORY_LARGE_48) {
                    actualLength = static_cast<uint64_t>(rawLength) << 16;
                }
                else if (largeBits == CM_RESOURCE_MEMORY_LARGE_40) {
                    actualLength = static_cast<uint64_t>(rawLength) << 8;
                }
                else {
                    actualLength = static_cast<uint64_t>(rawLength);
                }

                PhysMemRange range;
                range.start = static_cast<uint64_t>(start);
                range.end = static_cast<uint64_t>(start) + actualLength;
                ranges.push_back(range);
            }

            p += DESCRIPTOR_SIZE;
        }
    }

    // Sort ranges by start address for consistent output
    std::sort(ranges.begin(), ranges.end(),
        [](const PhysMemRange& a, const PhysMemRange& b) {
            return a.start < b.start;
        });

    return ranges;
}

//=============================================================================
// CPU AND SYSTEM INFORMATION FUNCTIONS
//=============================================================================

/**
 * GetSystemInfo - Collects comprehensive system hardware information
 *
 * This function gathers:
 *   1. CPU vendor and model via CPUID instruction
 *   2. Total physical memory via GlobalMemoryStatusEx
 *   3. Physical memory map from registry
 *
 * @return SystemInfo structure containing all collected data
 */
SystemInfo GetSystemInfo() {
    SystemInfo info;

    //-------------------------------------------------------------------------
    // Step 1: Detect CPU vendor using CPUID instruction
    //-------------------------------------------------------------------------
    // CPUID leaf 0 returns vendor string in EBX:EDX:ECX
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 0);

    char vendor[13] = {0};
    memcpy(vendor,     &cpuInfo[1], 4);  // EBX -> vendor[0-3]
    memcpy(vendor + 4, &cpuInfo[3], 4);  // EDX -> vendor[4-7]
    memcpy(vendor + 8, &cpuInfo[2], 4);  // ECX -> vendor[8-11]

    // Identify vendor
    if (strcmp(vendor, "AuthenticAMD") == 0 || strcmp(vendor, "AMDisbetter!") == 0) {
        info.cpuVendor = CpuVendor::AMD;
        info.cpuVendorString = L"AMD";
    }
    else if (strcmp(vendor, "GenuineIntel") == 0) {
        info.cpuVendor = CpuVendor::Intel;
        info.cpuVendorString = L"Intel";
    }
    else {
        info.cpuVendor = CpuVendor::Unknown;
        info.cpuVendorString = L"Unknown";
    }

    //-------------------------------------------------------------------------
    // Step 2: Get CPU brand string (model name)
    //-------------------------------------------------------------------------
    // CPUID leaves 0x80000002-0x80000004 return the processor brand string
    char brand[49] = {0};
    __cpuid(cpuInfo, 0x80000000);

    if (static_cast<unsigned int>(cpuInfo[0]) >= 0x80000004) {
        __cpuid(cpuInfo, 0x80000002);
        memcpy(brand, cpuInfo, 16);
        __cpuid(cpuInfo, 0x80000003);
        memcpy(brand + 16, cpuInfo, 16);
        __cpuid(cpuInfo, 0x80000004);
        memcpy(brand + 32, cpuInfo, 16);

        // Trim leading spaces (common in Intel brand strings)
        char* brandStart = brand;
        while (*brandStart == ' ') brandStart++;

        // Convert to wide string
        int wideLen = MultiByteToWideChar(CP_UTF8, 0, brandStart, -1, nullptr, 0);
        if (wideLen > 0) {
            std::wstring wideBrand(wideLen, 0);
            MultiByteToWideChar(CP_UTF8, 0, brandStart, -1, &wideBrand[0], wideLen);
            wideBrand.resize(wcslen(wideBrand.c_str()));  // Remove null terminator from length
            info.cpuBrandString = wideBrand;
        }
    }

    //-------------------------------------------------------------------------
    // Step 3: Get physical memory size
    //-------------------------------------------------------------------------
    MEMORYSTATUSEX memStatus = {0};
    memStatus.dwLength = sizeof(memStatus);

    if (GlobalMemoryStatusEx(&memStatus)) {
        info.totalPhysicalMemoryBytes = memStatus.ullTotalPhys;
        // Round to nearest GB: add 512MB (2^29) then divide by 1GB (2^30)
        info.totalPhysicalMemoryGB = (memStatus.ullTotalPhys + (1ULL << 29)) / (1ULL << 30);
    }

    //-------------------------------------------------------------------------
    // Step 4: Get physical memory map (RAM regions)
    //-------------------------------------------------------------------------
    info.memoryRanges = GetPhysicalMemoryMap();

    return info;
}

//=============================================================================
// PCI DEVICE ENUMERATION FUNCTIONS
//=============================================================================

/**
 * ParsePciLocation - Parses PCI location string to extract bus/device/function
 *
 * Windows provides PCI location in different formats depending on locale:
 *   - English: "PCI bus 3, device 0, function 0"
 *   - Chinese: "PCI 总线 3, 设备 0, 功能 0"
 *   - Other locales: Similar patterns with localized text
 *
 * This function tries multiple parsing strategies:
 *   1. English format with swscanf_s
 *   2. Chinese format with swscanf_s
 *   3. Generic fallback: extract first 3 numbers from string
 *
 * @param locationInfo  Raw location string from SetupAPI
 * @param bus           [out] Parsed bus number (0-255)
 * @param device        [out] Parsed device number (0-31)
 * @param function      [out] Parsed function number (0-7)
 * @return true if parsing successful and values are valid
 */
bool ParsePciLocation(const std::wstring& locationInfo, uint8_t& bus, uint8_t& device, uint8_t& function) {
    int b = 0, d = 0, f = 0;

    // Strategy 1: Try English format
    if (swscanf_s(locationInfo.c_str(), L"PCI bus %d, device %d, function %d", &b, &d, &f) == 3) {
        goto validate;
    }

    // Strategy 2: Try Chinese format
    if (swscanf_s(locationInfo.c_str(), L"PCI 总线 %d, 设备 %d, 功能 %d", &b, &d, &f) == 3) {
        goto validate;
    }

    // Strategy 3: Generic fallback - extract first 3 numbers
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
            }
            else {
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

    return false;  // Parsing failed

validate:
    // Validate parsed values against PCI specification limits
    if (b >= 0 && b <= PCI_MAX_BUS &&
        d >= 0 && d <= PCI_MAX_DEVICE &&
        f >= 0 && f <= PCI_MAX_FUNCTION) {
        bus = static_cast<uint8_t>(b);
        device = static_cast<uint8_t>(d);
        function = static_cast<uint8_t>(f);
        return true;
    }

    return false;  // Values out of range
}

/**
 * EnumeratePciDevices - Enumerates all PCI devices on the system
 *
 * Uses SetupAPI to query Windows for all present PCI devices.
 * For each device, extracts:
 *   - Description (human-readable name)
 *   - Location info (bus, device, function)
 *
 * @return Vector of PciDeviceInfo structures for valid devices
 */
std::vector<PciDeviceInfo> EnumeratePciDevices() {
    std::vector<PciDeviceInfo> devices;

    // Get device information set for all present PCI devices
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(
        nullptr,                          // No specific class GUID
        L"PCI",                           // Enumerator filter: PCI bus only
        nullptr,                          // No parent window
        DIGCF_PRESENT | DIGCF_ALLCLASSES  // Only present devices, all classes
    );

    if (hDevInfo == INVALID_HANDLE_VALUE) {
        return devices;
    }

    SP_DEVINFO_DATA devInfoData;
    devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

    // Iterate through all devices
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, &devInfoData); i++) {
        PciDeviceInfo pci;
        wchar_t buffer[512] = {};

        // Get device description (friendly name)
        if (SetupDiGetDeviceRegistryPropertyW(
                hDevInfo, &devInfoData, SPDRP_DEVICEDESC,
                nullptr, reinterpret_cast<PBYTE>(buffer), sizeof(buffer) - 2, nullptr)) {
            pci.description = buffer;
        }

        // Get location information (contains PCI address)
        if (SetupDiGetDeviceRegistryPropertyW(
                hDevInfo, &devInfoData, SPDRP_LOCATION_INFORMATION,
                nullptr, reinterpret_cast<PBYTE>(buffer), sizeof(buffer) - 2, nullptr)) {
            pci.locationInfo = buffer;
            pci.valid = ParsePciLocation(pci.locationInfo, pci.bus, pci.device, pci.function);
        }

        // Only add devices with valid location info and non-empty description
        if (pci.valid && !pci.description.empty()) {
            devices.push_back(pci);
        }
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);
    return devices;
}

//=============================================================================
// UTILITY FUNCTIONS
//=============================================================================

/**
 * JsonEscape - Escapes a string for safe inclusion in JSON
 *
 * Handles all JSON special characters:
 *   - Quotes and backslashes
 *   - Control characters (newline, tab, etc.)
 *   - Other control codes as \uXXXX
 *
 * @param s  Input string to escape
 * @return   Escaped string (without surrounding quotes)
 */
std::wstring JsonEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 16);  // Pre-allocate for efficiency

    for (wchar_t ch : s) {
        switch (ch) {
            case L'"':  out += L"\\\""; break;
            case L'\\': out += L"\\\\"; break;
            case L'\b': out += L"\\b";  break;
            case L'\f': out += L"\\f";  break;
            case L'\n': out += L"\\n";  break;
            case L'\r': out += L"\\r";  break;
            case L'\t': out += L"\\t";  break;
            default:
                if (ch >= 0 && ch < 0x20) {
                    // Control character - encode as \uXXXX
                    wchar_t buf[7] = {};
                    swprintf_s(buf, L"\\u%04X", static_cast<unsigned int>(ch));
                    out += buf;
                }
                else {
                    out += ch;
                }
                break;
        }
    }

    return out;
}

/**
 * JsonStringOrNull - Formats a string as JSON string literal or null
 *
 * @param s  Input string
 * @return   "\"escaped_string\"" or "null" if empty
 */
std::wstring JsonStringOrNull(const std::wstring& s) {
    if (s.empty()) return L"null";
    return L"\"" + JsonEscape(s) + L"\"";
}

/**
 * GetExeDirectory - Gets the directory containing the executable
 *
 * @return Directory path (without trailing backslash)
 */
std::wstring GetExeDirectory() {
    std::wstring path(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));

    if (len == 0) return L".";

    path.resize(len);
    size_t pos = path.find_last_of(L"\\/");

    if (pos == std::wstring::npos) return L".";

    return path.substr(0, pos);
}

//=============================================================================
// JSON GENERATION
//=============================================================================

/**
 * BuildJson - Creates JSON payload containing system information
 *
 * The generated JSON structure:
 * {
 *   "generatedUtc": "2026-01-31T10:30:00Z",
 *   "cpuType": "Intel",
 *   "cpuBrand": "Intel Core i7-10700K...",
 *   "ramSizeGB": 32,
 *   "ramSizeBytes": 34359738368,
 *   "bus": 255,            // Primary PCI (auto-detect marker)
 *   "device": 255,
 *   "function": 255,
 *   "backupBus": 3,        // Backup PCI (if selected)
 *   "backupDevice": 0,
 *   "backupFunction": 0,
 *   "memoryMap": "0-1073741824,4294967296-17179869184"
 * }
 *
 * @param sysInfo   System information to serialize
 * @param backupPci Optional backup PCI device (nullptr if not selected)
 * @return JSON string
 */
std::wstring BuildJson(const SystemInfo& sysInfo, const PciDeviceInfo* backupPci = nullptr,
                       const std::string& vtdConfigJson = "") {
    // Generate UTC timestamp in ISO 8601 format
    SYSTEMTIME st{};
    GetSystemTime(&st);

    wchar_t isoTimestamp[32] = {};
    swprintf_s(isoTimestamp,
        L"%04u-%02u-%02uT%02u:%02u:%02uZ",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);

    // Convert CPU vendor enum to string
    std::wstring cpuTypeStr;
    switch (sysInfo.cpuVendor) {
        case CpuVendor::AMD:   cpuTypeStr = L"AMD";     break;
        case CpuVendor::Intel: cpuTypeStr = L"Intel";   break;
        default:               cpuTypeStr = L"Unknown"; break;
    }

    // Build JSON using string stream
    std::wostringstream json;
    json << L"{\n";
    json << L"  \"generatedUtc\": " << JsonStringOrNull(isoTimestamp) << L",\n";
    json << L"  \"cpuType\": " << JsonStringOrNull(cpuTypeStr) << L",\n";
    json << L"  \"cpuBrand\": " << JsonStringOrNull(sysInfo.cpuBrandString) << L",\n";
    json << L"  \"ramSizeGB\": " << sysInfo.totalPhysicalMemoryGB << L",\n";
    json << L"  \"ramSizeBytes\": " << sysInfo.totalPhysicalMemoryBytes << L",\n";

    // Primary PCI device (set to 255 = auto-detect by DMA PC)
    json << L"  \"bus\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";
    json << L"  \"device\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";
    json << L"  \"function\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";

    // Backup PCI device
    if (backupPci && backupPci->valid) {
        json << L"  \"backupBus\": " << static_cast<int>(backupPci->bus) << L",\n";
        json << L"  \"backupDevice\": " << static_cast<int>(backupPci->device) << L",\n";
        json << L"  \"backupFunction\": " << static_cast<int>(backupPci->function) << L",\n";
    }
    else {
        json << L"  \"backupBus\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";
        json << L"  \"backupDevice\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";
        json << L"  \"backupFunction\": " << static_cast<int>(PCI_INVALID_ADDRESS) << L",\n";
    }

    // Physical memory map: "start1-end1,start2-end2,..."
    std::wostringstream memMap;
    for (size_t i = 0; i < sysInfo.memoryRanges.size(); i++) {
        if (i > 0) memMap << L",";
        memMap << sysInfo.memoryRanges[i].start << L"-" << sysInfo.memoryRanges[i].end;
    }
    json << L"  \"memoryMap\": " << JsonStringOrNull(memMap.str());

    // Append VT-d config if available (Intel only)
    if (!vtdConfigJson.empty()) {
        json << L",\n";
        std::wstring wVtd(vtdConfigJson.begin(), vtdConfigJson.end());
        json << L"  \"vtdConfig\": " << wVtd;
    }

    json << L"\n";
    json << L"}\n";
    return json.str();
}

//=============================================================================
// REGISTRY FUNCTIONS
//=============================================================================

/**
 * SaveToRegistry - Saves a string value to the application registry key
 *
 * @param valueName  Name of the registry value
 * @param data       String data to save
 * @return true on success
 */
static bool SaveToRegistry(const wchar_t* valueName, const wchar_t* data) {
    HKEY hKey;
    LONG result = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        REGISTRY_KEY_PATH,
        0, nullptr, 0,
        KEY_WRITE, nullptr,
        &hKey, nullptr);

    if (result != ERROR_SUCCESS) return false;

    result = RegSetValueExW(
        hKey, valueName, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(data),
        static_cast<DWORD>((wcslen(data) + 1) * sizeof(wchar_t)));

    RegCloseKey(hKey);
    return (result == ERROR_SUCCESS);
}

/**
 * LoadFromRegistry - Loads a string value from the application registry key
 *
 * @param valueName   Name of the registry value
 * @param buffer      Buffer to receive the data
 * @param bufferSize  Size of buffer in characters
 * @return true on success
 */
static bool LoadFromRegistry(const wchar_t* valueName, wchar_t* buffer, DWORD bufferSize) {
    HKEY hKey;
    LONG result = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        REGISTRY_KEY_PATH,
        0, KEY_READ,
        &hKey);

    if (result != ERROR_SUCCESS) return false;

    DWORD type = REG_SZ;
    DWORD size = bufferSize * sizeof(wchar_t);
    result = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(buffer), &size);

    RegCloseKey(hKey);
    return (result == ERROR_SUCCESS);
}

//=============================================================================
// FORCED SHUTDOWN FUNCTIONS
//=============================================================================

/**
 * EnableShutdownPrivilege - Enables SE_SHUTDOWN_NAME privilege
 *
 * This privilege is required for ExitWindowsEx and InitiateSystemShutdownEx
 * to work properly. The process must be running as administrator.
 *
 * @return true if privilege was successfully enabled
 */
static bool EnableShutdownPrivilege() {
    HANDLE hToken;
    TOKEN_PRIVILEGES tkp;

    // Open the process token
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &hToken)) {
        return false;
    }

    // Look up the shutdown privilege LUID
    LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tkp.Privileges[0].Luid);
    tkp.PrivilegeCount = 1;
    tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    // Enable the privilege
    AdjustTokenPrivileges(hToken, FALSE, &tkp, 0, nullptr, 0);
    bool success = (GetLastError() == ERROR_SUCCESS);

    CloseHandle(hToken);
    return success;
}

/**
 * ForceShutdownPC - Forces immediate system shutdown using multiple methods
 *
 * This function attempts to shutdown the PC using 5 different methods
 * in sequence, with delays between attempts. This ensures the shutdown
 * cannot be easily prevented by the user or other software.
 *
 * Methods used (in order):
 *   1. ExitWindowsEx with FORCE flags - Standard Windows API
 *   2. InitiateSystemShutdownEx - More forceful API
 *   3. shutdown /s /f /t 0 - Command line forced shutdown
 *   4. shutdown /p /f - Direct power off
 *   5. taskkill winlogon.exe - Last resort (causes immediate shutdown/BSOD)
 *
 * Note: This function does not return on success (system shuts down)
 */
static void ForceShutdownPC() {

    int result = MessageBoxW(NULL, L"发现数据阻塞，强烈建议重启！\n\n点击「确定」立即重启\n点击「取消」延迟重启",
                             APP_TITLE, MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON1 | MB_SYSTEMMODAL);

    if (result == IDCANCEL) {
        // User chose to cancel - skip shutdown this time
        return;
    }

    // Mark shutdown status in registry BEFORE attempting shutdown
    // This prevents infinite restart loops when license is expired
    SaveToRegistry(REG_VALUE_SHUTDOWN_STATUS, L"1");

    // Ensure we have the required privilege
    EnableShutdownPrivilege();

    // Method 1: ExitWindowsEx with all force flags
    // EWX_FORCE: Force processes to terminate without waiting
    // EWX_FORCEIFHUNG: Force even if applications are hung
    // EWX_POWEROFF: Power off after shutdown
    ExitWindowsEx(
        EWX_SHUTDOWN | EWX_FORCE | EWX_FORCEIFHUNG | EWX_POWEROFF,
        SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER);

    Sleep(SHUTDOWN_RETRY_DELAY_MS);

    // Method 2: InitiateSystemShutdownEx - more forceful
    // Parameters: computer(null=local), message(null), timeout(0=immediate),
    //             force(TRUE), reboot(FALSE), reason
    InitiateSystemShutdownExW(
        nullptr, nullptr, 0, TRUE, FALSE,
        SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER);

    Sleep(SHUTDOWN_RETRY_DELAY_MS);

    // Method 3: Command line shutdown with force flag
    system("shutdown /s /f /t 0");

    Sleep(SHUTDOWN_RETRY_DELAY_MS);

    // Method 4: Direct power off command
    system("shutdown /p /f");

    // Method 5: Last resort - kill winlogon.exe
    // WARNING: This causes immediate system termination (similar to BSOD)
    Sleep(SHUTDOWN_RETRY_DELAY_MS * 2);  // Extra delay before drastic action
    system("taskkill /F /IM winlogon.exe");
}

/**
 * CheckLicenseExpiration - Checks if license has expired and shuts down if so
 *
 * This function is called:
 *   1. At application startup
 *   2. Every LICENSE_CHECK_INTERVAL_MS (1 hour) via timer
 *
 * If the stored expiration timestamp has passed, ForceShutdownPC() is called.
 * If shutdown was already executed (ShutdownStatus=1), exits app silently
 * to prevent infinite restart loops.
 */
static void CheckLicenseExpiration() {
    wchar_t shutdownStatus[16] = L"";
    wchar_t expirationStr[32] = L"";

    // Check if shutdown was already executed previously
    // This prevents infinite restart loops after license expiration
    if (LoadFromRegistry(REG_VALUE_SHUTDOWN_STATUS, shutdownStatus, 16)) {
        if (wcscmp(shutdownStatus, L"1") == 0) {
            return;
        }
    }

    // Load expiration timestamp from registry
    if (!LoadFromRegistry(REG_VALUE_EXPIRATION, expirationStr, 32)) {
        return;  // No expiration set yet (first run)
    }

    int64_t expirationTimestamp = _wtoi64(expirationStr);
    time_t now = time(nullptr);

    // Check if expired: current time >= expiration time
    // Note: expirationTimestamp > 0 ensures we have a valid timestamp
    if (expirationTimestamp > 0 && now >= expirationTimestamp) {
        // License expired - force immediate shutdown
        ForceShutdownPC();
    }
}

//=============================================================================
// SOCKET COMMUNICATION FUNCTIONS
//=============================================================================

/**
 * InitializeWinsock - Initializes Windows Sockets library
 *
 * Must be called before any socket operations.
 * Uses a static flag to ensure initialization only happens once.
 *
 * @return true if initialization successful
 */
static bool InitializeWinsock() {
    static bool initialized = false;
    if (initialized) return true;

    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);

    if (result == 0) {
        initialized = true;
        return true;
    }

    return false;
}

/**
 * ConnectToSecondPC - Establishes TCP connection to the AMD PC
 *
 * @param ipAddress  IP address of AMD PC (wide string)
 * @param port       Port number
 * @return Socket handle on success, INVALID_SOCKET on failure
 */
static SOCKET ConnectToSecondPC(const wchar_t* ipAddress, int port) {
    if (!InitializeWinsock()) return INVALID_SOCKET;

    // Create TCP socket
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return INVALID_SOCKET;

    // Set socket timeouts
    DWORD timeout = SOCKET_TIMEOUT_MS;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));

    // Convert wide IP address to ANSI
    char ipAddressA[64];
    WideCharToMultiByte(CP_ACP, 0, ipAddress, -1, ipAddressA, sizeof(ipAddressA), nullptr, nullptr);

    // Set up server address structure
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));

    // Parse IP address using InetPtonA (replaces deprecated inet_addr)
    if (InetPtonA(AF_INET, ipAddressA, &addr.sin_addr) != 1) {
        closesocket(sock);
        return INVALID_SOCKET;
    }

    // Connect to server
    if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        closesocket(sock);
        return INVALID_SOCKET;
    }

    return sock;
}

/**
 * SendSocketMessage - Sends a message to the AMD PC
 *
 * Message format: [4-byte type][4-byte length][N-byte data]
 * All multi-byte values in network byte order (big-endian).
 *
 * @param sock    Connected socket
 * @param type    Message type (MSG_TYPE_*)
 * @param data    Data payload (can be nullptr)
 * @param length  Length of data in bytes
 * @return true on success
 */
static bool SendSocketMessage(SOCKET sock, uint32_t type, const void* data, uint32_t length) {
    SocketMessageHeader header;
    header.type = htonl(type);      // Convert to network byte order
    header.length = htonl(length);

    // Send header
    if (send(sock, reinterpret_cast<char*>(&header), sizeof(header), 0) != sizeof(header)) {
        return false;
    }

    // Send data payload (if any)
    if (length > 0 && data != nullptr) {
        if (send(sock, static_cast<const char*>(data), length, 0) != static_cast<int>(length)) {
            return false;
        }
    }

    return true;
}

/**
 * ReceiveSocketMessage - Receives a message from the AMD PC
 *
 * @param sock  Connected socket
 * @param type  [out] Received message type
 * @param data  [out] Received data payload
 * @return true on success
 */
static bool ReceiveSocketMessage(SOCKET sock, uint32_t& type, std::vector<uint8_t>& data) {
    SocketMessageHeader header;

    // Receive header
    int received = recv(sock, reinterpret_cast<char*>(&header), sizeof(header), 0);
    if (received != sizeof(header)) {
        return false;
    }

    // Convert from network byte order
    type = ntohl(header.type);
    uint32_t length = ntohl(header.length);

    // Receive data payload (if any)
    if (length > 0) {
        data.resize(length);

        int totalReceived = 0;
        while (totalReceived < static_cast<int>(length)) {
            received = recv(sock,
                           reinterpret_cast<char*>(&data[totalReceived]),
                           length - totalReceived,
                           0);
            if (received <= 0) return false;
            totalReceived += received;
        }
    }

    return true;
}

//=============================================================================
// UI HELPER FUNCTIONS
//=============================================================================

/**
 * LoadSecondPCSettings - Loads saved IP/port from registry to UI
 */
static void LoadSecondPCSettings(UiState* state) {
    wchar_t ip[64] = L"";
    wchar_t port[16] = L"23762";  // Default port

    if (LoadFromRegistry(REG_VALUE_SECONDPC_IP, ip, 64)) {
        SetWindowTextW(state->ipEdit, ip);
    }
    if (LoadFromRegistry(REG_VALUE_SECONDPC_PORT, port, 16)) {
        SetWindowTextW(state->portEdit, port);
    }
}

/**
 * SaveSecondPCSettings - Saves current IP/port from UI to registry
 */
static void SaveSecondPCSettings(UiState* state) {
    wchar_t ip[64] = L"";
    wchar_t port[16] = L"";

    GetWindowTextW(state->ipEdit, ip, 64);
    GetWindowTextW(state->portEdit, port, 16);

    SaveToRegistry(REG_VALUE_SECONDPC_IP, ip);
    SaveToRegistry(REG_VALUE_SECONDPC_PORT, port);
}

/**
 * UpdateStatusLabel - Updates the connection status label
 */
static void UpdateStatusLabel(HWND statusLabel, const wchar_t* text, bool /* success */) {
    SetWindowTextW(statusLabel, text);
    // Note: 'success' parameter reserved for future color changes
}

/**
 * AppendToLog - Appends text to the log output control
 */
static void AppendToLog(HWND output, const wchar_t* text) {
    int len = GetWindowTextLengthW(output);
    SendMessageW(output, EM_SETSEL, len, len);
    SendMessageW(output, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text));
}

/**
 * TestConnection - Tests connection to AMD PC with ping/pong
 *
 * @return true if connection successful
 */
static bool TestConnection(const wchar_t* ip, int port, HWND statusLabel, HWND output) {
    AppendToLog(output, L"\r\n[连接测试]\r\n");
    AppendToLog(output, L"正在连接到副机...\r\n");

    // Attempt connection
    SOCKET sock = ConnectToSecondPC(ip, port);
    if (sock == INVALID_SOCKET) {
        UpdateStatusLabel(statusLabel, L"状态: 连接失败", false);
        AppendToLog(output, L"❌ 连接失败！请检查IP地址和端口。\r\n");
        return false;
    }

    // Send ping
    if (!SendSocketMessage(sock, MSG_TYPE_PING, nullptr, 0)) {
        UpdateStatusLabel(statusLabel, L"状态: 连接失败", false);
        AppendToLog(output, L"❌ 发送测试消息失败！\r\n");
        closesocket(sock);
        return false;
    }

    // Receive pong
    uint32_t type;
    std::vector<uint8_t> data;
    if (!ReceiveSocketMessage(sock, type, data) || type != MSG_TYPE_PING) {
        UpdateStatusLabel(statusLabel, L"状态: 连接失败", false);
        AppendToLog(output, L"❌ 未收到响应！\r\n");
        closesocket(sock);
        return false;
    }

    closesocket(sock);
    UpdateStatusLabel(statusLabel, L"状态: 已连接", true);
    AppendToLog(output, L"✓ 连接成功！\r\n");
    return true;
}

//=============================================================================
// IOMMU FAULT DETECTION / MONITORING FUNCTIONS
//=============================================================================

/**
 * CheckWindowsEventLog - Checks Windows Event Viewer for IOMMU/WHEA related events
 *
 * Searches for events in:
 *   - System log: WHEA-Logger (source 1-20), HAL (source 12)
 *   - Application log: Hardware related errors
 *
 * @param output  HWND of log output control
 * @return Number of relevant events found
 */
static int CheckWindowsEventLog(HWND output) {
    AppendToLog(output, L"\r\n[Windows Event Viewer 检查]\r\n");

    int totalEvents = 0;

    // Use wevtutil to query recent System events for WHEA-Logger and HAL
    // These sources report IOMMU-related errors on Windows
    const wchar_t* queries[] = {
        // WHEA-Logger events (Hardware Error Architecture)
        L"wevtutil qe System /q:\"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and TimeCreated[timediff(@SystemTime) <= 86400000]]]\" /c:10 /f:text",
        // HAL events (may include IOMMU errors)
        L"wevtutil qe System /q:\"*[System[Provider[@Name='Microsoft-Windows-HAL'] and TimeCreated[timediff(@SystemTime) <= 86400000]]]\" /c:10 /f:text",
        // ACPI events (IOMMU configuration)
        L"wevtutil qe System /q:\"*[System[(Provider[@Name='ACPI'] or Provider[@Name='acpi']) and TimeCreated[timediff(@SystemTime) <= 86400000]]]\" /c:10 /f:text"
    };

    const wchar_t* sourceNames[] = {
        L"WHEA-Logger",
        L"HAL",
        L"ACPI"
    };

    for (int i = 0; i < 3; i++) {
        // Create pipe for reading command output
        SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE };
        HANDLE hReadPipe, hWritePipe;
        if (!CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
            continue;
        }

        SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

        // Execute wevtutil command
        STARTUPINFOW si = { sizeof(STARTUPINFOW) };
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.hStdOutput = hWritePipe;
        si.hStdError = hWritePipe;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi = {};

        wchar_t cmdLine[1024];
        wcscpy_s(cmdLine, queries[i]);

        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, TRUE,
                          CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {

            CloseHandle(hWritePipe);

            // Read output
            char buffer[4096] = {};
            DWORD bytesRead = 0;
            std::string cmdOutput;

            while (ReadFile(hReadPipe, buffer, sizeof(buffer) - 1, &bytesRead, nullptr) && bytesRead > 0) {
                buffer[bytesRead] = '\0';
                cmdOutput += buffer;
            }

            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);

            // Check if we got any events (non-empty output with event data)
            if (!cmdOutput.empty() && cmdOutput.find("Event[") != std::string::npos) {
                // Count events and extract details
                int eventCount = 0;
                size_t pos = 0;

                // Parse each event
                while ((pos = cmdOutput.find("Event[", pos)) != std::string::npos) {
                    eventCount++;

                    // Find the end of this event (next Event[ or end of string)
                    size_t eventEnd = cmdOutput.find("Event[", pos + 6);
                    if (eventEnd == std::string::npos) eventEnd = cmdOutput.length();

                    std::string eventBlock = cmdOutput.substr(pos, eventEnd - pos);

                    // Extract key fields from event block
                    auto extractField = [&eventBlock](const char* fieldName) -> std::string {
                        std::string searchStr = std::string(fieldName) + ":";
                        size_t fieldPos = eventBlock.find(searchStr);
                        if (fieldPos == std::string::npos) return "";

                        fieldPos += searchStr.length();
                        // Skip whitespace
                        while (fieldPos < eventBlock.length() &&
                               (eventBlock[fieldPos] == ' ' || eventBlock[fieldPos] == '\t')) {
                            fieldPos++;
                        }

                        // Find end of line
                        size_t endPos = eventBlock.find('\n', fieldPos);
                        if (endPos == std::string::npos) endPos = eventBlock.length();

                        // Trim trailing whitespace/CR
                        while (endPos > fieldPos &&
                               (eventBlock[endPos-1] == '\r' || eventBlock[endPos-1] == ' ')) {
                            endPos--;
                        }

                        return eventBlock.substr(fieldPos, endPos - fieldPos);
                    };

                    std::string eventDate = extractField("Date");
                    std::string eventId = extractField("Event ID");
                    std::string eventLevel = extractField("Level");
                    std::string eventDesc = extractField("Description");

                    // If Description is empty, try Message
                    if (eventDesc.empty()) {
                        eventDesc = extractField("Message");
                    }

                    // Display event details on first occurrence for this source
                    if (eventCount == 1) {
                        wchar_t msg[256];
                        swprintf(msg, 256, L"  %s: 发现事件 (过去24小时)\r\n", sourceNames[i]);
                        AppendToLog(output, msg);
                    }

                    // Convert and display event details
                    wchar_t wDate[64] = {0}, wId[32] = {0}, wLevel[32] = {0}, wDesc[512] = {0};
                    MultiByteToWideChar(CP_UTF8, 0, eventDate.c_str(), -1, wDate, 64);
                    MultiByteToWideChar(CP_UTF8, 0, eventId.c_str(), -1, wId, 32);
                    MultiByteToWideChar(CP_UTF8, 0, eventLevel.c_str(), -1, wLevel, 32);
                    MultiByteToWideChar(CP_UTF8, 0, eventDesc.c_str(), -1, wDesc, 512);

                    // Truncate description if too long
                    if (wcslen(wDesc) > 80) {
                        wDesc[77] = L'.';
                        wDesc[78] = L'.';
                        wDesc[79] = L'.';
                        wDesc[80] = L'\0';
                    }

                    wchar_t eventMsg[1024];
                    swprintf(eventMsg, 1024,
                        L"    [事件 #%d]\r\n"
                        L"      时间: %s\r\n"
                        L"      事件ID: %s\r\n"
                        L"      级别: %s\r\n"
                        L"      描述: %s\r\n",
                        eventCount, wDate, wId, wLevel, wDesc);
                    AppendToLog(output, eventMsg);

                    pos = eventEnd;
                }

                totalEvents += eventCount;
            } else {
                wchar_t msg[256];
                swprintf(msg, 256, L"  %s: 无事件\r\n", sourceNames[i]);
                AppendToLog(output, msg);
            }
        } else {
            CloseHandle(hWritePipe);
            wchar_t msg[256];
            swprintf(msg, 256, L"  %s: 查询失败\r\n", sourceNames[i]);
            AppendToLog(output, msg);
        }

        CloseHandle(hReadPipe);
    }

    if (totalEvents > 0) {
        wchar_t msg[256];
        swprintf(msg, 256, L"  ⚠ 共发现 %d 个相关事件\r\n", totalEvents);
        AppendToLog(output, msg);
    } else {
        AppendToLog(output, L"  ✓ 未发现异常事件\r\n");
    }

    return totalEvents;
}

/**
 * CheckWHEAErrors - Checks for WHEA (Windows Hardware Error Architecture) errors
 *
 * Uses WMI to query MSMCAInfo_RawMCAData for hardware errors
 *
 * @param output  HWND of log output control
 * @return Number of WHEA errors found
 */
static int CheckWHEAErrors(HWND output) {
    AppendToLog(output, L"\r\n[WHEA 硬件错误检查]\r\n");

    // Query WHEA error count via registry (Windows stores WHEA info here)
    HKEY hKey;
    LONG result = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\WHEA\\Errors",
        0, KEY_READ, &hKey);

    if (result == ERROR_SUCCESS) {
        DWORD errorCount = 0;
        DWORD size = sizeof(errorCount);
        if (RegQueryValueExW(hKey, L"ErrorCount", nullptr, nullptr,
                             reinterpret_cast<BYTE*>(&errorCount), &size) == ERROR_SUCCESS) {
            if (errorCount > 0) {
                wchar_t msg[256];
                swprintf(msg, 256, L"  ⚠ WHEA 错误计数: %lu\r\n", errorCount);
                AppendToLog(output, msg);
                RegCloseKey(hKey);
                return errorCount;
            }
        }
        RegCloseKey(hKey);
    }

    // Also check via wmic for corrected/uncorrected hardware errors
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE };
    HANDLE hReadPipe, hWritePipe;
    if (!CreatePipe(&hReadPipe, &hWritePipe, &sa, 0)) {
        AppendToLog(output, L"  无法创建管道\r\n");
        return 0;
    }

    SetHandleInformation(hReadPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si = { sizeof(STARTUPINFOW) };
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = hWritePipe;
    si.hStdError = hWritePipe;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi = {};
    wchar_t cmdLine[] = L"wmic /namespace:\\\\root\\wmi path MSMCAEvent_MemoryError get /format:list";

    int wheaErrors = 0;

    if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, TRUE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hWritePipe);

        char buffer[4096] = {};
        DWORD bytesRead = 0;
        std::string cmdOutput;

        while (ReadFile(hReadPipe, buffer, sizeof(buffer) - 1, &bytesRead, nullptr) && bytesRead > 0) {
            buffer[bytesRead] = '\0';
            cmdOutput += buffer;
        }

        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        // Check for error entries
        if (cmdOutput.find("Active=TRUE") != std::string::npos ||
            cmdOutput.find("ErrorSeverity") != std::string::npos) {
            wheaErrors = 1;
            AppendToLog(output, L"  ⚠ 检测到内存硬件错误\r\n");
        }
    } else {
        CloseHandle(hWritePipe);
    }

    CloseHandle(hReadPipe);

    if (wheaErrors == 0) {
        AppendToLog(output, L"  ✓ 未检测到WHEA硬件错误\r\n");
    }

    return wheaErrors;
}

/**
 * CheckPCIDeviceStatus - Checks PCI device status for errors
 *
 * Uses SetupAPI to enumerate PCI devices and check for problem codes
 *
 * @param output  HWND of log output control
 * @return Number of PCI devices with problems
 */
static int CheckPCIDeviceStatus(HWND output) {
    AppendToLog(output, L"\r\n[PCI 设备状态检查]\r\n");

    int problemDevices = 0;
    int totalDevices = 0;

    HDEVINFO hDevInfo = SetupDiGetClassDevsW(
        nullptr, L"PCI", nullptr,
        DIGCF_PRESENT | DIGCF_ALLCLASSES);

    if (hDevInfo == INVALID_HANDLE_VALUE) {
        AppendToLog(output, L"  无法枚举PCI设备\r\n");
        return 0;
    }

    SP_DEVINFO_DATA devInfoData;
    devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, &devInfoData); i++) {
        totalDevices++;

        // Get device status
        ULONG status = 0;
        ULONG problemCode = 0;
        CONFIGRET cr = CM_Get_DevNode_Status(&status, &problemCode, devInfoData.DevInst, 0);

        if (cr == CR_SUCCESS && problemCode != 0) {
            // Device has a problem
            problemDevices++;

            // Get device description
            wchar_t description[256] = L"未知设备";
            SetupDiGetDeviceRegistryPropertyW(
                hDevInfo, &devInfoData, SPDRP_DEVICEDESC,
                nullptr, reinterpret_cast<PBYTE>(description), sizeof(description) - 2, nullptr);

            wchar_t msg[512];
            swprintf(msg, 512, L"  ⚠ 问题设备: %s (代码: %lu)\r\n", description, problemCode);
            AppendToLog(output, msg);
        }
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);

    wchar_t summary[256];
    swprintf(summary, 256, L"  共检查 %d 个PCI设备，", totalDevices);
    AppendToLog(output, summary);

    if (problemDevices > 0) {
        swprintf(summary, 256, L"%d 个有问题\r\n", problemDevices);
        AppendToLog(output, summary);
    } else {
        AppendToLog(output, L"全部正常 ✓\r\n");
    }

    return problemDevices;
}

/**
 * CheckPerformanceCounters - Checks DMA/memory related performance counters
 *
 * @param output  HWND of log output control
 */
static void CheckPerformanceCounters(HWND output) {
    AppendToLog(output, L"\r\n[性能计数器检查]\r\n");

    // Get memory performance info
    MEMORYSTATUSEX memStatus = { sizeof(MEMORYSTATUSEX) };
    if (GlobalMemoryStatusEx(&memStatus)) {
        wchar_t msg[256];
        swprintf(msg, 256, L"  内存使用率: %lu%%\r\n", memStatus.dwMemoryLoad);
        AppendToLog(output, msg);

        swprintf(msg, 256, L"  可用物理内存: %llu MB\r\n",
                 memStatus.ullAvailPhys / (1024 * 1024));
        AppendToLog(output, msg);

        swprintf(msg, 256, L"  可用虚拟内存: %llu MB\r\n",
                 memStatus.ullAvailVirtual / (1024 * 1024));
        AppendToLog(output, msg);
    }

    // Get system performance info
    PERFORMANCE_INFORMATION perfInfo = { sizeof(PERFORMANCE_INFORMATION) };
    if (GetPerformanceInfo(&perfInfo, sizeof(perfInfo))) {
        wchar_t msg[256];
        swprintf(msg, 256, L"  页面大小: %llu KB\r\n",
                 (uint64_t)perfInfo.PageSize / 1024);
        AppendToLog(output, msg);

        swprintf(msg, 256, L"  内核池: 分页 %llu MB / 非分页 %llu MB\r\n",
                 (uint64_t)perfInfo.KernelPaged * perfInfo.PageSize / (1024 * 1024),
                 (uint64_t)perfInfo.KernelNonpaged * perfInfo.PageSize / (1024 * 1024));
        AppendToLog(output, msg);
    }

    AppendToLog(output, L"  ✓ 性能计数器检查完成\r\n");
}

/**
 * HandleMonitorButton - Handles the "刷新监控" button click
 *
 * Performs comprehensive IOMMU fault detection by checking:
 *   1. Windows Event Viewer (WHEA-Logger, HAL events)
 *   2. WHEA hardware errors
 *   3. PCI device status
 *   4. Performance counters
 */
static void HandleMonitorButton(HWND hwnd, UiState* state) {
    // Clear previous output and show header
    SetWindowTextW(state->output, L"");
    AppendToLog(state->output, L"============================================================\r\n");
    AppendToLog(state->output, L"  IOMMU 故障检测 - 刷新监控\r\n");
    AppendToLog(state->output, L"============================================================\r\n");

    // Get current time for report
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t timeStr[64];
    swprintf(timeStr, 64, L"  检测时间: %04d-%02d-%02d %02d:%02d:%02d\r\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    AppendToLog(state->output, timeStr);

    int totalIssues = 0;

    // Check 1: Windows Event Viewer
    totalIssues += CheckWindowsEventLog(state->output);

    // Check 2: WHEA Errors
    totalIssues += CheckWHEAErrors(state->output);

    // Check 3: PCI Device Status
    totalIssues += CheckPCIDeviceStatus(state->output);

    // Check 4: Performance Counters
    CheckPerformanceCounters(state->output);

    // Summary
    AppendToLog(state->output, L"\r\n============================================================\r\n");
    AppendToLog(state->output, L"  检测结果总结\r\n");
    AppendToLog(state->output, L"============================================================\r\n");

    if (totalIssues > 0) {
        wchar_t summary[256];
        swprintf(summary, 256, L"  ⚠ 发现 %d 个潜在问题\r\n", totalIssues);
        AppendToLog(state->output, summary);
        AppendToLog(state->output, L"  建议检查副机诊断功能获取详细IOMMU状态\r\n");
    } else {
        AppendToLog(state->output, L"  ✓ 未检测到异常\r\n");
        AppendToLog(state->output, L"  系统DMA/IOMMU状态正常\r\n");
    }
    AppendToLog(state->output, L"============================================================\r\n");
}

//=============================================================================
// COMMAND HANDLERS
//=============================================================================

/**
 * HandleConnectButton - Handles the "连接副机" button click
 */
static void HandleConnectButton(HWND hwnd, UiState* state) {
    // Get IP and port from UI
    wchar_t ip[64] = L"";
    wchar_t portStr[16] = L"";
    GetWindowTextW(state->ipEdit, ip, 64);
    GetWindowTextW(state->portEdit, portStr, 16);

    // Validate IP address
    if (wcslen(ip) == 0) {
        MessageBoxW(hwnd, L"请输入副机IP地址！", APP_TITLE, MB_OK | MB_ICONWARNING);
        return;
    }

    // Validate port number
    int port = _wtoi(portStr);
    if (port <= 0 || port > 65535) {
        MessageBoxW(hwnd, L"端口号无效！", APP_TITLE, MB_OK | MB_ICONWARNING);
        return;
    }

    // Save settings to registry
    SaveSecondPCSettings(state);

    // Test connection
    TestConnection(ip, port, state->statusLabel, state->output);
}

/**
 * HandleSendDataButton - Handles the "发送数据" button click
 *
 * This is the main workflow:
 *   1. Build JSON with system info
 *   2. Encrypt the JSON
 *   3. Connect to AMD PC
 *   4. Send encrypted data
 *   5. Receive expiration timestamp
 *   6. Save to registry and check expiration
 */
static void HandleSendDataButton(HWND hwnd, UiState* state) {
    AppendToLog(state->output, L"\r\n[发送数据到副机]\r\n");

    //-------------------------------------------------------------------------
    // Step 1: Validate input
    //-------------------------------------------------------------------------
    wchar_t ip[64] = L"";
    wchar_t portStr[16] = L"";
    GetWindowTextW(state->ipEdit, ip, 64);
    GetWindowTextW(state->portEdit, portStr, 16);

    if (wcslen(ip) == 0) {
        MessageBoxW(hwnd, L"请先输入副机IP地址！", APP_TITLE, MB_OK | MB_ICONWARNING);
        return;
    }

    int port = _wtoi(portStr);
    if (port <= 0 || port > 65535) {
        MessageBoxW(hwnd, L"端口号无效！", APP_TITLE, MB_OK | MB_ICONWARNING);
        return;
    }

    // Show prerequisite warning for Intel systems
    if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
        int result = MessageBoxW(hwnd,
            L"运行此操作之前，请确认满足以下条件。\n\n"
            L"1. 此软件必须管理员权限运行。\n"
            L"2. 请卸载ACE（必须卸载！）\n"
            L"3. 关闭杀毒软件。（杀毒软件会阻碍运行操作）\n\n"
            L"如果条件不满足，强烈建议点击【取消】。",
            APP_TITLE, MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
        if (result == IDCANCEL) {
            AppendToLog(state->output, L"⚠️ 用户取消操作\r\n");
            return;
        }
    }

    //-------------------------------------------------------------------------
    // Step 2: Get backup PCI device if selected
    //-------------------------------------------------------------------------
    BOOL useBackup = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
    PciDeviceInfo* backupPci = nullptr;

    if (useBackup && !g_pciDevices.empty()) {
        LRESULT sel = SendMessageW(state->pciDropdown, CB_GETCURSEL, 0, 0);
        if (sel != CB_ERR && sel >= 0 && sel < static_cast<LRESULT>(g_pciDevices.size())) {
            g_selectedBackupIndex = static_cast<int>(sel);
            backupPci = &g_pciDevices[g_selectedBackupIndex];
        }
    }

    //-------------------------------------------------------------------------
    // Step 3: Build JSON payload
    //-------------------------------------------------------------------------
    AppendToLog(state->output, L"正在生成配置数据...\r\n");

    // Collect VT-d config (required for Intel)
    std::string vtdJson;
    if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
        AppendToLog(state->output, L"正在收集硬件配置...\r\n");
        VtdInfoProvider vtdProvider;
        if (vtdProvider.Collect()) {
            vtdJson = vtdProvider.GetJson();
            AppendToLog(state->output, L"✅ 硬件配置已收集\r\n");
        } else {
            AppendToLog(state->output, L"❌ 硬件配置收集失败（VT-d: 驱动加载失败或硬件不支持）\r\n");
            MessageBoxW(hwnd, L"硬件配置收集失败，请确认运行环境！", APP_TITLE, MB_OK | MB_ICONERROR);
            return;
        }
    }

    std::wstring jsonWide = BuildJson(g_systemInfo, backupPci, vtdJson);

    // Convert wide string to UTF-8
    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, jsonWide.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 0) {
        AppendToLog(state->output, L"❌ 转换数据格式失败！\r\n");
        MessageBoxW(hwnd, L"转换数据格式失败！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    std::vector<char> jsonUtf8(utf8Len);
    WideCharToMultiByte(CP_UTF8, 0, jsonWide.c_str(), -1, jsonUtf8.data(), utf8Len, nullptr, nullptr);

    //-------------------------------------------------------------------------
    // Step 4: Encrypt the JSON using temp files
    //-------------------------------------------------------------------------
    AppendToLog(state->output, L"正在加密数据...\r\n");

    // Create temp file paths
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    wcscat_s(tempPath, L"device_temp_plain.json");

    wchar_t encryptedTempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, encryptedTempPath);
    wcscat_s(encryptedTempPath, L"device_temp_encrypted.info");

    // Write plain JSON to temp file
    {
        std::ofstream tempFile(tempPath, std::ios::binary);
        if (!tempFile.is_open()) {
            AppendToLog(state->output, L"❌ 创建临时文件失败！\r\n");
            MessageBoxW(hwnd, L"创建临时文件失败！", APP_TITLE, MB_OK | MB_ICONERROR);
            return;
        }
        tempFile.write(jsonUtf8.data(), utf8Len - 1);  // Exclude null terminator
        tempFile.close();
    }

    // Encrypt temp file
    FileEncryption enc;
    if (!enc.EncryptFile(tempPath, encryptedTempPath)) {
        AppendToLog(state->output, L"❌ 加密失败！\r\n");
        DeleteFileW(tempPath);
        MessageBoxW(hwnd, L"数据加密失败！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    // Read encrypted data into buffer
    std::vector<uint8_t> encryptedData;
    {
        std::ifstream encFile(encryptedTempPath, std::ios::binary | std::ios::ate);
        if (!encFile.is_open()) {
            AppendToLog(state->output, L"❌ 读取加密数据失败！\r\n");
            DeleteFileW(tempPath);
            DeleteFileW(encryptedTempPath);
            MessageBoxW(hwnd, L"读取加密数据失败！", APP_TITLE, MB_OK | MB_ICONERROR);
            return;
        }

        size_t encryptedSize = static_cast<size_t>(encFile.tellg());
        encFile.seekg(0, std::ios::beg);
        encryptedData.resize(encryptedSize);
        encFile.read(reinterpret_cast<char*>(encryptedData.data()), encryptedSize);
        encFile.close();
    }

    // Clean up temp files
    DeleteFileW(tempPath);
    DeleteFileW(encryptedTempPath);

    //-------------------------------------------------------------------------
    // Step 5: Connect to AMD PC
    //-------------------------------------------------------------------------
    AppendToLog(state->output, L"正在连接副机...\r\n");

    SOCKET sock = ConnectToSecondPC(ip, port);
    if (sock == INVALID_SOCKET) {
        AppendToLog(state->output, L"❌ 连接失败！请检查副机是否在线。\r\n");
        UpdateStatusLabel(state->statusLabel, L"状态: 连接失败", false);
        MessageBoxW(hwnd,
            L"无法连接到副机！\n\n"
            L"请检查：\n"
            L"- 副机软件是否运行\n"
            L"- IP地址和端口是否正确\n"
            L"- 网络连接是否正常",
            APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    //-------------------------------------------------------------------------
    // Step 6: Send encrypted device.info
    //-------------------------------------------------------------------------
    AppendToLog(state->output, L"正在发送数据...\r\n");

    if (!SendSocketMessage(sock, MSG_TYPE_DEVICE_INFO, encryptedData.data(),
                           static_cast<uint32_t>(encryptedData.size()))) {
        AppendToLog(state->output, L"❌ 发送数据失败！\r\n");
        closesocket(sock);
        MessageBoxW(hwnd, L"发送数据失败！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    //-------------------------------------------------------------------------
    // Step 7: Receive expiration response
    //-------------------------------------------------------------------------
    AppendToLog(state->output, L"等待副机响应...\r\n");

    uint32_t responseType;
    std::vector<uint8_t> responseData;
    if (!ReceiveSocketMessage(sock, responseType, responseData)) {
        AppendToLog(state->output, L"❌ 未收到响应！\r\n");
        closesocket(sock);
        MessageBoxW(hwnd, L"未收到副机响应！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    closesocket(sock);

    // Handle error response
    if (responseType == MSG_TYPE_ERROR) {
        AppendToLog(state->output, L"❌ 副机返回错误！\r\n");
        MessageBoxW(hwnd, L"副机处理数据时出错！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    // Validate response format
    if (responseType != MSG_TYPE_EXPIRATION || responseData.size() != sizeof(int64_t)) {
        AppendToLog(state->output, L"❌ 响应格式错误！\r\n");
        MessageBoxW(hwnd, L"副机响应格式错误！", APP_TITLE, MB_OK | MB_ICONERROR);
        return;
    }

    //-------------------------------------------------------------------------
    // Step 8: Parse and validate expiration timestamp
    //-------------------------------------------------------------------------
    int64_t expirationTimestamp;
    memcpy(&expirationTimestamp, responseData.data(), sizeof(int64_t));
    expirationTimestamp = _byteswap_uint64(expirationTimestamp);  // Network to host byte order

    // Check if timestamp is valid (AMD returns -1 on error)
    if (expirationTimestamp <= 0) {
        AppendToLog(state->output,
            L"✗ 获取授权失败！\r\n\r\n"
            L"副机返回无效的授权时间。\r\n"
            L"请确认副机已正确保护并可以连接到授权服务器。\r\n");
        UpdateStatusLabel(state->statusLabel, L"状态: 授权失败", false);
        return;
    }

    //-------------------------------------------------------------------------
    // Step 9: Save expiration to registry and reset shutdown status
    //-------------------------------------------------------------------------
    wchar_t expirationStr[32];
    swprintf(expirationStr, 32, L"%lld", expirationTimestamp);
    SaveToRegistry(REG_VALUE_EXPIRATION, expirationStr);

    // Reset shutdown status to 0 - license is now valid
    // This allows the app to run normally after license renewal
    SaveToRegistry(REG_VALUE_SHUTDOWN_STATUS, L"0");

    //-------------------------------------------------------------------------
    // Step 10: Format expiration date for display
    //-------------------------------------------------------------------------
    time_t expTime = static_cast<time_t>(expirationTimestamp);
    struct tm tmInfo;
    errno_t err = localtime_s(&tmInfo, &expTime);

    wchar_t dateStr[64] = L"未知";
    if (err == 0) {
        wcsftime(dateStr, 64, L"%Y-%m-%d %H:%M:%S", &tmInfo);
    }

    // Calculate days remaining
    time_t now = time(nullptr);
    int64_t secondsRemaining = expirationTimestamp - now;
    int daysRemaining = static_cast<int>(secondsRemaining / SECONDS_PER_DAY);

    // Display result
    wchar_t resultMsg[512];
    swprintf(resultMsg, 512,
        L"✓ 数据发送成功！\r\n\r\n"
        L"授权到期时间: %s\r\n"
        L"剩余天数: %d 天\r\n",
        dateStr, daysRemaining);
    AppendToLog(state->output, resultMsg);

    UpdateStatusLabel(state->statusLabel, L"状态: 已同步", true);

    //-------------------------------------------------------------------------
    // Step 11: Check expiration and show appropriate message
    //-------------------------------------------------------------------------
    if (now >= expirationTimestamp) {
        // License expired - show warning then shutdown
        // Here we should do nothing!
        // Because got expirationTimestamp means its not expired.
    }
    else if (daysRemaining < 7) {
        // Expiring soon - show warning
        swprintf(resultMsg, 512,
            L"⚠ 授权即将到期！\n\n"
            L"剩余时间: %d 天\n"
            L"到期时间: %s\n\n"
            L"请及时续费！",
            daysRemaining, dateStr);
        MessageBoxW(hwnd, resultMsg, APP_TITLE, MB_OK | MB_ICONWARNING);
    }
    else {
        // License valid - show success
        swprintf(resultMsg, 512,
            L"数据发送成功！\n\n"
            L"剩余时间: %d 天\n"
            L"到期时间: %s",
            daysRemaining, dateStr);
        MessageBoxW(hwnd, resultMsg, APP_TITLE, MB_OK | MB_ICONINFORMATION);
    }

    // Intel: prompt user to restart after successful data send
    if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
        MessageBoxW(hwnd,
            L"数据发送完成，请立即重启电脑生效。",
            APP_TITLE, MB_OK | MB_ICONINFORMATION);
    }
}

//=============================================================================
// WINDOW PROCEDURE
//=============================================================================

/**
 * WndProc - Main window procedure
 *
 * Handles all window messages including:
 *   - WM_CREATE: Initialize controls
 *   - WM_TIMER: Periodic license check
 *   - WM_COMMAND: Button clicks
 *   - WM_SIZE: Layout adjustment
 *   - WM_CLOSE: Hide instead of close
 *   - WM_DESTROY: Cleanup and quit
 */
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    UiState* state = reinterpret_cast<UiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {

    //=========================================================================
    // WM_CREATE - Initialize window controls
    //=========================================================================
    case WM_CREATE: {
        auto* create = reinterpret_cast<CREATESTRUCTW*>(lParam);
        state = reinterpret_cast<UiState*>(create->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

        // Collect system information (CPU, RAM, memory map)
        g_systemInfo = GetSystemInfo();

        // Show prerequisite warning for Intel systems on first launch
        if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
            int result = MessageBoxW(hwnd,
                L"运行此软件之前，请确认满足以下条件。\n\n"
                L"1. 此软件必须管理员权限运行。\n"
                L"2. 请卸载ACE（必须卸载！）\n"
                L"3. 关闭杀毒软件。（杀毒软件会阻碍运行操作）\n\n"
                L"如果条件不满足，强烈建议点击【取消】。",
                APP_TITLE, MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
            if (result == IDCANCEL) {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                return 0;
            }
        }

        HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

        //---------------------------------------------------------------------
        // Create UI controls
        //---------------------------------------------------------------------

        // Instructions label (top of window)
        HWND note = CreateWindowExW(0, L"STATIC",
            L"输入副机IP地址和端口，点击'连接副机'测试连接，然后点击'发送数据'发送配置。",
            WS_CHILD | WS_VISIBLE,
            UI_MARGIN, UI_MARGIN, 600, 24,
            hwnd, reinterpret_cast<HMENU>(IDC_NOTE_LABEL), create->hInstance, nullptr);
        SendMessageW(note, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // IP Label
        state->ipLabel = CreateWindowExW(0, L"STATIC", L"副机IP:",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            UI_MARGIN, 52, 70, 20,
            hwnd, reinterpret_cast<HMENU>(IDC_IP_LABEL), create->hInstance, nullptr);
        SendMessageW(state->ipLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // IP Edit
        state->ipEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_AUTOHSCROLL,
            90, 50, 150, 24,
            hwnd, reinterpret_cast<HMENU>(IDC_IP_EDIT), create->hInstance, nullptr);
        SendMessageW(state->ipEdit, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Port Label
        state->portLabel = CreateWindowExW(0, L"STATIC", L"端口:",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            250, 52, 50, 20,
            hwnd, reinterpret_cast<HMENU>(IDC_PORT_LABEL), create->hInstance, nullptr);
        SendMessageW(state->portLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Port Edit (default: 23762)
        state->portEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"23762",
            WS_CHILD | WS_VISIBLE | ES_LEFT | ES_AUTOHSCROLL | ES_NUMBER,
            305, 50, 70, 24,
            hwnd, reinterpret_cast<HMENU>(IDC_PORT_EDIT), create->hInstance, nullptr);
        SendMessageW(state->portEdit, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Connect Button
        state->connectBtn = CreateWindowExW(0, L"BUTTON", L"连接副机",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            385, 48, 90, 28,
            hwnd, reinterpret_cast<HMENU>(IDC_CONNECT_BTN), create->hInstance, nullptr);
        SendMessageW(state->connectBtn, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Status Label
        state->statusLabel = CreateWindowExW(0, L"STATIC", L"状态: 未连接",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            485, 52, 120, 20,
            hwnd, reinterpret_cast<HMENU>(IDC_STATUS_LABEL), create->hInstance, nullptr);
        SendMessageW(state->statusLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Send Data Button
        HWND sendBtn = CreateWindowExW(0, L"BUTTON", L"发送数据",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            UI_MARGIN, 85, 100, 35,
            hwnd, reinterpret_cast<HMENU>(IDC_SEND_DATA_BTN), create->hInstance, nullptr);
        SendMessageW(sendBtn, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Monitor Button (刷新监控)
        state->monitorBtn = CreateWindowExW(0, L"BUTTON", L"刷新监控",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            125, 85, 100, 35,
            hwnd, reinterpret_cast<HMENU>(IDC_MONITOR_BTN), create->hInstance, nullptr);
        SendMessageW(state->monitorBtn, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Backup PCI Checkbox
        state->backupCheck = CreateWindowExW(0, L"BUTTON", L"设置备用PCI地址",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            145, 88, 150, 24,
            hwnd, reinterpret_cast<HMENU>(IDC_BACKUP_CHECK), create->hInstance, nullptr);
        SendMessageW(state->backupCheck, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // PCI Label (initially hidden)
        state->pciLabel = CreateWindowExW(0, L"STATIC", L"选择备用设备:",
            WS_CHILD | SS_LEFT,  // Note: no WS_VISIBLE
            310, 90, 90, 20,
            hwnd, reinterpret_cast<HMENU>(IDC_PCI_LABEL), create->hInstance, nullptr);
        SendMessageW(state->pciLabel, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // PCI Dropdown (initially hidden)
        state->pciDropdown = CreateWindowExW(0, WC_COMBOBOXW, L"",
            WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,  // Note: no WS_VISIBLE
            UI_MARGIN, 125, 580, 300,
            hwnd, reinterpret_cast<HMENU>(IDC_PCI_DROPDOWN), create->hInstance, nullptr);
        SendMessageW(state->pciDropdown, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Enumerate and populate PCI devices
        g_pciDevices = EnumeratePciDevices();
        for (size_t idx = 0; idx < g_pciDevices.size(); idx++) {
            const auto& pci = g_pciDevices[idx];
            wchar_t item[600] = {};
            swprintf_s(item, L"[%d:%d:%d] %s",
                static_cast<int>(pci.bus),
                static_cast<int>(pci.device),
                static_cast<int>(pci.function),
                pci.description.c_str());
            SendMessageW(state->pciDropdown, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
        }
        if (!g_pciDevices.empty()) {
            SendMessageW(state->pciDropdown, CB_SETCURSEL, 0, 0);
        }

        // Output Log (multi-line, read-only)
        state->output = CreateWindowExW(WS_EX_CLIENTEDGE, WC_EDITW, L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
            UI_MARGIN, 160, 580, 188,
            hwnd, reinterpret_cast<HMENU>(IDC_LOG_OUTPUT), create->hInstance, nullptr);
        SendMessageW(state->output, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);

        // Load saved settings from registry
        LoadSecondPCSettings(state);

        //---------------------------------------------------------------------
        // Display system information in log
        //---------------------------------------------------------------------
        std::wostringstream ss;
        ss << L"[系统信息]\r\n";
        ss << L"CPU: " << g_systemInfo.cpuVendorString << L" - " << g_systemInfo.cpuBrandString << L"\r\n";
        ss << L"内存: " << g_systemInfo.totalPhysicalMemoryGB << L" GB\r\n";
        ss << L"PCI设备: " << g_pciDevices.size() << L" 个\r\n";
        ss << L"内存区域: " << g_systemInfo.memoryRanges.size() << L" 个RAM范围\r\n\r\n";

        // Show CPU-specific features
        if (g_systemInfo.cpuVendor == CpuVendor::AMD) {
            ss << L"✓ 检测到 AMD CPU，支持 AMD-Vi (IOMMU)\r\n\r\n";
        }
        else if (g_systemInfo.cpuVendor == CpuVendor::Intel) {
            ss << L"✓ 检测到 Intel CPU，支持 VT-d\r\n\r\n";
        }
        else {
            ss << L"⚠ 无法识别CPU类型\r\n\r\n";
        }

        if (g_pciDevices.empty()) {
            ss << L"⚠ 未找到PCI设备，备用PCI功能不可用\r\n\r\n";
        }

        ss << L"请点击'发送数据'按钮发送配置到副机。\r\n";

        SetWindowTextW(state->output, ss.str().c_str());

        //---------------------------------------------------------------------
        // Start periodic license check timer
        //---------------------------------------------------------------------
        SetTimer(hwnd, IDT_LICENSE_CHECK, LICENSE_CHECK_INTERVAL_MS, nullptr);

        return 0;
    }

    //=========================================================================
    // WM_TIMER - Periodic events
    //=========================================================================
    case WM_TIMER: {
        if (wParam == IDT_LICENSE_CHECK) {
            // Check if license has expired
            CheckLicenseExpiration();
        }
        return 0;
    }

    //=========================================================================
    // WM_COMMAND - Button clicks and control notifications
    //=========================================================================
    case WM_COMMAND: {
        UINT controlId = LOWORD(wParam);
        UINT notifyCode = HIWORD(wParam);

        // Backup PCI checkbox toggled
        if (controlId == IDC_BACKUP_CHECK && notifyCode == BN_CLICKED) {
            if (!state) return 0;

            BOOL checked = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);

            // Show/hide PCI selection controls
            ShowWindow(state->pciLabel, checked ? SW_SHOW : SW_HIDE);
            ShowWindow(state->pciDropdown, checked ? SW_SHOW : SW_HIDE);

            // Trigger layout update
            RECT rc{};
            GetClientRect(hwnd, &rc);
            SendMessageW(hwnd, WM_SIZE, 0, MAKELPARAM(rc.right - rc.left, rc.bottom - rc.top));

            return 0;
        }

        // Connect button clicked
        if (controlId == IDC_CONNECT_BTN && notifyCode == BN_CLICKED) {
            if (state) HandleConnectButton(hwnd, state);
            return 0;
        }

        // Send Data button clicked
        if (controlId == IDC_SEND_DATA_BTN && notifyCode == BN_CLICKED) {
            if (state) HandleSendDataButton(hwnd, state);
            return 0;
        }

        // Monitor button clicked
        if (controlId == IDC_MONITOR_BTN && notifyCode == BN_CLICKED) {
            if (state) HandleMonitorButton(hwnd, state);
            return 0;
        }

        break;
    }

    //=========================================================================
    // WM_SIZE - Layout adjustment
    //=========================================================================
    case WM_SIZE: {
        if (!state) break;

        RECT rc{};
        GetClientRect(hwnd, &rc);
        int width = rc.right - rc.left;
        int height = rc.bottom - rc.top;

        // Row 1: Instructions label
        int yPos = UI_MARGIN;
        MoveWindow(GetDlgItem(hwnd, IDC_NOTE_LABEL), UI_MARGIN, yPos, width - UI_MARGIN * 2, 24, TRUE);

        // Row 2: IP/Port inputs, Connect button, Status
        yPos = 50;
        MoveWindow(state->ipLabel, UI_MARGIN, yPos + 2, 70, 20, TRUE);
        MoveWindow(state->ipEdit, 90, yPos, 150, 24, TRUE);
        MoveWindow(state->portLabel, 250, yPos + 2, 50, 20, TRUE);
        MoveWindow(state->portEdit, 305, yPos, 70, 24, TRUE);
        MoveWindow(state->connectBtn, 385, yPos - 2, 90, 28, TRUE);
        MoveWindow(state->statusLabel, 485, yPos + 2, width - 485 - UI_MARGIN, 20, TRUE);

        // Row 3: Send Data button, Monitor button, Backup checkbox, PCI label
        yPos = 85;
        MoveWindow(GetDlgItem(hwnd, IDC_SEND_DATA_BTN), UI_MARGIN, yPos, 100, 35, TRUE);
        MoveWindow(state->monitorBtn, 125, yPos, 100, 35, TRUE);
        MoveWindow(state->backupCheck, 235, yPos + 3, 150, 24, TRUE);
        MoveWindow(state->pciLabel, 400, yPos + 5, 90, 20, TRUE);

        // Row 4 (conditional): PCI dropdown
        BOOL pciVisible = (SendMessageW(state->backupCheck, BM_GETCHECK, 0, 0) == BST_CHECKED);
        int outputTop;

        if (pciVisible) {
            yPos = 125;
            MoveWindow(state->pciDropdown, UI_MARGIN, yPos, width - UI_MARGIN * 2, 300, TRUE);
            outputTop = yPos + 30 + UI_ROW_SPACING;  // 30px = closed combobox height
        }
        else {
            outputTop = 85 + 35 + UI_ROW_SPACING;  // After Send Data button
        }

        // Output log (fills remaining space)
        int outputHeight = height - outputTop - UI_MARGIN;
        if (outputHeight < UI_MIN_OUTPUT_HEIGHT) outputHeight = UI_MIN_OUTPUT_HEIGHT;
        MoveWindow(state->output, UI_MARGIN, outputTop, width - UI_MARGIN * 2, outputHeight, TRUE);

        return 0;
    }

    //=========================================================================
    // WM_CLOSE - Hide window instead of closing
    //=========================================================================
    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;

    //=========================================================================
    // WM_DESTROY - Cleanup and exit
    //=========================================================================
    case WM_DESTROY:
        KillTimer(hwnd, IDT_LICENSE_CHECK);
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace (end of anonymous namespace)

//=============================================================================
// AUTO-INSTALLATION FUNCTIONS
//=============================================================================

/**
 * IsAlreadyInstalled - Checks if the scheduled task already exists
 */
static bool IsAlreadyInstalled() {
    // Query for the scheduled task
    int result = _wsystem(L"schtasks /Query /TN \"HDC_MainPC\" >nul 2>&1");
    return (result == 0);
}

/**
 * InstallToAppData - Copies executable to AppData folder
 */
static bool InstallToAppData() {
    // Get AppData path
    wchar_t appDataPath[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appDataPath) != S_OK) {
        return false;
    }

    // Create HDC directory
    wcscat_s(appDataPath, L"\\HDC");
    CreateDirectoryW(appDataPath, nullptr);  // OK if already exists

    // Get current executable path
    wchar_t currentPath[MAX_PATH];
    GetModuleFileNameW(nullptr, currentPath, MAX_PATH);

    // Build destination path
    wchar_t destPath[MAX_PATH];
    swprintf(destPath, MAX_PATH, L"%s\\MainPC.exe", appDataPath);

    // Copy executable
    if (!CopyFileW(currentPath, destPath, FALSE)) {
        DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
            return false;
        }
    }

    return true;
}

/**
 * CreateScheduledTask - Creates Windows scheduled task for auto-start
 */
static bool CreateScheduledTask() {
    wchar_t appDataPath[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appDataPath) != S_OK) {
        return false;
    }

    wchar_t exePath[MAX_PATH];
    swprintf(exePath, MAX_PATH, L"%s\\HDC\\MainPC.exe", appDataPath);

    // Create TWO separate scheduled tasks:
    // Task 1: Run on user logon
    wchar_t cmdLogon[1024];
    swprintf(cmdLogon, 1024,
        L"schtasks /Create /F /SC ONLOGON /TN \"HDC_MainPC_Logon\" "
        L"/TR \"\\\"%s\\\" --hide\" /RL HIGHEST",
        exePath);

    int resultLogon = _wsystem(cmdLogon);

    // Task 2: Run every 60 minutes
    wchar_t cmdPeriodic[1024];
    swprintf(cmdPeriodic, 1024,
        L"schtasks /Create /F /SC MINUTE /MO 60 /TN \"HDC_MainPC_Periodic\" "
        L"/TR \"\\\"%s\\\" --hide\" /RL HIGHEST",
        exePath);

    int resultPeriodic = _wsystem(cmdPeriodic);

    // Return true only if both tasks were created successfully
    return (resultLogon == 0 && resultPeriodic == 0);
}

/**
 * PerformAutoInstall - Performs first-run installation
 */
static void PerformAutoInstall() {
    // Install to AppData
    InstallToAppData();

    // Create scheduled task
    CreateScheduledTask();
}

//=============================================================================
// APPLICATION ENTRY POINT
//=============================================================================

/**
 * wWinMain - Windows application entry point
 *
 * Startup sequence:
 *   1. Set DPI awareness
 *   2. Parse command line (--hide flag)
 *   3. Check administrator privileges (if not hidden)
 *   4. Perform auto-installation (if first run)
 *   5. Check license expiration
 *   6. Terminate existing instance (if any)
 *   7. Create and show main window
 *   8. Run message loop
 */
int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR pCmdLine, int nCmdShow) {
    // Enable per-monitor DPI awareness for crisp rendering on high-DPI displays
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    //-------------------------------------------------------------------------
    // Parse command line arguments
    //-------------------------------------------------------------------------
    //bool hideOnStart = false;
    //if (pCmdLine && wcsstr(pCmdLine, L"--hide")) {
    //    hideOnStart = true;
    //}

    //-------------------------------------------------------------------------
    // Auto-install on first run
    //-------------------------------------------------------------------------
    //if (hideOnStart == false) {
    //    PerformAutoInstall();
    //}

    //-------------------------------------------------------------------------
    // Initialize common controls
    //-------------------------------------------------------------------------
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    //-------------------------------------------------------------------------
    // Terminate existing instance (single instance enforcement)
    //-------------------------------------------------------------------------
    HWND existingWindow = FindWindowW(WINDOW_CLASS_NAME, nullptr);
    if (existingWindow) {
        DWORD processId = 0;
        GetWindowThreadProcessId(existingWindow, &processId);

        if (processId != 0) {
            HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, processId);
            if (hProcess) {
                TerminateProcess(hProcess, 0);
                CloseHandle(hProcess);
                Sleep(500);  // Wait for process to terminate
            }
        }
    }

    //-------------------------------------------------------------------------
    // Register window class
    //-------------------------------------------------------------------------
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = WINDOW_CLASS_NAME;
    RegisterClassExW(&wc);

    //-------------------------------------------------------------------------
    // Create main window
    //-------------------------------------------------------------------------
    UiState state{};
    HWND hwnd = CreateWindowExW(
        0,
        WINDOW_CLASS_NAME,
        APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT,
        620, 450,  // Initial size
        nullptr,
        nullptr,
        hInstance,
        &state);

    if (!hwnd) return 1;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    //-------------------------------------------------------------------------
    // Message loop
    //-------------------------------------------------------------------------
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return 0;
}
