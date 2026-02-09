/**
 * @file main.cpp
 * @brief DMAReaper - Intel VT-d Bypass Tool (Win32 UI)
 *
 * Flow:
 * 1. Start socket server to receive device.info from main_pc
 * 2. Click "检测可行性" to auto-detect DMA device PCI bus number
 * 3. If successful, enable start button
 * 4. Click "开始操作" to apply IOMMU bypass
 */

#pragma execution_character_set("utf-8")

// IMPORTANT: winsock2.h must be included before Windows.h to avoid conflicts
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <Windows.h>

#include "DMAReaper.h"
#include "FileEncryption.h"
#include "resource.h"
#include "../sprotect_license_sdk/SProtectWrapper.h"
#include <shellapi.h>
#include <CommCtrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

//-----------------------------------------------------------------------------
// Constants
//-----------------------------------------------------------------------------

#define IDC_BTN_DETECT      1001  // 检测可行性 (auto-detect)
#define IDC_BTN_START       1002  // 开始操作
#define IDC_BTN_DIAGNOSE    1003  // 诊断
#define IDC_EDIT_LOG        1004
#define WM_LOG_MESSAGE      (WM_USER + 1)
#define WM_OPERATION_DONE   (WM_USER + 2)
#define WM_DIAG_PROGRESS    (WM_USER + 3)  // Diagnosis progress update
#define WM_LICENSE_REQUEST  (WM_USER + 4)  // License request received
#define WM_UPDATE_BUTTONS   (WM_USER + 5)  // Update button states

// Operation result types
#define OP_DETECT_SUCCESS   1
#define OP_DETECT_FAILED    2
#define OP_START_SUCCESS    3
#define OP_START_FAILED     4
#define OP_DIAGNOSE_SUCCESS 5
#define OP_DIAGNOSE_FAILED  6
#define OP_DIAGNOSE_CANCELLED 7

static const wchar_t* APP_VERSION = L"1.2.1";
static const wchar_t* APP_TITLE = L"HDC - 副机 (Intel) v1.2.1";
static const wchar_t* CLASS_NAME = L"DMAReaperClass";

//-----------------------------------------------------------------------------
// Socket Protocol
//-----------------------------------------------------------------------------

#define SOCKET_PORT 23762
#define MSG_TYPE_PING         0x01
#define MSG_TYPE_DEVICE_INFO  0x02
#define MSG_TYPE_EXPIRATION   0x03
#define MSG_TYPE_ERROR        0x04

struct SocketMessage {
    uint32_t type;
    uint32_t length;
};

//-----------------------------------------------------------------------------
// Globals
//-----------------------------------------------------------------------------

static HWND g_hWnd = nullptr;
static HWND g_hBtnDetect = nullptr;
static HWND g_hBtnStart = nullptr;
static HWND g_hBtnDiagnose = nullptr;
static HWND g_hEditLog = nullptr;
static HFONT g_hFont = nullptr;
static std::string g_logBuffer;
static std::mutex g_logMutex;
static bool g_running = false;

// Diagnosis progress dialog
static HWND g_hDiagDialog = nullptr;
static HWND g_hDiagProgress = nullptr;
static HWND g_hDiagText = nullptr;
static HWND g_hDiagCancel = nullptr;
static bool g_diagCancelled = false;
static bool g_operationSucceeded = false;  // Track if 开始操作 succeeded

// Auto-detect result (stored for saving to device.info)
static DMAReaper::AutoDetectResult g_detectResult;

// Socket server
static SOCKET g_listenSocket = INVALID_SOCKET;
static std::thread g_serverThread;
static bool g_serverRunning = false;

// Cached expiration timestamp (retrieved at startup, used by socket handler)
static int64_t g_cachedExpirationTimestamp = 0;

//-----------------------------------------------------------------------------
// Device Config
//-----------------------------------------------------------------------------

enum class CpuType { Unknown, Intel, AMD };

struct MemoryRange {
    uint64_t start;
    uint64_t end;  // exclusive
};

struct DeviceConfig {
    // Primary PCI device information (255 = invalid/not detected yet)
    int bus = 255;
    int device = 255;
    int function = 255;

    // Backup PCI device information (user-selected from main_pc)
    int backupBus = 255;
    int backupDevice = 255;
    int backupFunction = 255;

    // System information
    CpuType cpuType = CpuType::Unknown;
    char cpuTypeStr[32] = {0};
    char cpuBrand[128] = {0};
    uint64_t ramSizeGB = 0;
    uint64_t ramSizeBytes = 0;

    // Physical memory map (RAM ranges from main_pc registry)
    // Gaps between ranges are MMIO/reserved - should NOT be read via DMA
    std::vector<MemoryRange> memoryMap;
    std::string memoryMapRaw;  // Raw string for re-serialization

    // VT-d hardware configuration (received from main_pc or loaded from file)
    DMAReaper::VtdHwConfig vtdConfig;

    bool valid = false;
    bool usingBackup = false;  // Track if we're using backup PCI info

    // Check if primary PCI info is valid (not 255)
    bool hasPciInfo() const {
        return bus != 255 && device != 255 && function != 255;
    }

    // Check if backup PCI info is valid (not 255)
    bool hasBackupPciInfo() const {
        return backupBus != 255 && backupDevice != 255 && backupFunction != 255;
    }

    // Copy backup to primary
    void useBackupPci() {
        bus = backupBus;
        device = backupDevice;
        function = backupFunction;
        usingBackup = true;
    }
};

static DeviceConfig g_deviceConfig;

//-----------------------------------------------------------------------------
// JSON Parsing
//-----------------------------------------------------------------------------

static bool GetJsonInt(const char* json, const char* key, int& value) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);
    const char* pos = strstr(json, searchKey);
    if (!pos) return false;
    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    value = atoi(pos);
    return true;
}

static bool GetJsonUInt64(const char* json, const char* key, uint64_t& value) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);
    const char* pos = strstr(json, searchKey);
    if (!pos) return false;
    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    value = _strtoui64(pos, nullptr, 10);
    return true;
}

static bool GetJsonString(const char* json, const char* key, char* value, size_t maxLen) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);
    const char* pos = strstr(json, searchKey);
    if (!pos) return false;
    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    if (*pos != '"') return false;
    pos++;
    size_t i = 0;
    while (*pos && *pos != '"' && i < maxLen - 1) {
        value[i++] = *pos++;
    }
    value[i] = '\0';
    return true;
}

static bool GetJsonHex64(const char* json, const char* key, uint64_t& value) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);
    const char* pos = strstr(json, searchKey);
    if (!pos) return false;
    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    if (*pos == '"') pos++;  // skip opening quote for hex strings like "0x..."
    value = _strtoui64(pos, nullptr, 16);
    return true;
}

static bool GetJsonBool(const char* json, const char* key, bool& value) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);
    const char* pos = strstr(json, searchKey);
    if (!pos) return false;
    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    value = (strncmp(pos, "true", 4) == 0);
    return true;
}

/**
 * ParseDeviceConfigFromJson - Parse device config from JSON string
 * Used when receiving device.info via socket
 */
static DeviceConfig ParseDeviceConfigFromJson(const char* json) {
    DeviceConfig config;

    // Parse primary PCI device information (may be 255 if not detected yet)
    GetJsonInt(json, "bus", config.bus);
    GetJsonInt(json, "device", config.device);
    GetJsonInt(json, "function", config.function);

    // Parse backup PCI device information
    GetJsonInt(json, "backupBus", config.backupBus);
    GetJsonInt(json, "backupDevice", config.backupDevice);
    GetJsonInt(json, "backupFunction", config.backupFunction);

    // Parse system information
    GetJsonString(json, "cpuType", config.cpuTypeStr, sizeof(config.cpuTypeStr));
    GetJsonString(json, "cpuBrand", config.cpuBrand, sizeof(config.cpuBrand));
    GetJsonUInt64(json, "ramSizeGB", config.ramSizeGB);
    GetJsonUInt64(json, "ramSizeBytes", config.ramSizeBytes);

    // Determine CPU type enum from string
    if (_stricmp(config.cpuTypeStr, "AMD") == 0) {
        config.cpuType = CpuType::AMD;
    } else if (_stricmp(config.cpuTypeStr, "Intel") == 0) {
        config.cpuType = CpuType::Intel;
    } else {
        config.cpuType = CpuType::Unknown;
    }

    // Parse physical memory map
    char memMapBuf[4096] = {0};
    if (GetJsonString(json, "memoryMap", memMapBuf, sizeof(memMapBuf))) {
        config.memoryMapRaw = memMapBuf;
        const char* p = memMapBuf;
        while (*p) {
            uint64_t start = _strtoui64(p, const_cast<char**>(&p), 10);
            if (*p == '-') {
                p++;
                uint64_t end = _strtoui64(p, const_cast<char**>(&p), 10);
                if (end > start) {
                    config.memoryMap.push_back({start, end});
                }
            }
            if (*p == ',') p++;
            else if (*p && *p != ',') break;
        }
    }

    config.valid = true;
    return config;
}

/**
 * ParseVtdConfigFromJson - Parse VT-d hardware config from vtdConfig JSON object
 * Extracts VT-d settings from device.info received from main_pc
 */
static DMAReaper::VtdHwConfig ParseVtdConfigFromJson(const char* json) {
    DMAReaper::VtdHwConfig hw;

    // Find vtdConfig object in JSON
    const char* vtdStart = strstr(json, "\"vtdConfig\"");
    if (!vtdStart) {
        return hw;  // No vtdConfig section - loaded = false
    }

    // Move to opening brace of vtdConfig object
    const char* vtdJson = strchr(vtdStart, '{');
    if (!vtdJson) {
        return hw;
    }

    // DRHD section
    GetJsonHex64(vtdJson, "registerBase", hw.registerBase);

    // Raw registers
    GetJsonHex64(vtdJson, "capability", hw.capability);
    GetJsonHex64(vtdJson, "extCapability", hw.extCapability);
    uint64_t gsts64 = 0;
    if (GetJsonHex64(vtdJson, "globalStatus", gsts64))
        hw.globalStatus = (uint32_t)gsts64;
    GetJsonHex64(vtdJson, "rootTableAddr", hw.rootTableAddr);
    GetJsonHex64(vtdJson, "iqAddr", hw.iqAddr);
    GetJsonHex64(vtdJson, "iqHead", hw.iqHead);
    GetJsonHex64(vtdJson, "iqTail", hw.iqTail);

    // Decoded capabilities
    int val = 0;
    if (GetJsonInt(vtdJson, "sagaw", val)) hw.sagaw = (uint32_t)val;
    if (GetJsonInt(vtdJson, "mgaw", val)) hw.mgaw = (uint32_t)val;
    if (GetJsonInt(vtdJson, "sllps", val)) hw.sllps = (uint32_t)val;
    if (GetJsonInt(vtdJson, "iotlbRegOffset", val)) hw.iotlbRegOffset = (uint32_t)val;
    GetJsonBool(vtdJson, "rwbf", hw.rwbf);
    GetJsonBool(vtdJson, "pageWalkCoherency", hw.pageWalkCoherency);

    // QI active = GSTS.QIES (bit 25)
    hw.qiEnabled = (hw.globalStatus >> 25) & 1;

    // Device CTE info (original values before we modify)
    // NOTE: main_pc's VtdInfoProvider doesn't collect per-device info,
    // so these fields won't be in vtdConfig. They remain zero (will be
    // auto-detected during operation if needed).
    if (GetJsonInt(vtdJson, "translationType", val)) hw.origTT = (uint8_t)val;
    if (GetJsonInt(vtdJson, "addressWidth", val)) hw.origAW = (uint8_t)val;
    if (GetJsonInt(vtdJson, "domainId", val)) hw.origDID = (uint16_t)val;

    hw.loaded = true;
    return hw;
}

//-----------------------------------------------------------------------------
// Logging
//-----------------------------------------------------------------------------

static void AppendLog(const wchar_t* text) {
    if (!g_hEditLog) return;
    int len = GetWindowTextLength(g_hEditLog);
    SendMessage(g_hEditLog, EM_SETSEL, len, len);
    SendMessage(g_hEditLog, EM_REPLACESEL, FALSE, (LPARAM)text);
    SendMessage(g_hEditLog, EM_SCROLLCARET, 0, 0);
}

static void LogToFile(const char* message, bool addTimestamp = true) {
    std::lock_guard<std::mutex> lock(g_logMutex);

    // Add timestamp for non-empty, non-header lines
    if (addTimestamp && message && message[0] != '\0' && message[0] != '\n' &&
        message[0] != '#' && message[0] != '=' && message[0] != ' ') {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char timestamp[32];
        snprintf(timestamp, sizeof(timestamp), "[%02d:%02d:%02d] ",
                 st.wHour, st.wMinute, st.wSecond);
        g_logBuffer.append(timestamp);
    }

    g_logBuffer.append(message);
}

static void LogToUI(const wchar_t* message) {
    PostMessage(g_hWnd, WM_LOG_MESSAGE, 0, (LPARAM)_wcsdup(message));
}

static void OnLogMessage(LogLevel level, const char* message, void* userData) {
    LogToFile(message);

    // Also update Windows UI for UI-level messages
    if (level == LogLevel::UI) {
        // Convert char* to wchar_t* for Windows UI
        int len = MultiByteToWideChar(CP_UTF8, 0, message, -1, nullptr, 0);
        if (len > 0) {
            wchar_t* wstr = (wchar_t*)malloc(len * sizeof(wchar_t));
            if (wstr) {
                MultiByteToWideChar(CP_UTF8, 0, message, -1, wstr, len);
                // Replace \n with \r\n for Windows edit control
                std::wstring ws(wstr);
                size_t pos = 0;
                while ((pos = ws.find(L'\n', pos)) != std::wstring::npos) {
                    if (pos == 0 || ws[pos - 1] != L'\r') {
                        ws.insert(pos, L"\r");
                        pos += 2;
                    } else {
                        pos++;
                    }
                }
                free(wstr);
                PostMessage(g_hWnd, WM_LOG_MESSAGE, 0, (LPARAM)_wcsdup(ws.c_str()));
            }
        }
    }
}

static void EncryptAndSaveLog() {
    std::lock_guard<std::mutex> lock(g_logMutex);
    g_logBuffer.append("\n=== End of Session ===\n\n");

    std::wstring encryptedLogPath = L"hdc.log";
    FileEncryption enc;

    // Check if existing log file exists, decrypt and append
    std::string existingLog;
    if (GetFileAttributesW(encryptedLogPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        // Decrypt existing log to temp file
        wchar_t tempPath[MAX_PATH];
        GetTempPathW(MAX_PATH, tempPath);
        wcscat_s(tempPath, L"hdc_temp.txt");

        if (enc.DecryptFile(encryptedLogPath, tempPath)) {
            // Read decrypted content
            HANDLE hFile = CreateFileW(tempPath, GENERIC_READ, FILE_SHARE_READ,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER fileSize;
                if (GetFileSizeEx(hFile, &fileSize) && fileSize.QuadPart > 0) {
                    existingLog.resize((size_t)fileSize.QuadPart);
                    DWORD bytesRead = 0;
                    ReadFile(hFile, &existingLog[0], (DWORD)existingLog.size(), &bytesRead, nullptr);
                    existingLog.resize(bytesRead);
                }
                CloseHandle(hFile);
            }
            DeleteFileW(tempPath);
        }
    }

    // Combine existing log with new log
    std::string combinedLog;
    if (!existingLog.empty()) {
        combinedLog = existingLog + g_logBuffer;
    } else {
        combinedLog = g_logBuffer;
    }

    // Encrypt and save combined log
    enc.EncryptBuffer(combinedLog.data(), combinedLog.size(), encryptedLogPath);

    g_logBuffer.clear();
    g_logBuffer.shrink_to_fit();
}

static void OpenFileExplorerToLog() {
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(exePath, L'\\');
    if (lastSlash) *lastSlash = L'\0';

    std::wstring logPath = std::wstring(exePath) + L"\\hdc.log";
    std::wstring cmd = L"/select,\"" + logPath + L"\"";
    ShellExecuteW(nullptr, L"open", L"explorer.exe", cmd.c_str(), nullptr, SW_SHOW);
}

//-----------------------------------------------------------------------------
// Update Button States
//-----------------------------------------------------------------------------

static void UpdateButtonStates() {
    bool hasDeviceInfo = g_deviceConfig.valid;
    bool hasPci = g_deviceConfig.hasPciInfo();
    bool isIntel = (g_deviceConfig.cpuType == CpuType::Intel);

    // 检测可行性: enabled if device info received and Intel CPU
    EnableWindow(g_hBtnDetect, hasDeviceInfo && isIntel && !g_running);

    // 开始操作: enabled after detection success (hasPci means detection succeeded)
    EnableWindow(g_hBtnStart, hasDeviceInfo && isIntel && hasPci && !g_running);

    // 诊断: enabled only after operation success
    EnableWindow(g_hBtnDiagnose, hasDeviceInfo && isIntel && g_operationSucceeded && !g_running);
}

//-----------------------------------------------------------------------------
// Worker Threads
//-----------------------------------------------------------------------------
static void DetectWorkerThread() {
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    LogToFile("############################################################\n");
    LogToFile("##              AUTO-DETECT DMA DEVICE                    ##\n");
    LogToFile("############################################################\n\n");

    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    LogToUI(L"正在检测DMA设备...\r\n");

    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::Intel;
    config.ramSizeGB = g_deviceConfig.ramSizeGB;
    // Copy memory map for safe page table allocation (replace, not append)
    config.memoryMap.clear();
    for (const auto& range : g_deviceConfig.memoryMap) {
        config.memoryMap.push_back({range.start, range.end});
    }
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        LogToUI(L"连接失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DETECT_FAILED, 0);
        return;
    }

    LogToFile("[+] DMA device connected\n\n");

    //-------------------------------------------------------------------------
    // Fast path: FPGA reports its own bus:dev:fn via USB (no DMA, no crash risk)
    //-------------------------------------------------------------------------
    uint16_t fpgaDevId = 0;
    if (reaper.TryGetFpgaDeviceId(&fpgaDevId)) {
        uint8_t bus = (uint8_t)(fpgaDevId >> 8);
        uint8_t dev = (uint8_t)((fpgaDevId >> 3) & 0x1F);
        uint8_t func = (uint8_t)(fpgaDevId & 0x07);

        snprintf(logMsg, sizeof(logMsg), "[+] FPGA reports PCIe ID: Bus %d, Dev %d, Func %d (0x%04X)\n",
                 bus, dev, func, fpgaDevId);
        LogToFile(logMsg);

        g_detectResult = DMAReaper::AutoDetectResult();
        g_detectResult.found = true;
        g_detectResult.deviceId = fpgaDevId;
        g_detectResult.bus = bus;
        g_detectResult.device = dev;
        g_detectResult.function = func;

        wchar_t uiMsg[256];
        swprintf(uiMsg, 256, L"检测成功!\r\n地址: %d:%d:%d\r\n", bus, dev, func);
        LogToUI(uiMsg);
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DETECT_SUCCESS, 0);
    } else {
        LogToFile("[-] DMA device not found\n");
        LogToUI(L"检测失败\r\n");
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DETECT_FAILED, 0);
    }
    reaper.Close();
    EncryptAndSaveLog();
    return;
}

static void StartWorkerThread() {
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    LogToFile("############################################################\n");
    LogToFile("##              IOMMU BYPASS OPERATION                    ##\n");
    LogToFile("############################################################\n\n");

    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    snprintf(logMsg, sizeof(logMsg), "[*] Target: Bus %d, Device %d, Function %d\n",
             g_deviceConfig.bus, g_deviceConfig.device, g_deviceConfig.function);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "[*] RAM Size: %llu GB\n\n", (unsigned long long)g_deviceConfig.ramSizeGB);
    LogToFile(logMsg);

    LogToUI(L"正在处理...\r\n");

    // VT-d config must be received from main_pc via device.info
    const DMAReaper::VtdHwConfig& vtdHw = g_deviceConfig.vtdConfig;

    if (!vtdHw.loaded) {
        LogToFile("[-] ERROR: VT-d config not available - main_pc did not send VT-d info\n");
        LogToUI(L"硬件配置缺失\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
        return;
    }

    // Validate hardware capabilities before connecting to FPGA
    LogToFile("[*] Validating VT-d hardware capabilities...\n");
    snprintf(logMsg, sizeof(logMsg),
             "    SAGAW: 0x%X (48-bit: %s), SLLPS: 0x%X (2MB: %s), GSTS.TES: %s\n",
             vtdHw.sagaw, (vtdHw.sagaw & 0x04) ? "yes" : "no",
             vtdHw.sllps, (vtdHw.sllps & 0x1) ? "yes" : "no",
             (vtdHw.globalStatus & (1u << 26)) ? "yes" : "no");
    LogToFile(logMsg);

    // Check SAGAW supports 48-bit (required for 4-level page tables)
    if (!(vtdHw.sagaw & 0x04)) {
        snprintf(logMsg, sizeof(logMsg), "[-] ERROR: Hardware does not support 48-bit address width (SAGAW=0x%X)\n", vtdHw.sagaw);
        LogToFile(logMsg);
        LogToUI(L"硬件不兼容\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
        return;
    }

    // Check SLLPS supports 2MB large pages (required for identity mapping)
    if (!(vtdHw.sllps & 0x1)) {
        snprintf(logMsg, sizeof(logMsg), "[-] ERROR: Hardware does not support 2MB large pages (SLLPS=0x%X)\n", vtdHw.sllps);
        LogToFile(logMsg);
        LogToUI(L"硬件不兼容\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
        return;
    }

    // Check VT-d translation is enabled
    if (!(vtdHw.globalStatus & (1u << 26))) {
        LogToFile("[-] ERROR: VT-d translation not enabled on target (GSTS.TES=0)\n");
        LogToUI(L"硬件配置异常\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
        return;
    }

    uint64_t rootTableBase = vtdHw.rootTableAddr & VTD_ADDR_MASK;
    LogToFile("[+] VT-d config validated\n");
    {
        char msg[256];
        snprintf(msg, sizeof(msg), "    Root table: 0x%016llX, SAGAW=%u, SLLPS=%u, QI=%s\n",
                 (unsigned long long)rootTableBase, vtdHw.sagaw, vtdHw.sllps,
                 vtdHw.qiEnabled ? "enabled" : "disabled");
        LogToFile(msg);
    }

    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::Intel;
    config.ramSizeGB = g_deviceConfig.ramSizeGB;
    config.vtdHw = vtdHw;
    // Copy memory map for safe page table allocation (replace, not append)
    config.memoryMap.clear();
    for (const auto& range : g_deviceConfig.memoryMap) {
        config.memoryMap.push_back({range.start, range.end});
    }
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        LogToUI(L"连接失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
        return;
    }

    uint16_t deviceId = ((g_deviceConfig.bus & 0xFF) << 8) |
                        ((g_deviceConfig.device & 0x1F) << 3) |
                        (g_deviceConfig.function & 0x07);

    bool success = reaper.PreemptiveProtect(rootTableBase, deviceId);
    reaper.Close();

    if (success) {
        LogToFile("[+] SUCCESS: Protection applied\n");
        LogToUI(L"成功\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_SUCCESS, 0);
    } else {
        LogToFile("[-] FAILURE: Could not apply protection\n");
        LogToUI(L"失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_START_FAILED, 0);
    }
}

//-----------------------------------------------------------------------------
// Diagnosis Progress Dialog
//-----------------------------------------------------------------------------

#define IDC_DIAG_PROGRESS   2001
#define IDC_DIAG_TEXT       2002
#define IDC_DIAG_CANCEL     2003

static LRESULT CALLBACK DiagDialogProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_DIAG_CANCEL && HIWORD(wParam) == BN_CLICKED) {
            g_diagCancelled = true;
            EnableWindow(g_hDiagCancel, FALSE);
            SetWindowTextW(g_hDiagText, L"正在取消...");
        }
        return 0;

    case WM_CLOSE:
        // Prevent closing via X button - must use cancel
        g_diagCancelled = true;
        EnableWindow(g_hDiagCancel, FALSE);
        SetWindowTextW(g_hDiagText, L"正在取消...");
        return 0;

    default:
        return DefWindowProc(hWnd, msg, wParam, lParam);
    }
}

static void CreateDiagnosisDialog(HINSTANCE hInstance) {
    // Register dialog class
    WNDCLASSEX wcDiag = {0};
    wcDiag.cbSize = sizeof(wcDiag);
    wcDiag.style = CS_HREDRAW | CS_VREDRAW;
    wcDiag.lpfnWndProc = DiagDialogProc;
    wcDiag.hInstance = hInstance;
    wcDiag.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcDiag.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcDiag.lpszClassName = L"DiagProgressClass";
    RegisterClassEx(&wcDiag);

    // Create dialog window
    int dlgW = 400;
    int dlgH = 180;

    RECT rcMain;
    GetWindowRect(g_hWnd, &rcMain);
    int x = rcMain.left + (rcMain.right - rcMain.left - dlgW) / 2;
    int y = rcMain.top + (rcMain.bottom - rcMain.top - dlgH) / 2;

    g_hDiagDialog = CreateWindowEx(
        WS_EX_DLGMODALFRAME | WS_EX_TOPMOST,
        L"DiagProgressClass", L"诊断",
        WS_POPUP | WS_CAPTION | WS_VISIBLE,
        x, y, dlgW, dlgH,
        g_hWnd, nullptr, hInstance, nullptr
    );

    // Progress bar
    g_hDiagProgress = CreateWindowEx(
        0, PROGRESS_CLASS, nullptr,
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        20, 20, dlgW - 40, 25,
        g_hDiagDialog, (HMENU)IDC_DIAG_PROGRESS, hInstance, nullptr
    );

    // Progress text
    g_hDiagText = CreateWindow(
        L"STATIC", L"准备中...",
        WS_CHILD | WS_VISIBLE | SS_CENTER,
        20, 50, dlgW - 40, 20,
        g_hDiagDialog, (HMENU)IDC_DIAG_TEXT, hInstance, nullptr
    );
    SendMessage(g_hDiagText, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Cancel button
    g_hDiagCancel = CreateWindow(
        L"BUTTON", L"取消",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        (dlgW - 80) / 2, 75, 80, 28,
        g_hDiagDialog, (HMENU)IDC_DIAG_CANCEL, hInstance, nullptr
    );
    SendMessage(g_hDiagCancel, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Disable main window
    EnableWindow(g_hWnd, FALSE);
}

static void CloseDiagnosisDialog() {
    if (g_hDiagDialog) {
        EnableWindow(g_hWnd, TRUE);
        DestroyWindow(g_hDiagDialog);
        g_hDiagDialog = nullptr;
        g_hDiagProgress = nullptr;
        g_hDiagText = nullptr;
        g_hDiagCancel = nullptr;
        SetForegroundWindow(g_hWnd);
    }
}

//-----------------------------------------------------------------------------
// Diagnosis Worker Thread
//-----------------------------------------------------------------------------

struct DiagProgress {
    uint64_t currentMB;
    uint64_t totalGB;
    int percent;
};

static void DiagnoseWorkerThread() {
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    LogToFile("############################################################\n");
    LogToFile("##              MEMORY DIAGNOSIS                          ##\n");
    LogToFile("############################################################\n\n");

    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    snprintf(logMsg, sizeof(logMsg), "[*] RAM Size: %llu GB\n", (unsigned long long)g_deviceConfig.ramSizeGB);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "[*] Read granularity: 2 MB\n");
    LogToFile(logMsg);

    // Log memory map info
    const auto& memMap = g_deviceConfig.memoryMap;
    if (!memMap.empty()) {
        snprintf(logMsg, sizeof(logMsg), "[*] Memory map: %zu RAM range(s) from device.info\n", memMap.size());
        LogToFile(logMsg);
        for (size_t i = 0; i < memMap.size(); i++) {
            snprintf(logMsg, sizeof(logMsg), "    Range %zu: 0x%llX - 0x%llX (%llu MB)\n",
                     i, (unsigned long long)memMap[i].start, (unsigned long long)memMap[i].end,
                     (unsigned long long)((memMap[i].end - memMap[i].start) / (1024 * 1024)));
            LogToFile(logMsg);
        }
        LogToFile("[*] MMIO/reserved gaps will be skipped\n");
    } else {
        LogToFile("[!] No memory map in device.info - scanning all addresses\n");
    }
    LogToFile("\n");

    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::Intel;
    config.ramSizeGB = g_deviceConfig.ramSizeGB;
    // Copy memory map for safe page table allocation (replace, not append)
    config.memoryMap.clear();
    for (const auto& range : g_deviceConfig.memoryMap) {
        config.memoryMap.push_back({range.start, range.end});
    }
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DIAGNOSE_FAILED, 0);
        return;
    }

    LogToFile("[+] DMA device connected\n\n");
    LogToFile("[*] Starting memory scan...\n\n");

    const uint64_t CHUNK_SIZE = 2 * 1024 * 1024;  // 2MB
    uint64_t totalBytes = g_deviceConfig.ramSizeGB * 1024ULL * 1024ULL * 1024ULL;
    uint64_t totalChunks = totalBytes / CHUNK_SIZE;
    uint64_t failedRegions = 0;
    uint64_t failedChunks = 0;  // Count individual failed chunks for percentage
    uint64_t skippedChunks = 0; // Chunks skipped due to MMIO/reserved
    uint64_t failStart = 0;
    bool inFailRegion = false;
    uint8_t testBuf[4096];  // Read 4KB at start of each 2MB chunk
    bool hasMemMap = !memMap.empty();

    for (uint64_t chunk = 0; chunk < totalChunks; chunk++) {
        if (g_diagCancelled) {
            LogToFile("\n[!] Diagnosis cancelled by user\n");
            break;
        }

        uint64_t addr = chunk * CHUNK_SIZE;
        uint64_t currentMB = addr / (1024 * 1024);

        // Update progress every 64 chunks (128MB) or at start
        if (chunk % 64 == 0 || chunk == 0) {
            DiagProgress* prog = new DiagProgress;
            prog->currentMB = currentMB;
            prog->totalGB = g_deviceConfig.ramSizeGB;
            prog->percent = (int)((chunk * 100) / totalChunks);
            PostMessage(g_hWnd, WM_DIAG_PROGRESS, 0, (LPARAM)prog);
        }

        // Skip non-RAM regions (MMIO/reserved) if memory map is available
        if (hasMemMap) {
            bool inRam = false;
            for (const auto& range : memMap) {
                if (addr >= range.start && addr < range.end) {
                    inRam = true;
                    break;
                }
                if (range.start > addr) break;  // Ranges are sorted, no need to continue
            }
            if (!inRam) {
                skippedChunks++;
                // Close any open failed region before skip gap
                if (inFailRegion) {
                    snprintf(logMsg, sizeof(logMsg), "[-] Failed region: 0x%016llX - 0x%016llX (%llu MB)\n",
                             (unsigned long long)failStart,
                             (unsigned long long)addr,
                             (unsigned long long)((addr - failStart) / (1024 * 1024)));
                    LogToFile(logMsg);
                    failedRegions++;
                    inFailRegion = false;
                }
                continue;
            }
        }

        // Try to read 4KB at start of this 2MB region
        bool readable = reaper.ReadBytes(addr, sizeof(testBuf), testBuf);

        if (!readable) {
            failedChunks++;
            if (!inFailRegion) {
                failStart = addr;
                inFailRegion = true;
            }
        } else {
            if (inFailRegion) {
                // End of failed region
                uint64_t failEnd = addr;
                snprintf(logMsg, sizeof(logMsg), "[-] Failed region: 0x%016llX - 0x%016llX (%llu MB)\n",
                         (unsigned long long)failStart,
                         (unsigned long long)failEnd,
                         (unsigned long long)((failEnd - failStart) / (1024 * 1024)));
                LogToFile(logMsg);
                failedRegions++;
                inFailRegion = false;
            }
        }
    }

    // Handle last failed region if still in one
    if (inFailRegion) {
        uint64_t failEnd = totalBytes;
        snprintf(logMsg, sizeof(logMsg), "[-] Failed region: 0x%016llX - 0x%016llX (%llu MB)\n",
                 (unsigned long long)failStart,
                 (unsigned long long)failEnd,
                 (unsigned long long)((failEnd - failStart) / (1024 * 1024)));
        LogToFile(logMsg);
        failedRegions++;
    }

    reaper.Close();

    // Calculate readable percentage (exclude skipped MMIO chunks from calculation)
    uint64_t actualScanned = g_diagCancelled ? 0 : (totalChunks - skippedChunks);
    int readablePercent = 100;
    if (actualScanned > 0) {
        readablePercent = (int)(((actualScanned - failedChunks) * 100) / actualScanned);
    }

    // Summary
    LogToFile("\n============================================================\n");
    LogToFile("  DIAGNOSIS SUMMARY\n");
    LogToFile("============================================================\n");
    snprintf(logMsg, sizeof(logMsg), "  Total address space: %llu GB\n", (unsigned long long)g_deviceConfig.ramSizeGB);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "  Total chunks: %llu (2MB each)\n", (unsigned long long)totalChunks);
    LogToFile(logMsg);
    if (skippedChunks > 0) {
        snprintf(logMsg, sizeof(logMsg), "  Skipped chunks: %llu (%llu MB) - MMIO/reserved\n",
                 (unsigned long long)skippedChunks,
                 (unsigned long long)(skippedChunks * 2));
        LogToFile(logMsg);
        snprintf(logMsg, sizeof(logMsg), "  RAM chunks scanned: %llu (%llu MB)\n",
                 (unsigned long long)actualScanned,
                 (unsigned long long)(actualScanned * 2));
        LogToFile(logMsg);
    }
    snprintf(logMsg, sizeof(logMsg), "  Failed chunks: %llu (%llu MB)\n",
             (unsigned long long)failedChunks,
             (unsigned long long)(failedChunks * 2));
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "  Failed regions: %llu\n", (unsigned long long)failedRegions);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "  Readable: %d%%\n", readablePercent);
    LogToFile(logMsg);
    LogToFile("============================================================\n");

    EncryptAndSaveLog();
    g_running = false;

    if (g_diagCancelled) {
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DIAGNOSE_CANCELLED, 0);
    } else {
        // Pass readable percentage in lParam
        PostMessage(g_hWnd, WM_OPERATION_DONE, OP_DIAGNOSE_SUCCESS, (LPARAM)readablePercent);
    }
}

//-----------------------------------------------------------------------------
// Window Procedure
//-----------------------------------------------------------------------------

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        return 0;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_BTN_DETECT && HIWORD(wParam) == BN_CLICKED) {
            if (!g_running && g_deviceConfig.valid) {
                // Check if PCI info already exists
                if (g_deviceConfig.hasPciInfo()) {
                    int result = MessageBoxW(hWnd,
                        L"主机文件已经包含可行性信息，还要继续吗？",
                        L"HDC - 副机",
                        MB_YESNO | MB_ICONQUESTION);
                    if (result != IDYES) {
                        return 0;
                    }
                }

                g_running = true;
                UpdateButtonStates();
                SetWindowTextW(g_hEditLog, L"");
                std::thread(DetectWorkerThread).detach();
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_START && HIWORD(wParam) == BN_CLICKED) {
            if (!g_running && g_deviceConfig.valid && g_deviceConfig.hasPciInfo()) {
                g_running = true;
                UpdateButtonStates();
                SetWindowTextW(g_hEditLog, L"");
                std::thread(StartWorkerThread).detach();
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_DIAGNOSE && HIWORD(wParam) == BN_CLICKED) {
            if (!g_running && g_deviceConfig.valid && g_deviceConfig.hasPciInfo() && g_operationSucceeded) {
                g_running = true;
                g_diagCancelled = false;
                UpdateButtonStates();
                SetWindowTextW(g_hEditLog, L"");

                // Create progress dialog
                HINSTANCE hInst = (HINSTANCE)GetWindowLongPtr(hWnd, GWLP_HINSTANCE);
                CreateDiagnosisDialog(hInst);

                // Start worker thread
                std::thread(DiagnoseWorkerThread).detach();
            }
        }
        return 0;

    case WM_LOG_MESSAGE:
        if (lParam != 0) {
            wchar_t* wstr = (wchar_t*)lParam;
            AppendLog(wstr);
            free(wstr);
        }
        return 0;

    case WM_LICENSE_REQUEST:
        if (lParam != 0) {
            wchar_t* deviceInfo = (wchar_t*)lParam;
            AppendLog(deviceInfo);
            delete[] deviceInfo;
        }
        return 0;

    case WM_UPDATE_BUTTONS:
        UpdateButtonStates();
        return 0;

    case WM_DIAG_PROGRESS:
        if (lParam != 0) {
            DiagProgress* prog = (DiagProgress*)lParam;
            if (g_hDiagProgress && g_hDiagText) {
                // Update progress bar
                SendMessage(g_hDiagProgress, PBM_SETPOS, prog->percent, 0);

                // Update text: "1234 MB / 64 GB"
                wchar_t text[128];
                swprintf(text, 128, L"%llu MB / %llu GB",
                         (unsigned long long)prog->currentMB,
                         (unsigned long long)prog->totalGB);
                SetWindowTextW(g_hDiagText, text);
            }
            delete prog;
        }
        return 0;

    case WM_OPERATION_DONE:
        g_running = false;

        switch (wParam) {
        case OP_DETECT_SUCCESS:
            // Save PCI info to config
            g_deviceConfig.bus = g_detectResult.bus;
            g_deviceConfig.device = g_detectResult.device;
            g_deviceConfig.function = g_detectResult.function;

            {
                // lParam: 0 = fast path (FPGA self-reported, no restart needed)
                //         1 = scan path (DTE modified, needs restart)
                bool needsRestart = (lParam != 0);

                if (needsRestart) {
                    MessageBoxW(hWnd,
                        L"获取信息完毕，请！关机！（不是重启）主机回到Windows桌面。",
                        L"HDC - 副机",
                        MB_OK | MB_ICONINFORMATION);
                } else {
                    MessageBoxW(hWnd,
                        L"获取信息完毕，可以继续下一步操作。",
                        L"HDC - 副机",
                        MB_OK | MB_ICONINFORMATION);
                }

                // Update UI
                std::wostringstream ss;
                ss << L"检测成功!\r\n";
                ss << L"地址: " << g_deviceConfig.bus
                   << L":" << g_deviceConfig.device
                   << L":" << g_deviceConfig.function << L"\r\n";
                if (needsRestart) {
                    ss << L"\r\n请重启主机回到Windows桌面后继续操作。\r\n";
                } else {
                    ss << L"\r\n可以直接点击'开始操作'。\r\n";
                }
                SetWindowTextW(g_hEditLog, ss.str().c_str());
            }
            break;

        case OP_DETECT_FAILED:
            // Check if backup PCI info is available
            if (g_deviceConfig.hasBackupPciInfo()) {
                // Show proper message with backup info
                wchar_t msg[256];
                swprintf(msg, 256,
                    L"检测可行性失败。\n\n"
                    L"是否使用备用信息继续操作？\n\n"
                    L"备用地址: %d:%d:%d",
                    g_deviceConfig.backupBus,
                    g_deviceConfig.backupDevice,
                    g_deviceConfig.backupFunction);

                int result = MessageBoxW(hWnd, msg, L"HDC - 副机", MB_YESNO | MB_ICONQUESTION);

                if (result == IDYES) {
                    // Use backup PCI info
                    g_deviceConfig.useBackupPci();

                    // Update UI
                    std::wostringstream ss;
                    ss << L"使用备用信息:\r\n";
                    ss << L"地址: " << g_deviceConfig.bus
                       << L":" << g_deviceConfig.device
                       << L":" << g_deviceConfig.function << L"\r\n";
                    ss << L"\r\n可以点击'开始操作'按钮继续。\r\n";
                    SetWindowTextW(g_hEditLog, ss.str().c_str());

                    // Enable the start button
                    UpdateButtonStates();
                } else {
                    MessageBoxW(hWnd,
                        L"请将日志发送给管理员。",
                        L"HDC - 副机",
                        MB_OK | MB_ICONINFORMATION);
                    OpenFileExplorerToLog();
                }
            } else {
                MessageBoxW(hWnd,
                    L"检测可行性失败\n\n没有备用PCI信息。请将日志发送给管理员。",
                    L"HDC - 副机",
                    MB_OK | MB_ICONERROR);
                OpenFileExplorerToLog();
            }
            break;

        case OP_START_SUCCESS:
            g_operationSucceeded = true;
            MessageBoxW(hWnd, L"操作成功!", L"HDC - 副机", MB_OK | MB_ICONINFORMATION);
            break;

        case OP_START_FAILED:
            MessageBoxW(hWnd,
                L"操作失败\n\n请将日志发送给管理员。",
                L"HDC - 副机",
                MB_OK | MB_ICONERROR);
            OpenFileExplorerToLog();
            break;

        case OP_DIAGNOSE_SUCCESS:
            CloseDiagnosisDialog();
            {
                int readablePercent = (int)lParam;
                wchar_t logMsg[256];
                wchar_t boxMsg[256];
                swprintf(logMsg, 256, L"诊断完成: %d%% 通道率\r\n", readablePercent);
                swprintf(boxMsg, 256, L"诊断完成!\n\n%d%% 通道率", readablePercent);
                SetWindowTextW(g_hEditLog, logMsg);
                MessageBoxW(hWnd, boxMsg, L"HDC - 副机", MB_OK | MB_ICONINFORMATION);
            }
            break;

        case OP_DIAGNOSE_CANCELLED:
            CloseDiagnosisDialog();
            SetWindowTextW(g_hEditLog, L"诊断已取消\r\n");
            break;
        }

        UpdateButtonStates();
        return 0;

    case WM_SIZE: {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        int margin = 10;
        int btnH = 32;

        // Button row (3 buttons: 检测可行性, 开始操作, 诊断)
        int btnSpacing = 10;
        int btnAreaWidth = w - margin*2;
        int singleBtnW = (btnAreaWidth - btnSpacing*2) / 3;
        SetWindowPos(g_hBtnDetect, nullptr, margin, margin, singleBtnW, btnH, SWP_NOZORDER);
        SetWindowPos(g_hBtnStart, nullptr, margin + singleBtnW + btnSpacing, margin, singleBtnW, btnH, SWP_NOZORDER);
        SetWindowPos(g_hBtnDiagnose, nullptr, margin + (singleBtnW + btnSpacing)*2, margin, singleBtnW, btnH, SWP_NOZORDER);

        // Log edit box
        int logY = margin + btnH + margin;
        SetWindowPos(g_hEditLog, nullptr, margin, logY, w - margin*2, h - logY - margin, SWP_NOZORDER);
        return 0;
    }

    case WM_DESTROY:
        if (g_hFont) DeleteObject(g_hFont);
        PostQuitMessage(0);
        return 0;

    default:
        return DefWindowProc(hWnd, msg, wParam, lParam);
    }
}

//-----------------------------------------------------------------------------
// Socket Server Functions
//-----------------------------------------------------------------------------

static bool SendSocketMessage(SOCKET sock, uint32_t type, const void* data, uint32_t length) {
    SocketMessage header;
    header.type = htonl(type);
    header.length = htonl(length);

    // Send header
    int sent = send(sock, (const char*)&header, sizeof(header), 0);
    if (sent != sizeof(header)) return false;

    // Send data if any
    if (length > 0 && data) {
        sent = send(sock, (const char*)data, length, 0);
        if (sent != (int)length) return false;
    }

    return true;
}

static bool ReceiveSocketMessage(SOCKET sock, uint32_t& type, std::vector<uint8_t>& data) {
    SocketMessage header;

    // Receive header
    int received = recv(sock, (char*)&header, sizeof(header), MSG_WAITALL);
    if (received != sizeof(header)) return false;

    type = ntohl(header.type);
    uint32_t length = ntohl(header.length);

    // Receive data if any
    if (length > 0) {
        data.resize(length);
        received = recv(sock, (char*)data.data(), length, MSG_WAITALL);
        if (received != (int)length) return false;
    } else {
        data.clear();
    }

    return true;
}

static void HandleClient(SOCKET clientSocket) {
    while (true) {
        uint32_t msgType = 0;
        std::vector<uint8_t> msgData;

        if (!ReceiveSocketMessage(clientSocket, msgType, msgData)) {
            break;  // Connection closed or error
        }

        if (msgType == MSG_TYPE_PING) {
            // Respond to ping
            SendSocketMessage(clientSocket, MSG_TYPE_PING, nullptr, 0);
        }
        else if (msgType == MSG_TYPE_DEVICE_INFO) {
            // Decrypt the device.info data
            wchar_t tempPath[MAX_PATH];
            GetTempPathW(MAX_PATH, tempPath);
            wcscat_s(tempPath, L"device_temp_received.info");

            // Write encrypted data to temp file
            std::ofstream outFile(tempPath, std::ios::binary);
            if (outFile.is_open()) {
                outFile.write((const char*)msgData.data(), msgData.size());
                outFile.close();

                // Decrypt the file
                wchar_t decryptedPath[MAX_PATH];
                GetTempPathW(MAX_PATH, decryptedPath);
                wcscat_s(decryptedPath, L"device_temp_decrypted.json");

                FileEncryption enc;
                if (enc.DecryptFile(tempPath, decryptedPath)) {
                    // Read decrypted JSON
                    std::ifstream jsonFile(decryptedPath);
                    if (jsonFile.is_open()) {
                        std::string jsonContent((std::istreambuf_iterator<char>(jsonFile)),
                                                std::istreambuf_iterator<char>());
                        jsonFile.close();

                        // Parse device config from JSON and update global config
                        g_deviceConfig = ParseDeviceConfigFromJson(jsonContent.c_str());

                        // Parse VT-d config from JSON (if present for Intel CPU)
                        if (g_deviceConfig.cpuType == CpuType::Intel) {
                            g_deviceConfig.vtdConfig = ParseVtdConfigFromJson(jsonContent.c_str());
                            if (g_deviceConfig.vtdConfig.loaded) {
                                char logMsg[256];
                                snprintf(logMsg, sizeof(logMsg),
                                    "[*] VT-d config received: regBase=0x%llX, rootTable=0x%llX, QI=%s\n",
                                    (unsigned long long)g_deviceConfig.vtdConfig.registerBase,
                                    (unsigned long long)g_deviceConfig.vtdConfig.rootTableAddr,
                                    g_deviceConfig.vtdConfig.qiEnabled ? "enabled" : "disabled");
                                LogToFile(logMsg);
                            } else {
                                LogToFile("[!] Warning: No VT-d config in device.info (Intel CPU detected)\n");
                            }
                        }

                        // Build UI message with device info
                        wchar_t deviceInfoMsg[512];
                        wchar_t cpuTypeW[64], cpuBrandW[128];
                        MultiByteToWideChar(CP_UTF8, 0, g_deviceConfig.cpuTypeStr, -1, cpuTypeW, 64);
                        MultiByteToWideChar(CP_UTF8, 0, g_deviceConfig.cpuBrand, -1, cpuBrandW, 128);

                        // Check if AMD CPU - show info message
                        bool isAmd = (g_deviceConfig.cpuType == CpuType::AMD);

                        if (isAmd) {
                            swprintf(deviceInfoMsg, 512,
                                L"收到授权验证请求\r\n"
                                L"CPU类型: %s\r\n"
                                L"CPU型号: %s\r\n"
                                L"内存大小: %llu GB\r\n"
                                L"\r\n"
                                L"⚠️ 注意: 检测到AMD CPU\r\n"
                                L"此工具仅支持Intel平台，无法在AMD平台上使用。\r\n",
                                cpuTypeW, cpuBrandW, g_deviceConfig.ramSizeGB);
                        } else {
                            swprintf(deviceInfoMsg, 512,
                                L"收到授权验证请求\r\n"
                                L"CPU类型: %s\r\n"
                                L"CPU型号: %s\r\n"
                                L"内存大小: %llu GB\r\n",
                                cpuTypeW, cpuBrandW, g_deviceConfig.ramSizeGB);
                        }

                        // Post message to main window to display device info and update buttons
                        if (g_hWnd) {
                            wchar_t* msgCopy = new wchar_t[wcslen(deviceInfoMsg) + 1];
                            wcscpy_s(msgCopy, wcslen(deviceInfoMsg) + 1, deviceInfoMsg);
                            PostMessageW(g_hWnd, WM_LICENSE_REQUEST, 0, (LPARAM)msgCopy);

                            // Update button states based on new device config
                            PostMessageW(g_hWnd, WM_UPDATE_BUTTONS, 0, 0);
                        }

                        // Use cached expiration (SDK may not work from background thread)
                        int64_t expiration = g_cachedExpirationTimestamp;

                        // Convert to network byte order
                        int64_t expirationNet = (int64_t)htonll((uint64_t)expiration);

                        // Send expiration response
                        SendSocketMessage(clientSocket, MSG_TYPE_EXPIRATION, &expirationNet, sizeof(expirationNet));

                        // Save device.info (encrypted) next to exe
                        {
                            wchar_t savePath[MAX_PATH];
                            GetModuleFileNameW(nullptr, savePath, MAX_PATH);
                            wchar_t* slash = wcsrchr(savePath, L'\\');
                            if (slash) *(slash + 1) = L'\0';
                            wcscat_s(savePath, L"device.info");

                            if (enc.EncryptFile(std::wstring(decryptedPath), std::wstring(savePath))) {
                                LogToFile("[+] device.info saved (encrypted)\n");
                            } else {
                                LogToFile("[!] Failed to save device.info\n");
                            }
                        }

                        // Clean up temp files
                        DeleteFileW(decryptedPath);
                    } else {
                        // Error reading decrypted file
                        const char* errorMsg = "Failed to read decrypted device.info";
                        SendSocketMessage(clientSocket, MSG_TYPE_ERROR, errorMsg, (uint32_t)strlen(errorMsg));
                    }
                } else {
                    // Error decrypting
                    const char* errorMsg = "Failed to decrypt device.info";
                    SendSocketMessage(clientSocket, MSG_TYPE_ERROR, errorMsg, (uint32_t)strlen(errorMsg));
                }

                DeleteFileW(tempPath);
            } else {
                // Error writing temp file
                const char* errorMsg = "Failed to write temp file";
                SendSocketMessage(clientSocket, MSG_TYPE_ERROR, errorMsg, (uint32_t)strlen(errorMsg));
            }
        }
    }

    closesocket(clientSocket);
}

/**
 * GetLocalIPAddresses - Get all local IPv4 addresses
 * Returns formatted string with all active network IPs
 */
static std::wstring GetLocalIPAddresses() {
    std::wstring result;

    // Get adapter addresses
    ULONG bufferSize = 15000;
    PIP_ADAPTER_ADDRESSES pAddresses = nullptr;
    ULONG retries = 0;
    DWORD dwRetVal = 0;

    do {
        pAddresses = (IP_ADAPTER_ADDRESSES*)malloc(bufferSize);
        if (pAddresses == nullptr) {
            return L"未知";
        }

        dwRetVal = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                       nullptr, pAddresses, &bufferSize);

        if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
            free(pAddresses);
            pAddresses = nullptr;
        } else {
            break;
        }
        retries++;
    } while (dwRetVal == ERROR_BUFFER_OVERFLOW && retries < 3);

    if (dwRetVal != NO_ERROR) {
        if (pAddresses) free(pAddresses);
        return L"未知";
    }

    // Iterate through adapters to find active IPv4 addresses
    bool first = true;
    PIP_ADAPTER_ADDRESSES pCurrAddresses = pAddresses;
    while (pCurrAddresses) {
        // Skip loopback and down interfaces
        if (pCurrAddresses->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            pCurrAddresses->OperStatus != IfOperStatusUp) {
            pCurrAddresses = pCurrAddresses->Next;
            continue;
        }

        // Get unicast addresses
        PIP_ADAPTER_UNICAST_ADDRESS pUnicast = pCurrAddresses->FirstUnicastAddress;
        while (pUnicast) {
            if (pUnicast->Address.lpSockaddr->sa_family == AF_INET) {
                sockaddr_in* sa_in = (sockaddr_in*)pUnicast->Address.lpSockaddr;
                char ipStr[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &(sa_in->sin_addr), ipStr, INET_ADDRSTRLEN);

                // Convert to wide string
                wchar_t wideIP[INET_ADDRSTRLEN];
                MultiByteToWideChar(CP_ACP, 0, ipStr, -1, wideIP, INET_ADDRSTRLEN);

                if (!first) {
                    result += L", ";
                }
                result += wideIP;
                first = false;
            }
            pUnicast = pUnicast->Next;
        }

        pCurrAddresses = pCurrAddresses->Next;
    }

    if (pAddresses) {
        free(pAddresses);
    }

    return result.empty() ? L"未知" : result;
}

static void SocketServerThread() {
    // Initialize Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return;
    }

    // Create listening socket
    g_listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listenSocket == INVALID_SOCKET) {
        WSACleanup();
        return;
    }

    // Allow address reuse
    int optval = 1;
    setsockopt(g_listenSocket, SOL_SOCKET, SO_REUSEADDR, (const char*)&optval, sizeof(optval));

    // Bind to port
    sockaddr_in serverAddr = {0};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(SOCKET_PORT);

    if (bind(g_listenSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
        WSACleanup();
        return;
    }

    // Listen for connections
    if (listen(g_listenSocket, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
        WSACleanup();
        return;
    }

    // Accept connections
    while (g_serverRunning) {
        // Set timeout for accept
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(g_listenSocket, &readfds);

        timeval timeout;
        timeout.tv_sec = 1;
        timeout.tv_usec = 0;

        int result = select(0, &readfds, nullptr, nullptr, &timeout);
        if (result > 0) {
            SOCKET clientSocket = accept(g_listenSocket, nullptr, nullptr);
            if (clientSocket != INVALID_SOCKET) {
                // Handle client in a new thread
                std::thread clientThread(HandleClient, clientSocket);
                clientThread.detach();
            }
        }
    }

    // Cleanup
    if (g_listenSocket != INVALID_SOCKET) {
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
    }
    WSACleanup();
}

//-----------------------------------------------------------------------------
// WinMain
//-----------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                    PWSTR pCmdLine, int nCmdShow) {

    INITCOMMONCONTROLSEX icex = { sizeof(icex), ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS };
    InitCommonControlsEx(&icex);

    // Check license expiration on startup
    if (!InitializeLicense()) {
        MessageBoxW(nullptr,
            L"===== 授权验证失败 =====\n\n"
            L"错误: 无法初始化授权系统\n\n"
            L"可能原因:\n"
            L"  • 授权文件丢失或损坏\n"
            L"  • 授权服务未正确安装\n"
            L"  • 系统时间异常\n\n"
            L"程序将退出。\n"
            L"请联系管理员解决授权问题。",
            L"HDC - 副机 (Intel) - 授权错误",
            MB_OK | MB_ICONERROR | MB_SYSTEMMODAL);
        return 1;
    }

    int64_t expirationTimestamp = GetExpirationTimestamp();
    if (expirationTimestamp <= 0) {
        MessageBoxW(nullptr,
            L"===== 授权验证失败 =====\n\n"
            L"错误: 无法获取授权有效期\n\n"
            L"可能原因:\n"
            L"  • 授权数据读取失败\n"
            L"  • 授权格式不正确\n"
            L"  • 授权已被篡改\n\n"
            L"程序将退出。\n"
            L"请联系管理员重新授权。",
            L"HDC - 副机 (Intel) - 授权错误",
            MB_OK | MB_ICONERROR | MB_SYSTEMMODAL);
        return 1;
    }

    // Cache expiration for socket handler (SDK may not work from background thread)
    g_cachedExpirationTimestamp = expirationTimestamp;

    time_t now = time(nullptr);
    if (now >= expirationTimestamp) {
        // Calculate expiration date for display
        struct tm expiredTm;
        localtime_s(&expiredTm, &expirationTimestamp);
        wchar_t expiredDateStr[64];
        wcsftime(expiredDateStr, 64, L"%Y年%m月%d日", &expiredTm);

        wchar_t expiredMsg[256];
        swprintf(expiredMsg, 256,
            L"===== 授权已过期 =====\n\n"
            L"您的授权已于 %s 过期。\n\n"
            L"程序将退出。\n"
            L"请联系管理员续期授权。",
            expiredDateStr);

        MessageBoxW(nullptr, expiredMsg,
            L"HDC - 副机 (Intel) - 授权过期",
            MB_OK | MB_ICONERROR | MB_SYSTEMMODAL);
        return 1;
    }

    // Calculate days remaining
    int64_t secondsRemaining = expirationTimestamp - now;
    int daysRemaining = (int)(secondsRemaining / 86400);

    WNDCLASSEX wc = {0};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = CLASS_NAME;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hIconSm = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    RegisterClassEx(&wc);

    g_hWnd = CreateWindowEx(
        0, CLASS_NAME, APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 600, 500,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!g_hWnd) return 1;

    g_hFont = CreateFont(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    // 检测可行性 button (initially disabled)
    g_hBtnDetect = CreateWindow(
        L"BUTTON", L"检测可行性",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
        0, 0, 0, 0, g_hWnd, (HMENU)IDC_BTN_DETECT, hInstance, nullptr
    );
    SendMessage(g_hBtnDetect, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // 开始操作 button (initially disabled)
    g_hBtnStart = CreateWindow(
        L"BUTTON", L"开始操作",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
        0, 0, 0, 0, g_hWnd, (HMENU)IDC_BTN_START, hInstance, nullptr
    );
    SendMessage(g_hBtnStart, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // 诊断 button (initially disabled, enabled after operation succeeds)
    g_hBtnDiagnose = CreateWindow(
        L"BUTTON", L"诊断",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
        0, 0, 0, 0, g_hWnd, (HMENU)IDC_BTN_DIAGNOSE, hInstance, nullptr
    );
    SendMessage(g_hBtnDiagnose, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Build initial log message with license info
    struct tm expirationTm;
    localtime_s(&expirationTm, &expirationTimestamp);
    wchar_t expirationDateStr[64];
    wcsftime(expirationDateStr, 64, L"%Y年%m月%d日", &expirationTm);

    // Get local IP addresses
    std::wstring localIPs = GetLocalIPAddresses();

    wchar_t initialLogText[1024];
    swprintf(initialLogText, 1024,
        L"===== HDC 授权服务器 =====\r\n"
        L"状态: 已启动\r\n"
        L"本机IP: %s\r\n"
        L"监听端口: %d\r\n"
        L"\r\n"
        L"授权信息:\r\n"
        L"  有效期至: %s\r\n"
        L"  剩余天数: %d 天\r\n"
        L"\r\n"
        L"等待主机连接...\r\n",
        localIPs.c_str(),
        SOCKET_PORT,
        expirationDateStr,
        daysRemaining);

    // Log edit box
    g_hEditLog = CreateWindowEx(
        WS_EX_CLIENTEDGE, L"EDIT", initialLogText,
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        0, 0, 0, 0, g_hWnd, (HMENU)IDC_EDIT_LOG, hInstance, nullptr
    );
    SendMessage(g_hEditLog, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Check for existing device.info file from previous session
    {
        wchar_t deviceInfoPath[MAX_PATH];
        GetModuleFileNameW(nullptr, deviceInfoPath, MAX_PATH);
        wchar_t* slash = wcsrchr(deviceInfoPath, L'\\');
        if (slash) *(slash + 1) = L'\0';
        wcscat_s(deviceInfoPath, L"device.info");

        if (GetFileAttributesW(deviceInfoPath) != INVALID_FILE_ATTRIBUTES) {
            int result = MessageBoxW(g_hWnd,
                L"检测到上次保存的设备信息文件，是否使用？\n如果不能确定，请开启主机软件重新加载。",
                APP_TITLE, MB_YESNO | MB_ICONQUESTION);

            if (result == IDYES) {
                // Decrypt and parse device.info
                wchar_t tempDecrypted[MAX_PATH];
                GetTempPathW(MAX_PATH, tempDecrypted);
                wcscat_s(tempDecrypted, L"device_info_load.json");

                FileEncryption enc;
                if (enc.DecryptFile(std::wstring(deviceInfoPath), std::wstring(tempDecrypted))) {
                    std::ifstream jsonFile(tempDecrypted);
                    if (jsonFile.is_open()) {
                        std::string jsonContent((std::istreambuf_iterator<char>(jsonFile)),
                                                std::istreambuf_iterator<char>());
                        jsonFile.close();

                        g_deviceConfig = ParseDeviceConfigFromJson(jsonContent.c_str());

                        if (g_deviceConfig.cpuType == CpuType::Intel) {
                            g_deviceConfig.vtdConfig = ParseVtdConfigFromJson(jsonContent.c_str());
                        }

                        if (g_deviceConfig.valid) {
                            wchar_t cpuTypeW[64], cpuBrandW[128];
                            MultiByteToWideChar(CP_UTF8, 0, g_deviceConfig.cpuTypeStr, -1, cpuTypeW, 64);
                            MultiByteToWideChar(CP_UTF8, 0, g_deviceConfig.cpuBrand, -1, cpuBrandW, 128);

                            wchar_t loadMsg[256];
                            swprintf(loadMsg, 256,
                                L"\r\n已加载设备信息:\r\n"
                                L"  CPU: %s - %s\r\n"
                                L"  内存: %llu GB\r\n\r\n",
                                cpuTypeW, cpuBrandW, g_deviceConfig.ramSizeGB);
                            AppendLog(loadMsg);
                            UpdateButtonStates();
                        }
                    }
                    DeleteFileW(tempDecrypted);
                }
            }
        }
    }

    // Start socket server thread
    g_serverRunning = true;
    g_serverThread = std::thread(SocketServerThread);

    ShowWindow(g_hWnd, nCmdShow);
    UpdateWindow(g_hWnd);

    RECT rc;
    GetClientRect(g_hWnd, &rc);
    SendMessage(g_hWnd, WM_SIZE, 0, MAKELPARAM(rc.right, rc.bottom));

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    // Stop socket server
    g_serverRunning = false;
    if (g_serverThread.joinable()) {
        g_serverThread.join();
    }

    return (int)msg.wParam;
}
