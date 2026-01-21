/**
 * @file main.cpp
 * @brief DMAReaper - AMD IOMMU Bypass Tool (Win32 UI)
 */

#pragma execution_character_set("utf-8")

#include "DMAReaper.h"
#include "FileEncryption.h"
#include "resource.h"
#include <Windows.h>
#include <winhttp.h>
#include <CommCtrl.h>
#include <commdlg.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>

#pragma comment(lib, "comctl32.lib")

//-----------------------------------------------------------------------------
// Constants
//-----------------------------------------------------------------------------

#define IDC_BTN_SELECT   1001
#define IDC_EDIT_FILE    1002
#define IDC_BTN_START    1003
#define IDC_BTN_DETECT   1005
#define IDC_BTN_AUTODETECT 1006
#define IDC_EDIT_LOG     1004
#define WM_LOG_MESSAGE   (WM_USER + 1)

static const wchar_t* APP_TITLE = L"HDC - 副机";
static const wchar_t* CLASS_NAME = L"DMAReaperClass";

//-----------------------------------------------------------------------------
// Globals
//-----------------------------------------------------------------------------

static HWND g_hWnd = nullptr;
static HWND g_hBtnSelect = nullptr;
static HWND g_hEditFile = nullptr;
static HWND g_hBtnStart = nullptr;
static HWND g_hBtnDetect = nullptr;
static HWND g_hBtnAutoDetect = nullptr;
static HWND g_hEditLog = nullptr;
static HFONT g_hFont = nullptr;
static std::string g_logBuffer;  // In-memory log buffer (no temp file on disk)
static std::mutex g_logMutex;
static bool g_running = false;
static std::wstring g_deviceFilePath;

//-----------------------------------------------------------------------------
// Device Config
//-----------------------------------------------------------------------------

// CPU type enumeration
enum class CpuType { Unknown, Intel, AMD };

struct DeviceConfig {
    // PCI device information
    int bus = -1;
    int device = -1;
    int function = -1;
    char name[256] = {0};

    // System information
    CpuType cpuType = CpuType::Unknown;
    char cpuTypeStr[32] = {0};
    char cpuBrand[128] = {0};
    uint64_t ramSizeGB = 0;
    uint64_t ramSizeBytes = 0;

    bool valid = false;
};

static DeviceConfig g_deviceConfig;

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

static DeviceConfig LoadDeviceConfig(const wchar_t* path) {
    DeviceConfig config;

    // Get temp path
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    wcscat_s(tempPath, L"device_temp.json");

    // Decrypt the file
    FileEncryption enc;
    if (!enc.DecryptFile(path, tempPath)) {
        return config;
    }

    // Read the decrypted file
    std::ifstream file(tempPath);
    if (!file.is_open()) {
        DeleteFileW(tempPath);
        return config;
    }

    std::string content((std::istreambuf_iterator<char>(file)),
                        std::istreambuf_iterator<char>());
    file.close();

    // Delete temp file
    DeleteFileW(tempPath);

    const char* json = content.c_str();

    // Parse PCI device information
    if (!GetJsonInt(json, "bus", config.bus)) return config;
    if (!GetJsonInt(json, "device", config.device)) return config;
    if (!GetJsonInt(json, "function", config.function)) return config;
    GetJsonString(json, "name", config.name, sizeof(config.name));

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

    config.valid = true;
    return config;
}

//-----------------------------------------------------------------------------
// Logging - Separate UI and File logging
//-----------------------------------------------------------------------------

static void AppendLog(const wchar_t* text) {
    if (!g_hEditLog) return;

    int len = GetWindowTextLength(g_hEditLog);
    SendMessage(g_hEditLog, EM_SETSEL, len, len);
    SendMessage(g_hEditLog, EM_REPLACESEL, FALSE, (LPARAM)text);
    SendMessage(g_hEditLog, EM_SCROLLCARET, 0, 0);
}

// Write only to log file (detailed)
static void LogToFile(const char* message) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    g_logBuffer.append(message);
}

// Write only to UI (minimal)
static void LogToUI(const wchar_t* message) {
    PostMessage(g_hWnd, WM_LOG_MESSAGE, 0, (LPARAM)_wcsdup(message));
}

static void OnLogMessage(LogLevel level, const char* message, void* userData) {
    // Always write detailed logs to file
    LogToFile(message);

    // Only show minimal UI messages
    if (level == LogLevel::UI) {
        // Don't show the actual message, let the code control UI display
    }
}

//-----------------------------------------------------------------------------
// Worker Thread
//-----------------------------------------------------------------------------

// Helper function to encrypt and save log from memory buffer
static void EncryptAndSaveLog() {
    std::lock_guard<std::mutex> lock(g_logMutex);

    g_logBuffer.append("\n=== End of Log ===\n");

    // Encrypt directly from memory buffer - no temp file ever touches disk
    std::wstring encryptedLogPath = L"hdc.log";
    FileEncryption enc;
    enc.EncryptBuffer(g_logBuffer.data(), g_logBuffer.size(), encryptedLogPath);

    // Clear the buffer
    g_logBuffer.clear();
    g_logBuffer.shrink_to_fit();
}

static void DiagnosticWorkerThread() {
    // Clear log buffer and start fresh (all logging in memory)
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    // Write header
    LogToFile("############################################################\n");
    LogToFile("##                                                        ##\n");
    LogToFile("##              DIAGNOSTIC MODE (READ-ONLY)               ##\n");
    LogToFile("##                                                        ##\n");
    LogToFile("##  This scan reads IOMMU state without any modification  ##\n");
    LogToFile("##                                                        ##\n");
    LogToFile("############################################################\n\n");

    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    if (!g_deviceConfig.valid) {
        LogToFile("[-] ERROR: Device configuration invalid\n");
        LogToUI(L"错误: 配置无效\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    // Log system information
    LogToFile("============================================================\n");
    LogToFile("  System Information (from main PC)\n");
    LogToFile("============================================================\n");
    snprintf(logMsg, sizeof(logMsg), "    CPU Type: %s\n", g_deviceConfig.cpuTypeStr);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    CPU Brand: %s\n",
             g_deviceConfig.cpuBrand[0] ? g_deviceConfig.cpuBrand : "Unknown");
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    RAM Size: %llu GB\n\n",
             (unsigned long long)g_deviceConfig.ramSizeGB);
    LogToFile(logMsg);

    // Check CPU type
    if (g_deviceConfig.cpuType == CpuType::Intel) {
        LogToFile("[-] ERROR: Intel CPU not supported for diagnostics\n");
        LogToUI(L"错误: 不支持Intel CPU\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    uint16_t deviceId = ((g_deviceConfig.bus & 0xFF) << 8) |
                        ((g_deviceConfig.device & 0x1F) << 3) |
                        (g_deviceConfig.function & 0x07);

    LogToFile("============================================================\n");
    LogToFile("  Target Device Information\n");
    LogToFile("============================================================\n");
    snprintf(logMsg, sizeof(logMsg), "    Name: %s\n",
             g_deviceConfig.name[0] ? g_deviceConfig.name : "Unknown Device");
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    PCI Location: Bus %d, Device %d, Function %d\n",
             g_deviceConfig.bus, g_deviceConfig.device, g_deviceConfig.function);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    Device ID (encoded): 0x%04X\n\n", deviceId);
    LogToFile(logMsg);

    LogToUI(L"诊断中...\r\n");

    // Initialize DMA
    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::AMD;
    config.ramSizeGB = g_deviceConfig.ramSizeGB > 0 ? g_deviceConfig.ramSizeGB : 64;
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    LogToFile("[*] Initializing DMA connection...\n");

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        LogToUI(L"连接失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    LogToFile("[+] DMA device connected successfully\n\n");

    // Find IOMMU
    LogToFile("[*] Searching for IOMMU...\n");
    uint64_t mmioBase = reaper.FindIommuMmioBase();
    if (mmioBase == 0) {
        LogToFile("[-] ERROR: IOMMU not found\n");
        LogToUI(L"未找到IOMMU\r\n");
        reaper.Close();
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    snprintf(logMsg, sizeof(logMsg), "[+] IOMMU found at MMIO base: 0x%016llX\n\n",
             (unsigned long long)mmioBase);
    LogToFile(logMsg);

    // Run diagnostic scan (read-only)
    LogToFile("############################################################\n");
    LogToFile("##  DIAGNOSTIC SCAN - Reading IOMMU Protection State      ##\n");
    LogToFile("############################################################\n\n");
    DMAReaper::DiagnosticResult diagResult;
    bool success = reaper.DiagnosticScan(mmioBase, deviceId, &diagResult);

    reaper.Close();
    LogToFile("\n[*] DMA device connection closed\n\n");

    if (success) {
        LogToFile("############################################################\n");
        LogToFile("##  DIAGNOSTIC COMPLETE                                   ##\n");
        LogToFile("############################################################\n");

        // Show status based on protection state
        // Passthrough = full access = "normal" situation for DMA tool
        // Protected = restricted access = "abnormal" situation
        if (diagResult.targetIsPassthrough) {
            LogToUI(L"情况正常\r\n");
        } else {
            LogToUI(L"情况不正常\r\n");
        }
    } else {
        LogToFile("############################################################\n");
        LogToFile("##  DIAGNOSTIC FAILED                                     ##\n");
        LogToFile("############################################################\n");
        LogToUI(L"诊断失败\r\n");
    }

    // Encrypt and save log from memory buffer
    EncryptAndSaveLog();

    g_running = false;
    PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
}

static void AutoDetectWorkerThread() {
    // Clear log buffer and start fresh (all logging in memory)
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    // Write header
    LogToFile("############################################################\n");
    LogToFile("##                                                        ##\n");
    LogToFile("##              AUTO-DETECT DMA DEVICE                    ##\n");
    LogToFile("##                                                        ##\n");
    LogToFile("##  This will scan PCI devices to find your DMA board    ##\n");
    LogToFile("##                                                        ##\n");
    LogToFile("############################################################\n\n");

    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    LogToUI(L"正在自动检测DMA设备...\r\n");

    // Initialize DMA
    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::AMD;
    config.ramSizeGB = 64;  // Default, we don't need main PC info for auto-detect
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    LogToFile("[*] Initializing DMA connection...\n");

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        LogToUI(L"连接失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    LogToFile("[+] DMA device connected successfully\n\n");

    // Find IOMMU
    LogToFile("[*] Searching for IOMMU...\n");
    uint64_t mmioBase = reaper.FindIommuMmioBase();
    if (mmioBase == 0) {
        LogToFile("[-] ERROR: IOMMU not found\n");
        LogToUI(L"未找到IOMMU\r\n");
        reaper.Close();
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    snprintf(logMsg, sizeof(logMsg), "[+] IOMMU found at MMIO base: 0x%016llX\n\n",
             (unsigned long long)mmioBase);
    LogToFile(logMsg);

    // Run auto-detect
    LogToFile("############################################################\n");
    LogToFile("##  Starting DMA Device Auto-Detection                    ##\n");
    LogToFile("############################################################\n\n");

    DMAReaper::AutoDetectResult detectResult;
    bool success = reaper.AutoDetectDmaDevice(mmioBase, &detectResult);

    reaper.Close();
    LogToFile("\n[*] DMA device connection closed\n\n");

    if (success && detectResult.found) {
        LogToFile("############################################################\n");
        LogToFile("##  AUTO-DETECT COMPLETE - DEVICE FOUND!                  ##\n");
        LogToFile("############################################################\n");
        snprintf(logMsg, sizeof(logMsg),
            "[+] DMA Device: Bus %d, Device %d, Function %d\n",
            detectResult.bus, detectResult.device, detectResult.function);
        LogToFile(logMsg);
        snprintf(logMsg, sizeof(logMsg), "[+] Device ID: 0x%04X\n", detectResult.deviceId);
        LogToFile(logMsg);

        // Show result on UI
        wchar_t uiMsg[256];
        swprintf(uiMsg, 256, L"找到DMA设备!\r\nBus: %d, Device: %d, Function: %d\r\nID: 0x%04X\r\n",
                 detectResult.bus, detectResult.device, detectResult.function, detectResult.deviceId);
        LogToUI(uiMsg);
    } else {
        LogToFile("############################################################\n");
        LogToFile("##  AUTO-DETECT FAILED - DEVICE NOT FOUND                 ##\n");
        LogToFile("############################################################\n");
        LogToUI(L"未找到DMA设备\r\n");
    }

    // Encrypt and save log from memory buffer
    EncryptAndSaveLog();

    g_running = false;
    PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
}

static void WorkerThread() {
    // Clear log buffer and start fresh (all logging in memory)
    {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logBuffer.clear();
    }

    // Write header
    LogToFile("============================================================\n");
    LogToFile("  DMAReaper Detailed Log\n");
    LogToFile("============================================================\n\n");

    // Log timestamp
    SYSTEMTIME st;
    GetLocalTime(&st);
    char logMsg[512];
    snprintf(logMsg, sizeof(logMsg), "[*] Start Time: %04d-%02d-%02d %02d:%02d:%02d\n\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    LogToFile(logMsg);

    if (!g_deviceConfig.valid) {
        LogToFile("[-] ERROR: Device configuration invalid\n");
        LogToFile("    Please ensure the device.info file is valid and not corrupted.\n");
        LogToUI(L"错误: 配置无效\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    // Log system information from config
    LogToFile("============================================================\n");
    LogToFile("  System Information (from main PC)\n");
    LogToFile("============================================================\n");
    snprintf(logMsg, sizeof(logMsg), "    CPU Type: %s\n", g_deviceConfig.cpuTypeStr);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    CPU Brand: %s\n",
             g_deviceConfig.cpuBrand[0] ? g_deviceConfig.cpuBrand : "Unknown");
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    RAM Size: %llu GB (%llu bytes)\n",
             (unsigned long long)g_deviceConfig.ramSizeGB,
             (unsigned long long)g_deviceConfig.ramSizeBytes);
    LogToFile(logMsg);
    LogToFile("\n");

    // Check CPU type - reject Intel
    if (g_deviceConfig.cpuType == CpuType::Intel) {
        LogToFile("============================================================\n");
        LogToFile("[-] ERROR: Intel CPU detected!\n");
        LogToFile("============================================================\n");
        LogToFile("    This tool currently only supports AMD systems with AMD-Vi (IOMMU).\n");
        LogToFile("    Intel VT-d support is not yet implemented.\n");
        LogToFile("    Please use this tool on an AMD system.\n\n");
        LogToUI(L"错误: 不支持Intel CPU\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    if (g_deviceConfig.cpuType == CpuType::Unknown) {
        LogToFile("[!] WARNING: Unknown CPU type detected.\n");
        LogToFile("    Proceeding with AMD IOMMU assumption...\n\n");
    }

    uint16_t deviceId = ((g_deviceConfig.bus & 0xFF) << 8) |
                        ((g_deviceConfig.device & 0x1F) << 3) |
                        (g_deviceConfig.function & 0x07);

    // Log device information
    LogToFile("============================================================\n");
    LogToFile("  Target Device Information\n");
    LogToFile("============================================================\n");
    snprintf(logMsg, sizeof(logMsg), "    Name: %s\n",
             g_deviceConfig.name[0] ? g_deviceConfig.name : "Unknown Device");
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    PCI Location: Bus %d, Device %d, Function %d\n",
             g_deviceConfig.bus, g_deviceConfig.device, g_deviceConfig.function);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    Device ID (encoded): 0x%04X\n", deviceId);
    LogToFile(logMsg);
    snprintf(logMsg, sizeof(logMsg), "    RAM to map: %llu GB\n\n",
             (unsigned long long)g_deviceConfig.ramSizeGB);
    LogToFile(logMsg);

    LogToUI(L"正在处理...\r\n");

    // Initialize DMA
    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = true;
    config.cpuType = DMAReaper::CpuType::AMD;
    config.ramSizeGB = g_deviceConfig.ramSizeGB > 0 ? g_deviceConfig.ramSizeGB : 64;
    reaper.SetConfig(config);
    reaper.SetLogCallback(OnLogMessage, nullptr);

    snprintf(logMsg, sizeof(logMsg), "[*] Configured RAM size for page tables: %llu GB\n",
             (unsigned long long)config.ramSizeGB);
    LogToFile(logMsg);
    LogToFile("[*] Initializing DMA connection...\n");

    if (!reaper.Initialize("fpga", nullptr)) {
        LogToFile("[-] ERROR: Failed to connect to DMA device\n");
        LogToUI(L"连接失败\r\n");
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    LogToFile("[+] DMA device connected successfully\n\n");

    // Find IOMMU
    LogToFile("[*] Searching for IOMMU...\n");
    uint64_t mmioBase = reaper.FindIommuMmioBase();
    if (mmioBase == 0) {
        LogToFile("[-] ERROR: IOMMU not found\n");
        LogToUI(L"未找到关键数据点\r\n");
        reaper.Close();
        EncryptAndSaveLog();
        g_running = false;
        PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);
        return;
    }

    snprintf(logMsg, sizeof(logMsg), "[+] IOMMU found at MMIO base: 0x%016llX\n\n",
             (unsigned long long)mmioBase);
    LogToFile(logMsg);

    // Apply protection
    LogToFile("[*] Applying DMA protection...\n");
    LogToFile("    This may take a few moments...\n\n");

    bool success = reaper.PreemptiveProtect(mmioBase, deviceId);

    LogToFile("\n");

    reaper.Close();
    LogToFile("[*] DMA device connection closed\n\n");

    if (success) {
        LogToFile("==============================================\n");
        LogToFile("[+] SUCCESS: Protection applied successfully!\n");
        LogToFile("==============================================\n");
        LogToFile("\n[*] You can now start the game.\n");
        LogToUI(L"成功\r\n");
    } else {
        LogToFile("==============================================\n");
        LogToFile("[-] FAILURE: Could not apply protection\n");
        LogToFile("==============================================\n");
        LogToUI(L"失败\r\n");
    }

    // Encrypt and save log from memory buffer
    EncryptAndSaveLog();

    g_running = false;
    PostMessage(g_hWnd, WM_LOG_MESSAGE, 1, 0);  // Signal completion
}

//-----------------------------------------------------------------------------
// Window Procedure
//-----------------------------------------------------------------------------

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        return 0;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_BTN_SELECT && HIWORD(wParam) == BN_CLICKED) {
            // Open file dialog
            OPENFILENAMEW ofn = {0};
            wchar_t szFile[MAX_PATH] = {0};

            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hWnd;
            ofn.lpstrFile = szFile;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrFilter = L"主机文件 (*.info)\0*.info\0所有文件 (*.*)\0*.*\0";
            ofn.nFilterIndex = 1;
            ofn.lpstrTitle = L"选择主机文件";
            ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

            if (GetOpenFileNameW(&ofn)) {
                g_deviceFilePath = szFile;
                SetWindowTextW(g_hEditFile, szFile);

                // Try to load device config
                g_deviceConfig = LoadDeviceConfig(szFile);
                if (g_deviceConfig.valid) {
                    EnableWindow(g_hBtnStart, TRUE);
                    EnableWindow(g_hBtnDetect, TRUE);
                    SetWindowTextW(g_hEditLog, L"文件已加载\r\n");
                } else {
                    EnableWindow(g_hBtnStart, FALSE);
                    EnableWindow(g_hBtnDetect, FALSE);
                    SetWindowTextW(g_hEditLog, L"文件加载失败\r\n");
                }
                // Auto-detect is always enabled (doesn't need config)
                EnableWindow(g_hBtnAutoDetect, TRUE);
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_START && HIWORD(wParam) == BN_CLICKED) {
            if (!g_running && g_deviceConfig.valid) {
                g_running = true;
                EnableWindow(g_hBtnStart, FALSE);
                EnableWindow(g_hBtnDetect, FALSE);
                EnableWindow(g_hBtnAutoDetect, FALSE);
                EnableWindow(g_hBtnSelect, FALSE);
                SetWindowTextW(g_hEditLog, L"");
                std::thread(WorkerThread).detach();
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_DETECT && HIWORD(wParam) == BN_CLICKED) {
            if (!g_running && g_deviceConfig.valid) {
                g_running = true;
                EnableWindow(g_hBtnStart, FALSE);
                EnableWindow(g_hBtnDetect, FALSE);
                EnableWindow(g_hBtnAutoDetect, FALSE);
                EnableWindow(g_hBtnSelect, FALSE);
                SetWindowTextW(g_hEditLog, L"");
                std::thread(DiagnosticWorkerThread).detach();
            }
        }
        else if (LOWORD(wParam) == IDC_BTN_AUTODETECT && HIWORD(wParam) == BN_CLICKED) {
            // Auto-detect doesn't require device config - it finds the device
            if (!g_running) {
                g_running = true;
                EnableWindow(g_hBtnStart, FALSE);
                EnableWindow(g_hBtnDetect, FALSE);
                EnableWindow(g_hBtnAutoDetect, FALSE);
                EnableWindow(g_hBtnSelect, FALSE);
                SetWindowTextW(g_hEditLog, L"");
                std::thread(AutoDetectWorkerThread).detach();
            }
        }
        return 0;

    case WM_LOG_MESSAGE:
        if (lParam == 0 && wParam == 1) {
            // Completion signal
            EnableWindow(g_hBtnStart, g_deviceConfig.valid ? TRUE : FALSE);
            EnableWindow(g_hBtnDetect, g_deviceConfig.valid ? TRUE : FALSE);
            EnableWindow(g_hBtnAutoDetect, TRUE);  // Always enable auto-detect
            EnableWindow(g_hBtnSelect, TRUE);
        } else if (lParam != 0) {
            // Log message
            wchar_t* wstr = (wchar_t*)lParam;
            AppendLog(wstr);
            free(wstr);
        }
        return 0;

    case WM_SIZE: {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        int margin = 10;
        int btnH = 32;
        int editH = 24;
        int btnW = 120;

        // File selection row
        SetWindowPos(g_hEditFile, nullptr, margin, margin, w - margin*3 - btnW, editH, SWP_NOZORDER);
        SetWindowPos(g_hBtnSelect, nullptr, w - margin - btnW, margin, btnW, btnH, SWP_NOZORDER);

        // Button row - Start, Detect, and AutoDetect buttons (3 buttons)
        int startY = margin + editH + margin;
        int btnSpacing = 10;
        int btnAreaWidth = w - margin*2;
        int singleBtnW = (btnAreaWidth - btnSpacing*2) / 3;
        SetWindowPos(g_hBtnStart, nullptr, margin, startY, singleBtnW, btnH, SWP_NOZORDER);
        SetWindowPos(g_hBtnDetect, nullptr, margin + singleBtnW + btnSpacing, startY, singleBtnW, btnH, SWP_NOZORDER);
        SetWindowPos(g_hBtnAutoDetect, nullptr, margin + (singleBtnW + btnSpacing)*2, startY, singleBtnW, btnH, SWP_NOZORDER);

        // Log edit box
        int logY = startY + btnH + margin;
        SetWindowPos(g_hEditLog, nullptr, margin, logY,
                     w - margin*2, h - logY - margin, SWP_NOZORDER);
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
// WinMain
//-----------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                    PWSTR pCmdLine, int nCmdShow) {

    // Init common controls
    INITCOMMONCONTROLSEX icex = { sizeof(icex), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icex);

    // Register window class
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

    // Create main window
    g_hWnd = CreateWindowEx(
        0, CLASS_NAME, APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 600, 500,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!g_hWnd) return 1;

    // Create font
    g_hFont = CreateFont(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    // Create file path edit box
    g_hEditFile = CreateWindowEx(
        WS_EX_CLIENTEDGE,
        L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_EDIT_FILE, hInstance, nullptr
    );
    SendMessage(g_hEditFile, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create Select button
    g_hBtnSelect = CreateWindow(
        L"BUTTON", L"选择主机文件",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_BTN_SELECT, hInstance, nullptr
    );
    SendMessage(g_hBtnSelect, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create Start button (initially disabled)
    g_hBtnStart = CreateWindow(
        L"BUTTON", L"开始",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_BTN_START, hInstance, nullptr
    );
    SendMessage(g_hBtnStart, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create Detect button (initially disabled)
    g_hBtnDetect = CreateWindow(
        L"BUTTON", L"诊断",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_DISABLED,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_BTN_DETECT, hInstance, nullptr
    );
    SendMessage(g_hBtnDetect, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create Auto-Detect button (initially enabled - doesn't need config file)
    g_hBtnAutoDetect = CreateWindow(
        L"BUTTON", L"自动检测",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_BTN_AUTODETECT, hInstance, nullptr
    );
    SendMessage(g_hBtnAutoDetect, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Create log edit box
    g_hEditLog = CreateWindowEx(
        WS_EX_CLIENTEDGE,
        L"EDIT", L"请选择主机文件\r\n",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        0, 0, 0, 0,
        g_hWnd, (HMENU)IDC_EDIT_LOG, hInstance, nullptr
    );
    SendMessage(g_hEditLog, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    // Show window
    ShowWindow(g_hWnd, nCmdShow);
    UpdateWindow(g_hWnd);

    // Trigger initial resize
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    SendMessage(g_hWnd, WM_SIZE, 0, MAKELPARAM(rc.right, rc.bottom));

    // Message loop
    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
