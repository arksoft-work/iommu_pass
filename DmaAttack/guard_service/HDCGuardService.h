/**
 * @file HDCGuardService.h
 * @brief HDC License Guard Service - Monitors license expiration and blocks DMA
 *
 * This Windows service runs in the background and:
 * 1. Checks license status every hour
 * 2. Blocks DMA by disabling R/W permissions if license expires
 * 3. Logs all actions to file
 * 4. Protected against unauthorized stopping
 */

#ifndef HDC_GUARD_SERVICE_H
#define HDC_GUARD_SERVICE_H

#include <Windows.h>

//-----------------------------------------------------------------------------
// Service Configuration
//-----------------------------------------------------------------------------

#define SERVICE_NAME            L"HDCGuardService"
#define SERVICE_DISPLAY_NAME    L"HDC License Guard Service"
#define SERVICE_DESCRIPTION     L"Monitors HDC license status and enforces license policy"

// Check license every hour
#define LICENSE_CHECK_INTERVAL_MS   (60 * 60 * 1000)  // 1 hour

// License server configuration
#define LICENSE_SERVER_IP       "47.242.117.187"
#define LICENSE_SERVER_PORT     7896
#define LICENSE_APP_NAME        "HDC_AMD"

// Log file path (in service exe directory)
#define LOG_FILE_NAME           L"HDCGuardService.log"

//-----------------------------------------------------------------------------
// Service Control
//-----------------------------------------------------------------------------

class HDCGuardService {
public:
    static HDCGuardService& GetInstance();

    // Service entry point
    static void WINAPI ServiceMain(DWORD argc, LPWSTR* argv);
    static DWORD WINAPI ServiceCtrlHandler(DWORD ctrlCode, DWORD eventType,
                                           LPVOID eventData, LPVOID context);

    // Install/Uninstall service
    static bool InstallService();
    static bool UninstallService();
    static bool StartGuardService();
    static bool StopGuardService();

private:
    HDCGuardService();
    ~HDCGuardService();

    // Prevent copying
    HDCGuardService(const HDCGuardService&) = delete;
    HDCGuardService& operator=(const HDCGuardService&) = delete;

    // Service lifecycle
    void Run();
    void Stop();

    // Service status reporting
    void SetServiceStatus(DWORD currentState, DWORD exitCode = NO_ERROR, DWORD waitHint = 0);

    // Core functionality
    void CheckLicenseAndEnforce();
    bool CheckLicense(int& daysRemaining);
    bool BlockDMA();
    bool LoadGuardConfig();
    void SaveGuardConfig();

    // Logging
    void Log(const wchar_t* message);
    void LogError(const wchar_t* message, DWORD errorCode);

    // Timer callback
    static void CALLBACK TimerCallback(PVOID lpParam, BOOLEAN timerOrWaitFired);

private:
    SERVICE_STATUS m_status;
    SERVICE_STATUS_HANDLE m_statusHandle;
    HANDLE m_stopEvent;
    HANDLE m_timerQueue;
    HANDLE m_timer;
    bool m_dmaBlocked;

    // Guard state file (stores if DMA is blocked)
    struct GuardConfig {
        bool dmaBlocked;
        uint64_t mmioBase;
        uint16_t deviceId;
        uint64_t ramSizeGB;
    };
    GuardConfig m_config;
};

#endif // HDC_GUARD_SERVICE_H
