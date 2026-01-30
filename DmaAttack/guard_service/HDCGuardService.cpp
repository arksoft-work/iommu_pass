/**
 * @file HDCGuardService.cpp
 * @brief HDC License Guard Service Implementation
 */

#include "HDCGuardService.h"
#include "../sprotect_license_sdk/SProtectLicense.h"
#include "../amd/DMAReaper.h"
#include <stdio.h>
#include <time.h>
#include <sddl.h>

//-----------------------------------------------------------------------------
// Singleton Instance
//-----------------------------------------------------------------------------

HDCGuardService& HDCGuardService::GetInstance() {
    static HDCGuardService instance;
    return instance;
}

HDCGuardService::HDCGuardService()
    : m_statusHandle(nullptr)
    , m_stopEvent(nullptr)
    , m_timerQueue(nullptr)
    , m_timer(nullptr)
    , m_dmaBlocked(false)
{
    ZeroMemory(&m_status, sizeof(m_status));
    ZeroMemory(&m_config, sizeof(m_config));
}

HDCGuardService::~HDCGuardService() {
    if (m_timer && m_timerQueue) {
        DeleteTimerQueueTimer(m_timerQueue, m_timer, nullptr);
    }
    if (m_timerQueue) {
        DeleteTimerQueue(m_timerQueue);
    }
    if (m_stopEvent) {
        CloseHandle(m_stopEvent);
    }
}

//-----------------------------------------------------------------------------
// Service Main Entry Point
//-----------------------------------------------------------------------------

void WINAPI HDCGuardService::ServiceMain(DWORD argc, LPWSTR* argv) {
    HDCGuardService& service = GetInstance();

    // Register service control handler
    service.m_statusHandle = RegisterServiceCtrlHandlerExW(
        SERVICE_NAME,
        ServiceCtrlHandler,
        nullptr
    );

    if (!service.m_statusHandle) {
        return;
    }

    // Initialize service status
    service.m_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    service.m_status.dwServiceSpecificExitCode = 0;

    // Report initial status
    service.SetServiceStatus(SERVICE_START_PENDING);

    // Create stop event
    service.m_stopEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);
    if (!service.m_stopEvent) {
        service.SetServiceStatus(SERVICE_STOPPED, GetLastError());
        return;
    }

    // Load configuration
    service.LoadGuardConfig();

    // Report running status
    service.SetServiceStatus(SERVICE_RUNNING);

    // Log service start
    service.Log(L"HDC Guard Service started");

    // Run service
    service.Run();

    // Cleanup and stop
    service.SetServiceStatus(SERVICE_STOPPED);
}

//-----------------------------------------------------------------------------
// Service Control Handler
//-----------------------------------------------------------------------------

DWORD WINAPI HDCGuardService::ServiceCtrlHandler(DWORD ctrlCode, DWORD eventType,
                                                  LPVOID eventData, LPVOID context) {
    HDCGuardService& service = GetInstance();

    switch (ctrlCode) {
    case SERVICE_CONTROL_STOP:
        service.Log(L"Service stop requested");
        service.Stop();
        return NO_ERROR;

    case SERVICE_CONTROL_SHUTDOWN:
        service.Log(L"System shutdown - stopping service");
        service.Stop();
        return NO_ERROR;

    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;

    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

//-----------------------------------------------------------------------------
// Service Status Reporting
//-----------------------------------------------------------------------------

void HDCGuardService::SetServiceStatus(DWORD currentState, DWORD exitCode, DWORD waitHint) {
    static DWORD checkPoint = 1;

    m_status.dwCurrentState = currentState;
    m_status.dwWin32ExitCode = exitCode;
    m_status.dwWaitHint = waitHint;

    if (currentState == SERVICE_START_PENDING) {
        m_status.dwControlsAccepted = 0;
    } else {
        m_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    }

    if (currentState == SERVICE_RUNNING || currentState == SERVICE_STOPPED) {
        m_status.dwCheckPoint = 0;
    } else {
        m_status.dwCheckPoint = checkPoint++;
    }

    ::SetServiceStatus(m_statusHandle, &m_status);
}

//-----------------------------------------------------------------------------
// Service Run Loop
//-----------------------------------------------------------------------------

void HDCGuardService::Run() {
    // Create timer queue
    m_timerQueue = CreateTimerQueue();
    if (!m_timerQueue) {
        LogError(L"Failed to create timer queue", GetLastError());
        return;
    }

    // Perform initial license check
    CheckLicenseAndEnforce();

    // Create timer for periodic checks (every hour)
    if (!CreateTimerQueueTimer(
            &m_timer,
            m_timerQueue,
            TimerCallback,
            this,
            LICENSE_CHECK_INTERVAL_MS,  // First check after 1 hour
            LICENSE_CHECK_INTERVAL_MS,  // Subsequent checks every hour
            WT_EXECUTELONGFUNCTION)) {
        LogError(L"Failed to create timer", GetLastError());
        return;
    }

    // Wait for stop signal
    WaitForSingleObject(m_stopEvent, INFINITE);

    // Cleanup timer
    if (m_timer && m_timerQueue) {
        DeleteTimerQueueTimer(m_timerQueue, m_timer, INVALID_HANDLE_VALUE);
        m_timer = nullptr;
    }

    if (m_timerQueue) {
        DeleteTimerQueue(m_timerQueue);
        m_timerQueue = nullptr;
    }

    Log(L"Service stopped");
}

void HDCGuardService::Stop() {
    SetServiceStatus(SERVICE_STOP_PENDING);
    SetEvent(m_stopEvent);
}

//-----------------------------------------------------------------------------
// Timer Callback
//-----------------------------------------------------------------------------

void CALLBACK HDCGuardService::TimerCallback(PVOID lpParam, BOOLEAN timerOrWaitFired) {
    HDCGuardService* service = static_cast<HDCGuardService*>(lpParam);
    if (service) {
        service->CheckLicenseAndEnforce();
    }
}

//-----------------------------------------------------------------------------
// License Checking and Enforcement
//-----------------------------------------------------------------------------

void HDCGuardService::CheckLicenseAndEnforce() {
    Log(L"Checking license status...");

    int daysRemaining = 0;
    bool licenseValid = CheckLicense(daysRemaining);

    wchar_t logMsg[512];

    if (licenseValid) {
        if (daysRemaining < 0) {
            // License expired
            swprintf(logMsg, 512, L"LICENSE EXPIRED! Days remaining: %d", daysRemaining);
            Log(logMsg);

            if (!m_dmaBlocked) {
                Log(L"Blocking DMA due to expired license...");

                if (BlockDMA()) {
                    m_dmaBlocked = true;
                    SaveGuardConfig();
                    Log(L"DMA successfully blocked");

                    // Show message box to user (if interactive session)
                    MessageBoxW(nullptr,
                        L"授权已过期！\n\nDMA访问已被阻止。\n\n请联系管理员续费。",
                        L"HDC Guard Service - 授权过期",
                        MB_OK | MB_ICONERROR | MB_SYSTEMMODAL | MB_SETFOREGROUND);
                } else {
                    LogError(L"Failed to block DMA", GetLastError());
                }
            } else {
                Log(L"DMA already blocked");
            }
        } else {
            // License still valid
            swprintf(logMsg, 512, L"License valid. Days remaining: %d", daysRemaining);
            Log(logMsg);

            // Warn if expiring soon (less than 7 days)
            if (daysRemaining < 7) {
                swprintf(logMsg, 512,
                    L"WARNING: License expiring soon! Only %d days remaining", daysRemaining);
                Log(logMsg);
            }
        }
    } else {
        // Failed to check license (network error, etc.)
        Log(L"Failed to check license - network error or server unavailable");
        Log(L"Will retry on next check interval (continuing operation)");
        // Per user requirement: retry forever, don't block on network failure
    }
}

bool HDCGuardService::CheckLicense(int& daysRemaining) {
    SProtectLicense license(LICENSE_SERVER_IP, LICENSE_SERVER_PORT, LICENSE_APP_NAME);
    SPErrorCode err = SPCODE_NOERROR;

    // Try to initialize with 30 second timeout
    if (!license.Initialize(30000, &err)) {
        char errorMsg[256] = {0};
        SProtectLicense::GetErrorMessage(err, errorMsg, sizeof(errorMsg));

        wchar_t wideMsg[512];
        MultiByteToWideChar(CP_UTF8, 0, errorMsg, -1, wideMsg, 512);

        wchar_t logMsg[1024];
        swprintf(logMsg, 1024, L"License check failed: %s", wideMsg);
        Log(logMsg);

        return false;
    }

    daysRemaining = license.GetDaysRemaining();
    return true;
}

bool HDCGuardService::BlockDMA() {
    // Check if we have valid config
    if (m_config.mmioBase == 0 || m_config.deviceId == 0) {
        Log(L"Cannot block DMA - no valid configuration found");
        Log(L"Please run AMD application first to establish DMA bypass");
        return false;
    }

    Log(L"Attempting to block DMA...");

    // Initialize DMA device
    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = false;
    config.cpuType = DMAReaper::CpuType::AMD;
    config.ramSizeGB = m_config.ramSizeGB;
    reaper.SetConfig(config);

    if (!reaper.Initialize("fpga", nullptr)) {
        Log(L"Failed to initialize DMA device");
        return false;
    }

    // Block DMA by modifying page tables to disable R/W permissions
    // This is done by rebuilding the identity page tables with R=0, W=0
    bool success = reaper.BlockDmaAccess(m_config.mmioBase, m_config.deviceId);

    reaper.Close();

    return success;
}

//-----------------------------------------------------------------------------
// Configuration Management
//-----------------------------------------------------------------------------

bool HDCGuardService::LoadGuardConfig() {
    wchar_t configPath[MAX_PATH];
    GetModuleFileNameW(nullptr, configPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(configPath, L'\\');
    if (lastSlash) {
        wcscpy(lastSlash + 1, L"guard_config.dat");
    }

    HANDLE hFile = CreateFileW(configPath, GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        Log(L"No configuration file found - first run");
        return false;
    }

    DWORD bytesRead = 0;
    bool success = ReadFile(hFile, &m_config, sizeof(m_config), &bytesRead, nullptr);
    CloseHandle(hFile);

    if (success && bytesRead == sizeof(m_config)) {
        wchar_t logMsg[512];
        swprintf(logMsg, 512, L"Configuration loaded: DMA blocked=%d, MMIO=0x%llX, DeviceID=0x%04X",
                 m_config.dmaBlocked, m_config.mmioBase, m_config.deviceId);
        Log(logMsg);
        m_dmaBlocked = m_config.dmaBlocked;
        return true;
    }

    Log(L"Failed to load configuration");
    return false;
}

void HDCGuardService::SaveGuardConfig() {
    wchar_t configPath[MAX_PATH];
    GetModuleFileNameW(nullptr, configPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(configPath, L'\\');
    if (lastSlash) {
        wcscpy(lastSlash + 1, L"guard_config.dat");
    }

    m_config.dmaBlocked = m_dmaBlocked;

    HANDLE hFile = CreateFileW(configPath, GENERIC_WRITE, 0,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        LogError(L"Failed to save configuration", GetLastError());
        return;
    }

    DWORD bytesWritten = 0;
    WriteFile(hFile, &m_config, sizeof(m_config), &bytesWritten, nullptr);
    CloseHandle(hFile);

    Log(L"Configuration saved");
}

//-----------------------------------------------------------------------------
// Logging
//-----------------------------------------------------------------------------

void HDCGuardService::Log(const wchar_t* message) {
    wchar_t logPath[MAX_PATH];
    GetModuleFileNameW(nullptr, logPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(logPath, L'\\');
    if (lastSlash) {
        wcscpy(lastSlash + 1, LOG_FILE_NAME);
    }

    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t timeStr[64];
    swprintf(timeStr, 64, L"[%04d-%02d-%02d %02d:%02d:%02d] ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    HANDLE hFile = CreateFileW(logPath, FILE_APPEND_DATA, FILE_SHARE_READ,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        SetFilePointer(hFile, 0, nullptr, FILE_END);

        DWORD written = 0;
        WriteFile(hFile, timeStr, (DWORD)(wcslen(timeStr) * sizeof(wchar_t)), &written, nullptr);
        WriteFile(hFile, message, (DWORD)(wcslen(message) * sizeof(wchar_t)), &written, nullptr);
        WriteFile(hFile, L"\r\n", 4, &written, nullptr);

        CloseHandle(hFile);
    }
}

void HDCGuardService::LogError(const wchar_t* message, DWORD errorCode) {
    wchar_t errorMsg[1024];
    swprintf(errorMsg, 1024, L"ERROR: %s (Error Code: %u)", message, errorCode);
    Log(errorMsg);
}

//-----------------------------------------------------------------------------
// Service Installation/Removal
//-----------------------------------------------------------------------------

bool HDCGuardService::InstallService() {
    wchar_t servicePath[MAX_PATH];
    if (!GetModuleFileNameW(nullptr, servicePath, MAX_PATH)) {
        return false;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        return false;
    }

    SC_HANDLE service = CreateServiceW(
        scm,
        SERVICE_NAME,
        SERVICE_DISPLAY_NAME,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,  // Start automatically with Windows
        SERVICE_ERROR_NORMAL,
        servicePath,
        nullptr,  // No load ordering group
        nullptr,  // No tag identifier
        nullptr,  // No dependencies
        L"LocalSystem",  // Run as SYSTEM
        nullptr   // No password
    );

    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    // Set service description
    SERVICE_DESCRIPTIONW sd;
    sd.lpDescription = const_cast<LPWSTR>(SERVICE_DESCRIPTION);
    ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &sd);

    // Configure service recovery options (auto-restart on failure)
    SERVICE_FAILURE_ACTIONSW sfa = {0};
    SC_ACTION actions[3];

    // Restart after 1 second on first 3 failures
    actions[0].Type = SC_ACTION_RESTART;
    actions[0].Delay = 1000;  // 1 second
    actions[1].Type = SC_ACTION_RESTART;
    actions[1].Delay = 1000;
    actions[2].Type = SC_ACTION_RESTART;
    actions[2].Delay = 1000;

    sfa.dwResetPeriod = 86400;  // Reset failure count after 24 hours
    sfa.cActions = 3;
    sfa.lpsaActions = actions;

    ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

    // Set security descriptor to prevent unauthorized stopping
    // Only SYSTEM and Administrators can stop/delete the service
    SECURITY_DESCRIPTOR sd_security;
    InitializeSecurityDescriptor(&sd_security, SECURITY_DESCRIPTOR_REVISION);

    // SDDL: D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)
    // SY = LocalSystem, BA = Builtin Administrators
    // This grants full control to SYSTEM and Admins, but prevents normal users from stopping
    PSECURITY_DESCRIPTOR pSD = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
        SDDL_REVISION_1,
        &pSD,
        nullptr
    );

    if (pSD) {
        SetServiceObjectSecurity(service, DACL_SECURITY_INFORMATION, pSD);
        LocalFree(pSD);
    }

    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    return true;
}

bool HDCGuardService::UninstallService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        return false;
    }

    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_STOP | DELETE);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    // Stop service if running
    SERVICE_STATUS status;
    ControlService(service, SERVICE_CONTROL_STOP, &status);

    // Delete service
    bool success = DeleteService(service);

    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    return success;
}

bool HDCGuardService::StartGuardService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return false;
    }

    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_START);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    bool success = ::StartServiceW(service, 0, nullptr);

    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    return success;
}

bool HDCGuardService::StopGuardService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return false;
    }

    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_STOP);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS status;
    bool success = ControlService(service, SERVICE_CONTROL_STOP, &status);

    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    return success;
}
