#ifndef SPROTECT_LICENSE_H
#define SPROTECT_LICENSE_H

#include <Windows.h>
#include "SProtectSDK.h"

#if _WIN64
#include "SPCloud64.h"
#else
#include "SPCloud.h"
#endif

// SProtect License Manager Class
// Encapsulates all license querying functionality
class SProtectLicense {
private:
    PVOID m_ctx;
    bool m_initialized;
    char m_serverIP[64];
    int m_serverPort;
    char m_appName[64];

public:
    // Constructor: Configure server connection
    SProtectLicense(const char* serverIP, int serverPort, const char* appName);

    // Destructor: Cleanup resources
    ~SProtectLicense();

    // Initialize connection to cloud server
    bool Initialize(int timeout, SPErrorCode* pError);

    // Cleanup and disconnect
    void Cleanup();

    // Check if initialized
    bool IsInitialized() const { return m_initialized; }

    // ===== Login Information =====
    bool GetCardKey(char* buffer, int bufferSize, SPErrorCode* pError);
    bool GetUsername(char* buffer, int bufferSize, SPErrorCode* pError);
    bool GetIPAddress(char* buffer, int bufferSize, SPErrorCode* pError);
    bool GetClientID(int* clientID, SPErrorCode* pError);

    // ===== License Information =====
    bool GetCardType(char* buffer, int bufferSize, SPErrorCode* pError);
    bool GetAgent(char* buffer, int bufferSize, SPErrorCode* pError);
    bool GetRemarks(char* buffer, int bufferSize, SPErrorCode* pError);

    // ===== Time Information =====
    bool GetCreatedTime(__int64* timestamp, SPErrorCode* pError);
    bool GetActivatedTime(__int64* timestamp, SPErrorCode* pError);
    bool GetLastLoginTime(__int64* timestamp, SPErrorCode* pError);
    bool GetExpiredTime(__int64* timestamp, SPErrorCode* pError);

    // Calculate days remaining until expiration
    int GetDaysRemaining();

    // ===== Usage Information =====
    bool GetPoints(__int64* points, SPErrorCode* pError);
    bool GetMaxOpen(int* maxOpen, SPErrorCode* pError);
    bool GetOnlineCount(int* count, SPErrorCode* pError);
    bool GetBindStatus(int* status, SPErrorCode* pError);
    bool GetBindTime(__int64* time, SPErrorCode* pError);

    // ===== Machine Information =====
    bool GetMachineCode(char* buffer, int bufferSize);

    // ===== Utility Functions =====
    static void FormatTimestamp(__int64 timestamp, char* buffer, int bufferSize);
    static void GetErrorMessage(SPErrorCode err, char* buffer, int bufferSize);
};

#endif // SPROTECT_LICENSE_H
