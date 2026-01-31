#include "SProtectLicense.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

// Constructor
SProtectLicense::SProtectLicense(const char* serverIP, int serverPort, const char* appName)
    : m_ctx(NULL), m_initialized(false), m_serverPort(serverPort)
{
    strncpy_s(m_serverIP, sizeof(m_serverIP), serverIP, _TRUNCATE);
    strncpy_s(m_appName, sizeof(m_appName), appName, _TRUNCATE);
}

// Destructor
SProtectLicense::~SProtectLicense()
{
    Cleanup();
}

// Initialize connection to cloud server
bool SProtectLicense::Initialize(int timeout, SPErrorCode* pError)
{
    if (m_initialized) {
        return true; // Already initialized
    }

    // Create cloud context
    m_ctx = SP_Cloud_Create();
    if (!m_ctx) {
        if (pError) *pError = SPCODE_NOINIT;
        return false;
    }

    // Configure server connection
    SP_CloudSetConnInfo(m_ctx, m_appName, m_serverIP, m_serverPort, timeout, 1, false);

    // Connect to server
    SPErrorCode err = SPCODE_NOERROR;
    if (!SP_CloudInit(m_ctx, timeout, &err)) {
        if (pError) *pError = err;
        SP_Cloud_Destroy(m_ctx);
        m_ctx = NULL;
        return false;
    }

    m_initialized = true;
    if (pError) *pError = SPCODE_NOERROR;
    return true;
}

// Cleanup and disconnect
void SProtectLicense::Cleanup()
{
    if (m_ctx) {
        SPErrorCode err;
        SP_Cloud_Offline(m_ctx, &err);
        SP_Cloud_Destroy(m_ctx);
        m_ctx = NULL;
    }
    m_initialized = false;
}

// ===== Login Information =====

bool SProtectLicense::GetCardKey(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetCard(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetUsername(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetUser(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetIPAddress(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetIPAddress(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetClientID(int* clientID, SPErrorCode* pError)
{
    if (!m_initialized || !clientID) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetCID(m_ctx, clientID, &err);
    if (pError) *pError = err;
    return result;
}

// ===== License Information =====

bool SProtectLicense::GetCardType(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetCardType(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetAgent(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetCardAgent(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetRemarks(char* buffer, int bufferSize, SPErrorCode* pError)
{
    if (!m_initialized || !buffer) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetRemarks(m_ctx, buffer, &err);
    if (pError) *pError = err;
    return result;
}

// ===== Time Information =====

bool SProtectLicense::GetCreatedTime(__int64* timestamp, SPErrorCode* pError)
{
    if (!m_initialized || !timestamp) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetCreatedTimeStamp(m_ctx, timestamp, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetActivatedTime(__int64* timestamp, SPErrorCode* pError)
{
    if (!m_initialized || !timestamp) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetActivatedTimeStamp(m_ctx, timestamp, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetLastLoginTime(__int64* timestamp, SPErrorCode* pError)
{
    if (!m_initialized || !timestamp) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetLastLoginTimeStamp(m_ctx, timestamp, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetExpiredTime(__int64* timestamp, SPErrorCode* pError)
{
    if (!m_initialized || !timestamp) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetExpiredTimeStamp(m_ctx, timestamp, &err);
    if (pError) *pError = err;
    return result;
}

int SProtectLicense::GetDaysRemaining()
{
    if (!m_initialized) return -1;

    __int64 expiredTS = 0;
    SPErrorCode err;
    if (!SP_Cloud_GetExpiredTimeStamp(m_ctx, &expiredTS, &err)) {
        return -1;
    }

    time_t now = time(NULL);
    __int64 diff = expiredTS - now;
    return (int)(diff / (24 * 60 * 60));
}

// ===== Usage Information =====

bool SProtectLicense::GetPoints(__int64* points, SPErrorCode* pError)
{
    if (!m_initialized || !points) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetFYI(m_ctx, points, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetMaxOpen(int* maxOpen, SPErrorCode* pError)
{
    if (!m_initialized || !maxOpen) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetOpenMaxNum(m_ctx, maxOpen, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetOnlineCount(int* count, SPErrorCode* pError)
{
    if (!m_initialized || !count) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetOnlineCount(m_ctx, count, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetBindStatus(int* status, SPErrorCode* pError)
{
    if (!m_initialized || !status) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetBind(m_ctx, status, &err);
    if (pError) *pError = err;
    return result;
}

bool SProtectLicense::GetBindTime(__int64* time, SPErrorCode* pError)
{
    if (!m_initialized || !time) return false;
    SPErrorCode err;
    bool result = SP_Cloud_GetBindTime(m_ctx, time, &err);
    if (pError) *pError = err;
    return result;
}

// ===== Machine Information =====

bool SProtectLicense::GetMachineCode(char* buffer, int bufferSize)
{
    if (!m_initialized || !buffer) return false;
    return SP_Cloud_GetPCSign(m_ctx, buffer);
}

// ===== Utility Functions =====

void SProtectLicense::FormatTimestamp(__int64 timestamp, char* buffer, int bufferSize)
{
    if (!buffer || bufferSize < 20) return;

    if (timestamp == 0) {
        strncpy_s(buffer, bufferSize, "Not set", _TRUNCATE);
        return;
    }

    // Convert Unix timestamp to SYSTEMTIME
    __int64 tmpTs = (timestamp + 8 * 60 * 60) * 10000000i64 + 116444736000000000i64;
    FILETIME ft;
    SYSTEMTIME st;
    ft.dwLowDateTime = (DWORD)tmpTs;
    ft.dwHighDateTime = tmpTs >> 32;
    FileTimeToSystemTime(&ft, &st);

    sprintf_s(buffer, bufferSize, "%04d-%02d-%02d %02d:%02d:%02d",
              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

void SProtectLicense::GetErrorMessage(SPErrorCode err, char* buffer, int bufferSize)
{
    if (!buffer) return;
    SP_Cloud_GetErrorMsg(err, buffer);
}
