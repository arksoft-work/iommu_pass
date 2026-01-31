#include "SProtectWrapper.h"
#include "SProtectLicense.h"
#include "SProtectConfig.h"
#include <Windows.h>
#include <stdio.h>

// Global license manager instance
static SProtectLicense* g_pLicense = nullptr;

bool InitializeLicense() {
    // Check if already initialized
    if (g_pLicense != nullptr) {
        return true;
    }

    // Check if protected by SProtect
    if (!SPIsProtected()) {
        MessageBoxA(NULL,
            "This exe is NOT protected by SProtect!\n\n"
            "Please encrypt with SProtect first.",
            "SProtect Error",
            MB_OK | MB_ICONERROR);
        return false;
    }

    // Create license manager with configured server settings
    g_pLicense = new SProtectLicense(
        SPROTECT_SERVER_IP,
        SPROTECT_SERVER_PORT,
        SPROTECT_APP_NAME
    );

    // Initialize connection to cloud server (30 second timeout)
    SPErrorCode err = SPCODE_NOERROR;
    if (!g_pLicense->Initialize(30000, &err)) {
        // Get error message
        char errorMsg[256] = {0};
        SProtectLicense::GetErrorMessage(err, errorMsg, sizeof(errorMsg));

        // Show detailed error message
        char msg[512];
        sprintf_s(msg,
            "Failed to connect to license server!\n\n"
            "Error: %s\n\n"
            "Please check:\n"
            "• SPServer is running\n"
            "• Server IP/PORT are correct (%s:%d)\n"
            "• Built-in login succeeded\n"
            "• Network connection is available",
            errorMsg, SPROTECT_SERVER_IP, SPROTECT_SERVER_PORT);

        MessageBoxA(NULL, msg, "License Error", MB_OK | MB_ICONERROR);

        // Cleanup failed initialization
        delete g_pLicense;
        g_pLicense = nullptr;
        return false;
    }

    return true;
}

int64_t GetExpirationTimestamp() {
    // Check if initialized
    if (g_pLicense == nullptr) {
        return -1;
    }

    // Get expiration timestamp from SProtect
    __int64 expiredTime = 0;
    SPErrorCode err;

    if (!g_pLicense->GetExpiredTime(&expiredTime, &err)) {
        // Failed to get expiration time
        return -1;
    }

    return (int64_t)expiredTime;
}

void CleanupLicense() {
    if (g_pLicense != nullptr) {
        delete g_pLicense;
        g_pLicense = nullptr;
    }
}
