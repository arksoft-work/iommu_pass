// Example: How to use SProtectLicense class in your application
// Copy this code into your project and customize as needed

#include <Windows.h>
#include <stdio.h>
#include "SProtectLicense.h"

// ========== CONFIGURATION ==========
// Update these to match your SPServer settings
#define SERVER_IP   "47.242.117.187"
#define SERVER_PORT 7896
#define APP_NAME    "YourAppName"  // ← Change this to your app name
// ===================================

int main() {
    // Check if protected by SProtect
    if (!SPIsProtected()) {
        MessageBoxA(NULL, "This exe is NOT protected by SProtect!\nPlease encrypt with SProtect first.", "Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    // Create license manager
    SProtectLicense license(SERVER_IP, SERVER_PORT, APP_NAME);

    // Initialize connection to cloud server
    SPErrorCode err = SPCODE_NOERROR;
    if (!license.Initialize(30000, &err)) {
        char errorMsg[256] = {0};
        SProtectLicense::GetErrorMessage(err, errorMsg, sizeof(errorMsg));

        char msg[512];
        sprintf_s(msg, "Failed to connect to license server!\n\nError: %s\n\nPlease check:\n- SPServer is running\n- Server IP/PORT are correct\n- Built-in login succeeded", errorMsg);
        MessageBoxA(NULL, msg, "License Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    // ===== EXAMPLE 1: Check License Expiration =====
    int daysLeft = license.GetDaysRemaining();

    if (daysLeft < 0) {
        MessageBoxA(NULL, "Your license has expired!\nPlease renew your license to continue.", "License Expired", MB_OK | MB_ICONWARNING);
        return 1;
    }

    if (daysLeft < 7) {
        char msg[256];
        sprintf_s(msg, "Warning: Your license will expire in %d days.\nPlease renew soon.", daysLeft);
        MessageBoxA(NULL, msg, "License Expiring Soon", MB_OK | MB_ICONWARNING);
    }

    // ===== EXAMPLE 2: Display License Information =====
    char cardKey[42] = {0};
    char username[33] = {0};
    __int64 expiredTime = 0;
    char expireStr[64] = {0};

    license.GetCardKey(cardKey, sizeof(cardKey), &err);
    license.GetUsername(username, sizeof(username), &err);
    license.GetExpiredTime(&expiredTime, &err);
    SProtectLicense::FormatTimestamp(expiredTime, expireStr, sizeof(expireStr));

    char licenseInfo[512];
    sprintf_s(licenseInfo,
        "License Information:\n\n"
        "Card Key: %s\n"
        "Username: %s\n"
        "Expires: %s\n"
        "Days Remaining: %d days",
        cardKey, username[0] ? username : "N/A", expireStr, daysLeft);

    MessageBoxA(NULL, licenseInfo, "License Info", MB_OK | MB_ICONINFORMATION);

    // ===== EXAMPLE 3: Check Feature Points =====
    __int64 points = 0;
    if (license.GetPoints(&points, &err)) {
        printf("Available points: %lld\n", points);

        if (points < 100) {
            MessageBoxA(NULL, "Insufficient points for this feature!\nPlease recharge.", "Feature Locked", MB_OK | MB_ICONWARNING);
            return 1;
        }
    }

    // ===== EXAMPLE 4: Check Concurrent Sessions =====
    int maxOpen = 0;
    int onlineCount = 0;

    if (license.GetMaxOpen(&maxOpen, &err) && license.GetOnlineCount(&onlineCount, &err)) {
        printf("Sessions: %d / %d online\n", onlineCount, maxOpen);

        if (onlineCount >= maxOpen) {
            MessageBoxA(NULL, "Maximum concurrent sessions reached!\nPlease close other instances.", "Session Limit", MB_OK | MB_ICONWARNING);
            return 1;
        }
    }

    // ===== EXAMPLE 5: Get Machine Code =====
    char machineCode[33] = {0};
    if (license.GetMachineCode(machineCode, sizeof(machineCode))) {
        printf("Machine Code: %s\n", machineCode);
    }

    // ===== Your Application Code Here =====
    printf("License validated successfully!\n");
    printf("Starting application...\n\n");

    // ... your application code ...

    printf("Press any key to exit...\n");
    getchar();

    // Auto-cleanup when license object goes out of scope
    return 0;
}


// ========================================
// ALTERNATIVE PATTERNS
// ========================================

// Pattern 1: Simple expiration check
bool CheckLicenseSimple() {
    SProtectLicense license(SERVER_IP, SERVER_PORT, APP_NAME);
    SPErrorCode err;

    if (!license.Initialize(30000, &err)) {
        return false;
    }

    return license.GetDaysRemaining() >= 0;
}

// Pattern 2: Get license status
struct LicenseStatus {
    bool valid;
    int daysRemaining;
    char cardKey[42];
    __int64 points;
};

bool GetLicenseStatus(LicenseStatus* status) {
    SProtectLicense license(SERVER_IP, SERVER_PORT, APP_NAME);
    SPErrorCode err;

    if (!license.Initialize(30000, &err)) {
        status->valid = false;
        return false;
    }

    status->valid = true;
    status->daysRemaining = license.GetDaysRemaining();
    license.GetCardKey(status->cardKey, sizeof(status->cardKey), &err);
    license.GetPoints(&status->points, &err);

    return true;
}

// Pattern 3: Global license manager
class MyApplication {
private:
    SProtectLicense* m_license;

public:
    MyApplication() : m_license(NULL) {}

    ~MyApplication() {
        if (m_license) {
            delete m_license;
        }
    }

    bool Initialize() {
        m_license = new SProtectLicense(SERVER_IP, SERVER_PORT, APP_NAME);

        SPErrorCode err;
        if (!m_license->Initialize(30000, &err)) {
            delete m_license;
            m_license = NULL;
            return false;
        }

        // Check license validity
        if (m_license->GetDaysRemaining() < 0) {
            delete m_license;
            m_license = NULL;
            return false;
        }

        return true;
    }

    int GetDaysRemaining() {
        return m_license ? m_license->GetDaysRemaining() : -1;
    }

    void Run() {
        // Your application logic here
    }
};
