/**
 * @file main.cpp
 * @brief DMAReaper - IOMMU Bypass Tool (AMD & Intel)
 *
 * Simplified workflow:
 *   1. Read device.json for target device (bus/dev/func)
 *   2. Auto-detect CPU type (AMD IOMMU / Intel VT-d)
 *   3. Scan IOMMU and locate MMIO base
 *   4. Run preemptive protection
 *   5. Verify success
 */

#include "DMAReaper.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>

//-----------------------------------------------------------------------------
// JSON Parser (minimal - for device.json)
//-----------------------------------------------------------------------------

struct DeviceConfig {
    int bus = -1;
    int device = -1;
    int function = -1;
    char name[256] = {0};
    bool valid = false;
};

// Simple JSON value extractor
static bool GetJsonInt(const char* json, const char* key, int& value) {
    char searchKey[64];
    snprintf(searchKey, sizeof(searchKey), "\"%s\"", key);

    const char* pos = strstr(json, searchKey);
    if (!pos) return false;

    pos = strchr(pos, ':');
    if (!pos) return false;
    pos++;

    // Skip whitespace
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;

    value = atoi(pos);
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

    // Skip whitespace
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

static DeviceConfig LoadDeviceConfig(const char* path) {
    DeviceConfig config;

    // Read file
    std::ifstream file(path);
    if (!file.is_open()) {
        printf("[-] Cannot open device config: %s\n", path);
        return config;
    }

    std::string content((std::istreambuf_iterator<char>(file)),
                        std::istreambuf_iterator<char>());
    file.close();

    const char* json = content.c_str();

    // Parse required fields
    if (!GetJsonInt(json, "bus", config.bus)) {
        printf("[-] Missing 'bus' in config\n");
        return config;
    }

    if (!GetJsonInt(json, "device", config.device)) {
        printf("[-] Missing 'device' in config\n");
        return config;
    }

    if (!GetJsonInt(json, "function", config.function)) {
        printf("[-] Missing 'function' in config\n");
        return config;
    }

    GetJsonString(json, "name", config.name, sizeof(config.name));

    config.valid = true;
    return config;
}

//-----------------------------------------------------------------------------
// Command Line Parsing
//-----------------------------------------------------------------------------

void PrintUsage(const char* progName) {
    printf("Usage: %s [options]\n", progName);
    printf("\n");
    printf("Options:\n");
    printf("  -c, --config FILE   Device config file (default: device.json)\n");
    printf("  -d, --device DEV    LeechCore device string (default: fpga)\n");
    printf("  -r, --remote ADDR   Remote LeechCore agent (e.g., rpc://192.168.1.100)\n");
    printf("  -l, --list          List protected devices only (don't apply bypass)\n");
    printf("  -v, --verbose       Enable verbose debug output\n");
    printf("  -h, --help          Show this help message\n");
    printf("\n");
    printf("Device Config (device.json):\n");
    printf("  {\n");
    printf("    \"bus\": 3,\n");
    printf("    \"device\": 0,\n");
    printf("    \"function\": 0,\n");
    printf("    \"name\": \"DMA Board\"\n");
    printf("  }\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s                        # Run with device.json\n", progName);
    printf("  %s -c mydevice.json       # Use custom config\n", progName);
    printf("  %s -l                     # List protected devices\n", progName);
    printf("  %s -r rpc://192.168.1.100 # Connect to remote agent\n", progName);
    printf("\n");
}

//-----------------------------------------------------------------------------
// Main Entry Point
//-----------------------------------------------------------------------------

int main(int argc, char* argv[]) {
    const char* configPath = "device.json";
    const char* device = "fpga";
    const char* remote = nullptr;
    bool verbose = false;
    bool listOnly = false;

    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            PrintUsage(argv[0]);
            return 0;
        }
        else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            configPath = argv[++i];
        }
        else if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--device") == 0) && i + 1 < argc) {
            device = argv[++i];
        }
        else if ((strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--remote") == 0) && i + 1 < argc) {
            remote = argv[++i];
        }
        else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        }
        else if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--list") == 0) {
            listOnly = true;
        }
        else {
            printf("Unknown option: %s\n", argv[i]);
            PrintUsage(argv[0]);
            return 1;
        }
    }

    printf("\n");
    printf("============================================================\n");
    printf("  DMAReaper - IOMMU Bypass Tool (AMD & Intel)\n");
    printf("============================================================\n\n");

    // Step 1: Load device config
    printf("[*] Step 1: Loading device configuration...\n");
    DeviceConfig devConfig = LoadDeviceConfig(configPath);
    if (!devConfig.valid) {
        printf("[-] Failed to load device config from: %s\n", configPath);
        printf("\n[!] Create device.json with your DMA board's bus/device/function:\n");
        printf("    {\n");
        printf("      \"bus\": 3,\n");
        printf("      \"device\": 0,\n");
        printf("      \"function\": 0\n");
        printf("    }\n");
        return 1;
    }

    // Calculate Device ID from bus/device/function
    uint16_t deviceId = ((devConfig.bus & 0xFF) << 8) |
                        ((devConfig.device & 0x1F) << 3) |
                        (devConfig.function & 0x07);

    printf("[+] Target device: %s\n", devConfig.name[0] ? devConfig.name : "DMA Board");
    printf("    Bus: %d, Device: %d, Function: %d\n",
           devConfig.bus, devConfig.device, devConfig.function);
    printf("    Device ID: 0x%04X\n\n", deviceId);

    // Step 2: Initialize DMA connection
    printf("[*] Step 2: Initializing DMA connection...\n");
    DMAReaper reaper;
    DMAReaper::Config config;
    config.verbose = verbose;
    config.cpuType = DMAReaper::CpuType::Auto;  // Auto-detect CPU type
    reaper.SetConfig(config);

    if (!reaper.Initialize(device, remote)) {
        printf("[-] Failed to initialize DMA device\n");
        return 1;
    }
    printf("[+] DMA connection established\n\n");

    // Step 3: Find IOMMU MMIO Base (this also detects CPU type)
    printf("[*] Step 3: Scanning for IOMMU MMIO base...\n");
    uint64_t mmioBase = reaper.FindIommuMmioBase();
    if (mmioBase == 0) {
        printf("[-] Failed to find IOMMU MMIO base\n");
        printf("[!] Try specifying manually or check if IOMMU is enabled in BIOS\n");
        reaper.Close();
        return 1;
    }

    // Display detected CPU type
    DMAReaper::CpuType detectedCpu = reaper.GetDetectedCpuType();
    const char* cpuTypeStr = (detectedCpu == DMAReaper::CpuType::Intel) ? "Intel VT-d" : "AMD IOMMU";
    printf("[+] Detected: %s\n", cpuTypeStr);
    printf("[+] IOMMU MMIO Base: 0x%016llX\n\n", mmioBase);

    // Step 4: Get Device/Root Table Base
    const char* tableTypeStr = (detectedCpu == DMAReaper::CpuType::Intel) ? "Root Table" : "Device Table";
    printf("[*] Step 4: Locating %s...\n", tableTypeStr);
    uint64_t deviceTableBase = reaper.GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        printf("[-] Failed to get %s Base\n", tableTypeStr);
        reaper.Close();
        return 1;
    }
    printf("[+] %s Base: 0x%016llX\n\n", tableTypeStr, deviceTableBase);

    // If list only mode, show protected devices and exit
    if (listOnly) {
        printf("[*] Listing protected devices...\n\n");
        reaper.ScanDeviceTable(deviceTableBase);
        reaper.Close();
        printf("\nPress Enter to exit...");
        getchar();
        return 0;
    }

    // Step 5: Apply preemptive protection
    printf("[*] Step 5: Applying preemptive protection...\n\n");
    bool success = reaper.PreemptiveProtect(mmioBase, deviceId);

    // Step 6: Verify result
    printf("[*] Step 6: Final verification...\n\n");
    reaper.ScanDeviceTable(deviceTableBase);

    // Cleanup
    reaper.Close();

    printf("\n");
    printf("============================================================\n");
    if (success) {
        printf("  SUCCESS: Preemptive protection applied!\n");
        printf("  \n");
        printf("  IMPORTANT: Start the game NOW while protection is active.\n");
        printf("  The anti-cheat should see device 0x%04X as already protected.\n", deviceId);
    } else {
        printf("  FAILED: Could not apply protection.\n");
        printf("  Check the error messages above for details.\n");
    }
    printf("============================================================\n");
    printf("\n");

    printf("Press Enter to exit...");
    getchar();

    return success ? 0 : 1;
}
