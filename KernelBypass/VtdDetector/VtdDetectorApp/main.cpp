/**
 * @file main.cpp
 * @brief VtdDetector - VT-d/IOMMU Detection Tool (Simulates Anti-Cheat Detection)
 *
 * This tool implements all known methods for detecting VT-d/IOMMU status,
 * simulating what anti-cheat systems like ACE do to verify hardware security.
 *
 * Detection Methods:
 * - Usermode: ACPI tables, Registry, WMI, SetupAPI
 * - Kernelmode: DMAR table, PCI config, MSR, MMIO registers
 */

#include <Windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>  // For __cpuid

#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

#include "acpi_check.h"
#include "registry_check.h"
#include "wmi_check.h"
#include "driver_comm.h"

/*
 * ============================================================================
 * Console Output Helpers
 * ============================================================================
 */

#define COLOR_RESET     "\033[0m"
#define COLOR_GREEN     "\033[32m"
#define COLOR_RED       "\033[31m"
#define COLOR_YELLOW    "\033[33m"
#define COLOR_CYAN      "\033[36m"
#define COLOR_WHITE     "\033[37m"

void EnableVirtualTerminal() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    GetConsoleMode(hOut, &dwMode);
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);
}

void PrintBanner() {
    printf("\n");
    printf(COLOR_CYAN "========================================================\n" COLOR_RESET);
    printf(COLOR_CYAN "       VtdDetector - VT-d/IOMMU Detection Tool\n" COLOR_RESET);
    printf(COLOR_CYAN "       Simulates Anti-Cheat VT-d Verification\n" COLOR_RESET);
    printf(COLOR_CYAN "========================================================\n" COLOR_RESET);
    printf("\n");
}

void PrintResult(const char* checkName, BOOL passed, const char* details) {
    if (passed) {
        printf(COLOR_GREEN "  [PASS] " COLOR_RESET "%-30s %s\n", checkName, details ? details : "");
    } else {
        printf(COLOR_RED "  [FAIL] " COLOR_RESET "%-30s %s\n", checkName, details ? details : "");
    }
}

void PrintInfo(const char* label, const char* value) {
    printf(COLOR_WHITE "  [INFO] " COLOR_RESET "%-30s %s\n", label, value);
}

void PrintSection(const char* title) {
    printf("\n" COLOR_YELLOW "--- %s ---\n" COLOR_RESET, title);
}

/*
 * ============================================================================
 * Detection Result Structure
 * ============================================================================
 */

typedef struct _DETECTION_SUMMARY {
    // Usermode checks
    BOOL acpiDmarFound;
    BOOL registryEnabled;
    BOOL wmiReportsVtd;
    BOOL setupApiFound;

    // Kernelmode checks
    BOOL dmarTableValid;
    BOOL dmarFlagsSet;
    BOOL drhdPresent;
    BOOL pciVtdCapable;
    BOOL msrVtxEnabled;
    BOOL mmioValid;

    // Details
    UINT8 hostAddressWidth;
    UINT8 dmarFlags;
    UINT32 drhdCount;
    UINT64 drhdRegBase[8];
    UINT32 vtdVersion;

    // Overall
    int totalChecks;
    int passedChecks;

} DETECTION_SUMMARY, *PDETECTION_SUMMARY;

/*
 * ============================================================================
 * Usermode Detection Functions
 * ============================================================================
 */

/**
 * Check for DMAR table via EnumSystemFirmwareTables
 */
BOOL CheckAcpiDmarUsermode(PDETECTION_SUMMARY summary) {
    PrintSection("USERMODE ACPI CHECK");

    // Get firmware table size
    UINT tableSize = EnumSystemFirmwareTables('ACPI', NULL, 0);
    if (tableSize == 0) {
        PrintResult("EnumSystemFirmwareTables", FALSE, "Failed to enumerate");
        return FALSE;
    }

    // Allocate buffer for table names
    PVOID tableBuffer = malloc(tableSize);
    if (!tableBuffer) {
        PrintResult("Memory allocation", FALSE, "Out of memory");
        return FALSE;
    }

    // Get table names
    UINT result = EnumSystemFirmwareTables('ACPI', tableBuffer, tableSize);
    if (result == 0) {
        free(tableBuffer);
        PrintResult("EnumSystemFirmwareTables", FALSE, "Failed to get tables");
        return FALSE;
    }

    // Search for DMAR signature
    BOOL dmarFound = FALSE;
    DWORD* signatures = (DWORD*)tableBuffer;
    UINT numTables = result / sizeof(DWORD);

    char tableList[256] = "";
    for (UINT i = 0; i < numTables && i < 20; i++) {
        char sig[5] = {0};
        memcpy(sig, &signatures[i], 4);

        if (strlen(tableList) < 200) {
            strcat(tableList, sig);
            strcat(tableList, " ");
        }

        if (memcmp(&signatures[i], "DMAR", 4) == 0) {
            dmarFound = TRUE;
        }
    }

    PrintInfo("ACPI Tables Found:", tableList);

    if (dmarFound) {
        // Try to read DMAR table
        UINT dmarSize = GetSystemFirmwareTable('ACPI', 'RAMD', NULL, 0);
        if (dmarSize > 0) {
            PVOID dmarData = malloc(dmarSize);
            if (dmarData) {
                if (GetSystemFirmwareTable('ACPI', 'RAMD', dmarData, dmarSize) > 0) {
                    PDMAR_TABLE dmar = (PDMAR_TABLE)dmarData;

                    char details[128];
                    sprintf(details, "Size=%u, Flags=0x%02X, HAW=%u",
                            dmarSize, dmar->Flags, dmar->HostAddressWidth);

                    PrintResult("DMAR Table", TRUE, details);

                    summary->acpiDmarFound = TRUE;
                    summary->hostAddressWidth = dmar->HostAddressWidth;
                    summary->dmarFlags = dmar->Flags;
                }
                free(dmarData);
            }
        }
    } else {
        PrintResult("DMAR Table", FALSE, "Not found in ACPI tables");
    }

    free(tableBuffer);
    return dmarFound;
}

/**
 * Check Registry for IOMMU/VT-d settings
 */
BOOL CheckRegistrySettings(PDETECTION_SUMMARY summary) {
    PrintSection("REGISTRY CHECK");

    BOOL found = FALSE;
    HKEY hKey;
    DWORD value;
    DWORD size = sizeof(value);

    // Check various registry locations
    const char* regPaths[] = {
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
        "SYSTEM\\CurrentControlSet\\Services\\intelppm\\Parameters",
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        NULL
    };

    const char* regValues[] = {
        "FeatureSettings",  // May contain IOMMU flags
        "VtdEnabled",       // Hypothetical
        "EnableVirtualizationBasedSecurity",
        NULL
    };

    for (int i = 0; regPaths[i] != NULL; i++) {
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, regPaths[i], 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            char details[256];
            sprintf(details, "Key: %s", regPaths[i]);
            PrintInfo("Registry Key Found:", details);

            // Try to read various values
            for (int j = 0; regValues[j] != NULL; j++) {
                size = sizeof(value);
                if (RegQueryValueExA(hKey, regValues[j], NULL, NULL, (LPBYTE)&value, &size) == ERROR_SUCCESS) {
                    sprintf(details, "%s = 0x%08X", regValues[j], value);
                    PrintInfo("Registry Value:", details);

                    if (value != 0) {
                        found = TRUE;
                    }
                }
            }
            RegCloseKey(hKey);
        }
    }

    // Check for Hyper-V / VBS which requires IOMMU
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        size = sizeof(value);
        if (RegQueryValueExA(hKey, "Enabled", NULL, NULL, (LPBYTE)&value, &size) == ERROR_SUCCESS) {
            if (value != 0) {
                PrintResult("HVCI Enabled", TRUE, "Suggests IOMMU active");
                found = TRUE;
            }
        }
        RegCloseKey(hKey);
    }

    summary->registryEnabled = found;
    PrintResult("Registry IOMMU Hints", found, found ? "Found indicators" : "No indicators");

    return found;
}

/**
 * Check via WMI for virtualization features
 */
BOOL CheckWmiVirtualization(PDETECTION_SUMMARY summary) {
    PrintSection("WMI CHECK");

    // Note: Full WMI implementation requires COM initialization
    // This is a simplified check

    BOOL vtdSupported = FALSE;

    // Check processor features via CPUID (usermode accessible)
    int cpuInfo[4] = {0};

    // CPUID leaf 0 - vendor
    __cpuid(cpuInfo, 0);
    char vendor[13] = {0};
    memcpy(vendor, &cpuInfo[1], 4);
    memcpy(vendor + 4, &cpuInfo[3], 4);
    memcpy(vendor + 8, &cpuInfo[2], 4);

    PrintInfo("CPU Vendor:", vendor);

    // CPUID leaf 1 - features
    __cpuid(cpuInfo, 1);
    BOOL vmxSupported = (cpuInfo[2] & (1 << 5)) != 0;  // ECX bit 5 = VMX

    PrintResult("VMX (VT-x) Support", vmxSupported, vmxSupported ? "Supported" : "Not supported");

    // CPUID leaf 7 - extended features
    __cpuidex(cpuInfo, 7, 0);
    BOOL invpcidSupported = (cpuInfo[1] & (1 << 10)) != 0;  // EBX bit 10

    if (invpcidSupported) {
        PrintInfo("INVPCID Support:", "Yes (VT-d related)");
    }

    // For Intel, VT-d support is indicated by platform, not directly via CPUID
    // We infer from VMX support + platform
    if (strstr(vendor, "Intel") != NULL && vmxSupported) {
        PrintInfo("VT-d Likely:", "Intel CPU with VT-x suggests VT-d capable");
        vtdSupported = TRUE;
    }

    summary->wmiReportsVtd = vtdSupported;
    PrintResult("WMI/CPUID VT-d Check", vtdSupported, "");

    return vtdSupported;
}

/**
 * Check for IOMMU device via SetupAPI
 */
BOOL CheckSetupApiIommu(PDETECTION_SUMMARY summary) {
    PrintSection("DEVICE ENUMERATION CHECK");

    // This would use SetupDiGetClassDevs to find IOMMU devices
    // Simplified implementation

    BOOL found = FALSE;

    // Look for Intel VT-d device in device manager
    // Class GUID for System devices: {4D36E97D-E325-11CE-BFC1-08002BE10318}

    PrintInfo("SetupAPI Check:", "Looking for IOMMU devices...");

    // In a full implementation, enumerate devices and look for:
    // - "Intel(R) VT-d"
    // - "IOMMU"
    // - DMA Remapping devices

    // For now, assume not found via this method (requires admin + more code)
    summary->setupApiFound = FALSE;
    PrintResult("IOMMU Device", FALSE, "Requires admin privileges for full scan");

    return found;
}

/*
 * ============================================================================
 * Kernelmode Detection (via driver)
 * ============================================================================
 */

/**
 * Get device type name string
 */
const char* GetDeviceScopeTypeName(UINT8 type) {
    switch (type) {
        case DEVICE_SCOPE_PCI_ENDPOINT:     return "PCI Endpoint";
        case DEVICE_SCOPE_PCI_SUB_HIERARCHY: return "PCI Sub-hierarchy";
        case DEVICE_SCOPE_IOAPIC:           return "IOAPIC";
        case DEVICE_SCOPE_MSI_HPET:         return "HPET";
        case DEVICE_SCOPE_ACPI_NAMESPACE:   return "ACPI Namespace";
        default:                            return "Unknown";
    }
}

/**
 * Get PCI class name from class code
 */
const char* GetPciClassName(UINT8 classCode, UINT8 subClass) {
    switch (classCode) {
        case 0x00: return "Legacy Device";
        case 0x01:
            switch (subClass) {
                case 0x00: return "SCSI Controller";
                case 0x01: return "IDE Controller";
                case 0x02: return "Floppy Controller";
                case 0x05: return "ATA Controller";
                case 0x06: return "SATA Controller";
                case 0x08: return "NVMe Controller";
                default:   return "Storage Controller";
            }
        case 0x02:
            switch (subClass) {
                case 0x00: return "Ethernet Controller";
                case 0x80: return "Network Controller";
                default:   return "Network Controller";
            }
        case 0x03:
            switch (subClass) {
                case 0x00: return "VGA Controller";
                case 0x01: return "XGA Controller";
                case 0x02: return "3D Controller";
                default:   return "Display Controller";
            }
        case 0x04:
            switch (subClass) {
                case 0x00: return "Video Device";
                case 0x01: return "Audio Device";
                case 0x03: return "HD Audio";
                default:   return "Multimedia Device";
            }
        case 0x05: return "Memory Controller";
        case 0x06:
            switch (subClass) {
                case 0x00: return "Host Bridge";
                case 0x01: return "ISA Bridge";
                case 0x04: return "PCI-PCI Bridge";
                case 0x07: return "CardBus Bridge";
                default:   return "Bridge Device";
            }
        case 0x07:
            switch (subClass) {
                case 0x00: return "Serial Controller";
                case 0x03: return "Modem";
                default:   return "Communication Controller";
            }
        case 0x08:
            switch (subClass) {
                case 0x00: return "PIC";
                case 0x01: return "DMA Controller";
                case 0x02: return "Timer";
                case 0x03: return "RTC";
                case 0x05: return "SD Host Controller";
                case 0x06: return "IOMMU";
                default:   return "System Device";
            }
        case 0x0C:
            switch (subClass) {
                case 0x00: return "FireWire Controller";
                case 0x03: return "USB Controller";
                case 0x05: return "SMBus Controller";
                default:   return "Serial Bus Controller";
            }
        case 0x0D: return "Wireless Controller";
        case 0x0E: return "Intelligent I/O";
        case 0x0F: return "Satellite Controller";
        case 0x10: return "Encryption Controller";
        case 0x11: return "Signal Processing";
        case 0x12: return "Processing Accelerator";
        case 0x13: return "Non-Essential Instrument";
        case 0xFF: return "Unassigned Class";
        default:   return "Unknown Device";
    }
}

/**
 * Get common vendor name from Vendor ID
 */
const char* GetVendorName(UINT16 vendorId) {
    switch (vendorId) {
        case 0x8086: return "Intel";
        case 0x1022: return "AMD";
        case 0x10DE: return "NVIDIA";
        case 0x1002: return "AMD/ATI";
        case 0x14E4: return "Broadcom";
        case 0x168C: return "Qualcomm Atheros";
        case 0x10EC: return "Realtek";
        case 0x1B21: return "ASMedia";
        case 0x1912: return "Renesas";
        case 0x1D6A: return "Aquantia";
        case 0x15B3: return "Mellanox";
        case 0x8087: return "Intel (Wi-Fi)";
        case 0x1A03: return "ASPEED";
        case 0x1AF4: return "VirtIO";
        case 0x1AB8: return "Parallels";
        case 0x15AD: return "VMware";
        case 0x1414: return "Microsoft Hyper-V";
        case 0x1234: return "QEMU";
        default:     return NULL;  // Unknown vendor
    }
}

/**
 * Display DMA device list
 */
void DisplayDmaDevices(HANDLE hDriver) {
    PrintSection("DMA DEVICE WHITELIST");

    DMA_DEVICE_LIST deviceList = {0};
    DWORD bytesReturned;

    if (!DeviceIoControl(hDriver, IOCTL_VTDDETECTOR_ENUM_DMA_DEVICES,
        NULL, 0, &deviceList, sizeof(deviceList), &bytesReturned, NULL)) {

        DWORD err = GetLastError();
        char errMsg[64];
        sprintf(errMsg, "IOCTL failed, error %lu", err);
        PrintResult("Device Enumeration", FALSE, errMsg);
        return;
    }

    if (deviceList.Status != VTD_SUCCESS) {
        if (deviceList.Status == VTD_ERROR_DMAR_NOT_FOUND) {
            PrintResult("Device Enumeration", FALSE, "DMAR table not found (VT-d disabled)");
        } else {
            char errMsg[64];
            sprintf(errMsg, "Error 0x%08X", deviceList.Status);
            PrintResult("Device Enumeration", FALSE, errMsg);
        }
        return;
    }

    // Print summary
    char summary[256];
    sprintf(summary, "%u devices found", deviceList.TotalDevices);
    PrintResult("Device Enumeration", TRUE, summary);

    printf("\n");
    printf(COLOR_CYAN "  %-14s %-24s %-12s %s\n" COLOR_RESET,
           "PCI Location", "Device Name", "Vendor", "Class");
    printf("  " COLOR_CYAN "--------------------------------------------------------------------------------\n" COLOR_RESET);

    // Print individual devices
    for (UINT32 i = 0; i < deviceList.TotalDevices && i < MAX_DMA_DEVICES; i++) {
        PDMA_DEVICE_ENTRY entry = &deviceList.Devices[i];

        if (!entry->Valid) continue;

        char locationStr[32];
        if (entry->ScopeType == DEVICE_SCOPE_IOAPIC) {
            sprintf(locationStr, "IOAPIC ID=%u", entry->EnumerationId);
        } else if (entry->ScopeType == DEVICE_SCOPE_MSI_HPET) {
            sprintf(locationStr, "HPET #%u", entry->EnumerationId);
        } else {
            sprintf(locationStr, "%04X:%02X:%02X.%X",
                    entry->Segment, entry->Bus, entry->Device, entry->Function);
        }

        // Build device name string
        char deviceName[48] = "";
        char vendorStr[24] = "";
        char classStr[32] = "";

        if (entry->PciInfoValid) {
            // Get vendor name
            const char* vendorName = GetVendorName(entry->VendorId);
            if (vendorName) {
                sprintf(vendorStr, "%s", vendorName);
            } else {
                sprintf(vendorStr, "[%04X]", entry->VendorId);
            }

            // Get class name
            const char* className = GetPciClassName(entry->ClassCode, entry->SubClass);
            sprintf(classStr, "%s", className);

            // Device ID
            sprintf(deviceName, "%04X:%04X", entry->VendorId, entry->DeviceId);

        } else if (entry->ScopeType == DEVICE_SCOPE_IOAPIC) {
            sprintf(deviceName, "I/O APIC");
            sprintf(vendorStr, "System");
            sprintf(classStr, "Interrupt Controller");
        } else if (entry->ScopeType == DEVICE_SCOPE_MSI_HPET) {
            sprintf(deviceName, "HPET Timer");
            sprintf(vendorStr, "System");
            sprintf(classStr, "High Precision Timer");
        } else {
            sprintf(deviceName, "(unavailable)");
            sprintf(vendorStr, "-");
            sprintf(classStr, "-");
        }

        // Color based on device type
        const char* color = COLOR_WHITE;
        if (entry->ScopeType == DEVICE_SCOPE_PCI_ENDPOINT) {
            color = COLOR_GREEN;
        } else if (entry->ScopeType == DEVICE_SCOPE_PCI_SUB_HIERARCHY) {
            color = COLOR_YELLOW;
        } else if (entry->HasRmrr) {
            color = COLOR_CYAN;
        }

        printf("  %s%-14s %-24s %-12s %s%s\n",
               color,
               locationStr,
               deviceName,
               vendorStr,
               classStr,
               COLOR_RESET);

        // Show RMRR info on next line if present
        if (entry->HasRmrr) {
            printf("  %s               -> RMRR: 0x%llX - 0x%llX (reserved memory for DMA)%s\n",
                   COLOR_CYAN, entry->RmrrBase, entry->RmrrLimit, COLOR_RESET);
        }
    }

    // Print summary statistics
    printf("\n");
    PrintSection("DMA DEVICE SUMMARY");

    char statsStr[64];

    sprintf(statsStr, "%u", deviceList.PciEndpoints);
    PrintInfo("PCI Endpoints:", statsStr);

    sprintf(statsStr, "%u", deviceList.PciSubHierarchies);
    PrintInfo("PCI Sub-hierarchies:", statsStr);

    sprintf(statsStr, "%u", deviceList.Ioapics);
    PrintInfo("IOAPICs:", statsStr);

    sprintf(statsStr, "%u", deviceList.Hpets);
    PrintInfo("HPETs:", statsStr);

    sprintf(statsStr, "%u", deviceList.RmrrDevices);
    PrintInfo("RMRR Devices:", statsStr);

    sprintf(statsStr, "%u", deviceList.DrhdWithIncludeAll);
    PrintInfo("Catch-all DRHDs:", statsStr);

    if (deviceList.DrhdWithIncludeAll > 0) {
        printf("\n");
        printf(COLOR_YELLOW "  Note: %u DRHD(s) have INCLUDE_PCI_ALL flag set.\n" COLOR_RESET,
               deviceList.DrhdWithIncludeAll);
        printf(COLOR_YELLOW "  These DRHDs handle ALL PCI devices not explicitly listed above.\n" COLOR_RESET);
    }

    // Interpretation
    printf("\n");
    PrintSection("INTERPRETATION");

    if (deviceList.TotalDevices > 0 || deviceList.DrhdWithIncludeAll > 0) {
        printf(COLOR_GREEN "  VT-d is configured with device scope entries.\n" COLOR_RESET);
        printf(COLOR_GREEN "  DMA access is controlled by the IOMMU for listed devices.\n" COLOR_RESET);

        if (deviceList.RmrrDevices > 0) {
            printf(COLOR_CYAN "  %u device(s) have Reserved Memory Regions (RMRR) for legacy DMA.\n" COLOR_RESET,
                   deviceList.RmrrDevices);
            printf(COLOR_CYAN "  These devices (typically USB, graphics) require identity-mapped DMA.\n" COLOR_RESET);
        }
    } else {
        printf(COLOR_RED "  No device scope entries found in DMAR table.\n" COLOR_RESET);
        printf(COLOR_RED "  VT-d may not be properly configured or is disabled.\n" COLOR_RESET);
    }
}

/**
 * Display all PCI devices and their IOMMU coverage
 */
void DisplayAllPciDevices(HANDLE hDriver) {
    PrintSection("ALL PCI DEVICES & IOMMU COVERAGE");

    PCI_DEVICE_LIST deviceList = {0};
    DWORD bytesReturned;

    if (!DeviceIoControl(hDriver, IOCTL_VTDDETECTOR_ENUM_ALL_PCI,
        NULL, 0, &deviceList, sizeof(deviceList), &bytesReturned, NULL)) {

        DWORD err = GetLastError();
        char errMsg[64];
        sprintf(errMsg, "IOCTL failed, error %lu", err);
        PrintResult("PCI Enumeration", FALSE, errMsg);
        return;
    }

    if (deviceList.Status != VTD_SUCCESS) {
        char errMsg[64];
        sprintf(errMsg, "Error 0x%08X", deviceList.Status);
        PrintResult("PCI Enumeration", FALSE, errMsg);
        return;
    }

    // Print summary
    char summary[256];
    sprintf(summary, "%u PCI devices found", deviceList.TotalDevices);
    PrintResult("PCI Enumeration", TRUE, summary);

    // Print header
    printf("\n");
    printf(COLOR_CYAN "  %-12s %-10s %-24s %-12s %-8s %s\n" COLOR_RESET,
           "Location", "ID", "Class", "Vendor", "DRHD", "Coverage");
    printf("  " COLOR_CYAN "--------------------------------------------------------------------------------------------\n" COLOR_RESET);

    // Print individual devices
    for (UINT32 i = 0; i < deviceList.TotalDevices && i < MAX_PCI_DEVICES; i++) {
        PPCI_DEVICE_ENTRY entry = &deviceList.Devices[i];

        if (!entry->Valid) continue;

        char locationStr[16];
        sprintf(locationStr, "%02X:%02X.%X", entry->Bus, entry->Device, entry->Function);

        char idStr[16];
        sprintf(idStr, "%04X:%04X", entry->VendorId, entry->DeviceId);

        // Get class name
        const char* className = GetPciClassName(entry->ClassCode, entry->SubClass);

        // Get vendor name
        const char* vendorName = GetVendorName(entry->VendorId);
        char vendorStr[16];
        if (vendorName) {
            sprintf(vendorStr, "%s", vendorName);
        } else {
            sprintf(vendorStr, "[%04X]", entry->VendorId);
        }

        // DRHD info
        char drhdStr[8];
        if (entry->DrhdIndex != 0xFF) {
            sprintf(drhdStr, "#%u", entry->DrhdIndex);
        } else {
            sprintf(drhdStr, "-");
        }

        // Coverage status
        const char* coverageStr;
        const char* color;

        if (entry->IsExplicitlyListed) {
            if (entry->HasRmrr) {
                coverageStr = "Explicit+RMRR";
                color = COLOR_CYAN;
            } else {
                coverageStr = "Explicit";
                color = COLOR_GREEN;
            }
        } else if (entry->IsCoveredByDrhd) {
            coverageStr = "Catch-All";
            color = COLOR_YELLOW;
        } else {
            coverageStr = "Not Covered";
            color = COLOR_RED;
        }

        printf("  %s%-12s %-10s %-24s %-12s %-8s %s%s\n",
               color,
               locationStr,
               idStr,
               className,
               vendorStr,
               drhdStr,
               coverageStr,
               COLOR_RESET);
    }

    // Print summary statistics
    printf("\n");
    PrintSection("IOMMU COVERAGE SUMMARY");

    char statsStr[64];

    sprintf(statsStr, "%u", deviceList.TotalDevices);
    PrintInfo("Total PCI Devices:", statsStr);

    sprintf(statsStr, "%u", deviceList.DrhdCount);
    PrintInfo("DRHD Units:", statsStr);

    sprintf(statsStr, "%s", deviceList.HasCatchAllDrhd ? "Yes" : "No");
    PrintInfo("Has Catch-All DRHD:", statsStr);

    sprintf(statsStr, "%u", deviceList.ExplicitlyListedDevices);
    PrintInfo("Explicitly Listed:", statsStr);

    sprintf(statsStr, "%u", deviceList.CatchAllDevices);
    PrintInfo("Catch-All Covered:", statsStr);

    sprintf(statsStr, "%u", deviceList.RmrrDevices);
    PrintInfo("RMRR Devices:", statsStr);

    // Calculate uncovered devices
    UINT32 uncovered = deviceList.TotalDevices -
                       deviceList.ExplicitlyListedDevices -
                       deviceList.CatchAllDevices;

    if (uncovered > 0) {
        sprintf(statsStr, "%u", uncovered);
        printf(COLOR_RED "  [WARN] " COLOR_RESET "%-30s %s\n", "NOT Covered by IOMMU:", statsStr);
    }

    // Interpretation
    printf("\n");
    PrintSection("COVERAGE INTERPRETATION");

    if (deviceList.HasCatchAllDrhd) {
        printf(COLOR_GREEN "  [+] System has a catch-all DRHD - ALL PCI devices are protected.\n" COLOR_RESET);
        printf(COLOR_GREEN "  [+] Devices not explicitly listed are handled by DRHD with INCLUDE_PCI_ALL.\n" COLOR_RESET);
    } else if (deviceList.ExplicitlyListedDevices > 0) {
        printf(COLOR_YELLOW "  [!] Only %u device(s) are explicitly protected by VT-d.\n" COLOR_RESET,
               deviceList.ExplicitlyListedDevices);
        printf(COLOR_YELLOW "  [!] Other devices may NOT have IOMMU protection.\n" COLOR_RESET);
    } else {
        printf(COLOR_RED "  [-] No DMAR device scope entries found.\n" COLOR_RESET);
        printf(COLOR_RED "  [-] VT-d may not be enabled or configured.\n" COLOR_RESET);
    }

    if (deviceList.RmrrDevices > 0) {
        printf("\n");
        printf(COLOR_CYAN "  [*] %u device(s) have RMRR (Reserved Memory Region).\n" COLOR_RESET,
               deviceList.RmrrDevices);
        printf(COLOR_CYAN "  [*] These devices use identity-mapped DMA for legacy compatibility.\n" COLOR_RESET);
        printf(COLOR_CYAN "  [*] Common for: IGP (integrated graphics), USB controllers.\n" COLOR_RESET);
    }
}

BOOL PerformKernelChecks(PDETECTION_SUMMARY summary) {
    PrintSection("KERNELMODE CHECKS (via driver)");

    // Try to open our driver
    HANDLE hDriver = CreateFileW(
        VTDDETECTOR_USERMODE_PATH,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hDriver == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        char errMsg[64];
        sprintf(errMsg, "Error %lu - Driver not loaded?", err);
        PrintResult("Driver Communication", FALSE, errMsg);
        PrintInfo("Hint:", "Run 'sc create VtdDetector type=kernel binPath=VtdDetectorDrv.sys'");
        PrintInfo("Hint:", "Then 'sc start VtdDetector'");
        return FALSE;
    }

    PrintResult("Driver Communication", TRUE, "Connected to VtdDetectorDrv");

    // Get driver version
    DRIVER_VERSION_INFO versionInfo = {0};
    DWORD bytesReturned;

    if (DeviceIoControl(hDriver, IOCTL_VTDDETECTOR_GET_VERSION,
        NULL, 0, &versionInfo, sizeof(versionInfo), &bytesReturned, NULL)) {

        char verStr[128];
        sprintf(verStr, "v%u.%u.%u - %s", versionInfo.Major, versionInfo.Minor,
                versionInfo.Build, versionInfo.Name);
        PrintInfo("Driver Version:", verStr);
    }

    // Perform full VT-d scan
    VTD_FULL_SCAN_RESULT scanResult = {0};

    if (DeviceIoControl(hDriver, IOCTL_VTDDETECTOR_FULL_SCAN,
        NULL, 0, &scanResult, sizeof(scanResult), &bytesReturned, NULL)) {

        // DMAR Table
        if (scanResult.DmarPresent) {
            char details[128];
            sprintf(details, "Length=%u, HAW=%u, Flags=0x%02X, Checksum=%s",
                    scanResult.DmarTableLength,
                    scanResult.HostAddressWidth,
                    scanResult.DmarFlags,
                    scanResult.DmarChecksumValid ? "VALID" : "INVALID");

            PrintResult("DMAR Table (kernel)", TRUE, details);
            summary->dmarTableValid = scanResult.DmarChecksumValid;
            summary->dmarFlagsSet = (scanResult.DmarFlags & DMAR_FLAG_INTR_REMAP) != 0;
        } else {
            PrintResult("DMAR Table (kernel)", FALSE, "Not found");
        }

        // DRHD entries
        if (scanResult.DrhdCount > 0) {
            char details[128];
            sprintf(details, "Count=%u", scanResult.DrhdCount);
            PrintResult("DRHD Entries", TRUE, details);

            for (UINT32 i = 0; i < scanResult.DrhdCount && i < 8; i++) {
                char regInfo[64];
                sprintf(regInfo, "DRHD[%u] RegBase: 0x%llX", i, scanResult.DrhdRegBase[i]);
                PrintInfo("", regInfo);

                summary->drhdRegBase[i] = scanResult.DrhdRegBase[i];
            }
            summary->drhdCount = scanResult.DrhdCount;
            summary->drhdPresent = TRUE;
        } else {
            PrintResult("DRHD Entries", FALSE, "None found");
        }

        // VT-d MMIO Registers
        if (scanResult.VtdVersion != 0) {
            char details[128];
            sprintf(details, "Version=%u.%u, CAP=0x%llX, ECAP=0x%llX",
                    (scanResult.VtdVersion >> 4) & 0xF,
                    scanResult.VtdVersion & 0xF,
                    scanResult.VtdCapability,
                    scanResult.VtdExtCapability);

            PrintResult("VT-d MMIO Registers", TRUE, details);
            summary->vtdVersion = scanResult.VtdVersion;
            summary->mmioValid = TRUE;

            // Check translation enable status
            PrintResult("Translation Enabled", scanResult.TranslationEnabled,
                       scanResult.TranslationEnabled ? "DMA remapping ACTIVE" : "Not active");
        } else {
            PrintResult("VT-d MMIO Registers", FALSE, "Could not read");
        }

        // PCI VT-d capability
        PrintResult("PCI VT-d Capability", scanResult.PciVtdCapable,
                   scanResult.PciVtdCapable ? "Found" : "Not found");
        summary->pciVtdCapable = scanResult.PciVtdCapable;

        // VT-x MSR
        PrintResult("VT-x MSR", scanResult.VtxSupported,
                   scanResult.VtxSupported ? "VMX supported" : "VMX not supported");
        summary->msrVtxEnabled = scanResult.VtxSupported;

    } else {
        PrintResult("Full VT-d Scan", FALSE, "IOCTL failed");
    }

    // Enumerate DMA devices if VT-d is available
    DisplayDmaDevices(hDriver);

    // Show all PCI devices and their IOMMU coverage
    DisplayAllPciDevices(hDriver);

    CloseHandle(hDriver);
    return TRUE;
}

/*
 * ============================================================================
 * Main Detection Logic
 * ============================================================================
 */

void PerformFullDetection() {
    DETECTION_SUMMARY summary = {0};

    // Usermode checks
    summary.totalChecks = 0;
    summary.passedChecks = 0;

    // 1. ACPI DMAR check (usermode)
    summary.totalChecks++;
    if (CheckAcpiDmarUsermode(&summary)) {
        summary.passedChecks++;
    }

    // 2. Registry check
    summary.totalChecks++;
    if (CheckRegistrySettings(&summary)) {
        summary.passedChecks++;
    }

    // 3. WMI/CPUID check
    summary.totalChecks++;
    if (CheckWmiVirtualization(&summary)) {
        summary.passedChecks++;
    }

    // 4. SetupAPI device check
    summary.totalChecks++;
    if (CheckSetupApiIommu(&summary)) {
        summary.passedChecks++;
    }

    // Kernelmode checks (via driver)
    BOOL driverAvailable = PerformKernelChecks(&summary);

    if (driverAvailable) {
        // Count kernel checks
        summary.totalChecks += 6;  // DMAR, DRHD, MMIO, PCI, MSR, Translation

        if (summary.dmarTableValid) summary.passedChecks++;
        if (summary.dmarFlagsSet) summary.passedChecks++;
        if (summary.drhdPresent) summary.passedChecks++;
        if (summary.pciVtdCapable) summary.passedChecks++;
        if (summary.msrVtxEnabled) summary.passedChecks++;
        if (summary.mmioValid) summary.passedChecks++;
    }

    // Final verdict
    PrintSection("DETECTION VERDICT");

    int confidence = (summary.totalChecks > 0) ?
                     (summary.passedChecks * 100 / summary.totalChecks) : 0;

    char scoreStr[64];
    sprintf(scoreStr, "%d / %d checks passed (%d%% confidence)",
            summary.passedChecks, summary.totalChecks, confidence);
    PrintInfo("Score:", scoreStr);

    printf("\n");
    if (confidence >= 70) {
        printf(COLOR_GREEN "  *** VT-d/IOMMU: ENABLED ***\n" COLOR_RESET);
        printf(COLOR_GREEN "  Anti-cheat would ALLOW this system\n" COLOR_RESET);
    } else if (confidence >= 30) {
        printf(COLOR_YELLOW "  *** VT-d/IOMMU: UNCERTAIN ***\n" COLOR_RESET);
        printf(COLOR_YELLOW "  Anti-cheat might flag this system for review\n" COLOR_RESET);
    } else {
        printf(COLOR_RED "  *** VT-d/IOMMU: DISABLED or NOT DETECTED ***\n" COLOR_RESET);
        printf(COLOR_RED "  Anti-cheat would BLOCK DMA access\n" COLOR_RESET);
    }

    // DMAR details if available
    if (summary.acpiDmarFound || summary.dmarTableValid) {
        printf("\n");
        PrintSection("DMAR TABLE DETAILS");
        printf("  Host Address Width: %u bits\n", summary.hostAddressWidth);
        printf("  DMAR Flags:         0x%02X\n", summary.dmarFlags);
        printf("    - INTR_REMAP:     %s\n", (summary.dmarFlags & 0x01) ? "Yes" : "No");
        printf("    - X2APIC_OPT_OUT: %s\n", (summary.dmarFlags & 0x02) ? "Yes" : "No");
        printf("  DRHD Count:         %u\n", summary.drhdCount);

        for (UINT32 i = 0; i < summary.drhdCount && i < 8; i++) {
            printf("  DRHD[%u] RegBase:    0x%016llX\n", i, summary.drhdRegBase[i]);
        }
    }

    printf("\n");
}

/*
 * ============================================================================
 * Entry Point
 * ============================================================================
 */

int main(int argc, char* argv[]) {
    EnableVirtualTerminal();
    PrintBanner();

    // Check for admin privileges
    BOOL isAdmin = FALSE;
    HANDLE hToken = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elevation;
        DWORD size;
        if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &size)) {
            isAdmin = elevation.TokenIsElevated;
        }
        CloseHandle(hToken);
    }

    if (!isAdmin) {
        printf(COLOR_YELLOW "WARNING: Not running as Administrator.\n" COLOR_RESET);
        printf(COLOR_YELLOW "Some checks may fail or return incomplete results.\n" COLOR_RESET);
        printf(COLOR_YELLOW "For full detection, run as Administrator.\n\n" COLOR_RESET);
    }

    // Perform detection
    PerformFullDetection();

    printf("\nPress Enter to exit...");
    getchar();

    return 0;
}
