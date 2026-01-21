/**
 * @file main.cpp
 * @brief DMAReaper Main Entry Point
 *
 * C++ port of DMAReaper.py by Pierre-Nicolas Allard-Coutu
 * For use with PCILeech firmware via compatible FPGA device
 *
 * Usage:
 *   DMAReaper.exe [-v] [-i intensity] [-min addr] [-max addr] [-d device]
 */

#include "DMAReaper.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>

//-----------------------------------------------------------------------------
// Version
//-----------------------------------------------------------------------------

static const char* APP_VERSION = "1.0.0.0";

//-----------------------------------------------------------------------------
// Command Line Parsing
//-----------------------------------------------------------------------------

void PrintUsage(const char* progName) {
    printf("DMAReaper v%s\n\n", APP_VERSION);
    printf("Usage: %s [options]\n", progName);
    printf("\n");
    printf("Options:\n");
    printf("  -v, --verbose       Enable verbose debug output\n");
    printf("  -i, --intensity N   Number of scan attempts per segment (default: 3)\n");
    printf("  -min, --min-addr N  Minimum scan address (default: 0x10000000)\n");
    printf("  -max, --max-addr N  Maximum scan address (default: 0xFFFFFFFF)\n");
    printf("  -c, --cpu TYPE      CPU type: intel, amd, auto (default: auto)\n");
    printf("  -d, --device DEV    LeechCore device string (default: fpga)\n");
    printf("  -r, --remote ADDR   Remote LeechCore agent (e.g., rpc://192.168.1.100)\n");
    printf("  -a, --attack MMIO:DEV  Do page table attack (e.g., 0xFDF00000:0x0008)\n");
    printf("  -b, --bypass MMIO:DEV  Restore passthrough mode (e.g., 0xFEB80000:0x020B)\n");
    printf("  -p, --redirect MMIO:DEV  Redirect DTE to custom page tables (Option 3)\n");
    printf("  -s, --steal MMIO:SRC:DST  Copy DTE from unprotected device to protected device\n");
    printf("  --pre MMIO:DEV      Preemptive protection (run BEFORE game starts!)\n");
    printf("  -l, --list-devices MMIO  List all PCI devices and IOMMU protection status\n");
    printf("  -h, --help          Show this help message\n");
    printf("\n");
    printf("Device Types:\n");
    printf("  fpga                Local FPGA DMA device\n");
    printf("  pmem                Physical memory via WinPmem driver\n");
    printf("  rawudp://IP         Raw UDP connection to FPGA\n");
    printf("  rpc://IP            LeechCore RPC agent connection\n");
    printf("  rpc://IP:PORT       LeechCore RPC agent with custom port\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s                              # Default scan with FPGA device\n", progName);
    printf("  %s -v                           # Verbose mode\n", progName);
    printf("  %s -i 5 -min 0x1000000          # Custom intensity and start address\n", progName);
    printf("  %s -d \"fpga://algo=0\"           # Custom device string\n", progName);
    printf("  %s -r rpc://192.168.1.100       # Connect to remote LeechCore agent\n", progName);
    printf("  %s -r rpc://192.168.1.100:28473 # Remote with custom port\n", progName);
    printf("  %s -d rawudp://192.168.1.100    # Raw UDP FPGA connection\n", progName);
    printf("  %s -a 0xFDF00000:0x0008         # Do attack on device 0x0008\n", progName);
    printf("  %s -b 0xFEB80000:0x020B         # Bypass IOMMU protection (restore passthrough)\n", progName);
    printf("  %s -p 0xFEB80000:0x0300         # Redirect page tables (bypasses cache)\n", progName);
    printf("  %s -s 0xFEB80000:0x0800:0x0300  # Copy DTE from 0x0800 to 0x0300\n", progName);
    printf("  %s --pre 0xFEB80000:0x0300      # Preemptive protection (before game!)\n", progName);
    printf("  %s -l 0xFEB80000                # List all devices with IOMMU status\n", progName);
    printf("\n");
}

uint64_t ParseAddress(const char* str) {
    if (str == nullptr) return 0;

    // Support 0x prefix for hex
    if (strncmp(str, "0x", 2) == 0 || strncmp(str, "0X", 2) == 0) {
        return strtoull(str, nullptr, 16);
    }

    // Default to decimal
    return strtoull(str, nullptr, 0);
}

int main(int argc, char* argv[]) {
    printf("DMAReaper v%s\n", APP_VERSION);
    printf("============================================================\n\n");

    DMAReaper::Config config;
    const char* device = "fpga";
    const char* remote = nullptr;
    uint64_t attackMmioBase = 0;
    uint16_t attackDeviceId = 0;
    bool attack = false;
    uint64_t bypassMmioBase = 0;
    uint16_t bypassDeviceId = 0;
    bool bypass = false;
    uint64_t redirectMmioBase = 0;
    uint16_t redirectDeviceId = 0;
    bool redirect = false;
    uint64_t stealMmioBase = 0;
    uint16_t stealSourceId = 0;
    uint16_t stealTargetId = 0;
    bool steal = false;
    uint64_t preMmioBase = 0;
    uint16_t preDeviceId = 0;
    bool preemptive = false;
    bool listDevices = false;
    uint64_t listMmioBase = 0;

    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            config.verbose = true;
        }
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            PrintUsage(argv[0]);
            return 0;
        }
        else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--intensity") == 0) && i + 1 < argc) {
            config.intensity = atoi(argv[++i]);
            if (config.intensity < 1) config.intensity = 1;
        }
        else if ((strcmp(argv[i], "-min") == 0 || strcmp(argv[i], "--min-addr") == 0) && i + 1 < argc) {
            config.minAddr = ParseAddress(argv[++i]);
        }
        else if ((strcmp(argv[i], "-max") == 0 || strcmp(argv[i], "--max-addr") == 0) && i + 1 < argc) {
            config.maxAddr = ParseAddress(argv[++i]);
        }
        else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--cpu") == 0) && i + 1 < argc) {
            const char* cpuType = argv[++i];
            if (_stricmp(cpuType, "intel") == 0) {
                config.cpuType = DMAReaper::CpuType::Intel;
            } else if (_stricmp(cpuType, "amd") == 0) {
                config.cpuType = DMAReaper::CpuType::AMD;
            } else if (_stricmp(cpuType, "auto") == 0) {
                config.cpuType = DMAReaper::CpuType::Auto;
            } else {
                printf("Invalid CPU type: %s (use intel, amd, or auto)\n", cpuType);
                return 1;
            }
        }
        else if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--device") == 0) && i + 1 < argc) {
            device = argv[++i];
        }
        else if ((strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--remote") == 0) && i + 1 < argc) {
            remote = argv[++i];
        }
        else if ((strcmp(argv[i], "-a") == 0 || strcmp(argv[i], "--attack") == 0) && i + 1 < argc) {
            const char* attackParam = argv[++i];
            // Parse format: MMIO:DEVICE (e.g., "0xFDF00000:0x0008")
            char* colonPos = strchr((char*)attackParam, ':');
            if (colonPos != nullptr) {
                *colonPos = '\0';  // Split string
                attackMmioBase = ParseAddress(attackParam);
                attackDeviceId = (uint16_t)ParseAddress(colonPos + 1);
                attack = true;
                *colonPos = ':';  // Restore string
            } else {
                printf("Invalid attack parameter format. Use MMIO:DEVICE (e.g., 0xFDF00000:0x0008)\n");
                return 1;
            }
        }
        else if ((strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "--bypass") == 0) && i + 1 < argc) {
            const char* bypassParam = argv[++i];
            // Parse format: MMIO:DEVICE (e.g., "0xFEB80000:0x020B")
            char* colonPos = strchr((char*)bypassParam, ':');
            if (colonPos != nullptr) {
                *colonPos = '\0';  // Split string
                bypassMmioBase = ParseAddress(bypassParam);
                bypassDeviceId = (uint16_t)ParseAddress(colonPos + 1);
                bypass = true;
                *colonPos = ':';  // Restore string
            } else {
                printf("Invalid bypass parameter format. Use MMIO:DEVICE (e.g., 0xFEB80000:0x020B)\n");
                return 1;
            }
        }
        else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--redirect") == 0) && i + 1 < argc) {
            const char* redirectParam = argv[++i];
            // Parse format: MMIO:DEVICE (e.g., "0xFEB80000:0x0300")
            char* colonPos = strchr((char*)redirectParam, ':');
            if (colonPos != nullptr) {
                *colonPos = '\0';  // Split string
                redirectMmioBase = ParseAddress(redirectParam);
                redirectDeviceId = (uint16_t)ParseAddress(colonPos + 1);
                redirect = true;
                *colonPos = ':';  // Restore string
            } else {
                printf("Invalid redirect parameter format. Use MMIO:DEVICE (e.g., 0xFEB80000:0x0300)\n");
                return 1;
            }
        }
        else if ((strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--steal") == 0) && i + 1 < argc) {
            const char* stealParam = argv[++i];
            // Parse format: MMIO:SOURCE:TARGET (e.g., "0xFEB80000:0x0800:0x0300")
            char* firstColon = strchr((char*)stealParam, ':');
            if (firstColon != nullptr) {
                char* secondColon = strchr(firstColon + 1, ':');
                if (secondColon != nullptr) {
                    *firstColon = '\0';
                    *secondColon = '\0';
                    stealMmioBase = ParseAddress(stealParam);
                    stealSourceId = (uint16_t)ParseAddress(firstColon + 1);
                    stealTargetId = (uint16_t)ParseAddress(secondColon + 1);
                    steal = true;
                    *firstColon = ':';
                    *secondColon = ':';
                } else {
                    printf("Invalid steal parameter format. Use MMIO:SOURCE:TARGET (e.g., 0xFEB80000:0x0800:0x0300)\n");
                    return 1;
                }
            } else {
                printf("Invalid steal parameter format. Use MMIO:SOURCE:TARGET (e.g., 0xFEB80000:0x0800:0x0300)\n");
                return 1;
            }
        }
        else if (strcmp(argv[i], "--pre") == 0 && i + 1 < argc) {
            const char* preParam = argv[++i];
            // Parse format: MMIO:DEVICE (e.g., "0xFEB80000:0x0300")
            char* colonPos = strchr((char*)preParam, ':');
            if (colonPos != nullptr) {
                *colonPos = '\0';
                preMmioBase = ParseAddress(preParam);
                preDeviceId = (uint16_t)ParseAddress(colonPos + 1);
                preemptive = true;
                *colonPos = ':';
            } else {
                printf("Invalid preemptive parameter format. Use MMIO:DEVICE (e.g., 0xFEB80000:0x0300)\n");
                return 1;
            }
        }
        else if ((strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--list-devices") == 0) && i + 1 < argc) {
            listMmioBase = ParseAddress(argv[++i]);
            listDevices = true;
        }
        else {
            printf("Unknown option: %s\n", argv[i]);
            PrintUsage(argv[0]);
            return 1;
        }
    }

    // Create and configure DMAReaper
    DMAReaper reaper;
    reaper.SetConfig(config);

    // Initialize device
    if (!reaper.Initialize(device, remote)) {
        return 1;
    }

    bool success = false;

    // Run attack if requested
    if (attack) {
        printf("\n[*] Running attack mode...\n");
        printf("[*] MMIO Base: 0x%016llX\n", attackMmioBase);
        printf("[*] Device ID: 0x%04X\n\n", attackDeviceId);
        success = reaper.AttackPageTable(attackMmioBase, attackDeviceId);
    } else if (bypass) {
        printf("\n[*] Running bypass mode (restore passthrough)...\n");
        printf("[*] MMIO Base: 0x%016llX\n", bypassMmioBase);
        printf("[*] Device ID: 0x%04X\n\n", bypassDeviceId);
        success = reaper.RestorePassthroughMode(bypassMmioBase, bypassDeviceId);
    } else if (redirect) {
        printf("\n[*] Running page table redirect mode (Option 3)...\n");
        printf("[*] MMIO Base: 0x%016llX\n", redirectMmioBase);
        printf("[*] Device ID: 0x%04X\n", redirectDeviceId);
        printf("[*] This attack builds custom identity page tables and redirects DTE\n");
        printf("[*] May bypass IOMMU cache since we use a new page table address\n\n");

        // First find unused memory for our page tables
        printf("[*] Step 1: Finding unused physical memory for page tables...\n");
        uint64_t customTableAddr = reaper.FindUnusedPhysicalMemory();
        if (customTableAddr == 0) {
            printf("[-] Failed to find unused memory region\n");
            success = false;
        } else {
            printf("[+] Found unused memory at: 0x%016llX\n", customTableAddr);

            // Build identity page tables
            printf("[*] Step 2: Building identity-mapped page tables...\n");
            uint64_t pml4Addr = reaper.BuildIdentityPageTables(customTableAddr);
            if (pml4Addr == 0) {
                printf("[-] Failed to build page tables\n");
                success = false;
            } else {
                printf("[+] Page tables built, PML4 at: 0x%016llX\n", pml4Addr);

                // Redirect DTE to our page tables
                printf("[*] Step 3: Redirecting DTE to custom page tables...\n");
                success = reaper.AttackRedirectPageTable(redirectMmioBase, redirectDeviceId, pml4Addr);
            }
        }
    } else if (steal) {
        printf("\n[*] Running DTE steal mode (copy DTE from source to target)...\n");
        printf("[*] MMIO Base: 0x%016llX\n", stealMmioBase);
        printf("[*] Source Device ID: 0x%04X (unprotected device)\n", stealSourceId);
        printf("[*] Target Device ID: 0x%04X (protected device - your DMA board)\n", stealTargetId);
        printf("[*] This copies the PageTableRoot from source to target DTE\n\n");
        success = reaper.StealDTE(stealMmioBase, stealSourceId, stealTargetId);
    } else if (preemptive) {
        printf("\n[*] Running preemptive protection mode...\n");
        printf("[*] MMIO Base: 0x%016llX\n", preMmioBase);
        printf("[*] Device ID: 0x%04X\n", preDeviceId);
        printf("[*] IMPORTANT: Run this BEFORE starting the game!\n");
        printf("[*] This sets up 'protection' with permissive page tables.\n");
        printf("[*] Goal: Anti-cheat sees device already protected and skips it.\n\n");
        success = reaper.PreemptiveProtect(preMmioBase, preDeviceId);
    } else if (listDevices) {
        printf("\n[*] Listing all PCI devices...\n");
        printf("[*] MMIO Base: 0x%016llX\n\n", listMmioBase);
        success = reaper.ListAllDevices(listMmioBase);
    } else {
        // Run the reaper (default scan mode)
        success = reaper.Run();
    }

    // Cleanup
    reaper.Close();

    printf("\nPress Enter to exit...");
    getchar();

    return success ? 0 : 1;
}
