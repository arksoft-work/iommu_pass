/**
 * @file main.cpp
 * @brief VtdSpoofer Usermode Application - VT-d bypass control
 *
 * This application provides control over VT-d spoofing:
 * - COLLECT mode: Gather VT-d data from enabled system
 * - SPOOF mode: Inject collected data into target system
 * - STATUS mode: Check current spoof status
 */

#include <Windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

#include "collector.h"
#include "driver_loader.h"
#include "spoof_control.h"

/*
 * ============================================================================
 * Console Helpers
 * ============================================================================
 */

static HANDLE g_hConsole = NULL;

void InitConsole() {
    g_hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
}

void SetColor(WORD color) {
    if (g_hConsole) {
        SetConsoleTextAttribute(g_hConsole, color);
    }
}

void ResetColor() {
    SetColor(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
}

void PrintSuccess(const char* msg) {
    SetColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("[+] %s\n", msg);
    ResetColor();
}

void PrintError(const char* msg) {
    SetColor(FOREGROUND_RED | FOREGROUND_INTENSITY);
    printf("[-] %s\n", msg);
    ResetColor();
}

void PrintInfo(const char* msg) {
    SetColor(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("[*] %s\n", msg);
    ResetColor();
}

void PrintWarning(const char* msg) {
    SetColor(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("[!] %s\n", msg);
    ResetColor();
}

/*
 * ============================================================================
 * Usage / Help
 * ============================================================================
 */

void PrintBanner() {
    SetColor(FOREGROUND_RED | FOREGROUND_INTENSITY);
    printf("\n");
    printf("================================================================================\n");
    printf("                           VtdSpoofer v1.0                                      \n");
    printf("                    VT-d Bypass Tool for Security Research                      \n");
    printf("================================================================================\n");
    printf("\n");
    ResetColor();

    SetColor(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    printf("  WARNING: This tool is for AUTHORIZED SECURITY RESEARCH ONLY!\n");
    printf("           Unauthorized use may violate computer crime laws.\n");
    ResetColor();
    printf("\n");
}

void PrintUsage(const char* exeName) {
    printf("Usage: %s <command> [options]\n\n", exeName);
    printf("Commands:\n");
    printf("  collect <output.bin>   Collect VT-d data from this system (requires VT-d enabled)\n");
    printf("  spoof <input.bin>      Spoof VT-d using collected data\n");
    printf("  restore                Restore original VT-d state\n");
    printf("  status                 Show current spoof status\n");
    printf("  test                   Test if VT-d detection is fooled\n");
    printf("\n");
    printf("IOMMU Control (for malware memory analysis):\n");
    printf("  iommu-status           Show IOMMU TE bit status for all DRHDs\n");
    printf("  disable-te             Disable IOMMU translation (WARNING: removes DMA protection!)\n");
    printf("  enable-te              Re-enable IOMMU translation\n");
    printf("  map-memory <pid> <va> <size>   Get physical addresses for process memory\n");
    printf("  attach <name>          Attach to process by name and show memory regions\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s collect vtd_data.bin    # Run on VT-d enabled system\n", exeName);
    printf("  %s spoof vtd_data.bin      # Run on target system to fool detection\n", exeName);
    printf("  %s status                  # Check if spoofing is active\n", exeName);
    printf("  %s disable-te              # Disable IOMMU for DMA analysis\n", exeName);
    printf("  %s attach malware.exe      # Attach to malware and show memory regions\n", exeName);
    printf("  %s map-memory 1234 0x7FF00000 0x1000  # Map 4KB of PID 1234's memory\n", exeName);
    printf("\n");
}

/*
 * ============================================================================
 * Command: COLLECT
 * ============================================================================
 */

int CmdCollect(const char* outputPath) {
    PrintInfo("Starting VT-d data collection...");

    // Initialize collector
    VtdCollector collector;
    if (!collector.Initialize()) {
        PrintError("Failed to initialize collector");
        return 1;
    }

    // Check if VT-d is available on this system
    if (!collector.IsVtdAvailable()) {
        PrintError("VT-d is not available on this system!");
        PrintInfo("Run this on a system with VT-d ENABLED in BIOS.");
        return 1;
    }

    // Collect all VT-d data
    PrintInfo("Collecting VT-d configuration...");

    VTD_COLLECTED_DATA collectedData = {};
    if (!collector.CollectAll(&collectedData)) {
        PrintError("Failed to collect VT-d data");
        return 1;
    }

    // Display collected info
    printf("\n");
    PrintSuccess("VT-d data collected successfully!");
    printf("\n");
    printf("  CPU Model:          %s\n", collectedData.CpuModel);
    printf("  Host Address Width: %d bits\n", collectedData.HostAddressWidth);
    printf("  DMAR Flags:         0x%02X\n", collectedData.DmarFlags);
    printf("  DRHD Count:         %u\n", collectedData.DrhdCount);

    for (uint32_t i = 0; i < collectedData.DrhdCount && i < MAX_DRHD_ENTRIES; i++) {
        printf("    DRHD[%u]: RegBase=0x%llX, Flags=0x%02X, Segment=%u\n",
               i,
               collectedData.Drhd[i].RegisterBaseAddress,
               collectedData.Drhd[i].Flags,
               collectedData.Drhd[i].SegmentNumber);
    }

    printf("  Raw DMAR Length:    %u bytes\n", collectedData.RawDmarLength);
    printf("\n");

    // Save to file
    PrintInfo("Saving collected data to file...");

    HANDLE hFile = CreateFileA(
        outputPath,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        PrintError("Failed to create output file");
        return 1;
    }

    DWORD bytesWritten;
    if (!WriteFile(hFile, &collectedData, sizeof(collectedData), &bytesWritten, NULL)) {
        PrintError("Failed to write data to file");
        CloseHandle(hFile);
        return 1;
    }

    CloseHandle(hFile);

    printf("  Saved %lu bytes to: %s\n", bytesWritten, outputPath);
    PrintSuccess("Collection complete!");

    return 0;
}

/*
 * ============================================================================
 * Command: SPOOF
 * ============================================================================
 */

int CmdSpoof(const char* inputPath) {
    PrintInfo("Loading VT-d data from file...");

    // Read collected data from file
    HANDLE hFile = CreateFileA(
        inputPath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        PrintError("Failed to open input file");
        return 1;
    }

    VTD_COLLECTED_DATA collectedData = {};
    DWORD bytesRead;

    if (!ReadFile(hFile, &collectedData, sizeof(collectedData), &bytesRead, NULL)) {
        PrintError("Failed to read data from file");
        CloseHandle(hFile);
        return 1;
    }

    CloseHandle(hFile);

    // Validate data
    if (collectedData.Magic != VTD_DATA_MAGIC) {
        PrintError("Invalid VT-d data file (bad magic)");
        return 1;
    }

    if (collectedData.Version != VTD_DATA_VERSION) {
        PrintError("Incompatible VT-d data version");
        return 1;
    }

    // Display loaded info
    printf("\n");
    PrintSuccess("VT-d data loaded successfully!");
    printf("\n");
    printf("  Source CPU:         %s\n", collectedData.CpuModel);
    printf("  Host Address Width: %d bits\n", collectedData.HostAddressWidth);
    printf("  DMAR Flags:         0x%02X\n", collectedData.DmarFlags);
    printf("  DRHD Count:         %u\n", collectedData.DrhdCount);
    printf("  Raw DMAR Length:    %u bytes\n", collectedData.RawDmarLength);
    printf("\n");

    // Initialize spoof controller
    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("Failed to initialize spoof controller");
        PrintWarning("Make sure VtdSpoofer driver is loaded!");
        return 1;
    }

    // Check current status
    if (controller.IsSpoofActive()) {
        PrintWarning("Spoofing is already active!");
        printf("  Use 'restore' command to revert first.\n");
        return 1;
    }

    // Apply spoofing
    PrintInfo("Applying VT-d spoof...");

    if (!controller.ApplySpoof(&collectedData)) {
        PrintError("Failed to apply VT-d spoof");
        return 1;
    }

    printf("\n");
    PrintSuccess("VT-d spoof applied successfully!");
    PrintWarning("System now reports VT-d as ENABLED (spoofed)");
    printf("\n");
    printf("  To verify: Run VtdDetector.exe\n");
    printf("  To revert: Run VtdSpoofer.exe restore\n");
    printf("\n");

    return 0;
}

/*
 * ============================================================================
 * Command: RESTORE
 * ============================================================================
 */

int CmdRestore() {
    PrintInfo("Restoring original VT-d state...");

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("Failed to initialize spoof controller");
        return 1;
    }

    if (!controller.IsSpoofActive()) {
        PrintInfo("Spoofing is not currently active");
        return 0;
    }

    if (!controller.RestoreOriginal()) {
        PrintError("Failed to restore original state");
        return 1;
    }

    PrintSuccess("Original VT-d state restored!");
    return 0;
}

/*
 * ============================================================================
 * Command: STATUS
 * ============================================================================
 */

int CmdStatus() {
    printf("\n");
    printf("=== VtdSpoofer Status ===\n\n");

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    SPOOFER_STATUS status = {};
    if (!controller.GetStatus(&status)) {
        PrintError("Failed to get spoofer status");
        return 1;
    }

    printf("  Driver:           LOADED\n");

    if (status.Enabled) {
        SetColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        printf("  Spoof Active:     YES\n");
        ResetColor();
    } else {
        printf("  Spoof Active:     NO\n");
    }

    printf("  DMAR Spoofed:     %s\n", status.DmarSpoofed ? "YES" : "NO");
    printf("  MMIO Spoofed:     %s\n", status.MmioSpoofed ? "YES" : "NO");

    if (status.OriginalDmarAddr) {
        printf("  Original DMAR:    0x%llX\n", status.OriginalDmarAddr);
    }
    if (status.SpoofedDmarAddr) {
        printf("  Spoofed DMAR:     0x%llX\n", status.SpoofedDmarAddr);
    }

    if (status.LastError) {
        printf("  Last Error:       0x%08X\n", status.LastError);
    }

    printf("\n");
    return 0;
}

/*
 * ============================================================================
 * Command: TEST
 * ============================================================================
 */

int CmdTest() {
    PrintInfo("Running detection test...");
    printf("\n");
    printf("This will run VtdDetector to check if spoofing is working.\n");
    printf("Launching VtdDetector.exe...\n\n");

    // Run VtdDetector and capture output
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};

    char cmdLine[] = "VtdDetectorApp.exe";

    if (!CreateProcessA(
        NULL,
        cmdLine,
        NULL,
        NULL,
        FALSE,
        0,
        NULL,
        NULL,
        &si,
        &pi
    )) {
        PrintError("Failed to launch VtdDetector");
        PrintInfo("Make sure VtdDetectorApp.exe is in the same directory");
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exitCode;
    GetExitCodeProcess(pi.hProcess, &exitCode);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("\n");
    if (exitCode == 0) {
        PrintSuccess("Detection test completed");
    } else {
        PrintWarning("Detection test completed with warnings");
    }

    return (int)exitCode;
}

/*
 * ============================================================================
 * Command: IOMMU-STATUS (Option 4)
 * ============================================================================
 */

int CmdIommuStatus() {
    printf("\n");
    printf("=== IOMMU Status ===\n\n");

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    IOMMU_STATUS status = {};
    if (!controller.GetIommuStatus(&status)) {
        PrintError("Failed to get IOMMU status");
        return 1;
    }

    if (status.Status != VTD_SUCCESS) {
        PrintError("IOMMU status query failed - VT-d may not be enabled");
        return 1;
    }

    printf("  DRHD Units Found: %u\n\n", status.DrhdCount);

    for (uint32_t i = 0; i < status.DrhdCount && i < 8; i++) {
        printf("  DRHD[%u]:\n", i);
        printf("    Register Base:     0x%llX\n", status.Drhd[i].RegBase);
        printf("    Version:           %u.%u\n",
               (status.Drhd[i].Version >> 4) & 0xF,
               status.Drhd[i].Version & 0xF);
        printf("    Global Status:     0x%08X\n", status.Drhd[i].GlobalStatus);
        printf("    Capability:        0x%016llX\n", status.Drhd[i].Capability);
        printf("    Ext Capability:    0x%016llX\n", status.Drhd[i].ExtCapability);
        printf("    Root Table Addr:   0x%llX\n", status.Drhd[i].RootTableAddr);

        if (status.Drhd[i].TEEnabled) {
            SetColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            printf("    Translation:       ENABLED (TE=1)\n");
        } else {
            SetColor(FOREGROUND_RED | FOREGROUND_INTENSITY);
            printf("    Translation:       DISABLED (TE=0)\n");
        }
        ResetColor();
        printf("\n");
    }

    return 0;
}

/*
 * ============================================================================
 * Command: DISABLE-TE (Option 4)
 * ============================================================================
 */

int CmdDisableTE() {
    PrintWarning("=== DISABLING IOMMU TRANSLATION ===");
    printf("\n");
    PrintWarning("This will disable DMA protection on the entire system!");
    PrintWarning("Only use in isolated malware analysis environments.");
    printf("\n");

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    PrintInfo("Disabling IOMMU TE bit on all DRHD units...");

    if (!controller.DisableIommuTE(0xFF)) {
        PrintError("Failed to disable IOMMU translation");
        return 1;
    }

    printf("\n");
    PrintSuccess("IOMMU translation DISABLED!");
    printf("\n");
    printf("  All DMA devices can now access physical memory directly.\n");
    printf("  Your PCIe DMA analysis board can read malware process memory.\n");
    printf("\n");
    PrintInfo("To re-enable: run 'enable-te' command");
    printf("\n");

    // Show current status
    return CmdIommuStatus();
}

/*
 * ============================================================================
 * Command: ENABLE-TE (Option 4)
 * ============================================================================
 */

int CmdEnableTE() {
    PrintInfo("Re-enabling IOMMU translation...");

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    if (!controller.EnableIommuTE(0xFF)) {
        PrintError("Failed to enable IOMMU translation");
        return 1;
    }

    printf("\n");
    PrintSuccess("IOMMU translation ENABLED!");
    printf("\n");

    // Show current status
    return CmdIommuStatus();
}

/*
 * ============================================================================
 * Command: MAP-MEMORY (Option 2)
 * ============================================================================
 */

int CmdMapMemory(const char* pidStr, const char* vaStr, const char* sizeStr) {
    printf("\n");
    printf("=== Map Process Memory for DMA ===\n\n");

    // Parse arguments
    uint64_t pid = strtoull(pidStr, NULL, 0);
    uint64_t va = strtoull(vaStr, NULL, 0);
    uint64_t size = strtoull(sizeStr, NULL, 0);

    printf("  Target Process ID:    %llu\n", pid);
    printf("  Virtual Address:      0x%llX\n", va);
    printf("  Size:                 0x%llX (%llu bytes)\n", size, size);
    printf("\n");

    if (pid == 0) {
        PrintError("Invalid process ID");
        return 1;
    }

    if (size == 0 || size > (256 * 4096)) {  // MAX_MAP_PAGES * PAGE_SIZE
        PrintError("Invalid size (max 1MB)");
        return 1;
    }

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    PrintInfo("Mapping process memory...");

    PROCESS_MEMORY_MAP_RESULT result = {};
    if (!controller.MapProcessMemory(pid, va, size, &result)) {
        PrintError("Failed to map process memory");
        printf("  Make sure the process exists and the memory is accessible.\n");
        return 1;
    }

    if (result.Status != VTD_SUCCESS) {
        PrintError("Mapping failed with driver error");
        printf("  Error code: 0x%08X\n", result.Status);
        return 1;
    }

    printf("\n");
    PrintSuccess("Memory mapped successfully!");
    printf("\n");
    printf("  Pages Mapped:         %u\n", result.PagesMapped);
    printf("  IOVA Base:            0x%llX\n", result.IovaBase);
    printf("\n");
    printf("  Physical Addresses (for DMA device to read):\n");

    for (uint32_t i = 0; i < result.PagesMapped && i < 16; i++) {
        printf("    Page[%2u]: VA=0x%llX -> PA=0x%llX\n",
               i, va + (i * 4096), result.PhysicalAddresses[i]);
    }

    if (result.PagesMapped > 16) {
        printf("    ... and %u more pages\n", result.PagesMapped - 16);
    }

    printf("\n");
    PrintInfo("With IOMMU TE disabled, your DMA device can read these physical addresses directly.");
    printf("\n");

    return 0;
}

/*
 * ============================================================================
 * Command: ATTACH - Attach to process by name
 * ============================================================================
 */

const char* GetRegionTypeName(uint8_t type) {
    switch (type) {
        case REGION_TYPE_IMAGE:   return "IMAGE";
        case REGION_TYPE_HEAP:    return "HEAP";
        case REGION_TYPE_STACK:   return "STACK";
        case REGION_TYPE_PRIVATE: return "PRIVATE";
        case REGION_TYPE_MAPPED:  return "MAPPED";
        default:                  return "UNKNOWN";
    }
}

const char* GetProtectionString(uint32_t protect) {
    static char buf[32];
    buf[0] = '\0';

    if (protect & PAGE_EXECUTE_READWRITE) strcat_s(buf, "RWX");
    else if (protect & PAGE_EXECUTE_READ) strcat_s(buf, "RX");
    else if (protect & PAGE_READWRITE) strcat_s(buf, "RW");
    else if (protect & PAGE_READONLY) strcat_s(buf, "R");
    else if (protect & PAGE_EXECUTE) strcat_s(buf, "X");
    else strcat_s(buf, "?");

    return buf;
}

int CmdAttach(const char* processName) {
    printf("\n");
    printf("=== Attach to Process ===\n\n");

    printf("  Target: %s\n\n", processName);

    SpoofController controller;
    if (!controller.Initialize()) {
        PrintError("VtdSpoofer driver not loaded");
        return 1;
    }

    PrintInfo("Searching for process and enumerating memory regions...");

    PROCESS_ATTACH_RESULT result = {};
    if (!controller.AttachToProcess(processName, 0, true, &result)) {
        PrintError("Failed to attach to process");
        printf("  Make sure the process '%s' is running.\n", processName);
        return 1;
    }

    if (result.Status != VTD_SUCCESS) {
        PrintError("Attach failed with driver error");
        printf("  Error code: 0x%08X\n", result.Status);
        return 1;
    }

    printf("\n");
    PrintSuccess("Process attached successfully!");
    printf("\n");

    printf("  Process ID:           %llu\n", result.ProcessId);
    printf("  Process Name:         %s\n", result.ProcessName);
    printf("  EPROCESS:             0x%llX\n", result.EProcess);
    printf("  Image Base:           0x%llX\n", result.ImageBase);
    printf("  PEB Address:          0x%llX\n", result.PebAddress);
    printf("  Memory Regions:       %u\n", result.RegionCount);
    printf("\n");

    // Display memory regions
    printf("  Memory Regions (for DMA analysis):\n");
    printf("  %-4s %-18s %-12s %-8s %-8s %-18s\n",
           "Idx", "Base Address", "Size", "Type", "Prot", "Physical Addr");
    printf("  %-4s %-18s %-12s %-8s %-8s %-18s\n",
           "---", "------------------", "------------", "--------", "--------", "------------------");

    for (uint32_t i = 0; i < result.RegionCount && i < 32; i++) {
        PMEMORY_REGION_ENTRY region = &result.Regions[i];

        // Highlight executable regions (likely code)
        if (region->Protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) {
            SetColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        }

        printf("  [%2u] 0x%016llX %10lluKB %-8s %-8s ",
               i,
               region->BaseAddress,
               region->Size / 1024,
               GetRegionTypeName(region->RegionType),
               GetProtectionString(region->Protection));

        if (region->IsMapped && region->PhysicalAddress != 0) {
            printf("0x%016llX", region->PhysicalAddress);
        } else {
            printf("(not mapped)");
        }
        printf("\n");

        ResetColor();
    }

    if (result.RegionCount > 32) {
        printf("  ... and %u more regions\n", result.RegionCount - 32);
    }

    printf("\n");
    PrintInfo("To read a specific region with your DMA device:");
    printf("  1. Use 'disable-te' to disable IOMMU protection\n");
    printf("  2. Use the Physical Address shown above\n");
    printf("  3. Program your DMA device to read from that physical address\n");
    printf("\n");

    // Show example command
    if (result.RegionCount > 0 && result.Regions[0].IsMapped) {
        printf("  Example: To map more pages of region 0:\n");
        printf("    %s map-memory %llu 0x%llX 0x%llX\n",
               "VtdSpooferApp.exe",
               result.ProcessId,
               result.Regions[0].BaseAddress,
               min(result.Regions[0].Size, (uint64_t)(256 * 4096)));
    }
    printf("\n");

    return 0;
}

/*
 * ============================================================================
 * Main Entry Point
 * ============================================================================
 */

int main(int argc, char* argv[]) {
    InitConsole();
    PrintBanner();

    if (argc < 2) {
        PrintUsage(argv[0]);
        return 1;
    }

    const char* command = argv[1];

    // Parse command
    if (_stricmp(command, "collect") == 0) {
        if (argc < 3) {
            PrintError("Missing output file path");
            printf("Usage: %s collect <output.bin>\n", argv[0]);
            return 1;
        }
        return CmdCollect(argv[2]);
    }
    else if (_stricmp(command, "spoof") == 0) {
        if (argc < 3) {
            PrintError("Missing input file path");
            printf("Usage: %s spoof <input.bin>\n", argv[0]);
            return 1;
        }
        return CmdSpoof(argv[2]);
    }
    else if (_stricmp(command, "restore") == 0) {
        return CmdRestore();
    }
    else if (_stricmp(command, "status") == 0) {
        return CmdStatus();
    }
    else if (_stricmp(command, "test") == 0) {
        return CmdTest();
    }
    // Option 4: IOMMU TE bit control
    else if (_stricmp(command, "iommu-status") == 0) {
        return CmdIommuStatus();
    }
    else if (_stricmp(command, "disable-te") == 0) {
        return CmdDisableTE();
    }
    else if (_stricmp(command, "enable-te") == 0) {
        return CmdEnableTE();
    }
    // Option 2: Process memory mapping
    else if (_stricmp(command, "map-memory") == 0) {
        if (argc < 5) {
            PrintError("Missing arguments for map-memory");
            printf("Usage: %s map-memory <pid> <virtual_address> <size>\n", argv[0]);
            printf("Example: %s map-memory 1234 0x7FF00000 0x1000\n", argv[0]);
            return 1;
        }
        return CmdMapMemory(argv[2], argv[3], argv[4]);
    }
    // Attach to process by name
    else if (_stricmp(command, "attach") == 0) {
        if (argc < 3) {
            PrintError("Missing process name");
            printf("Usage: %s attach <process_name>\n", argv[0]);
            printf("Example: %s attach notepad.exe\n", argv[0]);
            printf("Example: %s attach malware.exe\n", argv[0]);
            return 1;
        }
        return CmdAttach(argv[2]);
    }
    else if (_stricmp(command, "help") == 0 || _stricmp(command, "-h") == 0 || _stricmp(command, "--help") == 0) {
        PrintUsage(argv[0]);
        return 0;
    }
    else {
        PrintError("Unknown command");
        PrintUsage(argv[0]);
        return 1;
    }

    return 0;
}
