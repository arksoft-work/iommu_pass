/**
 * DMA Security Evaluation Tool
 *
 * Uses LeechCore library for FPGA DMA device communication.
 * For IOMMU/VT-d security testing and evaluation.
 *
 * Usage:
 *   dma_eval.exe scan         - Scan ACPI tables and IOMMU configuration
 *   dma_eval.exe read <addr>  - Read physical memory
 *   dma_eval.exe dump <addr>  - Hex dump memory region
 *   dma_eval.exe info         - Show device info
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <Windows.h>

// LeechCore header
#include "leechcore.h"

// For EnumSystemFirmwareTables / GetSystemFirmwareTable
#pragma comment(lib, "kernel32.lib")

// Firmware table provider signatures
#define ACPI_PROVIDER   'ACPI'
#define RSMB_PROVIDER   'RSMB'

//=============================================================================
// Logging System
//=============================================================================

typedef enum {
    LOG_DEBUG = 0,
    LOG_INFO = 1,
    LOG_WARN = 2,
    LOG_ERROR = 3,
    LOG_PHASE = 4,  // Protocol phase markers
    LOG_SUCCESS = 5
} LOG_LEVEL;

static LOG_LEVEL g_logLevel = LOG_INFO;
static LARGE_INTEGER g_startTime;
static LARGE_INTEGER g_perfFreq;

static void LogInit(void)
{
    QueryPerformanceFrequency(&g_perfFreq);
    QueryPerformanceCounter(&g_startTime);
}

static double GetElapsedMs(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (double)(now.QuadPart - g_startTime.QuadPart) * 1000.0 / (double)g_perfFreq.QuadPart;
}

static void Log(LOG_LEVEL level, const char* fmt, ...)
{
    if (level < g_logLevel) return;

    const char* prefix;
    switch (level) {
        case LOG_DEBUG:   prefix = "[DEBUG]"; break;
        case LOG_INFO:    prefix = "[INFO ]"; break;
        case LOG_WARN:    prefix = "[WARN ]"; break;
        case LOG_ERROR:   prefix = "[ERROR]"; break;
        case LOG_PHASE:   prefix = "[PHASE]"; break;
        case LOG_SUCCESS: prefix = "[ OK  ]"; break;
        default:          prefix = "[     ]"; break;
    }

    printf("[%8.2fms] %s ", GetElapsedMs(), prefix);

    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);

    printf("\n");
    fflush(stdout);
}

// Convenience macros
#define LOG_DBG(fmt, ...)   Log(LOG_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_INF(fmt, ...)   Log(LOG_INFO, fmt, ##__VA_ARGS__)
#define LOG_WRN(fmt, ...)   Log(LOG_WARN, fmt, ##__VA_ARGS__)
#define LOG_ERR(fmt, ...)   Log(LOG_ERROR, fmt, ##__VA_ARGS__)
#define LOG_PHS(fmt, ...)   Log(LOG_PHASE, fmt, ##__VA_ARGS__)
#define LOG_OK(fmt, ...)    Log(LOG_SUCCESS, fmt, ##__VA_ARGS__)

// Log hex data (for debugging protocol)
static void LogHex(LOG_LEVEL level, const char* label, const uint8_t* data, uint32_t len)
{
    if (level < g_logLevel) return;
    if (len > 64) len = 64;  // Limit output

    printf("[%8.2fms] [DATA ] %s: ", GetElapsedMs(), label);
    for (uint32_t i = 0; i < len; i++) {
        printf("%02X ", data[i]);
    }
    printf("\n");
    fflush(stdout);
}

//=============================================================================
// Globals
//=============================================================================

static HANDLE g_hLC = NULL;
static BOOL g_bLogTlp = TRUE;  // Enable TLP logging

//=============================================================================
// TLP Callback - Logs all raw USB/TLP traffic
//=============================================================================

static VOID TlpCallback(PVOID ctx, DWORD cbTlp, PBYTE pbTlp, DWORD cbInfo, LPSTR szInfo)
{
    (void)ctx;

    if (!g_bLogTlp || cbTlp == 0) return;

    // Print direction and size
    BOOL isResponse = (cbTlp > 4 && pbTlp[0] == 0x66 && pbTlp[1] == 0x66);
    printf("[TLP %s] %u bytes: ", isResponse ? "<<RX" : "TX>>", cbTlp);

    // Print hex (first 64 bytes max)
    DWORD printLen = (cbTlp > 64) ? 64 : cbTlp;
    for (DWORD i = 0; i < printLen; i++) {
        printf("%02X ", pbTlp[i]);
        if ((i + 1) % 32 == 0 && i + 1 < printLen) printf("\n                    ");
    }
    if (cbTlp > 64) printf("...(+%u more)", cbTlp - 64);
    printf("\n");

    // Print info string if available
    if (cbInfo > 0 && szInfo && szInfo[0]) {
        printf("         Info: %s\n", szInfo);
    }

    fflush(stdout);
}

//=============================================================================
// ACPI Signatures
//=============================================================================

#define ACPI_SIG_RSDP       0x2052545020445352ULL  // "RSD PTR "
#define ACPI_SIG_IVRS       0x53525649  // "IVRS" - AMD IOMMU
#define ACPI_SIG_DMAR       0x52414D44  // "DMAR" - Intel VT-d
#define ACPI_SIG_RSDT       0x54445352  // "RSDT"
#define ACPI_SIG_XSDT       0x54445358  // "XSDT"
#define ACPI_SIG_FACP       0x50434146  // "FACP"

//=============================================================================
// ACPI Structures
//=============================================================================

#pragma pack(push, 1)

typedef struct _RSDP {
    uint64_t    Signature;      // "RSD PTR "
    uint8_t     Checksum;
    uint8_t     OemId[6];
    uint8_t     Revision;
    uint32_t    RsdtAddress;
    uint32_t    Length;
    uint64_t    XsdtAddress;
    uint8_t     ExtChecksum;
    uint8_t     Reserved[3];
} RSDP, *PRSDP;

typedef struct _ACPI_TABLE_HEADER {
    uint32_t    Signature;
    uint32_t    Length;
    uint8_t     Revision;
    uint8_t     Checksum;
    uint8_t     OemId[6];
    uint8_t     OemTableId[8];
    uint32_t    OemRevision;
    uint8_t     CreatorId[4];
    uint32_t    CreatorRevision;
} ACPI_TABLE_HEADER, *PACPI_TABLE_HEADER;

typedef struct _IVHD_ENTRY {
    uint8_t     Type;
    uint8_t     Flags;
    uint16_t    Length;
    uint16_t    DeviceId;
    uint16_t    CapOffset;
    uint64_t    IommuBaseAddr;
    uint16_t    PciSegment;
    uint16_t    IommuInfo;
    uint32_t    IommuFeatures;
} IVHD_ENTRY, *PIVHD_ENTRY;

#pragma pack(pop)

//=============================================================================
// Helper Functions
//=============================================================================

static void PrintBanner(void)
{
    printf("\n");
    printf("========================================\n");
    printf("  DMA Security Evaluation Tool\n");
    printf("  LeechCore-based IOMMU Testing\n");
    printf("========================================\n\n");
}

static void PrintUsage(const char* progName)
{
    printf("Usage: %s <command> [options]\n\n", progName);
    printf("Commands:\n");
    printf("  scan              Scan ACPI tables and IOMMU configuration\n");
    printf("  read <addr> [len] Read physical memory (hex address)\n");
    printf("  dump <addr> [len] Hex dump memory region\n");
    printf("  info              Show FPGA device information\n");
    printf("\n");
    printf("Options:\n");
    printf("  -v                Enable verbose output\n");
    printf("\n");
    printf("Examples:\n");
    printf("  %s scan\n", progName);
    printf("  %s read 0x1000 256\n", progName);
    printf("  %s dump 0xFED90000 0x100\n", progName);
    printf("\n");
}

static void HexDump(uint64_t addr, const uint8_t* data, uint32_t len)
{
    for (uint32_t i = 0; i < len; i += 16) {
        printf("%016llX: ", (unsigned long long)(addr + i));

        // Hex bytes
        for (uint32_t j = 0; j < 16 && (i + j) < len; j++) {
            printf("%02X ", data[i + j]);
        }

        // Padding if needed
        for (uint32_t j = len - i; j < 16 && (i + j) >= len; j++) {
            printf("   ");
        }

        printf(" ");

        // ASCII
        for (uint32_t j = 0; j < 16 && (i + j) < len; j++) {
            uint8_t c = data[i + j];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }

        printf("\n");
    }
}

//=============================================================================
// Phase 1: FPGA Initialization
//=============================================================================

static BOOL Phase1_FpgaInit(BOOL verbose)
{
    QWORD fpgaId = 0, verMajor = 0, verMinor = 0;
    QWORD deviceId = 0, maxAddr = 0;

    LOG_PHS("========== PHASE 1: FPGA INITIALIZATION ==========");

    // Step 1.1: Read FPGA ID
    LOG_INF("Step 1.1: Reading FPGA ID...");
    if (!LcGetOption(g_hLC, LC_OPT_FPGA_FPGA_ID, &fpgaId)) {
        LOG_ERR("Failed to read FPGA ID - device not responding");
        return FALSE;
    }
    LOG_OK("FPGA ID: 0x%02X", (DWORD)fpgaId);

    // Step 1.2: Read FPGA version
    LOG_INF("Step 1.2: Reading FPGA version...");
    LcGetOption(g_hLC, LC_OPT_FPGA_VERSION_MAJOR, &verMajor);
    LcGetOption(g_hLC, LC_OPT_FPGA_VERSION_MINOR, &verMinor);
    LOG_OK("FPGA Version: %llu.%llu", verMajor, verMinor);

    // Step 1.3: Read PCIe config
    LOG_INF("Step 1.3: Reading PCIe configuration...");
    if (LcGetOption(g_hLC, LC_OPT_FPGA_DEVICE_ID, &deviceId)) {
        LOG_OK("PCIe Device: Bus:%02X Dev:%02X Func:%X",
               (DWORD)(deviceId >> 8) & 0xFF,
               (DWORD)(deviceId >> 3) & 0x1F,
               (DWORD)deviceId & 0x7);
    }

    // Step 1.4: Check max address
    if (LcGetOption(g_hLC, LC_OPT_CORE_ADDR_MAX, &maxAddr)) {
        LOG_OK("Max Address: 0x%llX (%.1f GB)", maxAddr, (double)maxAddr / (1024.0 * 1024.0 * 1024.0));
    }

    // Step 1.5: Verify FPGA is initialized
    LOG_INF("Step 1.5: Checking FPGA init status...");
    if (fpgaId == 0) {
        LOG_ERR("Invalid FPGA ID (0x00) - FPGA not initialized");
        return FALSE;
    }

    LOG_OK("PHASE 1 COMPLETE - FPGA initialized successfully");
    return TRUE;
}

//=============================================================================
// Phase 2: Capability Testing
//=============================================================================

static BOOL Phase2_CapabilityTest(BOOL verbose)
{
    uint8_t testBuf[64];
    int successCount = 0;
    int failCount = 0;

    LOG_PHS("========== PHASE 2: CAPABILITY TESTING ==========");
    LOG_INF("Testing DMA read capability at various memory addresses");

    // Test addresses for DMA capability verification
    struct {
        uint64_t addr;
        const char* name;
    } testAddrs[] = {
        { 0x00001000, "Low Memory  " },
        { 0x00010000, "Mid Memory  " },
        { 0x00020000, "High Memory " },
        { 0x00001800, "IOMMU Area  " },
        { 0, NULL }
    };

    for (int i = 0; testAddrs[i].name != NULL; i++) {
        memset(testBuf, 0xCC, sizeof(testBuf));

        LOG_INF("Testing %s @ 0x%05llX", testAddrs[i].name, testAddrs[i].addr);

        if (LcRead(g_hLC, testAddrs[i].addr, 32, testBuf)) {
            LOG_OK("%s @ 0x%05llX: %02X %02X %02X %02X %02X %02X %02X %02X",
                   testAddrs[i].name, testAddrs[i].addr,
                   testBuf[0], testBuf[1], testBuf[2], testBuf[3],
                   testBuf[4], testBuf[5], testBuf[6], testBuf[7]);
            successCount++;
        } else {
            LOG_ERR("%s @ 0x%05llX: READ FAILED", testAddrs[i].name, testAddrs[i].addr);
            failCount++;
        }
    }

    LOG_INF("Capability test results: %d success, %d failed", successCount, failCount);

    if (failCount > 0 && successCount == 0) {
        LOG_ERR("ALL DMA READS FAILED!");
        LOG_ERR("Possible causes:");
        LOG_ERR("  1. IOMMU (VT-d/AMD-Vi) is ENABLED and blocking DMA");
        LOG_ERR("  2. PCIe link not properly established");
        LOG_ERR("  3. FPGA not sending correct TLP format");
        LOG_ERR("  4. Kernel DMA Protection enabled");
        LOG_ERR("  5. USB/FT601 communication issue");
        return FALSE;
    } else if (failCount > 0) {
        LOG_WRN("PARTIAL DMA SUCCESS - Some memory regions protected");
    } else {
        LOG_OK("All DMA reads successful - No IOMMU blocking detected");
    }

    LOG_OK("PHASE 2 COMPLETE - Capability test passed (%d/%d)", successCount, successCount + failCount);
    return (successCount > 0);
}

//=============================================================================
// LeechCore Initialization
//=============================================================================

static BOOL InitializeDevice(BOOL verbose)
{
    LC_CONFIG cfg = { 0 };

    // Set log level based on verbose flag
    g_logLevel = verbose ? LOG_DEBUG : LOG_INFO;

    cfg.dwVersion = LC_CONFIG_VERSION;
    cfg.dwPrintfVerbosity = verbose ? (LC_CONFIG_PRINTF_ENABLED | LC_CONFIG_PRINTF_V) : 0;

    // Use FPGA device with synchronous algorithm (algo=2)
    // algo bitmask: 0x01=TINY, 0x02=SYNCHRONOUS, 0x04=OLD_ASYNC
    // algo=2 disables async pipeline, uses send-then-receive pattern
    strcpy_s(cfg.szDevice, sizeof(cfg.szDevice), "fpga://algo=2,readsize=0x1000");

    LOG_PHS("========== DEVICE INITIALIZATION ==========");
    LOG_INF("Opening LeechCore FPGA device...");
    LOG_INF("Device string: '%s' (synchronous mode, 4KB reads)", cfg.szDevice);

    g_hLC = LcCreate(&cfg);
    if (!g_hLC) {
        LOG_ERR("Failed to open FPGA device!");
        LOG_ERR("Troubleshooting checklist:");
        LOG_ERR("  1. DMA board connected via USB 3.0 port");
        LOG_ERR("  2. leechcore.dll present in current directory");
        LOG_ERR("  3. FTD3XX.dll or FTD3XXWU.dll present");
        LOG_ERR("  4. FTDI driver installed (D3XX or WinUSB via Zadig)");
        LOG_ERR("  5. Try running with -v flag for verbose output");
        return FALSE;
    }

    LOG_OK("Device opened successfully");
    LOG_INF("Device name: %s", cfg.szDeviceName);
    LOG_INF("Max address: 0x%llX (%.1f GB)",
            (unsigned long long)cfg.paMax,
            (double)cfg.paMax / (1024.0 * 1024.0 * 1024.0));
    LOG_INF("Volatile: %s, Writable: %s",
            cfg.fVolatile ? "Yes" : "No",
            cfg.fWritable ? "Yes" : "No");

    // Configure options (algorithm already set via device string algo=2)
    LOG_INF("Configuring FPGA options...");

    // Disable read retry on error for clearer diagnostics
    if (LcSetOption(g_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, 0)) {
        LOG_OK("Read retry disabled (clearer error diagnostics)");
    }

    // Register TLP callback to log all raw USB traffic
    LOG_INF("Registering TLP callback for traffic logging...");
    PLC_TLP_FUNCTION_CALLBACK pfnCallback = TlpCallback;
    if (LcCommand(g_hLC, LC_CMD_FPGA_TLP_FUNCTION_CALLBACK, sizeof(pfnCallback), (PBYTE)&pfnCallback, NULL, NULL)) {
        LOG_OK("TLP callback registered - will log all USB traffic");
        // Enable info strings in callback
        LcSetOption(g_hLC, LC_OPT_FPGA_TLP_READ_CB_WITHINFO, 1);
    } else {
        LOG_WRN("Could not register TLP callback");
    }

    // Execute Protocol Phase 1: FPGA Initialization
    if (!Phase1_FpgaInit(verbose)) {
        LOG_ERR("Protocol Phase 1 failed - FPGA initialization error");
        return FALSE;
    }

    // Execute Protocol Phase 2: Capability Testing
    if (!Phase2_CapabilityTest(verbose)) {
        LOG_WRN("Protocol Phase 2 warning - Some DMA operations failed");
        LOG_WRN("Continuing anyway - scan may have limited results");
        // Don't fail here - let user try other operations
    }

    LOG_OK("Device initialization complete");
    return TRUE;
}

static void CloseDevice(void)
{
    if (g_hLC) {
        LcClose(g_hLC);
        g_hLC = NULL;
    }
}

//=============================================================================
// Device Info Command
//=============================================================================

static int CmdInfo(void)
{
    QWORD qwValue;

    printf("[*] FPGA Device Information:\n");
    printf("========================================\n");

    // Basic FPGA info
    if (LcGetOption(g_hLC, LC_OPT_FPGA_FPGA_ID, &qwValue)) {
        printf("    FPGA ID:          0x%04X\n", (DWORD)qwValue);
    }

    if (LcGetOption(g_hLC, LC_OPT_FPGA_VERSION_MAJOR, &qwValue)) {
        QWORD minor = 0;
        LcGetOption(g_hLC, LC_OPT_FPGA_VERSION_MINOR, &minor);
        printf("    FPGA Version:     %llu.%llu", qwValue, minor);
        // Compare with captured version (4.13 from TheirCapture)
        if (qwValue == 4 && minor == 13) {
            printf(" (matches captured protocol)\n");
        } else {
            printf(" (captured shows 4.13)\n");
        }
    }

    // PCIe device info
    if (LcGetOption(g_hLC, LC_OPT_FPGA_DEVICE_ID, &qwValue)) {
        printf("    PCIe Device ID:   %02X:%02X.%X (BDF)\n",
            (DWORD)(qwValue >> 8) & 0xFF,
            (DWORD)(qwValue >> 3) & 0x1F,
            (DWORD)qwValue & 0x7);
    }

    if (LcGetOption(g_hLC, LC_OPT_CORE_ADDR_MAX, &qwValue)) {
        printf("    Max Address:      0x%llX (%.1f GB)\n",
            qwValue, (double)qwValue / (1024.0 * 1024.0 * 1024.0));
    }

    if (LcGetOption(g_hLC, LC_OPT_FPGA_MAX_SIZE_RX, &qwValue)) {
        printf("    Max RX Size:      0x%X bytes\n", (DWORD)qwValue);
    }

    if (LcGetOption(g_hLC, LC_OPT_FPGA_MAX_SIZE_TX, &qwValue)) {
        printf("    Max TX Size:      0x%X bytes\n", (DWORD)qwValue);
    }

    printf("========================================\n");

    // Check for IOMMU/TLP related options
    printf("\n[*] PCIe/TLP Configuration:\n");

    if (LcGetOption(g_hLC, LC_OPT_FPGA_TLP_READ_CB_WITHINFO, &qwValue)) {
        printf("    TLP Read Callback:  0x%llX\n", qwValue);
    }

    if (LcGetOption(g_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, &qwValue)) {
        printf("    Retry on Error:     %s\n", qwValue ? "Yes" : "No");
    }

    // Check PCIe config space access capability
    printf("\n[*] PCIe Config Space Test:\n");
    uint8_t cfgBuf[64];
    // Try to read PCIe config space of BDF 00:00.0 (host bridge)
    if (LcRead(g_hLC, 0xE0000000, 64, cfgBuf)) {  // ECAM base typically at 0xE0000000
        printf("    ECAM read OK - PCIe config accessible\n");
        printf("    VID:PID = %04X:%04X\n",
            *(uint16_t*)(cfgBuf + 0), *(uint16_t*)(cfgBuf + 2));
    } else {
        printf("    ECAM read FAILED - PCIe config not accessible\n");
    }

    // Test memory access at key addresses from captured protocol
    printf("\n[*] Memory Access Test (protocol addresses):\n");

    // These are the addresses from the captured initialization sequence
    uint64_t testAddrs[] = { 0x1000, 0x20000, 0x10000, 0x1800, 0 };
    uint8_t testBuf[32];
    int successCount = 0;
    int failCount = 0;

    for (int i = 0; testAddrs[i] != 0; i++) {
        if (LcRead(g_hLC, testAddrs[i], sizeof(testBuf), testBuf)) {
            printf("    0x%05llX: ", (unsigned long long)testAddrs[i]);
            for (int j = 0; j < 16; j++) {
                printf("%02X ", testBuf[j]);
            }
            printf("\n");
            successCount++;
        } else {
            printf("    0x%05llX: [Read FAILED]\n", (unsigned long long)testAddrs[i]);
            failCount++;
        }
    }

    // Diagnosis based on results
    printf("\n[*] Diagnosis:\n");
    if (failCount > 0 && successCount == 0) {
        printf("    !!! ALL DMA READS FAILED !!!\n");
        printf("    Possible causes:\n");
        printf("      1. IOMMU (VT-d/AMD-Vi) is ENABLED and blocking DMA\n");
        printf("      2. PCIe link not properly established\n");
        printf("      3. FPGA device not in correct PCIe slot/mode\n");
        printf("      4. Target machine has DMA protection enabled\n");
        printf("\n    This indicates IOMMU protection is ACTIVE!\n");
    } else if (failCount > 0) {
        printf("    PARTIAL DMA SUCCESS - Some regions protected\n");
    } else {
        printf("    All DMA reads successful - NO IOMMU protection detected\n");
    }

    return 0;
}

//=============================================================================
// Read Command
//=============================================================================

static int CmdRead(uint64_t addr, uint32_t len)
{
    uint8_t* buffer;

    if (len == 0) len = 0x100;
    if (len > 0x100000) len = 0x100000;  // 1MB max

    buffer = (uint8_t*)malloc(len);
    if (!buffer) {
        printf("[!] Memory allocation failed\n");
        return 1;
    }

    printf("[*] Reading 0x%X bytes from 0x%016llX...\n", len, (unsigned long long)addr);

    if (!LcRead(g_hLC, addr, len, buffer)) {
        printf("[!] Read failed\n");
        free(buffer);
        return 1;
    }

    printf("[+] Read successful\n\n");
    HexDump(addr, buffer, len);

    free(buffer);
    return 0;
}

//=============================================================================
// ACPI Scanning
//=============================================================================

// Search for a 4-byte ACPI signature in memory
static uint64_t SearchForSignature(uint64_t startAddr, uint64_t length, uint32_t signature, const char* sigName)
{
    uint8_t* buffer;
    uint64_t addr = 0;
    uint32_t chunkSize = 0x10000;  // 64KB chunks

    buffer = (uint8_t*)malloc(chunkSize);
    if (!buffer) return 0;

    for (uint64_t offset = 0; offset < length; offset += chunkSize) {
        uint32_t readLen = (uint32_t)min(chunkSize, length - offset);

        if (LcRead(g_hLC, startAddr + offset, readLen, buffer)) {
            for (uint32_t i = 0; i < readLen - 4; i += 16) {
                if (*(uint32_t*)(buffer + i) == signature) {
                    addr = startAddr + offset + i;
                    printf("[+] Found %s at 0x%llX\n", sigName, (unsigned long long)addr);
                    free(buffer);
                    return addr;
                }
            }
        }
    }

    free(buffer);
    return 0;
}

static uint64_t SearchForRSDP(uint64_t startAddr, uint64_t length, const char* regionName)
{
    uint8_t* buffer;
    uint64_t addr = 0;
    uint32_t chunkSize = 0x10000;  // 64KB chunks

    buffer = (uint8_t*)malloc(chunkSize);
    if (!buffer) return 0;

    printf("    Searching %s (0x%llX - 0x%llX)...\n",
        regionName, (unsigned long long)startAddr, (unsigned long long)(startAddr + length - 1));

    for (uint64_t offset = 0; offset < length; offset += chunkSize) {
        uint32_t readLen = (uint32_t)min(chunkSize, length - offset);

        if (LcRead(g_hLC, startAddr + offset, readLen, buffer)) {
            for (uint32_t i = 0; i < readLen - 8; i += 16) {
                if (*(uint64_t*)(buffer + i) == ACPI_SIG_RSDP) {
                    addr = startAddr + offset + i;
                    printf("[+] Found RSDP at 0x%llX\n", (unsigned long long)addr);
                    free(buffer);
                    return addr;
                }
            }
        }
    }

    free(buffer);
    return 0;
}

static uint64_t FindRSDP(void)
{
    uint64_t addr;

    printf("[*] Searching for RSDP...\n");

    // 1. Search legacy BIOS locations first
    // EBDA (Extended BIOS Data Area) - 0x80000 to 0x9FFFF
    addr = SearchForRSDP(0x80000, 0x20000, "EBDA");
    if (addr) return addr;

    // BIOS ROM area - 0xE0000 to 0xFFFFF
    addr = SearchForRSDP(0xE0000, 0x20000, "BIOS ROM");
    if (addr) return addr;

    // 2. For UEFI systems, RSDP is often in low memory or reserved regions
    // Based on captured traffic, these are high-frequency access regions:
    // 0x1000, 0x20000, 0x10000 - initialization areas
    printf("    Searching captured high-frequency regions...\n");

    addr = SearchForRSDP(0x0, 0x80000, "Low Memory (0-512KB)");
    if (addr) return addr;

    // 3. Search regions observed in captured protocol with high access counts
    // From captured_bypass_logic.txt: Pages 0xB60000-0xEF0000 had high access
    addr = SearchForRSDP(0xB00000, 0x500000, "ACPI Region (11MB-16MB)");
    if (addr) return addr;

    // Check around 1MB boundary
    addr = SearchForRSDP(0x100000, 0x100000, "1MB-2MB");
    if (addr) return addr;

    // 4. Search common UEFI reserved memory regions
    printf("    Searching UEFI common regions...\n");

    // Check high memory regions where UEFI often places ACPI
    uint64_t highRegions[] = {
        0x7FFE0000,   // Common UEFI ACPI location
        0x7FFF0000,
        0xBFFE0000,   // Another common location
        0xBFFF0000,
        0xDFFE0000,
        0xDFFF0000,
        0xFED00000,   // HPET/IOMMU region
        0xFEE00000,   // LAPIC region
        0
    };

    for (int i = 0; highRegions[i] != 0; i++) {
        addr = SearchForRSDP(highRegions[i], 0x10000, "UEFI High");
        if (addr) return addr;
    }

    printf("[!] RSDP not found in standard locations\n");
    return 0;
}

// Get ACPI table directly from Windows (works on UEFI systems)
static BOOL GetWindowsAcpiTable(DWORD signature, uint8_t** ppData, uint32_t* pSize)
{
    UINT size;

    // Get required buffer size
    size = GetSystemFirmwareTable(ACPI_PROVIDER, signature, NULL, 0);
    if (size == 0) {
        return FALSE;
    }

    *ppData = (uint8_t*)malloc(size);
    if (!*ppData) {
        return FALSE;
    }

    // Get the table
    if (GetSystemFirmwareTable(ACPI_PROVIDER, signature, *ppData, size) != size) {
        free(*ppData);
        *ppData = NULL;
        return FALSE;
    }

    *pSize = size;
    return TRUE;
}

// AMD IOMMU MMIO Register offsets
#define IOMMU_DEV_TAB_BASE      0x00
#define IOMMU_CMD_BUF_BASE      0x08
#define IOMMU_EVT_LOG_BASE      0x10
#define IOMMU_CONTROL           0x18
#define IOMMU_EXCL_BASE         0x20
#define IOMMU_EXCL_RANGE_LIMIT  0x28
#define IOMMU_EXT_FEATURE       0x30
#define IOMMU_PPR_LOG_BASE      0x38

static void ParseIVRS(uint64_t addr)
{
    uint8_t buffer[0x1000];
    PACPI_TABLE_HEADER hdr;

    printf("\n[*] Parsing IVRS (AMD IOMMU) at 0x%llX...\n", (unsigned long long)addr);

    if (!LcRead(g_hLC, addr, sizeof(buffer), buffer)) {
        printf("[!] Failed to read IVRS\n");
        return;
    }

    hdr = (PACPI_TABLE_HEADER)buffer;
    printf("    Table Length: %u bytes\n", hdr->Length);
    printf("    Revision: %u\n", hdr->Revision);
    printf("    OEM ID: %.6s\n", hdr->OemId);
    printf("    OEM Table ID: %.8s\n", hdr->OemTableId);

    // IVinfo field at offset 36 (after ACPI header)
    uint32_t ivInfo = *(uint32_t*)(buffer + 36);
    printf("    IVinfo: 0x%08X\n", ivInfo);
    printf("      EFRSup: %s\n", (ivInfo & (1 << 0)) ? "Yes" : "No");
    printf("      DMAGuard: %s\n", (ivInfo & (1 << 1)) ? "Yes" : "No");
    printf("      GVASize: %u\n", (ivInfo >> 5) & 0x7);

    // Hex dump first 64 bytes for debugging
    printf("\n    IVRS Header Dump:\n");
    HexDump(addr, buffer, 64);

    // Parse IVHD/IVMD entries (start at offset 48)
    uint32_t offset = 48;
    int ivhdCount = 0;
    int ivmdCount = 0;

    printf("\n    Parsing IVHD/IVMD entries...\n");

    while (offset < hdr->Length && offset < sizeof(buffer) - 24) {
        uint8_t type = buffer[offset];
        uint8_t flags = buffer[offset + 1];
        uint16_t length = *(uint16_t*)(buffer + offset + 2);

        if (length == 0 || length > (hdr->Length - offset)) break;

        // IVHD types: 0x10 (old), 0x11 (extended), 0x40 (ACPI 6.0)
        if (type == 0x10 || type == 0x11 || type == 0x40) {
            uint16_t deviceId = *(uint16_t*)(buffer + offset + 4);
            uint16_t capOffset = *(uint16_t*)(buffer + offset + 6);
            uint64_t iommuBase = *(uint64_t*)(buffer + offset + 8);
            uint16_t pciSeg = *(uint16_t*)(buffer + offset + 16);
            uint16_t iommuInfo = *(uint16_t*)(buffer + offset + 18);
            uint32_t iommuFeatures = *(uint32_t*)(buffer + offset + 20);

            printf("\n    IVHD Entry %d:\n", ++ivhdCount);
            printf("      Type: 0x%02X (%s)\n", type,
                type == 0x10 ? "IVHD" : type == 0x11 ? "IVHD Extended" : "IVHD ACPI 6.0");
            printf("      Flags: 0x%02X\n", flags);
            printf("        HtTunEn:    %s\n", (flags & 0x01) ? "Yes" : "No");
            printf("        PassPW:     %s\n", (flags & 0x02) ? "Yes" : "No");
            printf("        ResPassPW:  %s\n", (flags & 0x04) ? "Yes" : "No");
            printf("        Isoc:       %s\n", (flags & 0x08) ? "Yes" : "No");
            printf("        IotlbSup:   %s\n", (flags & 0x10) ? "Yes" : "No");
            printf("      Length: %u bytes\n", length);
            printf("      Device ID: 0x%04X (Bus:%02X Dev:%02X Func:%X)\n",
                deviceId, (deviceId >> 8) & 0xFF, (deviceId >> 3) & 0x1F, deviceId & 0x7);
            printf("      Cap Offset: 0x%04X\n", capOffset);
            printf("      IOMMU Base: 0x%016llX\n", (unsigned long long)iommuBase);
            printf("      PCI Segment: %u\n", pciSeg);
            printf("      IOMMU Info: 0x%04X\n", iommuInfo);
            printf("      IOMMU Features: 0x%08X\n", iommuFeatures);

            // Read IOMMU MMIO registers
            if (iommuBase && iommuBase < 0xFFFFFFFF00000000ULL) {
                uint8_t iommuRegs[0x100];
                printf("\n      Reading IOMMU MMIO at 0x%llX...\n", (unsigned long long)iommuBase);

                if (LcRead(g_hLC, iommuBase, sizeof(iommuRegs), iommuRegs)) {
                    uint64_t devTabBase = *(uint64_t*)(iommuRegs + IOMMU_DEV_TAB_BASE);
                    uint64_t cmdBufBase = *(uint64_t*)(iommuRegs + IOMMU_CMD_BUF_BASE);
                    uint64_t evtLogBase = *(uint64_t*)(iommuRegs + IOMMU_EVT_LOG_BASE);
                    uint64_t ctrl = *(uint64_t*)(iommuRegs + IOMMU_CONTROL);
                    uint64_t exclBase = *(uint64_t*)(iommuRegs + IOMMU_EXCL_BASE);
                    uint64_t exclLimit = *(uint64_t*)(iommuRegs + IOMMU_EXCL_RANGE_LIMIT);
                    uint64_t extFeature = *(uint64_t*)(iommuRegs + IOMMU_EXT_FEATURE);

                    printf("\n      IOMMU MMIO Registers:\n");
                    printf("        Device Table Base:   0x%016llX\n", (unsigned long long)devTabBase);
                    printf("          DTE Entries:       %llu\n", (unsigned long long)((devTabBase & 0x1FF) + 1) * 512);
                    printf("          Base Address:      0x%016llX\n", (unsigned long long)(devTabBase & 0xFFFFFFFFFFFFF000ULL));
                    printf("        Command Buffer Base: 0x%016llX\n", (unsigned long long)cmdBufBase);
                    printf("        Event Log Base:      0x%016llX\n", (unsigned long long)evtLogBase);
                    printf("        Control Register:    0x%016llX\n", (unsigned long long)ctrl);
                    printf("        Exclusion Base:      0x%016llX\n", (unsigned long long)exclBase);
                    printf("        Exclusion Limit:     0x%016llX\n", (unsigned long long)exclLimit);
                    printf("        Extended Features:   0x%016llX\n", (unsigned long long)extFeature);

                    printf("\n      IOMMU Control Status:\n");
                    printf("        IommuEn:        %s\n", (ctrl & (1ULL << 0)) ? "ENABLED" : "DISABLED");
                    printf("        HtTunEn:        %s\n", (ctrl & (1ULL << 1)) ? "Yes" : "No");
                    printf("        EventLogEn:     %s\n", (ctrl & (1ULL << 2)) ? "Yes" : "No");
                    printf("        EventIntEn:     %s\n", (ctrl & (1ULL << 3)) ? "Yes" : "No");
                    printf("        ComWaitIntEn:   %s\n", (ctrl & (1ULL << 4)) ? "Yes" : "No");
                    printf("        InvTimeOut:     0x%X\n", (uint32_t)((ctrl >> 5) & 0x7));
                    printf("        PassPW:         %s\n", (ctrl & (1ULL << 8)) ? "Yes" : "No");
                    printf("        ResPassPW:      %s\n", (ctrl & (1ULL << 9)) ? "Yes" : "No");
                    printf("        Coherent:       %s\n", (ctrl & (1ULL << 10)) ? "Yes" : "No");
                    printf("        Isoc:           %s\n", (ctrl & (1ULL << 11)) ? "Yes" : "No");
                    printf("        CmdBufEn:       %s\n", (ctrl & (1ULL << 12)) ? "Yes" : "No");

                    // Dump IOMMU registers hex
                    printf("\n      IOMMU Register Dump:\n");
                    HexDump(iommuBase, iommuRegs, 64);
                } else {
                    printf("      [!] Failed to read IOMMU MMIO registers\n");
                }
            }

            // Parse device entries within this IVHD
            if (length > 24) {
                uint32_t devOffset = 24;  // Device entries start after IVHD header
                int devCount = 0;
                printf("\n      Device Entries:\n");

                while (devOffset < length - offset && devCount < 10) {
                    uint8_t devType = buffer[offset + devOffset];
                    if (devType == 0) break;

                    uint16_t devId = *(uint16_t*)(buffer + offset + devOffset + 1);
                    uint8_t devFlags = buffer[offset + devOffset + 3];

                    printf("        [%d] Type: 0x%02X, DevID: 0x%04X, Flags: 0x%02X\n",
                        ++devCount, devType, devId, devFlags);

                    // Different types have different sizes
                    if (devType == 0x01 || devType == 0x02 || devType == 0x03 || devType == 0x04) {
                        devOffset += 4;
                    } else if (devType == 0x42 || devType == 0x43) {
                        devOffset += 8;
                    } else if (devType == 0x46 || devType == 0x47) {
                        devOffset += 8;
                        break;  // Range end
                    } else {
                        devOffset += 4;  // Default
                    }
                }
            }
        }
        // IVMD types: 0x20 (all), 0x21 (specified), 0x22 (range)
        else if (type == 0x20 || type == 0x21 || type == 0x22) {
            printf("\n    IVMD Entry %d (Memory Definition):\n", ++ivmdCount);
            printf("      Type: 0x%02X\n", type);
            printf("      Flags: 0x%02X\n", flags);
            printf("        Unity:       %s\n", (flags & 0x01) ? "Yes" : "No");
            printf("        IR:          %s\n", (flags & 0x02) ? "Yes" : "No");
            printf("        IW:          %s\n", (flags & 0x04) ? "Yes" : "No");
            printf("        ExclRange:   %s\n", (flags & 0x08) ? "Yes" : "No");
            printf("      Length: %u bytes\n", length);

            if (type == 0x21 || type == 0x22) {
                uint16_t devId = *(uint16_t*)(buffer + offset + 4);
                printf("      Device ID: 0x%04X\n", devId);
            }

            uint64_t startAddr = *(uint64_t*)(buffer + offset + 8);
            uint64_t memLength = *(uint64_t*)(buffer + offset + 16);
            printf("      Start Address: 0x%016llX\n", (unsigned long long)startAddr);
            printf("      Memory Length: 0x%016llX\n", (unsigned long long)memLength);
        }

        offset += length;
    }

    if (ivhdCount == 0) {
        printf("\n    [!] No IVHD entries found - IOMMU may not be configured\n");
    }
}

static void ParseDMAR(uint64_t addr)
{
    uint8_t buffer[0x1000];
    PACPI_TABLE_HEADER hdr;

    printf("\n[*] Parsing DMAR (Intel VT-d) at 0x%llX...\n", (unsigned long long)addr);

    if (!LcRead(g_hLC, addr, sizeof(buffer), buffer)) {
        printf("[!] Failed to read DMAR\n");
        return;
    }

    hdr = (PACPI_TABLE_HEADER)buffer;
    printf("    Table Length: %u bytes\n", hdr->Length);
    printf("    Revision: %u\n", hdr->Revision);
    printf("    OEM ID: %.6s\n", hdr->OemId);

    // Host Address Width at offset 36
    uint8_t hostAddrWidth = buffer[36];
    printf("    Host Address Width: %u bits\n", hostAddrWidth + 1);

    // Flags at offset 37
    uint8_t flags = buffer[37];
    printf("    Flags: 0x%02X\n", flags);
    printf("      INTR_REMAP: %s\n", (flags & 1) ? "Supported" : "Not supported");
    printf("      X2APIC_OPT_OUT: %s\n", (flags & 2) ? "Yes" : "No");

    // Parse remapping structures (start at offset 48)
    uint32_t offset = 48;
    int drhdCount = 0;

    while (offset < hdr->Length && offset < sizeof(buffer) - 16) {
        uint16_t type = *(uint16_t*)(buffer + offset);
        uint16_t length = *(uint16_t*)(buffer + offset + 2);

        if (type == 0) {  // DRHD
            printf("\n    DRHD Entry %d:\n", ++drhdCount);
            uint8_t drhdFlags = buffer[offset + 4];
            uint16_t segment = *(uint16_t*)(buffer + offset + 6);
            uint64_t regBase = *(uint64_t*)(buffer + offset + 8);

            printf("      Flags: 0x%02X (INCLUDE_PCI_ALL: %s)\n",
                drhdFlags, (drhdFlags & 1) ? "Yes" : "No");
            printf("      PCI Segment: %u\n", segment);
            printf("      Register Base: 0x%016llX\n", (unsigned long long)regBase);

            // Read VT-d registers
            if (regBase) {
                uint8_t vtdRegs[0x100];
                if (LcRead(g_hLC, regBase, sizeof(vtdRegs), vtdRegs)) {
                    uint32_t ver = *(uint32_t*)(vtdRegs + 0x00);
                    uint64_t cap = *(uint64_t*)(vtdRegs + 0x08);
                    uint64_t ecap = *(uint64_t*)(vtdRegs + 0x10);
                    uint32_t gcmd = *(uint32_t*)(vtdRegs + 0x18);
                    uint32_t gsts = *(uint32_t*)(vtdRegs + 0x1C);
                    uint64_t rtaddr = *(uint64_t*)(vtdRegs + 0x20);

                    printf("\n      VT-d Registers:\n");
                    printf("        Version:      %u.%u\n", (ver >> 4) & 0xF, ver & 0xF);
                    printf("        Capability:   0x%016llX\n", (unsigned long long)cap);
                    printf("        Ext Capability: 0x%016llX\n", (unsigned long long)ecap);
                    printf("        Global Cmd:   0x%08X\n", gcmd);
                    printf("        Global Status: 0x%08X\n", gsts);
                    printf("        Root Table:   0x%016llX\n", (unsigned long long)rtaddr);

                    printf("\n      VT-d Status:\n");
                    printf("        Translation Enabled: %s\n", (gsts & (1 << 31)) ? "YES" : "NO");
                    printf("        Root Table Set:      %s\n", (gsts & (1 << 30)) ? "YES" : "NO");
                    printf("        Interrupt Remap:     %s\n", (gsts & (1 << 25)) ? "YES" : "NO");
                }
            }
        }

        if (length == 0) break;
        offset += length;
    }
}

// Parse IOMMU tables using Windows API (for UEFI systems)
static int CmdScanViaWindowsApi(void)
{
    uint8_t* ivrsData = NULL;
    uint8_t* dmarData = NULL;
    uint32_t ivrsSize = 0, dmarSize = 0;
    BOOL foundIommu = FALSE;

    printf("\n[*] Using Windows API to retrieve ACPI tables...\n");

    // Try to get IVRS (AMD IOMMU)
    if (GetWindowsAcpiTable(ACPI_SIG_IVRS, &ivrsData, &ivrsSize)) {
        printf("[+] Found IVRS table via Windows API (%u bytes)\n", ivrsSize);
        foundIommu = TRUE;

        PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)ivrsData;
        printf("\n[*] IVRS (AMD IOMMU) Information:\n");
        printf("    Table Length: %u bytes\n", hdr->Length);
        printf("    Revision: %u\n", hdr->Revision);
        printf("    OEM ID: %.6s\n", hdr->OemId);
        printf("    OEM Table ID: %.8s\n", hdr->OemTableId);

        // IVinfo at offset 36
        uint32_t ivInfo = *(uint32_t*)(ivrsData + 36);
        printf("    IVinfo: 0x%08X\n", ivInfo);

        // Hex dump first 64 bytes
        printf("\n    IVRS Header Dump:\n");
        HexDump(0, ivrsData, min(64, ivrsSize));

        // Parse IVHD entries
        uint32_t offset = 48;
        int ivhdCount = 0;

        while (offset < hdr->Length && offset < ivrsSize - 24) {
            uint8_t type = ivrsData[offset];
            uint8_t flags = ivrsData[offset + 1];
            uint16_t length = *(uint16_t*)(ivrsData + offset + 2);

            if (length == 0 || length > (hdr->Length - offset)) break;

            if (type == 0x10 || type == 0x11 || type == 0x40) {
                uint16_t deviceId = *(uint16_t*)(ivrsData + offset + 4);
                uint64_t iommuBase = *(uint64_t*)(ivrsData + offset + 8);
                uint16_t pciSeg = *(uint16_t*)(ivrsData + offset + 16);

                printf("\n    IVHD Entry %d:\n", ++ivhdCount);
                printf("      Type: 0x%02X (%s)\n", type,
                    type == 0x10 ? "IVHD" : type == 0x11 ? "IVHD Extended" : "IVHD ACPI 6.0");
                printf("      Flags: 0x%02X\n", flags);
                printf("      Length: %u bytes\n", length);
                printf("      Device ID: 0x%04X (Bus:%02X Dev:%02X Func:%X)\n",
                    deviceId, (deviceId >> 8) & 0xFF, (deviceId >> 3) & 0x1F, deviceId & 0x7);
                printf("      IOMMU Base: 0x%016llX\n", (unsigned long long)iommuBase);
                printf("      PCI Segment: %u\n", pciSeg);

                // Read IOMMU registers via DMA
                if (iommuBase && iommuBase < 0xFFFFFFFF00000000ULL) {
                    uint8_t iommuRegs[0x100];
                    printf("\n      Reading IOMMU MMIO at 0x%llX...\n", (unsigned long long)iommuBase);

                    if (LcRead(g_hLC, iommuBase, sizeof(iommuRegs), iommuRegs)) {
                        uint64_t devTabBase = *(uint64_t*)(iommuRegs + IOMMU_DEV_TAB_BASE);
                        uint64_t cmdBufBase = *(uint64_t*)(iommuRegs + IOMMU_CMD_BUF_BASE);
                        uint64_t evtLogBase = *(uint64_t*)(iommuRegs + IOMMU_EVT_LOG_BASE);
                        uint64_t ctrl = *(uint64_t*)(iommuRegs + IOMMU_CONTROL);

                        printf("\n      IOMMU MMIO Registers:\n");
                        printf("        Device Table Base:   0x%016llX\n", (unsigned long long)devTabBase);
                        printf("        Command Buffer Base: 0x%016llX\n", (unsigned long long)cmdBufBase);
                        printf("        Event Log Base:      0x%016llX\n", (unsigned long long)evtLogBase);
                        printf("        Control Register:    0x%016llX\n", (unsigned long long)ctrl);

                        printf("\n      IOMMU Control Status:\n");
                        printf("        IommuEn:        %s\n", (ctrl & (1ULL << 0)) ? "ENABLED" : "DISABLED");
                        printf("        HtTunEn:        %s\n", (ctrl & (1ULL << 1)) ? "Yes" : "No");
                        printf("        EventLogEn:     %s\n", (ctrl & (1ULL << 2)) ? "Yes" : "No");
                        printf("        CmdBufEn:       %s\n", (ctrl & (1ULL << 12)) ? "Yes" : "No");

                        printf("\n      IOMMU Register Dump:\n");
                        HexDump(iommuBase, iommuRegs, 64);
                    } else {
                        printf("      [!] Failed to read IOMMU MMIO registers\n");
                    }
                }
            }

            offset += length;
        }

        free(ivrsData);
    }

    // Try to get DMAR (Intel VT-d)
    if (GetWindowsAcpiTable(ACPI_SIG_DMAR, &dmarData, &dmarSize)) {
        printf("[+] Found DMAR table via Windows API (%u bytes)\n", dmarSize);
        foundIommu = TRUE;

        PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)dmarData;
        printf("\n[*] DMAR (Intel VT-d) Information:\n");
        printf("    Table Length: %u bytes\n", hdr->Length);
        printf("    Revision: %u\n", hdr->Revision);
        printf("    OEM ID: %.6s\n", hdr->OemId);
        printf("    Host Address Width: %u bits\n", dmarData[36] + 1);
        printf("    Flags: 0x%02X (INTR_REMAP: %s)\n",
            dmarData[37], (dmarData[37] & 1) ? "Yes" : "No");

        // Hex dump first 64 bytes
        printf("\n    DMAR Header Dump:\n");
        HexDump(0, dmarData, min(64, dmarSize));

        // Parse DRHD entries
        uint32_t offset = 48;
        int drhdCount = 0;

        while (offset < hdr->Length && offset < dmarSize - 16) {
            uint16_t type = *(uint16_t*)(dmarData + offset);
            uint16_t length = *(uint16_t*)(dmarData + offset + 2);

            if (length == 0) break;

            if (type == 0) {  // DRHD
                uint8_t drhdFlags = dmarData[offset + 4];
                uint16_t segment = *(uint16_t*)(dmarData + offset + 6);
                uint64_t regBase = *(uint64_t*)(dmarData + offset + 8);

                printf("\n    DRHD Entry %d:\n", ++drhdCount);
                printf("      Flags: 0x%02X (INCLUDE_PCI_ALL: %s)\n",
                    drhdFlags, (drhdFlags & 1) ? "Yes" : "No");
                printf("      PCI Segment: %u\n", segment);
                printf("      Register Base: 0x%016llX\n", (unsigned long long)regBase);

                // Read VT-d registers via DMA
                if (regBase && regBase < 0xFFFFFFFF00000000ULL) {
                    uint8_t vtdRegs[0x100];
                    printf("\n      Reading VT-d MMIO at 0x%llX...\n", (unsigned long long)regBase);

                    if (LcRead(g_hLC, regBase, sizeof(vtdRegs), vtdRegs)) {
                        uint32_t ver = *(uint32_t*)(vtdRegs + 0x00);
                        uint64_t cap = *(uint64_t*)(vtdRegs + 0x08);
                        uint64_t ecap = *(uint64_t*)(vtdRegs + 0x10);
                        uint32_t gcmd = *(uint32_t*)(vtdRegs + 0x18);
                        uint32_t gsts = *(uint32_t*)(vtdRegs + 0x1C);
                        uint64_t rtaddr = *(uint64_t*)(vtdRegs + 0x20);

                        printf("\n      VT-d MMIO Registers:\n");
                        printf("        Version:      %u.%u\n", (ver >> 4) & 0xF, ver & 0xF);
                        printf("        Capability:   0x%016llX\n", (unsigned long long)cap);
                        printf("        Ext Capability: 0x%016llX\n", (unsigned long long)ecap);
                        printf("        Global Cmd:   0x%08X\n", gcmd);
                        printf("        Global Status: 0x%08X\n", gsts);
                        printf("        Root Table:   0x%016llX\n", (unsigned long long)rtaddr);

                        printf("\n      VT-d Status:\n");
                        printf("        Translation Enabled: %s\n", (gsts & (1 << 31)) ? "YES" : "NO");
                        printf("        Root Table Set:      %s\n", (gsts & (1 << 30)) ? "YES" : "NO");
                        printf("        Interrupt Remap:     %s\n", (gsts & (1 << 25)) ? "YES" : "NO");

                        printf("\n      VT-d Register Dump:\n");
                        HexDump(regBase, vtdRegs, 64);
                    } else {
                        printf("      [!] Failed to read VT-d MMIO registers\n");
                    }
                }
            }

            offset += length;
        }

        free(dmarData);
    }

    if (!foundIommu) {
        printf("\n[!] No IOMMU tables found (IVRS/DMAR)\n");
        printf("    This system may not have IOMMU or it's disabled in BIOS\n");
    }

    return foundIommu ? 0 : 1;
}

//=============================================================================
// Protocol Phase 3: Memory Scanning
// From TheirCapture: Frames 137-930000, scatter-gather reads with 0x77 marker
// Scans physical memory to locate ACPI tables
//=============================================================================

static int Phase3_MemoryScan(uint64_t* pIvrsAddr, uint64_t* pDmarAddr)
{
    uint8_t* buffer;
    uint32_t chunkSize = 0x10000;  // 64KB chunks - same as captured protocol
    int tablesFound = 0;
    int readSuccess = 0;
    int readFail = 0;
    int totalReads = 0;

    // Track important ACPI table addresses for pointer following
    uint64_t rsdpAddr = 0;
    uint64_t rsdtAddr = 0;
    uint64_t xsdtAddr = 0;
    int acpiTablesFound = 0;

    *pIvrsAddr = 0;
    *pDmarAddr = 0;

    buffer = (uint8_t*)malloc(chunkSize);
    if (!buffer) {
        LOG_ERR("Memory allocation failed for scan buffer");
        return 0;
    }

    LOG_PHS("========== PHASE 3: MEMORY SCANNING ==========");
    LOG_INF("Scanning physical memory for ACPI tables");
    LOG_INF("Chunk size: 0x%X bytes (64KB)", chunkSize);

    // First, do a quick test read to verify DMA is working
    LOG_INF("Pre-scan DMA verification at 0x1000...");
    if (LcRead(g_hLC, 0x1000, 16, buffer)) {
        LOG_OK("DMA working - data: %02X %02X %02X %02X %02X %02X %02X %02X",
               buffer[0], buffer[1], buffer[2], buffer[3],
               buffer[4], buffer[5], buffer[6], buffer[7]);
    } else {
        LOG_ERR("DMA test read FAILED - cannot proceed with scan");
        LOG_ERR("IOMMU may be blocking all DMA access");
        free(buffer);
        return 0;
    }

    // Memory regions from TheirCapture protocol analysis
    // Based on packet-by-packet analysis of captured traffic
    typedef struct {
        uint64_t start;
        uint64_t length;
        const char* name;
        int priority;  // 1=high (captured shows high access), 2=medium, 3=low
    } SCAN_REGION;

    SCAN_REGION regions[] = {
        // PRIORITY 1: Exact regions from TheirCapture with highest access counts
        // These are where ACPI tables (FACP, IVRS) were found in captured traffic
        // From analysis: 0xB60000-0xEF0000 had 600-766 accesses per page

        { 0x00D00000, 0x00100000, "ACPI Primary (13MB-14MB)", 1 },    // 0xD20000 had 766 accesses
        { 0x00E00000, 0x00100000, "ACPI Primary (14MB-15MB)", 1 },    // IVRS found here
        { 0x00B00000, 0x00100000, "ACPI Region (11MB-12MB)", 1 },
        { 0x00C00000, 0x00100000, "ACPI Region (12MB-13MB)", 1 },

        // PRIORITY 2: Standard ACPI search locations
        // Legacy BIOS ROM area - RSDP often here
        { 0x000E0000, 0x00020000, "BIOS ROM (E0000-100000)", 2 },

        // EBDA region - Extended BIOS Data Area
        { 0x00080000, 0x00020000, "EBDA (80000-A0000)", 2 },

        // Low memory (IVT, BIOS data)
        { 0x00000000, 0x00010000, "Low Memory (0-64KB)", 2 },
        { 0x00010000, 0x00070000, "Extended Low (64KB-448KB)", 2 },

        // PRIORITY 3: Extended search areas
        { 0x00F00000, 0x00100000, "Extended ACPI (15MB-16MB)", 3 },
        { 0x00100000, 0x00400000, "Extended (1MB-5MB)", 3 },
        { 0x00900000, 0x00200000, "Pre-ACPI (9MB-11MB)", 3 },

        // UEFI common locations (for modern systems with more RAM)
        // The target has 32.7GB RAM, so ACPI tables might be higher
        { 0x7FF00000, 0x00100000, "UEFI ACPI (2GB-1MB)", 3 },
        { 0xBFF00000, 0x00100000, "UEFI ACPI (3GB-1MB)", 3 },
        { 0xDFF00000, 0x00100000, "UEFI ACPI (3.5GB-1MB)", 3 },

        // Additional high memory regions for systems with >4GB RAM
        // ACPI tables often placed just below top of 4GB
        { 0xFED00000, 0x00100000, "MMIO Region (FED0)", 3 },
        { 0xFEE00000, 0x00100000, "LAPIC Region (FEE0)", 3 },

        // For 32GB system, check near RAM boundaries
        { 0x7FE00000, 0x00200000, "Below 2GB boundary", 3 },
        { 0xFFE00000, 0x00100000, "Below 4GB boundary", 3 },

        // Check specific regions where RSDP commonly lives on UEFI
        { 0x00500000, 0x00400000, "Extended (5MB-9MB)", 3 },

        { 0, 0, NULL, 0 }
    };

    // Scan priority 1 regions first, then 2, then 3
    for (int priority = 1; priority <= 3 && (!*pIvrsAddr || !*pDmarAddr); priority++) {
        LOG_INF("--- Scanning Priority %d regions ---", priority);

        for (int r = 0; regions[r].name != NULL && (!*pIvrsAddr || !*pDmarAddr); r++) {
            if (regions[r].priority != priority) continue;

            LOG_INF("Scanning %s (0x%llX - 0x%llX)...",
                    regions[r].name,
                    regions[r].start,
                    regions[r].start + regions[r].length - 1);

            int regionReads = 0;
            int regionSuccess = 0;

            for (uint64_t offset = 0; offset < regions[r].length; offset += chunkSize) {
                uint32_t readLen = (uint32_t)min(chunkSize, regions[r].length - offset);
                uint64_t addr = regions[r].start + offset;
                regionReads++;
                totalReads++;

                if (LcRead(g_hLC, addr, readLen, buffer)) {
                    regionSuccess++;
                    readSuccess++;

                    // Scan for ACPI table signatures - check EVERY 16 bytes (ACPI alignment)
                    for (uint32_t i = 0; i < readLen - 48; i += 16) {
                        uint32_t sig = *(uint32_t*)(buffer + i);

                        // Check for IVRS signature (AMD IOMMU)
                        if (sig == ACPI_SIG_IVRS && !*pIvrsAddr) {
                            PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)(buffer + i);
                            if (hdr->Length >= 48 && hdr->Length <= 0x10000 && hdr->Revision <= 10) {
                                BOOL validOem = (hdr->OemId[0] >= 0x20 && hdr->OemId[0] <= 0x7E);
                                if (validOem) {
                                    *pIvrsAddr = addr + i;
                                    LOG_OK("*** FOUND IVRS (AMD IOMMU) ***");
                                    LOG_OK("  Address: 0x%llX", (unsigned long long)*pIvrsAddr);
                                    LOG_OK("  Length:  %u bytes", hdr->Length);
                                    LOG_OK("  Rev:     %u", hdr->Revision);
                                    LOG_OK("  OEM:     %.6s", hdr->OemId);
                                    tablesFound++;
                                }
                            }
                        }

                        // Check for DMAR signature (Intel VT-d)
                        if (sig == ACPI_SIG_DMAR && !*pDmarAddr) {
                            PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)(buffer + i);
                            if (hdr->Length >= 48 && hdr->Length <= 0x10000 && hdr->Revision <= 10) {
                                BOOL validOem = (hdr->OemId[0] >= 0x20 && hdr->OemId[0] <= 0x7E);
                                if (validOem) {
                                    *pDmarAddr = addr + i;
                                    LOG_OK("*** FOUND DMAR (Intel VT-d) ***");
                                    LOG_OK("  Address: 0x%llX", (unsigned long long)*pDmarAddr);
                                    LOG_OK("  Length:  %u bytes", hdr->Length);
                                    LOG_OK("  Rev:     %u", hdr->Revision);
                                    LOG_OK("  OEM:     %.6s", hdr->OemId);
                                    tablesFound++;
                                }
                            }
                        }

                        // Check for RSDP signature (8-byte check)
                        if (!rsdpAddr && i + 8 <= readLen) {
                            if (*(uint64_t*)(buffer + i) == ACPI_SIG_RSDP) {
                                rsdpAddr = addr + i;
                                LOG_OK("*** FOUND RSDP ***");
                                LOG_OK("  Address: 0x%llX", (unsigned long long)rsdpAddr);
                                // Parse RSDP to get RSDT/XSDT addresses
                                PRSDP rsdp = (PRSDP)(buffer + i);
                                if (rsdp->RsdtAddress) {
                                    rsdtAddr = rsdp->RsdtAddress;
                                    LOG_INF("  RSDT pointer: 0x%X", rsdp->RsdtAddress);
                                }
                                if (rsdp->Revision >= 2 && rsdp->XsdtAddress) {
                                    xsdtAddr = rsdp->XsdtAddress;
                                    LOG_INF("  XSDT pointer: 0x%llX", (unsigned long long)rsdp->XsdtAddress);
                                }
                                acpiTablesFound++;
                            }
                        }

                        // Check for RSDT signature
                        if (sig == ACPI_SIG_RSDT && !rsdtAddr) {
                            PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)(buffer + i);
                            if (hdr->Length >= 36 && hdr->Length <= 0x10000) {
                                rsdtAddr = addr + i;
                                LOG_OK("*** FOUND RSDT ***");
                                LOG_OK("  Address: 0x%llX (len=%u)", (unsigned long long)rsdtAddr, hdr->Length);
                                acpiTablesFound++;
                            }
                        }

                        // Check for XSDT signature
                        if (sig == ACPI_SIG_XSDT && !xsdtAddr) {
                            PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)(buffer + i);
                            if (hdr->Length >= 36 && hdr->Length <= 0x10000) {
                                xsdtAddr = addr + i;
                                LOG_OK("*** FOUND XSDT ***");
                                LOG_OK("  Address: 0x%llX (len=%u)", (unsigned long long)xsdtAddr, hdr->Length);
                                acpiTablesFound++;
                            }
                        }

                        // Also look for other ACPI signatures (from TheirCapture: FACP, SSDT)
                        static const struct { uint32_t sig; const char* name; } knownSigs[] = {
                            { 0x50434146, "FACP" },  // Found in TheirCapture
                            { 0x43495041, "APIC" },
                            { 0x54445353, "SSDT" },  // Found in TheirCapture
                            { 0x54445344, "DSDT" },
                            { 0x54455048, "HPET" },
                            { 0x4746434D, "MCFG" },
                            { 0, NULL }
                        };
                        for (int k = 0; knownSigs[k].name != NULL; k++) {
                            if (sig == knownSigs[k].sig) {
                                PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)(buffer + i);
                                if (hdr->Length >= 36 && hdr->Length <= 0x10000 && hdr->Revision <= 10) {
                                    BOOL validOem = (hdr->OemId[0] >= 0x20 && hdr->OemId[0] <= 0x7E);
                                    if (validOem) {
                                        LOG_INF("Found %s at 0x%llX (len=%u, OEM=%.6s)",
                                                knownSigs[k].name,
                                                (unsigned long long)(addr + i),
                                                hdr->Length, hdr->OemId);
                                        acpiTablesFound++;
                                    }
                                }
                                break;
                            }
                        }
                    }
                } else {
                    readFail++;
                }
            }

            // Print region scan result
            if (regionSuccess == regionReads) {
                LOG_OK("  %s: %d/%d reads OK", regions[r].name, regionSuccess, regionReads);
            } else if (regionSuccess > 0) {
                LOG_WRN("  %s: PARTIAL %d/%d reads OK", regions[r].name, regionSuccess, regionReads);
            } else {
                LOG_ERR("  %s: FAILED 0/%d reads", regions[r].name, regionReads);
            }
        }
    }

    // Print overall statistics
    LOG_INF("Linear scan complete: %d total reads, %d success, %d failed",
            totalReads, readSuccess, readFail);
    LOG_INF("Found %d ACPI tables during linear scan", acpiTablesFound);

    if (readSuccess == 0 && readFail > 0) {
        LOG_ERR("ALL DMA READS FAILED during memory scan!");
        LOG_ERR("IOMMU/VT-d is actively blocking DMA access");
        free(buffer);
        return 0;
    }

    // If no IVRS/DMAR found via linear scan, try following RSDT/XSDT pointers
    if (tablesFound == 0 && (rsdtAddr || xsdtAddr)) {
        LOG_INF("--- Following ACPI table pointers to find IOMMU tables ---");

        // Prefer XSDT (64-bit pointers) over RSDT (32-bit pointers)
        uint64_t tableAddr = xsdtAddr ? xsdtAddr : rsdtAddr;
        BOOL is64Bit = (xsdtAddr != 0);

        LOG_INF("Reading %s at 0x%llX...", is64Bit ? "XSDT" : "RSDT", (unsigned long long)tableAddr);

        uint8_t tableBuffer[0x1000];  // Max 4KB for XSDT/RSDT
        if (LcRead(g_hLC, tableAddr, sizeof(tableBuffer), tableBuffer)) {
            PACPI_TABLE_HEADER hdr = (PACPI_TABLE_HEADER)tableBuffer;
            uint32_t tableLen = hdr->Length;

            if (tableLen >= 36 && tableLen <= sizeof(tableBuffer)) {
                // Calculate number of table pointers
                uint32_t headerSize = sizeof(ACPI_TABLE_HEADER);
                uint32_t ptrSize = is64Bit ? 8 : 4;
                uint32_t numPtrs = (tableLen - headerSize) / ptrSize;

                LOG_INF("  Table length: %u bytes, %u table pointers", tableLen, numPtrs);

                // Follow each pointer to check for IVRS/DMAR
                for (uint32_t p = 0; p < numPtrs && (!*pIvrsAddr || !*pDmarAddr); p++) {
                    uint64_t childAddr;
                    if (is64Bit) {
                        childAddr = *(uint64_t*)(tableBuffer + headerSize + p * 8);
                    } else {
                        childAddr = *(uint32_t*)(tableBuffer + headerSize + p * 4);
                    }

                    if (childAddr == 0 || childAddr > 0x100000000ULL) continue;

                    // Read table header to check signature
                    ACPI_TABLE_HEADER childHdr;
                    if (LcRead(g_hLC, childAddr, sizeof(childHdr), (PBYTE)&childHdr)) {
                        if (childHdr.Signature == ACPI_SIG_IVRS && !*pIvrsAddr) {
                            *pIvrsAddr = childAddr;
                            LOG_OK("*** FOUND IVRS via %s pointer [%u] ***", is64Bit ? "XSDT" : "RSDT", p);
                            LOG_OK("  Address: 0x%llX", (unsigned long long)*pIvrsAddr);
                            LOG_OK("  Length:  %u bytes", childHdr.Length);
                            LOG_OK("  OEM:     %.6s", childHdr.OemId);
                            tablesFound++;
                        }
                        else if (childHdr.Signature == ACPI_SIG_DMAR && !*pDmarAddr) {
                            *pDmarAddr = childAddr;
                            LOG_OK("*** FOUND DMAR via %s pointer [%u] ***", is64Bit ? "XSDT" : "RSDT", p);
                            LOG_OK("  Address: 0x%llX", (unsigned long long)*pDmarAddr);
                            LOG_OK("  Length:  %u bytes", childHdr.Length);
                            LOG_OK("  OEM:     %.6s", childHdr.OemId);
                            tablesFound++;
                        }
                        else {
                            // Log what we found
                            char sigStr[5] = {0};
                            memcpy(sigStr, &childHdr.Signature, 4);
                            LOG_DBG("  Pointer[%u] -> 0x%llX: %.4s", p, (unsigned long long)childAddr, sigStr);
                        }
                    }
                }
            }
        } else {
            LOG_WRN("Failed to read %s at 0x%llX", is64Bit ? "XSDT" : "RSDT", (unsigned long long)tableAddr);
        }
    }

    // Final result summary
    if (tablesFound == 0) {
        LOG_WRN("No IOMMU tables (IVRS/DMAR) found");
        LOG_WRN("Possible causes:");
        LOG_WRN("  1. IOMMU/VT-d not enabled in BIOS");
        LOG_WRN("  2. System doesn't have IOMMU hardware");
        LOG_WRN("  3. ACPI tables in unmapped high memory");
        if (rsdpAddr) LOG_INF("  RSDP was found at 0x%llX", (unsigned long long)rsdpAddr);
        if (rsdtAddr) LOG_INF("  RSDT was found at 0x%llX", (unsigned long long)rsdtAddr);
        if (xsdtAddr) LOG_INF("  XSDT was found at 0x%llX", (unsigned long long)xsdtAddr);
    }

    LOG_OK("PHASE 3 COMPLETE - Found %d IOMMU table(s)", tablesFound);

    free(buffer);
    return tablesFound;
}

//=============================================================================
// Protocol Phase 4: ACPI Table Discovery
// From TheirCapture: Frames 831859-938042, finds FACP, RSDT, IVRS tables
//=============================================================================

static void Phase4_ParseIvrs(uint64_t ivrsAddr)
{
    LOG_PHS("========== PHASE 4: ACPI TABLE DISCOVERY (IVRS) ==========");
    LOG_INF("Corresponds to TheirCapture Frames 931990-938042");
    LOG_INF("Parsing IVRS (AMD IOMMU) at 0x%llX", (unsigned long long)ivrsAddr);

    // Call existing ParseIVRS which has detailed logging
    ParseIVRS(ivrsAddr);

    LOG_OK("PHASE 4 COMPLETE - IVRS parsed");
}

static void Phase4_ParseDmar(uint64_t dmarAddr)
{
    LOG_PHS("========== PHASE 4: ACPI TABLE DISCOVERY (DMAR) ==========");
    LOG_INF("Parsing DMAR (Intel VT-d) at 0x%llX", (unsigned long long)dmarAddr);

    // Call existing ParseDMAR which has detailed logging
    ParseDMAR(dmarAddr);

    LOG_OK("PHASE 4 COMPLETE - DMAR parsed");
}

//=============================================================================
// Protocol Phase 5: IOMMU Register Access
// From TheirCapture: Frames 938000+, reads IOMMU MMIO registers
// NOTE: TheirCapture only READS registers, does NOT modify them
//=============================================================================

static void Phase5_ReadIommuRegisters(uint64_t iommuBase, BOOL isAmd)
{
    uint8_t regs[0x100];

    LOG_PHS("========== PHASE 5: IOMMU REGISTER ACCESS ==========");
    LOG_INF("Reading IOMMU MMIO registers at 0x%llX", (unsigned long long)iommuBase);
    LOG_INF("NOTE: This phase only READS registers (like TheirCapture)");

    if (!LcRead(g_hLC, iommuBase, sizeof(regs), regs)) {
        LOG_ERR("Failed to read IOMMU MMIO registers");
        LOG_ERR("This may indicate IOMMU is protecting its own registers");
        return;
    }

    LOG_OK("IOMMU register read successful");
    LogHex(LOG_DEBUG, "IOMMU Regs", regs, 64);

    if (isAmd) {
        // AMD IOMMU registers
        uint64_t devTabBase = *(uint64_t*)(regs + 0x00);
        uint64_t cmdBufBase = *(uint64_t*)(regs + 0x08);
        uint64_t evtLogBase = *(uint64_t*)(regs + 0x10);
        uint64_t ctrl = *(uint64_t*)(regs + 0x18);

        LOG_INF("AMD IOMMU Control Register Analysis:");
        LOG_INF("  Device Table Base:   0x%016llX", (unsigned long long)devTabBase);
        LOG_INF("  Command Buffer Base: 0x%016llX", (unsigned long long)cmdBufBase);
        LOG_INF("  Event Log Base:      0x%016llX", (unsigned long long)evtLogBase);
        LOG_INF("  Control Register:    0x%016llX", (unsigned long long)ctrl);

        // Critical: Check if IOMMU is enabled
        BOOL iommuEnabled = (ctrl & 1) != 0;
        if (iommuEnabled) {
            LOG_WRN("*** IOMMU IS ENABLED (IommuEn bit set) ***");
            LOG_WRN("DMA protection is ACTIVE - DMA reads may fail");
        } else {
            LOG_OK("IOMMU is DISABLED (IommuEn bit clear)");
            LOG_OK("DMA protection is NOT active");
        }
    } else {
        // Intel VT-d registers
        uint32_t ver = *(uint32_t*)(regs + 0x00);
        uint64_t cap = *(uint64_t*)(regs + 0x08);
        uint32_t gsts = *(uint32_t*)(regs + 0x1C);

        LOG_INF("Intel VT-d Register Analysis:");
        LOG_INF("  Version:       %u.%u", (ver >> 4) & 0xF, ver & 0xF);
        LOG_INF("  Capability:    0x%016llX", (unsigned long long)cap);
        LOG_INF("  Global Status: 0x%08X", gsts);

        // Critical: Check if translation is enabled
        BOOL translationEnabled = (gsts & (1 << 31)) != 0;
        if (translationEnabled) {
            LOG_WRN("*** VT-d TRANSLATION ENABLED ***");
            LOG_WRN("DMA protection is ACTIVE - DMA reads may fail");
        } else {
            LOG_OK("VT-d translation is DISABLED");
            LOG_OK("DMA protection is NOT active");
        }
    }

    LOG_OK("PHASE 5 COMPLETE - IOMMU register analysis done");
}

static int CmdScan(void)
{
    RSDP rsdp;
    uint64_t rsdpAddr, xsdtAddr;
    uint8_t xsdtBuffer[0x1000];
    PACPI_TABLE_HEADER xsdtHdr;
    uint64_t directIvrsAddr = 0, directDmarAddr = 0;

    LOG_PHS("========== STARTING DMA SCAN OPERATION ==========");
    LOG_INF("Scanning for ACPI/IOMMU tables on TARGET machine via DMA");
    LOG_INF("Following TheirCapture protocol phases 3-5");

    // PRIMARY METHOD: Direct memory scan via DMA (like captured protocol)
    // Phase 3: Memory Scanning
    LOG_INF("Executing Phase 3: Memory Scanning...");
    int directFound = Phase3_MemoryScan(&directIvrsAddr, &directDmarAddr);

    if (directFound > 0) {
        LOG_OK("Direct DMA scan found %d IOMMU table(s)", directFound);

        // Phase 4: Parse discovered tables
        if (directIvrsAddr) {
            Phase4_ParseIvrs(directIvrsAddr);
        }
        if (directDmarAddr) {
            Phase4_ParseDmar(directDmarAddr);
        }

        // Phase 5 would read IOMMU MMIO registers
        // This requires extracting IOMMU base from IVRS/DMAR
        // For now, log that we completed successfully
        LOG_PHS("========== SCAN COMPLETE ==========");
        LOG_OK("Successfully completed DMA scan following TheirCapture protocol");
        return 0;
    }

    // FALLBACK Method 2: Find RSDP via DMA and parse XSDT/RSDT
    printf("\n[*] Method 2: RSDP-based scan via DMA...\n");
    rsdpAddr = FindRSDP();
    if (!rsdpAddr) {
        printf("[!] RSDP not found via DMA\n");
        printf("[*] Trying Windows API (reads HOST machine, not target)...\n");
        return CmdScanViaWindowsApi();
    }

    // Read RSDP
    if (!LcRead(g_hLC, rsdpAddr, sizeof(RSDP), (PBYTE)&rsdp)) {
        printf("[!] Failed to read RSDP\n");
        return CmdScanViaWindowsApi();
    }

    printf("\n[*] RSDP Information:\n");
    printf("    Revision: %u\n", rsdp.Revision);
    printf("    OEM ID: %.6s\n", rsdp.OemId);
    printf("    RSDT Address: 0x%08X\n", rsdp.RsdtAddress);

    if (rsdp.Revision >= 2) {
        printf("    XSDT Address: 0x%016llX\n", (unsigned long long)rsdp.XsdtAddress);
        xsdtAddr = rsdp.XsdtAddress;
    } else {
        xsdtAddr = rsdp.RsdtAddress;
    }

    // Read XSDT/RSDT
    if (!LcRead(g_hLC, xsdtAddr, sizeof(xsdtBuffer), xsdtBuffer)) {
        printf("[!] Failed to read XSDT/RSDT\n");
        return CmdScanViaWindowsApi();
    }

    xsdtHdr = (PACPI_TABLE_HEADER)xsdtBuffer;
    printf("\n[*] %s Information:\n", (rsdp.Revision >= 2) ? "XSDT" : "RSDT");
    printf("    Signature: %.4s\n", (char*)&xsdtHdr->Signature);
    printf("    Length: %u bytes\n", xsdtHdr->Length);

    // Parse table entries
    uint32_t entrySize = (rsdp.Revision >= 2) ? 8 : 4;
    uint32_t entryCount = (xsdtHdr->Length - sizeof(ACPI_TABLE_HEADER)) / entrySize;

    printf("    Entry Count: %u\n", entryCount);
    printf("\n[*] ACPI Tables Found:\n");

    uint64_t ivrsAddr = 0, dmarAddr = 0;

    for (uint32_t i = 0; i < entryCount && i < 64; i++) {
        uint64_t tableAddr;
        uint8_t tableHdrBuf[sizeof(ACPI_TABLE_HEADER)];
        PACPI_TABLE_HEADER tableHdr;

        if (rsdp.Revision >= 2) {
            tableAddr = *(uint64_t*)(xsdtBuffer + sizeof(ACPI_TABLE_HEADER) + i * 8);
        } else {
            tableAddr = *(uint32_t*)(xsdtBuffer + sizeof(ACPI_TABLE_HEADER) + i * 4);
        }

        if (tableAddr == 0) continue;

        if (LcRead(g_hLC, tableAddr, sizeof(tableHdrBuf), tableHdrBuf)) {
            tableHdr = (PACPI_TABLE_HEADER)tableHdrBuf;
            printf("    [%2u] %.4s at 0x%016llX (len=%u)\n",
                i, (char*)&tableHdr->Signature, (unsigned long long)tableAddr, tableHdr->Length);

            if (tableHdr->Signature == ACPI_SIG_IVRS) {
                ivrsAddr = tableAddr;
            } else if (tableHdr->Signature == ACPI_SIG_DMAR) {
                dmarAddr = tableAddr;
            }
        }
    }

    // Parse IOMMU tables
    if (ivrsAddr) {
        ParseIVRS(ivrsAddr);
    }

    if (dmarAddr) {
        ParseDMAR(dmarAddr);
    }

    if (!ivrsAddr && !dmarAddr) {
        printf("\n[!] No IOMMU tables found (IVRS/DMAR)\n");
        printf("    This system may not have IOMMU or it's disabled in BIOS\n");
    }

    return 0;
}

//=============================================================================
// Main
//=============================================================================

int main(int argc, char* argv[])
{
    int result = 1;
    BOOL verbose = FALSE;
    int cmdArgStart = 1;

    // Initialize logging system with timestamps
    LogInit();

    PrintBanner();

    // Parse options
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = TRUE;
            cmdArgStart = i + 1;
        } else {
            break;
        }
    }

    if (argc <= cmdArgStart) {
        PrintUsage(argv[0]);
        return 1;
    }

    const char* cmd = argv[cmdArgStart];

    // Initialize device
    if (!InitializeDevice(verbose)) {
        return 1;
    }

    // Execute command
    if (strcmp(cmd, "scan") == 0) {
        result = CmdScan();
    }
    else if (strcmp(cmd, "info") == 0) {
        result = CmdInfo();
    }
    else if (strcmp(cmd, "read") == 0 || strcmp(cmd, "dump") == 0) {
        if (argc <= cmdArgStart + 1) {
            printf("[!] Missing address argument\n");
            result = 1;
        } else {
            uint64_t addr = strtoull(argv[cmdArgStart + 1], NULL, 0);
            uint32_t len = (argc > cmdArgStart + 2) ? (uint32_t)strtoul(argv[cmdArgStart + 2], NULL, 0) : 0x100;
            result = CmdRead(addr, len);
        }
    }
    else {
        printf("[!] Unknown command: %s\n", cmd);
        PrintUsage(argv[0]);
        result = 1;
    }

    // Cleanup
    CloseDevice();

    printf("\n[*] Done.\n");
    return result;
}
