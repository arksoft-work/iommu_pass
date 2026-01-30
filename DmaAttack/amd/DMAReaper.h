/**
 * @file DMAReaper.h
 * @brief DMAReaper - AMD IOMMU Bypass via Identity Page Tables
 *
 * This module provides:
 * 1. IOMMU discovery via IVRS ACPI table scanning
 * 2. Auto-detection of DMA device PCI bus number
 * 3. Identity-mapped page table construction for full memory access
 *
 * For authorized security research and red team engagements only.
 */

#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <set>

#include "leechcore.h"

//=============================================================================
// Constants
//=============================================================================

constexpr uint32_t PAGE_SIZE = 0x1000;
constexpr uint64_t RAM_SIZE = 0xFFFFFFFF;
constexpr uint64_t DEFAULT_START_ADDR = 0x0;
constexpr uint32_t BATCH_SIZE = 100;

// ACPI 2.0 Table GUID (for EFI Configuration Table lookup)
constexpr uint8_t ACPI20_GUID[] = {
    0x71, 0xE8, 0x68, 0x88,
    0xF1, 0xE4,
    0xD3, 0x11,
    0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81
};

//=============================================================================
// ACPI Structures
//=============================================================================

#pragma pack(push, 1)

struct ACPI_TABLE_HEADER {
    char     Signature[4];
    uint32_t Length;
    uint8_t  Revision;
    uint8_t  Checksum;
    char     OEMID[6];
    char     OEMTableID[8];
    uint32_t OEMRevision;
    char     CreatorID[4];
    uint32_t CreatorRevision;
};

struct IVRS_HEADER {
    ACPI_TABLE_HEADER Header;
    uint32_t IVinfo;
    uint64_t Reserved;
};

struct ACPI_RSDP {
    char     Signature[8];      // "RSD PTR "
    uint8_t  Checksum;
    char     OEMID[6];
    uint8_t  Revision;
    uint32_t RsdtAddress;
    uint32_t Length;
    uint64_t XsdtAddress;
    uint8_t  ExtendedChecksum;
    uint8_t  Reserved[3];
};

struct EFI_CONFIGURATION_TABLE {
    uint8_t  VendorGuid[16];
    uint64_t VendorTable;
};

#pragma pack(pop)

//=============================================================================
// AMD IOMMU MMIO Register Offsets
//=============================================================================

namespace AMD_IOMMU_MMIO {
    constexpr uint32_t DEV_TABLE_BASE_LOW  = 0x00;
    constexpr uint32_t DEV_TABLE_BASE_HIGH = 0x04;
    constexpr uint32_t CMD_BUF_BASE_LOW    = 0x08;
    constexpr uint32_t CMD_BUF_BASE_HIGH   = 0x0C;
    constexpr uint32_t EVENT_LOG_BASE_LOW  = 0x10;
    constexpr uint32_t EVENT_LOG_BASE_HIGH = 0x14;
    constexpr uint32_t CONTROL             = 0x18;
    constexpr uint32_t CMD_BUF_HEAD        = 0x2000;  // Command buffer head pointer
    constexpr uint32_t CMD_BUF_TAIL        = 0x2008;  // Command buffer tail pointer
}

// AMD IOMMU Command Types
namespace AMD_IOMMU_CMD {
    constexpr uint8_t COMPLETION_WAIT        = 0x01;
    constexpr uint8_t INVALIDATE_DEVTAB_ENTRY = 0x02;
    constexpr uint8_t INVALIDATE_IOMMU_PAGES = 0x03;
    constexpr uint8_t INVALIDATE_IOTLB_PAGES = 0x04;
    constexpr uint8_t INVALIDATE_INT_TABLE   = 0x05;
}

//=============================================================================
// AMD IOMMU Device Table Entry (DTE) - 32 bytes
//=============================================================================

struct AMD_DEVICE_TABLE_ENTRY {
    uint64_t qword0;  // V, TV, Mode, Page Table Root, IR, IW
    uint64_t qword1;  // Domain ID, etc.
    uint64_t qword2;  // Interrupt Remapping
    uint64_t qword3;  // Reserved
};

//=============================================================================
// Logging
//=============================================================================

enum class LogLevel {
    UI,      // Messages shown to user
    Verbose  // Detailed messages for log file
};

typedef void (*LogCallbackFn)(LogLevel level, const char* message, void* userData);

//=============================================================================
// DMAReaper Class
//=============================================================================

class DMAReaper {
public:
    //-------------------------------------------------------------------------
    // Configuration
    //-------------------------------------------------------------------------
    enum class CpuType { Auto = 0, Intel = 1, AMD = 2 };

    struct Config {
        bool verbose = false;
        int intensity = 3;
        uint64_t minAddr = DEFAULT_START_ADDR;
        uint64_t maxAddr = RAM_SIZE;
        CpuType cpuType = CpuType::AMD;
        uint64_t ramSizeGB = 64;
    };

    //-------------------------------------------------------------------------
    // Auto-detection result
    //-------------------------------------------------------------------------
    struct AutoDetectResult {
        bool found = false;
        uint16_t deviceId = 0;
        uint8_t bus = 0;
        uint8_t device = 0;
        uint8_t function = 0;
    };

public:
    DMAReaper();
    ~DMAReaper();

    //-------------------------------------------------------------------------
    // Initialization
    //-------------------------------------------------------------------------
    bool Initialize(const char* device = "fpga", const char* remote = nullptr);
    void Close();

    //-------------------------------------------------------------------------
    // Configuration
    //-------------------------------------------------------------------------
    void SetConfig(const Config& config) { m_config = config; }

    void SetLogCallback(LogCallbackFn callback, void* userData) {
        m_logCallback = callback;
        m_logUserData = userData;
    }

    //-------------------------------------------------------------------------
    // Core Operations
    //-------------------------------------------------------------------------

    // Find IOMMU MMIO base address by scanning for IVRS ACPI table
    uint64_t FindIommuMmioBase();

    // Get Device Table base address from IOMMU MMIO registers
    uint64_t GetDeviceTableBase(uint64_t mmioBase);

    // Check if FPGA reports its own bus:dev:fn via USB (no DMA needed)
    // Returns true if available, fills outDeviceId with (bus<<8)|(dev<<3)|func
    bool TryGetFpgaDeviceId(uint16_t* outDeviceId);

    // Auto-detect DMA device by self-sabotage test
    // Temporarily invalidates each device's DTE to find which one is our DMA board
    bool AutoDetectDmaDevice(uint64_t mmioBase, AutoDetectResult* result);

    // Apply identity-mapped page tables to device
    // This gives the device full read+write access to all RAM
    bool PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);

    //-------------------------------------------------------------------------
    // Block DMA Access (for license enforcement)
    //-------------------------------------------------------------------------
    // Disables R/W permissions in page tables to block DMA access
    // Returns true on success
    bool BlockDmaAccess(uint64_t mmioBase, uint16_t deviceId);

    //-------------------------------------------------------------------------
    // Memory Access (public for diagnostics)
    //-------------------------------------------------------------------------
    bool ReadBytes(uint64_t addr, size_t size, uint8_t* buffer);

private:
    //-------------------------------------------------------------------------
    // Memory Access (private)
    //-------------------------------------------------------------------------
    bool WriteBytes(uint64_t addr, size_t size, const uint8_t* buffer);
    uint64_t ReadU64(uint64_t addr);
    uint32_t ReadU32(uint64_t addr);
    bool WriteU64(uint64_t addr, uint64_t value);
    bool WriteU32(uint64_t addr, uint32_t value);

    //-------------------------------------------------------------------------
    // Logging
    //-------------------------------------------------------------------------
    void Log(LogLevel level, const char* fmt, ...);
    void LogUI(const char* fmt, ...);
    void LogVerbose(const char* fmt, ...);

    //-------------------------------------------------------------------------
    // ACPI Table Search
    //-------------------------------------------------------------------------
    uint64_t ScanForIvrsTable(int maxAttempts = 3);
    uint64_t FindIvrsFromRsdp(uint64_t rsdpAddr);
    uint64_t FindAcpiVendorTable(uint64_t efiSystemTableAddr);

    //-------------------------------------------------------------------------
    // Device Table Entry Operations
    //-------------------------------------------------------------------------
    bool ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte);
    bool WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte);
    uint64_t GetDeviceTableSize(uint64_t mmioBase);
    bool InvalidateDeviceTableEntry(uint64_t mmioBase, uint16_t deviceId, bool poll = true);
    bool InvalidateIotlbPages(uint64_t mmioBase, uint16_t domainId, bool poll = true);

    //-------------------------------------------------------------------------
    // Page Table Construction
    //-------------------------------------------------------------------------
    uint64_t FindPageTableLocation(uint64_t deviceTableBase, uint64_t mmioBase);
    uint64_t BuildIdentityPageTables(uint64_t baseAddr);
    uint64_t BuildBlockedPageTables(uint64_t baseAddr);  // R=0, W=0 (blocks DMA)

    //-------------------------------------------------------------------------
    // Verification
    //-------------------------------------------------------------------------
    bool IsAlreadyConfigured(uint64_t deviceTableBase, uint16_t deviceId, uint64_t mmioBase);
    bool VerifyPageTables(uint64_t pageTableRoot, int numGbToMap);
    bool VerifyDte(uint64_t deviceTableBase, uint16_t deviceId, uint64_t expectedRoot);

private:
    HANDLE m_hLC = nullptr;
    Config m_config;
    std::set<uint64_t> m_seenCandidates;
    LogCallbackFn m_logCallback = nullptr;
    void* m_logUserData = nullptr;
};
