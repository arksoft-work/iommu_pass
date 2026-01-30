/**
 * @file DMAReaper.h
 * @brief DMAReaper - Intel VT-d Bypass via Identity Page Tables
 *
 * This module provides:
 * 1. IOMMU discovery via DMAR ACPI table scanning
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

// EFI System Table signature "IBI SYST" (little endian)
constexpr uint8_t EFI_SIG[] = { 'I', 'B', 'I', ' ', 'S', 'Y', 'S', 'T' };
constexpr size_t EFI_SIG_SIZE = sizeof(EFI_SIG);

// RSDP signature "RSD PTR " (with trailing space)
constexpr uint8_t RSDP_SIG[] = { 'R', 'S', 'D', ' ', 'P', 'T', 'R', ' ' };
constexpr size_t RSDP_SIG_SIZE = sizeof(RSDP_SIG);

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

//=============================================================================
// Intel VT-d Structures
//=============================================================================

// DMAR Table Header (DMA Remapping Reporting Structure)
struct DMAR_HEADER {
    ACPI_TABLE_HEADER Header;
    uint8_t  HostAddressWidth;
    uint8_t  Flags;
    uint8_t  Reserved[10];
};

// DMAR Remapping Structure Types
enum class DmarStructType : uint16_t {
    DRHD = 0x0000,  // DMA Remapping Hardware Unit Definition
    RMRR = 0x0001,  // Reserved Memory Region Reporting
    ATSR = 0x0002,  // Root Port ATS Capability Reporting
    RHSA = 0x0003,  // Remapping Hardware Static Affinity
    ANDD = 0x0004,  // ACPI Name-space Device Declaration
};

// DRHD Structure (DMA Remapping Hardware Unit Definition)
struct DMAR_DRHD {
    uint16_t Type;           // 0x0000 for DRHD
    uint16_t Length;
    uint8_t  Flags;          // Bit 0: INCLUDE_PCI_ALL
    uint8_t  Reserved;
    uint16_t Segment;        // PCI Segment Number
    uint64_t RegisterBase;   // MMIO Base Address
};

#pragma pack(pop)

//=============================================================================
// Intel VT-d MMIO Register Offsets
//=============================================================================

namespace INTEL_VTD_MMIO {
    constexpr uint32_t VER_REG           = 0x00;   // Version Register
    constexpr uint32_t CAP_REG           = 0x08;   // Capability Register
    constexpr uint32_t ECAP_REG          = 0x10;   // Extended Capability Register
    constexpr uint32_t GCMD_REG          = 0x18;   // Global Command Register
    constexpr uint32_t GSTS_REG          = 0x1C;   // Global Status Register
    constexpr uint32_t RTADDR_REG        = 0x20;   // Root Table Address Register
    constexpr uint32_t CCMD_REG          = 0x28;   // Context Command Register
    constexpr uint32_t FSTS_REG          = 0x34;   // Fault Status Register
    constexpr uint32_t FECTL_REG         = 0x38;   // Fault Event Control Register
    constexpr uint32_t FEDATA_REG        = 0x3C;   // Fault Event Data Register
    constexpr uint32_t FEADDR_REG        = 0x40;   // Fault Event Address Register
    constexpr uint32_t FEUADDR_REG       = 0x44;   // Fault Event Upper Address Register
    constexpr uint32_t IQH_REG           = 0x80;   // Invalidation Queue Head Register
    constexpr uint32_t IQT_REG           = 0x88;   // Invalidation Queue Tail Register
    constexpr uint32_t IQA_REG           = 0x90;   // Invalidation Queue Address Register
}

// Intel VT-d Global Command Register bits (GCMD_REG, write-only)
namespace INTEL_VTD_GCMD {
    constexpr uint32_t TE   = (1 << 31);  // Translation Enable
    constexpr uint32_t SRTP = (1 << 30);  // Set Root Table Pointer
    constexpr uint32_t SFL  = (1 << 29);  // Set Fault Log
    constexpr uint32_t EAFL = (1 << 28);  // Enable Advanced Fault Logging
    constexpr uint32_t WBF  = (1 << 27);  // Write Buffer Flush
    constexpr uint32_t QIE  = (1 << 26);  // Queued Invalidation Enable
    constexpr uint32_t IRE  = (1 << 25);  // Interrupt Remapping Enable
}

// Intel VT-d Global Status Register bits (GSTS_REG, read-only)
namespace INTEL_VTD_GSTS {
    constexpr uint32_t TES   = (1 << 31);  // Translation Enable Status
    constexpr uint32_t RTPS  = (1 << 30);  // Root Table Pointer Status
    constexpr uint32_t FLS   = (1 << 29);  // Fault Log Status
    constexpr uint32_t AFLS  = (1 << 28);  // Advanced Fault Logging Status
    constexpr uint32_t WBFS  = (1 << 27);  // Write Buffer Flush Status
    constexpr uint32_t QIES  = (1 << 26);  // Queued Invalidation Enable Status
    constexpr uint32_t IRES  = (1 << 25);  // Interrupt Remapping Enable Status
}

// Intel VT-d Capability Register helpers (CAP_REG)
namespace INTEL_VTD_CAP {
    // SAGAW: Supported Adjusted Guest Address Widths (bits [12:8])
    inline uint32_t SAGAW(uint64_t cap) { return (cap >> 8) & 0x1F; }
    // NFR: Number of Fault-recording Registers (bits [47:40])
    inline uint32_t NFR(uint64_t cap) { return ((cap >> 40) & 0xFF) + 1; }
    // RWBF: Required Write-Buffer Flushing (bit 4)
    inline bool RWBF(uint64_t cap) { return (cap >> 4) & 0x1; }
}

// Intel VT-d Extended Capability Register helpers (ECAP_REG)
namespace INTEL_VTD_ECAP {
    // IRO: IOTLB Register Offset (bits [17:8]) - offset in 16-byte units
    inline uint32_t IRO(uint64_t ecap) { return (ecap >> 8) & 0x3FF; }
    // QI: Queued Invalidation support (bit 1)
    inline bool QI(uint64_t ecap) { return (ecap >> 1) & 0x1; }
    // DT: Device-TLB support (bit 2)
    inline bool DT(uint64_t ecap) { return (ecap >> 2) & 0x1; }
    // C: Page-walk Coherency (bit 0)
    inline bool C(uint64_t ecap) { return ecap & 0x1; }
}

//=============================================================================
// Intel VT-d Table Entry Structures
//=============================================================================

// Address mask for pointer fields: bits [63:12] (4KB aligned)
// Note: Previously used 0x000FFFFFFFFFF000 which truncated to 52-bit
constexpr uint64_t VTD_ADDR_MASK = 0xFFFFFFFFFFFFF000ULL;

// Intel VT-d Root Table Entry (128 bits / 16 bytes)
// Spec: Root-Entry lo bits: P(0), Reserved(11:1), LCTP(63:12)
struct INTEL_ROOT_TABLE_ENTRY {
    uint64_t lo;  // Lower 64 bits - P + Context Table Pointer (LCTP)
    uint64_t hi;  // Upper 64 bits - Reserved

    bool IsPresent() const { return (lo & 0x1) != 0; }
    uint64_t GetContextTablePtr() const { return lo & VTD_ADDR_MASK; }
};

// Intel VT-d Context Table Entry (128 bits / 16 bytes)
// Spec: lo bits: P(0), FPD(1), TT(3:2), Reserved(11:4), SLPTPTR(63:12)
// Spec: hi bits: AW(2:0), Reserved(7:3), DID(23:8), Reserved(63:24)
struct INTEL_CONTEXT_TABLE_ENTRY {
    uint64_t lo;  // Lower 64 bits
    uint64_t hi;  // Upper 64 bits

    bool IsPresent() const { return (lo & 0x1) != 0; }
    int GetTranslationType() const { return (lo >> 2) & 0x3; }
    uint64_t GetPageTablePtr() const { return lo & VTD_ADDR_MASK; }
    int GetAddressWidth() const { return (hi >> 0) & 0x7; }
    uint16_t GetDomainId() const { return (hi >> 8) & 0xFFFF; }
};

// Intel VT-d Second-Stage Page Table Entry (64 bits)
// Spec: For SS-PTE/PDE/PDPE, bit0=R(Read), bit1=W(Write), bit7=PS(PageSize for PDE/PDPE)
// Note: There is NO separate "Present" bit - validity requires (R||W) != 0
struct INTEL_PAGE_TABLE_ENTRY {
    uint64_t value;

    // Validity: entry is valid only if at least R or W is set
    bool IsValid() const { return (value & 0x3) != 0; }
    bool IsReadable() const { return (value & 0x1) != 0; }
    bool IsWritable() const { return (value & 0x2) != 0; }
    bool IsSuperPage() const { return (value & 0x80) != 0; }  // PS bit, only for PDE/PDPE
    uint64_t GetAddress() const { return value & VTD_ADDR_MASK; }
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
// DMAReaper Class (Intel VT-d)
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
        CpuType cpuType = CpuType::Intel;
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

    // File logging - writes all LogVerbose output to file with immediate flush
    // so crash location can be determined from the last line written.
    bool OpenLogFile(const char* path);
    void CloseLogFile();

    //-------------------------------------------------------------------------
    // Core Operations
    //-------------------------------------------------------------------------

    // Find IOMMU MMIO base address by scanning for DMAR ACPI table
    uint64_t FindIommuMmioBase();

    // Get Root Table base address from IOMMU MMIO registers
    uint64_t GetRootTableBase(uint64_t mmioBase);

    // Scan RAM for Root Table (fallback when MMIO registers are inaccessible)
    // Searches for 4KB-aligned 256-entry structure with valid entries pointing to Context Tables
    uint64_t ScanForRootTable();

    // Check if FPGA reports its own bus:dev:fn via USB (no DMA needed)
    // Returns true if available, fills outDeviceId with (bus<<8)|(dev<<3)|func
    bool TryGetFpgaDeviceId(uint16_t* outDeviceId);

    // Auto-detect DMA device by self-sabotage test
    // Temporarily clears each bus's Root Table Entry to find which one is our DMA board
    bool AutoDetectDmaDevice(uint64_t mmioBase, AutoDetectResult* result);

    // Apply identity-mapped page tables to device
    // This gives the device full read+write access to all RAM
    bool PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);

    // Diagnostic scan - read-only, no modifications
    bool DiagnosticScan(uint64_t mmioBase, uint16_t targetDeviceId);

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
    uint64_t ScanForDmarTable(int maxAttempts = 3);
    uint64_t FindDmarFromRsdp(uint64_t rsdpAddr);
    uint64_t FindAcpiVendorTable(uint64_t efiSystemTableAddr);

    //-------------------------------------------------------------------------
    // Root / Context Table Entry Operations
    //-------------------------------------------------------------------------
    bool ReadRootTableEntry(uint64_t rootTableBase, uint8_t bus, INTEL_ROOT_TABLE_ENTRY& rte);
    bool WriteRootTableEntry(uint64_t rootTableBase, uint8_t bus, const INTEL_ROOT_TABLE_ENTRY& rte);
    bool ReadContextTableEntry(uint64_t contextTableBase, uint8_t devfn, INTEL_CONTEXT_TABLE_ENTRY& cte);
    bool WriteContextTableEntry(uint64_t contextTableBase, uint8_t devfn, const INTEL_CONTEXT_TABLE_ENTRY& cte);

    //-------------------------------------------------------------------------
    // Page Table Construction
    //-------------------------------------------------------------------------
    uint64_t FindUnusedPhysicalMemory();
    uint64_t BuildIdentityPageTables(uint64_t baseAddr);

    //-------------------------------------------------------------------------
    // Intel VT-d Scanning
    //-------------------------------------------------------------------------
    bool ScanRootTable(uint64_t rootTableBase);
    bool AnalyzePageTableRanges(uint64_t pageTableRoot, int level);

    // Verification helpers
    bool VerifyPageTables(uint64_t pageTableRoot, int numGbToMap);
    bool IsAlreadyConfigured(uint64_t rootTableBase, uint16_t deviceId, uint64_t mmioBase);

    //-------------------------------------------------------------------------
    // IOMMU Capability & Invalidation
    //-------------------------------------------------------------------------

    // Read and cache IOMMU capabilities (CAP, ECAP, GSTS)
    // Must be called before any invalidation method
    bool ReadIommuCapabilities(uint64_t mmioBase);

    // Full invalidation: context-cache + IOTLB, auto-selects QI or register path
    bool InvalidateVtdCaches(uint64_t mmioBase);

    // Register-based invalidation (used when QI is not enabled)
    bool InvalidateContextCacheViaReg(uint64_t mmioBase);
    bool InvalidateIotlbViaReg(uint64_t mmioBase);

    // Queued Invalidation (used when QI is enabled)
    bool InvalidateViaQueuedInvalidation(uint64_t mmioBase);

    // Write-buffer flush (needed when CAP.RWBF is set)
    bool WriteBufferFlush(uint64_t mmioBase);

private:
    HANDLE m_hLC = nullptr;
    Config m_config;
    uint64_t m_dmarTableAddr = 0;  // DMAR ACPI table address
    std::set<uint64_t> m_seenCandidates;
    LogCallbackFn m_logCallback = nullptr;
    void* m_logUserData = nullptr;
    FILE* m_logFile = nullptr;           // File log for crash debugging

    // Cached IOMMU state (populated by ReadIommuCapabilities)
    bool m_capsRead = false;
    uint64_t m_capReg = 0;          // CAP register value
    uint64_t m_ecapReg = 0;         // ECAP register value
    uint32_t m_gstsReg = 0;         // GSTS register value
    bool m_translationEnabled = false;
    bool m_qiEnabled = false;        // Queued Invalidation active
    bool m_rwbfRequired = false;     // Write-Buffer Flush required
    uint32_t m_iotlbRegOffset = 0;   // IOTLB register byte offset from MMIO base
};
