/**
 * @file DMAReaper.h
 * @brief DMAReaper - DMAR/IVRS Table Locator and Neutralizer
 *
 * C++ port of DMAReaper.py by Pierre-Nicolas Allard-Coutu
 * For use with PCILeech firmware via compatible FPGA device
 * PCILeech Framework and LeechCore library created by: Ulf Frisk
 *
 * For authorized security research and red team engagements only.
 */

#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <set>

// LeechCore header
#include "leechcore.h"

//-----------------------------------------------------------------------------
// Constants
//-----------------------------------------------------------------------------

constexpr uint32_t PAGE_SIZE = 0x1000;
constexpr uint64_t RAM_SIZE = 0xFFFFFFFF;
constexpr uint64_t DEFAULT_START_ADDR = 0x10000000;
constexpr uint32_t BATCH_SIZE = 100;

// EFI System Table signature "IBI SYST" (little endian)
constexpr uint8_t EFI_SIG[] = { 'I', 'B', 'I', ' ', 'S', 'Y', 'S', 'T' };
constexpr size_t EFI_SIG_SIZE = sizeof(EFI_SIG);

// RSDP signature "RSD PTR " (with trailing space)
constexpr uint8_t RSDP_SIG[] = { 'R', 'S', 'D', ' ', 'P', 'T', 'R', ' ' };
constexpr size_t RSDP_SIG_SIZE = sizeof(RSDP_SIG);

// ACPI 2.0 Table GUID in mixed-endian format (normalized)
constexpr uint8_t ACPI20_GUID[] = {
    0x71, 0xE8, 0x68, 0x88,
    0xF1, 0xE4,
    0xD3, 0x11,
    0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81
};

//-----------------------------------------------------------------------------
// ACPI Structures
//-----------------------------------------------------------------------------

#pragma pack(push, 1)

// Standard ACPI Table Header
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

// IVRS (I/O Virtualization Reporting Structure) Header
struct IVRS_HEADER {
    ACPI_TABLE_HEADER Header;
    uint32_t IVinfo;      // I/O Virtualization Info
    uint64_t Reserved;    // Reserved, must be 0
};

// IVRS Block Types
enum class IVRSBlockType : uint8_t {
    IVHD_Type10 = 0x10,   // I/O Virtualization Hardware Definition (Legacy)
    IVHD_Type11 = 0x11,   // I/O Virtualization Hardware Definition
    IVHD_Type40 = 0x40,   // I/O Virtualization Hardware Definition (Extended)
    IVMD_All = 0x20,      // I/O Virtualization Memory Definition (All)
    IVMD_Specified = 0x21, // I/O Virtualization Memory Definition (Specified)
    IVMD_Range = 0x22     // I/O Virtualization Memory Definition (Range)
};

// IVHD (I/O Virtualization Hardware Definition) Block Header
struct IVHD_BLOCK_HEADER {
    uint8_t  Type;         // Block type
    uint8_t  Flags;        // Flags
    uint16_t Length;       // Length of this block
    uint16_t DeviceID;     // Device ID of IOMMU
    uint16_t CapOffset;    // Capability offset
    uint64_t BaseAddress;  // IOMMU MMIO base address
    uint16_t PCISegment;   // PCI Segment Group
    uint16_t IommuInfo;    // IOMMU Info
    uint32_t IommuAttr;    // IOMMU attributes (Type 11h/40h only)
    uint64_t EFRRegImage;  // EFR Register Image (Type 11h only)
    uint64_t Reserved2;    // Reserved (Type 11h only)
};

// IVMD (I/O Virtualization Memory Definition) Block Header
struct IVMD_BLOCK_HEADER {
    uint8_t  Type;         // Block type
    uint8_t  Flags;        // Flags
    uint16_t Length;       // Length
    uint16_t DeviceID;     // Device ID
    uint16_t AuxData;      // Auxiliary data
    uint64_t Reserved;     // Reserved
    uint64_t StartAddress; // Start address of memory block
    uint64_t MemLength;    // Memory block length
};

// Device Entry Types
enum class DeviceEntryType : uint8_t {
    Reserved = 0,
    All = 1,
    Select = 2,
    StartRange = 3,
    EndRange = 4,
    Alias_Select = 66,
    Alias_StartRange = 67,
    ExtSelect = 70,
    ExtStartRange = 71,
    Special = 72
};

// RSDP (Root System Description Pointer) - ACPI 2.0+
struct ACPI_RSDP {
    char     Signature[8];      // "RSD PTR "
    uint8_t  Checksum;
    char     OEMID[6];
    uint8_t  Revision;
    uint32_t RsdtAddress;       // 32-bit RSDT address
    // ACPI 2.0+ fields
    uint32_t Length;
    uint64_t XsdtAddress;       // 64-bit XSDT address
    uint8_t  ExtendedChecksum;
    uint8_t  Reserved[3];
};

//-----------------------------------------------------------------------------
// Intel VT-d MMIO Register Structures (Intel VT-d Specification)
//-----------------------------------------------------------------------------

// Intel VT-d MMIO Register Offsets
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

// Intel VT-d Global Command Register bits
namespace INTEL_VTD_GCMD {
    constexpr uint32_t TE   = (1 << 31);  // Translation Enable
    constexpr uint32_t SRTP = (1 << 30);  // Set Root Table Pointer
    constexpr uint32_t SFL  = (1 << 29);  // Set Fault Log
    constexpr uint32_t EAFL = (1 << 28);  // Enable Advanced Fault Logging
    constexpr uint32_t WBF  = (1 << 27);  // Write Buffer Flush
    constexpr uint32_t QIE  = (1 << 26);  // Queued Invalidation Enable
    constexpr uint32_t IRE  = (1 << 25);  // Interrupt Remapping Enable
}

// Intel VT-d Root Table Entry (128 bits / 16 bytes)
struct INTEL_ROOT_TABLE_ENTRY {
    uint64_t lo;  // Lower 64 bits - Context Table Pointer
    uint64_t hi;  // Upper 64 bits - Reserved

    bool IsPresent() const { return (lo & 0x1) != 0; }
    uint64_t GetContextTablePtr() const { return lo & 0x000FFFFFFFFFF000ULL; }
};

// Intel VT-d Context Table Entry (128 bits / 16 bytes)
struct INTEL_CONTEXT_TABLE_ENTRY {
    uint64_t lo;  // Lower 64 bits
    uint64_t hi;  // Upper 64 bits

    // Lo bits:
    //   [0]     Present
    //   [1]     Fault Processing Disable
    //   [3:2]   Translation Type (0=untranslated, 1=translate all, 2=pass-through)
    //   [11:4]  Reserved
    //   [51:12] Second Level Page Table Pointer
    //   [63:52] Reserved / Address Width

    bool IsPresent() const { return (lo & 0x1) != 0; }
    int GetTranslationType() const { return (lo >> 2) & 0x3; }
    uint64_t GetPageTablePtr() const { return lo & 0x000FFFFFFFFFF000ULL; }
    int GetAddressWidth() const { return (hi >> 0) & 0x7; }  // AGAW from hi
    uint16_t GetDomainId() const { return (hi >> 8) & 0xFFFF; }
};

// Intel VT-d Page Table Entry (64 bits)
// Intel format:
//   [0]     Read (R)
//   [1]     Write (W)
//   [6:2]   Reserved
//   [7]     Super Page (for large pages)
//   [11:8]  Reserved
//   [51:12] Address
//   [63:52] Reserved
struct INTEL_PAGE_TABLE_ENTRY {
    uint64_t value;

    bool IsPresent() const { return (value & 0x1) != 0; }  // R bit
    bool IsReadable() const { return (value & 0x1) != 0; }  // Bit 0: R
    bool IsWritable() const { return (value & 0x2) != 0; }  // Bit 1: W
    bool IsSuperPage() const { return (value & 0x80) != 0; } // Bit 7
    uint64_t GetAddress() const { return value & 0x000FFFFFFFFFF000ULL; }
};

// DMAR Table Header (DMA Remapping Reporting Structure)
struct DMAR_HEADER {
    ACPI_TABLE_HEADER Header;
    uint8_t  HostAddressWidth;  // Host Address Width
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
    // Followed by Device Scope structures
};

//-----------------------------------------------------------------------------
// AMD IOMMU MMIO Register Structures (AMD IOMMU Specification)
//-----------------------------------------------------------------------------

// AMD IOMMU MMIO Register Offsets
namespace AMD_IOMMU_MMIO {
    constexpr uint32_t DEV_TABLE_BASE_LOW  = 0x00;  // Device Table Base Address Low
    constexpr uint32_t DEV_TABLE_BASE_HIGH = 0x04;  // Device Table Base Address High
    constexpr uint32_t CMD_BUF_BASE_LOW    = 0x08;  // Command Buffer Base Address Low
    constexpr uint32_t CMD_BUF_BASE_HIGH   = 0x0C;  // Command Buffer Base Address High
    constexpr uint32_t EVENT_LOG_BASE_LOW  = 0x10;  // Event Log Base Address Low
    constexpr uint32_t EVENT_LOG_BASE_HIGH = 0x14;  // Event Log Base Address High
    constexpr uint32_t CONTROL             = 0x18;  // Control Register
    constexpr uint32_t EXCL_BASE_LOW       = 0x20;  // Exclusion Range Base Low
    constexpr uint32_t EXCL_BASE_HIGH      = 0x24;  // Exclusion Range Base High
    constexpr uint32_t EXCL_RANGE_LIMIT    = 0x28;  // Exclusion Range Limit
    constexpr uint32_t EXT_FEATURE         = 0x30;  // Extended Feature Register
}

// Device Table Entry (DTE) - 256 bits (32 bytes)
struct AMD_DEVICE_TABLE_ENTRY {
    uint64_t qword0;  // Valid, Translation Valid, Paging Mode, etc.
    uint64_t qword1;  // Page Table Root Pointer
    uint64_t qword2;  // Interrupt Remapping
    uint64_t qword3;  // Reserved / Extended fields
};

// AMD IOMMU Page Table Entry (PTE) - 64 bits
// According to AMD IOMMU Specification:
//   [0]     PR (Present)
//   [4:1]   Reserved (must be 0)
//   [5]     A (Accessed)
//   [6]     D (Dirty)
//   [8:7]   Reserved / Page Size for large pages
//   [51:9]  Next Level Page Table Address (bits 51:12 of physical address)
//           OR Physical Page Address for leaf entries
//   [58:52] Reserved
//   [59]    U (User/Supervisor)
//   [60]    FC (Force Coherent)
//   [61]    IR (IO Read Permission)
//   [62]    IW (IO Write Permission)
//   [63]    Reserved
struct AMD_PAGE_TABLE_ENTRY {
    uint64_t value;

    // Bit field accessors - AMD IOMMU specific
    bool IsPresent() const { return (value & 0x1) != 0; }                    // Bit 0: PR
    bool IsReadable() const { return (value & (1ULL << 61)) != 0; }          // Bit 61: IR
    bool IsWritable() const { return (value & (1ULL << 62)) != 0; }          // Bit 62: IW
    bool IsForceCoherent() const { return (value & (1ULL << 60)) != 0; }     // Bit 60: FC
    uint64_t GetNextLevelAddress() const { return value & 0x000FFFFFFFFFF000ULL; }  // Bits 51:12
    uint64_t GetPageFrameNumber() const { return (value >> 12) & 0xFFFFFFFFFF; }    // Bits 51:12 >> 12
    uint64_t GetPhysicalAddress() const { return value & 0x000FFFFFFFFFF000ULL; }   // Bits 51:12

    // Bit field setters - AMD IOMMU specific
    void SetPresent(bool p) {
        if (p) value |= 0x1;
        else value &= ~0x1ULL;
    }
    void SetReadable(bool r) {  // Bit 61: IR (IO Read)
        if (r) value |= (1ULL << 61);
        else value &= ~(1ULL << 61);
    }
    void SetWritable(bool w) {  // Bit 62: IW (IO Write)
        if (w) value |= (1ULL << 62);
        else value &= ~(1ULL << 62);
    }
    void SetForceCoherent(bool fc) {  // Bit 60: FC
        if (fc) value |= (1ULL << 60);
        else value &= ~(1ULL << 60);
    }
    void SetPhysicalAddress(uint64_t addr) {
        // Clear bits 51:12 (the address field), preserve other bits
        // Mask 0xFFF0000000000FFF preserves bits 63:52 and bits 11:0
        value = (value & 0xFFF0000000000FFFULL) | (addr & 0x000FFFFFFFFFF000ULL);
    }
};

// EFI Configuration Table Entry
struct EFI_CONFIGURATION_TABLE {
    uint8_t  VendorGuid[16];
    uint64_t VendorTable;       // May be 32-bit on some systems
};

// EFI System Table (partial)
struct EFI_SYSTEM_TABLE {
    uint64_t Signature;         // "IBI SYST"
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
    uint64_t FirmwareVendor;
    uint32_t FirmwareRevision;
    uint32_t _Padding;
    uint64_t ConsoleInHandle;
    uint64_t ConIn;
    uint64_t ConsoleOutHandle;
    uint64_t ConOut;
    uint64_t StandardErrorHandle;
    uint64_t StdErr;
    uint64_t RuntimeServices;
    uint64_t BootServices;
    uint64_t NumberOfTableEntries;
    uint64_t ConfigurationTable;
};

#pragma pack(pop)

//-----------------------------------------------------------------------------
// DMAReaper Class
//-----------------------------------------------------------------------------

class DMAReaper {
public:
    // CPU Type
    enum class CpuType {
        Auto = 0,
        Intel = 1,
        AMD = 2
    };

    // Configuration
    struct Config {
        bool verbose = false;
        int intensity = 3;
        uint64_t minAddr = DEFAULT_START_ADDR;
        uint64_t maxAddr = RAM_SIZE;
        CpuType cpuType = CpuType::Auto;
        uint64_t ramSizeGB = 64;  // RAM size in GB (from device.info)
    };

    // Result of table search
    struct TableResult {
        bool found = false;
        uint64_t address = 0;
        std::string signature;
        uint32_t length = 0;
    };

public:
    DMAReaper();
    ~DMAReaper();

    // Initialize LeechCore device
    // device: local device string (e.g., "fpga", "pmem", "rawudp://ip")
    // remote: remote LeechCore agent (e.g., "rpc://192.168.1.100" or "rpc://192.168.1.100:28473")
    bool Initialize(const char* device = "fpga", const char* remote = nullptr);
    void Close();

    // Set configuration
    void SetConfig(const Config& config) { m_config = config; }
    const Config& GetConfig() const { return m_config; }
    CpuType GetDetectedCpuType() const { return m_detectedCpuType; }

    // Common IOMMU Functions (auto-dispatch to AMD/Intel based on detected CPU)
    uint64_t FindIommuMmioBase();

    // Main operations
    uint64_t SearchForEfiTable(int maxAttempts = 3);
    uint64_t SearchForRsdpDirect(int maxAttempts = 3);
    uint64_t FindTableDirectly(const char* signature);
    uint64_t FindAcpiVendorTable(uint64_t efiSystemTableAddr);
    uint64_t FindDmarFromRsdp(uint64_t rsdpAddr);
    bool ParseIvrsTable(uint64_t ivrsAddr);
    bool KillDmarAcpi(uint64_t dmarPtr);

    // Efficient unified search - searches for all signatures in one memory scan
    uint64_t SearchForAllTables(int maxAttempts = 3);

    // Attack - Option 2: Modify Page Tables
    bool AttackPageTable(uint64_t mmioBase, uint16_t deviceId);

    // Attack - Option 3: Redirect to Custom Page Tables
    bool AttackRedirectPageTable(uint64_t mmioBase, uint16_t deviceId, uint64_t customTableAddr);
    uint64_t BuildIdentityPageTables(uint64_t baseAddr);
    uint64_t FindUnusedPhysicalMemory();

    // Attack - Option 4: Steal DTE from unprotected device
    bool StealDTE(uint64_t mmioBase, uint16_t sourceDeviceId, uint16_t targetDeviceId);

    // Attack - Option 5: Preemptive protection (run BEFORE game starts)
    bool PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);

    // IOMMU MMIO register access
    bool ReadIommuMmio(uint64_t mmioBase);
    uint64_t GetDeviceTableBase(uint64_t mmioBase);
    bool ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte);
    bool WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte);
    bool RestorePassthroughMode(uint64_t mmioBase, uint16_t deviceId);
    bool ModifyPageTables(uint64_t pageTableRoot, int pagingMode);
    bool CreateIdentityMapping(uint64_t pteAddr, uint64_t virtualAddr);
    bool WalkPageTableLevel(uint64_t tableAddr, int maxLevel, int currentLevel, uint64_t virtualBase, int* entriesProcessed, int* entriesModified);
    bool InvalidateIommuCache(uint64_t mmioBase);

    // Device enumeration
    bool ListAllDevices(uint64_t mmioBase);
    bool ScanDeviceTable(uint64_t deviceTableBase);
    bool AnalyzePageTableRanges(uint64_t pageTableRoot, int pagingMode);
    bool ScanPciConfigSpace();
    uint64_t FindMcfgBase();
    static const char* GetPciClassDescription(uint8_t classCode, uint8_t subclass);

    // Intel VT-d specific functions
    uint64_t FindIntelVtdMmioBase();
    uint64_t BuildIntelIdentityPageTables(uint64_t baseAddr);
    bool IntelPreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);
    bool IntelScanRootTable(uint64_t rootTableBase);
    bool ReadRootTableEntry(uint64_t rootTableBase, uint8_t bus, INTEL_ROOT_TABLE_ENTRY& rte);
    bool WriteRootTableEntry(uint64_t rootTableBase, uint8_t bus, const INTEL_ROOT_TABLE_ENTRY& rte);
    bool ReadContextTableEntry(uint64_t contextTableBase, uint8_t devfn, INTEL_CONTEXT_TABLE_ENTRY& cte);
    bool WriteContextTableEntry(uint64_t contextTableBase, uint8_t devfn, const INTEL_CONTEXT_TABLE_ENTRY& cte);
    bool AnalyzeIntelPageTableRanges(uint64_t pageTableRoot, int level);

    // AMD IOMMU specific functions
    uint64_t FindAmdIommuMmioBase();
    uint64_t BuildAmdIdentityPageTables(uint64_t baseAddr);
    bool AmdPreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);
    bool AmdScanDeviceTable(uint64_t deviceTableBase);
    bool AnalyzeAmdPageTableRanges(uint64_t pageTableRoot, int pagingMode);

    // Full scan and neutralize
    bool Run();

    // Utility functions
    void Hexdump(const uint8_t* data, size_t size, uint64_t baseAddr = 0);

private:
    // Memory read helpers
    bool ReadBytes(uint64_t addr, size_t size, uint8_t* buffer);
    uint64_t ReadU64(uint64_t addr);
    uint32_t ReadU32(uint64_t addr);

    // Memory write helpers
    bool WriteBytes(uint64_t addr, size_t size, const uint8_t* buffer);
    bool WriteU64(uint64_t addr, uint64_t value);
    bool WriteU32(uint64_t addr, uint32_t value);

    // Debug output
    void Debug(const char* fmt, ...);
    void Print(const char* fmt, ...);

    // EFI parsing
    bool ExtractExitBootServices(const uint8_t* efiTableData, size_t size, uint64_t efiTableAddr);

private:
    HANDLE m_hLC = nullptr;
    Config m_config;
    CpuType m_detectedCpuType = CpuType::Auto;
    uint64_t m_iommuTableAddr = 0;  // IVRS or DMAR address
    std::set<uint64_t> m_seenCandidates;
};

//-----------------------------------------------------------------------------
// Banner
//-----------------------------------------------------------------------------

constexpr const char* BANNER = R"(
  ___   ____   _  __  ____   ___   _____  _____
 / _ \ |  _ \ | |/ / / ___| / _ \ |  ___||_   _|
/ /_\ \| |_) || ' /  \___ \| | | || |_     | |
|  _  ||  _ < | . \   ___) | |_| ||  _|    | |
|_| |_||_| \_\|_|\_\ |____/ \___/ |_|      |_|
)";
