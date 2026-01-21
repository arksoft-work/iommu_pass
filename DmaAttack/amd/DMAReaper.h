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
constexpr uint64_t DEFAULT_START_ADDR = 0x0;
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
// Logging Callback Types
//-----------------------------------------------------------------------------

// Log levels for UI vs verbose file logging
enum class LogLevel {
    UI,      // Basic messages shown to user
    Verbose  // Detailed messages for log file only
};

// Callback function type for logging
typedef void (*LogCallbackFn)(LogLevel level, const char* message, void* userData);

//-----------------------------------------------------------------------------
// DMAReaper Class
//-----------------------------------------------------------------------------

class DMAReaper {
public:
    // CPU Type (AMD only supported currently)
    enum class CpuType { Auto = 0, Intel = 1, AMD = 2 };

    // Configuration
    struct Config {
        bool verbose = false;
        int intensity = 3;
        uint64_t minAddr = DEFAULT_START_ADDR;
        uint64_t maxAddr = RAM_SIZE;
        CpuType cpuType = CpuType::AMD;
        uint64_t ramSizeGB = 64;  // RAM size in GB for page table mapping
    };

public:
    DMAReaper();
    ~DMAReaper();

    // Initialize LeechCore device
    bool Initialize(const char* device = "fpga", const char* remote = nullptr);
    void Close();

    // Configuration
    void SetConfig(const Config& config) { m_config = config; }

    // Logging callback
    void SetLogCallback(LogCallbackFn callback, void* userData) {
        m_logCallback = callback;
        m_logUserData = userData;
    }

    // Core operations
    uint64_t FindIommuMmioBase();
    uint64_t GetDeviceTableBase(uint64_t mmioBase);
    bool PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId);
    bool ScanDeviceTable(uint64_t deviceTableBase);

    // Diagnostic result structure
    struct DiagnosticResult {
        bool success = false;           // Scan completed successfully
        bool targetIsPassthrough = false; // Target device has full memory access (passthrough or full page table access)
        bool hasFullRamAccess = false;   // Page tables allow full RAM access
    };

    // Diagnostic mode - read-only, no modifications
    bool DiagnosticScan(uint64_t mmioBase, uint16_t targetDeviceId, DiagnosticResult* result = nullptr);

    // Auto-detection result structure
    struct AutoDetectResult {
        bool found = false;             // DMA device was found
        uint16_t deviceId = 0;          // Device ID (bus << 8 | dev << 3 | func)
        uint8_t bus = 0;
        uint8_t device = 0;
        uint8_t function = 0;
    };

    // Auto-detect DMA device by self-sabotage test
    // This will temporarily block each device and test if DMA read still works
    // The device that blocks our own DMA is our DMA board
    bool AutoDetectDmaDevice(uint64_t mmioBase, AutoDetectResult* result);
    
private:
    // Memory access
    bool ReadBytes(uint64_t addr, size_t size, uint8_t* buffer);
    bool WriteBytes(uint64_t addr, size_t size, const uint8_t* buffer);
    uint64_t ReadU64(uint64_t addr);
    uint32_t ReadU32(uint64_t addr);
    bool WriteU64(uint64_t addr, uint64_t value);
    bool WriteU32(uint64_t addr, uint32_t value);

    // Internal helpers
    void Log(LogLevel level, const char* fmt, ...);
    void LogUI(const char* fmt, ...);
    void LogVerbose(const char* fmt, ...);
    uint64_t SearchForAllTables(int maxAttempts = 3);
    uint64_t FindDmarFromRsdp(uint64_t rsdpAddr);
    uint64_t FindAcpiVendorTable(uint64_t efiSystemTableAddr);
    bool ExtractExitBootServices(const uint8_t* efiTableData, size_t size, uint64_t efiTableAddr);
    uint64_t BuildIdentityPageTables(uint64_t baseAddr);
    uint64_t FindUnusedPhysicalMemory();
    bool ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte);
    bool WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte);
    bool AnalyzePageTableRanges(uint64_t pageTableRoot, int pagingMode);
    bool CheckFullRamAccess(uint64_t pageTableRoot, int pagingMode);  // Returns true if page tables allow full RAM access

private:
    HANDLE m_hLC = nullptr;
    Config m_config;
    std::set<uint64_t> m_seenCandidates;
    LogCallbackFn m_logCallback = nullptr;
    void* m_logUserData = nullptr;
};
