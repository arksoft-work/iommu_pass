/**
 * @file ioctl_defs.h
 * @brief IOCTL codes and structures for VtdDetector and VtdSpoofer drivers
 */

#pragma once

#ifdef _KERNEL_MODE
// Kernel mode - ntddk.h should already be included by the driver
// Use kernel types instead of stdint.h
#ifndef _STDINT_H_KERNEL_COMPAT
#define _STDINT_H_KERNEL_COMPAT
typedef UCHAR   uint8_t;
typedef USHORT  uint16_t;
typedef ULONG   uint32_t;
typedef ULONG64 uint64_t;
typedef CHAR    int8_t;
typedef SHORT   int16_t;
typedef LONG    int32_t;
typedef LONG64  int64_t;
#endif
#else
// User mode
#include <stdint.h>
#include <Windows.h>
#include <winioctl.h>
#endif

/*
 * ============================================================================
 * Device Names
 * ============================================================================
 */

// VtdDetector Driver
#define VTDDETECTOR_DEVICE_NAME     L"\\Device\\VtdDetector"
#define VTDDETECTOR_SYMLINK_NAME    L"\\DosDevices\\VtdDetector"
#define VTDDETECTOR_USERMODE_PATH   L"\\\\.\\VtdDetector"

// VtdSpoofer Driver
#define VTDSPOOFER_DEVICE_NAME      L"\\Device\\VtdSpoofer"
#define VTDSPOOFER_SYMLINK_NAME     L"\\DosDevices\\VtdSpoofer"
#define VTDSPOOFER_USERMODE_PATH    L"\\\\.\\VtdSpoofer"

/*
 * ============================================================================
 * IOCTL Code Definitions
 * ============================================================================
 */

// Device types
#define FILE_DEVICE_VTDDETECTOR     0x8001
#define FILE_DEVICE_VTDSPOOFER      0x8002

// VtdDetector IOCTL codes (0x800 - 0x8FF)
#define IOCTL_VTDDETECTOR_GET_VERSION       CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_READ_DMAR         CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_READ_DRHD         CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_READ_PCI_VTD      CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_READ_MSR          CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_READ_MMIO         CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_FULL_SCAN         CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_COLLECT_DATA      CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_ENUM_DMA_DEVICES  CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDDETECTOR_ENUM_ALL_PCI      CTL_CODE(FILE_DEVICE_VTDDETECTOR, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS)

// VtdSpoofer IOCTL codes (0x900 - 0x9FF)
#define IOCTL_VTDSPOOFER_GET_VERSION        CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDSPOOFER_LOAD_DATA          CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x901, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_SPOOF_DMAR         CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x902, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_SPOOF_MMIO         CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x903, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_ENABLE             CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x904, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_DISABLE            CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x905, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_GET_STATUS         CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x906, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDSPOOFER_RESTORE            CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x907, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_DISABLE_TE         CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x908, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_ENABLE_TE          CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x909, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_MAP_PROCESS_MEM    CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x90A, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_UNMAP_PROCESS_MEM  CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x90B, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_GET_IOMMU_STATUS   CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x90C, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_VTDSPOOFER_ATTACH_PROCESS     CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x90D, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_VTDSPOOFER_GET_PROCESS_REGIONS CTL_CODE(FILE_DEVICE_VTDSPOOFER, 0x90E, METHOD_BUFFERED, FILE_READ_ACCESS)

/*
 * ============================================================================
 * IOCTL Input/Output Structures
 * ============================================================================
 */

#ifdef _MSC_VER
#pragma pack(push, 1)
#endif

/**
 * Version information
 */
typedef struct _DRIVER_VERSION_INFO {
    uint32_t    Major;
    uint32_t    Minor;
    uint32_t    Build;
    char        Name[64];
    char        BuildDate[32];
} DRIVER_VERSION_INFO, *PDRIVER_VERSION_INFO;

/**
 * MSR read request/response
 */
typedef struct _MSR_READ_REQUEST {
    uint32_t    MsrIndex;       // MSR to read
    uint64_t    Value;          // Output: MSR value
    uint32_t    Status;         // 0 = success, non-zero = error
} MSR_READ_REQUEST, *PMSR_READ_REQUEST;

/**
 * MMIO read request/response
 */
typedef struct _MMIO_READ_REQUEST {
    uint64_t    PhysicalAddress;    // Physical address to read
    uint32_t    Size;               // Size in bytes (4 or 8)
    uint64_t    Value;              // Output: Read value
    uint32_t    Status;             // 0 = success, non-zero = error
} MMIO_READ_REQUEST, *PMMIO_READ_REQUEST;

/**
 * PCI configuration read request
 */
typedef struct _PCI_READ_REQUEST {
    uint32_t    Bus;
    uint32_t    Device;
    uint32_t    Function;
    uint32_t    Offset;
    uint32_t    Size;           // 1, 2, or 4 bytes
    uint32_t    Value;          // Output: Read value
    uint32_t    Status;
} PCI_READ_REQUEST, *PPCI_READ_REQUEST;

/**
 * DMAR table read response
 */
typedef struct _DMAR_READ_RESPONSE {
    uint32_t    Status;             // 0 = success
    uint32_t    TableLength;        // Total DMAR table length
    uint64_t    TablePhysAddr;      // Physical address of DMAR
    uint8_t     HostAddressWidth;
    uint8_t     Flags;
    uint8_t     ChecksumValid;      // 1 if checksum is valid
    uint8_t     Reserved;
    uint32_t    DrhdCount;          // Number of DRHD entries
    // Followed by raw DMAR table data
    uint8_t     RawData[4096];
} DMAR_READ_RESPONSE, *PDMAR_READ_RESPONSE;

/**
 * DRHD entry information
 */
typedef struct _DRHD_INFO {
    uint8_t     Flags;
    uint16_t    SegmentNumber;
    uint64_t    RegisterBaseAddress;
    uint32_t    DeviceScopeCount;
} DRHD_INFO, *PDRHD_INFO;

/**
 * DRHD read response
 */
typedef struct _DRHD_READ_RESPONSE {
    uint32_t    Status;
    uint32_t    DrhdCount;
    DRHD_INFO   Drhd[8];        // Up to 8 DRHD entries
} DRHD_READ_RESPONSE, *PDRHD_READ_RESPONSE;

/**
 * Full VT-d scan result
 */
typedef struct _VTD_FULL_SCAN_RESULT {
    uint32_t    Status;

    // DMAR table info
    uint8_t     DmarPresent;
    uint8_t     DmarChecksumValid;
    uint8_t     HostAddressWidth;
    uint8_t     DmarFlags;
    uint32_t    DmarTableLength;

    // DRHD info
    uint32_t    DrhdCount;
    uint64_t    DrhdRegBase[8];

    // MMIO registers (from first DRHD)
    uint32_t    VtdVersion;
    uint64_t    VtdCapability;
    uint64_t    VtdExtCapability;
    uint32_t    VtdGlobalStatus;
    uint8_t     TranslationEnabled;

    // MSR info
    uint8_t     VtxSupported;
    uint64_t    VmxBasic;

    // PCI info
    uint8_t     PciVtdCapable;

    // Overall verdict
    uint8_t     VtdEnabled;
    uint8_t     Confidence;         // 0-100

} VTD_FULL_SCAN_RESULT, *PVTD_FULL_SCAN_RESULT;

/**
 * Spoofer status
 */
typedef struct _SPOOFER_STATUS {
    uint8_t     Enabled;            // Spoofing active
    uint8_t     DmarSpoofed;        // DMAR table modified
    uint8_t     MmioSpoofed;        // MMIO registers spoofed
    uint8_t     Reserved;
    uint64_t    OriginalDmarAddr;   // Original DMAR address
    uint64_t    SpoofedDmarAddr;    // Spoofed DMAR address (if different)
    uint32_t    LastError;          // Last error code
} SPOOFER_STATUS, *PSPOOFER_STATUS;

/**
 * Spoof configuration
 */
typedef struct _SPOOF_CONFIG {
    uint8_t     SpoofDmar;          // Modify DMAR table
    uint8_t     SpoofMmio;          // Spoof MMIO registers
    uint8_t     UseCollectedData;   // Use data from VtdCollectedData
    uint8_t     Reserved;
    uint8_t     TargetFlags;        // Target DMAR flags value
    uint8_t     TargetHostWidth;    // Target host address width
    uint64_t    TargetDrhdRegBase;  // Target DRHD register base
    // If UseCollectedData, the VTD_COLLECTED_DATA follows
} SPOOF_CONFIG, *PSPOOF_CONFIG;

/**
 * Full PCI device enumeration - Single PCI device entry
 */
#define MAX_PCI_DEVICES         256

typedef struct _PCI_DEVICE_ENTRY {
    uint8_t     Valid;              // Entry is valid
    uint8_t     Bus;                // PCI bus number
    uint8_t     Device;             // PCI device number (0-31)
    uint8_t     Function;           // PCI function number (0-7)
    uint16_t    VendorId;           // PCI Vendor ID
    uint16_t    DeviceId;           // PCI Device ID
    uint8_t     ClassCode;          // PCI Class Code
    uint8_t     SubClass;           // PCI Sub-class
    uint8_t     ProgIf;             // Programming Interface
    uint8_t     HeaderType;         // Header type (0=endpoint, 1=bridge)
    uint8_t     IsMultiFunction;    // Has multiple functions
    uint8_t     IsExplicitlyListed; // Explicitly listed in DMAR device scope
    uint8_t     IsCoveredByDrhd;    // Covered by a DRHD (explicitly or via catch-all)
    uint8_t     DrhdIndex;          // Which DRHD handles this device
    uint8_t     HasRmrr;            // Has Reserved Memory Region
    uint8_t     Reserved[3];
} PCI_DEVICE_ENTRY, *PPCI_DEVICE_ENTRY;

/**
 * Full PCI device enumeration result
 */
typedef struct _PCI_DEVICE_LIST {
    uint32_t    Status;             // 0 = success
    uint32_t    TotalDevices;       // Total PCI devices found
    uint32_t    ExplicitlyListedDevices;   // Devices explicitly in DMAR
    uint32_t    CatchAllDevices;    // Devices handled by INCLUDE_PCI_ALL DRHD
    uint32_t    RmrrDevices;        // Devices with Reserved Memory Regions
    uint32_t    DrhdCount;          // Number of DRHDs
    uint8_t     HasCatchAllDrhd;    // 1 if there's a DRHD with INCLUDE_PCI_ALL
    uint8_t     Reserved[3];
    PCI_DEVICE_ENTRY Devices[MAX_PCI_DEVICES];
} PCI_DEVICE_LIST, *PPCI_DEVICE_LIST;

/**
 * IOMMU Translation Enable (TE) Control
 * Option 4: Disable/Enable IOMMU translation globally
 */
typedef struct _IOMMU_TE_CONTROL {
    uint8_t     DrhdIndex;          // Which DRHD to control (0xFF = all)
    uint8_t     Reserved[3];
} IOMMU_TE_CONTROL, *PIOMMU_TE_CONTROL;

/**
 * IOMMU Status - returned by GET_IOMMU_STATUS
 */
typedef struct _IOMMU_STATUS {
    uint32_t    Status;             // 0 = success
    uint32_t    DrhdCount;          // Number of DRHDs found
    struct {
        uint64_t    RegBase;        // DRHD register base address
        uint32_t    Version;        // VTD_REG_VER
        uint32_t    GlobalStatus;   // VTD_REG_GSTS
        uint64_t    Capability;     // VTD_REG_CAP
        uint64_t    ExtCapability;  // VTD_REG_ECAP
        uint64_t    RootTableAddr;  // VTD_REG_RTADDR
        uint8_t     TEEnabled;      // Translation Enable status (bit 31 of GSTS)
        uint8_t     Reserved[7];
    } Drhd[8];
} IOMMU_STATUS, *PIOMMU_STATUS;

/**
 * Process Memory Mapping Request
 * Option 2: Map target process memory for DMA device access
 */
#define MAX_MAP_PAGES           256     // Max pages to map at once (1MB with 4KB pages)

typedef struct _PROCESS_MEMORY_MAP_REQUEST {
    uint64_t    TargetProcessId;    // Target process ID (malware to analyze)
    uint64_t    VirtualAddress;     // Virtual address in target process to map
    uint64_t    Size;               // Size in bytes to map (rounded up to page boundary)
    uint8_t     DrhdIndex;          // Which DRHD/IOMMU to use (0xFF = first available)
    uint8_t     DeviceBus;          // PCIe DMA device bus number
    uint8_t     DeviceSlot;         // PCIe DMA device slot number
    uint8_t     DeviceFunction;     // PCIe DMA device function number
    uint32_t    Reserved;
} PROCESS_MEMORY_MAP_REQUEST, *PPROCESS_MEMORY_MAP_REQUEST;

/**
 * Process Memory Mapping Result
 */
typedef struct _PROCESS_MEMORY_MAP_RESULT {
    uint32_t    Status;             // 0 = success
    uint32_t    PagesMapped;        // Number of pages successfully mapped
    uint64_t    IovaBase;           // Base IOVA (IO Virtual Address) for DMA device
    uint64_t    PhysicalAddresses[MAX_MAP_PAGES];  // Physical addresses of mapped pages
} PROCESS_MEMORY_MAP_RESULT, *PPROCESS_MEMORY_MAP_RESULT;

/**
 * Process Attach Request - Attach to a target process by name or PID
 */
#define MAX_PROCESS_NAME_LENGTH     260

typedef struct _PROCESS_ATTACH_REQUEST {
    uint64_t    ProcessId;          // If non-zero, attach by PID
    char        ProcessName[MAX_PROCESS_NAME_LENGTH];  // If PID=0, find by name (e.g., "malware.exe")
    uint8_t     MapAllRegions;      // 1 = automatically map all readable regions
    uint8_t     Reserved[7];
} PROCESS_ATTACH_REQUEST, *PPROCESS_ATTACH_REQUEST;

/**
 * Memory Region Types
 */
#define REGION_TYPE_IMAGE           0x01    // Executable image (.exe, .dll)
#define REGION_TYPE_HEAP            0x02    // Heap memory
#define REGION_TYPE_STACK           0x03    // Stack
#define REGION_TYPE_PRIVATE         0x04    // Private data
#define REGION_TYPE_MAPPED          0x05    // Memory-mapped file

/**
 * Single memory region entry
 */
#define MAX_MEMORY_REGIONS          64

typedef struct _MEMORY_REGION_ENTRY {
    uint64_t    BaseAddress;        // Virtual address in target process
    uint64_t    Size;               // Region size in bytes
    uint64_t    PhysicalAddress;    // First physical page (if mapped)
    uint32_t    Protection;         // PAGE_READONLY, PAGE_READWRITE, etc.
    uint8_t     RegionType;         // REGION_TYPE_*
    uint8_t     IsMapped;           // 1 if physical addresses are available
    uint8_t     Reserved[2];
    char        ModuleName[64];     // For IMAGE regions: module name
} MEMORY_REGION_ENTRY, *PMEMORY_REGION_ENTRY;

/**
 * Process Attach Result - Information about attached process
 */
typedef struct _PROCESS_ATTACH_RESULT {
    uint32_t    Status;             // 0 = success
    uint64_t    ProcessId;          // Actual process ID
    uint64_t    EProcess;           // Kernel EPROCESS address (for debugging)
    char        ProcessName[MAX_PROCESS_NAME_LENGTH];
    uint64_t    ImageBase;          // Main module base address
    uint64_t    ImageSize;          // Main module size
    uint64_t    PebAddress;         // Process Environment Block address
    uint32_t    RegionCount;        // Number of memory regions found
    MEMORY_REGION_ENTRY Regions[MAX_MEMORY_REGIONS];  // Memory regions
} PROCESS_ATTACH_RESULT, *PPROCESS_ATTACH_RESULT;

/**
 * Request to get physical addresses for a specific region
 */
typedef struct _REGION_MAP_REQUEST {
    uint64_t    ProcessId;          // Target process ID
    uint32_t    RegionIndex;        // Which region to map (index into Regions array)
    uint32_t    Reserved;
} REGION_MAP_REQUEST, *PREGION_MAP_REQUEST;

#ifdef _MSC_VER
#pragma pack(pop)
#endif

/*
 * ============================================================================
 * Error Codes
 * ============================================================================
 */

#define VTD_SUCCESS                     0x00000000
#define VTD_ERROR_INVALID_PARAMETER     0x00000001
#define VTD_ERROR_DMAR_NOT_FOUND        0x00000002
#define VTD_ERROR_DMAR_INVALID          0x00000003
#define VTD_ERROR_MMIO_ACCESS_FAILED    0x00000004
#define VTD_ERROR_MSR_ACCESS_FAILED     0x00000005
#define VTD_ERROR_PCI_ACCESS_FAILED     0x00000006
#define VTD_ERROR_MEMORY_ALLOC          0x00000007
#define VTD_ERROR_ALREADY_SPOOFED       0x00000008
#define VTD_ERROR_NOT_SPOOFED           0x00000009
#define VTD_ERROR_SPOOF_FAILED          0x0000000A
#define VTD_ERROR_RESTORE_FAILED        0x0000000B
#define VTD_ERROR_DRIVER_NOT_LOADED     0x0000000C
#define VTD_ERROR_INSUFFICIENT_BUFFER   0x0000000D

/*
 * ============================================================================
 * Helper Macros
 * ============================================================================
 */

#define VTD_IOCTL_SUCCESS(status)   ((status) == VTD_SUCCESS)
#define VTD_IOCTL_FAILED(status)    ((status) != VTD_SUCCESS)
