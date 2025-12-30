/**
 * @file acpi_defs.h
 * @brief ACPI and DMAR table structure definitions for VT-d detection/spoofing
 *
 * References:
 * - ACPI Specification 6.5, Section 8.5 (DMAR)
 * - Intel VT-d Specification, Chapter 8
 */

#pragma once

#ifdef _KERNEL_MODE
// Kernel mode - use kernel types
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
#include <stdint.h>
#endif

#ifdef _MSC_VER
#pragma pack(push, 1)
#endif

/*
 * ============================================================================
 * ACPI Common Structures
 * ============================================================================
 */

/**
 * ACPI Table Signature Constants
 */
#define ACPI_SIG_DMAR       "DMAR"  // DMA Remapping Table
#define ACPI_SIG_RSDP       "RSD PTR "
#define ACPI_SIG_RSDT       "RSDT"
#define ACPI_SIG_XSDT       "XSDT"

/**
 * Standard ACPI Table Header (36 bytes)
 * Present at the beginning of all ACPI tables
 */
typedef struct _ACPI_TABLE_HEADER {
    char        Signature[4];       // 0x00: Table signature (e.g., "DMAR")
    uint32_t    Length;             // 0x04: Total table length including header
    uint8_t     Revision;           // 0x08: Table revision
    uint8_t     Checksum;           // 0x09: Checksum (sum of all bytes = 0)
    char        OemId[6];           // 0x0A: OEM identifier
    char        OemTableId[8];      // 0x10: OEM table identifier
    uint32_t    OemRevision;        // 0x18: OEM revision number
    char        CreatorId[4];       // 0x1C: Creator ID
    uint32_t    CreatorRevision;    // 0x20: Creator revision
} ACPI_TABLE_HEADER, *PACPI_TABLE_HEADER;

// Verify structure size
#ifdef __cplusplus
static_assert(sizeof(ACPI_TABLE_HEADER) == 36, "ACPI_TABLE_HEADER size mismatch");
#endif

/*
 * ============================================================================
 * DMAR (DMA Remapping) Table Structures
 * ============================================================================
 */

/**
 * DMAR Table Flags
 */
#define DMAR_FLAG_INTR_REMAP        0x01    // Interrupt remapping supported
#define DMAR_FLAG_X2APIC_OPT_OUT    0x02    // x2APIC opt-out

/**
 * DMAR Remapping Structure Types
 */
#define DMAR_TYPE_DRHD              0x0000  // DMA Remapping Hardware Unit Definition
#define DMAR_TYPE_RMRR              0x0001  // Reserved Memory Region Reporting
#define DMAR_TYPE_ATSR              0x0002  // Root Port ATS Capability Reporting
#define DMAR_TYPE_RHSA              0x0003  // Remapping Hardware Static Affinity
#define DMAR_TYPE_ANDD              0x0004  // ACPI Name-space Device Declaration
#define DMAR_TYPE_SATC              0x0005  // SOC Integrated Address Translation Cache

/**
 * DMAR Table Header
 * Follows the standard ACPI header
 */
typedef struct _DMAR_TABLE {
    ACPI_TABLE_HEADER   Header;             // 0x00: Standard ACPI header
    uint8_t             HostAddressWidth;   // 0x24: Host address width (e.g., 38, 48)
    uint8_t             Flags;              // 0x25: DMAR flags
    uint8_t             Reserved[10];       // 0x26: Reserved
    // Remapping structures follow at offset 0x30
} DMAR_TABLE, *PDMAR_TABLE;

// Verify structure size
#ifdef __cplusplus
static_assert(sizeof(DMAR_TABLE) == 48, "DMAR_TABLE size mismatch");
#endif

/**
 * Common Remapping Structure Header
 * All DMAR sub-structures start with this header
 */
typedef struct _DMAR_REMAP_HEADER {
    uint16_t    Type;       // Structure type (DMAR_TYPE_*)
    uint16_t    Length;     // Total length of this structure
} DMAR_REMAP_HEADER, *PDMAR_REMAP_HEADER;

/**
 * DRHD (DMA Remapping Hardware Unit Definition) Flags
 */
#define DRHD_FLAG_INCLUDE_PCI_ALL   0x01    // This unit handles all PCI devices

/**
 * DRHD Structure
 * Describes a DMA remapping hardware unit (IOMMU)
 */
typedef struct _DMAR_DRHD {
    DMAR_REMAP_HEADER   Header;             // 0x00: Type = 0x0000, Length
    uint8_t             Flags;              // 0x04: DRHD flags
    uint8_t             Reserved;           // 0x05: Reserved
    uint16_t            SegmentNumber;      // 0x06: PCI segment number
    uint64_t            RegisterBaseAddress;// 0x08: Base address of IOMMU registers
    // Device scope entries follow at offset 0x10
} DMAR_DRHD, *PDMAR_DRHD;

// Verify structure size
#ifdef __cplusplus
static_assert(sizeof(DMAR_DRHD) == 16, "DMAR_DRHD size mismatch");
#endif

/**
 * Device Scope Entry Types
 */
#define DEVICE_SCOPE_PCI_ENDPOINT       0x01
#define DEVICE_SCOPE_PCI_SUB_HIERARCHY  0x02
#define DEVICE_SCOPE_IOAPIC             0x03
#define DEVICE_SCOPE_MSI_HPET           0x04
#define DEVICE_SCOPE_ACPI_NAMESPACE     0x05

/**
 * Device Scope Entry
 * Identifies which devices are covered by a DRHD
 */
typedef struct _DEVICE_SCOPE_ENTRY {
    uint8_t     Type;               // Device scope type
    uint8_t     Length;             // Entry length
    uint16_t    Reserved;           // Reserved
    uint8_t     EnumerationId;      // Enumeration ID
    uint8_t     StartBusNumber;     // Start bus number
    // Path entries follow (bus:device.function)
} DEVICE_SCOPE_ENTRY, *PDEVICE_SCOPE_ENTRY;

/**
 * PCI Path Entry (follows Device Scope Entry)
 * Each path entry is 2 bytes: Device (5 bits) + Function (3 bits)
 */
typedef struct _PCI_PATH_ENTRY {
    uint8_t     Device;             // PCI device number (0-31)
    uint8_t     Function;           // PCI function number (0-7)
} PCI_PATH_ENTRY, *PPCI_PATH_ENTRY;

/**
 * Device Scope Type Names
 */
static const char* DeviceScopeTypeNames[] = {
    "Reserved",
    "PCI Endpoint Device",
    "PCI Sub-hierarchy",
    "IOAPIC",
    "MSI Capable HPET",
    "ACPI Namespace Device"
};

#define DEVICE_SCOPE_TYPE_NAME(type) \
    ((type) < 6 ? DeviceScopeTypeNames[type] : "Unknown")

/*
 * ============================================================================
 * Parsed Device Information (for usermode display)
 * ============================================================================
 */

#define MAX_DMA_DEVICES         64
#define MAX_PATH_DEPTH          8

/**
 * Single DMA-capable device entry
 */
typedef struct _DMA_DEVICE_ENTRY {
    uint8_t     Valid;              // Entry is valid
    uint8_t     ScopeType;          // DEVICE_SCOPE_* type
    uint8_t     SourceDrhd;         // Which DRHD this belongs to
    uint8_t     DrhdFlags;          // DRHD flags (INCLUDE_PCI_ALL, etc.)

    // PCI location
    uint16_t    Segment;            // PCI segment
    uint8_t     Bus;                // PCI bus
    uint8_t     Device;             // PCI device
    uint8_t     Function;           // PCI function

    // Path info
    uint8_t     PathDepth;          // Number of path entries
    PCI_PATH_ENTRY  Path[MAX_PATH_DEPTH];

    // For IOAPIC/HPET
    uint8_t     EnumerationId;      // IOAPIC ID or HPET number

    // Source info (from RMRR if applicable)
    uint8_t     HasRmrr;            // Device has reserved memory region
    uint64_t    RmrrBase;           // Reserved memory base address
    uint64_t    RmrrLimit;          // Reserved memory limit

    // PCI device identification (from config space)
    uint16_t    VendorId;           // PCI Vendor ID
    uint16_t    DeviceId;           // PCI Device ID
    uint8_t     ClassCode;          // PCI Class Code (base class)
    uint8_t     SubClass;           // PCI Sub-class
    uint8_t     ProgIf;             // Programming Interface
    uint8_t     PciInfoValid;       // 1 if VendorId/DeviceId are valid

} DMA_DEVICE_ENTRY, *PDMA_DEVICE_ENTRY;

/**
 * Complete DMA device enumeration result
 */
typedef struct _DMA_DEVICE_LIST {
    uint32_t    Status;             // 0 = success
    uint32_t    TotalDevices;       // Total devices found
    uint32_t    PciEndpoints;       // PCI endpoint devices
    uint32_t    PciSubHierarchies;  // PCI sub-hierarchies
    uint32_t    Ioapics;            // IOAPIC devices
    uint32_t    Hpets;              // HPET devices
    uint32_t    RmrrDevices;        // Devices with reserved memory
    uint32_t    DrhdWithIncludeAll; // Number of DRHDs with INCLUDE_PCI_ALL flag

    DMA_DEVICE_ENTRY Devices[MAX_DMA_DEVICES];

} DMA_DEVICE_LIST, *PDMA_DEVICE_LIST;

/**
 * RMRR (Reserved Memory Region Reporting) Structure
 * Describes memory regions that must be identity-mapped
 */
typedef struct _DMAR_RMRR {
    DMAR_REMAP_HEADER   Header;             // Type = 0x0001
    uint16_t            Reserved;
    uint16_t            SegmentNumber;
    uint64_t            BaseAddress;
    uint64_t            LimitAddress;
    // Device scope entries follow
} DMAR_RMRR, *PDMAR_RMRR;

/*
 * ============================================================================
 * Collected VT-d Data Structure (for spoofing)
 * ============================================================================
 */

#define VTD_DATA_MAGIC          0x56544444  // "VTDD"
#define VTD_DATA_VERSION        1
#define MAX_DRHD_ENTRIES        8

/**
 * Collected DRHD Entry
 */
typedef struct _COLLECTED_DRHD {
    uint8_t     Flags;
    uint16_t    SegmentNumber;
    uint64_t    RegisterBaseAddress;
    uint16_t    DeviceScopeLength;
    uint8_t     DeviceScopeData[256];   // Raw device scope data
} COLLECTED_DRHD, *PCOLLECTED_DRHD;

/**
 * Complete VT-d Data Collection
 * Saved from VT-d enabled system, injected into target
 */
typedef struct _VTD_COLLECTED_DATA {
    uint32_t    Magic;                  // VTD_DATA_MAGIC
    uint32_t    Version;                // VTD_DATA_VERSION
    uint32_t    DataSize;               // Total structure size

    // CPU Info
    char        CpuModel[64];
    uint8_t     VtxSupported;
    uint8_t     VtdSupported;

    // DMAR Table Info
    uint8_t     HostAddressWidth;       // From DMAR table
    uint8_t     DmarFlags;              // From DMAR table
    char        OemId[6];
    char        OemTableId[8];
    uint32_t    OemRevision;
    uint32_t    DmarTableLength;

    // DRHD Entries
    uint32_t    DrhdCount;
    COLLECTED_DRHD  Drhd[MAX_DRHD_ENTRIES];

    // Raw DMAR table backup (for exact replication)
    uint32_t    RawDmarLength;
    uint8_t     RawDmarData[4096];      // Full DMAR table copy

} VTD_COLLECTED_DATA, *PVTD_COLLECTED_DATA;

/*
 * ============================================================================
 * Helper Macros
 * ============================================================================
 */

/**
 * Calculate ACPI table checksum
 * Sum of all bytes in table should equal 0
 */
#define ACPI_CHECKSUM_OK(table, length) \
    (AcpiCalculateChecksum((uint8_t*)(table), (length)) == 0)

/**
 * Get pointer to first remapping structure in DMAR table
 */
#define DMAR_FIRST_REMAP_STRUCT(dmar) \
    ((PDMAR_REMAP_HEADER)((uint8_t*)(dmar) + sizeof(DMAR_TABLE)))

/**
 * Get pointer to next remapping structure
 */
#define DMAR_NEXT_REMAP_STRUCT(remap) \
    ((PDMAR_REMAP_HEADER)((uint8_t*)(remap) + (remap)->Length))

/**
 * Check if we've reached end of DMAR table
 */
#define DMAR_END_OF_TABLE(dmar, remap) \
    ((uint8_t*)(remap) >= ((uint8_t*)(dmar) + (dmar)->Header.Length))

#ifdef _MSC_VER
#pragma pack(pop)
#endif

/*
 * ============================================================================
 * Function Prototypes (implemented in utils)
 * ============================================================================
 */

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Calculate ACPI table checksum
 * @param buffer Pointer to table data
 * @param length Length of table
 * @return Checksum value (should be 0 for valid table)
 */
uint8_t AcpiCalculateChecksum(const uint8_t* buffer, uint32_t length);

/**
 * Fix ACPI table checksum after modification
 * @param table Pointer to ACPI table header
 */
void AcpiFixChecksum(PACPI_TABLE_HEADER table);

/**
 * Find DMAR table in system memory
 * @return Pointer to DMAR table or NULL if not found
 */
PDMAR_TABLE AcpiFindDmarTable(void);

/**
 * Parse DMAR table and extract DRHD entries
 * @param dmar Pointer to DMAR table
 * @param output Pointer to output structure
 * @return Number of DRHD entries found
 */
uint32_t DmarParseDrhdEntries(PDMAR_TABLE dmar, PVTD_COLLECTED_DATA output);

#ifdef __cplusplus
}
#endif
