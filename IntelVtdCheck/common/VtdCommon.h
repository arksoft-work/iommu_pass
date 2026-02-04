/**
 * @file VtdCommon.h
 * @brief Shared definitions for Intel VT-d Check tool (user-mode and kernel driver)
 *
 * This header contains:
 * - IOCTL definitions
 * - VT-d register snapshot structure
 * - DMAR/DRHD structures for ACPI parsing
 */

#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

//=============================================================================
// Device and IOCTL Definitions
//=============================================================================

#define VTD_DEVICE_NAME     L"\\Device\\IntelVtdCheck"
#define VTD_SYMLINK_NAME    L"\\DosDevices\\IntelVtdCheck"
#define VTD_WIN32_NAME      L"\\\\.\\IntelVtdCheck"

// Device type for IOCTL codes
#define FILE_DEVICE_VTD_CHECK   0x8000

// IOCTL: Read VT-d register snapshot
// Input:  VTD_READ_REQUEST (contains RegisterBase)
// Output: VTD_REGISTER_SNAPSHOT
#define IOCTL_VTD_READ_SNAPSHOT CTL_CODE(FILE_DEVICE_VTD_CHECK, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

// IOCTL: Read physical memory (for VT-d table walking)
// Input:  VTD_READ_PHYS_REQUEST
// Output: VTD_READ_PHYS_RESPONSE
#define IOCTL_VTD_READ_PHYSICAL CTL_CODE(FILE_DEVICE_VTD_CHECK, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

// Maximum bytes to read in one IOCTL call (4KB = one page)
#define VTD_MAX_PHYS_READ   0x1000

//=============================================================================
// Intel VT-d MMIO Register Offsets
//=============================================================================

#define VTD_VER_REG         0x00    // Version Register (32-bit)
#define VTD_CAP_REG         0x08    // Capability Register (64-bit)
#define VTD_ECAP_REG        0x10    // Extended Capability Register (64-bit)
#define VTD_GCMD_REG        0x18    // Global Command Register (32-bit, write-only)
#define VTD_GSTS_REG        0x1C    // Global Status Register (32-bit)
#define VTD_RTADDR_REG      0x20    // Root Table Address Register (64-bit)
#define VTD_CCMD_REG        0x28    // Context Command Register (64-bit)
#define VTD_FSTS_REG        0x34    // Fault Status Register (32-bit)
#define VTD_FECTL_REG       0x38    // Fault Event Control Register (32-bit)
#define VTD_FEDATA_REG      0x3C    // Fault Event Data Register (32-bit)
#define VTD_FEADDR_REG      0x40    // Fault Event Address Register (32-bit)
#define VTD_FEUADDR_REG     0x44    // Fault Event Upper Address Register (32-bit)
#define VTD_AFLOG_REG       0x58    // Advanced Fault Log Register (64-bit)
#define VTD_IQH_REG         0x80    // Invalidation Queue Head Register (64-bit)
#define VTD_IQT_REG         0x88    // Invalidation Queue Tail Register (64-bit)
#define VTD_IQA_REG         0x90    // Invalidation Queue Address Register (64-bit)
#define VTD_ICS_REG         0x9C    // Invalidation Completion Status Register (32-bit)

// MMIO region size to map (registers span up to offset 0xA0 + some extra)
#define VTD_MMIO_MAP_SIZE   0x1000  // 4KB is sufficient

//=============================================================================
// GSTS (Global Status Register) Bit Definitions
//=============================================================================

#define VTD_GSTS_TES        (1 << 31)   // Translation Enable Status
#define VTD_GSTS_RTPS       (1 << 30)   // Root Table Pointer Status
#define VTD_GSTS_FLS        (1 << 29)   // Fault Log Status
#define VTD_GSTS_AFLS       (1 << 28)   // Advanced Fault Logging Status
#define VTD_GSTS_WBFS       (1 << 27)   // Write Buffer Flush Status
#define VTD_GSTS_QIES       (1 << 26)   // Queued Invalidation Enable Status
#define VTD_GSTS_IRES       (1 << 25)   // Interrupt Remapping Enable Status
#define VTD_GSTS_IRTPS      (1 << 24)   // Interrupt Remapping Table Pointer Status
#define VTD_GSTS_CFIS       (1 << 23)   // Compatibility Format Interrupt Status

//=============================================================================
// FSTS (Fault Status Register) Bit Definitions
//=============================================================================

#define VTD_FSTS_PFO        (1 << 0)    // Primary Fault Overflow
#define VTD_FSTS_PPF        (1 << 1)    // Primary Pending Fault
#define VTD_FSTS_AFO        (1 << 2)    // Advanced Fault Overflow
#define VTD_FSTS_APF        (1 << 3)    // Advanced Pending Fault
#define VTD_FSTS_IQE        (1 << 4)    // Invalidation Queue Error
#define VTD_FSTS_ICE        (1 << 5)    // Invalidation Completion Error
#define VTD_FSTS_ITE        (1 << 6)    // Invalidation Timeout Error
#define VTD_FSTS_PRO        (1 << 7)    // Page Request Overflow

//=============================================================================
// CAP (Capability Register) Helper Macros
//=============================================================================

// ND: Number of Domains supported (bits [2:0])
#define VTD_CAP_ND(cap)         ((cap) & 0x7)
// AFL: Advanced Fault Logging (bit 3)
#define VTD_CAP_AFL(cap)        (((cap) >> 3) & 0x1)
// RWBF: Required Write-Buffer Flushing (bit 4)
#define VTD_CAP_RWBF(cap)       (((cap) >> 4) & 0x1)
// PLMR: Protected Low-Memory Region (bit 5)
#define VTD_CAP_PLMR(cap)       (((cap) >> 5) & 0x1)
// PHMR: Protected High-Memory Region (bit 6)
#define VTD_CAP_PHMR(cap)       (((cap) >> 6) & 0x1)
// CM: Caching Mode (bit 7)
#define VTD_CAP_CM(cap)         (((cap) >> 7) & 0x1)
// SAGAW: Supported Adjusted Guest Address Widths (bits [12:8])
#define VTD_CAP_SAGAW(cap)      (((cap) >> 8) & 0x1F)
// MGAW: Maximum Guest Address Width (bits [21:16])
#define VTD_CAP_MGAW(cap)       (((cap) >> 16) & 0x3F)
// ZLR: Zero Length Read (bit 22)
#define VTD_CAP_ZLR(cap)        (((cap) >> 22) & 0x1)
// FRO: Fault-recording Register Offset (bits [33:24])
#define VTD_CAP_FRO(cap)        (((cap) >> 24) & 0x3FF)
// SLLPS: Second Level Large Page Support (bits [37:34])
#define VTD_CAP_SLLPS(cap)      (((cap) >> 34) & 0xF)
// PSI: Page Selective Invalidation (bit 39)
#define VTD_CAP_PSI(cap)        (((cap) >> 39) & 0x1)
// NFR: Number of Fault-recording Registers (bits [47:40])
#define VTD_CAP_NFR(cap)        ((((cap) >> 40) & 0xFF) + 1)
// MAMV: Maximum Address Mask Value (bits [53:48])
#define VTD_CAP_MAMV(cap)       (((cap) >> 48) & 0x3F)
// DWD: Device-TLB Draining Supported (bit 54)
#define VTD_CAP_DWD(cap)        (((cap) >> 54) & 0x1)
// DRD: DMA Read Draining Supported (bit 55)
#define VTD_CAP_DRD(cap)        (((cap) >> 55) & 0x1)

//=============================================================================
// ECAP (Extended Capability Register) Helper Macros
//=============================================================================

// C: Page-walk Coherency (bit 0)
#define VTD_ECAP_C(ecap)        ((ecap) & 0x1)
// QI: Queued Invalidation support (bit 1)
#define VTD_ECAP_QI(ecap)       (((ecap) >> 1) & 0x1)
// DT: Device-TLB support (bit 2)
#define VTD_ECAP_DT(ecap)       (((ecap) >> 2) & 0x1)
// IR: Interrupt Remapping support (bit 3)
#define VTD_ECAP_IR(ecap)       (((ecap) >> 3) & 0x1)
// EIM: Extended Interrupt Mode (bit 4)
#define VTD_ECAP_EIM(ecap)      (((ecap) >> 4) & 0x1)
// PT: Pass Through (bit 6)
#define VTD_ECAP_PT(ecap)       (((ecap) >> 6) & 0x1)
// SC: Snoop Control (bit 7)
#define VTD_ECAP_SC(ecap)       (((ecap) >> 7) & 0x1)
// IRO: IOTLB Register Offset (bits [17:8])
#define VTD_ECAP_IRO(ecap)      (((ecap) >> 8) & 0x3FF)
// MHMV: Maximum Handle Mask Value (bits [23:20])
#define VTD_ECAP_MHMV(ecap)     (((ecap) >> 20) & 0xF)
// MTS: Memory Type Support (bit 25)
#define VTD_ECAP_MTS(ecap)      (((ecap) >> 25) & 0x1)
// NEST: Nested Translation Support (bit 26)
#define VTD_ECAP_NEST(ecap)     (((ecap) >> 26) & 0x1)
// PRS: Page Request Support (bit 29)
#define VTD_ECAP_PRS(ecap)      (((ecap) >> 29) & 0x1)
// ERS: Execute Request Support (bit 30)
#define VTD_ECAP_ERS(ecap)      (((ecap) >> 30) & 0x1)
// SRS: Supervisor Request Support (bit 31)
#define VTD_ECAP_SRS(ecap)      (((ecap) >> 31) & 0x1)

#pragma pack(push, 1)

//=============================================================================
// IOCTL Request/Response Structures
//=============================================================================

// Input structure for IOCTL_VTD_READ_SNAPSHOT
typedef struct _VTD_READ_REQUEST {
    UINT64 RegisterBase;        // Physical address of VT-d MMIO registers (from DRHD)
} VTD_READ_REQUEST, *PVTD_READ_REQUEST;

// Output structure for IOCTL_VTD_READ_SNAPSHOT
typedef struct _VTD_REGISTER_SNAPSHOT {
    // Status
    UINT32 Status;              // 0 = success, non-zero = error code

    // Version
    UINT32 Version;             // VER_REG value (major/minor version)

    // Capabilities
    UINT64 Capability;          // CAP_REG value
    UINT64 ExtCapability;       // ECAP_REG value

    // Status registers
    UINT32 GlobalStatus;        // GSTS_REG value
    UINT64 RootTableAddr;       // RTADDR_REG value
    UINT64 ContextCmd;          // CCMD_REG value

    // Fault status
    UINT32 FaultStatus;         // FSTS_REG value
    UINT32 FaultEventCtrl;      // FECTL_REG value
    UINT32 FaultEventData;      // FEDATA_REG value
    UINT32 FaultEventAddr;      // FEADDR_REG value
    UINT32 FaultEventUpperAddr; // FEUADDR_REG value
    UINT64 AdvFaultLog;         // AFLOG_REG value

    // Invalidation Queue registers
    UINT64 InvalidationQueueHead;   // IQH_REG value
    UINT64 InvalidationQueueTail;   // IQT_REG value
    UINT64 InvalidationQueueAddr;   // IQA_REG value
    UINT32 InvalidationCompStatus;  // ICS_REG value

} VTD_REGISTER_SNAPSHOT, *PVTD_REGISTER_SNAPSHOT;

// Input structure for IOCTL_VTD_READ_PHYSICAL
typedef struct _VTD_READ_PHYS_REQUEST {
    UINT64 PhysicalAddress;     // Physical address to read
    UINT32 Size;                // Number of bytes to read (max VTD_MAX_PHYS_READ)
} VTD_READ_PHYS_REQUEST, *PVTD_READ_PHYS_REQUEST;

// Output structure for IOCTL_VTD_READ_PHYSICAL
typedef struct _VTD_READ_PHYS_RESPONSE {
    UINT32 Status;              // 0 = success, non-zero = error code
    UINT32 BytesRead;           // Actual bytes read
    UINT8  Data[VTD_MAX_PHYS_READ]; // Buffer for read data
} VTD_READ_PHYS_RESPONSE, *PVTD_READ_PHYS_RESPONSE;

//=============================================================================
// Intel VT-d Table Entry Structures
//=============================================================================

// Address mask for pointer fields: bits [63:12] (4KB aligned)
#define VTD_ADDR_MASK   0xFFFFFFFFFFFFF000ULL

// Root Table Entry (128 bits / 16 bytes)
typedef struct _VTD_ROOT_ENTRY {
    UINT64 Lo;  // Bits [63:12]=CTP (Context Table Pointer), Bit[0]=P (Present)
    UINT64 Hi;  // Reserved
} VTD_ROOT_ENTRY, *PVTD_ROOT_ENTRY;

// Context Table Entry (128 bits / 16 bytes)
typedef struct _VTD_CONTEXT_ENTRY {
    UINT64 Lo;  // Bits [63:12]=SLPTPTR, Bits[3:2]=TT, Bit[1]=FPD, Bit[0]=P
    UINT64 Hi;  // Bits [23:8]=DID, Bits[2:0]=AW
} VTD_CONTEXT_ENTRY, *PVTD_CONTEXT_ENTRY;

// Context Entry Lo field bits
#define VTD_CTX_LO_P            0x1         // Present
#define VTD_CTX_LO_FPD          0x2         // Fault Processing Disable
#define VTD_CTX_LO_TT_MASK      0xC         // Translation Type (bits 3:2)
#define VTD_CTX_LO_TT_SHIFT     2

// Translation Types
#define VTD_CTX_TT_UNTRANSLATED     0   // Untranslated requests only
#define VTD_CTX_TT_ALL              1   // Both translated and untranslated
#define VTD_CTX_TT_PASSTHROUGH      2   // Pass-through

// Context Entry Hi field bits
#define VTD_CTX_HI_AW_MASK      0x7         // Address Width (bits 2:0)
#define VTD_CTX_HI_DID_MASK     0xFFFF00    // Domain ID (bits 23:8)
#define VTD_CTX_HI_DID_SHIFT    8

// Address Width encodings (for AW field in Context Entry)
#define VTD_AW_30BIT    0   // 2-level (reserved/legacy)
#define VTD_AW_39BIT    1   // 3-level page table
#define VTD_AW_48BIT    2   // 4-level page table
#define VTD_AW_57BIT    3   // 5-level page table

// Second-Level Page Table Entry (64 bits)
typedef struct _VTD_PTE {
    UINT64 Value;
} VTD_PTE, *PVTD_PTE;

// PTE bits
#define VTD_PTE_R       0x1     // Read
#define VTD_PTE_W       0x2     // Write
#define VTD_PTE_X       0x4     // Execute (first-level only)
#define VTD_PTE_SP      0x80    // Super Page (large page)

//=============================================================================
// ACPI DMAR Structures (for user-mode parsing)
//=============================================================================

// ACPI Table Header (common to all ACPI tables)
typedef struct _ACPI_TABLE_HEADER {
    CHAR     Signature[4];
    UINT32   Length;
    UINT8    Revision;
    UINT8    Checksum;
    CHAR     OEMID[6];
    CHAR     OEMTableID[8];
    UINT32   OEMRevision;
    CHAR     CreatorID[4];
    UINT32   CreatorRevision;
} ACPI_TABLE_HEADER, *PACPI_TABLE_HEADER;

// DMAR Table Header (DMA Remapping Reporting Structure)
typedef struct _DMAR_HEADER {
    ACPI_TABLE_HEADER Header;
    UINT8    HostAddressWidth;
    UINT8    Flags;
    UINT8    Reserved[10];
} DMAR_HEADER, *PDMAR_HEADER;

// DMAR Remapping Structure Types
#define DMAR_TYPE_DRHD  0x0000  // DMA Remapping Hardware Unit Definition
#define DMAR_TYPE_RMRR  0x0001  // Reserved Memory Region Reporting
#define DMAR_TYPE_ATSR  0x0002  // Root Port ATS Capability Reporting
#define DMAR_TYPE_RHSA  0x0003  // Remapping Hardware Static Affinity
#define DMAR_TYPE_ANDD  0x0004  // ACPI Name-space Device Declaration
#define DMAR_TYPE_SATC  0x0005  // SoC Integrated Address Translation Cache

// DRHD Structure (DMA Remapping Hardware Unit Definition)
typedef struct _DMAR_DRHD {
    UINT16   Type;              // 0x0000 for DRHD
    UINT16   Length;
    UINT8    Flags;             // Bit 0: INCLUDE_PCI_ALL
    UINT8    Reserved;
    UINT16   Segment;           // PCI Segment Number
    UINT64   RegisterBase;      // MMIO Base Address
    // Device Scope entries follow (variable length)
} DMAR_DRHD, *PDMAR_DRHD;

// DRHD Flags
#define DRHD_FLAG_INCLUDE_PCI_ALL   0x01

// Device Scope Structure (follows DRHD)
typedef struct _DMAR_DEVICE_SCOPE {
    UINT8    Type;
    UINT8    Length;
    UINT16   Reserved;
    UINT8    EnumerationId;
    UINT8    StartBusNumber;
    // Path entries follow (variable length, pairs of Device:Function)
} DMAR_DEVICE_SCOPE, *PDMAR_DEVICE_SCOPE;

// Device Scope Types
#define DMAR_SCOPE_PCI_ENDPOINT     0x01
#define DMAR_SCOPE_PCI_BRIDGE       0x02
#define DMAR_SCOPE_IOAPIC           0x03
#define DMAR_SCOPE_HPET             0x04
#define DMAR_SCOPE_NAMESPACE        0x05

#pragma pack(pop)

//=============================================================================
// User-mode DRHD Info (for UI/selection)
//=============================================================================

#ifndef _KERNEL_MODE

typedef struct _DRHD_INFO {
    UINT32   Index;             // DRHD index (0-based)
    UINT16   Segment;           // PCI Segment Number
    UINT64   RegisterBase;      // MMIO Base Address
    UINT8    Flags;             // DRHD flags
    BOOL     IncludesPciAll;    // Flag bit 0 decoded
} DRHD_INFO, *PDRHD_INFO;

#endif // !_KERNEL_MODE
