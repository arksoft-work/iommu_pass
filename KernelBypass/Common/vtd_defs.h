/**
 * @file vtd_defs.h
 * @brief Intel VT-d register and capability definitions
 *
 * References:
 * - Intel VT-d Specification, Chapters 10-11
 * - Intel SDM Volume 3, Chapter 28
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

/*
 * ============================================================================
 * VT-d Register Offsets (MMIO from DRHD RegisterBaseAddress)
 * ============================================================================
 */

// Version Register
#define VTD_REG_VER             0x000   // Version Register
#define VTD_REG_CAP             0x008   // Capability Register
#define VTD_REG_ECAP            0x010   // Extended Capability Register
#define VTD_REG_GCMD            0x018   // Global Command Register
#define VTD_REG_GSTS            0x01C   // Global Status Register
#define VTD_REG_RTADDR          0x020   // Root Table Address Register
#define VTD_REG_CCMD            0x028   // Context Command Register
#define VTD_REG_FSTS            0x034   // Fault Status Register
#define VTD_REG_FECTL           0x038   // Fault Event Control Register
#define VTD_REG_FEDATA          0x03C   // Fault Event Data Register
#define VTD_REG_FEADDR          0x040   // Fault Event Address Register
#define VTD_REG_FEUADDR         0x044   // Fault Event Upper Address Register
#define VTD_REG_AFLOG           0x058   // Advanced Fault Log Register
#define VTD_REG_PMEN            0x064   // Protected Memory Enable Register
#define VTD_REG_PLMBASE         0x068   // Protected Low Memory Base Register
#define VTD_REG_PLMLIMIT        0x06C   // Protected Low Memory Limit Register
#define VTD_REG_PHMBASE         0x070   // Protected High Memory Base Register
#define VTD_REG_PHMLIMIT        0x078   // Protected High Memory Limit Register
#define VTD_REG_IQH             0x080   // Invalidation Queue Head Register
#define VTD_REG_IQT             0x088   // Invalidation Queue Tail Register
#define VTD_REG_IQA             0x090   // Invalidation Queue Address Register
#define VTD_REG_ICS             0x09C   // Invalidation Completion Status Register
#define VTD_REG_IRTA            0x0B8   // Interrupt Remapping Table Address
#define VTD_REG_PQH             0x0C0   // Page Request Queue Head
#define VTD_REG_PQT             0x0C8   // Page Request Queue Tail
#define VTD_REG_PQA             0x0D0   // Page Request Queue Address
#define VTD_REG_PRS             0x0DC   // Page Request Status
#define VTD_REG_PECTL           0x0E0   // Page Request Event Control
#define VTD_REG_PEDATA          0x0E4   // Page Request Event Data
#define VTD_REG_PEADDR          0x0E8   // Page Request Event Address
#define VTD_REG_PEUADDR         0x0EC   // Page Request Event Upper Address

// Fault Recording Registers (starting at offset 0x100)
#define VTD_REG_FRCD_BASE       0x100   // First Fault Recording Register

/*
 * ============================================================================
 * Version Register (VER) - Offset 0x000
 * ============================================================================
 */

typedef union _VTD_VER_REG {
    uint32_t Value;
    struct {
        uint32_t Minor : 4;     // Bits 0-3: Minor version
        uint32_t Major : 4;     // Bits 4-7: Major version
        uint32_t Reserved : 24; // Bits 8-31: Reserved
    } Bits;
} VTD_VER_REG, *PVTD_VER_REG;

/*
 * ============================================================================
 * Capability Register (CAP) - Offset 0x008
 * ============================================================================
 */

typedef union _VTD_CAP_REG {
    uint64_t Value;
    struct {
        uint64_t ND : 3;        // Bits 0-2: Number of domains supported
        uint64_t AFL : 1;       // Bit 3: Advanced Fault Logging
        uint64_t RWBF : 1;      // Bit 4: Required Write-Buffer Flushing
        uint64_t PLMR : 1;      // Bit 5: Protected Low-Memory Region
        uint64_t PHMR : 1;      // Bit 6: Protected High-Memory Region
        uint64_t CM : 1;        // Bit 7: Caching Mode
        uint64_t SAGAW : 5;     // Bits 8-12: Supported Adjusted Guest Address Widths
        uint64_t Reserved1 : 3; // Bits 13-15: Reserved
        uint64_t MGAW : 6;      // Bits 16-21: Maximum Guest Address Width
        uint64_t ZLR : 1;       // Bit 22: Zero Length Read
        uint64_t Reserved2 : 1; // Bit 23: Reserved
        uint64_t FRO : 10;      // Bits 24-33: Fault-recording Register offset
        uint64_t SLLPS : 4;     // Bits 34-37: Second Level Large Page Support
        uint64_t Reserved3 : 1; // Bit 38: Reserved
        uint64_t PSI : 1;       // Bit 39: Page Selective Invalidation
        uint64_t NFR : 8;       // Bits 40-47: Number of Fault-recording Registers
        uint64_t MAMV : 6;      // Bits 48-53: Maximum Address Mask Value
        uint64_t DWD : 1;       // Bit 54: Write Draining
        uint64_t DRD : 1;       // Bit 55: Read Draining
        uint64_t FL1GP : 1;     // Bit 56: First Level 1-GByte Page Support
        uint64_t Reserved4 : 2; // Bits 57-58: Reserved
        uint64_t PI : 1;        // Bit 59: Posted Interrupts Support
        uint64_t FL5LP : 1;     // Bit 60: First Level 5-level Paging Support
        uint64_t Reserved5 : 3; // Bits 61-63: Reserved
    } Bits;
} VTD_CAP_REG, *PVTD_CAP_REG;

/*
 * ============================================================================
 * Extended Capability Register (ECAP) - Offset 0x010
 * ============================================================================
 */

typedef union _VTD_ECAP_REG {
    uint64_t Value;
    struct {
        uint64_t C : 1;         // Bit 0: Page-walk Coherency
        uint64_t QI : 1;        // Bit 1: Queued Invalidation
        uint64_t DT : 1;        // Bit 2: Device-TLB Support
        uint64_t IR : 1;        // Bit 3: Interrupt Remapping Support
        uint64_t EIM : 1;       // Bit 4: Extended Interrupt Mode
        uint64_t Reserved1 : 1; // Bit 5: Reserved
        uint64_t PT : 1;        // Bit 6: Pass Through
        uint64_t SC : 1;        // Bit 7: Snoop Control
        uint64_t IRO : 10;      // Bits 8-17: IOTLB Register Offset
        uint64_t Reserved2 : 2; // Bits 18-19: Reserved
        uint64_t MHMV : 4;      // Bits 20-23: Maximum Handle Mask Value
        uint64_t ECS : 1;       // Bit 24: Extended Context Support
        uint64_t MTS : 1;       // Bit 25: Memory Type Support
        uint64_t NEST : 1;      // Bit 26: Nested Translation Support
        uint64_t DIS : 1;       // Bit 27: Deferred Invalidate Support
        uint64_t PAS : 1;       // Bit 28: Process Address Space ID Support
        uint64_t PRS : 1;       // Bit 29: Page Request Support
        uint64_t ERS : 1;       // Bit 30: Execute Request Support
        uint64_t SRS : 1;       // Bit 31: Supervisor Request Support
        uint64_t Reserved3 : 1; // Bit 32: Reserved
        uint64_t NWFS : 1;      // Bit 33: No Write Flag Support
        uint64_t EAFS : 1;      // Bit 34: Extended Accessed Flag Support
        uint64_t PSS : 5;       // Bits 35-39: PASID Size Supported
        uint64_t PASID : 1;     // Bit 40: PASID Support (full)
        uint64_t DIT : 1;       // Bit 41: Device-TLB Invalidation Throttle
        uint64_t PDS : 1;       // Bit 42: Page-request Drain Support
        uint64_t SMTS : 1;      // Bit 43: Scalable Mode Translation Support
        uint64_t VCS : 1;       // Bit 44: Virtual Command Support
        uint64_t SLADS : 1;     // Bit 45: Second-Level Accessed/Dirty Support
        uint64_t SLTS : 1;      // Bit 46: Second-Level Translation Support
        uint64_t FLTS : 1;      // Bit 47: First-Level Translation Support
        uint64_t SMPWCS : 1;    // Bit 48: Scalable-Mode Page-Walk Coherent Support
        uint64_t RPS : 1;       // Bit 49: RID-PASID Support
        uint64_t Reserved4 : 14;// Bits 50-63: Reserved
    } Bits;
} VTD_ECAP_REG, *PVTD_ECAP_REG;

/*
 * ============================================================================
 * Global Command Register (GCMD) - Offset 0x018
 * ============================================================================
 */

typedef union _VTD_GCMD_REG {
    uint32_t Value;
    struct {
        uint32_t Reserved1 : 23;// Bits 0-22: Reserved
        uint32_t CFI : 1;       // Bit 23: Compatibility Format Interrupt
        uint32_t SIRTP : 1;     // Bit 24: Set Interrupt Remap Table Pointer
        uint32_t IRE : 1;       // Bit 25: Interrupt Remapping Enable
        uint32_t QIE : 1;       // Bit 26: Queued Invalidation Enable
        uint32_t WBF : 1;       // Bit 27: Write Buffer Flush
        uint32_t EAFL : 1;      // Bit 28: Enable Advanced Fault Logging
        uint32_t SFL : 1;       // Bit 29: Set Fault Log
        uint32_t SRTP : 1;      // Bit 30: Set Root Table Pointer
        uint32_t TE : 1;        // Bit 31: Translation Enable
    } Bits;
} VTD_GCMD_REG, *PVTD_GCMD_REG;

/*
 * ============================================================================
 * Global Status Register (GSTS) - Offset 0x01C
 * ============================================================================
 */

typedef union _VTD_GSTS_REG {
    uint32_t Value;
    struct {
        uint32_t Reserved1 : 23;// Bits 0-22: Reserved
        uint32_t CFIS : 1;      // Bit 23: Compatibility Format Interrupt Status
        uint32_t IRTPS : 1;     // Bit 24: Interrupt Remapping Table Pointer Status
        uint32_t IRES : 1;      // Bit 25: Interrupt Remapping Enable Status
        uint32_t QIES : 1;      // Bit 26: Queued Invalidation Enable Status
        uint32_t WBFS : 1;      // Bit 27: Write Buffer Flush Status
        uint32_t AFLS : 1;      // Bit 28: Advanced Fault Logging Status
        uint32_t FLS : 1;       // Bit 29: Fault Log Status
        uint32_t RTPS : 1;      // Bit 30: Root Table Pointer Status
        uint32_t TES : 1;       // Bit 31: Translation Enable Status
    } Bits;
} VTD_GSTS_REG, *PVTD_GSTS_REG;

/*
 * ============================================================================
 * PCI Configuration Space VT-d Related
 * ============================================================================
 */

// Intel VT-d Extended Capability (in PCI config space)
#define PCI_VTDBAR_OFFSET       0x180   // VT-d Base Address Register offset

/*
 * ============================================================================
 * MSR Definitions Related to VT-d
 * ============================================================================
 */

#define IA32_VMX_BASIC              0x480
#define IA32_VMX_PINBASED_CTLS      0x481
#define IA32_VMX_PROCBASED_CTLS     0x482
#define IA32_VMX_EXIT_CTLS          0x483
#define IA32_VMX_ENTRY_CTLS         0x484
#define IA32_VMX_MISC               0x485
#define IA32_VMX_CR0_FIXED0         0x486
#define IA32_VMX_CR0_FIXED1         0x487
#define IA32_VMX_CR4_FIXED0         0x488
#define IA32_VMX_CR4_FIXED1         0x489
#define IA32_VMX_VMCS_ENUM          0x48A
#define IA32_VMX_PROCBASED_CTLS2    0x48B
#define IA32_VMX_EPT_VPID_CAP       0x48C

/*
 * ============================================================================
 * CPUID VT-d Related
 * ============================================================================
 */

// CPUID leaf 0x07, ECX=0
#define CPUID_LEAF_EXTENDED_FEATURES    0x07

// EBX bit definitions for leaf 0x07
#define CPUID_07_EBX_INVPCID            (1 << 10)   // INVPCID instruction
#define CPUID_07_EBX_ENQCMD             (1 << 29)   // ENQCMD instruction (VT-d related)

/*
 * ============================================================================
 * VT-d Detection Results Structure
 * ============================================================================
 */

typedef struct _VTD_DETECTION_RESULT {
    // Overall status
    uint8_t     VtdDetected;        // 1 if VT-d detected, 0 otherwise
    uint8_t     Confidence;         // Detection confidence (0-100)

    // Usermode checks
    uint8_t     AcpiDmarPresent;    // DMAR table found via EnumSystemFirmwareTables
    uint8_t     RegistryEnabled;    // Registry indicates IOMMU enabled
    uint8_t     WmiReportsVtd;      // WMI reports VT-d support
    uint8_t     IommuDevicePresent; // IOMMU device found via SetupAPI

    // Kernelmode checks
    uint8_t     DmarTableValid;     // DMAR table readable and valid checksum
    uint8_t     DmarFlagsSet;       // DMAR flags indicate VT-d active
    uint8_t     DrhdPresent;        // DRHD entries found
    uint8_t     PciVtdCapable;      // PCI config shows VT-d capability
    uint8_t     MsrVtxEnabled;      // MSR indicates VT-x enabled
    uint8_t     MmioRegistersValid; // MMIO VT-d registers accessible

    // Detailed info
    uint8_t     HostAddressWidth;   // From DMAR table
    uint8_t     DmarFlags;          // From DMAR table
    uint32_t    DrhdCount;          // Number of DRHD entries
    uint64_t    DrhdRegBase[8];     // DRHD register base addresses

    // MMIO register values (if accessible)
    uint32_t    VtdVersion;         // VER register
    uint64_t    VtdCapability;      // CAP register
    uint64_t    VtdExtCapability;   // ECAP register
    uint32_t    VtdGlobalStatus;    // GSTS register

} VTD_DETECTION_RESULT, *PVTD_DETECTION_RESULT;

/*
 * ============================================================================
 * Helper Functions
 * ============================================================================
 */

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Read VT-d MMIO register
 * @param regBase DRHD register base address
 * @param offset Register offset
 * @return Register value
 */
uint64_t VtdReadRegister64(uint64_t regBase, uint32_t offset);
uint32_t VtdReadRegister32(uint64_t regBase, uint32_t offset);

/**
 * Write VT-d MMIO register
 * @param regBase DRHD register base address
 * @param offset Register offset
 * @param value Value to write
 */
void VtdWriteRegister64(uint64_t regBase, uint32_t offset, uint64_t value);
void VtdWriteRegister32(uint64_t regBase, uint32_t offset, uint32_t value);

/**
 * Check if VT-d is enabled via MMIO
 * @param regBase DRHD register base address
 * @return 1 if translation enabled, 0 otherwise
 */
uint8_t VtdIsTranslationEnabled(uint64_t regBase);

#ifdef __cplusplus
}
#endif
