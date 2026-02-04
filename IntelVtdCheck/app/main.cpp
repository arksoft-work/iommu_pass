/**
 * @file main.cpp
 * @brief Intel VT-d Check - User Mode Application
 *
 * This application:
 * 1. Gets DMAR ACPI table using GetSystemFirmwareTable
 * 2. Parses DMAR to extract all DRHD entries
 * 3. Lists DRHDs for user selection
 * 4. Sends RegisterBase to kernel driver via IOCTL
 * 5. Displays VT-d register snapshot
 *
 * For authorized security research only.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>
#include "..\common\VtdCommon.h"

//=============================================================================
// ACPI Table Retrieval
//=============================================================================

/**
 * @brief Get DMAR ACPI table using GetSystemFirmwareTable
 * @param ppData Output pointer to allocated buffer (caller must free)
 * @param pSize Output size of the table
 * @return TRUE on success, FALSE on failure
 */
BOOL GetDmarTable(PUCHAR* ppData, PDWORD pSize)
{
    // 'ACPI' signature for firmware table provider
    // Construct as little-endian DWORD: 'A' + 'C'<<8 + 'P'<<16 + 'I'<<24
    const DWORD ACPI_SIG = 'ACPI';
    // 'DMAR' table signature
    const DWORD DMAR_SIG = 'RAMD';

    // First call to get required size
    DWORD size = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, NULL, 0);
    if (size == 0) {
        DWORD err = GetLastError();
        if (err == ERROR_INVALID_FUNCTION) {
            printf("[ERROR] GetSystemFirmwareTable not supported on this system\n");
        } else if (err == ERROR_NOT_FOUND) {
            printf("[ERROR] DMAR table not found - Intel VT-d may not be present\n");
        } else {
            printf("[ERROR] GetSystemFirmwareTable failed (size query): %lu\n", err);
        }
        return FALSE;
    }

    // Allocate buffer (with some extra room in case size changes between calls)
    DWORD allocSize = size + 256;
    PUCHAR buffer = (PUCHAR)malloc(allocSize);
    if (!buffer) {
        printf("[ERROR] Failed to allocate %lu bytes for DMAR table\n", allocSize);
        return FALSE;
    }

    // Second call to get actual data
    DWORD actualSize = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, buffer, allocSize);
    if (actualSize == 0) {
        printf("[ERROR] GetSystemFirmwareTable failed (data read): %lu\n", GetLastError());
        free(buffer);
        return FALSE;
    }

    // Handle case where table grew between calls (rare but possible)
    if (actualSize > allocSize) {
        free(buffer);
        buffer = (PUCHAR)malloc(actualSize);
        if (!buffer) {
            printf("[ERROR] Failed to reallocate %lu bytes for DMAR table\n", actualSize);
            return FALSE;
        }
        DWORD retrySize = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, buffer, actualSize);
        if (retrySize == 0 || retrySize > actualSize) {
            printf("[ERROR] GetSystemFirmwareTable retry failed\n");
            free(buffer);
            return FALSE;
        }
        actualSize = retrySize;
    }

    *ppData = buffer;
    *pSize = actualSize;
    return TRUE;
}

//=============================================================================
// ACPI Checksum Validation
//=============================================================================

/**
 * @brief Validate ACPI table checksum
 * @param data Pointer to table data
 * @param length Table length
 * @return TRUE if checksum is valid, FALSE otherwise
 */
BOOL ValidateAcpiChecksum(const PUCHAR data, DWORD length)
{
    UINT8 sum = 0;
    for (DWORD i = 0; i < length; i++) {
        sum += data[i];
    }
    return (sum == 0);
}

//=============================================================================
// DMAR Parsing
//=============================================================================

/**
 * @brief Parse DMAR table and extract all DRHD entries
 * @param dmarData Pointer to DMAR table data
 * @param dmarSize Size of DMAR table
 * @param drhdList Output vector of DRHD_INFO structures
 * @return TRUE on success, FALSE on failure
 */
BOOL ParseDmarTable(const PUCHAR dmarData, DWORD dmarSize, std::vector<DRHD_INFO>& drhdList)
{
    drhdList.clear();

    // Validate minimum size
    if (dmarSize < sizeof(DMAR_HEADER)) {
        printf("[ERROR] DMAR table too small: %lu bytes\n", dmarSize);
        return FALSE;
    }

    // Cast to DMAR header
    const PDMAR_HEADER dmarHeader = (PDMAR_HEADER)dmarData;

    // Validate signature
    if (memcmp(dmarHeader->Header.Signature, "DMAR", 4) != 0) {
        printf("[ERROR] Invalid DMAR signature\n");
        return FALSE;
    }

    // Validate length per ACPI spec:
    // - Header.Length is the authoritative table length
    // - It must be >= sizeof(DMAR_HEADER)
    // - It must be <= buffer size (dmarSize)
    // - Sanity check: not unreasonably large
    if (dmarHeader->Header.Length < sizeof(DMAR_HEADER)) {
        printf("[ERROR] DMAR Header.Length too small: %u < %zu\n",
               dmarHeader->Header.Length, sizeof(DMAR_HEADER));
        return FALSE;
    }
    if (dmarHeader->Header.Length > dmarSize) {
        printf("[ERROR] DMAR Header.Length exceeds buffer: %u > %lu\n",
               dmarHeader->Header.Length, dmarSize);
        return FALSE;
    }
    if (dmarHeader->Header.Length > 0x10000) {
        printf("[WARNING] DMAR unusually large: %u bytes\n", dmarHeader->Header.Length);
    }

    // Use Header.Length as authoritative table length for parsing
    DWORD tableLength = dmarHeader->Header.Length;

    // Validate checksum over authoritative length
    if (!ValidateAcpiChecksum(dmarData, tableLength)) {
        printf("[WARNING] DMAR checksum invalid (continuing anyway)\n");
    }

    // Print DMAR header info
    printf("\n=== DMAR Table Header ===\n");
    printf("Signature:         %.4s\n", dmarHeader->Header.Signature);
    printf("Length:            %u bytes\n", dmarHeader->Header.Length);
    printf("Revision:          %u\n", dmarHeader->Header.Revision);
    printf("OEM ID:            %.6s\n", dmarHeader->Header.OEMID);
    printf("OEM Table ID:      %.8s\n", dmarHeader->Header.OEMTableID);
    printf("Host Address Width: %u bits\n", dmarHeader->HostAddressWidth + 1);
    printf("Flags:             0x%02X\n", dmarHeader->Flags);
    if (dmarHeader->Flags & 0x01) {
        printf("  - INTR_REMAP: Interrupt remapping supported\n");
    }
    if (dmarHeader->Flags & 0x02) {
        printf("  - X2APIC_OPT_OUT: x2APIC opt-out\n");
    }

    // Parse remapping structures using authoritative tableLength
    DWORD offset = sizeof(DMAR_HEADER);
    UINT32 drhdIndex = 0;

    while (offset + 4 <= tableLength) {
        const PUCHAR structPtr = dmarData + offset;
        UINT16 type = *(PUINT16)(structPtr);
        UINT16 length = *(PUINT16)(structPtr + 2);

        // Validate structure length
        if (length < 4 || offset + length > tableLength) {
            printf("[WARNING] Invalid remapping structure at offset %lu\n", offset);
            break;
        }

        // Handle DRHD structures
        if (type == DMAR_TYPE_DRHD) {
            if (length < sizeof(DMAR_DRHD)) {
                printf("[WARNING] DRHD structure too small at offset %lu\n", offset);
                offset += length;
                continue;
            }

            const PDMAR_DRHD drhd = (PDMAR_DRHD)structPtr;

            DRHD_INFO info = {0};
            info.Index = drhdIndex++;
            info.Segment = drhd->Segment;
            info.RegisterBase = drhd->RegisterBase;
            info.Flags = drhd->Flags;
            info.IncludesPciAll = (drhd->Flags & DRHD_FLAG_INCLUDE_PCI_ALL) != 0;

            // Parse Device Scope entries (follow the DRHD header)
            if (!info.IncludesPciAll && length > sizeof(DMAR_DRHD)) {
                UINT16 scopeOffset = sizeof(DMAR_DRHD);
                printf("  DRHD[%u] Device Scopes:\n", info.Index);

                while (scopeOffset + sizeof(DMAR_DEVICE_SCOPE) <= length) {
                    const PDMAR_DEVICE_SCOPE scope = (PDMAR_DEVICE_SCOPE)(structPtr + scopeOffset);

                    if (scope->Length < sizeof(DMAR_DEVICE_SCOPE) ||
                        scopeOffset + scope->Length > length) {
                        break;
                    }

                    const char* scopeTypeName = "Unknown";
                    switch (scope->Type) {
                        case DMAR_SCOPE_PCI_ENDPOINT: scopeTypeName = "PCI Endpoint"; break;
                        case DMAR_SCOPE_PCI_BRIDGE:   scopeTypeName = "PCI Bridge"; break;
                        case DMAR_SCOPE_IOAPIC:       scopeTypeName = "IOAPIC"; break;
                        case DMAR_SCOPE_HPET:         scopeTypeName = "HPET"; break;
                        case DMAR_SCOPE_NAMESPACE:    scopeTypeName = "ACPI Namespace"; break;
                    }

                    // Path entries follow the scope header (each is 2 bytes: Dev:Func)
                    UINT8 pathLen = (scope->Length - sizeof(DMAR_DEVICE_SCOPE)) / 2;
                    PUCHAR pathPtr = (PUCHAR)(scope + 1);

                    printf("    - %s: Bus=%02X", scopeTypeName, scope->StartBusNumber);
                    for (UINT8 p = 0; p < pathLen; p++) {
                        UINT8 dev = pathPtr[p * 2];
                        UINT8 func = pathPtr[p * 2 + 1];
                        printf(" -> %02X:%X", dev, func);
                    }
                    printf("\n");

                    scopeOffset += scope->Length;
                }
            }

            drhdList.push_back(info);
        }

        offset += length;
    }

    return !drhdList.empty();
}

//=============================================================================
// DRHD Display
//=============================================================================

/**
 * @brief Display list of DRHD entries
 * @param drhdList Vector of DRHD_INFO structures
 */
void DisplayDrhdList(const std::vector<DRHD_INFO>& drhdList)
{
    printf("\n=== DRHD (DMA Remapping Hardware Units) ===\n");
    printf("%-5s %-8s %-18s %-6s %s\n",
           "Index", "Segment", "RegisterBase", "Flags", "Description");
    printf("%-5s %-8s %-18s %-6s %s\n",
           "-----", "--------", "------------------", "------", "--------------------");

    for (const auto& drhd : drhdList) {
        printf("%-5u %-8u 0x%016llX 0x%02X   %s\n",
               drhd.Index,
               drhd.Segment,
               (unsigned long long)drhd.RegisterBase,
               drhd.Flags,
               drhd.IncludesPciAll ? "INCLUDE_PCI_ALL" : "Specific devices");
    }
    printf("\n");
}

//=============================================================================
// Driver Communication
//=============================================================================

/**
 * @brief Send IOCTL to kernel driver and read VT-d registers
 * @param registerBase Physical address of VT-d MMIO registers
 * @param pSnapshot Output register snapshot
 * @return TRUE on success, FALSE on failure
 */
BOOL ReadVtdRegisters(UINT64 registerBase, PVTD_REGISTER_SNAPSHOT pSnapshot)
{
    // Open driver
    HANDLE hDevice = CreateFileW(
        VTD_WIN32_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hDevice == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) {
            printf("[ERROR] Driver not loaded. Please load IntelVtdCheck.sys first.\n");
        } else if (err == ERROR_ACCESS_DENIED) {
            printf("[ERROR] Access denied. Run as Administrator.\n");
        } else {
            printf("[ERROR] Failed to open driver: %lu\n", err);
        }
        return FALSE;
    }

    // Prepare request
    VTD_READ_REQUEST request = {0};
    request.RegisterBase = registerBase;

    // Send IOCTL
    VTD_REGISTER_SNAPSHOT snapshot = {0};
    DWORD bytesReturned = 0;

    BOOL success = DeviceIoControl(
        hDevice,
        IOCTL_VTD_READ_SNAPSHOT,
        &request,
        sizeof(request),
        &snapshot,
        sizeof(snapshot),
        &bytesReturned,
        NULL
    );

    CloseHandle(hDevice);

    if (!success) {
        printf("[ERROR] IOCTL failed: %lu\n", GetLastError());
        return FALSE;
    }

    if (snapshot.Status != 0) {
        printf("[ERROR] Driver returned error status: %lu\n", snapshot.Status);
        return FALSE;
    }

    *pSnapshot = snapshot;
    return TRUE;
}

/**
 * @brief Read physical memory via kernel driver
 * @param physAddr Physical address to read
 * @param size Number of bytes to read
 * @param buffer Output buffer
 * @return TRUE on success, FALSE on failure
 */
BOOL ReadPhysicalMemory(UINT64 physAddr, UINT32 size, PVOID buffer)
{
    if (size > VTD_MAX_PHYS_READ) {
        printf("[ERROR] Read size %u exceeds maximum %u\n", size, VTD_MAX_PHYS_READ);
        return FALSE;
    }

    HANDLE hDevice = CreateFileW(
        VTD_WIN32_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );

    if (hDevice == INVALID_HANDLE_VALUE) {
        printf("[ERROR] Failed to open driver: %lu\n", GetLastError());
        return FALSE;
    }

    VTD_READ_PHYS_REQUEST request = {0};
    request.PhysicalAddress = physAddr;
    request.Size = size;

    VTD_READ_PHYS_RESPONSE response = {0};
    DWORD bytesReturned = 0;

    BOOL success = DeviceIoControl(
        hDevice,
        IOCTL_VTD_READ_PHYSICAL,
        &request, sizeof(request),
        &response, sizeof(response),
        &bytesReturned, NULL
    );

    CloseHandle(hDevice);

    if (!success) {
        printf("[ERROR] ReadPhysical IOCTL failed: %lu\n", GetLastError());
        return FALSE;
    }

    if (response.Status != 0) {
        printf("[ERROR] ReadPhysical driver error: 0x%08X\n", response.Status);
        return FALSE;
    }

    memcpy(buffer, response.Data, response.BytesRead);
    return TRUE;
}

/**
 * @brief Look up VT-d mapping for a specific PCI device
 * @param rootTableAddr Physical address of Root Table (from RTADDR)
 * @param bus PCI Bus number
 * @param dev PCI Device number
 * @param func PCI Function number
 */
void LookupDeviceMapping(UINT64 rootTableAddr, UINT8 bus, UINT8 dev, UINT8 func)
{
    printf("\n=== Device Mapping Lookup: %02X:%02X.%X ===\n\n", bus, dev, func);

    // Root Table is 4KB, contains 256 Root Entries (one per bus)
    // Root Entry is 16 bytes (128 bits)
    UINT64 rteAddr = (rootTableAddr & VTD_ADDR_MASK) + (bus * sizeof(VTD_ROOT_ENTRY));

    printf("Root Table Base:     0x%016llX\n", (unsigned long long)(rootTableAddr & VTD_ADDR_MASK));
    printf("Root Entry Address:  0x%016llX (bus %u)\n", (unsigned long long)rteAddr, bus);

    // Read Root Table Entry
    VTD_ROOT_ENTRY rte = {0};
    if (!ReadPhysicalMemory(rteAddr, sizeof(VTD_ROOT_ENTRY), &rte)) {
        printf("[ERROR] Failed to read Root Table Entry\n");
        return;
    }

    printf("\nRoot Table Entry [%u]:\n", bus);
    printf("  Lo: 0x%016llX\n", (unsigned long long)rte.Lo);
    printf("  Hi: 0x%016llX\n", (unsigned long long)rte.Hi);
    printf("  Present: %s\n", (rte.Lo & 0x1) ? "Yes" : "No");

    if (!(rte.Lo & 0x1)) {
        printf("\n[!] Root Entry not present - no Context Table for bus %u\n", bus);
        return;
    }

    // Extract Context Table Pointer
    UINT64 ctxTableAddr = rte.Lo & VTD_ADDR_MASK;
    printf("  Context Table Ptr: 0x%016llX\n", (unsigned long long)ctxTableAddr);

    // Context Table is 4KB, contains 256 Context Entries (one per dev:func)
    // DevFunc index = (dev << 3) | func
    UINT8 devfn = (dev << 3) | func;
    UINT64 cteAddr = ctxTableAddr + (devfn * sizeof(VTD_CONTEXT_ENTRY));

    printf("\nContext Entry Address: 0x%016llX (devfn 0x%02X)\n",
           (unsigned long long)cteAddr, devfn);

    // Read Context Table Entry
    VTD_CONTEXT_ENTRY cte = {0};
    if (!ReadPhysicalMemory(cteAddr, sizeof(VTD_CONTEXT_ENTRY), &cte)) {
        printf("[ERROR] Failed to read Context Table Entry\n");
        return;
    }

    printf("\nContext Table Entry [%02X:%02X.%X]:\n", bus, dev, func);
    printf("  Lo: 0x%016llX\n", (unsigned long long)cte.Lo);
    printf("  Hi: 0x%016llX\n", (unsigned long long)cte.Hi);

    // Decode Context Entry
    BOOL present = (cte.Lo & VTD_CTX_LO_P) != 0;
    BOOL fpd = (cte.Lo & VTD_CTX_LO_FPD) != 0;
    UINT8 tt = (UINT8)((cte.Lo & VTD_CTX_LO_TT_MASK) >> VTD_CTX_LO_TT_SHIFT);
    UINT64 slptptr = cte.Lo & VTD_ADDR_MASK;

    UINT8 aw = (UINT8)(cte.Hi & VTD_CTX_HI_AW_MASK);
    UINT16 did = (UINT16)((cte.Hi & VTD_CTX_HI_DID_MASK) >> VTD_CTX_HI_DID_SHIFT);

    printf("  Present:           %s\n", present ? "Yes" : "No");
    printf("  Fault Proc Disable: %s\n", fpd ? "Yes" : "No");

    const char* ttStr[] = {"Untranslated only", "All requests", "Pass-through", "Reserved"};
    printf("  Translation Type:  %u (%s)\n", tt, ttStr[tt & 0x3]);

    const char* awStr[] = {"30-bit (2-level)", "39-bit (3-level)", "48-bit (4-level)", "57-bit (5-level)"};
    printf("  Address Width:     %u (%s)\n", aw, awStr[aw & 0x3]);
    printf("  Domain ID:         %u\n", did);
    printf("  Page Table Ptr:    0x%016llX\n", (unsigned long long)slptptr);

    if (!present) {
        printf("\n[!] Context Entry not present - device has no VT-d translation configured\n");
        return;
    }

    if (tt == VTD_CTX_TT_PASSTHROUGH) {
        printf("\n[*] Device is in pass-through mode (identity mapping)\n");
        return;
    }

    // Show first level of page table
    if (slptptr != 0 && aw > 0) {
        printf("\n--- Page Table Walk (first level) ---\n");

        // Read first 8 entries of the top-level page table
        VTD_PTE ptes[8] = {0};
        if (ReadPhysicalMemory(slptptr, sizeof(ptes), ptes)) {
            for (int i = 0; i < 8; i++) {
                if (ptes[i].Value != 0) {
                    BOOL r = (ptes[i].Value & VTD_PTE_R) != 0;
                    BOOL w = (ptes[i].Value & VTD_PTE_W) != 0;
                    BOOL sp = (ptes[i].Value & VTD_PTE_SP) != 0;
                    UINT64 addr = ptes[i].Value & VTD_ADDR_MASK;

                    printf("  [%d] 0x%016llX -> 0x%016llX %s%s%s\n",
                           i, (unsigned long long)ptes[i].Value,
                           (unsigned long long)addr,
                           r ? "R" : "-", w ? "W" : "-",
                           sp ? " (SuperPage)" : "");
                }
            }
        }
    }

    printf("\n");
}

//=============================================================================
// Register Display
//=============================================================================

/**
 * @brief Display decoded VT-d register snapshot
 * @param pSnapshot Pointer to register snapshot
 */
void DisplayRegisterSnapshot(const PVTD_REGISTER_SNAPSHOT pSnapshot)
{
    printf("\n=== VT-d Register Snapshot ===\n\n");

    // Version
    UINT32 major = (pSnapshot->Version >> 4) & 0xF;
    UINT32 minor = pSnapshot->Version & 0xF;
    printf("VER (Version):           0x%08X (v%u.%u)\n",
           pSnapshot->Version, major, minor);

    // Capability Register
    printf("\nCAP (Capability):        0x%016llX\n", (unsigned long long)pSnapshot->Capability);

    // ND: Number of Domains encoding (not a direct count!)
    // 000=16, 001=64, 010=256, 011=1K, 100=4K, 101=16K, 110=64K domains
    {
        UINT32 nd = VTD_CAP_ND(pSnapshot->Capability);
        const char* ndStr[] = {"16", "64", "256", "1K", "4K", "16K", "64K", "Reserved"};
        UINT32 ndBits[] = {4, 6, 8, 10, 12, 14, 16, 0};
        printf("  - ND (Num Domains):    %u -> %s domains (%u-bit domain-id)\n",
               nd, ndStr[nd & 0x7], ndBits[nd & 0x7]);
    }

    printf("  - AFL (Adv Fault Log): %s\n", VTD_CAP_AFL(pSnapshot->Capability) ? "Yes" : "No");
    printf("  - RWBF (Write-Buf Flush): %s\n", VTD_CAP_RWBF(pSnapshot->Capability) ? "Required" : "Not required");
    printf("  - CM (Caching Mode):   %s\n", VTD_CAP_CM(pSnapshot->Capability) ? "Yes" : "No");

    // SAGAW: Bitmask of supported AGAW values
    // Bit 1=39-bit/3-level, Bit 2=48-bit/4-level, Bit 3=57-bit/5-level
    printf("  - SAGAW (Guest Width): 0x%X\n", VTD_CAP_SAGAW(pSnapshot->Capability));
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x02) printf("    - 3-level (39-bit AGAW)\n");
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x04) printf("    - 4-level (48-bit AGAW)\n");
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x08) printf("    - 5-level (57-bit AGAW)\n");

    printf("  - MGAW (Max Address):  %u bits\n", VTD_CAP_MGAW(pSnapshot->Capability) + 1);
    printf("  - NFR (Fault Regs):    %u\n", VTD_CAP_NFR(pSnapshot->Capability));
    printf("  - SLLPS (Large Page):  0x%X\n", VTD_CAP_SLLPS(pSnapshot->Capability));
    if (VTD_CAP_SLLPS(pSnapshot->Capability) & 0x1) printf("    - 2MB pages\n");
    if (VTD_CAP_SLLPS(pSnapshot->Capability) & 0x2) printf("    - 1GB pages\n");
    printf("  - PSI (Page Sel Inv):  %s\n", VTD_CAP_PSI(pSnapshot->Capability) ? "Yes" : "No");

    // Extended Capability Register
    printf("\nECAP (Ext Capability):   0x%016llX\n", (unsigned long long)pSnapshot->ExtCapability);
    printf("  - C (Page-walk Coh):   %s\n", VTD_ECAP_C(pSnapshot->ExtCapability) ? "Yes" : "No");
    printf("  - QI (Queued Inv):     %s\n", VTD_ECAP_QI(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - DT (Device-TLB):     %s\n", VTD_ECAP_DT(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - IR (Interrupt Remap): %s\n", VTD_ECAP_IR(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - EIM (Ext Int Mode):  %s\n", VTD_ECAP_EIM(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - PT (Pass Through):   %s\n", VTD_ECAP_PT(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - SC (Snoop Control):  %s\n", VTD_ECAP_SC(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - IRO (IOTLB Offset):  0x%X (byte offset: 0x%X)\n",
           VTD_ECAP_IRO(pSnapshot->ExtCapability),
           VTD_ECAP_IRO(pSnapshot->ExtCapability) * 16);
    printf("  - NEST (Nested Trans): %s\n", VTD_ECAP_NEST(pSnapshot->ExtCapability) ? "Supported" : "No");
    printf("  - PRS (Page Request):  %s\n", VTD_ECAP_PRS(pSnapshot->ExtCapability) ? "Supported" : "No");

    // Global Status Register
    printf("\nGSTS (Global Status):    0x%08X\n", pSnapshot->GlobalStatus);
    printf("  - TES (Translation):   %s\n",
           (pSnapshot->GlobalStatus & VTD_GSTS_TES) ? "ENABLED" : "Disabled");
    printf("  - RTPS (Root Table):   %s\n",
           (pSnapshot->GlobalStatus & VTD_GSTS_RTPS) ? "Set" : "Not set");
    printf("  - QIES (Queued Inv):   %s\n",
           (pSnapshot->GlobalStatus & VTD_GSTS_QIES) ? "Enabled" : "Disabled");
    printf("  - IRES (Int Remap):    %s\n",
           (pSnapshot->GlobalStatus & VTD_GSTS_IRES) ? "Enabled" : "Disabled");

    // Root Table Address
    printf("\nRTADDR (Root Table):     0x%016llX\n", (unsigned long long)pSnapshot->RootTableAddr);
    printf("  - Physical Address:    0x%016llX\n",
           (unsigned long long)(pSnapshot->RootTableAddr & 0xFFFFFFFFFFFFF000ULL));

    // Fault Status
    printf("\nFSTS (Fault Status):     0x%08X\n", pSnapshot->FaultStatus);
    if (pSnapshot->FaultStatus & VTD_FSTS_PFO)
        printf("  - PFO: Primary Fault Overflow!\n");
    if (pSnapshot->FaultStatus & VTD_FSTS_PPF)
        printf("  - PPF: Primary Pending Fault!\n");
    if (pSnapshot->FaultStatus & VTD_FSTS_IQE)
        printf("  - IQE: Invalidation Queue Error!\n");
    if (pSnapshot->FaultStatus & VTD_FSTS_ICE)
        printf("  - ICE: Invalidation Completion Error!\n");
    if (pSnapshot->FaultStatus & VTD_FSTS_ITE)
        printf("  - ITE: Invalidation Timeout Error!\n");
    if (pSnapshot->FaultStatus == 0)
        printf("  (No faults)\n");

    // Invalidation Queue
    printf("\nInvalidation Queue:\n");
    printf("  - IQA (Address):       0x%016llX\n", (unsigned long long)pSnapshot->InvalidationQueueAddr);
    printf("  - IQH (Head):          0x%016llX\n", (unsigned long long)pSnapshot->InvalidationQueueHead);
    printf("  - IQT (Tail):          0x%016llX\n", (unsigned long long)pSnapshot->InvalidationQueueTail);
    printf("  - ICS (Comp Status):   0x%08X\n", pSnapshot->InvalidationCompStatus);

    printf("\n");
}

//=============================================================================
// Main Entry Point
//=============================================================================

int main(int argc, char* argv[])
{
    printf("Intel VT-d Check Tool\n");
    printf("=====================\n");
    printf("For authorized security research only.\n\n");

    // Get DMAR table
    printf("[*] Retrieving DMAR ACPI table...\n");
    PUCHAR dmarData = NULL;
    DWORD dmarSize = 0;

    if (!GetDmarTable(&dmarData, &dmarSize)) {
        printf("\n[!] Failed to retrieve DMAR table.\n");
        printf("    Possible reasons:\n");
        printf("    - Intel VT-d is not supported/enabled in BIOS\n");
        printf("    - Running in a VM without VT-d passthrough\n");
        printf("    - Insufficient privileges (run as Administrator)\n");
        return 1;
    }

    printf("[+] DMAR table retrieved: %lu bytes\n", dmarSize);

    // Parse DMAR table
    std::vector<DRHD_INFO> drhdList;
    if (!ParseDmarTable(dmarData, dmarSize, drhdList)) {
        printf("\n[!] No DRHD entries found in DMAR table.\n");
        free(dmarData);
        return 1;
    }

    printf("[+] Found %zu DRHD entries\n", drhdList.size());

    // Display DRHD list
    DisplayDrhdList(drhdList);

    // Free DMAR data (no longer needed)
    free(dmarData);
    dmarData = NULL;

    // Select DRHD
    UINT32 selectedIndex = 0;
    if (drhdList.size() > 1) {
        printf("Enter DRHD index to query (0-%zu): ", drhdList.size() - 1);
        if (scanf_s("%u", &selectedIndex) != 1 || selectedIndex >= drhdList.size()) {
            printf("[!] Invalid selection, using index 0\n");
            selectedIndex = 0;
        }
    }

    const DRHD_INFO& selectedDrhd = drhdList[selectedIndex];
    printf("\n[*] Selected DRHD %u: Segment=%u, RegisterBase=0x%016llX\n",
           selectedDrhd.Index, selectedDrhd.Segment,
           (unsigned long long)selectedDrhd.RegisterBase);

    // Query driver for register snapshot
    printf("[*] Querying kernel driver for VT-d registers...\n");

    VTD_REGISTER_SNAPSHOT snapshot = {0};
    if (!ReadVtdRegisters(selectedDrhd.RegisterBase, &snapshot)) {
        printf("\n[!] Failed to read VT-d registers via driver.\n");
        printf("    Make sure IntelVtdCheck.sys is loaded:\n");
        printf("    > sc create IntelVtdCheck type= kernel binPath= <path>\\IntelVtdCheck.sys\n");
        printf("    > sc start IntelVtdCheck\n");
        return 1;
    }

    // Display register snapshot
    DisplayRegisterSnapshot(&snapshot);

    // Check if translation is enabled and we have a root table
    if ((snapshot.GlobalStatus & VTD_GSTS_TES) && snapshot.RootTableAddr != 0) {
        printf("\n[?] Look up a specific device's VT-d mapping? (y/n): ");
        char choice = 0;
        scanf_s(" %c", &choice, 1);

        if (choice == 'y' || choice == 'Y') {
            UINT32 bus = 0, dev = 0, func = 0;
            printf("Enter PCI address (Bus Dev Func in hex, e.g., 03 00 0): ");
            if (scanf_s("%x %x %x", &bus, &dev, &func) == 3) {
                if (bus > 255 || dev > 31 || func > 7) {
                    printf("[!] Invalid BDF values\n");
                } else {
                    LookupDeviceMapping(snapshot.RootTableAddr,
                                       (UINT8)bus, (UINT8)dev, (UINT8)func);
                }
            } else {
                printf("[!] Invalid input format\n");
            }
        }
    }

    printf("[+] Done.\n");
    return 0;
}
