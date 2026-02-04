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

    // Allocate buffer
    PUCHAR buffer = (PUCHAR)malloc(size);
    if (!buffer) {
        printf("[ERROR] Failed to allocate %lu bytes for DMAR table\n", size);
        return FALSE;
    }

    // Second call to get actual data
    DWORD actualSize = GetSystemFirmwareTable(ACPI_SIG, DMAR_SIG, buffer, size);
    if (actualSize == 0 || actualSize != size) {
        printf("[ERROR] GetSystemFirmwareTable failed (data read): %lu\n", GetLastError());
        free(buffer);
        return FALSE;
    }

    *ppData = buffer;
    *pSize = size;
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

    // Validate length
    if (dmarHeader->Header.Length != dmarSize || dmarHeader->Header.Length > 0x10000) {
        printf("[ERROR] Invalid DMAR length: header=%u, actual=%lu\n",
               dmarHeader->Header.Length, dmarSize);
        return FALSE;
    }

    // Validate checksum
    if (!ValidateAcpiChecksum(dmarData, dmarSize)) {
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

    // Parse remapping structures
    DWORD offset = sizeof(DMAR_HEADER);
    UINT32 drhdIndex = 0;

    while (offset + 4 <= dmarSize) {
        const PUCHAR structPtr = dmarData + offset;
        UINT16 type = *(PUINT16)(structPtr);
        UINT16 length = *(PUINT16)(structPtr + 2);

        // Validate structure length
        if (length < 4 || offset + length > dmarSize) {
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
    printf("  - ND (Num Domains):    %u\n", VTD_CAP_ND(pSnapshot->Capability));
    printf("  - AFL (Adv Fault Log): %s\n", VTD_CAP_AFL(pSnapshot->Capability) ? "Yes" : "No");
    printf("  - RWBF (Write-Buf Flush): %s\n", VTD_CAP_RWBF(pSnapshot->Capability) ? "Required" : "Not required");
    printf("  - CM (Caching Mode):   %s\n", VTD_CAP_CM(pSnapshot->Capability) ? "Yes" : "No");
    printf("  - SAGAW (Guest Width): 0x%X\n", VTD_CAP_SAGAW(pSnapshot->Capability));
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x04) printf("    - 3-level (39-bit)\n");
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x08) printf("    - 4-level (48-bit)\n");
    if (VTD_CAP_SAGAW(pSnapshot->Capability) & 0x10) printf("    - 5-level (57-bit)\n");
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

    printf("[+] Done.\n");
    return 0;
}
