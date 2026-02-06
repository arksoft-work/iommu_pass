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

//=============================================================================
// Page Table Walking - Full Accessible Range Enumeration
//=============================================================================

// Structure to track an accessible memory range
typedef struct _MEM_RANGE {
    UINT64 Start;
    UINT64 End;         // Exclusive (Start + Size)
    BOOL   Read;
    BOOL   Write;
} MEM_RANGE;

// Maximum ranges to track (should be enough for most configurations)
#define MAX_MEM_RANGES 4096

/**
 * @brief Walk Intel VT-d second-level page tables and enumerate all accessible ranges
 *
 * For 48-bit addressing (AGAW=2, 4-level page tables):
 *   Level 4 (PML4): 512 entries, each covers 512 GB (index bits 47:39)
 *   Level 3 (PDPT): 512 entries, each covers 1 GB   (index bits 38:30) - can have 1GB large pages
 *   Level 2 (PD):   512 entries, each covers 2 MB   (index bits 29:21) - can have 2MB large pages
 *   Level 1 (PT):   512 entries, each covers 4 KB   (index bits 20:12)
 *
 * @param pageTableRoot Physical address of PML4 table
 * @param agaw Address Width (1=39-bit/3-level, 2=48-bit/4-level, 3=57-bit/5-level)
 * @param ranges Output array of accessible ranges
 * @param maxRanges Maximum number of ranges
 * @param rangeCount Output: actual number of ranges found
 * @return TRUE on success
 */
BOOL WalkPageTables(UINT64 pageTableRoot, UINT8 agaw, MEM_RANGE* ranges, UINT32 maxRanges, UINT32* rangeCount)
{
    *rangeCount = 0;

    if (pageTableRoot == 0) {
        printf("[!] Page table root is NULL\n");
        return FALSE;
    }

    // Currently only support 48-bit (4-level) page tables
    if (agaw != 2) {
        printf("[!] Only 48-bit AGAW (4-level) is currently supported, got AGAW=%u\n", agaw);
        // For AGAW=1 (39-bit), we'd skip PML4 and start at PDPT
        // For AGAW=3 (57-bit), we'd add PML5 level
        return FALSE;
    }

    printf("\n=== Full Page Table Walk ===\n");
    printf("PML4 Base: 0x%016llX\n", (unsigned long long)pageTableRoot);
    printf("Walking all levels (this may take a moment)...\n\n");

    // Size constants
    const UINT64 SIZE_4KB  = 0x1000ULL;
    const UINT64 SIZE_2MB  = 0x200000ULL;
    const UINT64 SIZE_1GB  = 0x40000000ULL;
    const UINT64 SIZE_512GB = 0x8000000000ULL;

    UINT64 totalAccessible = 0;
    UINT64 totalReadOnly = 0;
    UINT32 numRanges = 0;

    // Track current contiguous range for coalescing
    UINT64 currentRangeStart = 0;
    UINT64 currentRangeEnd = 0;
    BOOL   currentRangeR = FALSE;
    BOOL   currentRangeW = FALSE;
    BOOL   inRange = FALSE;

    // Lambda-like helper to flush current range
    auto flushRange = [&]() {
        if (inRange && numRanges < maxRanges) {
            ranges[numRanges].Start = currentRangeStart;
            ranges[numRanges].End = currentRangeEnd;
            ranges[numRanges].Read = currentRangeR;
            ranges[numRanges].Write = currentRangeW;
            numRanges++;
        }
        inRange = FALSE;
    };

    auto addRange = [&](UINT64 start, UINT64 size, BOOL r, BOOL w) {
        UINT64 end = start + size;

        // Try to coalesce with current range
        if (inRange && start == currentRangeEnd && r == currentRangeR && w == currentRangeW) {
            currentRangeEnd = end;
        } else {
            flushRange();
            currentRangeStart = start;
            currentRangeEnd = end;
            currentRangeR = r;
            currentRangeW = w;
            inRange = TRUE;
        }

        totalAccessible += size;
        if (r && !w) totalReadOnly += size;
    };

    // Read PML4 table (Level 4)
    VTD_PTE pml4[512] = {0};
    if (!ReadPhysicalMemory(pageTableRoot, sizeof(pml4), pml4)) {
        printf("[ERROR] Failed to read PML4 table at 0x%016llX\n", (unsigned long long)pageTableRoot);
        return FALSE;
    }

    // Walk PML4 entries
    for (int pml4Idx = 0; pml4Idx < 512; pml4Idx++) {
        if (!(pml4[pml4Idx].Value & VTD_PTE_R)) continue;  // Not present/readable

        UINT64 pml4Base = (UINT64)pml4Idx * SIZE_512GB;
        UINT64 pdptAddr = pml4[pml4Idx].Value & VTD_ADDR_MASK;

        // Read PDPT table (Level 3)
        VTD_PTE pdpt[512] = {0};
        if (!ReadPhysicalMemory(pdptAddr, sizeof(pdpt), pdpt)) {
            printf("[WARNING] Failed to read PDPT at 0x%016llX (PML4[%d])\n",
                   (unsigned long long)pdptAddr, pml4Idx);
            continue;
        }

        for (int pdptIdx = 0; pdptIdx < 512; pdptIdx++) {
            if (!(pdpt[pdptIdx].Value & VTD_PTE_R)) continue;

            UINT64 pdptBase = pml4Base + (UINT64)pdptIdx * SIZE_1GB;
            BOOL pdptR = (pdpt[pdptIdx].Value & VTD_PTE_R) != 0;
            BOOL pdptW = (pdpt[pdptIdx].Value & VTD_PTE_W) != 0;

            // Check for 1GB large page
            if (pdpt[pdptIdx].Value & VTD_PTE_SP) {
                UINT64 physAddr = pdpt[pdptIdx].Value & 0xFFFFFFC0000000ULL;  // 1GB aligned
                addRange(physAddr, SIZE_1GB, pdptR, pdptW);
                continue;
            }

            UINT64 pdAddr = pdpt[pdptIdx].Value & VTD_ADDR_MASK;

            // Read PD table (Level 2)
            VTD_PTE pd[512] = {0};
            if (!ReadPhysicalMemory(pdAddr, sizeof(pd), pd)) {
                continue;
            }

            for (int pdIdx = 0; pdIdx < 512; pdIdx++) {
                if (!(pd[pdIdx].Value & VTD_PTE_R)) continue;

                UINT64 pdBase = pdptBase + (UINT64)pdIdx * SIZE_2MB;
                BOOL pdR = (pd[pdIdx].Value & VTD_PTE_R) != 0;
                BOOL pdW = (pd[pdIdx].Value & VTD_PTE_W) != 0;

                // Check for 2MB large page
                if (pd[pdIdx].Value & VTD_PTE_SP) {
                    UINT64 physAddr = pd[pdIdx].Value & 0xFFFFFFFFE00000ULL;  // 2MB aligned
                    addRange(physAddr, SIZE_2MB, pdR, pdW);
                    continue;
                }

                UINT64 ptAddr = pd[pdIdx].Value & VTD_ADDR_MASK;

                // Read PT table (Level 1)
                VTD_PTE pt[512] = {0};
                if (!ReadPhysicalMemory(ptAddr, sizeof(pt), pt)) {
                    continue;
                }

                for (int ptIdx = 0; ptIdx < 512; ptIdx++) {
                    if (!(pt[ptIdx].Value & VTD_PTE_R)) continue;

                    UINT64 physAddr = pt[ptIdx].Value & VTD_ADDR_MASK;
                    BOOL ptR = (pt[ptIdx].Value & VTD_PTE_R) != 0;
                    BOOL ptW = (pt[ptIdx].Value & VTD_PTE_W) != 0;

                    addRange(physAddr, SIZE_4KB, ptR, ptW);
                }
            }
        }
    }

    // Flush final range
    flushRange();

    *rangeCount = numRanges;

    // Print summary
    printf("\n=== Accessible Memory Ranges ===\n");
    printf("%-20s %-20s %-12s %s\n", "Start", "End", "Size", "Perms");
    printf("%-20s %-20s %-12s %s\n", "--------------------", "--------------------", "------------", "-----");

    for (UINT32 i = 0; i < numRanges && i < 50; i++) {  // Show first 50 ranges
        UINT64 size = ranges[i].End - ranges[i].Start;
        const char* sizeUnit = "B";
        double sizeVal = (double)size;

        if (size >= 0x40000000) { sizeVal = size / (double)0x40000000; sizeUnit = "GB"; }
        else if (size >= 0x100000) { sizeVal = size / (double)0x100000; sizeUnit = "MB"; }
        else if (size >= 0x400) { sizeVal = size / (double)0x400; sizeUnit = "KB"; }

        printf("0x%016llX - 0x%016llX %8.1f %-2s %s%s\n",
               (unsigned long long)ranges[i].Start,
               (unsigned long long)(ranges[i].End - 1),
               sizeVal, sizeUnit,
               ranges[i].Read ? "R" : "-",
               ranges[i].Write ? "W" : "-");
    }

    if (numRanges > 50) {
        printf("... and %u more ranges\n", numRanges - 50);
    }

    // Print totals
    printf("\n=== Summary ===\n");
    printf("Total ranges:     %u\n", numRanges);

    double totalGB = totalAccessible / (double)SIZE_1GB;
    double roGB = totalReadOnly / (double)SIZE_1GB;
    double rwGB = (totalAccessible - totalReadOnly) / (double)SIZE_1GB;

    printf("Total accessible: %.2f GB (0x%llX bytes)\n", totalGB, (unsigned long long)totalAccessible);
    printf("  Read-Write:     %.2f GB\n", rwGB);
    printf("  Read-Only:      %.2f GB\n", roGB);

    // Check if this looks like identity mapping
    if (numRanges > 0) {
        BOOL looksLikeIdentity = TRUE;
        for (UINT32 i = 0; i < numRanges && looksLikeIdentity; i++) {
            // For identity mapping, the IOVA should equal the physical address
            // In our walk, we're treating the index as IOVA, so we check if
            // the ranges are contiguous and start from 0
            // This is a simplified check - true identity mapping check would need IOVA tracking
        }

        // Simple heuristic: if we have very few ranges covering large contiguous space
        if (numRanges <= 4 && totalAccessible >= 0x100000000ULL) {  // >= 4GB
            printf("\n[*] This appears to be an IDENTITY MAPPING (IOVA = Physical Address)\n");
            printf("    Device can access %.2f GB of physical memory directly.\n", totalGB);
        }
    }

    return TRUE;
}

/**
 * @brief Check if page tables provide full access to system RAM
 * @param pageTableRoot Physical address of PML4 table
 * @param agaw Address Width
 * @param expectedRamGB Expected system RAM in GB
 */
void CheckFullAccess(UINT64 pageTableRoot, UINT8 agaw, UINT32 expectedRamGB)
{
    MEM_RANGE* ranges = (MEM_RANGE*)malloc(MAX_MEM_RANGES * sizeof(MEM_RANGE));
    if (!ranges) {
        printf("[ERROR] Failed to allocate range buffer\n");
        return;
    }

    UINT32 rangeCount = 0;
    if (WalkPageTables(pageTableRoot, agaw, ranges, MAX_MEM_RANGES, &rangeCount)) {
        // Calculate total RW access
        UINT64 totalRW = 0;
        for (UINT32 i = 0; i < rangeCount; i++) {
            if (ranges[i].Read && ranges[i].Write) {
                totalRW += ranges[i].End - ranges[i].Start;
            }
        }

        UINT64 expectedBytes = (UINT64)expectedRamGB * 0x40000000ULL;
        double coverage = (totalRW * 100.0) / expectedBytes;

        printf("\n=== Full Access Check ===\n");
        printf("Expected RAM:     %u GB\n", expectedRamGB);
        printf("Accessible (RW):  %.2f GB\n", totalRW / (double)0x40000000);
        printf("Coverage:         %.1f%%\n", coverage);

        if (coverage >= 99.0) {
            printf("\n[+] FULL ACCESS: Device has R/W access to essentially all system RAM!\n");
        } else if (coverage >= 90.0) {
            printf("\n[*] NEAR-FULL ACCESS: Device has R/W access to most system RAM (%.1f%%)\n", coverage);
        } else if (coverage >= 50.0) {
            printf("\n[*] PARTIAL ACCESS: Device has R/W access to some system RAM (%.1f%%)\n", coverage);
        } else {
            printf("\n[-] LIMITED ACCESS: Device has restricted memory access (%.1f%%)\n", coverage);
        }
    }

    free(ranges);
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

    // Intel VT-d Legacy Context-Entry Translation Type (T) at bits 3:2:
    //   0 (00b): Second-level translation only (uses SLPTPTR)
    //   1 (01b): Device-TLB support (reserved if ECAP.DT=0)
    //   2 (10b): Pass-through (reserved if ECAP.PT=0)
    //   3 (11b): Reserved
    const char* ttStr[] = {"Second-level (SLPTPTR)", "Device-TLB", "Pass-through", "Reserved"};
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

    // TT=0 or TT=1: both use SLPTPTR for second-level translation
    // TT=0: untranslated requests only (standard second-level)
    // TT=1: untranslated + translated requests (Device-TLB, reserved if ECAP.DT=0)
    if ((tt == VTD_CTX_TT_UNTRANSLATED || tt == VTD_CTX_TT_ALL) && slptptr != 0) {
        printf("\n[*] Device uses second-level translation (TT=%u)\n", tt);
        printf("    Walking page tables to enumerate accessible memory...\n");

        // Ask user for expected RAM size for coverage calculation
        printf("\n[?] Enter expected system RAM size in GB (e.g., 32): ");
        UINT32 expectedRamGB = 32;
        scanf_s("%u", &expectedRamGB);
        if (expectedRamGB == 0 || expectedRamGB > 1024) {
            expectedRamGB = 32;
            printf("    Using default: %u GB\n", expectedRamGB);
        }

        // Perform full page table walk
        CheckFullAccess(slptptr, aw, expectedRamGB);
    } else if (slptptr == 0 && tt != VTD_CTX_TT_PASSTHROUGH) {
        printf("\n[!] Page Table Pointer is NULL - no translation tables configured!\n");
        printf("    Device DMA requests may fault or be blocked.\n");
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
// JSON Export for DMAReaper
//=============================================================================

/**
 * @brief Export VT-d configuration to JSON file for DMAReaper consumption
 *
 * Outputs all information needed to correctly build page tables:
 * - SAGAW (valid AW values), MGAW (max address), SLLPS (large page support)
 * - ECAP.C (page-walk coherency), CAP.RWBF (write-buffer flush)
 * - Current CTE (DID, TT, AW to preserve/match)
 * - Invalidation queue state (for cache invalidation)
 *
 * @param filename Output JSON file path
 * @param haw Host Address Width from DMAR table
 * @param drhd Selected DRHD info
 * @param snapshot VT-d register snapshot
 * @param bus Target PCI bus
 * @param dev Target PCI device
 * @param func Target PCI function
 * @return TRUE on success
 */
BOOL ExportVtdConfig(
    const char* filename,
    UINT8 haw,
    const DRHD_INFO* drhd,
    const VTD_REGISTER_SNAPSHOT* snapshot,
    UINT8 bus, UINT8 dev, UINT8 func)
{
    // Read RTE for target bus
    UINT64 rootTableBase = snapshot->RootTableAddr & VTD_ADDR_MASK;
    UINT64 rteAddr = rootTableBase + (bus * sizeof(VTD_ROOT_ENTRY));

    VTD_ROOT_ENTRY rte = {0};
    if (!ReadPhysicalMemory(rteAddr, sizeof(VTD_ROOT_ENTRY), &rte)) {
        printf("[ERROR] Failed to read Root Table Entry for bus %u\n", bus);
        return FALSE;
    }

    BOOL rtePresent = (rte.Lo & 0x1) != 0;
    UINT64 ctxTablePtr = rte.Lo & VTD_ADDR_MASK;

    // Read CTE for target device
    VTD_CONTEXT_ENTRY cte = {0};
    BOOL cteRead = FALSE;
    if (rtePresent && ctxTablePtr != 0) {
        UINT8 devfn = (dev << 3) | func;
        UINT64 cteAddr = ctxTablePtr + (devfn * sizeof(VTD_CONTEXT_ENTRY));
        cteRead = ReadPhysicalMemory(cteAddr, sizeof(VTD_CONTEXT_ENTRY), &cte);
    }

    // Decode CTE fields
    BOOL ctePresent = (cte.Lo & VTD_CTX_LO_P) != 0;
    UINT8 tt = (UINT8)((cte.Lo & VTD_CTX_LO_TT_MASK) >> VTD_CTX_LO_TT_SHIFT);
    UINT8 aw = (UINT8)(cte.Hi & VTD_CTX_HI_AW_MASK);
    UINT16 did = (UINT16)((cte.Hi & VTD_CTX_HI_DID_MASK) >> VTD_CTX_HI_DID_SHIFT);
    UINT64 slptptr = cte.Lo & VTD_ADDR_MASK;

    // Decode CAP fields
    UINT32 sagaw = VTD_CAP_SAGAW(snapshot->Capability);
    UINT32 mgaw = VTD_CAP_MGAW(snapshot->Capability) + 1;  // Stored as N-1
    UINT32 sllps = VTD_CAP_SLLPS(snapshot->Capability);
    UINT32 nd = VTD_CAP_ND(snapshot->Capability);
    const UINT32 ndDomains[] = {16, 64, 256, 1024, 4096, 16384, 65536, 0};

    // Decode ECAP fields
    UINT32 iro = VTD_ECAP_IRO(snapshot->ExtCapability);

    // Write JSON
    FILE* f = fopen(filename, "w");
    if (!f) {
        printf("[ERROR] Failed to open %s for writing\n", filename);
        return FALSE;
    }

    fprintf(f, "{\n");

    // DMAR section
    fprintf(f, "  \"dmar\": {\n");
    fprintf(f, "    \"hostAddressWidth\": %u\n", haw);
    fprintf(f, "  },\n");

    // DRHD section
    fprintf(f, "  \"drhd\": {\n");
    fprintf(f, "    \"segment\": %u,\n", drhd->Segment);
    fprintf(f, "    \"registerBase\": \"0x%016llX\",\n", (unsigned long long)drhd->RegisterBase);
    fprintf(f, "    \"includesPciAll\": %s\n", drhd->IncludesPciAll ? "true" : "false");
    fprintf(f, "  },\n");

    // Raw registers section
    fprintf(f, "  \"registers\": {\n");
    fprintf(f, "    \"version\": \"0x%08X\",\n", snapshot->Version);
    fprintf(f, "    \"capability\": \"0x%016llX\",\n", (unsigned long long)snapshot->Capability);
    fprintf(f, "    \"extCapability\": \"0x%016llX\",\n", (unsigned long long)snapshot->ExtCapability);
    fprintf(f, "    \"globalStatus\": \"0x%08X\",\n", snapshot->GlobalStatus);
    fprintf(f, "    \"rootTableAddr\": \"0x%016llX\",\n", (unsigned long long)snapshot->RootTableAddr);
    fprintf(f, "    \"faultStatus\": \"0x%08X\",\n", snapshot->FaultStatus);
    fprintf(f, "    \"iqAddr\": \"0x%016llX\",\n", (unsigned long long)snapshot->InvalidationQueueAddr);
    fprintf(f, "    \"iqHead\": \"0x%016llX\",\n", (unsigned long long)snapshot->InvalidationQueueHead);
    fprintf(f, "    \"iqTail\": \"0x%016llX\"\n", (unsigned long long)snapshot->InvalidationQueueTail);
    fprintf(f, "  },\n");

    // Decoded capabilities section (what DMAReaper needs)
    fprintf(f, "  \"capabilities\": {\n");
    fprintf(f, "    \"sagaw\": %u,\n", sagaw);
    fprintf(f, "    \"sagaw_39bit\": %s,\n", (sagaw & 0x02) ? "true" : "false");
    fprintf(f, "    \"sagaw_48bit\": %s,\n", (sagaw & 0x04) ? "true" : "false");
    fprintf(f, "    \"sagaw_57bit\": %s,\n", (sagaw & 0x08) ? "true" : "false");
    fprintf(f, "    \"mgaw\": %u,\n", mgaw);
    fprintf(f, "    \"sllps\": %u,\n", sllps);
    fprintf(f, "    \"sllps_2mb\": %s,\n", (sllps & 0x1) ? "true" : "false");
    fprintf(f, "    \"sllps_1gb\": %s,\n", (sllps & 0x2) ? "true" : "false");
    fprintf(f, "    \"nd\": %u,\n", nd);
    fprintf(f, "    \"maxDomains\": %u,\n", ndDomains[nd & 0x7]);
    fprintf(f, "    \"rwbf\": %s,\n", VTD_CAP_RWBF(snapshot->Capability) ? "true" : "false");
    fprintf(f, "    \"cm\": %s,\n", VTD_CAP_CM(snapshot->Capability) ? "true" : "false");
    fprintf(f, "    \"pageWalkCoherency\": %s,\n", VTD_ECAP_C(snapshot->ExtCapability) ? "true" : "false");
    fprintf(f, "    \"queuedInvalidation\": %s,\n", VTD_ECAP_QI(snapshot->ExtCapability) ? "true" : "false");
    fprintf(f, "    \"deviceTlb\": %s,\n", VTD_ECAP_DT(snapshot->ExtCapability) ? "true" : "false");
    fprintf(f, "    \"passThrough\": %s,\n", VTD_ECAP_PT(snapshot->ExtCapability) ? "true" : "false");
    fprintf(f, "    \"iotlbRegOffset\": %u\n", iro * 16);
    fprintf(f, "  },\n");

    // Device section
    fprintf(f, "  \"device\": {\n");
    fprintf(f, "    \"bus\": %u,\n", bus);
    fprintf(f, "    \"dev\": %u,\n", dev);
    fprintf(f, "    \"func\": %u,\n", func);
    fprintf(f, "    \"rte\": {\n");
    fprintf(f, "      \"lo\": \"0x%016llX\",\n", (unsigned long long)rte.Lo);
    fprintf(f, "      \"hi\": \"0x%016llX\",\n", (unsigned long long)rte.Hi);
    fprintf(f, "      \"present\": %s,\n", rtePresent ? "true" : "false");
    fprintf(f, "      \"contextTablePtr\": \"0x%016llX\"\n", (unsigned long long)ctxTablePtr);
    fprintf(f, "    },\n");
    fprintf(f, "    \"cte\": {\n");
    fprintf(f, "      \"lo\": \"0x%016llX\",\n", (unsigned long long)cte.Lo);
    fprintf(f, "      \"hi\": \"0x%016llX\",\n", (unsigned long long)cte.Hi);
    fprintf(f, "      \"present\": %s,\n", ctePresent ? "true" : "false");
    fprintf(f, "      \"translationType\": %u,\n", tt);
    fprintf(f, "      \"addressWidth\": %u,\n", aw);
    fprintf(f, "      \"domainId\": %u,\n", did);
    fprintf(f, "      \"pageTablePtr\": \"0x%016llX\"\n", (unsigned long long)slptptr);
    fprintf(f, "    }\n");
    fprintf(f, "  }\n");

    fprintf(f, "}\n");
    fclose(f);

    printf("[+] VT-d config exported to: %s\n", filename);
    return TRUE;
}

//=============================================================================
// Main Entry Point
//=============================================================================

int main(int argc, char* argv[])
{
    printf("Intel VT-d Check Tool\n");
    printf("=====================\n");
    printf("For authorized security research only.\n\n");

    // Check for --export mode: IntelVtdCheck.exe --export <bus_hex> <dev_hex> <func_hex>
    BOOL exportMode = FALSE;
    UINT32 exportBus = 0, exportDev = 0, exportFunc = 0;

    if (argc >= 5 && strcmp(argv[1], "--export") == 0) {
        exportBus = strtoul(argv[2], NULL, 16);
        exportDev = strtoul(argv[3], NULL, 16);
        exportFunc = strtoul(argv[4], NULL, 16);

        if (exportBus > 255 || exportDev > 31 || exportFunc > 7) {
            printf("[ERROR] Invalid BDF: %X:%X.%X (max FF:1F.7)\n",
                   exportBus, exportDev, exportFunc);
            return 1;
        }

        exportMode = TRUE;
        printf("[*] Export mode: device %02X:%02X.%X -> vtd_config.json\n\n",
               exportBus, exportDev, exportFunc);
    } else if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        printf("Usage:\n");
        printf("  IntelVtdCheck.exe                          Interactive mode\n");
        printf("  IntelVtdCheck.exe --export <bus> <dev> <func>  Export to vtd_config.json\n");
        printf("                                             (BDF in hex, e.g., 04 00 0)\n");
        return 0;
    }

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

    // Extract Host Address Width from DMAR header before parsing
    // (ParseDmarTable prints it but doesn't return it)
    UINT8 hostAddressWidth = 0;
    if (dmarSize >= sizeof(DMAR_HEADER)) {
        const PDMAR_HEADER dmarHeader = (PDMAR_HEADER)dmarData;
        hostAddressWidth = dmarHeader->HostAddressWidth + 1;  // Stored as N-1
    }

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
    if (exportMode) {
        // Auto-select: prefer INCLUDE_PCI_ALL DRHD
        for (UINT32 i = 0; i < (UINT32)drhdList.size(); i++) {
            if (drhdList[i].IncludesPciAll) {
                selectedIndex = i;
                break;
            }
        }
        printf("[*] Auto-selected DRHD %u (INCLUDE_PCI_ALL)\n", selectedIndex);
    } else if (drhdList.size() > 1) {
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

    // Export mode: write JSON and exit
    if (exportMode) {
        if (!(snapshot.GlobalStatus & VTD_GSTS_TES) || snapshot.RootTableAddr == 0) {
            printf("[ERROR] VT-d translation not enabled or no root table\n");
            return 1;
        }

        if (!ExportVtdConfig("vtd_config.json", hostAddressWidth, &selectedDrhd,
                             &snapshot, (UINT8)exportBus, (UINT8)exportDev, (UINT8)exportFunc)) {
            return 1;
        }

        printf("[+] Done.\n");
        return 0;
    }

    // Interactive mode: device lookup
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
