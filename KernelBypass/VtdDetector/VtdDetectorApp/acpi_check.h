/**
 * @file acpi_check.h
 * @brief ACPI-based VT-d detection functions (usermode)
 */

#pragma once

#include <Windows.h>
#include "../../Common/acpi_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Check if DMAR table exists via EnumSystemFirmwareTables
 * @return TRUE if DMAR table found
 */
BOOL AcpiCheckDmarPresent(void);

/**
 * Read DMAR table via GetSystemFirmwareTable
 * @param buffer Output buffer for DMAR data
 * @param bufferSize Size of buffer
 * @return Actual size read, 0 on failure
 */
UINT32 AcpiReadDmarTable(PVOID buffer, UINT32 bufferSize);

/**
 * Parse DMAR table and extract key information
 * @param dmarData Pointer to DMAR table data
 * @param dataSize Size of DMAR data
 * @param hostAddressWidth Output: host address width
 * @param flags Output: DMAR flags
 * @param drhdCount Output: number of DRHD entries
 * @return TRUE on success
 */
BOOL AcpiParseDmarInfo(
    const PVOID dmarData,
    UINT32 dataSize,
    PUINT8 hostAddressWidth,
    PUINT8 flags,
    PUINT32 drhdCount
);

/**
 * Get list of all ACPI tables
 * @param signatures Output array for 4-char signatures
 * @param maxCount Maximum number of signatures to return
 * @return Number of tables found
 */
UINT32 AcpiEnumerateTables(DWORD* signatures, UINT32 maxCount);

#ifdef __cplusplus
}
#endif
