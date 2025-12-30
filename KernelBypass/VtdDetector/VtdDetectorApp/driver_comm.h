/**
 * @file driver_comm.h
 * @brief Communication with VtdDetector kernel driver
 */

#pragma once

#include <Windows.h>
#include "../../Common/ioctl_defs.h"
#include "../../Common/vtd_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Open handle to VtdDetector driver
 * @return Handle to driver, or INVALID_HANDLE_VALUE on failure
 */
HANDLE DriverOpen(void);

/**
 * Close driver handle
 * @param hDriver Handle from DriverOpen
 */
void DriverClose(HANDLE hDriver);

/**
 * Get driver version information
 * @param hDriver Handle from DriverOpen
 * @param versionInfo Output version info
 * @return TRUE on success
 */
BOOL DriverGetVersion(HANDLE hDriver, PDRIVER_VERSION_INFO versionInfo);

/**
 * Read DMAR table via kernel driver
 * @param hDriver Handle from DriverOpen
 * @param response Output DMAR data
 * @return TRUE on success
 */
BOOL DriverReadDmar(HANDLE hDriver, PDMAR_READ_RESPONSE response);

/**
 * Read DRHD entries via kernel driver
 * @param hDriver Handle from DriverOpen
 * @param response Output DRHD data
 * @return TRUE on success
 */
BOOL DriverReadDrhd(HANDLE hDriver, PDRHD_READ_RESPONSE response);

/**
 * Perform full VT-d scan via kernel driver
 * @param hDriver Handle from DriverOpen
 * @param result Output scan result
 * @return TRUE on success
 */
BOOL DriverFullScan(HANDLE hDriver, PVTD_FULL_SCAN_RESULT result);

/**
 * Read MSR via kernel driver
 * @param hDriver Handle from DriverOpen
 * @param msrIndex MSR to read
 * @param value Output MSR value
 * @return TRUE on success
 */
BOOL DriverReadMsr(HANDLE hDriver, UINT32 msrIndex, PUINT64 value);

/**
 * Read MMIO register via kernel driver
 * @param hDriver Handle from DriverOpen
 * @param physAddr Physical address to read
 * @param size Size to read (4 or 8)
 * @param value Output value
 * @return TRUE on success
 */
BOOL DriverReadMmio(HANDLE hDriver, UINT64 physAddr, UINT32 size, PUINT64 value);

/**
 * Collect full VT-d data for export
 * @param hDriver Handle from DriverOpen
 * @param collectedData Output collected data
 * @return TRUE on success
 */
BOOL DriverCollectVtdData(HANDLE hDriver, PVTD_COLLECTED_DATA collectedData);

#ifdef __cplusplus
}
#endif
