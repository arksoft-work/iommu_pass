/**
 * @file registry_check.h
 * @brief Registry-based VT-d/IOMMU detection functions
 */

#pragma once

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Check registry for IOMMU/VT-d indicators
 * @return TRUE if any IOMMU indicators found
 */
BOOL RegistryCheckIommuEnabled(void);

/**
 * Check if Hyper-V / VBS is enabled (implies IOMMU)
 * @return TRUE if virtualization-based security is enabled
 */
BOOL RegistryCheckVbsEnabled(void);

/**
 * Check if HVCI (Hypervisor-enforced Code Integrity) is enabled
 * @return TRUE if HVCI is enabled
 */
BOOL RegistryCheckHvciEnabled(void);

/**
 * Check Device Guard settings
 * @param enableVbs Output: VBS enabled
 * @param enableHvci Output: HVCI enabled
 * @return TRUE if settings could be read
 */
BOOL RegistryCheckDeviceGuard(PBOOL enableVbs, PBOOL enableHvci);

#ifdef __cplusplus
}
#endif
