/**
 * @file wmi_check.h
 * @brief WMI-based VT-d/virtualization detection functions
 */

#pragma once

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize WMI subsystem
 * @return TRUE on success
 */
BOOL WmiInitialize(void);

/**
 * Cleanup WMI subsystem
 */
void WmiCleanup(void);

/**
 * Check processor virtualization features via WMI
 * @param vtxSupported Output: VT-x supported
 * @param vtdSupported Output: VT-d supported (estimated)
 * @return TRUE if query succeeded
 */
BOOL WmiCheckVirtualization(PBOOL vtxSupported, PBOOL vtdSupported);

/**
 * Get processor information via WMI
 * @param processorName Output buffer for processor name
 * @param bufferSize Size of output buffer
 * @return TRUE on success
 */
BOOL WmiGetProcessorInfo(char* processorName, UINT32 bufferSize);

/**
 * Check BIOS/firmware information via WMI
 * @param biosVersion Output buffer for BIOS version
 * @param bufferSize Size of output buffer
 * @return TRUE on success
 */
BOOL WmiGetBiosInfo(char* biosVersion, UINT32 bufferSize);

#ifdef __cplusplus
}
#endif
