/**
 * @file collector.h
 * @brief VT-d data collection for spoofing
 *
 * Collects VT-d configuration from an enabled system for later replay.
 */

#pragma once

#include <Windows.h>
#include <intrin.h>
#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

/**
 * VT-d Data Collector
 * Gathers all VT-d related information from the current system.
 */
class VtdCollector {
public:
    VtdCollector() : m_hDriver(INVALID_HANDLE_VALUE), m_initialized(false) {}
    ~VtdCollector() { Cleanup(); }

    /**
     * Initialize the collector (opens driver handle)
     */
    bool Initialize() {
        // Try to open VtdDetector driver (for reading VT-d data)
        m_hDriver = CreateFileW(
            VTDDETECTOR_USERMODE_PATH,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

        if (m_hDriver == INVALID_HANDLE_VALUE) {
            // Fallback: try usermode collection only
            m_hDriver = NULL;
        }

        m_initialized = true;
        return true;
    }

    /**
     * Cleanup resources
     */
    void Cleanup() {
        if (m_hDriver != INVALID_HANDLE_VALUE && m_hDriver != NULL) {
            CloseHandle(m_hDriver);
            m_hDriver = INVALID_HANDLE_VALUE;
        }
        m_initialized = false;
    }

    /**
     * Check if VT-d is available on this system
     */
    bool IsVtdAvailable() {
        // Method 1: Check DMAR table via EnumSystemFirmwareTables
        UINT tableCount = EnumSystemFirmwareTables('ACPI', NULL, 0);
        if (tableCount > 0) {
            DWORD* tables = new DWORD[tableCount / sizeof(DWORD)];
            EnumSystemFirmwareTables('ACPI', tables, tableCount);

            for (UINT i = 0; i < tableCount / sizeof(DWORD); i++) {
                if (tables[i] == 'RAMD') {  // "DMAR" in little-endian
                    delete[] tables;
                    return true;
                }
            }
            delete[] tables;
        }

        // Method 2: Check via driver if available
        if (m_hDriver != INVALID_HANDLE_VALUE && m_hDriver != NULL) {
            VTD_FULL_SCAN_RESULT result = {};
            DWORD bytesReturned;

            if (DeviceIoControl(
                m_hDriver,
                IOCTL_VTDDETECTOR_FULL_SCAN,
                NULL, 0,
                &result, sizeof(result),
                &bytesReturned,
                NULL
            )) {
                return result.DmarPresent != 0;
            }
        }

        return false;
    }

    /**
     * Collect all VT-d configuration data
     */
    bool CollectAll(PVTD_COLLECTED_DATA output) {
        if (!m_initialized) return false;

        memset(output, 0, sizeof(VTD_COLLECTED_DATA));

        output->Magic = VTD_DATA_MAGIC;
        output->Version = VTD_DATA_VERSION;
        output->DataSize = sizeof(VTD_COLLECTED_DATA);

        // Collect CPU info
        CollectCpuInfo(output);

        // Collect DMAR table (usermode method)
        CollectDmarTable(output);

        // If driver available, use kernel mode for additional data
        if (m_hDriver != INVALID_HANDLE_VALUE && m_hDriver != NULL) {
            CollectViaDriver(output);
        }

        return output->RawDmarLength > 0;
    }

private:
    HANDLE m_hDriver;
    bool m_initialized;

    /**
     * Collect CPU information
     */
    void CollectCpuInfo(PVTD_COLLECTED_DATA output) {
        // Get CPU brand string via CPUID
        int cpuInfo[4] = { 0 };
        char cpuBrand[49] = { 0 };

        __cpuid(cpuInfo, 0x80000000);
        unsigned int maxExtended = cpuInfo[0];

        if (maxExtended >= 0x80000004) {
            __cpuid(cpuInfo, 0x80000002);
            memcpy(cpuBrand, cpuInfo, 16);

            __cpuid(cpuInfo, 0x80000003);
            memcpy(cpuBrand + 16, cpuInfo, 16);

            __cpuid(cpuInfo, 0x80000004);
            memcpy(cpuBrand + 32, cpuInfo, 16);
        }

        strncpy_s(output->CpuModel, sizeof(output->CpuModel), cpuBrand, _TRUNCATE);

        // Check VT-x support
        __cpuid(cpuInfo, 1);
        output->VtxSupported = (cpuInfo[2] & (1 << 5)) ? 1 : 0;  // ECX bit 5 = VMX
    }

    /**
     * Collect DMAR table via usermode API
     */
    void CollectDmarTable(PVTD_COLLECTED_DATA output) {
        // Get DMAR table size first
        UINT tableSize = GetSystemFirmwareTable('ACPI', 'RAMD', NULL, 0);
        if (tableSize == 0) {
            return;
        }

        // Allocate and read table
        BYTE* tableData = new BYTE[tableSize];
        if (GetSystemFirmwareTable('ACPI', 'RAMD', tableData, tableSize) != tableSize) {
            delete[] tableData;
            return;
        }

        // Parse DMAR header
        PDMAR_TABLE dmar = (PDMAR_TABLE)tableData;

        output->HostAddressWidth = dmar->HostAddressWidth;
        output->DmarFlags = dmar->Flags;
        memcpy(output->OemId, dmar->Header.OemId, 6);
        memcpy(output->OemTableId, dmar->Header.OemTableId, 8);
        output->OemRevision = dmar->Header.OemRevision;
        output->DmarTableLength = dmar->Header.Length;

        // Copy raw DMAR data
        output->RawDmarLength = min(tableSize, sizeof(output->RawDmarData));
        memcpy(output->RawDmarData, tableData, output->RawDmarLength);

        // Parse DRHD entries
        output->DrhdCount = 0;
        PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);

        while (!DMAR_END_OF_TABLE(dmar, remapStruct) && output->DrhdCount < MAX_DRHD_ENTRIES) {
            if (remapStruct->Type == DMAR_TYPE_DRHD) {
                PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;

                output->Drhd[output->DrhdCount].Flags = drhd->Flags;
                output->Drhd[output->DrhdCount].SegmentNumber = drhd->SegmentNumber;
                output->Drhd[output->DrhdCount].RegisterBaseAddress = drhd->RegisterBaseAddress;

                // Copy device scope data
                ULONG scopeLength = remapStruct->Length - sizeof(DMAR_DRHD);
                output->Drhd[output->DrhdCount].DeviceScopeLength = (uint16_t)min(scopeLength, sizeof(output->Drhd[output->DrhdCount].DeviceScopeData));
                if (scopeLength > 0) {
                    memcpy(
                        output->Drhd[output->DrhdCount].DeviceScopeData,
                        (BYTE*)drhd + sizeof(DMAR_DRHD),
                        output->Drhd[output->DrhdCount].DeviceScopeLength
                    );
                }

                output->DrhdCount++;
            }
            remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
        }

        output->VtdSupported = 1;

        delete[] tableData;
    }

    /**
     * Collect additional data via kernel driver
     */
    void CollectViaDriver(PVTD_COLLECTED_DATA output) {
        VTD_FULL_SCAN_RESULT scanResult = {};
        DWORD bytesReturned;

        if (DeviceIoControl(
            m_hDriver,
            IOCTL_VTDDETECTOR_FULL_SCAN,
            NULL, 0,
            &scanResult, sizeof(scanResult),
            &bytesReturned,
            NULL
        )) {
            // Use driver data to supplement usermode collection
            // Driver can read MMIO registers which usermode cannot

            // The driver's scan result contains validated DRHD info
            // We already have the DMAR table from usermode, so just verify
        }
    }
};
