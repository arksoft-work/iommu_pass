/**
 * @file spoof_control.h
 * @brief VT-d spoofing control interface
 *
 * Communicates with VtdSpoofer kernel driver to apply/remove VT-d spoofing.
 */

#pragma once

#include <Windows.h>
#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

/**
 * VT-d Spoof Controller
 * Controls the kernel driver to apply VT-d spoofing.
 */
class SpoofController {
public:
    SpoofController() : m_hDriver(INVALID_HANDLE_VALUE) {}
    ~SpoofController() { Cleanup(); }

    /**
     * Initialize controller (opens driver handle)
     */
    bool Initialize() {
        m_hDriver = CreateFileW(
            VTDSPOOFER_USERMODE_PATH,
            GENERIC_READ | GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        // Verify driver version
        DRIVER_VERSION_INFO versionInfo = {};
        DWORD bytesReturned;

        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_GET_VERSION,
            NULL, 0,
            &versionInfo, sizeof(versionInfo),
            &bytesReturned,
            NULL
        )) {
            CloseHandle(m_hDriver);
            m_hDriver = INVALID_HANDLE_VALUE;
            return false;
        }

        return true;
    }

    /**
     * Cleanup resources
     */
    void Cleanup() {
        if (m_hDriver != INVALID_HANDLE_VALUE) {
            CloseHandle(m_hDriver);
            m_hDriver = INVALID_HANDLE_VALUE;
        }
    }

    /**
     * Check if spoofing is currently active
     */
    bool IsSpoofActive() {
        SPOOFER_STATUS status = {};
        if (!GetStatus(&status)) {
            return false;
        }
        return status.Enabled != 0;
    }

    /**
     * Get current spoofer status
     */
    bool GetStatus(PSPOOFER_STATUS status) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_GET_STATUS,
            NULL, 0,
            status, sizeof(SPOOFER_STATUS),
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    /**
     * Apply VT-d spoofing using collected data
     */
    bool ApplySpoof(PVTD_COLLECTED_DATA collectedData) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        // First, load the collected data into the driver
        DWORD bytesReturned;

        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_LOAD_DATA,
            collectedData, sizeof(VTD_COLLECTED_DATA),
            NULL, 0,
            &bytesReturned,
            NULL
        )) {
            return false;
        }

        // Configure spoofing
        SPOOF_CONFIG config = {};
        config.SpoofDmar = 1;           // Spoof DMAR table
        config.SpoofMmio = 1;           // Spoof MMIO registers
        config.UseCollectedData = 1;    // Use the loaded data
        config.TargetFlags = collectedData->DmarFlags;
        config.TargetHostWidth = collectedData->HostAddressWidth;

        if (collectedData->DrhdCount > 0) {
            config.TargetDrhdRegBase = collectedData->Drhd[0].RegisterBaseAddress;
        }

        // Apply DMAR spoofing
        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_SPOOF_DMAR,
            &config, sizeof(config),
            NULL, 0,
            &bytesReturned,
            NULL
        )) {
            return false;
        }

        // Enable the spoof
        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_ENABLE,
            NULL, 0,
            NULL, 0,
            &bytesReturned,
            NULL
        )) {
            return false;
        }

        return true;
    }

    /**
     * Restore original VT-d state
     */
    bool RestoreOriginal() {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        DWORD bytesReturned;

        // Disable spoofing
        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_DISABLE,
            NULL, 0,
            NULL, 0,
            &bytesReturned,
            NULL
        )) {
            return false;
        }

        // Restore original values
        if (!DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_RESTORE,
            NULL, 0,
            NULL, 0,
            &bytesReturned,
            NULL
        )) {
            return false;
        }

        return true;
    }

    //=========================================================================
    // Option 4: IOMMU TE Bit Control
    //=========================================================================

    /**
     * Disable IOMMU translation (TE bit)
     * WARNING: This disables ALL DMA protection on the system!
     * @param drhdIndex Which DRHD to disable (0xFF = all)
     */
    bool DisableIommuTE(uint8_t drhdIndex = 0xFF) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        IOMMU_TE_CONTROL control = {};
        control.DrhdIndex = drhdIndex;

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_DISABLE_TE,
            &control, sizeof(control),
            NULL, 0,
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    /**
     * Re-enable IOMMU translation (TE bit)
     * @param drhdIndex Which DRHD to enable (0xFF = all)
     */
    bool EnableIommuTE(uint8_t drhdIndex = 0xFF) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        IOMMU_TE_CONTROL control = {};
        control.DrhdIndex = drhdIndex;

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_ENABLE_TE,
            &control, sizeof(control),
            NULL, 0,
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    /**
     * Get current IOMMU status for all DRHD units
     */
    bool GetIommuStatus(PIOMMU_STATUS status) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_GET_IOMMU_STATUS,
            NULL, 0,
            status, sizeof(IOMMU_STATUS),
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    //=========================================================================
    // Option 2: Process Memory Mapping for DMA
    //=========================================================================

    /**
     * Map target process memory for DMA device access
     * Use with Option 4 (TE disabled) for direct physical access
     *
     * @param processId Target process ID
     * @param virtualAddress Virtual address in target process
     * @param size Size in bytes to map
     * @param result Output: mapping result with physical addresses
     */
    bool MapProcessMemory(
        uint64_t processId,
        uint64_t virtualAddress,
        uint64_t size,
        PPROCESS_MEMORY_MAP_RESULT result
    ) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        PROCESS_MEMORY_MAP_REQUEST request = {};
        request.TargetProcessId = processId;
        request.VirtualAddress = virtualAddress;
        request.Size = size;
        request.DrhdIndex = 0xFF;  // Auto-select

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_MAP_PROCESS_MEM,
            &request, sizeof(request),
            result, sizeof(PROCESS_MEMORY_MAP_RESULT),
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    /**
     * Unmap previously mapped process memory
     */
    bool UnmapProcessMemory(uint64_t processId, uint64_t virtualAddress) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        PROCESS_MEMORY_MAP_REQUEST request = {};
        request.TargetProcessId = processId;
        request.VirtualAddress = virtualAddress;

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_UNMAP_PROCESS_MEM,
            &request, sizeof(request),
            NULL, 0,
            &bytesReturned,
            NULL
        ) != FALSE;
    }

    //=========================================================================
    // Process Attach - Find and map malware process by name
    //=========================================================================

    /**
     * Attach to a process by name or PID
     * Gets process info and enumerates memory regions
     *
     * @param processName Process name (e.g., "malware.exe") - used if pid is 0
     * @param pid Process ID - if non-zero, used instead of name
     * @param mapRegions If true, also get physical addresses for all regions
     * @param result Output: process info and memory regions
     */
    bool AttachToProcess(
        const char* processName,
        uint64_t pid,
        bool mapRegions,
        PPROCESS_ATTACH_RESULT result
    ) {
        if (m_hDriver == INVALID_HANDLE_VALUE) {
            return false;
        }

        PROCESS_ATTACH_REQUEST request = {};
        request.ProcessId = pid;
        if (processName != nullptr && processName[0] != '\0') {
            strncpy_s(request.ProcessName, sizeof(request.ProcessName),
                      processName, _TRUNCATE);
        }
        request.MapAllRegions = mapRegions ? 1 : 0;

        DWORD bytesReturned;
        return DeviceIoControl(
            m_hDriver,
            IOCTL_VTDSPOOFER_ATTACH_PROCESS,
            &request, sizeof(request),
            result, sizeof(PROCESS_ATTACH_RESULT),
            &bytesReturned,
            NULL
        ) != FALSE;
    }

private:
    HANDLE m_hDriver;
};
