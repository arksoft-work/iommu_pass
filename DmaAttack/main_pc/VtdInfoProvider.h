#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include "VtdCommon.h"

/**
 * @brief Collects Intel VT-d hardware configuration and generates JSON.
 *
 * Automatically loads the IntelVtdCheck kernel driver from the exe directory,
 * parses the DMAR ACPI table, reads VT-d MMIO registers, and generates a JSON
 * object with all settings. Driver is unloaded after collection.
 *
 * Usage:
 *   VtdInfoProvider provider;
 *   if (provider.Collect()) {
 *       std::string json = provider.GetJson();
 *   }
 */
class VtdInfoProvider {
public:
    VtdInfoProvider();
    ~VtdInfoProvider();

    /** Load driver, parse DMAR, read registers, unload driver */
    bool Collect();

    /** Returns vtdConfig JSON object string (e.g. "{\n  \"dmar\": ...\n}") */
    std::string GetJson() const;

    /** True if VT-d info was successfully collected */
    bool IsAvailable() const { return m_collected; }

private:
    bool ExtractDriver();
    void CleanupDriverFile();
    bool LoadDriver();
    void UnloadDriver();
    bool GetDmarTable(PUCHAR* ppData, PDWORD pSize);
    bool ParseDmarTable(const PUCHAR data, DWORD size);
    bool ReadRegisters(UINT64 registerBase);
    std::string BuildVtdJson() const;

    // Driver service management
    SC_HANDLE m_scm = nullptr;
    SC_HANDLE m_service = nullptr;
    bool m_driverLoaded = false;
    wchar_t m_driverTempPath[MAX_PATH] = {};

    // Collected data
    bool m_collected = false;
    UINT8 m_haw = 0;
    DRHD_INFO m_drhd = {};
    VTD_REGISTER_SNAPSHOT m_snapshot = {};
};
