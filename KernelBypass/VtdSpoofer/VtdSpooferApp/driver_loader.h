/**
 * @file driver_loader.h
 * @brief Driver loading utilities for VtdSpoofer
 *
 * Provides functions to load/unload the VtdSpoofer kernel driver.
 */

#pragma once

#include <Windows.h>
#include <stdio.h>
#include <string>

/**
 * Driver Loader
 * Handles loading and unloading of kernel drivers.
 */
class DriverLoader {
public:
    DriverLoader() : m_hScm(NULL), m_hService(NULL) {}
    ~DriverLoader() { Cleanup(); }

    /**
     * Load a kernel driver
     * @param driverPath Full path to the .sys file
     * @param serviceName Service name for the driver
     * @return true if driver loaded successfully
     */
    bool LoadDriver(const wchar_t* driverPath, const wchar_t* serviceName) {
        // Open Service Control Manager
        m_hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        if (!m_hScm) {
            return false;
        }

        // Try to open existing service first
        m_hService = OpenServiceW(m_hScm, serviceName, SERVICE_ALL_ACCESS);

        if (!m_hService) {
            // Create the service
            m_hService = CreateServiceW(
                m_hScm,
                serviceName,
                serviceName,
                SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                driverPath,
                NULL,
                NULL,
                NULL,
                NULL,
                NULL
            );

            if (!m_hService) {
                CloseServiceHandle(m_hScm);
                m_hScm = NULL;
                return false;
            }
        }

        // Start the service
        if (!StartServiceW(m_hService, 0, NULL)) {
            DWORD error = GetLastError();
            if (error != ERROR_SERVICE_ALREADY_RUNNING) {
                DeleteService(m_hService);
                CloseServiceHandle(m_hService);
                CloseServiceHandle(m_hScm);
                m_hService = NULL;
                m_hScm = NULL;
                return false;
            }
        }

        m_serviceName = serviceName;
        return true;
    }

    /**
     * Unload the driver
     */
    bool UnloadDriver() {
        if (!m_hService) {
            return false;
        }

        // Stop the service
        SERVICE_STATUS status;
        ControlService(m_hService, SERVICE_CONTROL_STOP, &status);

        // Wait for it to stop
        for (int i = 0; i < 10; i++) {
            if (QueryServiceStatus(m_hService, &status)) {
                if (status.dwCurrentState == SERVICE_STOPPED) {
                    break;
                }
            }
            Sleep(100);
        }

        // Delete the service
        DeleteService(m_hService);

        Cleanup();
        return true;
    }

    /**
     * Check if a driver is loaded
     */
    static bool IsDriverLoaded(const wchar_t* serviceName) {
        SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (!hScm) return false;

        SC_HANDLE hService = OpenServiceW(hScm, serviceName, SERVICE_QUERY_STATUS);
        if (!hService) {
            CloseServiceHandle(hScm);
            return false;
        }

        SERVICE_STATUS status;
        bool running = false;
        if (QueryServiceStatus(hService, &status)) {
            running = (status.dwCurrentState == SERVICE_RUNNING);
        }

        CloseServiceHandle(hService);
        CloseServiceHandle(hScm);
        return running;
    }

private:
    SC_HANDLE m_hScm;
    SC_HANDLE m_hService;
    std::wstring m_serviceName;

    void Cleanup() {
        if (m_hService) {
            CloseServiceHandle(m_hService);
            m_hService = NULL;
        }
        if (m_hScm) {
            CloseServiceHandle(m_hScm);
            m_hScm = NULL;
        }
    }
};
