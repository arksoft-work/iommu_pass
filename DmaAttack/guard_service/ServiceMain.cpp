/**
 * @file ServiceMain.cpp
 * @brief HDC Guard Service - Entry Point
 *
 * This file provides the main entry point for the Windows service.
 * It can run as a service or be used for installation/uninstallation.
 */

#include "HDCGuardService.h"
#include <Windows.h>
#include <stdio.h>

void PrintUsage() {
    wprintf(L"HDC License Guard Service v1.0\n\n");
    wprintf(L"Usage:\n");
    wprintf(L"  HDCGuardService.exe install   - Install the service\n");
    wprintf(L"  HDCGuardService.exe uninstall - Uninstall the service\n");
    wprintf(L"  HDCGuardService.exe start     - Start the service\n");
    wprintf(L"  HDCGuardService.exe stop      - Stop the service\n");
    wprintf(L"  HDCGuardService.exe           - Run as service (called by SCM)\n\n");
}

int wmain(int argc, wchar_t* argv[]) {
    // Check for command line arguments
    if (argc > 1) {
        if (_wcsicmp(argv[1], L"install") == 0) {
            wprintf(L"Installing HDC Guard Service...\n");
            if (HDCGuardService::InstallService()) {
                wprintf(L"[+] Service installed successfully!\n");
                wprintf(L"[*] Starting service...\n");
                if (HDCGuardService::StartGuardService()) {
                    wprintf(L"[+] Service started successfully!\n");
                    return 0;
                } else {
                    wprintf(L"[-] Failed to start service. Error: %u\n", GetLastError());
                    wprintf(L"[*] You can start it manually from Services console.\n");
                    return 1;
                }
            } else {
                wprintf(L"[-] Failed to install service. Error: %u\n", GetLastError());
                wprintf(L"[!] Make sure you run this as Administrator.\n");
                return 1;
            }
        }
        else if (_wcsicmp(argv[1], L"uninstall") == 0) {
            wprintf(L"Uninstalling HDC Guard Service...\n");
            if (HDCGuardService::UninstallService()) {
                wprintf(L"[+] Service uninstalled successfully!\n");
                return 0;
            } else {
                wprintf(L"[-] Failed to uninstall service. Error: %u\n", GetLastError());
                wprintf(L"[!] Make sure you run this as Administrator.\n");
                return 1;
            }
        }
        else if (_wcsicmp(argv[1], L"start") == 0) {
            wprintf(L"Starting HDC Guard Service...\n");
            if (HDCGuardService::StartGuardService()) {
                wprintf(L"[+] Service started successfully!\n");
                return 0;
            } else {
                wprintf(L"[-] Failed to start service. Error: %u\n", GetLastError());
                return 1;
            }
        }
        else if (_wcsicmp(argv[1], L"stop") == 0) {
            wprintf(L"Stopping HDC Guard Service...\n");
            if (HDCGuardService::StopGuardService()) {
                wprintf(L"[+] Service stopped successfully!\n");
                return 0;
            } else {
                wprintf(L"[-] Failed to stop service. Error: %u\n", GetLastError());
                return 1;
            }
        }
        else {
            wprintf(L"[-] Unknown command: %s\n\n", argv[1]);
            PrintUsage();
            return 1;
        }
    }

    // No arguments - run as service (called by Service Control Manager)
    SERVICE_TABLE_ENTRYW serviceTable[] = {
        { const_cast<LPWSTR>(SERVICE_NAME), HDCGuardService::ServiceMain },
        { nullptr, nullptr }
    };

    if (!StartServiceCtrlDispatcherW(serviceTable)) {
        DWORD error = GetLastError();
        if (error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            // Not running as a service - print usage
            PrintUsage();
            return 1;
        } else {
            wprintf(L"[-] StartServiceCtrlDispatcher failed. Error: %u\n", error);
            return 1;
        }
    }

    return 0;
}
