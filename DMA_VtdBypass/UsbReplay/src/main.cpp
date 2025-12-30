/*
 * JD6 - Protected Tool
 * (C) QingNian Team
 * For authorized use only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <windows.h>
#include <iostream>
#include <string>
#include <sstream>
#include "ftd3xx.h"
#include "VMProtectSDK.h"
#include "HttpRequest.h"

using namespace std;

#define EP1_OUT     0x01
#define EP2_OUT     0x02
#define EP_IN       0x82
#define TIMEOUT_MS  3000
#define MAX_PKT_SIZE 65536

// Internal
static PFN_FT_Create                pfnFT_Create = NULL;
static PFN_FT_Close                 pfnFT_Close = NULL;
static PFN_FT_WritePipe             pfnFT_WritePipe = NULL;
static PFN_FT_ReadPipe              pfnFT_ReadPipe = NULL;
static PFN_FT_SetPipeTimeout        pfnFT_SetPipeTimeout = NULL;
static PFN_FT_CreateDeviceInfoList  pfnFT_CreateDeviceInfoList = NULL;
static PFN_FT_AbortPipe             pfnFT_AbortPipe = NULL;
static PFN_FT_GetChipConfiguration  pfnFT_GetChipConfiguration = NULL;
static PFN_FT_SetChipConfiguration  pfnFT_SetChipConfiguration = NULL;
static PFN_FT_GetDriverVersion      pfnFT_GetDriverVersion = NULL;
static PFN_FT_GetFirmwareVersion    pfnFT_GetFirmwareVersion = NULL;
static PFN_FT_GetLibraryVersion     pfnFT_GetLibraryVersion = NULL;
static PFN_FT_ResetDevicePort       pfnFT_ResetDevicePort = NULL;
static PFN_FT_CycleDevicePort       pfnFT_CycleDevicePort = NULL;

static HMODULE g_hFTD3XX = NULL;
static FT_HANDLE g_hDevice = NULL;

static DWORD g_TxCount = 0;
static DWORD g_TxCountEp1 = 0;
static DWORD g_TxCountEp2 = 0;
static DWORD g_RxCount = 0;
static ULONGLONG g_TxBytes = 0;
static ULONGLONG g_RxBytes = 0;
static DWORD g_Errors = 0;
static BOOL g_bAutoEnableEp1 = TRUE;
static BOOL g_bEp2Only = FALSE;
static BOOL g_bPreferSystemDll = FALSE;
static BOOL g_bResetPortOnCfgFail = TRUE;
static BOOL g_bPreferWuDll = FALSE;
static char g_szDllPath[MAX_PATH] = { 0 };

static void PrintProgress(DWORD current, DWORD total)
{
    static DWORD lastPercent = 0xFFFFFFFF;
    DWORD percent = (current * 100) / total;
    if (percent != lastPercent) {
        printf("\r[%3lu%%] Processing...", percent);
        fflush(stdout);
        lastPercent = percent;
    }
}

static BOOL LoadLibrary_FTD3XX(void)
{
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

    if (g_szDllPath[0]) {
        g_hFTD3XX = LoadLibraryA(g_szDllPath);
    } else {
    // Default preference: FTD3XX.dll first (most common), then FTD3XXWU.dll as fallback.
    // Some systems have a local FTD3XXWU.dll that loads fine but enumerates 0 devices.
    if (g_bPreferSystemDll) {
        if (g_bPreferWuDll) {
            g_hFTD3XX = LoadLibraryExA("FTD3XXWU.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!g_hFTD3XX) g_hFTD3XX = LoadLibraryExA("FTD3XX.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        } else {
            g_hFTD3XX = LoadLibraryExA("FTD3XX.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!g_hFTD3XX) g_hFTD3XX = LoadLibraryExA("FTD3XXWU.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    } else {
        if (g_bPreferWuDll) {
            g_hFTD3XX = LoadLibraryA("FTD3XXWU.dll");
            if (!g_hFTD3XX) g_hFTD3XX = LoadLibraryA("FTD3XX.dll");
        } else {
            g_hFTD3XX = LoadLibraryA("FTD3XX.dll");
            if (!g_hFTD3XX) g_hFTD3XX = LoadLibraryA("FTD3XXWU.dll");
        }
    }
    }
    if (!g_hFTD3XX) {
        printf("[ERROR] Driver not found.\n");
        return FALSE;
    }

    pfnFT_Create = (PFN_FT_Create)GetProcAddress(g_hFTD3XX, "FT_Create");
    pfnFT_Close = (PFN_FT_Close)GetProcAddress(g_hFTD3XX, "FT_Close");
    pfnFT_WritePipe = (PFN_FT_WritePipe)GetProcAddress(g_hFTD3XX, "FT_WritePipe");
    pfnFT_ReadPipe = (PFN_FT_ReadPipe)GetProcAddress(g_hFTD3XX, "FT_ReadPipe");
    pfnFT_SetPipeTimeout = (PFN_FT_SetPipeTimeout)GetProcAddress(g_hFTD3XX, "FT_SetPipeTimeout");
    pfnFT_CreateDeviceInfoList = (PFN_FT_CreateDeviceInfoList)GetProcAddress(g_hFTD3XX, "FT_CreateDeviceInfoList");
    pfnFT_AbortPipe = (PFN_FT_AbortPipe)GetProcAddress(g_hFTD3XX, "FT_AbortPipe");
    pfnFT_GetChipConfiguration = (PFN_FT_GetChipConfiguration)GetProcAddress(g_hFTD3XX, "FT_GetChipConfiguration");
    pfnFT_SetChipConfiguration = (PFN_FT_SetChipConfiguration)GetProcAddress(g_hFTD3XX, "FT_SetChipConfiguration");
    pfnFT_GetDriverVersion = (PFN_FT_GetDriverVersion)GetProcAddress(g_hFTD3XX, "FT_GetDriverVersion");
    pfnFT_GetFirmwareVersion = (PFN_FT_GetFirmwareVersion)GetProcAddress(g_hFTD3XX, "FT_GetFirmwareVersion");
    pfnFT_GetLibraryVersion = (PFN_FT_GetLibraryVersion)GetProcAddress(g_hFTD3XX, "FT_GetLibraryVersion");
    pfnFT_ResetDevicePort = (PFN_FT_ResetDevicePort)GetProcAddress(g_hFTD3XX, "FT_ResetDevicePort");
    pfnFT_CycleDevicePort = (PFN_FT_CycleDevicePort)GetProcAddress(g_hFTD3XX, "FT_CycleDevicePort");

    if (!pfnFT_Create || !pfnFT_Close || !pfnFT_WritePipe || !pfnFT_ReadPipe) {
        printf("[ERROR] Driver initialization failed.\n");
        FreeLibrary(g_hFTD3XX);
        return FALSE;
    }

    printf("[+] Driver loaded.\n");
    return TRUE;
}

static void CloseDeviceHandleOnly(void)
{
    if (g_hDevice) {
        pfnFT_Close(g_hDevice);
        g_hDevice = NULL;
    }
}

static BOOL OpenDeviceInternal(BOOL runEnsure);

static BOOL EnsureFt601TwoChannelMode(void)
{
    FT_STATUS st;
    FT_60XCONFIGURATION cfgOld, cfgNew;
    static BOOL s_ran = FALSE;

    if (!g_bAutoEnableEp1) return TRUE;
    if (s_ran) return TRUE;
    s_ran = TRUE;
    if (!pfnFT_GetChipConfiguration || !pfnFT_SetChipConfiguration) {
        return TRUE;
    }

    memset(&cfgOld, 0, sizeof(cfgOld));
    st = pfnFT_GetChipConfiguration(g_hDevice, &cfgOld);
    if (st != FT_OK) {
        return TRUE;
    }

    if (cfgOld.ChannelConfig == CONFIGURATION_CHANNEL_CONFIG_2) {
        return TRUE;
    }

    cfgNew = cfgOld;
    cfgNew.ChannelConfig = CONFIGURATION_CHANNEL_CONFIG_2;

    st = pfnFT_SetChipConfiguration(g_hDevice, &cfgNew);
    if (st != FT_OK) {
        if (g_bResetPortOnCfgFail && (pfnFT_ResetDevicePort || pfnFT_CycleDevicePort)) {
            printf("[*] Configuring device...\n");
            if (pfnFT_AbortPipe) {
                (void)pfnFT_AbortPipe(g_hDevice, EP1_OUT);
                (void)pfnFT_AbortPipe(g_hDevice, EP2_OUT);
                (void)pfnFT_AbortPipe(g_hDevice, EP_IN);
            }
            if (pfnFT_ResetDevicePort) {
                (void)pfnFT_ResetDevicePort(g_hDevice);
            } else if (pfnFT_CycleDevicePort) {
                (void)pfnFT_CycleDevicePort(g_hDevice);
            }
            CloseDeviceHandleOnly();
            Sleep(3000);

            if (!OpenDeviceInternal(FALSE)) {
                return TRUE;
            }

            memset(&cfgOld, 0, sizeof(cfgOld));
            st = pfnFT_GetChipConfiguration(g_hDevice, &cfgOld);

            cfgNew = cfgOld;
            cfgNew.ChannelConfig = CONFIGURATION_CHANNEL_CONFIG_2;
            st = pfnFT_SetChipConfiguration(g_hDevice, &cfgNew);
            if (st == FT_OK) {
                CloseDeviceHandleOnly();
                Sleep(3000);
                return OpenDeviceInternal(FALSE);
            }
        }
        return TRUE;
    }

    CloseDeviceHandleOnly();
    Sleep(3000);
    return OpenDeviceInternal(FALSE);
}

static BOOL OpenDeviceInternal(BOOL runEnsure)
{
    FT_STATUS st;
    DWORD numDevs = 0;

    if (pfnFT_CreateDeviceInfoList) {
        pfnFT_CreateDeviceInfoList(&numDevs);
        if (numDevs == 0) {
            printf("[ERROR] No device connected.\n");
            return FALSE;
        }
    }

    st = pfnFT_Create((PVOID)0, 0x10, &g_hDevice);
    if (st != FT_OK) {
        printf("[ERROR] Cannot open device.\n");
        return FALSE;
    }
    printf("[+] Device connected.\n");

    if (pfnFT_SetPipeTimeout) {
        pfnFT_SetPipeTimeout(g_hDevice, EP1_OUT, TIMEOUT_MS);
        pfnFT_SetPipeTimeout(g_hDevice, EP2_OUT, TIMEOUT_MS);
        pfnFT_SetPipeTimeout(g_hDevice, EP_IN, TIMEOUT_MS);
    }

    if (runEnsure) {
        (void)EnsureFt601TwoChannelMode();
    }
    return TRUE;
}

static BOOL OpenDevice(void)
{
    return OpenDeviceInternal(TRUE);
}

static void CloseDevice(void)
{
    CloseDeviceHandleOnly();
    if (g_hFTD3XX) {
        FreeLibrary(g_hFTD3XX);
        g_hFTD3XX = NULL;
    }
}

static BOOL SendPacket(UCHAR endpoint, const UCHAR* data, ULONG len)
{
    FT_STATUS st;
    ULONG sent = 0;

    st = pfnFT_WritePipe(g_hDevice, endpoint, (PUCHAR)data, len, &sent, NULL);
    if (st != FT_OK || sent != len) {
        g_Errors++;
        return FALSE;
    }

    g_TxCount++;
    g_TxBytes += len;
    if (endpoint == EP1_OUT) g_TxCountEp1++;
    else if (endpoint == EP2_OUT) g_TxCountEp2++;
    return TRUE;
}

static BOOL ReceivePacket(UCHAR* buf, ULONG bufLen, ULONG* received)
{
    FT_STATUS st;
    *received = 0;

    st = pfnFT_ReadPipe(g_hDevice, EP_IN, buf, bufLen, received, NULL);
    if (st == FT_TIMEOUT) {
        return FALSE;
    }
    if (st != FT_OK) {
        g_Errors++;
        return FALSE;
    }

    g_RxCount++;
    g_RxBytes += *received;
    return TRUE;
}

static DWORD CountPackets(FILE* fp)
{
    DWORD count = 0;
    UCHAR ep;
    DWORD len;

    fseek(fp, 0, SEEK_SET);
    while (fread(&ep, 1, 1, fp) == 1) {
        if (fread(&len, 4, 1, fp) != 1) break;
        if (len > MAX_PKT_SIZE) break;
        fseek(fp, len, SEEK_CUR);
        count++;
    }
    fseek(fp, 0, SEEK_SET);
    return count;
}

static BOOL ReplayFromFile(const char* filename, BOOL verbose, DWORD maxPackets)
{
    FILE* fp;
    UCHAR* txBuf;
    UCHAR* rxBuf;
    UCHAR endpoint;
    DWORD pktLen;
    DWORD pktNum = 0;
    DWORD totalPkts;
    ULONG rxLen;
    BOOL success = TRUE;

    fp = fopen(filename, "rb");
    if (!fp) {
        printf("[ERROR] Cannot open data file.\n");
        return FALSE;
    }

    txBuf = (UCHAR*)malloc(MAX_PKT_SIZE);
    rxBuf = (UCHAR*)malloc(MAX_PKT_SIZE);
    if (!txBuf || !rxBuf) {
        printf("[ERROR] Memory allocation failed.\n");
        fclose(fp);
        return FALSE;
    }

    totalPkts = CountPackets(fp);
    if (maxPackets > 0 && maxPackets < totalPkts) {
        totalPkts = maxPackets;
    }

    printf("[*] Starting process...\n");

    while (fread(&endpoint, 1, 1, fp) == 1) {
        if (fread(&pktLen, 4, 1, fp) != 1) {
            success = FALSE;
            break;
        }

        if (pktLen > MAX_PKT_SIZE) {
            success = FALSE;
            break;
        }

        if (fread(txBuf, 1, pktLen, fp) != pktLen) {
            success = FALSE;
            break;
        }

        pktNum++;
        if (maxPackets > 0 && pktNum > maxPackets) break;

        if ((endpoint == EP1_OUT) && (GetAsyncKeyState(VK_ESCAPE) & 0x8000)) {
            printf("\n[*] Cancelled.\n");
            break;
        }

        // Show progress
        PrintProgress(pktNum, totalPkts);

        // EP2-only mode: skip EP1 packets entirely
        if (g_bEp2Only && endpoint == EP1_OUT) {
            continue;
        }

        // Send packet
        if (!SendPacket(endpoint, txBuf, pktLen)) {
            continue;
        }

        // Try to receive response
        ReceivePacket(rxBuf, MAX_PKT_SIZE, &rxLen);
    }

    printf("\n\n");
    if (success && g_Errors == 0) {
        printf("[+] Process completed successfully.\n");
    } else {
        printf("[*] Process completed with %lu issues.\n", g_Errors);
    }

    free(txBuf);
    free(rxBuf);
    fclose(fp);
    return success;
}

static BOOL ValidateLicense(void)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    int hwid_len = VMProtectGetCurrentHWID(NULL, 0);
    char* hwid = new char[hwid_len];
    VMProtectGetCurrentHWID(hwid, hwid_len);

    printf("[*] Hardware ID: %s\n\n", hwid);

    string licenseKey;
    printf("[?] License key: ");
    cin >> licenseKey;

    const char* server = VMProtectDecryptStringA("http://8.210.122.97/");
    const char* apiEndpoint = VMProtectDecryptStringA("api.php?name=loGjd6In");
    const char* softwareId = VMProtectDecryptStringA("10001");
    const char* version = VMProtectDecryptStringA("1.0");

    stringstream url;
    url << server;
    url << apiEndpoint;
    url << "&c1=" << softwareId;
    url << "&c2=" << licenseKey;
    url << "&c4=" << version;
    url << "&c5=" << hwid;
    url << "&c7=12";

    VMProtectFreeString(server);
    VMProtectFreeString(apiEndpoint);
    VMProtectFreeString(softwareId);
    VMProtectFreeString(version);

    printf("[*] Validating...\n");

    string response = GetHtml(url.str(), INTERNET_DEFAULT_HTTP_PORT);

    delete[] hwid;

    if (response.find("<|>") == string::npos) {
        printf("[ERROR] Validation failed.\n");
        return FALSE;
    }

    vector<string> parts = Split(response, "<|>");
    if (parts.size() < 2) {
        printf("[ERROR] Validation failed.\n");
        return FALSE;
    }

    string serialNumber = parts[0];

    int status = VMProtectSetSerialNumber(serialNumber.c_str());
    if (status != 0) {
        switch (status) {
            case 1:  printf("[ERROR] License error.\n"); break;
            case 2:  printf("[ERROR] Invalid key.\n"); break;
            case 4:  printf("[ERROR] Key blacklisted.\n"); break;
            case 8:  printf("[ERROR] Key expired.\n"); break;
            case 16: printf("[ERROR] Usage limit exceeded.\n"); break;
            case 32: printf("[ERROR] Key bound to different machine.\n"); break;
            case 64: printf("[ERROR] Key not valid for this version.\n"); break;
            default: printf("[ERROR] License error.\n"); break;
        }
        return FALSE;
    }

    status = VMProtectGetSerialNumberState();
    if (status != 0) {
        printf("[ERROR] License error.\n");
        return FALSE;
    }

    printf("[+] License OK.\n\n");
    return TRUE;
}

static void GetExeDirectory(char* path, size_t size)
{
    GetModuleFileNameA(NULL, path, (DWORD)size);
    char* lastSlash = strrchr(path, '\\');
    if (lastSlash) {
        *(lastSlash + 1) = '\0';
    }
}

int main(int argc, char* argv[])
{
    (void)argc;
    (void)argv;

    char exeDir[MAX_PATH] = {0};
    char dataFile[MAX_PATH] = {0};

    printf("================================================================\n");
    printf(" JD6\n");
    printf(" (C) QingNian Team\n");
    printf("================================================================\n\n");

    if (!ValidateLicense()) {
        printf("\nPress Enter to exit...");
        getchar();
        return 1;
    }

    VMProtectBeginUltraLockByKey("UsbReplay_Main");

    GetExeDirectory(exeDir, sizeof(exeDir));
    snprintf(dataFile, sizeof(dataFile), "%sdata.bin", exeDir);

    FILE* testFp = fopen(dataFile, "rb");
    if (!testFp) {
        printf("[ERROR] Data file not found.\n");
        printf("\nPress Enter to exit...");
        getchar();
        return 1;
    }
    fclose(testFp);

    printf("[*] Data loaded.\n");

    if (!LoadLibrary_FTD3XX()) {
        printf("\nPress Enter to exit...");
        getchar();
        goto cleanup;
    }

    if (!OpenDevice()) {
        printf("\nPress Enter to exit...");
        getchar();
        goto cleanup;
    }

    ReplayFromFile(dataFile, FALSE, 0);

cleanup:
    VMProtectEnd();

    CloseDevice();
    printf("\nPress Enter to exit...");
    getchar();
    return 0;
}
