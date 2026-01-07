/*
 * SoftwareReplay - Protected Tool
 * (C) QingNian Team
 * For authorized use only.
 *
 * Security research tool for simulating software replay attacks.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <windows.h>
#include <iostream>
#include <string>
#include <sstream>
#include <fstream>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <shldisp.h>
#include <objbase.h>
#include "VMProtectSDK.h"
#include "HttpRequest.h"
#include "resource.h"

// Debug logging configuration
// Uncomment the line below to enable detailed debug logging for ALL procedures
// #define CONSOLE_DEBUG

#ifdef CONSOLE_DEBUG
    #define DEBUG_LOG(...) printf(__VA_ARGS__)
#else
    #define DEBUG_LOG(...) // No-op in release
#endif

// LeechCore definitions for device check
#define LC_CONFIG_VERSION 0xc0fd0002

typedef unsigned __int64 QWORD;

typedef struct LC_CONFIG {
    DWORD dwVersion;
    DWORD dwPrintfVerbosity;
    CHAR szDevice[MAX_PATH];
    CHAR szRemote[MAX_PATH];
    int(*pfn_printf_opt)(char const *const _Format, ...);
    QWORD paMax;
    BOOL fVolatile;
    BOOL fWritable;
    BOOL fRemote;
    BOOL fRemoteDisableCompress;
    CHAR szDeviceName[MAX_PATH];
} LC_CONFIG, *PLC_CONFIG;

// LeechCore function types
typedef HANDLE (WINAPI *LcCreateFunc)(PLC_CONFIG pLcCreateConfig);
typedef VOID (WINAPI *LcCloseFunc)(HANDLE hLC);

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")

#include <aclapi.h>
#include <sddl.h>

using namespace std;

// Generate a random GUID string for unpredictable folder name
static BOOL GenerateGUID(char* outGuid, size_t size)
{
    DEBUG_LOG("[DEBUG] 正在生成GUID...\n");
    GUID guid;
    if (CoCreateGuid(&guid) != S_OK) {
        DEBUG_LOG("[错误] CoCreateGuid失败!\n");
        return FALSE;
    }

    snprintf(outGuid, size, "%08lX%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X",
        guid.Data1, guid.Data2, guid.Data3,
        guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
        guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);

    DEBUG_LOG("[DEBUG] GUID生成成功: %s\n", outGuid);
    return TRUE;
}

// Get secure path in TEMP folder with random GUID name
static BOOL GetSecureExtractPath(char* outPath, size_t size)
{
    DEBUG_LOG("[DEBUG] 获取安全提取路径...\n");
    char tempPath[MAX_PATH] = {0};

    // Get temp folder
    if (GetTempPathA(MAX_PATH, tempPath) == 0) {
        DEBUG_LOG("[错误] GetTempPathA失败! 错误代码: %lu\n", GetLastError());
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] TEMP路径: %s\n", tempPath);

    // Generate random GUID for folder name
    char guid[64] = {0};
    if (!GenerateGUID(guid, sizeof(guid))) {
        return FALSE;
    }

    // Build path: %TEMP%\{GUID}.tmp
    snprintf(outPath, size, "%s%s.tmp", tempPath, guid);
    DEBUG_LOG("[DEBUG] 完整路径: %s\n", outPath);

    return TRUE;
}

// Set restrictive ACL on file/folder - only Administrators can access
static BOOL SetRestrictiveACL(const char* path)
{
    DEBUG_LOG("[DEBUG] 设置ACL权限: %s\n", path);
    PACL pDacl = NULL;
    BOOL result = FALSE;

    // Get Administrators group SID
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID pAdminSid = NULL;

    if (!AllocateAndInitializeSid(&ntAuthority, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0, &pAdminSid)) {
        DEBUG_LOG("[错误] AllocateAndInitializeSid失败!\n");
        return FALSE;
    }

    // Create DACL with only Administrators having full access
    EXPLICIT_ACCESSA ea[1] = {0};
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[0].Trustee.ptstrName = (LPSTR)pAdminSid;

    if (SetEntriesInAclA(1, ea, NULL, &pDacl) == ERROR_SUCCESS) {
        // Apply the DACL to the path (protected = don't inherit from parent)
        if (SetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, pDacl, NULL) == ERROR_SUCCESS) {
            DEBUG_LOG("[DEBUG] ACL设置成功\n");
            result = TRUE;
        } else {
            DEBUG_LOG("[错误] SetNamedSecurityInfoA失败! 错误代码: %lu\n", GetLastError());
        }
        LocalFree(pDacl);
    } else {
        DEBUG_LOG("[错误] SetEntriesInAclA失败!\n");
    }

    FreeSid(pAdminSid);

    return result;
}

// Create directory with restrictive permissions
static BOOL CreateSecureDirectory(const char* path)
{
    DEBUG_LOG("[DEBUG] 创建安全目录: %s\n", path);

    // Create directory
    if (!CreateDirectoryA(path, NULL)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            DEBUG_LOG("[错误] CreateDirectoryA失败! 错误代码: %lu\n", GetLastError());
            return FALSE;
        }
        DEBUG_LOG("[DEBUG] 目录已存在\n");
    } else {
        DEBUG_LOG("[DEBUG] 目录创建成功\n");
    }

    // Set hidden and system attributes
    DEBUG_LOG("[DEBUG] 设置隐藏和系统属性...\n");
    SetFileAttributesA(path, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);

    // Set restrictive ACL
    SetRestrictiveACL(path);

    return TRUE;
}

// Extract embedded resource to file (hidden)
// Note: This function is called from within VMProtect-protected main block
static BOOL ExtractResourceSecure(int resourceId, const char* resourceType, const char* outputPath)
{
    DEBUG_LOG("[DEBUG] 开始资源提取...\n");
    DEBUG_LOG("[DEBUG] 资源ID: %d\n", resourceId);
    DEBUG_LOG("[DEBUG] 资源类型: %s\n", resourceType);
    DEBUG_LOG("[DEBUG] 输出路径: %s\n", outputPath);

    // Step 1: Find resource
    HRSRC hRes = FindResourceA(NULL, MAKEINTRESOURCEA(resourceId), resourceType);
    if (!hRes) {
        DEBUG_LOG("[错误] FindResourceA 失败! 错误代码: %lu\n", GetLastError());
        DEBUG_LOG("[错误] 可能原因:\n");
        DEBUG_LOG("        - 错误 1814: 资源未找到 (资源ID或类型不匹配)\n");
        DEBUG_LOG("        - 错误 1812: 资源类型未找到\n");
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] FindResourceA 成功\n");

    // Step 2: Load resource
    HGLOBAL hData = LoadResource(NULL, hRes);
    if (!hData) {
        DEBUG_LOG("[错误] LoadResource 失败! 错误代码: %lu\n", GetLastError());
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] LoadResource 成功\n");

    // Step 3: Get resource size and lock
    DWORD dataSize = SizeofResource(NULL, hRes);
    DEBUG_LOG("[DEBUG] 资源大小: %lu 字节 (%.2f MB)\n", dataSize, dataSize / (1024.0 * 1024.0));

    void* pData = LockResource(hData);
    if (!pData) {
        DEBUG_LOG("[错误] LockResource 失败!\n");
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] LockResource 成功\n");

    // Step 4: Create output file
    DEBUG_LOG("[DEBUG] 正在创建文件...\n");
    HANDLE hFile = CreateFileA(
        outputPath,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        DEBUG_LOG("[错误] CreateFileA 失败! 错误代码: %lu\n", GetLastError());
        DEBUG_LOG("[错误] 可能原因:\n");
        DEBUG_LOG("        - 错误 5: 拒绝访问 (需要管理员权限)\n");
        DEBUG_LOG("        - 错误 3: 路径未找到 (父目录不存在)\n");
        DEBUG_LOG("        - 错误 32: 文件被占用\n");
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] 文件创建成功\n");

    // Step 5: Write data to file
    DEBUG_LOG("[DEBUG] 正在写入数据...\n");
    DWORD written = 0;
    BOOL success = WriteFile(hFile, pData, dataSize, &written, NULL);

    if (!success) {
        DEBUG_LOG("[错误] WriteFile 失败! 错误代码: %lu\n", GetLastError());
        CloseHandle(hFile);
        return FALSE;
    }

    DEBUG_LOG("[DEBUG] 已写入: %lu / %lu 字节\n", written, dataSize);

    CloseHandle(hFile);

    // Step 6: Verify
    if (written != dataSize) {
        DEBUG_LOG("[错误] 写入不完整! 期望: %lu 字节, 实际: %lu 字节\n", dataSize, written);
        return FALSE;
    }

    DEBUG_LOG("[DEBUG] 资源提取成功!\n");
    return TRUE;
}

// Secure delete: overwrite file with random data before deleting
static void SecureDeleteFile(const char* filePath)
{
    // Remove any protection attributes
    SetFileAttributesA(filePath, FILE_ATTRIBUTE_NORMAL);

    // Open file for writing
    HANDLE hFile = CreateFileA(filePath, GENERIC_WRITE, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile != INVALID_HANDLE_VALUE) {
        // Get file size
        LARGE_INTEGER fileSize;
        if (GetFileSizeEx(hFile, &fileSize) && fileSize.QuadPart > 0) {
            // Overwrite with random data (3 passes for security)
            const DWORD bufferSize = 65536;  // 64KB buffer
            BYTE* buffer = (BYTE*)malloc(bufferSize);

            if (buffer) {
                for (int pass = 0; pass < 3; pass++) {
                    SetFilePointer(hFile, 0, NULL, FILE_BEGIN);

                    LONGLONG remaining = fileSize.QuadPart;
                    while (remaining > 0) {
                        DWORD toWrite = (DWORD)min((LONGLONG)bufferSize, remaining);

                        // Fill with random data
                        for (DWORD i = 0; i < toWrite; i++) {
                            buffer[i] = (BYTE)(rand() & 0xFF);
                        }

                        DWORD written;
                        WriteFile(hFile, buffer, toWrite, &written, NULL);
                        remaining -= written;
                    }

                    FlushFileBuffers(hFile);
                }
                free(buffer);
            }
        }

        // Truncate file to zero length
        SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
        SetEndOfFile(hFile);

        CloseHandle(hFile);
    }

    // Finally delete the file
    DeleteFileA(filePath);
}

// Secure delete: recursively delete folder and all contents with overwrite
static void SecureDeleteFolder(const char* folderPath)
{
    char searchPath[MAX_PATH];
    snprintf(searchPath, sizeof(searchPath), "%s\\*", folderPath);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);

    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(findData.cFileName, ".") == 0 || strcmp(findData.cFileName, "..") == 0) {
                continue;
            }

            char fullPath[MAX_PATH];
            snprintf(fullPath, sizeof(fullPath), "%s\\%s", folderPath, findData.cFileName);

            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                SecureDeleteFolder(fullPath);
            } else {
                SecureDeleteFile(fullPath);
            }
        } while (FindNextFileA(hFind, &findData));

        FindClose(hFind);
    }

    SetFileAttributesA(folderPath, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryA(folderPath);
}

// Simple ZIP file structures
#pragma pack(push, 1)
struct ZipLocalFileHeader {
    DWORD signature;        // 0x04034b50
    WORD versionNeeded;
    WORD flags;
    WORD compression;
    WORD modTime;
    WORD modDate;
    DWORD crc32;
    DWORD compressedSize;
    DWORD uncompressedSize;
    WORD fileNameLength;
    WORD extraFieldLength;
};

struct ZipCentralDirHeader {
    DWORD signature;        // 0x02014b50
    WORD versionMadeBy;
    WORD versionNeeded;
    WORD flags;
    WORD compression;
    WORD modTime;
    WORD modDate;
    DWORD crc32;
    DWORD compressedSize;
    DWORD uncompressedSize;
    WORD fileNameLength;
    WORD extraFieldLength;
    WORD commentLength;
    WORD diskNumberStart;
    WORD internalAttributes;
    DWORD externalAttributes;
    DWORD localHeaderOffset;
};

struct ZipEndOfCentralDir {
    DWORD signature;        // 0x06054b50
    WORD diskNumber;
    WORD centralDirDisk;
    WORD numEntriesThisDisk;
    WORD numEntriesTotal;
    DWORD centralDirSize;
    DWORD centralDirOffset;
    WORD commentLength;
};
#pragma pack(pop)

// Simple DEFLATE decompression using Windows built-in RtlDecompressBuffer
typedef NTSTATUS(WINAPI* RtlDecompressBufferFunc)(
    USHORT CompressionFormat,
    PUCHAR UncompressedBuffer,
    ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer,
    ULONG CompressedBufferSize,
    PULONG FinalUncompressedSize
);

// Unzip using native code (supports stored and deflate)
static BOOL UnzipFile(const char* zipPath, const char* destFolder)
{
    DEBUG_LOG("[DEBUG] 开始解压ZIP文件...\n");
    DEBUG_LOG("[DEBUG] ZIP路径: %s\n", zipPath);
    DEBUG_LOG("[DEBUG] 目标目录: %s\n", destFolder);

    // Read entire zip file
    HANDLE hFile = CreateFileA(zipPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[调试] 无法打开zip文件\n");
        DEBUG_LOG("[错误] 无法打开zip文件! 错误代码: %lu\n", GetLastError());
        return FALSE;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    DEBUG_LOG("[DEBUG] ZIP文件大小: %lu 字节 (%.2f MB)\n", fileSize, fileSize / (1024.0 * 1024.0));

    BYTE* zipData = new BYTE[fileSize];
    DWORD bytesRead;
    if (!ReadFile(hFile, zipData, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        CloseHandle(hFile);
        delete[] zipData;
        printf("[调试] 无法读取zip文件\n");
        DEBUG_LOG("[错误] 读取zip文件失败! 错误代码: %lu\n", GetLastError());
        return FALSE;
    }
    CloseHandle(hFile);
    DEBUG_LOG("[DEBUG] ZIP文件读取成功\n");

    // Find end of central directory
    DEBUG_LOG("[DEBUG] 搜索EOCD记录...\n");
    ZipEndOfCentralDir* eocd = NULL;
    for (int i = fileSize - sizeof(ZipEndOfCentralDir); i >= 0; i--) {
        if (*(DWORD*)(zipData + i) == 0x06054b50) {
            eocd = (ZipEndOfCentralDir*)(zipData + i);
            break;
        }
    }

    if (!eocd) {
        delete[] zipData;
        printf("[调试] 无效的zip文件(无EOCD)\n");
        DEBUG_LOG("[错误] 无效的zip文件(无EOCD)\n");
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] EOCD找到, 文件条目数: %d\n", eocd->numEntriesTotal);

    // Load ntdll for RtlDecompressBuffer
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    RtlDecompressBufferFunc RtlDecompressBuffer = NULL;
    if (hNtdll) {
        RtlDecompressBuffer = (RtlDecompressBufferFunc)GetProcAddress(hNtdll, "RtlDecompressBuffer");
    }

    // Process each entry in central directory
    BYTE* centralDir = zipData + eocd->centralDirOffset;
    for (int i = 0; i < eocd->numEntriesTotal; i++) {
        ZipCentralDirHeader* cdh = (ZipCentralDirHeader*)centralDir;
        if (cdh->signature != 0x02014b50) {
            break;
        }

        // Get filename
        char fileName[MAX_PATH] = {0};
        memcpy(fileName, centralDir + sizeof(ZipCentralDirHeader),
               min((size_t)cdh->fileNameLength, sizeof(fileName) - 1));

        // Build full output path
        char outputPath[MAX_PATH];
        snprintf(outputPath, sizeof(outputPath), "%s\\%s", destFolder, fileName);

        // Convert forward slashes to backslashes
        for (char* p = outputPath; *p; p++) {
            if (*p == '/') *p = '\\';
        }

        // Check if it's a directory
        size_t len = strlen(outputPath);
        if (len > 0 && outputPath[len - 1] == '\\') {
            // Create directory
            CreateDirectoryA(outputPath, NULL);
        } else {
            // Create parent directories if needed
            char parentDir[MAX_PATH];
            strncpy(parentDir, outputPath, sizeof(parentDir) - 1);
            char* lastSlash = strrchr(parentDir, '\\');
            if (lastSlash) {
                *lastSlash = '\0';
                // Create directory recursively
                char tempPath[MAX_PATH] = {0};
                char* token = strtok(parentDir, "\\");
                while (token) {
                    if (strlen(tempPath) > 0) {
                        strcat(tempPath, "\\");
                    }
                    strcat(tempPath, token);
                    CreateDirectoryA(tempPath, NULL);
                    token = strtok(NULL, "\\");
                }
            }

            // Get local file header
            ZipLocalFileHeader* lfh = (ZipLocalFileHeader*)(zipData + cdh->localHeaderOffset);
            BYTE* compressedData = zipData + cdh->localHeaderOffset + sizeof(ZipLocalFileHeader)
                                   + lfh->fileNameLength + lfh->extraFieldLength;

            // Extract file
            BYTE* uncompressedData = NULL;
            DWORD uncompressedSize = cdh->uncompressedSize;

            if (cdh->compression == 0) {
                // Stored (no compression)
                uncompressedData = compressedData;
            } else if (cdh->compression == 8 && RtlDecompressBuffer) {
                // Deflate - use RtlDecompressBuffer with LZNT1 won't work for deflate
                // Fall back to copying raw data for now, or implement deflate
                // For simplicity, let's try a different approach using Shell
                delete[] zipData;
                goto use_shell_fallback;
            } else {
                // Unsupported compression
                printf("[调试] 不支持的压缩方式: %d 文件: %s\n", cdh->compression, fileName);
                centralDir += sizeof(ZipCentralDirHeader) + cdh->fileNameLength +
                              cdh->extraFieldLength + cdh->commentLength;
                continue;
            }

            // Write file
            HANDLE hOut = CreateFileA(outputPath, GENERIC_WRITE, 0, NULL,
                                      CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hOut != INVALID_HANDLE_VALUE) {
                DWORD written;
                WriteFile(hOut, uncompressedData, uncompressedSize, &written, NULL);
                CloseHandle(hOut);
            }
        }

        centralDir += sizeof(ZipCentralDirHeader) + cdh->fileNameLength +
                      cdh->extraFieldLength + cdh->commentLength;
    }

    delete[] zipData;
    return TRUE;

use_shell_fallback:
    // Use Shell API as fallback for compressed files
    {
        // Need to rename to .zip for Shell API
        char zipPathRenamed[MAX_PATH];
        snprintf(zipPathRenamed, sizeof(zipPathRenamed), "%s.zip", zipPath);
        CopyFileA(zipPath, zipPathRenamed, FALSE);

        // Convert to wide strings
        WCHAR wzipPath[MAX_PATH], wdestFolder[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, zipPathRenamed, -1, wzipPath, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, destFolder, -1, wdestFolder, MAX_PATH);

        CoInitialize(NULL);

        IShellDispatch* pShell = NULL;
        HRESULT hr = CoCreateInstance(CLSID_Shell, NULL, CLSCTX_INPROC_SERVER,
                                      IID_IShellDispatch, (void**)&pShell);
        if (SUCCEEDED(hr) && pShell) {
            Folder* pZipFolder = NULL;
            Folder* pDestFolder = NULL;
            VARIANT vZipPath, vDestPath, vOptions;

            VariantInit(&vZipPath);
            vZipPath.vt = VT_BSTR;
            vZipPath.bstrVal = SysAllocString(wzipPath);

            VariantInit(&vDestPath);
            vDestPath.vt = VT_BSTR;
            vDestPath.bstrVal = SysAllocString(wdestFolder);

            hr = pShell->NameSpace(vZipPath, &pZipFolder);
            if (SUCCEEDED(hr) && pZipFolder) {
                hr = pShell->NameSpace(vDestPath, &pDestFolder);
                if (SUCCEEDED(hr) && pDestFolder) {
                    FolderItems* pItems = NULL;
                    hr = pZipFolder->Items(&pItems);
                    if (SUCCEEDED(hr) && pItems) {
                        VARIANT vItems;
                        VariantInit(&vItems);
                        vItems.vt = VT_DISPATCH;
                        vItems.pdispVal = pItems;

                        VariantInit(&vOptions);
                        vOptions.vt = VT_I4;
                        vOptions.lVal = 0x614; // No UI, yes to all, no error UI

                        hr = pDestFolder->CopyHere(vItems, vOptions);

                        // Wait for copy to complete
                        Sleep(1000);

                        pItems->Release();
                    }
                    pDestFolder->Release();
                }
                pZipFolder->Release();
            }

            SysFreeString(vZipPath.bstrVal);
            SysFreeString(vDestPath.bstrVal);
            pShell->Release();
        }

        CoUninitialize();
        DeleteFileA(zipPathRenamed);
        return SUCCEEDED(hr);
    }
}

// Build path to run.exe in folder or subdirectories
static BOOL FindRunExe(const char* folderPath, char* exePath, size_t exePathSize)
{
    DEBUG_LOG("[DEBUG] 搜索run.exe: %s\n", folderPath);

    // First try direct path
    snprintf(exePath, exePathSize, "%s\\run.exe", folderPath);
    if (GetFileAttributesA(exePath) != INVALID_FILE_ATTRIBUTES) {
        DEBUG_LOG("[DEBUG] 找到run.exe: %s\n", exePath);
        return TRUE;
    }

    // Search in subdirectories (zip might extract to a subfolder)
    DEBUG_LOG("[DEBUG] 在子目录中搜索run.exe...\n");
    char searchPath[MAX_PATH];
    snprintf(searchPath, sizeof(searchPath), "%s\\*", folderPath);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);

    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(findData.cFileName, ".") == 0 || strcmp(findData.cFileName, "..") == 0) {
                continue;
            }
            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                char subFolder[MAX_PATH];
                snprintf(subFolder, sizeof(subFolder), "%s\\%s", folderPath, findData.cFileName);
                if (FindRunExe(subFolder, exePath, exePathSize)) {
                    FindClose(hFind);
                    return TRUE;
                }
            }
        } while (FindNextFileA(hFind, &findData));
        FindClose(hFind);
    }

    return FALSE;
}

// Global buffer for capturing child process output
#define OUTPUT_BUFFER_SIZE 65536
static char g_outputBuffer[OUTPUT_BUFFER_SIZE] = {0};
static DWORD g_outputBufferPos = 0;
static HANDLE g_hOutputReadPipe = NULL;

// Execute console app with output capture, returns process handle
static HANDLE ExecuteWithOutputCapture(const char* exePath, const char* workingDir)
{
    DEBUG_LOG("[DEBUG] 启动进程 (启用输出捕获): %s\n", exePath);
    DEBUG_LOG("[DEBUG] 工作目录: %s\n", workingDir);

    // Reset output buffer
    memset(g_outputBuffer, 0, OUTPUT_BUFFER_SIZE);
    g_outputBufferPos = 0;

    // Create pipes for stdout/stderr capture
    HANDLE hOutputWritePipe = NULL;
    SECURITY_ATTRIBUTES sa = {0};
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;  // Allow pipe handles to be inherited
    sa.lpSecurityDescriptor = NULL;

    if (!CreatePipe(&g_hOutputReadPipe, &hOutputWritePipe, &sa, 0)) {
        DEBUG_LOG("[错误] CreatePipe失败! 错误代码: %lu\n", GetLastError());
        return NULL;
    }

    // Ensure read handle is not inherited
    if (!SetHandleInformation(g_hOutputReadPipe, HANDLE_FLAG_INHERIT, 0)) {
        DEBUG_LOG("[错误] SetHandleInformation失败! 错误代码: %lu\n", GetLastError());
        CloseHandle(g_hOutputReadPipe);
        CloseHandle(hOutputWritePipe);
        return NULL;
    }

    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hOutputWritePipe;
    si.hStdError = hOutputWritePipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    char cmdLine[MAX_PATH];
    snprintf(cmdLine, sizeof(cmdLine), "\"%s\"", exePath);

    // Create process with redirected output
    // Note: Child process inherits parent's elevation level (Administrator)
    if (!CreateProcessA(NULL, cmdLine, NULL, NULL, TRUE,  // bInheritHandles = TRUE
                        0, NULL, workingDir, &si, &pi)) {
        DEBUG_LOG("[错误] CreateProcessA失败! 错误代码: %lu\n", GetLastError());
        CloseHandle(g_hOutputReadPipe);
        CloseHandle(hOutputWritePipe);
        return NULL;
    }

    DEBUG_LOG("[DEBUG] 进程创建成功, PID: %lu\n", pi.dwProcessId);
    DEBUG_LOG("[DEBUG] 注意: 子进程继承父进程的管理员权限\n");
    DEBUG_LOG("[DEBUG] 输出管道已建立\n");

    // Close write pipe in parent process (child has its own copy)
    CloseHandle(hOutputWritePipe);

    // Close thread handle, keep process handle
    CloseHandle(pi.hThread);

    return pi.hProcess;
}

// Read available output from child process (non-blocking)
static void ReadProcessOutput()
{
    if (!g_hOutputReadPipe) return;

    DWORD bytesAvailable = 0;
    if (!PeekNamedPipe(g_hOutputReadPipe, NULL, 0, NULL, &bytesAvailable, NULL)) {
        return;  // Pipe closed or error
    }

    if (bytesAvailable == 0) return;

    char tempBuffer[4096];
    DWORD bytesRead = 0;
    DWORD bytesToRead = min(bytesAvailable, sizeof(tempBuffer) - 1);

    if (ReadFile(g_hOutputReadPipe, tempBuffer, bytesToRead, &bytesRead, NULL) && bytesRead > 0) {
        // Append to global output buffer
        DWORD spaceLeft = OUTPUT_BUFFER_SIZE - g_outputBufferPos - 1;
        if (bytesRead > spaceLeft) {
            bytesRead = spaceLeft;  // Prevent buffer overflow
        }

        if (bytesRead > 0) {
            memcpy(g_outputBuffer + g_outputBufferPos, tempBuffer, bytesRead);
            g_outputBufferPos += bytesRead;
            g_outputBuffer[g_outputBufferPos] = '\0';

            DEBUG_LOG("[DEBUG] 捕获输出: %lu 字节\n", bytesRead);
        }
    }
}

// Verify if operation succeeded by checking for success indicators
static BOOL VerifyOperationSuccess(const char* payloadType)
{
    DEBUG_LOG("[DEBUG] 验证操作结果...\n");
    DEBUG_LOG("[DEBUG] 负载类型: %s\n", payloadType);
    DEBUG_LOG("[DEBUG] 捕获的输出大小: %lu 字节\n", g_outputBufferPos);

#ifdef CONSOLE_DEBUG
    printf("\n[DEBUG] === 捕获的完整输出 ===\n");
    printf("%s", g_outputBuffer);
    printf("\n[DEBUG] === 输出结束 ===\n\n");
#endif

    // Check for AMD success indicator
    if (strstr(g_outputBuffer, "[+] 完成") != NULL) {
        DEBUG_LOG("[DEBUG] ✓ 找到成功标识: [+] 完成\n");
        return TRUE;
    }

    // If Intel payload, check for Intel-specific indicators (to be added later)
    // TODO: Add Intel verification when user provides the success text

    DEBUG_LOG("[DEBUG] ✗ 未找到成功标识\n");
    return FALSE;
}

// Terminate process if still running
static void TerminateIfRunning(HANDLE hProcess)
{
    if (hProcess) {
        DWORD exitCode;
        if (GetExitCodeProcess(hProcess, &exitCode) && exitCode == STILL_ACTIVE) {
            DEBUG_LOG("[DEBUG] 终止运行中的进程...\n");
            TerminateProcess(hProcess, 0);
        } else {
            DEBUG_LOG("[DEBUG] 进程已退出, 退出代码: %lu\n", exitCode);
        }
        CloseHandle(hProcess);
    }
}

static BOOL ValidateLicense(void)
{
    DEBUG_LOG("[DEBUG] 开始许可证验证...\n");
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    int hwid_len = VMProtectGetCurrentHWID(NULL, 0);
    char* hwid = new char[hwid_len];
    VMProtectGetCurrentHWID(hwid, hwid_len);

    DEBUG_LOG("[DEBUG] HWID长度: %d\n", hwid_len);
    printf("[*] 硬件ID: %s\n\n", hwid);

    string licenseKey;
    printf("[?] 请输入卡密: ");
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

    printf("[*] 正在验证...\n");
    DEBUG_LOG("[DEBUG] 验证URL: %s\n", url.str().c_str());

    string response = GetHtml(url.str(), INTERNET_DEFAULT_HTTP_PORT);

    DEBUG_LOG("[DEBUG] 服务器响应: %s\n", response.c_str());
    delete[] hwid;

    if (response.find("<|>") == string::npos) {
        printf("[错误] 验证失败。\n");
        printf(response.c_str());
        DEBUG_LOG("[错误] 响应格式无效\n");
        return FALSE;
    }

    vector<string> parts = Split(response, "<|>");
    if (parts.size() < 2) {
        printf("[错误] 验证失败。\n");
        return FALSE;
    }

    string serialNumber = parts[0];

    int status = VMProtectSetSerialNumber(serialNumber.c_str());
    if (status != 0) {
        switch (status) {
            case 1:  printf("[错误] 许可证错误。\n"); break;
            case 2:  printf("[错误] 无效的许可证密钥。\n"); break;
            case 4:  printf("[错误] 许可证已被禁用。\n"); break;
            case 8:  printf("[错误] 许可证已过期。\n"); break;
            case 16: printf("[错误] 已达到使用限制。\n"); break;
            case 32: printf("[错误] 许可证绑定到其他机器。\n"); break;
            case 64: printf("[错误] 许可证不适用于此版本。\n"); break;
            default: printf("[错误] 许可证错误。\n"); break;
        }
        return FALSE;
    }

    status = VMProtectGetSerialNumberState();
    if (status != 0) {
        printf("[错误] 序列号错误。\n");
        DEBUG_LOG("[错误] 序列号状态: %d\n", status);
        return FALSE;
    }

    printf("[+] 许可证验证成功。\n\n");
    DEBUG_LOG("[DEBUG] 许可证验证完成\n");
    return TRUE;
}

// Global DLL handles
static HMODULE g_hFTD3XX = NULL;
static HMODULE g_hLeechCore = NULL;
static LcCreateFunc g_LcCreate = NULL;
static LcCloseFunc g_LcClose = NULL;

// Load required DLLs from executable directory
static BOOL LoadRequiredDlls()
{
    DEBUG_LOG("[DEBUG] 开始加载DLL...\n");
    char exePath[MAX_PATH] = {0};
    char dllPath[MAX_PATH] = {0};

    // Get executable directory
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    char* lastSlash = strrchr(exePath, '\\');
    if (lastSlash) {
        *lastSlash = '\0';
    }
    DEBUG_LOG("[DEBUG] 可执行文件目录: %s\n", exePath);

    // Load FTD3XX.dll first (dependency for leechcore)
    snprintf(dllPath, sizeof(dllPath), "%s\\FTD3XX.dll", exePath);
    DEBUG_LOG("[DEBUG] 加载FTD3XX.dll: %s\n", dllPath);
    g_hFTD3XX = LoadLibraryA(dllPath);
    if (!g_hFTD3XX) {
        printf("[!] 加载FTD3XX.dll失败\n");
        DEBUG_LOG("[错误] LoadLibrary(FTD3XX.dll)失败! 错误代码: %lu\n", GetLastError());
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] FTD3XX.dll加载成功\n");

    // Load leechcore.dll
    snprintf(dllPath, sizeof(dllPath), "%s\\leechcore.dll", exePath);
    DEBUG_LOG("[DEBUG] 加载leechcore.dll: %s\n", dllPath);
    g_hLeechCore = LoadLibraryA(dllPath);
    if (!g_hLeechCore) {
        printf("[!] 加载leechcore.dll失败\n");
        DEBUG_LOG("[错误] LoadLibrary(leechcore.dll)失败! 错误代码: %lu\n", GetLastError());
        FreeLibrary(g_hFTD3XX);
        g_hFTD3XX = NULL;
        return FALSE;
    }
    DEBUG_LOG("[DEBUG] leechcore.dll加载成功\n");

    // Get function pointers
    DEBUG_LOG("[DEBUG] 获取LeechCore函数指针...\n");
    g_LcCreate = (LcCreateFunc)GetProcAddress(g_hLeechCore, "LcCreate");
    g_LcClose = (LcCloseFunc)GetProcAddress(g_hLeechCore, "LcClose");

    if (!g_LcCreate || !g_LcClose) {
        printf("[!] LeechCore函数初始化失败\n");
        DEBUG_LOG("[错误] GetProcAddress失败! LcCreate=%p, LcClose=%p\n", g_LcCreate, g_LcClose);
        FreeLibrary(g_hLeechCore);
        FreeLibrary(g_hFTD3XX);
        g_hLeechCore = NULL;
        g_hFTD3XX = NULL;
        return FALSE;
    }

    DEBUG_LOG("[DEBUG] LeechCore函数指针获取成功\n");
    return TRUE;
}

// Unload DLLs
static void UnloadDlls()
{
    DEBUG_LOG("[DEBUG] 卸载DLL...\n");
    if (g_hLeechCore) {
        FreeLibrary(g_hLeechCore);
        g_hLeechCore = NULL;
        DEBUG_LOG("[DEBUG] leechcore.dll已卸载\n");
    }
    if (g_hFTD3XX) {
        FreeLibrary(g_hFTD3XX);
        g_hFTD3XX = NULL;
        DEBUG_LOG("[DEBUG] FTD3XX.dll已卸载\n");
    }
    g_LcCreate = NULL;
    g_LcClose = NULL;
}

// Display countdown with progress bar and percentage, while reading process output
static void ShowCountdownProgressWithOutput(int totalSeconds)
{
    const int barWidth = 30;
    char bar[64];

    printf("\n");
    fflush(stdout);

    for (int remaining = totalSeconds; remaining >= 0; remaining--) {
        int elapsed = totalSeconds - remaining;
        int filled = (elapsed * barWidth) / totalSeconds;
        int percent = (elapsed * 100) / totalSeconds;

        // Build progress bar string
        for (int i = 0; i < barWidth; i++) {
            if (i < filled) {
                bar[i] = '=';
            } else if (i == filled) {
                bar[i] = '>';
            } else {
                bar[i] = ' ';
            }
        }
        bar[barWidth] = '\0';

        printf("\r    [%s] %3d%%", bar, percent);
        fflush(stdout);

        if (remaining > 0) {
            // Sleep in small intervals to allow frequent output reading
            for (int i = 0; i < 10; i++) {
                Sleep(100);  // 100ms * 10 = 1 second total
                ReadProcessOutput();  // Check for new output
            }
        }
    }
    printf("\n");
    fflush(stdout);
}

// Check if FPGA device is connected using LeechCore
static BOOL CheckDeviceConnection()
{
    DEBUG_LOG("[DEBUG] 检查设备连接...\n");
    if (!g_LcCreate || !g_LcClose) {
        printf("[!] 子模块未初始化\n");
        DEBUG_LOG("[错误] LeechCore函数指针为NULL\n");
        return FALSE;
    }

    printf("[*] 正在检测设备...\n");

    LC_CONFIG cfg = {0};
    cfg.dwVersion = LC_CONFIG_VERSION;
    cfg.dwPrintfVerbosity = 0;  // No verbose output
    strncpy(cfg.szDevice, "fpga", sizeof(cfg.szDevice) - 1);

    DEBUG_LOG("[DEBUG] 调用LcCreate(device=fpga)...\n");
    HANDLE hLC = g_LcCreate(&cfg);
    if (!hLC) {
        printf("[!] 未找到设备，请检查连接。\n");
        DEBUG_LOG("[错误] LcCreate返回NULL\n");
        return FALSE;
    }

    printf("[+] 设备已连接。\n");
    DEBUG_LOG("[DEBUG] 设备连接成功\n");

    // Close the handle, we just wanted to check connection
    g_LcClose(hLC);

    return TRUE;
}

// CPU type enumeration
enum CpuType {
    CPU_AMD = 0,
    CPU_INTEL = 1,
    CPU_INVALID = -1
};

// Get CPU type from user input
static CpuType GetCpuTypeFromUser()
{
    DEBUG_LOG("[DEBUG] 获取CPU类型...\n");
    char input[32] = {0};

    while (true) {
        printf("[?] 请选择CPU类型 (amd/intel): ");
        if (fgets(input, sizeof(input), stdin) == NULL) {
            DEBUG_LOG("[错误] fgets失败\n");
            return CPU_INVALID;
        }

        // Remove newline
        size_t len = strlen(input);
        if (len > 0 && input[len - 1] == '\n') {
            input[len - 1] = '\0';
        }

        DEBUG_LOG("[DEBUG] 用户输入: '%s'\n", input);

        // Convert to lowercase for comparison
        for (char* p = input; *p; p++) {
            *p = (char)tolower((unsigned char)*p);
        }

        if (strlen(input) > 0) {
            if (strcmp(input, "amd") == 0) {
                DEBUG_LOG("[DEBUG] 选择CPU类型: AMD\n");
                return CPU_AMD;
            }
            else if (strcmp(input, "intel") == 0) {
                DEBUG_LOG("[DEBUG] 选择CPU类型: Intel\n");
                return CPU_INTEL;
            }
            else {
                printf("[!] 无效输入，请输入 'amd' 或 'intel'。\n");
                DEBUG_LOG("[DEBUG] 无效输入: '%s'\n", input);
            }
        }
    }
}

// Get resource ID for CPU type
static int GetResourceIdForCpu(CpuType cpuType)
{
    switch (cpuType) {
        case CPU_AMD:   return IDR_PAYLOAD_AMD;
        case CPU_INTEL: return IDR_PAYLOAD_INTEL;
        default:        return 0;
    }
}

// Get CPU name string
static const char* GetCpuName(CpuType cpuType)
{
    switch (cpuType) {
        case CPU_AMD:   return "AMD";
        case CPU_INTEL: return "Intel";
        default:        return "Unknown";
    }
}

// Check if running with administrator privileges
static BOOL IsRunningAsAdmin()
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;

    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }

    return isAdmin;
}

int main(int argc, char* argv[])
{
    (void)argc;
    (void)argv;

    // Set console code page to UTF-8
    SetConsoleOutputCP(65001);
    SetConsoleCP(65001);

    DEBUG_LOG("[DEBUG] ========== 程序启动 ==========\n");

    char securePath[MAX_PATH] = {0};
    char zipPath[MAX_PATH] = {0};

    printf("================================================================\n");
    printf(" 天才少年计划 项目\n");
    printf(" (C) HDC团队\n");
    printf("================================================================\n\n");

    DEBUG_LOG("[DEBUG] 检查管理员权限...\n");
    // Check for administrator privileges
    if (!IsRunningAsAdmin()) {
        printf("[错误] 此程序需要管理员权限。\n");
        printf("        请右键选择'以管理员身份运行'。\n");
        DEBUG_LOG("[错误] 不是管理员权限\n");
        printf("\n按回车键退出...");
        getchar();
        return 1;
    }
    DEBUG_LOG("[DEBUG] 管理员权限确认\n");

    if (!ValidateLicense()) {
        printf("\n按回车键退出...");
        getchar();
        getchar();
        return 1;
    }

    DEBUG_LOG("[DEBUG] 进入VMProtect保护区域\n");
    VMProtectBeginUltraLockByKey("SoftwareReplay_Main");

    // Load required DLLs
    printf("[*] 正在加载驱动...\n");
    if (!LoadRequiredDlls()) {
        printf("[错误] 驱动加载失败，请确保所有的子模块存在。\n");
        DEBUG_LOG("[错误] LoadRequiredDlls()失败\n");
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }
    printf("[+] 驱动加载成功。\n\n");

    // Check device connection with LeechCore
    if (!CheckDeviceConnection()) {
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }
    printf("\n");

    // Get CPU type from user
    CpuType cpuType = GetCpuTypeFromUser();
    if (cpuType == CPU_INVALID) {
        printf("[错误] 获取CPU类型失败。\n");
        DEBUG_LOG("[错误] GetCpuTypeFromUser()返回CPU_INVALID\n");
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        VMProtectEnd();
        return 1;
    }

    int resourceId = GetResourceIdForCpu(cpuType);
    DEBUG_LOG("[DEBUG] 资源ID: %d (CPU类型: %s)\n", resourceId, GetCpuName(cpuType));
    printf("[+] 已选择: %s\n\n", GetCpuName(cpuType));

    // Get secure hidden path
    if (!GetSecureExtractPath(securePath, sizeof(securePath))) {
        printf("[错误] 初始化失败。\n");
        DEBUG_LOG("[错误] GetSecureExtractPath()失败\n");
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }

    // Create secure directory with restrictive ACL
    if (!CreateSecureDirectory(securePath)) {
        printf("[错误] 环境准备失败。\n");
        DEBUG_LOG("[错误] CreateSecureDirectory()失败\n");
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }

    // Build zip file path (hidden file with non-obvious name)
    snprintf(zipPath, sizeof(zipPath), "%s\\cache.dat", securePath);
    DEBUG_LOG("[DEBUG] ZIP文件路径: %s\n", zipPath);

    // Extract embedded zip file to hidden location
    printf("[*] 正在初始化...\n");
    if (!ExtractResourceSecure(resourceId, "BINARY", zipPath)) {
        printf("[错误] 初始化失败。\n");
        DEBUG_LOG("[错误] ExtractResourceSecure()失败\n");
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }

    printf("[+] 准备就绪。\n");

    // Verify zip file exists
    DEBUG_LOG("[DEBUG] 验证ZIP文件存在性...\n");
    if (GetFileAttributesA(zipPath) == INVALID_FILE_ATTRIBUTES) {
        printf("[错误] 文件未找到。\n");
        DEBUG_LOG("[错误] ZIP文件不存在! 错误代码: %lu\n", GetLastError());
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }
    DEBUG_LOG("[DEBUG] ZIP文件存在\n");

    // Unzip the payload
    printf("[*] 正在准备环境...\n");
    if (!UnzipFile(zipPath, securePath)) {
        printf("[错误] 环境准备失败。\n");
        DEBUG_LOG("[错误] UnzipFile()失败\n");
        SecureDeleteFile(zipPath);
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }

    // Secure delete the zip file after extraction
    DEBUG_LOG("[DEBUG] 安全删除ZIP文件...\n");
    SecureDeleteFile(zipPath);

    // Find run.exe in the extracted folder
    char exePath[MAX_PATH] = {0};
    if (!FindRunExe(securePath, exePath, sizeof(exePath))) {
        printf("[错误] 模块未找到。\n");
        DEBUG_LOG("[错误] FindRunExe()失败\n");
        SecureDeleteFolder(securePath);
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }
    DEBUG_LOG("[DEBUG] run.exe路径: %s\n", exePath);

    // Get working directory (folder containing the exe)
    char workingDir[MAX_PATH] = {0};
    strncpy(workingDir, exePath, sizeof(workingDir) - 1);
    char* lastSlash = strrchr(workingDir, '\\');
    if (lastSlash) {
        *lastSlash = '\0';
    }
    DEBUG_LOG("[DEBUG] 工作目录: %s\n", workingDir);

    printf("[*] 正在处理中，请耐心等待...\n");

    // Execute module with output capture
    HANDLE hProcess = ExecuteWithOutputCapture(exePath, workingDir);
    if (!hProcess) {
        printf("[错误] 执行模块失败。\n");
        DEBUG_LOG("[错误] ExecuteWithOutputCapture()失败\n");
        SecureDeleteFolder(securePath);
        UnloadDlls();
        printf("\n按回车键退出...");
        getchar();
        getchar();
        VMProtectEnd();
        return 1;
    }

    // Show 90 second progress bar while module runs and capture output
    DEBUG_LOG("[DEBUG] 等待90秒并捕获输出...\n");
    ShowCountdownProgressWithOutput(90);

    // Read any remaining output before terminating
    for (int i = 0; i < 5; i++) {
        ReadProcessOutput();
        Sleep(100);
    }

    // Terminate child process if still running
    TerminateIfRunning(hProcess);

    // Close output pipe
    if (g_hOutputReadPipe) {
        CloseHandle(g_hOutputReadPipe);
        g_hOutputReadPipe = NULL;
    }

    // Verify operation success
    BOOL success = VerifyOperationSuccess("AMD");  // TODO: Detect payload type

    if (success) {
        printf("\n[+] 操作成功完成。\n");
        DEBUG_LOG("[DEBUG] ✓ 操作验证成功\n");
    } else {
        printf("\n[!] 操作未成功完成，请检查设备连接。\n");
        DEBUG_LOG("[DEBUG] ✗ 操作验证失败\n");
    }

    DEBUG_LOG("[DEBUG] 清理资源...\n");
    printf("\n按回车键退出...");
    getchar();
    fflush(stdout);

    // Secure delete all extracted files (overwrite + delete)
    DEBUG_LOG("[DEBUG] 安全删除提取目录: %s\n", securePath);
    SecureDeleteFolder(securePath);

    // Unload DLLs
    UnloadDlls();

    DEBUG_LOG("[DEBUG] 退出VMProtect保护区域\n");
    VMProtectEnd();

    DEBUG_LOG("[DEBUG] ========== 程序退出 ==========\n");
    return 0;
}
