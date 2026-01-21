#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>
#include <optional>

#pragma comment(lib, "bcrypt.lib")

class FileEncryption {
public:
    FileEncryption();
    ~FileEncryption();

    // Encrypt a file and save to output path
    // Returns true on success, false on failure
    bool EncryptFile(const std::wstring& inputPath, const std::wstring& outputPath);

    // Encrypt data from memory buffer and save to output path
    // Returns true on success, false on failure
    bool EncryptBuffer(const void* data, size_t size, const std::wstring& outputPath);

    // Decrypt a file and save to output path
    // Returns true on success, false on failure
    bool DecryptFile(const std::wstring& inputPath, const std::wstring& outputPath);

    // Get last error message
    std::wstring GetLastError() const { return m_lastError; }

private:
    static constexpr size_t KEY_SIZE = 32;        // 256 bits
    static constexpr size_t IV_SIZE = 12;          // 96 bits for GCM
    static constexpr size_t TAG_SIZE = 16;         // 128 bits authentication tag

    // Hardcoded key (32 bytes = 256 bits)
    // IMPORTANT: In production, use a more secure key derivation method
    static constexpr unsigned char ENCRYPTION_KEY[KEY_SIZE] = {
        0x6A, 0x5F, 0x8E, 0x3D, 0x9C, 0x2B, 0x7A, 0x1E,
        0x4F, 0xD8, 0x6C, 0x5A, 0x3E, 0x9F, 0x2C, 0x8B,
        0x7D, 0x1A, 0x5E, 0x9C, 0x3F, 0x8D, 0x2A, 0x6E,
        0x4B, 0xD9, 0x7C, 0x5F, 0x3A, 0x9E, 0x2D, 0x8C
    };

    std::wstring m_lastError;

    BCRYPT_ALG_HANDLE m_hAlgorithm = nullptr;
    BCRYPT_KEY_HANDLE m_hKey = nullptr;

    bool Initialize();
    void Cleanup();

    std::optional<std::vector<BYTE>> ReadFile(const std::wstring& path);
    bool WriteFile(const std::wstring& path, const BYTE* data, size_t size);

    void SetError(const std::wstring& error);
};
