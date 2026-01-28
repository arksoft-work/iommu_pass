#include "FileEncryption.h"
#include <random>

FileEncryption::FileEncryption() {
    Initialize();
}

FileEncryption::~FileEncryption() {
    Cleanup();
}

bool FileEncryption::Initialize() {
    NTSTATUS status;

    // Open algorithm provider for AES-GCM
    status = BCryptOpenAlgorithmProvider(
        &m_hAlgorithm,
        BCRYPT_AES_ALGORITHM,
        nullptr,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to open AES algorithm provider");
        return false;
    }

    // Set chaining mode to GCM
    status = BCryptSetProperty(
        m_hAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to set GCM mode");
        return false;
    }

    // Generate key object from our key bytes
    status = BCryptGenerateSymmetricKey(
        m_hAlgorithm,
        &m_hKey,
        nullptr,
        0,
        (PUCHAR)ENCRYPTION_KEY,
        KEY_SIZE,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to generate symmetric key");
        return false;
    }

    return true;
}

void FileEncryption::Cleanup() {
    if (m_hKey) {
        BCryptDestroyKey(m_hKey);
        m_hKey = nullptr;
    }
    if (m_hAlgorithm) {
        BCryptCloseAlgorithmProvider(m_hAlgorithm, 0);
        m_hAlgorithm = nullptr;
    }
}

bool FileEncryption::EncryptFile(const std::wstring& inputPath, const std::wstring& outputPath) {
    if (!m_hKey || !m_hAlgorithm) {
        SetError(L"Encryption not initialized");
        return false;
    }

    // Read input file
    auto plaintext = ReadFile(inputPath);
    if (!plaintext.has_value()) {
        SetError(L"Failed to read input file: " + inputPath);
        return false;
    }

    // Generate random IV (nonce)
    BYTE iv[IV_SIZE];
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    for (size_t i = 0; i < IV_SIZE; i++) {
        iv[i] = static_cast<BYTE>(dis(gen));
    }

    // Prepare authentication info for GCM
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv;
    authInfo.cbNonce = IV_SIZE;

    BYTE tag[TAG_SIZE];
    authInfo.pbTag = tag;
    authInfo.cbTag = TAG_SIZE;

    // Calculate ciphertext size
    DWORD cbCiphertext = 0;
    NTSTATUS status = BCryptEncrypt(
        m_hKey,
        plaintext->data(),
        (ULONG)plaintext->size(),
        &authInfo,
        nullptr,
        0,
        nullptr,
        0,
        &cbCiphertext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to calculate ciphertext size");
        return false;
    }

    // Allocate buffer for ciphertext
    std::vector<BYTE> ciphertext(cbCiphertext);

    // Encrypt
    status = BCryptEncrypt(
        m_hKey,
        plaintext->data(),
        (ULONG)plaintext->size(),
        &authInfo,
        nullptr,
        0,
        ciphertext.data(),
        cbCiphertext,
        &cbCiphertext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Encryption failed");
        return false;
    }

    // Write output: [IV (12 bytes)] [Tag (16 bytes)] [Ciphertext]
    std::vector<BYTE> output;
    output.reserve(IV_SIZE + TAG_SIZE + cbCiphertext);
    output.insert(output.end(), iv, iv + IV_SIZE);
    output.insert(output.end(), tag, tag + TAG_SIZE);
    output.insert(output.end(), ciphertext.begin(), ciphertext.end());

    if (!WriteFile(outputPath, output.data(), output.size())) {
        SetError(L"Failed to write encrypted file: " + outputPath);
        return false;
    }

    return true;
}

bool FileEncryption::EncryptBuffer(const void* data, size_t size, const std::wstring& outputPath) {
    if (!m_hKey || !m_hAlgorithm) {
        SetError(L"Encryption not initialized");
        return false;
    }

    if (data == nullptr || size == 0) {
        SetError(L"Invalid input buffer");
        return false;
    }

    const BYTE* plaintext = static_cast<const BYTE*>(data);

    // Generate random IV (nonce)
    BYTE iv[IV_SIZE];
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    for (size_t i = 0; i < IV_SIZE; i++) {
        iv[i] = static_cast<BYTE>(dis(gen));
    }

    // Prepare authentication info for GCM
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv;
    authInfo.cbNonce = IV_SIZE;

    BYTE tag[TAG_SIZE];
    authInfo.pbTag = tag;
    authInfo.cbTag = TAG_SIZE;

    // Calculate ciphertext size
    DWORD cbCiphertext = 0;
    NTSTATUS status = BCryptEncrypt(
        m_hKey,
        const_cast<BYTE*>(plaintext),
        (ULONG)size,
        &authInfo,
        nullptr,
        0,
        nullptr,
        0,
        &cbCiphertext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to calculate ciphertext size");
        return false;
    }

    // Allocate buffer for ciphertext
    std::vector<BYTE> ciphertext(cbCiphertext);

    // Encrypt
    status = BCryptEncrypt(
        m_hKey,
        const_cast<BYTE*>(plaintext),
        (ULONG)size,
        &authInfo,
        nullptr,
        0,
        ciphertext.data(),
        cbCiphertext,
        &cbCiphertext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Encryption failed");
        return false;
    }

    // Write output: [IV (12 bytes)] [Tag (16 bytes)] [Ciphertext]
    std::vector<BYTE> output;
    output.reserve(IV_SIZE + TAG_SIZE + cbCiphertext);
    output.insert(output.end(), iv, iv + IV_SIZE);
    output.insert(output.end(), tag, tag + TAG_SIZE);
    output.insert(output.end(), ciphertext.begin(), ciphertext.end());

    if (!WriteFile(outputPath, output.data(), output.size())) {
        SetError(L"Failed to write encrypted file: " + outputPath);
        return false;
    }

    return true;
}

bool FileEncryption::DecryptFile(const std::wstring& inputPath, const std::wstring& outputPath) {
    if (!m_hKey || !m_hAlgorithm) {
        SetError(L"Encryption not initialized");
        return false;
    }

    // Read encrypted file
    auto encryptedData = ReadFile(inputPath);
    if (!encryptedData.has_value()) {
        SetError(L"Failed to read encrypted file: " + inputPath);
        return false;
    }

    // Check minimum size
    if (encryptedData->size() < IV_SIZE + TAG_SIZE) {
        SetError(L"Invalid encrypted file format (too small)");
        return false;
    }

    // Extract IV, Tag, and Ciphertext
    const BYTE* iv = encryptedData->data();
    const BYTE* tag = encryptedData->data() + IV_SIZE;
    const BYTE* ciphertext = encryptedData->data() + IV_SIZE + TAG_SIZE;
    DWORD ciphertextSize = (DWORD)(encryptedData->size() - IV_SIZE - TAG_SIZE);

    // Prepare authentication info for GCM
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = const_cast<BYTE*>(iv);
    authInfo.cbNonce = IV_SIZE;
    authInfo.pbTag = const_cast<BYTE*>(tag);
    authInfo.cbTag = TAG_SIZE;

    // Calculate plaintext size
    DWORD cbPlaintext = 0;
    NTSTATUS status = BCryptDecrypt(
        m_hKey,
        const_cast<BYTE*>(ciphertext),
        ciphertextSize,
        &authInfo,
        nullptr,
        0,
        nullptr,
        0,
        &cbPlaintext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Failed to calculate plaintext size");
        return false;
    }

    // Allocate buffer for plaintext
    std::vector<BYTE> plaintext(cbPlaintext);

    // Decrypt
    status = BCryptDecrypt(
        m_hKey,
        const_cast<BYTE*>(ciphertext),
        ciphertextSize,
        &authInfo,
        nullptr,
        0,
        plaintext.data(),
        cbPlaintext,
        &cbPlaintext,
        0);

    if (!BCRYPT_SUCCESS(status)) {
        SetError(L"Decryption failed (wrong key or corrupted file)");
        return false;
    }

    // Write decrypted output
    if (!WriteFile(outputPath, plaintext.data(), cbPlaintext)) {
        SetError(L"Failed to write decrypted file: " + outputPath);
        return false;
    }

    return true;
}

std::optional<std::vector<BYTE>> FileEncryption::ReadFile(const std::wstring& path) {
    HANDLE hFile = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hFile == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }

    LARGE_INTEGER fileSize;
    if (!GetFileSizeEx(hFile, &fileSize)) {
        CloseHandle(hFile);
        return std::nullopt;
    }

    if (fileSize.QuadPart > 100 * 1024 * 1024) { // Max 100MB
        CloseHandle(hFile);
        return std::nullopt;
    }

    std::vector<BYTE> buffer(static_cast<size_t>(fileSize.QuadPart));
    DWORD bytesRead = 0;

    if (!::ReadFile(hFile, buffer.data(), (DWORD)buffer.size(), &bytesRead, nullptr)) {
        CloseHandle(hFile);
        return std::nullopt;
    }

    CloseHandle(hFile);
    return buffer;
}

bool FileEncryption::WriteFile(const std::wstring& path, const BYTE* data, size_t size) {
    HANDLE hFile = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD bytesWritten = 0;
    BOOL result = ::WriteFile(hFile, data, (DWORD)size, &bytesWritten, nullptr);

    CloseHandle(hFile);

    return result && bytesWritten == size;
}

void FileEncryption::SetError(const std::wstring& error) {
    m_lastError = error;
}
