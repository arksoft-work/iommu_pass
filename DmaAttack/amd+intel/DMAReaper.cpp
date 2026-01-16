/**
 * @file DMAReaper.cpp
 * @brief DMAReaper Implementation - AMD IOMMU & Intel VT-d Bypass
 */

#include "DMAReaper.h"
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <stdexcept>

//-----------------------------------------------------------------------------
// Constructor / Destructor
//-----------------------------------------------------------------------------

DMAReaper::DMAReaper() {
}

DMAReaper::~DMAReaper() {
    Close();
}

//-----------------------------------------------------------------------------
// Initialization
//-----------------------------------------------------------------------------

bool DMAReaper::Initialize(const char* device, const char* remote) {
    LC_CONFIG config = { 0 };
    config.dwVersion = LC_CONFIG_VERSION;
    config.dwPrintfVerbosity = m_config.verbose ? LC_CONFIG_PRINTF_V : 0;

    bool isRemoteDevice = (strncmp(device, "rpc://", 6) == 0) ||
                          (strncmp(device, "rawudp://", 9) == 0);

    if (remote && remote[0] != '\0') {
        strncpy_s(config.szRemote, remote, MAX_PATH - 1);
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Connecting to remote: %s (device: %s)\n", remote, device);
    } else if (isRemoteDevice) {
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Connecting to: %s\n", device);
    } else {
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Initializing local device: %s\n", device);
    }

    PLC_CONFIG_ERRORINFO pErrorInfo = nullptr;
    m_hLC = LcCreateEx(&config, &pErrorInfo);

    if (!m_hLC) {
        Print("[-] Unable to initialize LeechCore\n");
        if (pErrorInfo) {
            if (pErrorInfo->cwszUserText > 0) {
                Print("[-] Error: %S\n", pErrorInfo->wszUserText);
            }
            LcMemFree(pErrorInfo);
        }
        return false;
    }

    if (pErrorInfo) {
        LcMemFree(pErrorInfo);
    }

    Print("[+] LeechCore device initialized: %s\n", config.szDeviceName);
    return true;
}

void DMAReaper::Close() {
    if (m_hLC) {
        LcClose(m_hLC);
        m_hLC = nullptr;
    }
}

//-----------------------------------------------------------------------------
// Debug / Print helpers
//-----------------------------------------------------------------------------

void DMAReaper::Debug(const char* fmt, ...) {
    if (!m_config.verbose) return;
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

void DMAReaper::Print(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

//-----------------------------------------------------------------------------
// Memory Access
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

//-----------------------------------------------------------------------------
// ACPI Table Search
//-----------------------------------------------------------------------------

bool DMAReaper::ExtractExitBootServices(const uint8_t* efiTableData, size_t size, uint64_t efiTableAddr) {
    if (size < 0x60) return false;
    uint32_t revision = *(uint32_t*)(efiTableData + 0x20);
    uint64_t bsPtr = *(uint64_t*)(efiTableData + 0x60);
    if (revision == 0 || bsPtr == 0 || bsPtr % 8 != 0) return false;
    return true;
}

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

        // Return either IVRS (AMD) or DMAR (Intel)
        if (memcmp(sig, "IVRS", 4) == 0 || memcmp(sig, "DMAR", 4) == 0) {
            return tableAddr;
        }
    }
    return 0;
}

// Validate ACPI table checksum - sum of all bytes should be 0
static bool ValidateAcpiChecksum(const uint8_t* tableData, uint32_t length) {
    uint8_t sum = 0;
    for (uint32_t i = 0; i < length; i++) {
        sum += tableData[i];
    }
    return (sum == 0);
}

uint64_t DMAReaper::SearchForAllTables(int maxAttempts) {
    Print("[*] Step 1: Searching for EFI System Table...\n");
    m_seenCandidates.clear();

    // Step 1: Search for EFI System Table (signature "IBI SYST")
    uint64_t efiSystemTableAddr = 0;

    for (uint64_t addr = 0; addr < RAM_SIZE; addr += 0x1000) {
        uint8_t buffer[8];
        if (ReadBytes(addr, sizeof(buffer), buffer)) {
            if (memcmp(buffer, EFI_SIG, EFI_SIG_SIZE) == 0) {
                // Validate it looks like a real EFI System Table
                uint8_t efiData[0x80];
                if (ReadBytes(addr, sizeof(efiData), efiData)) {
                    if (ExtractExitBootServices(efiData, sizeof(efiData), addr)) {
                        efiSystemTableAddr = addr;
                        Print("[+] Found EFI System Table at 0x%016llX\n", efiSystemTableAddr);
                        break;
                    }
                }
            }
        }
    }

    uint64_t rsdpAddr = 0;
    uint64_t iommuTable = 0;

    // Step 2: If EFI found, extract RSDP from EFI Configuration Table
    if (efiSystemTableAddr) {
        Print("[*] Step 2: Extracting RSDP from EFI Configuration Table...\n");
        rsdpAddr = FindAcpiVendorTable(efiSystemTableAddr);
        if (rsdpAddr) {
            Print("[+] Found RSDP via EFI at 0x%016llX\n", rsdpAddr);
        }
    }

    // Step 3: If EFI method failed, search BIOS regions for RSDP
    if (!rsdpAddr) {
        Print("[*] Step 3: Searching for RSDP in BIOS regions...\n");

        struct { uint64_t start; uint64_t end; const char* name; } regions[] = {
            { 0x000E0000, 0x00100000, "BIOS ROM" },
            { 0x00080000, 0x000A0000, "EBDA" },
        };

        for (const auto& region : regions) {
            for (uint64_t addr = region.start; addr < region.end; addr += 16) {
                uint8_t buffer[sizeof(ACPI_RSDP)];
                if (ReadBytes(addr, sizeof(buffer), buffer)) {
                    if (memcmp(buffer, RSDP_SIG, RSDP_SIG_SIZE) == 0) {
                        rsdpAddr = addr;
                        Print("[+] Found RSDP at 0x%016llX\n", rsdpAddr);
                        break;
                    }
                }
            }
            if (rsdpAddr) break;
        }
    }

    // Step 4: If RSDP found, use ACPI chain
    if (rsdpAddr) {
        Print("[*] Step 4: Following ACPI chain to find IOMMU table...\n");
        iommuTable = FindDmarFromRsdp(rsdpAddr);

        if (iommuTable) {
            // Check if it's DMAR or IVRS
            char sig[5] = {0};
            ReadBytes(iommuTable, 4, (uint8_t*)sig);

            if (memcmp(sig, "DMAR", 4) == 0) {
                m_detectedCpuType = CpuType::Intel;
                m_iommuTableAddr = iommuTable;
                Print("[+] Found DMAR table via ACPI chain at 0x%016llX\n", iommuTable);
                return iommuTable;
            } else if (memcmp(sig, "IVRS", 4) == 0) {
                m_detectedCpuType = CpuType::AMD;
                m_iommuTableAddr = iommuTable;
                Print("[+] Found IVRS table via ACPI chain at 0x%016llX\n", iommuTable);
                return iommuTable;
            }
        }
    }

    // Step 5: Fallback - direct scan for DMAR/IVRS if ACPI chain failed
    Print("[-] ACPI chain failed, falling back to direct memory scan...\n");

    uint64_t foundIvrs = 0;
    uint64_t foundDmar = 0;
    int dmarCandidatesSkipped = 0;

    for (uint64_t baseAddr = DEFAULT_START_ADDR; baseAddr < RAM_SIZE; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < RAM_SIZE) {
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
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < sizeof(ACPI_TABLE_HEADER)) continue;

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                // ACPI tables are 16-byte aligned
                for (DWORD offset = 0; offset + sizeof(ACPI_TABLE_HEADER) <= dataLen; offset += 16) {
                    // Check for IVRS (AMD)
                    if (foundIvrs == 0 && offset + 4 <= dataLen && memcmp(data + offset, "IVRS", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);
                            ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                            if (hdr->Length >= sizeof(IVRS_HEADER) && hdr->Length < 0x10000) {
                                std::vector<uint8_t> fullTable(hdr->Length);
                                if (ReadBytes(absAddr, hdr->Length, fullTable.data())) {
                                    if (ValidateAcpiChecksum(fullTable.data(), hdr->Length)) {
                                        Print("[+] Found IVRS (AMD IOMMU) at 0x%016llX (Length: %u)\n", absAddr, hdr->Length);
                                        foundIvrs = absAddr;
                                        if (m_config.cpuType == CpuType::AMD) {
                                            LcMemFree(ppMEMs);
                                            m_detectedCpuType = CpuType::AMD;
                                            m_iommuTableAddr = foundIvrs;
                                            return foundIvrs;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Check for DMAR (Intel)
                    if (foundDmar == 0 && offset + 4 <= dataLen && memcmp(data + offset, "DMAR", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);
                            if (offset + sizeof(DMAR_HEADER) <= dataLen) {
                                ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                                if (hdr->Length > sizeof(DMAR_HEADER) && hdr->Length < 4096) {
                                    std::vector<uint8_t> fullTable(hdr->Length);
                                    if (ReadBytes(absAddr, hdr->Length, fullTable.data())) {
                                        if (ValidateAcpiChecksum(fullTable.data(), hdr->Length)) {
                                            DMAR_HEADER* dmarHdr = (DMAR_HEADER*)fullTable.data();
                                            if (dmarHdr->HostAddressWidth >= 38 && dmarHdr->HostAddressWidth <= 52) {
                                                Print("[+] Found DMAR (Intel VT-d) at 0x%016llX (Length: %u)\n", absAddr, hdr->Length);
                                                foundDmar = absAddr;
                                                if (m_config.cpuType == CpuType::Intel) {
                                                    LcMemFree(ppMEMs);
                                                    m_detectedCpuType = CpuType::Intel;
                                                    m_iommuTableAddr = foundDmar;
                                                    return foundDmar;
                                                }
                                            } else {
                                                dmarCandidatesSkipped++;
                                            }
                                        } else {
                                            dmarCandidatesSkipped++;
                                        }
                                    }
                                } else {
                                    dmarCandidatesSkipped++;
                                }
                            }
                        }
                    }

                    // If we found a table in auto-detect mode, return it
                    if (m_config.cpuType == CpuType::Auto && (foundIvrs != 0 || foundDmar != 0)) {
                        LcMemFree(ppMEMs);
                        if (foundIvrs != 0) {
                            m_detectedCpuType = CpuType::AMD;
                            m_iommuTableAddr = foundIvrs;
                            return foundIvrs;
                        } else {
                            m_detectedCpuType = CpuType::Intel;
                            m_iommuTableAddr = foundDmar;
                            return foundDmar;
                        }
                    }
                }
            }

            LcMemFree(ppMEMs);

            // Early exit if found
            if (foundIvrs != 0 || foundDmar != 0) {
                break;
            }
        }
    }

    // Return whichever we found
    if (foundIvrs != 0) {
        m_detectedCpuType = CpuType::AMD;
        m_iommuTableAddr = foundIvrs;
        return foundIvrs;
    }
    if (foundDmar != 0) {
        m_detectedCpuType = CpuType::Intel;
        m_iommuTableAddr = foundDmar;
        return foundDmar;
    }

    if (dmarCandidatesSkipped > 0) {
        Print("[!] Skipped %d DMAR candidates (checksum/validation failed)\n", dmarCandidatesSkipped);
    }

    return 0;
}

//-----------------------------------------------------------------------------
// Common IOMMU Functions (dispatch to AMD/Intel)
//-----------------------------------------------------------------------------

uint64_t DMAReaper::FindIommuMmioBase() {
    Print("[*] Searching for IOMMU MMIO base...\n");

    uint64_t tableAddr = SearchForAllTables(m_config.intensity);
    if (tableAddr == 0) {
        Print("[-] Failed to find IOMMU table (IVRS/DMAR)\n");
        return 0;
    }

    if (m_detectedCpuType == CpuType::AMD) {
        Print("[+] Detected AMD IOMMU\n");
        return FindAmdIommuMmioBase();
    } else if (m_detectedCpuType == CpuType::Intel) {
        Print("[+] Detected Intel VT-d\n");
        return FindIntelVtdMmioBase();
    }

    Print("[-] Unknown CPU type\n");
    return 0;
}

uint64_t DMAReaper::GetDeviceTableBase(uint64_t mmioBase) {
    if (m_detectedCpuType == CpuType::AMD) {
        // AMD: Read Device Table Base from MMIO
        uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
        uint32_t devTableBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_HIGH);
        uint64_t devTableBase = ((uint64_t)devTableBaseHigh << 32) | devTableBaseLow;
        return devTableBase & 0xFFFFFFFFFFFFF000ULL;
    } else if (m_detectedCpuType == CpuType::Intel) {
        // Intel: Read Root Table Address from MMIO
        uint64_t rtaddr = ReadU64(mmioBase + INTEL_VTD_MMIO::RTADDR_REG);
        return rtaddr & 0xFFFFFFFFFFFFF000ULL;
    }
    return 0;
}

bool DMAReaper::PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    if (m_detectedCpuType == CpuType::AMD) {
        //return AmdPreemptiveProtect(mmioBase, deviceId);
        return false;
    } else if (m_detectedCpuType == CpuType::Intel) {
        return IntelPreemptiveProtect(mmioBase, deviceId);
    }
    Print("[-] Unknown CPU type\n");
    return false;
}

bool DMAReaper::ScanDeviceTable(uint64_t deviceTableBase) {
    if (m_detectedCpuType == CpuType::AMD) {
        return AmdScanDeviceTable(deviceTableBase);
    } else if (m_detectedCpuType == CpuType::Intel) {
        return IntelScanRootTable(deviceTableBase);
    }
    Print("[-] Unknown CPU type\n");
    return false;
}

uint64_t DMAReaper::FindUnusedPhysicalMemory() {
    const uint64_t baseAddr = 0x40000000;  // 1GB mark
    Print("[+] Using physical memory at 0x%016llX for page tables\n", baseAddr);
    return baseAddr;
}

//=============================================================================
// AMD IOMMU Implementation
//=============================================================================

uint64_t DMAReaper::FindAmdIommuMmioBase() {
    IVRS_HEADER ivrsHeader;
    if (!ReadBytes(m_iommuTableAddr, sizeof(ivrsHeader), (uint8_t*)&ivrsHeader)) {
        Print("[-] Failed to read IVRS header\n");
        return 0;
    }

    Print("[+] IVRS table at: 0x%016llX (Length: %u)\n", m_iommuTableAddr, ivrsHeader.Header.Length);

    std::vector<uint8_t> tableData(ivrsHeader.Header.Length);
    if (!ReadBytes(m_iommuTableAddr, ivrsHeader.Header.Length, tableData.data())) {
        Print("[-] Failed to read full IVRS table\n");
        return 0;
    }

    size_t offset = sizeof(IVRS_HEADER);
    while (offset < ivrsHeader.Header.Length) {
        uint8_t blockType = tableData[offset];
        uint16_t blockLength = *(uint16_t*)(tableData.data() + offset + 2);
        if (blockLength == 0) break;

        // IVHD block types: 0x10 (Legacy), 0x11 (Standard), 0x40 (Extended)
        if (blockType == 0x10 || blockType == 0x11 || blockType == 0x40) {
            if (offset + 16 <= ivrsHeader.Header.Length) {
                uint64_t mmioBase = *(uint64_t*)(tableData.data() + offset + 8);
                Print("[+] AMD IOMMU MMIO Base: 0x%016llX\n", mmioBase);
                return mmioBase;
            }
        }
        offset += blockLength;
    }

    Print("[-] No IVHD block found in IVRS table\n");
    return 0;
}

uint64_t DMAReaper::BuildAmdIdentityPageTables(uint64_t baseAddr) {
    Print("[*] Building AMD identity-mapped page tables at 0x%016llX\n", baseAddr);

    const uint64_t PAGE_SIZE_LOCAL = 0x1000;
    const uint64_t LARGE_PAGE_SIZE = 0x200000;  // 2MB
    const int NUM_GB_TO_MAP = 64;

    // AMD IOMMU PTE: Present=bit0, IR=bit61, IW=bit62
    const uint64_t PERM_BITS = (1ULL << 0) | (1ULL << 61) | (1ULL << 62);
    const uint64_t LARGE_PAGE_BIT = (1ULL << 7);

    uint64_t pml4Addr = baseAddr;
    uint64_t pdptAddr = baseAddr + PAGE_SIZE_LOCAL;
    uint64_t pdBaseAddr = baseAddr + (2 * PAGE_SIZE_LOCAL);

    // Build PML4
    uint8_t pml4[0x1000] = {0};
    uint64_t* pml4Entries = (uint64_t*)pml4;
    pml4Entries[0] = pdptAddr | PERM_BITS;
    if (!WriteBytes(pml4Addr, 0x1000, pml4)) {
        Print("[-] Failed to write PML4\n");
        return 0;
    }

    // Build PDPT
    uint8_t pdpt[0x1000] = {0};
    uint64_t* pdptEntries = (uint64_t*)pdpt;
    for (int i = 0; i < NUM_GB_TO_MAP; i++) {
        pdptEntries[i] = (pdBaseAddr + (i * PAGE_SIZE_LOCAL)) | PERM_BITS;
    }
    if (!WriteBytes(pdptAddr, 0x1000, pdpt)) {
        Print("[-] Failed to write PDPT\n");
        return 0;
    }

    // Build PD tables
    for (int pdIndex = 0; pdIndex < NUM_GB_TO_MAP; pdIndex++) {
        uint8_t pd[0x1000] = {0};
        uint64_t* pdEntries = (uint64_t*)pd;
        for (int i = 0; i < 512; i++) {
            uint64_t physAddr = ((uint64_t)pdIndex * 512 + i) * LARGE_PAGE_SIZE;
            pdEntries[i] = physAddr | PERM_BITS | LARGE_PAGE_BIT;
        }
        if (!WriteBytes(pdBaseAddr + (pdIndex * PAGE_SIZE_LOCAL), 0x1000, pd)) {
            Print("[-] Failed to write PD[%d]\n", pdIndex);
            return 0;
        }
    }

    Print("[+] AMD page tables built: %d GB identity mapping\n", NUM_GB_TO_MAP);
    return pml4Addr;
}

bool DMAReaper::ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte) {
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));
    return ReadBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (uint8_t*)&dte);
}

bool DMAReaper::WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte) {
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));
    return WriteBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (const uint8_t*)&dte);
}

bool DMAReaper::AmdPreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  AMD IOMMU Preemptive Protection\n");
    Print("============================================================\n");
    Print("  MMIO Base: 0x%016llX\n", mmioBase);
    Print("  Device ID: 0x%04X\n", deviceId);
    Print("============================================================\n\n");

    // Step 1: Get Device Table Base
    Print("[*] Step 1: Locating Device Table Base...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Failed to get Device Table Base\n");
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    // Step 2: Read current DTE
    Print("[*] Step 2: Reading current DTE...\n");
    AMD_DEVICE_TABLE_ENTRY currentDte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, currentDte)) {
        Print("[-] Failed to read current DTE\n");
        return false;
    }

    bool currentValid = (currentDte.qword0 & 0x1) != 0;
    int currentMode = (currentDte.qword0 >> 9) & 0x7;
    uint64_t currentRoot = currentDte.qword0 & 0x000FFFFFFFFFF000ULL;

    Print("[+] Current DTE: Valid=%s, Mode=%d, Root=0x%016llX\n\n",
          currentValid ? "YES" : "NO", currentMode, currentRoot);

    // Step 3: Find memory for page tables
    Print("[*] Step 3: Finding memory for page tables...\n");
    uint64_t tableMemory = FindUnusedPhysicalMemory();
    if (tableMemory == 0) {
        Print("[-] Failed to find unused memory\n");
        return false;
    }

    // Step 4: Build identity-mapped page tables
    Print("[*] Step 4: Building page tables...\n");
    uint64_t pageTableRoot = BuildAmdIdentityPageTables(tableMemory);
    if (pageTableRoot == 0) {
        Print("[-] Failed to build page tables\n");
        return false;
    }
    Print("[+] Page tables at: 0x%016llX\n\n", pageTableRoot);

    // Step 5: Create new DTE
    Print("[*] Step 5: Creating new DTE...\n");
    AMD_DEVICE_TABLE_ENTRY newDte;
    newDte.qword0 = 0x6000000000000000ULL |
                    (pageTableRoot & 0x000FFFFFFFFFF000ULL) |
                    (4ULL << 9) |  // Mode = 4 (4-level paging)
                    0x3;           // Valid=1, TV=1
    newDte.qword1 = currentDte.qword1 != 0 ? currentDte.qword1 : 0x0000010000000001ULL;
    newDte.qword2 = currentDte.qword2;
    newDte.qword3 = 0;

    // Step 6: Write new DTE
    Print("[*] Step 6: Writing new DTE...\n");
    if (!WriteDeviceTableEntry(deviceTableBase, deviceId, newDte)) {
        Print("[-] Failed to write DTE\n");
        return false;
    }

    // Reinforce DTE write
    for (int i = 0; i < 10; i++) {
        WriteDeviceTableEntry(deviceTableBase, deviceId, newDte);
        Sleep(5);
    }
    Print("[+] DTE written successfully\n\n");

    // Step 7: Verify
    Print("[*] Step 7: Verifying...\n");
    AMD_DEVICE_TABLE_ENTRY verifyDte;
    if (ReadDeviceTableEntry(deviceTableBase, deviceId, verifyDte)) {
        uint64_t verifyRoot = verifyDte.qword0 & 0x000FFFFFFFFFF000ULL;
        int verifyMode = (verifyDte.qword0 >> 9) & 0x7;

        if (verifyRoot == pageTableRoot && verifyMode == 4) {
            Print("[+] SUCCESS: DTE configured correctly!\n");
        } else {
            Print("[!] WARNING: DTE values unexpected\n");
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  AMD Preemptive Protection Complete\n");
    Print("  Page Table Root: 0x%016llX\n", pageTableRoot);
    Print("  Run the game NOW while protection is active!\n");
    Print("============================================================\n\n");

    return true;
}

bool DMAReaper::AnalyzeAmdPageTableRanges(uint64_t pageTableRoot, int pagingMode) {
    if (pagingMode == 0 || pageTableRoot == 0) {
        Print("  Passthrough mode - all memory accessible\n");
        return true;
    }

    // Detect RAM size via DMA probing
    uint64_t ramGigabytes = 0;
    uint8_t probeBuf[8];
    for (uint64_t gb = 256; gb >= 1; gb--) {
        uint64_t probeAddr = (gb - 1) * 0x40000000ULL + 0x1000;
        if (ReadBytes(probeAddr, sizeof(probeBuf), probeBuf)) {
            ramGigabytes = gb;
            break;
        }
    }

    if (ramGigabytes == 0) ramGigabytes = 4;

    Print("  Target RAM: %llu GB\n", ramGigabytes);

    // Read PML4
    uint8_t pml4Data[0x1000];
    if (!ReadBytes(pageTableRoot, 0x1000, pml4Data)) {
        Print("  [-] Failed to read PML4\n");
        return false;
    }

    uint64_t* pml4Entries = (uint64_t*)pml4Data;
    if (!(pml4Entries[0] & 0x1)) {
        Print("  BLOCKED: All memory (PML4[0] not present)\n");
        return true;
    }

    uint64_t pdptAddr = pml4Entries[0] & 0x000FFFFFFFFFF000ULL;
    uint8_t pdptData[0x1000];
    if (!ReadBytes(pdptAddr, 0x1000, pdptData)) {
        Print("  [-] Failed to read PDPT\n");
        return false;
    }

    uint64_t allowedGB = 0, blockedGB = 0;
    uint64_t* pdptEntries = (uint64_t*)pdptData;
    for (uint64_t gb = 0; gb < ramGigabytes && gb < 512; gb++) {
        if (pdptEntries[gb] & 0x1) {
            allowedGB++;
        } else {
            blockedGB++;
        }
    }

    Print("  ALLOWED: %llu GB, BLOCKED: %llu GB\n", allowedGB, blockedGB);
    return true;
}

bool DMAReaper::AmdScanDeviceTable(uint64_t deviceTableBase) {
    Print("Scanning for PROTECTED devices (AMD IOMMU, Bus 0-10)...\n\n");

    int protectedDevices = 0;
    std::set<uint64_t> seenPageTableRoots;

    struct ProtectedDevice {
        uint16_t deviceId;
        uint8_t bus, dev, func;
        int pagingMode;
        uint64_t pageTableRoot;
    };
    std::vector<ProtectedDevice> protectedList;

    for (uint16_t deviceId = 0x0000; deviceId <= 0x0AFF; deviceId++) {
        AMD_DEVICE_TABLE_ENTRY dte;
        if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
            continue;
        }

        bool valid = (dte.qword0 & 0x1) != 0;
        if (!valid) continue;

        bool translationValid = (dte.qword0 & 0x2) != 0;
        int pagingMode = (dte.qword0 >> 9) & 0x7;
        uint64_t pageTableRoot = dte.qword0 & 0x000FFFFFFFFFF000ULL;

        if (translationValid && pagingMode > 0 && pageTableRoot != 0) {
            ProtectedDevice pd;
            pd.deviceId = deviceId;
            pd.bus = (deviceId >> 8) & 0xFF;
            pd.dev = (deviceId >> 3) & 0x1F;
            pd.func = deviceId & 0x07;
            pd.pagingMode = pagingMode;
            pd.pageTableRoot = pageTableRoot;

            protectedList.push_back(pd);
            protectedDevices++;
        }
    }

    if (protectedDevices == 0) {
        Print("[+] No protected devices found - all devices have passthrough access!\n");
        return true;
    }

    Print("============================================================\n");
    Print("  Found %d PROTECTED devices:\n", protectedDevices);
    Print("============================================================\n\n");

    Print("DeviceID  Bus:Dev.Fn  Mode  PageTableRoot\n");
    Print("----------------------------------------------------------\n");

    for (const auto& pd : protectedList) {
        Print("0x%04X    %02X:%02X.%X     %d     0x%016llX\n",
              pd.deviceId, pd.bus, pd.dev, pd.func,
              pd.pagingMode, pd.pageTableRoot);
    }
    Print("----------------------------------------------------------\n");

    for (const auto& pd : protectedList) {
        if (seenPageTableRoots.find(pd.pageTableRoot) != seenPageTableRoots.end()) {
            continue;
        }
        seenPageTableRoots.insert(pd.pageTableRoot);

        Print("\n============================================================\n");
        Print("  Page Table 0x%016llX (Mode=%d)\n", pd.pageTableRoot, pd.pagingMode);
        Print("============================================================\n");

        AnalyzeAmdPageTableRanges(pd.pageTableRoot, pd.pagingMode);
    }

    return true;
}

//=============================================================================
// Intel VT-d Implementation
//=============================================================================

uint64_t DMAReaper::FindIntelVtdMmioBase() {
    DMAR_HEADER dmarHeader;
    if (!ReadBytes(m_iommuTableAddr, sizeof(dmarHeader), (uint8_t*)&dmarHeader)) {
        Print("[-] Failed to read DMAR header\n");
        return 0;
    }

    Print("[+] DMAR table at: 0x%016llX (Length: %u)\n", m_iommuTableAddr, dmarHeader.Header.Length);

    // Validate DMAR table length - must be larger than header to contain DRHD
    if (dmarHeader.Header.Length <= sizeof(DMAR_HEADER)) {
        Print("[-] Invalid DMAR table: Length %u is too small (need > %zu)\n",
              dmarHeader.Header.Length, sizeof(DMAR_HEADER));
        Print("[!] This may be a false positive DMAR signature. Ensure VT-d is enabled in BIOS.\n");
        return 0;
    }

    Print("[+] Host Address Width: %d bits\n", dmarHeader.HostAddressWidth + 1);

    std::vector<uint8_t> tableData(dmarHeader.Header.Length);
    if (!ReadBytes(m_iommuTableAddr, dmarHeader.Header.Length, tableData.data())) {
        Print("[-] Failed to read full DMAR table\n");
        return 0;
    }

    // Parse remapping structures - look for DRHD
    size_t offset = sizeof(DMAR_HEADER);
    while (offset + 4 <= dmarHeader.Header.Length) {
        uint16_t structType = *(uint16_t*)(tableData.data() + offset);
        uint16_t structLength = *(uint16_t*)(tableData.data() + offset + 2);

        Debug("[*] DMAR structure at offset %zu: Type=0x%04X, Length=%u\n", offset, structType, structLength);

        if (structLength == 0) break;

        // DRHD = 0x0000
        if (structType == 0x0000 && offset + sizeof(DMAR_DRHD) <= dmarHeader.Header.Length) {
            DMAR_DRHD* drhd = (DMAR_DRHD*)(tableData.data() + offset);
            Print("[+] Found DRHD: Segment=%d, Flags=0x%02X\n", drhd->Segment, drhd->Flags);
            Print("[+] Intel VT-d MMIO Base: 0x%016llX\n", drhd->RegisterBase);
            return drhd->RegisterBase;
        }

        offset += structLength;
    }

    Print("[-] No DRHD structure found in DMAR table\n");
    return 0;
}

uint64_t DMAReaper::BuildIntelIdentityPageTables(uint64_t baseAddr) {
    Print("[*] Building Intel identity-mapped page tables at 0x%016llX\n", baseAddr);

    const uint64_t PAGE_SIZE_LOCAL = 0x1000;
    const uint64_t LARGE_PAGE_SIZE = 0x200000;  // 2MB
    const int NUM_GB_TO_MAP = 64;

    // Intel VT-d PTE: R=bit0, W=bit1, SuperPage=bit7
    const uint64_t PERM_BITS = 0x3;  // R + W
    const uint64_t LARGE_PAGE_BIT = (1ULL << 7);

    uint64_t pml4Addr = baseAddr;
    uint64_t pdptAddr = baseAddr + PAGE_SIZE_LOCAL;
    uint64_t pdBaseAddr = baseAddr + (2 * PAGE_SIZE_LOCAL);

    // Build PML4
    uint8_t pml4[0x1000] = {0};
    uint64_t* pml4Entries = (uint64_t*)pml4;
    pml4Entries[0] = pdptAddr | PERM_BITS;
    if (!WriteBytes(pml4Addr, 0x1000, pml4)) {
        Print("[-] Failed to write PML4\n");
        return 0;
    }

    // Build PDPT
    uint8_t pdpt[0x1000] = {0};
    uint64_t* pdptEntries = (uint64_t*)pdpt;
    for (int i = 0; i < NUM_GB_TO_MAP; i++) {
        pdptEntries[i] = (pdBaseAddr + (i * PAGE_SIZE_LOCAL)) | PERM_BITS;
    }
    if (!WriteBytes(pdptAddr, 0x1000, pdpt)) {
        Print("[-] Failed to write PDPT\n");
        return 0;
    }

    // Build PD tables with 2MB large pages
    for (int pdIndex = 0; pdIndex < NUM_GB_TO_MAP; pdIndex++) {
        uint8_t pd[0x1000] = {0};
        uint64_t* pdEntries = (uint64_t*)pd;
        for (int i = 0; i < 512; i++) {
            uint64_t physAddr = ((uint64_t)pdIndex * 512 + i) * LARGE_PAGE_SIZE;
            pdEntries[i] = physAddr | PERM_BITS | LARGE_PAGE_BIT;
        }
        if (!WriteBytes(pdBaseAddr + (pdIndex * PAGE_SIZE_LOCAL), 0x1000, pd)) {
            Print("[-] Failed to write PD[%d]\n", pdIndex);
            return 0;
        }
    }

    Print("[+] Intel page tables built: %d GB identity mapping\n", NUM_GB_TO_MAP);
    return pml4Addr;
}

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

bool DMAReaper::IntelPreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  Intel VT-d Preemptive Protection\n");
    Print("============================================================\n");
    Print("  MMIO Base: 0x%016llX\n", mmioBase);
    Print("  Device ID: 0x%04X\n", deviceId);
    Print("============================================================\n\n");

    uint8_t bus = (deviceId >> 8) & 0xFF;
    uint8_t dev = (deviceId >> 3) & 0x1F;
    uint8_t func = deviceId & 0x07;
    uint8_t devfn = (dev << 3) | func;

    Print("[*] Target: Bus %02X, Dev %02X, Func %X (devfn=0x%02X)\n\n", bus, dev, func, devfn);

    // Step 1: Get Root Table Base
    Print("[*] Step 1: Locating Root Table Base...\n");
    uint64_t rootTableBase = GetDeviceTableBase(mmioBase);
    if (rootTableBase == 0) {
        Print("[-] Failed to get Root Table Base\n");
        return false;
    }
    Print("[+] Root Table Base: 0x%016llX\n\n", rootTableBase);

    // Step 2: Read current Root Table Entry for this bus
    Print("[*] Step 2: Reading Root Table Entry for bus %02X...\n", bus);
    INTEL_ROOT_TABLE_ENTRY currentRte;
    if (!ReadRootTableEntry(rootTableBase, bus, currentRte)) {
        Print("[-] Failed to read Root Table Entry\n");
        return false;
    }

    bool rtePresent = currentRte.IsPresent();
    uint64_t contextTableBase = currentRte.GetContextTablePtr();

    Print("[+] Current RTE: Present=%s, ContextTable=0x%016llX\n\n",
          rtePresent ? "YES" : "NO", contextTableBase);

    // Step 3: Find memory for our structures
    Print("[*] Step 3: Finding memory for page tables and context table...\n");
    uint64_t tableMemory = FindUnusedPhysicalMemory();
    if (tableMemory == 0) {
        Print("[-] Failed to find unused memory\n");
        return false;
    }

    // Layout:
    //   tableMemory + 0x00000: Page Tables (PML4, PDPT, PDs) - ~264KB
    //   tableMemory + 0x50000: Context Table (4KB)
    uint64_t pageTableBase = tableMemory;
    uint64_t newContextTableBase = tableMemory + 0x50000;

    // Step 4: Build identity-mapped page tables
    Print("[*] Step 4: Building page tables...\n");
    uint64_t pageTableRoot = BuildIntelIdentityPageTables(pageTableBase);
    if (pageTableRoot == 0) {
        Print("[-] Failed to build page tables\n");
        return false;
    }
    Print("[+] Page tables at: 0x%016llX\n\n", pageTableRoot);

    // Step 5: Create/update Context Table
    Print("[*] Step 5: Creating Context Table...\n");

    // If there's an existing context table, we might need to copy it
    // For simplicity, we'll create a new one with just our device entry
    uint8_t contextTable[0x1000] = {0};

    // Create Context Table Entry for our device
    INTEL_CONTEXT_TABLE_ENTRY* ctePtr = (INTEL_CONTEXT_TABLE_ENTRY*)contextTable + devfn;

    // Intel CTE format:
    //   lo[0]: Present
    //   lo[1]: Fault Processing Disable
    //   lo[3:2]: Translation Type (1 = translate all, 2 = pass-through)
    //   lo[51:12]: Second Level Page Table Pointer
    //   hi[2:0]: Address Width (AGAW) - 2 = 48-bit (4-level), 1 = 39-bit (3-level)
    //   hi[23:8]: Domain ID

    ctePtr->lo = 0x1 |                                    // Present
                 (1ULL << 2) |                            // Translation Type = 1 (translate all)
                 (pageTableRoot & 0x000FFFFFFFFFF000ULL); // Page Table Pointer
    ctePtr->hi = 0x2 |                                    // AGAW = 2 (48-bit, 4-level)
                 (1ULL << 8);                             // Domain ID = 1

    if (!WriteBytes(newContextTableBase, 0x1000, contextTable)) {
        Print("[-] Failed to write Context Table\n");
        return false;
    }
    Print("[+] Context Table at: 0x%016llX\n\n", newContextTableBase);

    // Step 6: Update Root Table Entry to point to our Context Table
    Print("[*] Step 6: Updating Root Table Entry...\n");
    INTEL_ROOT_TABLE_ENTRY newRte;
    newRte.lo = 0x1 | (newContextTableBase & 0x000FFFFFFFFFF000ULL);  // Present + Context Table Ptr
    newRte.hi = 0;

    if (!WriteRootTableEntry(rootTableBase, bus, newRte)) {
        Print("[-] Failed to write Root Table Entry\n");
        return false;
    }

    // Reinforce write
    for (int i = 0; i < 10; i++) {
        WriteRootTableEntry(rootTableBase, bus, newRte);
        Sleep(5);
    }
    Print("[+] Root Table Entry written successfully\n\n");

    // Step 7: Verify
    Print("[*] Step 7: Verifying...\n");
    INTEL_ROOT_TABLE_ENTRY verifyRte;
    if (ReadRootTableEntry(rootTableBase, bus, verifyRte)) {
        if (verifyRte.IsPresent() && verifyRte.GetContextTablePtr() == newContextTableBase) {
            Print("[+] SUCCESS: Root Table Entry configured correctly!\n");
        } else {
            Print("[!] WARNING: Root Table Entry values unexpected\n");
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  Intel VT-d Preemptive Protection Complete\n");
    Print("  Root Table Entry: Bus %02X -> Context Table 0x%016llX\n", bus, newContextTableBase);
    Print("  Context Table Entry: devfn %02X -> Page Table 0x%016llX\n", devfn, pageTableRoot);
    Print("  Run the game NOW while protection is active!\n");
    Print("============================================================\n\n");

    return true;
}

bool DMAReaper::AnalyzeIntelPageTableRanges(uint64_t pageTableRoot, int level) {
    if (pageTableRoot == 0) {
        Print("  No page table - pass-through mode\n");
        return true;
    }

    // Similar to AMD, read PML4 and check entries
    uint8_t pml4Data[0x1000];
    if (!ReadBytes(pageTableRoot, 0x1000, pml4Data)) {
        Print("  [-] Failed to read PML4\n");
        return false;
    }

    uint64_t* pml4Entries = (uint64_t*)pml4Data;
    if (!(pml4Entries[0] & 0x1)) {  // Intel uses bit 0 for R (present)
        Print("  BLOCKED: All memory (PML4[0] not present)\n");
        return true;
    }

    uint64_t pdptAddr = pml4Entries[0] & 0x000FFFFFFFFFF000ULL;
    uint8_t pdptData[0x1000];
    if (!ReadBytes(pdptAddr, 0x1000, pdptData)) {
        Print("  [-] Failed to read PDPT\n");
        return false;
    }

    uint64_t allowedGB = 0, blockedGB = 0;
    uint64_t* pdptEntries = (uint64_t*)pdptData;
    for (int gb = 0; gb < 64; gb++) {  // Check first 64GB
        if (pdptEntries[gb] & 0x1) {
            allowedGB++;
        } else {
            blockedGB++;
        }
    }

    Print("  ALLOWED: %llu GB, BLOCKED: %llu GB\n", allowedGB, blockedGB);
    return true;
}

bool DMAReaper::IntelScanRootTable(uint64_t rootTableBase) {
    Print("Scanning for PROTECTED devices (Intel VT-d, Bus 0-10)...\n\n");

    int protectedDevices = 0;
    std::set<uint64_t> seenPageTableRoots;

    struct ProtectedDevice {
        uint8_t bus, dev, func;
        int translationType;
        uint64_t pageTableRoot;
    };
    std::vector<ProtectedDevice> protectedList;

    // Scan buses 0-10
    for (uint8_t bus = 0; bus <= 10; bus++) {
        INTEL_ROOT_TABLE_ENTRY rte;
        if (!ReadRootTableEntry(rootTableBase, bus, rte)) {
            continue;
        }

        if (!rte.IsPresent()) continue;

        uint64_t contextTableBase = rte.GetContextTablePtr();
        if (contextTableBase == 0) continue;

        // Scan all devices on this bus (32 devices x 8 functions = 256 entries)
        for (uint8_t devfn = 0; devfn < 256; devfn++) {
            INTEL_CONTEXT_TABLE_ENTRY cte;
            if (!ReadContextTableEntry(contextTableBase, devfn, cte)) {
                continue;
            }

            if (!cte.IsPresent()) continue;

            int translationType = cte.GetTranslationType();
            uint64_t pageTableRoot = cte.GetPageTablePtr();

            // Translation Type: 0=untranslated, 1=translate all, 2=pass-through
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
        Print("[+] No protected devices found - all devices have passthrough access!\n");
        return true;
    }

    Print("============================================================\n");
    Print("  Found %d PROTECTED devices:\n", protectedDevices);
    Print("============================================================\n\n");

    Print("Bus:Dev.Fn  TransType  PageTableRoot\n");
    Print("----------------------------------------------------------\n");

    for (const auto& pd : protectedList) {
        const char* transTypeStr = (pd.translationType == 1) ? "Translate" :
                                   (pd.translationType == 2) ? "PassThru" : "Unknown";
        Print("%02X:%02X.%X     %-9s  0x%016llX\n",
              pd.bus, pd.dev, pd.func,
              transTypeStr, pd.pageTableRoot);
    }
    Print("----------------------------------------------------------\n");

    // Analyze unique page table roots
    for (const auto& pd : protectedList) {
        if (seenPageTableRoots.find(pd.pageTableRoot) != seenPageTableRoots.end()) {
            continue;
        }
        seenPageTableRoots.insert(pd.pageTableRoot);

        Print("\n============================================================\n");
        Print("  Page Table 0x%016llX\n", pd.pageTableRoot);
        Print("============================================================\n");

        AnalyzeIntelPageTableRanges(pd.pageTableRoot, 4);
    }

    return true;
}
