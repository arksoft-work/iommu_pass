# Session Summary - IOMMU Bypass Project

## Project Overview
AMD IOMMU (AMD-Vi) bypass tool for DMA-based security research. Runs on a secondary PC with DMA/FPGA hardware to manipulate IOMMU page tables on a target system.

## Recent Work Completed

### 1. Dynamic Memory Address Selection (amd/DMAReaper.cpp)

**Problem:** Hardcoded address `0x40000000` (1GB) for page tables gets corrupted after certain games run. Tool worked after fresh reboot but failed after game execution on 16GB RAM system.

**Solution:** Updated `FindUnusedPhysicalMemory()` to dynamically search high memory (4GB+) based on RAM size from device.info.

**Changes in `amd/DMAReaper.cpp` (lines ~366-472):**
- Searches high memory range: 4GB to (RAM_SIZE - 1GB)
- Uses `m_config.ramSizeGB` from device.info file
- Fallback strategies if primary search fails
- Samples memory regions to find unused 2MB blocks

**Changes in `amd/DMAReaper.cpp` `AnalyzePageTableRanges()` (lines ~739-754):**
- Removed DMA probing for RAM size detection
- Now uses `m_config.ramSizeGB` directly from config

### 2. In-Memory Log Buffering (Security Improvement)

**Problem:** Plaintext log was written to temp file (`%TEMP%\dmareaper_temp.log`) during operation, then encrypted at the end. Race condition allowed copying plaintext log during execution.

**Solution:** All logging now happens in memory buffer. Only encrypted data touches disk.

**Changes in `amd/FileEncryption.h` (line 22):**
```cpp
bool EncryptBuffer(const void* data, size_t size, const std::wstring& outputPath);
```

**Changes in `amd/FileEncryption.cpp` (lines 156-241):**
- New `EncryptBuffer()` method encrypts directly from memory
- Uses AES-256-GCM with random IV

**Changes in `amd/main.cpp`:**
- Line 50: `FILE* g_logFile` → `std::string g_logBuffer`
- Lines 195-198: `LogToFile()` appends to buffer instead of file
- Lines 219-232: New `EncryptAndSaveLog()` replaces `CloseAndEncryptLog()`
- `DiagnosticWorkerThread()` and `WorkerThread()` updated
- No temp file created - all logging in RAM until encrypted to `hdc.log`

## Files Modified

| File | Changes |
|------|---------|
| `amd/DMAReaper.cpp` | Dynamic memory search, RAM size from config |
| `amd/DMAReaper.h` | Already had `ramSizeGB` in Config |
| `amd/FileEncryption.h` | Added `EncryptBuffer()` declaration |
| `amd/FileEncryption.cpp` | Added `EncryptBuffer()` implementation |
| `amd/main.cpp` | In-memory log buffering |
| `dma_tool/DMAReaper.cpp` | Same changes (parallel project) |
| `dma_tool/DMAReaper.h` | Added `ramSizeGB` to Config |

## Key Technical Details

### AMD IOMMU Page Tables
- 4-level page tables with 2MB large pages
- Device Table Entry (DTE) structure for per-device translation
- Page tables written to physical memory via DMA

### Memory Layout Strategy
- Avoid 1GB-2GB range (corrupted by games)
- Search 4GB to (RAM_SIZE - 1GB) for safe regions
- Sample memory to verify region is unused (all zeros or 0xFF)

### Encryption
- AES-256-GCM with 12-byte IV, 16-byte auth tag
- Format: `[IV (12)] [Tag (16)] [Ciphertext]`
- Logs encrypted before writing to `hdc.log`

## Pending Tasks

1. **Rebuild amd project** - Source code updated but user running old executable
2. **Test on 16GB system** - Verify high memory search works
3. **Verify in-memory logging** - Confirm no temp files created

## Environment

- **Target System:** 16GB RAM, AMD CPU with AMD-Vi
- **DMA Hardware:** FPGA-based PCIe device
- **LeechCore Location:** `C:\_WS\DeltaForce\Backup\Projects_3rdParty\LeechCore`
- **Branch:** `dev`

## Usage Notes

- Run bypass tool BEFORE starting the game (preemptive protection)
- Tool creates `hdc.log` (encrypted) with detailed operation log
- Use log_viewer project to decrypt and view logs
