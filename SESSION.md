# Session Summary - IOMMU Bypass Project

## Project Overview
AMD IOMMU (AMD-Vi) bypass tool for DMA-based security research. Runs on a secondary PC with DMA/FPGA hardware to manipulate IOMMU page tables on a target system.

---

## Latest Session (2026-01-23)

### Changes Made This Session

#### 1. Device Table Size Check (DMAReaper.cpp)

**Problem:** Page table placement at fixed +1MB offset could overlap with Device Table if BIOS allocates a large Device Table (up to 2MB).

**Solution:** Read actual Device Table size from MMIO register and place page tables after it.

**New function added:**
```cpp
uint64_t DMAReaper::GetDeviceTableSize(uint64_t mmioBase) {
    // Per AMD IOMMU spec, bits [8:0] of DEV_TABLE_BASE_LOW contain size field
    // Size = 2^(n+12) bytes, where n = bits[8:0]
    uint32_t devTableBaseLow = ReadU32(mmioBase + AMD_IOMMU_MMIO::DEV_TABLE_BASE_LOW);
    uint32_t sizeField = devTableBaseLow & 0x1FF;  // bits [8:0]
    uint64_t size = 1ULL << (sizeField + 12);      // 2^(n+12) bytes
    return size;
}
```

**Updated `FindPageTableLocation()`:**
- Now takes `mmioBase` parameter
- Reads actual Device Table size from MMIO register
- Places page tables immediately after Device Table

**Updated function signatures:**
- `FindPageTableLocation(uint64_t deviceTableBase, uint64_t mmioBase)`
- `IsAlreadyConfigured(uint64_t deviceTableBase, uint16_t deviceId, uint64_t mmioBase)`

#### 2. Increased Sleep Time in AutoDetect (DMAReaper.cpp)

**Problem:** 10ms delay might be too short for some IOMMU implementations to process DTE changes.

**Solution:** Increased Sleep from 10ms to 50ms in AutoDetect (4 locations).

**Changed lines:** 990, 997, 1075, 1082
```cpp
Sleep(50);  // Wait for IOMMU to process DTE change
```

#### 3. USB System Warning for Detection (main.cpp)

**Problem:** Running detection in Windows could disable wrong device and cause system instability.

**Solution:** Added warning dialogs before detection:

1. **If PCI info already exists:**
   ```
   "主机文件已经包含可行性信息，还要继续吗？"
   ```

2. **Warning before detection:**
   ```
   "请确保主机在U盘系统，直接在Windows桌面运行此步骤可能导致意外。"
   ```

3. **Success message (after detection):**
   ```
   "获取信息完毕，请重启主机回到Windows桌面。"
   ```

### Files Modified This Session

| File | Changes |
|------|---------|
| `amd/DMAReaper.cpp` | Added `GetDeviceTableSize()`, updated `FindPageTableLocation()` to use actual DT size, increased Sleep to 50ms |
| `amd/DMAReaper.h` | Added `GetDeviceTableSize()` declaration, updated function signatures |
| `amd/main.cpp` | Added USB system warning dialogs before detection, updated success message |

---

## USER_GUIDE.md Summary

The user guide (`DmaAttack/USER_GUIDE.md`) documents:

### Workflow
1. **Main PC**: Run HDC-主机, generate `device.info`
2. Copy `device.info` to DMA PC
3. **DMA PC**: Run HDC-副机, select `device.info`
4. Click "检测可行性" to detect DMA device PCI bus (must run in USB system!)
5. **Main PC**: Reboot back to Windows
6. **DMA PC**: Click "开始操作" to apply IOMMU bypass
7. Done - DMA access enabled

### Button States
| Button | When Enabled | Function |
|--------|--------------|----------|
| 选择主机文件 | Always | Select device.info file |
| 检测可行性 | After file loaded, AMD CPU | Auto-detect DMA device PCI bus |
| 开始操作 | After PCI detected | Apply IOMMU bypass |

### Important Notes
- Detection must run in USB boot system (not Windows)
- Reboot main PC after detection before operation
- Logs encrypted to `hdc.log`

---

## Previous Session Work

### Dynamic Memory Address Selection
- Page tables now placed after Device Table (not fixed 1MB offset)
- Uses actual Device Table size from MMIO register

### In-Memory Log Buffering
- All logging in RAM buffer
- Only encrypted data written to disk
- No temp files created

---

## Technical Details

### AMD IOMMU DTE Bits (qword0)
- Bit 0: V (Valid)
- Bit 1: TV (Translation Valid)
- Bits [11:9]: Mode (4 = 4-level paging)
- Bits [51:12]: Page Table Root pointer
- Bit 61: IR (IO Read permission)
- Bit 62: IW (IO Write permission)

### AutoDetect Logic
1. Read original DTE
2. Clear V flag only (disable device)
3. Sleep 50ms
4. Test if DMA still works
5. Restore original DTE
6. Sleep 50ms
7. Verify restore (read back V flag + test DMA)
8. If DMA failed after disable → this is our device

### Page Table Location
- Read Device Table size from MMIO register bits[8:0]
- Size = 2^(n+12) bytes
- Place page tables at: `deviceTableBase + deviceTableSize`

---

## Environment

- **Target System:** AMD CPU with AMD-Vi
- **DMA Hardware:** FPGA-based PCIe device
- **LeechCore Location:** `C:\_WS\DeltaForce\Backup\Projects_3rdParty\LeechCore`
- **Branch:** `dev`
- **Version:** 1.0.0.1

---

## Pending/Future Work

1. Test USB boot detection workflow
2. Verify Device Table size check works on various systems
3. Consider Intel VT-d support in amd+intel version

---

*Last updated: 2026-01-23*
