# Changelog

Version history for HDC Tools (AMD/Intel IOMMU Bypass with Network Transfer).

## HDC Tools - AMD & main_pc Projects

### Version 1.2.1 (2026-02-03)
**AMD Event Log Control**
- Added `DisableEventLog(mmioBase)` to suppress IOMMU event logging
- Per AMD IOMMU Spec 48882: disables EventLogEn/EventIntEn, polls EventLogRun
- Called before PreemptiveProtect to prevent page fault logging

### Version 1.2.0 (2026-02-03)
**Intel Project Network Transfer Integration**
- ✅ Updated Intel project to use network transfer (socket-based) like AMD
- ✅ Removed file-based device.info reading
- ✅ Integrated SProtect license SDK functionality
- ✅ Matched Intel project configuration to AMD for network communication
- ✅ Updated build configuration with SProtect dependencies

### Version 1.0.8 (2026-01-26)
**Memory Map Support and Safety**
- main_pc reads physical RAM ranges from registry
- Diagnosis skips MMIO/reserved regions to prevent BSOD

### Version 1.0.7 (2026-01-24)
**IOTLB Invalidation**
- Added IOTLB invalidation support

### Version 1.0.6 (2026-01-24)
**UI Localization**
- Localized all UI messages to Chinese

### Version 1.0.5 (2026-01-24)
**Locale & Log Viewer Enhancements**
- Fixed PCIe enumeration for non-English locales
- log_viewer added device.info support

### Version 1.0.4 (2026-01-24)
**Backup PCI Support**
- main_pc dropdown for device selection
- amd fallback with prompt when primary detection fails

### Version 1.0.3 (2026-01-24)
**DTE Invalidation Command**
- Added INVALIDATE_DEVTAB_ENTRY command for reliable DTE cache invalidation

### Version 1.0.2 (2026-01-24)
**DTE Protection Fix**
- Fixed DTE invalidation to properly block DMA (Mode=4, root=0)

### Version 1.0.1 (2026-01-24)
**PCI Scan Range Expansion**
- Expanded PCI device scan range (Bus 1-255)

### Version 1.0.0 (2026-01-23)
**Initial Release**
- AMD IOMMU bypass with identity-mapped page tables
- Auto-detect DMA device (检测可行性)
- Apply protection bypass (开始操作)
- Memory diagnosis with progress bar (诊断)
- Encrypted logs with timestamps (hdc.log)
- Encrypted device config (device.info)
- Win32 GUI with Chinese localization

---

*For complete project information, see [README.md](README.md)*
