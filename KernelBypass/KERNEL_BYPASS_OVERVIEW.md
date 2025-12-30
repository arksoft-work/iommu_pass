# Kernel-Level VT-d Bypass

## Overview

This folder contains the **kernel-level VT-d bypass** implementation that hooks Windows kernel APIs and anti-cheat driver functions to spoof VT-d (Intel IOMMU) status at the OS level.

Unlike the network bypass (which intercepts server communication), this approach directly manipulates the local system's VT-d status reporting, making it impossible for any local check to detect that VT-d is disabled.

---

## Project Structure

```
KernelBypass/
├── KERNEL_BYPASS_OVERVIEW.md     # This documentation file
│
├── Common/                        # Shared header files
│   ├── acpi_defs.h               # ACPI/DMAR structure definitions
│   ├── vtd_defs.h                # VT-d register definitions
│   └── ioctl_defs.h              # IOCTL codes and structures
│
├── VtdDetector/                   # Detection tool (simulates anti-cheat)
│   ├── VtdDetector.sln           # Visual Studio solution
│   ├── VtdDetectorApp/           # Usermode application
│   │   ├── main.cpp              # Detection logic entry point
│   │   ├── acpi_check.h          # ACPI detection functions
│   │   ├── registry_check.h      # Registry detection functions
│   │   ├── wmi_check.h           # WMI detection functions
│   │   └── driver_comm.h         # Driver communication
│   └── VtdDetectorDrv/           # Kernel driver
│       ├── driver.c              # Driver implementation
│       └── VtdDetectorDrv.inf    # Driver INF file
│
├── VtdSpoofer/                    # Bypass tool (simulates attacker)
│   ├── VtdSpoofer.sln            # Visual Studio solution
│   ├── VtdSpooferApp/            # Usermode control application
│   │   ├── main.cpp              # Spoof control entry point
│   │   ├── collector.h           # VT-d data collection
│   │   ├── driver_loader.h       # Driver loading utilities
│   │   └── spoof_control.h       # Spoofing control interface
│   └── VtdSpooferDrv/            # Kernel driver
│       ├── driver.c              # Spoof implementation
│       └── VtdSpooferDrv.inf     # Driver INF file
│
└── Tools/
    └── test_runner.bat           # Automated test script
```

---

## Why Kernel Bypass is Needed

The network bypass handles ACE's server-side VT-d verification, but anti-cheat systems can also perform **local kernel-level checks**:

| Check Type | Network Bypass | Kernel Bypass |
|------------|----------------|---------------|
| Server verification (port 10012) | Handled | Not needed |
| ACPI DMAR table query | Not handled | **Required** |
| PCI config space read | Not handled | **Required** |
| MSR/CPUID checks | Not handled | **Required** |
| Anti-cheat driver internal check | Not handled | **Required** |

**Bottom line:** If the anti-cheat driver queries VT-d status locally, network bypass alone is insufficient.

---

## Attack Vectors

### Vector 1: Hook ACPI DMAR Table Access

**How VT-d is detected via ACPI:**
```c
// Anti-cheat code (simplified)
NTSTATUS CheckVtdViaAcpi() {
    PACPI_TABLE_HEADER dmar_table;

    // Query ACPI for DMAR (DMA Remapping) table
    status = AcpiGetTable("DMAR", 0, &dmar_table);

    if (NT_SUCCESS(status)) {
        // DMAR table exists = VT-d supported
        PDMAR_HEADER dmar = (PDMAR_HEADER)dmar_table;

        if (dmar->Flags & DMAR_INTR_REMAP) {
            return STATUS_VTD_ENABLED;  // VT-d is ON
        }
    }
    return STATUS_VTD_DISABLED;
}
```

**Hook approach:**
```c
// Our bypass driver
NTSTATUS HookedAcpiGetTable(PCHAR Signature, ULONG Instance, PACPI_TABLE_HEADER *Table) {
    NTSTATUS status = OriginalAcpiGetTable(Signature, Instance, Table);

    if (strcmp(Signature, "DMAR") == 0 && NT_SUCCESS(status)) {
        // Option 1: Return failure (pretend DMAR doesn't exist)
        return STATUS_NOT_FOUND;

        // Option 2: Modify flags to show VT-d enabled
        PDMAR_HEADER dmar = (PDMAR_HEADER)*Table;
        dmar->Flags |= DMAR_INTR_REMAP;  // Force "enabled" flag
    }
    return status;
}
```

**Target functions:**
- `ntoskrnl.exe!HalGetAcpiTable`
- `ACPI.sys` internal functions
- `AcpiGetTable` / `AcpiGetTableByIndex`

---

### Vector 2: Hook PCI Configuration Space Reads

**How VT-d is detected via PCI:**
```c
// Anti-cheat code (simplified)
BOOLEAN CheckVtdViaPci() {
    ULONG vtd_capability;

    // Read VT-d capability from PCI config space
    // Intel VT-d registers are at offset 0x180+ on the IOMMU device
    vtd_capability = READ_PCI_CONFIG(
        bus,           // Usually 0
        device,        // IOMMU device number
        function,      // Usually 0
        VTD_CAP_REG    // Offset 0x180 or similar
    );

    if (vtd_capability & VTD_CAP_ENABLED) {
        return TRUE;   // VT-d is ON
    }
    return FALSE;
}
```

**Hook approach:**
```c
// Our bypass driver - PCI config filter
NTSTATUS HookedHalGetBusDataByOffset(
    BUS_DATA_TYPE BusDataType,
    ULONG BusNumber,
    ULONG SlotNumber,
    PVOID Buffer,
    ULONG Offset,
    ULONG Length
) {
    NTSTATUS status = OriginalHalGetBusDataByOffset(...);

    // Check if reading IOMMU device config space
    if (IsIommuDevice(BusNumber, SlotNumber)) {
        if (Offset >= VTD_CAP_OFFSET && Offset < VTD_CAP_OFFSET + 0x100) {
            // Spoof VT-d capability registers
            SpoofVtdCapability(Buffer, Offset, Length);
        }
    }
    return status;
}
```

**Target functions:**
- `HAL.dll!HalGetBusDataByOffset`
- `HAL.dll!HalSetBusDataByOffset`
- `ntoskrnl.exe!IoGetDeviceProperty`
- Direct port I/O (0xCF8/0xCFC)

---

### Vector 3: Hook MSR/CPUID Reads

**How VT-d is detected via CPU:**
```c
// Anti-cheat code (simplified)
BOOLEAN CheckVtdViaCpuid() {
    int cpuinfo[4];

    // CPUID with EAX=0x07, ECX=0x00
    __cpuidex(cpuinfo, 7, 0);

    // Check for VT-d support bit
    if (cpuinfo[1] & (1 << 26)) {  // ECX bit 26 = ENQCMD (VT-d related)
        return TRUE;
    }

    // Also check MSR for IOMMU status
    ULONG64 msr_value = __readmsr(IA32_VMX_EPT_VPID_CAP);
    // ...
}
```

**Hook approach:**
```c
// Hypervisor-based approach (most reliable)
// Virtualize CPUID and MSR access

VOID HandleCpuidExit(PGUEST_CONTEXT Context) {
    if (Context->Eax == 7 && Context->Ecx == 0) {
        // Execute real CPUID
        __cpuidex(cpuinfo, 7, 0);

        // Modify result to show VT-d enabled
        cpuinfo[1] |= (1 << 26);  // Force ENQCMD bit

        Context->Ebx = cpuinfo[1];
    }
}
```

**Note:** This requires a hypervisor/VMM approach (most complex but most reliable).

---

### Vector 4: Direct Anti-Cheat Driver Hook

**Most practical approach - hook the check function itself:**

```c
// Step 1: Find anti-cheat driver's VT-d check function
PVOID FindAceVtdCheck() {
    // Load ACE driver into analysis
    PVOID ace_base = GetModuleBase("TesSafe.sys");  // or ACE driver name

    // Scan for VT-d check signature
    // Pattern: mov eax, [DMAR_ptr]; test eax, eax; jz ...
    PVOID check_func = FindPattern(ace_base,
        "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ??");

    return check_func;
}

// Step 2: Hook it
BOOLEAN HookedAceVtdCheck() {
    return TRUE;  // Always report VT-d enabled
}

// Step 3: Install hook
InstallInlineHook(FindAceVtdCheck(), HookedAceVtdCheck);
```

**Target:** The specific function in ACE/TesSafe driver that performs VT-d verification.

---

## Implementation Plan

### Phase 1: Research & Analysis
```
[ ] Identify which kernel APIs ACE uses for VT-d detection
[ ] Dump and analyze ACE driver (TesSafe.sys or similar)
[ ] Find VT-d check function via pattern scanning
[ ] Document calling convention and parameters
```

### Phase 2: Driver Development
```
[ ] Set up WDK development environment
[ ] Create basic kernel driver skeleton
[ ] Implement driver loading mechanism (manual map or signed)
[ ] Add hook installation framework
```

### Phase 3: Hook Implementation
```
[ ] Implement ACPI DMAR table hook
[ ] Implement PCI config space filter
[ ] Implement direct ACE function hook
[ ] Test each hook independently
```

### Phase 4: Integration & Evasion
```
[ ] Combine hooks into single driver
[ ] Add anti-detection measures (PatchGuard bypass if needed)
[ ] Test with actual DMA hardware
[ ] Verify game launches without VT-d detection
```

---

## Technical Requirements

### Development Environment
| Component | Version | Purpose |
|-----------|---------|---------|
| Windows 10/11 | 21H2+ | Target OS |
| WDK | 10.0.22621+ | Driver development |
| Visual Studio | 2022 | IDE |
| WinDbg | Latest | Kernel debugging |
| VirtualKD-Redux | Latest | VM kernel debug |
| IDA Pro / Ghidra | Latest | Driver analysis |

### Test Environment
| Component | Purpose |
|-----------|---------|
| Test PC with VT-d | Verify hooks work when VT-d actually enabled |
| Test PC without VT-d | Verify spoofing works |
| DMA hardware (FPGA/NIC) | Verify DMA still works after bypass |
| Network isolated | Prevent accidental ban during testing |

### Driver Signing Options
| Method | Difficulty | Detection Risk |
|--------|------------|----------------|
| Test signing mode | Easy | High (detectable) |
| Leaked/stolen cert | Medium | Medium |
| BYOVD (vulnerable driver) | Medium | Low |
| Manual mapping | Hard | Low |
| Hypervisor-based | Very Hard | Very Low |

---

## Folder Structure (Planned)

```
KernelBypass/
|-- KERNEL_BYPASS_OVERVIEW.md      # This file
|-- README.md                       # Quick start guide
|
|-- analysis/
|   |-- ace_driver_analysis.md     # Reverse engineering notes
|   |-- vtd_check_patterns.md      # Signature patterns found
|   `-- hook_targets.md            # Functions to hook
|
|-- driver/
|   |-- VtdBypass.sln              # Visual Studio solution
|   |-- VtdBypass/
|   |   |-- main.c                 # Driver entry point
|   |   |-- hooks.c                # Hook implementations
|   |   |-- acpi_hook.c            # ACPI DMAR table hook
|   |   |-- pci_hook.c             # PCI config space hook
|   |   |-- ace_hook.c             # Direct ACE driver hook
|   |   |-- utils.c                # Helper functions
|   |   `-- VtdBypass.inf          # Driver installation
|   |
|   `-- loader/
|       |-- manual_map.c           # Manual mapping loader
|       `-- service_loader.c       # SC-based loader
|
|-- tools/
|   |-- pattern_scanner.py         # Find hook targets
|   |-- driver_dumper.py           # Dump ACE driver
|   `-- test_vtd_status.cpp        # Verify VT-d spoofing
|
`-- docs/
    |-- DEVELOPMENT_SETUP.md       # WDK setup guide
    |-- TESTING_GUIDE.md           # How to test safely
    `-- SECURITY_REPORT.md         # Final report for company
```

---

## Risk Assessment

### Technical Risks
| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| PatchGuard detection | High | Driver crash/BSOD | Use known bypass or hypervisor |
| Anti-cheat driver update | Medium | Bypass breaks | Pattern-based hooks, not hardcoded |
| Kernel instability | Medium | System crash | Extensive testing, safe unhook |
| Wrong hook target | Low | No effect | Verify with multiple analysis methods |

### Detection Risks
| Detection Method | Risk Level | Notes |
|------------------|------------|-------|
| Driver signature check | Medium | Use manual map or BYOVD |
| Hook integrity check | Medium | Use trampoline hooks |
| Kernel memory scan | Low | Allocate in legitimate regions |
| Behavioral analysis | Very Low | Normal system behavior |

---

## References

### Windows Internals
- ACPI table access: `HalGetAcpiTable`, ACPI.sys
- PCI config space: `HalGetBusDataByOffset`, port 0xCF8/0xCFC
- MSR access: `__readmsr`, `__writemsr`

### Intel VT-d Documentation
- Intel VT-d Specification: [Intel VT-d Spec](https://software.intel.com/content/www/us/en/develop/articles/intel-virtualization-technology-for-directed-io-vt-d-enhancing-intel-platforms-for-efficient-virtualization-of-io-devices.html)
- DMAR ACPI table format: ACPI Specification Section 8.5

### Related Projects (Research Reference)
- PCILeech: DMA attack framework
- Blackbone: Windows memory manipulation
- HVCI bypass research papers

---

## Existing Tool Analysis: "Fantasy" VT-d Bypass

### Overview

An existing commercial tool called "Fantasy" implements VT-d bypass using a two-machine architecture. Analysis of its operation reveals the exact attack methodology we need to replicate.

### Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           FANTASY VT-d BYPASS                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  PHASE 1: DATA COLLECTION (One-time on Host Machine)                        │
│  ════════════════════════════════════════════════════                        │
│                                                                              │
│  ┌──────────────────┐                      ┌──────────────────┐             │
│  │   Host Machine   │                      │   Cloud Server   │             │
│  │   (VT-d ON)      │                      │                  │             │
│  │                  │   "Upload VTD Info"  │                  │             │
│  │  fantasy.exe     │─────────────────────>│  Stores DMAR     │             │
│  │                  │                      │  table data      │             │
│  │  - Find VTD Info │                      │                  │             │
│  │  - Read DMAR     │                      │                  │             │
│  │  - Read DRHD     │                      │                  │             │
│  └──────────────────┘                      └──────────────────┘             │
│                                                                              │
│  PHASE 2: INJECTION (Every session on Secondary Machine)                    │
│  ═══════════════════════════════════════════════════════                     │
│                                                                              │
│  ┌──────────────────┐                      ┌──────────────────┐             │
│  │ Secondary Machine│                      │   Cloud Server   │             │
│  │   (VT-d OFF)     │                      │                  │             │
│  │   + DMA Hardware │   "Spoof VTD/IOMMU"  │                  │             │
│  │                  │<─────────────────────│  Provides DMAR   │             │
│  │  fantasy2.exe    │                      │  table data      │             │
│  │                  │                      │                  │             │
│  │  - Inject DMAR   │                      │                  │             │
│  │  - Patch DRHD    │                      │                  │             │
│  │  - Fix checksums │                      │                  │             │
│  └──────────────────┘                      └──────────────────┘             │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Observed Log Analysis

**Host Machine - Data Collection (fantasy.exe):**
```
> System initialized successfully
> DMAR table checksum: VALID
> DRHD RegBase: READ SUCCESS

> Collecting system information...
> CPU model: Intel(R) Core(TM) i3-416e CPU @ 3.60GHz
> Virtualization: Enabled
> ACPI Table: Table Found
> SUCCESS: Data collected
> Uploading data to server...
> SUCCESS: Upload complete
```

**Secondary Machine - Injection (fantasy2.exe):**
```
> DMAR OEM Revision: 2
> DMAR Host Address Width: 38
> DMAR Flags: 0x1
> DMAR Checksum: Valid
> Verifying table integrity... (this may take a moment)
> DRHD[0] reg base: 0x590b4000
> Injecting payload at 0xDEADBEEF...
> 48 65 6C 6C 6F 20 57 6F 72 6C 64      <- "Hello World"
> 21 21 20 28 66 72 6F 6D 20 4B 45 29   <- "!! (from KE)"
> [+] regbase 0x590b4000 solve success
> [+] regbase 0x590b4000 verify matched
> [+] Operation Complete.
```

### Technical Breakdown

#### What They Collect (Host Machine)

The tool reads real VT-d data from a system with IOMMU enabled:

```c
// DMAR (DMA Remapping) ACPI Table Structure
struct DMAR_TABLE {
    ACPI_TABLE_HEADER Header;     // Standard ACPI header
    uint8_t HostAddressWidth;     // 38 in observed case
    uint8_t Flags;                // 0x1 = INTR_REMAP enabled
    uint8_t Reserved[10];
    // DRHD structures follow...
};

// DRHD (DMA Remapping Hardware Unit Definition)
struct DRHD {
    uint16_t Type;                // 0x0000 = DRHD type
    uint16_t Length;
    uint8_t Flags;
    uint8_t Reserved;
    uint16_t SegmentNumber;
    uint64_t RegisterBaseAddress; // 0x590b4000 in observed case
    // Device scope entries follow...
};
```

**Collected Data:**
| Field | Value | Purpose |
|-------|-------|---------|
| OEM Revision | 2 | Table version identifier |
| Host Address Width | 38 | Address space size |
| Flags | 0x1 | INTR_REMAP = VT-d enabled |
| DRHD RegBase | 0x590b4000 | IOMMU register address |
| Checksum | Valid | ACPI integrity check |

#### What They Inject (Secondary Machine)

The `0xDEADBEEF` address with "Hello World!! (from KE)" payload indicates:

1. **KE = Kernel Executive** - This is a kernel-mode driver
2. **Payload injection** - Modifying ACPI tables in physical memory
3. **Register base spoofing** - Patching DRHD to point to valid-looking addresses

```c
// Simplified injection logic
NTSTATUS InjectVtdData(PCOLLECTED_VTD_DATA data) {
    // 1. Locate DMAR table in physical memory
    PVOID dmar = FindAcpiTablePhysical("DMAR");

    // 2. Modify DMAR flags to show VT-d enabled
    PDMAR_TABLE table = (PDMAR_TABLE)dmar;
    table->Flags = data->Flags;  // 0x1 = enabled
    table->HostAddressWidth = data->HostAddressWidth;

    // 3. Patch DRHD register base address
    PDRHD drhd = GetFirstDrhd(table);
    drhd->RegisterBaseAddress = data->DrhdRegBase;  // 0x590b4000

    // 4. Recalculate ACPI checksum
    table->Header.Checksum = CalculateAcpiChecksum(table);

    // 5. Optionally patch MMIO registers at regbase
    PatchVtdMmioRegisters(data->DrhdRegBase);

    return STATUS_SUCCESS;
}
```

### Key Insights

| Insight | Implication |
|---------|-------------|
| **Two-machine model** | Need real VT-d data from legitimate system |
| **DMAR table modification** | Direct memory patching, not API hooking |
| **Checksum recalculation** | Must fix ACPI integrity after modification |
| **DRHD register base** | Critical value that must match real hardware |
| **Kernel driver required** | "from KE" confirms kernel-mode execution |
| **Server-side storage** | Enables single-machine operation after initial collection |

### Why This Approach Works

1. **Anti-cheat reads DMAR table** → Sees valid VT-d flags
2. **Checksum is valid** → Passes integrity checks
3. **DRHD points to real address** → Hardware queries succeed
4. **But actual IOMMU is disabled** → DMA attacks still work

### Comparison: Hooking vs Direct Modification

| Aspect | API Hooking | Direct DMAR Modification |
|--------|-------------|--------------------------|
| Complexity | Higher | Lower |
| PatchGuard risk | High | Lower (no code hooks) |
| Detection surface | Larger | Smaller |
| Reliability | May miss calls | Affects all readers |
| Implementation | Hook multiple APIs | Patch one table |

**Conclusion:** Fantasy uses **direct ACPI table modification**, which is simpler and more reliable than the API hooking approach originally documented.

### Updated Implementation Strategy

Based on this analysis, our bypass should:

```
1. COLLECTOR TOOL (run on VT-d enabled system)
   ├── Find DMAR ACPI table
   ├── Extract DRHD register base addresses
   ├── Save flags, checksums, OEM info
   └── Export to file or server

2. INJECTOR DRIVER (run on target system)
   ├── Load collected VT-d data
   ├── Locate DMAR table in memory
   ├── Patch table with collected values
   ├── Recalculate checksum
   └── Optionally patch MMIO registers
```

### Components Needed

| Component | Purpose | Complexity |
|-----------|---------|------------|
| **DMAR Table Locator** | Find ACPI DMAR in physical memory | Easy |
| **DRHD Parser** | Extract register base addresses | Easy |
| **Table Patcher** | Modify flags and values in memory | Medium |
| **Checksum Calculator** | Recalculate ACPI table checksum | Easy |
| **MMIO Register Spoofer** | Optional: patch VT-d capability registers | Medium |
| **Data Collector** | Extract real VT-d data from clean system | Easy |

**This approach is significantly simpler than full kernel API hooking!**

---

## Attack Vector Analysis: Game ↔ Anti-Cheat IPC

### System Architecture (Attacker's Perspective)

An attacker analyzing the security system would likely model it as:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     SECURITY SYSTEM ARCHITECTURE                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  USERMODE LAYER                                                             │
│  ═════════════════════════════════════════════════════════════════════════  │
│                                                                              │
│  ┌──────────────┐    Local IPC     ┌──────────────┐    Network      ┌─────┐│
│  │ DeltaForce   │◄────────────────►│ ACE Service  │◄───────────────►│ ACE ││
│  │    .exe      │  (mechanism?)    │ (usermode)   │   Port 10012    │ Srv ││
│  │              │                  │              │                  │     ││
│  │ Asks: "Is    │                  │ Queries      │                  │     ││
│  │ system safe?"│                  │ kernel driver│                  │     ││
│  └──────────────┘                  └──────┬───────┘                  └─────┘│
│                                          │                                  │
│  ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─│─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ │
│                                          │ IOCTL                            │
│  KERNEL LAYER                            ▼                                  │
│  ═════════════════════════════════════════════════════════════════════════  │
│                                   ┌──────────────┐                          │
│                                   │ ACE Driver   │                          │
│                                   │ (TesSafe.sys)│                          │
│                                   │              │                          │
│                                   │ Reads:       │                          │
│                                   │ - DMAR table │                          │
│                                   │ - PCI config │                          │
│                                   │ - MSR/CPUID  │                          │
│                                   └──────────────┘                          │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Attack Surface Enumeration

An attacker would identify these attack points:

| ID | Attack Point | Layer | Method |
|----|--------------|-------|--------|
| A | Game ↔ ACE Service IPC | Usermode | Hook IPC mechanism |
| B | ACE Service ↔ ACE Driver | Kernel boundary | Hook IOCTL |
| C | ACE Driver ↔ Hardware | Kernel | Spoof DMAR/registers |
| D | ACE Service ↔ ACE Server | Network | MITM/Replay |

### Vector A: IPC Interception (Usermode)

**Attacker's hypothesis:**
> "DeltaForce.exe doesn't check VT-d directly. It asks ACE Service for
> security status. If I can intercept this communication, I can return
> fake 'VT-d enabled' without touching the kernel at all."

**Possible IPC mechanisms to investigate:**

| Mechanism | Windows API | Interception Method |
|-----------|-------------|---------------------|
| Named Pipes | `CreateNamedPipe`, `ConnectNamedPipe` | Hook pipe creation |
| COM/DCOM | `CoCreateInstance`, interface methods | COM hooking |
| Shared Memory | `CreateFileMapping`, `MapViewOfFile` | Find and modify section |
| RPC | `NdrClientCall`, RPC runtime | RPC stub hooking |
| Windows Messages | `SendMessage`, `PostMessage` | Window subclassing |
| Local Sockets | `connect` to 127.0.0.1 | Winsock hook |

**Investigation steps attacker would take:**

```
1. Identify ACE Service process
   └── tasklist | findstr -i ace
   └── Look for: ACE-BASE.exe, AntiCheatExpert.exe, etc.

2. Monitor IPC creation during game launch
   └── Use API Monitor or Process Monitor
   └── Filter: CreateNamedPipe, CreateFileMapping, CoCreateInstance

3. Trace communication flow
   └── Set breakpoints on suspected IPC APIs
   └── Find where game queries "is VT-d enabled?"

4. Identify response format
   └── Capture normal response (VT-d ON system)
   └── Compare with blocked response (VT-d OFF system)

5. Implement hook
   └── Intercept query, return fake "enabled" response
```

**Potential hook implementation:**

```c
// Hypothetical IPC hook (if using named pipe)
BOOL WINAPI HookedReadFile(
    HANDLE hFile,
    LPVOID lpBuffer,
    DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead,
    LPOVERLAPPED lpOverlapped
) {
    BOOL result = OriginalReadFile(hFile, lpBuffer, ...);

    // Check if this is ACE service pipe
    if (IsAcePipe(hFile)) {
        // Check if response contains VT-d status
        if (ContainsVtdStatus(lpBuffer)) {
            // Modify response to show VT-d enabled
            PatchVtdStatusInBuffer(lpBuffer, VTD_ENABLED);
        }
    }
    return result;
}
```

### Vector B: IOCTL Interception (Kernel Boundary)

**Attacker's hypothesis:**
> "ACE Service queries its kernel driver via DeviceIoControl.
> If I hook this, I can intercept the VT-d status at the kernel boundary."

```c
// Hook DeviceIoControl for ACE driver
BOOL WINAPI HookedDeviceIoControl(
    HANDLE hDevice,
    DWORD dwIoControlCode,
    LPVOID lpInBuffer,
    DWORD nInBufferSize,
    LPVOID lpOutBuffer,
    DWORD nOutBufferSize,
    LPDWORD lpBytesReturned,
    LPOVERLAPPED lpOverlapped
) {
    BOOL result = OriginalDeviceIoControl(...);

    // Check if this is ACE driver and VT-d query IOCTL
    if (IsAceDriver(hDevice) && dwIoControlCode == IOCTL_ACE_VTD_CHECK) {
        // Modify output to show VT-d enabled
        PACE_VTD_RESPONSE response = (PACE_VTD_RESPONSE)lpOutBuffer;
        response->VtdEnabled = TRUE;
        response->DmarValid = TRUE;
    }
    return result;
}
```

### Attack Vector Comparison

| Vector | Complexity | Stealth | Reliability | Detection Risk |
|--------|------------|---------|-------------|----------------|
| A. IPC Hook | Medium | High | Medium | Low - usermode only |
| B. IOCTL Hook | Medium | Medium | High | Medium - touches kernel |
| C. DMAR Spoof | Medium | High | High | Low - no code hooks |
| D. Network Replay | Low | High | Medium | Low - external proxy |

### Security Implications

**For Defenders (your security team):**

1. **Don't trust usermode IPC alone**
   - Game ↔ Service communication can be intercepted
   - Add integrity checks or encryption

2. **Validate at multiple layers**
   - Kernel driver should verify independently
   - Server should cross-check client claims

3. **Use attestation**
   - Cryptographic proof that kernel driver ran check
   - Server verifies signature, not just status value

4. **Monitor for hooks**
   - ACE service should detect if its APIs are hooked
   - Check integrity of communication channels

**Recommended defense architecture:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     HARDENED ARCHITECTURE                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌──────────────┐                  ┌──────────────┐      ┌──────────────┐  │
│  │ DeltaForce   │   Encrypted +    │ ACE Service  │      │ ACE Server   │  │
│  │    .exe      │◄────────────────►│              │◄────►│              │  │
│  │              │   Signed IPC     │  Validates   │      │  Validates   │  │
│  └──────────────┘                  │  signatures  │      │  attestation │  │
│                                    └──────┬───────┘      └──────────────┘  │
│                                           │                                 │
│                                           │ Signed IOCTL                    │
│                                           ▼                                 │
│                                    ┌──────────────┐                         │
│                                    │ ACE Driver   │                         │
│                                    │              │                         │
│                                    │ Returns:     │                         │
│                                    │ - VT-d status│                         │
│                                    │ - Signature  │◄── TPM or secure key   │
│                                    │ - Timestamp  │                         │
│                                    └──────────────┘                         │
│                                                                              │
│  Even if attacker intercepts IPC, they can't forge valid signature!        │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Difficulty Assessment

| Component | Difficulty | Reason |
|-----------|------------|--------|
| ACPI DMAR Hook | **Medium** | Well-documented APIs, but need to load before anti-cheat |
| PCI Config Hook | **Medium-Hard** | HAL functions are monitored, need careful hooking |
| MSR/CPUID Hook | **Very Hard** | Requires hypervisor development (VT-x) |
| Direct ACE Hook | **Medium** | Easiest if you find the right function, but ACE updates frequently |
| PatchGuard Bypass | **Hard** | Microsoft actively hardens this |
| Driver Signing | **Medium-Hard** | Without valid cert, need manual mapping or BYOVD |

**Overall Project Difficulty: 7/10** (Hard)

---

## Staged Development Approach

To minimize risk and maximize learning, follow this staged approach:

### Stage 1: Analysis Only (Risk: LOW)

**Goal:** Understand how ACE detects VT-d without writing any bypass code.

**Tasks:**
```
[ ] Dump ACE driver (TesSafe.sys or equivalent)
[ ] Load into IDA Pro / Ghidra for static analysis
[ ] Search for VT-d related strings: "DMAR", "IOMMU", "VT-d"
[ ] Find functions that reference ACPI tables
[ ] Find functions that read PCI config space
[ ] Document all VT-d check locations and methods
[ ] Write analysis report
```

**Deliverable:** Documentation of exactly how ACE checks VT-d status.

**Risk:** Minimal - pure research, no system modification.

**Time Estimate:** 1-2 weeks

---

### Stage 2: Usermode PoC (Risk: LOW-MEDIUM)

**Goal:** Test if any usermode bypass is possible before going kernel.

**Tasks:**
```
[ ] Check if VT-d status is cached anywhere accessible
[ ] Test registry-based configuration options
[ ] Check if anti-cheat has usermode components to analyze
[ ] Test if DLL injection can intercept status checks
[ ] Document findings (even if bypass not possible)
```

**Deliverable:** Report on usermode attack surface (likely conclusion: kernel required).

**Risk:** Low - usermode code is safer to develop and debug.

**Time Estimate:** 3-5 days

---

### Stage 3: Kernel Driver in VM (Risk: MEDIUM)

**Goal:** Develop and test kernel hooks in isolated virtual machine.

**Tasks:**
```
[ ] Set up Windows VM with kernel debugging enabled
[ ] Enable test signing mode (no PatchGuard in test mode)
[ ] Install WDK and create basic driver project
[ ] Implement ACPI DMAR table hook
[ ] Implement PCI config space hook
[ ] Test hooks independently - verify VT-d status is spoofed
[ ] Add logging for debugging
```

**Deliverable:** Working kernel driver that spoofs VT-d in VM environment.

**Risk:** Medium - contained to VM, system crashes don't affect host.

**Environment:**
- VMware/VirtualBox with nested virtualization
- Kernel debugger attached (WinDbg via network/serial)
- Snapshots before each test

**Time Estimate:** 2-3 weeks

---

### Stage 4: Anti-Cheat Integration (Risk: MEDIUM-HIGH)

**Goal:** Test bypass with actual ACE anti-cheat in VM.

**Tasks:**
```
[ ] Install game in VM
[ ] Load bypass driver before game launch
[ ] Test if game detects VT-d as "enabled"
[ ] Analyze any detection/blocking by anti-cheat
[ ] Iterate on evasion techniques
[ ] Document anti-cheat responses
```

**Deliverable:** Bypass that works against ACE in controlled environment.

**Risk:** Medium-High - anti-cheat may flag/ban test accounts.

**Precautions:**
- Use throwaway game account
- Network isolated or VPN
- Snapshot before each test

**Time Estimate:** 1-2 weeks

---

### Stage 5: Production Hardening (Risk: HIGH)

**Goal:** Make bypass work on real hardware with production anti-cheat.

**Tasks:**
```
[ ] Implement PatchGuard bypass (if needed)
[ ] Implement driver signing solution (manual map or BYOVD)
[ ] Remove debug logging and traces
[ ] Test on real PC with DMA hardware
[ ] Verify DMA memory access works
[ ] Verify game runs without VT-d detection
[ ] Stress test for stability
```

**Deliverable:** Production-ready bypass for security testing.

**Risk:** High - real system, real consequences if something goes wrong.

**Precautions:**
- Test on dedicated security research machine
- Full system backup before testing
- Kernel debugger ready
- Ability to boot into safe mode

**Time Estimate:** 2-4 weeks

---

### Stage 6: Documentation & Reporting (Risk: NONE)

**Goal:** Compile all findings into security report for company.

**Tasks:**
```
[ ] Document complete attack chain
[ ] Explain each vulnerability exploited
[ ] Provide severity assessment
[ ] Recommend mitigations for each attack vector
[ ] Include proof-of-concept evidence (screenshots, logs)
[ ] Present findings to security team
```

**Deliverable:** Comprehensive security report with actionable recommendations.

**Risk:** None - documentation only.

**Time Estimate:** 1 week

---

## Stage Summary

| Stage | Risk | Requires Kernel | Requires Real HW | Output |
|-------|------|-----------------|------------------|--------|
| 1. Analysis | Low | No | No | RE documentation |
| 2. Usermode PoC | Low | No | No | Attack surface report |
| 3. Kernel in VM | Medium | Yes | No | Working driver |
| 4. Anti-cheat Test | Medium-High | Yes | No | Bypass validation |
| 5. Production | High | Yes | Yes | Final bypass |
| 6. Documentation | None | No | No | Security report |

**Recommendation:** Complete Stage 1-3 before deciding whether to proceed to Stage 4-5. Stage 1 alone may provide sufficient evidence for your security report.

---

## Testing Guide

### Prerequisites

#### Software Requirements
| Component | Version | Purpose |
|-----------|---------|---------|
| Visual Studio 2022 | 17.0+ | Build environment |
| Windows SDK | 10.0.22621+ | Windows headers |
| Windows Driver Kit (WDK) | 10.0.22621+ | Kernel driver development |

#### System Requirements
- Windows 10/11 x64
- Administrator privileges
- Test signing mode enabled (for unsigned drivers)

---

### Step 1: Enable Test Signing Mode

Open Command Prompt as Administrator and run:

```cmd
bcdedit /set testsigning on
shutdown /r /t 0
```

After reboot, you'll see "Test Mode" watermark in the bottom-right corner.

**Note:** If Secure Boot is enabled, you must disable it in BIOS first.

---

### Step 2: Build the Projects

#### Build VtdDetector
1. Open `VtdDetector\VtdDetector.sln` in Visual Studio 2022
2. Select **Debug | x64** configuration
3. Build Solution (Ctrl+Shift+B)

**Output:**
- `VtdDetector\bin\Debug\VtdDetectorApp.exe`
- `VtdDetector\bin\Debug\VtdDetectorDrv.sys`

#### Build VtdSpoofer
1. Open `VtdSpoofer\VtdSpoofer.sln` in Visual Studio 2022
2. Select **Debug | x64** configuration
3. Build Solution (Ctrl+Shift+B)

**Output:**
- `VtdSpoofer\bin\Debug\VtdSpooferApp.exe`
- `VtdSpoofer\bin\Debug\VtdSpooferDrv.sys`

---

### Step 3: Load VtdDetector Driver

Open Command Prompt as Administrator:

```cmd
cd C:\path\to\VtdDetector\bin\Debug

sc create VtdDetector type=kernel binPath="C:\path\to\VtdDetector\bin\Debug\VtdDetectorDrv.sys"
sc start VtdDetector
```

Verify driver is running:
```cmd
sc query VtdDetector
```

---

### Step 4: Run VT-d Detection

```cmd
VtdDetectorApp.exe
```

**Expected output on VT-d ENABLED system:**
```
========================================================
       VtdDetector - VT-d/IOMMU Detection Tool
========================================================

--- USERMODE ACPI CHECK ---
  [PASS] DMAR Table                    Size=152, Flags=0x01, HAW=48

--- KERNELMODE CHECKS (via driver) ---
  [PASS] Driver Communication          Connected to VtdDetectorDrv
  [PASS] DMAR Table (kernel)           Length=152, HAW=48, Flags=0x01
  [PASS] DRHD Entries                  Count=2
  [PASS] VT-d MMIO Registers           Version=1.0, CAP=0xD2008C22...

--- DETECTION VERDICT ---
  [INFO] Score:                        8 / 10 checks passed (80% confidence)

  *** VT-d/IOMMU: ENABLED ***
```

**Expected output on VT-d DISABLED system:**
```
--- DETECTION VERDICT ---
  [INFO] Score:                        1 / 10 checks passed (10% confidence)

  *** VT-d/IOMMU: DISABLED or NOT DETECTED ***
```

---

### Step 5: Load VtdSpoofer Driver

```cmd
cd C:\path\to\VtdSpoofer\bin\Debug

sc create VtdSpoofer type=kernel binPath="C:\path\to\VtdSpoofer\bin\Debug\VtdSpooferDrv.sys"
sc start VtdSpoofer
```

---

### Step 6: Collect VT-d Data (On VT-d Enabled System)

Run this on a system that has VT-d enabled in BIOS:

```cmd
VtdSpooferApp.exe collect vtd_data.bin
```

**Expected output:**
```
================================================================================
                           VtdSpoofer v1.0
================================================================================

[*] Starting VT-d data collection...
[*] Collecting VT-d configuration...

[+] VT-d data collected successfully!

  CPU Model:          Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz
  Host Address Width: 48 bits
  DMAR Flags:         0x01
  DRHD Count:         2
    DRHD[0]: RegBase=0xFED90000, Flags=0x00, Segment=0
    DRHD[1]: RegBase=0xFED91000, Flags=0x01, Segment=0
  Raw DMAR Length:    152 bytes

  Saved 6420 bytes to: vtd_data.bin
[+] Collection complete!
```

---

### Step 7: Apply VT-d Spoofing (On Target System)

Copy `vtd_data.bin` to the target system (where VT-d is disabled), then:

```cmd
VtdSpooferApp.exe spoof vtd_data.bin
```

**Expected output:**
```
[*] Loading VT-d data from file...

[+] VT-d data loaded successfully!

  Source CPU:         Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz
  Host Address Width: 48 bits
  DMAR Flags:         0x01
  DRHD Count:         2

[*] Applying VT-d spoof...

[+] VT-d spoof applied successfully!
[!] System now reports VT-d as ENABLED (spoofed)

  To verify: Run VtdDetector.exe
  To revert: Run VtdSpoofer.exe restore
```

---

### Step 8: Verify Spoofing Works

Run detection again:

```cmd
VtdDetectorApp.exe
```

**Expected:** Detection should now show VT-d as ENABLED (even though hardware VT-d is disabled).

---

### Step 9: Check Spoofer Status

```cmd
VtdSpooferApp.exe status
```

**Expected output:**
```
=== VtdSpoofer Status ===

  Driver:           LOADED
  Spoof Active:     YES
  DMAR Spoofed:     YES
  MMIO Spoofed:     NO
  Original DMAR:    0x00000000DEADBEEF
```

---

### Step 10: Restore Original State

```cmd
VtdSpooferApp.exe restore
```

**Expected output:**
```
[*] Restoring original VT-d state...
[+] Original VT-d state restored!
```

---

### Step 11: Unload Drivers

```cmd
sc stop VtdDetector
sc stop VtdSpoofer
sc delete VtdDetector
sc delete VtdSpoofer
```

---

### Step 12: Disable Test Signing (Optional)

```cmd
bcdedit /set testsigning off
shutdown /r /t 0
```

---

### Debugging Tips

#### View Kernel Debug Output

Use **DebugView** (Sysinternals) to see driver debug messages:

1. Run DebugView as Administrator
2. Enable **Capture > Capture Kernel**
3. Filter for `[VtdDetector]` or `[VtdSpoofer]`

#### Common Issues

| Issue | Solution |
|-------|----------|
| "Driver not found" | Verify full path in `sc create` command |
| "Access denied" | Run Command Prompt as Administrator |
| Driver won't start | Check test signing is enabled |
| BSOD on load | Verify WDK version matches SDK version |
| No DMAR table | VT-d is disabled in BIOS |

---

### Test Matrix

| Test Scenario | VT-d in BIOS | Spoof Active | Expected Detection |
|---------------|--------------|--------------|-------------------|
| Normal (VT-d ON) | Enabled | No | VT-d ENABLED (real) |
| Normal (VT-d OFF) | Disabled | No | VT-d DISABLED |
| Spoofed | Disabled | Yes | VT-d ENABLED (spoofed) |
| After Restore | Disabled | No | VT-d DISABLED |

---

### Quick Reference Commands

```cmd
# Build (in Visual Studio Developer Command Prompt)
msbuild VtdDetector.sln /p:Configuration=Debug /p:Platform=x64
msbuild VtdSpoofer.sln /p:Configuration=Debug /p:Platform=x64

# Load drivers
sc create VtdDetector type=kernel binPath="C:\path\VtdDetectorDrv.sys"
sc create VtdSpoofer type=kernel binPath="C:\path\VtdSpooferDrv.sys"
sc start VtdDetector
sc start VtdSpoofer

# Run tools
VtdDetectorApp.exe
VtdSpooferApp.exe collect vtd_data.bin
VtdSpooferApp.exe spoof vtd_data.bin
VtdSpooferApp.exe status
VtdSpooferApp.exe restore

# Cleanup
sc stop VtdDetector && sc delete VtdDetector
sc stop VtdSpoofer && sc delete VtdSpoofer
```

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2025-12-24 | Initial document, attack vectors defined |
| 1.1 | 2025-12-24 | Added difficulty assessment and staged development approach |
| 1.2 | 2025-12-26 | Added "Fantasy" tool analysis - reveals simpler DMAR modification approach |
| 1.3 | 2025-12-26 | Added IPC attack vector analysis - Game ↔ ACE Service communication |
| 1.4 | 2025-12-26 | Created dual-project structure: VtdDetector + VtdSpoofer |
| 1.5 | 2025-12-26 | Added comprehensive Testing Guide section |
| 1.6 | 2025-12-26 | Consolidated all documentation into single file, added Project Structure |

---

**Classification:** Security Research - Internal Use Only
**Author:** Security Engineering Team
