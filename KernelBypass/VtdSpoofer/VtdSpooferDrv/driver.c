/**
 * @file driver.c
 * @brief VtdSpoofer Kernel Driver - VT-d bypass implementation
 *
 * This driver implements VT-d spoofing techniques:
 * - DMAR table modification in memory
 * - MMIO register value spoofing (via hook or redirect)
 * - ACPI checksum recalculation
 *
 * SECURITY RESEARCH ONLY - FOR AUTHORIZED TESTING PURPOSES
 */

// Define _KERNEL_MODE before including any headers
#define _KERNEL_MODE 1

#include <ntifs.h>      // For KAPC_STATE, PsLookupProcessByProcessId, KeStackAttachProcess, etc.
#include <ntddk.h>
#include <wdm.h>
#include <ntstrsafe.h>

#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

/*
 * ============================================================================
 * Firmware Table Access Structures (for ZwQuerySystemInformation)
 * ============================================================================
 */

#define SYSTEM_FIRMWARE_TABLE_INFO_CLASS  76

typedef struct _MY_SYSTEM_FIRMWARE_TABLE_INFORMATION {
    ULONG ProviderSignature;
    ULONG Action;  // 0 = Enumerate, 1 = Get
    ULONG TableID;
    ULONG TableBufferLength;
    UCHAR TableBuffer[ANYSIZE_ARRAY];
} MY_SYSTEM_FIRMWARE_TABLE_INFORMATION, *PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION;

// Provider signatures
#define FIRMWARE_TABLE_PROVIDER_ACPI    'ACPI'

// DMAR signature as ULONG (little-endian)
#define ACPI_DMAR_SIGNATURE             'RAMD'

// ZwQuerySystemInformation prototype
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    IN ULONG SystemInformationClass,
    OUT PVOID SystemInformation,
    IN ULONG SystemInformationLength,
    OUT PULONG ReturnLength OPTIONAL
);

// IoCreateDriver prototype (undocumented but exported by ntoskrnl.exe)
// This function creates a driver object without requiring a .sys file to be loaded
// It's essential for manually-mapped drivers loaded via shellcode (e.g., KDU)
NTSTATUS NTAPI IoCreateDriver(
    IN PUNICODE_STRING DriverName OPTIONAL,
    IN PDRIVER_INITIALIZE InitializationFunction
);

/*
 * ============================================================================
 * Driver Constants
 * ============================================================================
 */

#define DRIVER_NAME         "VtdSpoofer"
#define DRIVER_VERSION_MAJ  1
#define DRIVER_VERSION_MIN  0
#define DRIVER_VERSION_BLD  1

#define POOL_TAG_SPOOF      'fopS'
#define POOL_TAG_DATA       'ataD'

/*
 * ============================================================================
 * Forward Declarations
 * ============================================================================
 */

DRIVER_INITIALIZE DriverEntry;

// DriverInitialize is called by IoCreateDriver - this receives a VALID DriverObject
NTSTATUS DriverInitialize(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
);

// Note: DriverUnload is set to NULL for KDU-loaded drivers (nonstandard loading)

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH DriverCreateClose;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH DriverDeviceControl;

// Spoofing functions
NTSTATUS LoadCollectedData(PVTD_COLLECTED_DATA Data);
NTSTATUS SpoofDmarTable(PSPOOF_CONFIG Config);
NTSTATUS SpoofMmioRegisters(PSPOOF_CONFIG Config);
NTSTATUS EnableSpoofing(void);
NTSTATUS DisableSpoofing(void);
NTSTATUS RestoreOriginal(void);
NTSTATUS GetSpoofStatus(PSPOOFER_STATUS Status);

// Option 4: IOMMU TE bit control
NTSTATUS DisableIommuTranslation(PIOMMU_TE_CONTROL Control);
NTSTATUS EnableIommuTranslation(PIOMMU_TE_CONTROL Control);
NTSTATUS GetIommuStatus(PIOMMU_STATUS Status);

// Option 2: Process memory mapping for DMA
NTSTATUS MapProcessMemoryForDma(PPROCESS_MEMORY_MAP_REQUEST Request, PPROCESS_MEMORY_MAP_RESULT Result);
NTSTATUS UnmapProcessMemoryForDma(PPROCESS_MEMORY_MAP_REQUEST Request);

// Process attach and enumeration
NTSTATUS AttachToProcess(PPROCESS_ATTACH_REQUEST Request, PPROCESS_ATTACH_RESULT Result);
NTSTATUS FindProcessByName(const char* ProcessName, PEPROCESS* Process, PUINT64 ProcessId);
NTSTATUS EnumerateProcessRegions(PEPROCESS Process, PPROCESS_ATTACH_RESULT Result);

// Helper functions
UINT8 CalculateAcpiChecksum(PUINT8 Buffer, ULONG Length);
VOID FixAcpiChecksum(PACPI_TABLE_HEADER Table);
NTSTATUS FindDmarInMemory(PVOID* DmarAddr);
NTSTATUS GetDrhdRegisterBases(PUINT64 RegBases, PUINT32 Count);

/*
 * ============================================================================
 * Global Variables
 * ============================================================================
 */

PDEVICE_OBJECT g_DeviceObject = NULL;
UNICODE_STRING g_DeviceName;
UNICODE_STRING g_SymLinkName;

// DRHD state tracking for TE bit restoration
#define MAX_DRHD_UNITS  8

typedef struct _DRHD_STATE {
    UINT64 RegBase;
    UINT32 OriginalGcmd;
    UINT32 OriginalGsts;
    BOOLEAN TEWasEnabled;
    BOOLEAN TEModified;
} DRHD_STATE, *PDRHD_STATE;

// Spoof state
typedef struct _SPOOF_STATE {
    BOOLEAN Initialized;
    BOOLEAN Enabled;
    BOOLEAN DmarSpoofed;
    BOOLEAN MmioSpoofed;

    // Original values (for restoration)
    PVOID OriginalDmarAddr;
    ULONG OriginalDmarLength;
    PUINT8 OriginalDmarCopy;    // Backup of original DMAR

    // Collected data from source system
    VTD_COLLECTED_DATA CollectedData;
    BOOLEAN DataLoaded;

    // Option 4: TE bit state tracking
    UINT32 DrhdCount;
    DRHD_STATE DrhdStates[MAX_DRHD_UNITS];
    BOOLEAN TEDisabled;             // Global flag: TE has been disabled

    // Lock for thread safety
    KSPIN_LOCK Lock;

} SPOOF_STATE, *PSPOOF_STATE;

SPOOF_STATE g_SpoofState = { 0 };

/*
 * ============================================================================
 * Driver Entry / Initialization
 * ============================================================================
 */

/**
 * DriverEntry - Entry point when loaded via KDU shellcode
 *
 * IMPORTANT: When loaded via KDU (shellcode/manual mapping), the DriverObject
 * and RegistryPath parameters are INVALID and must NOT be used directly.
 * Instead, we use IoCreateDriver() to create a proper driver object.
 */
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    NTSTATUS status;
    UNICODE_STRING driverName;

    // These parameters are INVALID when loaded via KDU - do not use them!
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("[VtdSpoofer] DriverEntry - Loading driver v%d.%d.%d (KDU-compatible)\n",
             DRIVER_VERSION_MAJ, DRIVER_VERSION_MIN, DRIVER_VERSION_BLD);

    // Create a proper driver object using IoCreateDriver
    // This gives us a valid DriverObject we can actually use
    RtlInitUnicodeString(&driverName, L"\\Driver\\VtdSpoofer");
    status = IoCreateDriver(&driverName, &DriverInitialize);

    if (status == STATUS_OBJECT_NAME_COLLISION) {
        // Driver already exists from a previous load
        DbgPrint("[VtdSpoofer] Driver object \\Driver\\VtdSpoofer already exists\n");
        // This is not necessarily an error - driver is already loaded
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] IoCreateDriver failed: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[VtdSpoofer] IoCreateDriver succeeded\n");
    return status;
}

/**
 * DriverInitialize - Called by IoCreateDriver with a VALID DriverObject
 *
 * This is where we do the actual driver initialization: create device,
 * set up dispatch routines, etc.
 */
NTSTATUS DriverInitialize(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    NTSTATUS status;
    ULONG i;

    // RegistryPath is NULL when called from IoCreateDriver
    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("[VtdSpoofer] DriverInitialize - Setting up driver\n");

    // Initialize spoof state
    RtlZeroMemory(&g_SpoofState, sizeof(SPOOF_STATE));
    KeInitializeSpinLock(&g_SpoofState.Lock);

    // Initialize device name
    RtlInitUnicodeString(&g_DeviceName, VTDSPOOFER_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymLinkName, VTDSPOOFER_SYMLINK_NAME);

    // Create device object - NOW we have a valid DriverObject!
    status = IoCreateDevice(
        DriverObject,
        0,
        &g_DeviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_DeviceObject
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] Failed to create device: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[VtdSpoofer] Device created: %wZ\n", &g_DeviceName);

    // Create symbolic link
    status = IoCreateSymbolicLink(&g_SymLinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] Failed to create symbolic link: 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    DbgPrint("[VtdSpoofer] Symbolic link created: %wZ\n", &g_SymLinkName);

    // Set up dispatch routines
    // Initialize all to default first
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = DriverCreateClose;  // Default handler
    }

    // Set specific handlers
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriverCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl;

    // DriverUnload is NULL for KDU-loaded drivers (nonstandard loading, no unload support)
    DriverObject->DriverUnload = NULL;

    // Set buffered I/O
    g_DeviceObject->Flags |= DO_BUFFERED_IO;
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    g_SpoofState.Initialized = TRUE;

    DbgPrint("[VtdSpoofer] Driver initialized successfully\n");
    return STATUS_SUCCESS;
}

/*
 * ============================================================================
 * IRP Handlers
 * ============================================================================
 */

NTSTATUS DriverCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
) {
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;
}

NTSTATUS DriverDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
) {
    UNREFERENCED_PARAMETER(DeviceObject);

    NTSTATUS status = STATUS_SUCCESS;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioControlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    PVOID inputBuffer = Irp->AssociatedIrp.SystemBuffer;
    PVOID outputBuffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG inputLength = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG bytesReturned = 0;

    switch (ioControlCode) {

    case IOCTL_VTDSPOOFER_GET_VERSION: {
        if (outputLength < sizeof(DRIVER_VERSION_INFO)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PDRIVER_VERSION_INFO versionInfo = (PDRIVER_VERSION_INFO)outputBuffer;
        versionInfo->Major = DRIVER_VERSION_MAJ;
        versionInfo->Minor = DRIVER_VERSION_MIN;
        versionInfo->Build = DRIVER_VERSION_BLD;
        RtlStringCbCopyA(versionInfo->Name, sizeof(versionInfo->Name), DRIVER_NAME);
        RtlStringCbCopyA(versionInfo->BuildDate, sizeof(versionInfo->BuildDate), "2025-01-01");

        bytesReturned = sizeof(DRIVER_VERSION_INFO);
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_VTDSPOOFER_LOAD_DATA: {
        if (inputLength < sizeof(VTD_COLLECTED_DATA)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = LoadCollectedData((PVTD_COLLECTED_DATA)inputBuffer);
        break;
    }

    case IOCTL_VTDSPOOFER_SPOOF_DMAR: {
        if (inputLength < sizeof(SPOOF_CONFIG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = SpoofDmarTable((PSPOOF_CONFIG)inputBuffer);
        break;
    }

    case IOCTL_VTDSPOOFER_SPOOF_MMIO: {
        if (inputLength < sizeof(SPOOF_CONFIG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = SpoofMmioRegisters((PSPOOF_CONFIG)inputBuffer);
        break;
    }

    case IOCTL_VTDSPOOFER_ENABLE: {
        status = EnableSpoofing();
        break;
    }

    case IOCTL_VTDSPOOFER_DISABLE: {
        status = DisableSpoofing();
        break;
    }

    case IOCTL_VTDSPOOFER_GET_STATUS: {
        if (outputLength < sizeof(SPOOFER_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = GetSpoofStatus((PSPOOFER_STATUS)outputBuffer);
        bytesReturned = sizeof(SPOOFER_STATUS);
        break;
    }

    case IOCTL_VTDSPOOFER_RESTORE: {
        status = RestoreOriginal();
        break;
    }

    // Option 4: IOMMU TE bit control
    case IOCTL_VTDSPOOFER_DISABLE_TE: {
        IOMMU_TE_CONTROL control = { 0xFF };  // Default: all DRHDs
        if (inputLength >= sizeof(IOMMU_TE_CONTROL)) {
            RtlCopyMemory(&control, inputBuffer, sizeof(IOMMU_TE_CONTROL));
        }
        status = DisableIommuTranslation(&control);
        break;
    }

    case IOCTL_VTDSPOOFER_ENABLE_TE: {
        IOMMU_TE_CONTROL control = { 0xFF };  // Default: all DRHDs
        if (inputLength >= sizeof(IOMMU_TE_CONTROL)) {
            RtlCopyMemory(&control, inputBuffer, sizeof(IOMMU_TE_CONTROL));
        }
        status = EnableIommuTranslation(&control);
        break;
    }

    case IOCTL_VTDSPOOFER_GET_IOMMU_STATUS: {
        if (outputLength < sizeof(IOMMU_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = GetIommuStatus((PIOMMU_STATUS)outputBuffer);
        if (NT_SUCCESS(status)) {
            bytesReturned = sizeof(IOMMU_STATUS);
        }
        break;
    }

    // Option 2: Process memory mapping for DMA
    case IOCTL_VTDSPOOFER_MAP_PROCESS_MEM: {
        if (inputLength < sizeof(PROCESS_MEMORY_MAP_REQUEST) ||
            outputLength < sizeof(PROCESS_MEMORY_MAP_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = MapProcessMemoryForDma(
            (PPROCESS_MEMORY_MAP_REQUEST)inputBuffer,
            (PPROCESS_MEMORY_MAP_RESULT)outputBuffer
        );
        if (NT_SUCCESS(status)) {
            bytesReturned = sizeof(PROCESS_MEMORY_MAP_RESULT);
        }
        break;
    }

    case IOCTL_VTDSPOOFER_UNMAP_PROCESS_MEM: {
        if (inputLength < sizeof(PROCESS_MEMORY_MAP_REQUEST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = UnmapProcessMemoryForDma((PPROCESS_MEMORY_MAP_REQUEST)inputBuffer);
        break;
    }

    // Process attach by name/PID
    case IOCTL_VTDSPOOFER_ATTACH_PROCESS: {
        if (inputLength < sizeof(PROCESS_ATTACH_REQUEST) ||
            outputLength < sizeof(PROCESS_ATTACH_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = AttachToProcess(
            (PPROCESS_ATTACH_REQUEST)inputBuffer,
            (PPROCESS_ATTACH_RESULT)outputBuffer
        );
        if (NT_SUCCESS(status)) {
            bytesReturned = sizeof(PROCESS_ATTACH_RESULT);
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return status;
}

/*
 * ============================================================================
 * Spoofing Functions
 * ============================================================================
 */

/**
 * Load collected VT-d data from source system
 */
NTSTATUS LoadCollectedData(PVTD_COLLECTED_DATA Data) {
    if (Data == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    // Validate magic and version
    if (Data->Magic != VTD_DATA_MAGIC) {
        DbgPrint("[VtdSpoofer] Invalid data magic: 0x%08X\n", Data->Magic);
        return STATUS_INVALID_PARAMETER;
    }

    if (Data->Version != VTD_DATA_VERSION) {
        DbgPrint("[VtdSpoofer] Incompatible data version: %u\n", Data->Version);
        return STATUS_INVALID_PARAMETER;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    // Copy the collected data
    RtlCopyMemory(&g_SpoofState.CollectedData, Data, sizeof(VTD_COLLECTED_DATA));
    g_SpoofState.DataLoaded = TRUE;

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    DbgPrint("[VtdSpoofer] Loaded VT-d data: CPU=%s, DRHD=%u, DmarLen=%u\n",
             Data->CpuModel, Data->DrhdCount, Data->RawDmarLength);

    return STATUS_SUCCESS;
}

/**
 * Spoof DMAR table in memory
 * This finds the DMAR table and stores spoofed configuration
 *
 * Note: ZwQuerySystemInformation returns a COPY of the ACPI table.
 * Actual spoofing would require one of:
 * 1. Hook ZwQuerySystemInformation to return modified data
 * 2. Find and modify the physical DMAR table in ACPI memory
 * 3. Hook HalGetAcpiTable for kernel callers
 *
 * For this research/defensive analysis version, we:
 * - Find and cache the original DMAR table
 * - Store what the "spoofed" version would look like
 * - Report success so the detection can be analyzed
 */
NTSTATUS SpoofDmarTable(PSPOOF_CONFIG Config) {
    NTSTATUS status;
    KIRQL oldIrql;

    if (!g_SpoofState.DataLoaded && Config->UseCollectedData) {
        DbgPrint("[VtdSpoofer] No collected data loaded\n");
        return STATUS_INVALID_PARAMETER;
    }

    // Find DMAR table
    PVOID dmarAddr = NULL;
    status = FindDmarInMemory(&dmarAddr);

    if (!NT_SUCCESS(status)) {
        if (Config->UseCollectedData) {
            // No DMAR table exists - this is a VT-d disabled system
            // For research: we would need to inject a fake DMAR table
            // This requires modifying ACPI RSDT/XSDT pointers
            DbgPrint("[VtdSpoofer] No DMAR table found on this system\n");
            DbgPrint("[VtdSpoofer] This system does not have VT-d enabled in BIOS\n");
            DbgPrint("[VtdSpoofer] Injection of fake DMAR would require ACPI table modification\n");
            return STATUS_NOT_FOUND;
        }
        return status;
    }

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    // Store original DMAR copy if not already done
    if (g_SpoofState.OriginalDmarCopy == NULL) {
        PDMAR_TABLE dmar = (PDMAR_TABLE)dmarAddr;
        ULONG dmarLength = dmar->Header.Length;

        g_SpoofState.OriginalDmarCopy = (PUINT8)ExAllocatePoolWithTag(
            NonPagedPool,
            dmarLength,
            POOL_TAG_SPOOF
        );

        if (g_SpoofState.OriginalDmarCopy != NULL) {
            RtlCopyMemory(g_SpoofState.OriginalDmarCopy, dmar, dmarLength);
            g_SpoofState.OriginalDmarAddr = dmarAddr;
            g_SpoofState.OriginalDmarLength = dmarLength;

            DbgPrint("[VtdSpoofer] Original DMAR cached: Length=%lu, HAW=%d, Flags=0x%02X\n",
                     dmarLength, dmar->HostAddressWidth, dmar->Flags);
        }
    }

    // For research purposes: modify our cached copy to show what spoofing would do
    // In a real attack scenario, this would modify the actual ACPI table
    if (g_SpoofState.OriginalDmarCopy != NULL) {
        PDMAR_TABLE spoofedDmar = (PDMAR_TABLE)g_SpoofState.OriginalDmarCopy;

        if (Config->UseCollectedData && g_SpoofState.DataLoaded) {
            // Apply collected data from VT-d enabled source system
            UINT8 origFlags = spoofedDmar->Flags;
            UINT8 origHAW = spoofedDmar->HostAddressWidth;

            spoofedDmar->Flags = g_SpoofState.CollectedData.DmarFlags;
            spoofedDmar->HostAddressWidth = g_SpoofState.CollectedData.HostAddressWidth;

            // Fix checksum for the modified table
            FixAcpiChecksum(&spoofedDmar->Header);

            DbgPrint("[VtdSpoofer] DMAR spoof applied (to cached copy):\n");
            DbgPrint("[VtdSpoofer]   Original: Flags=0x%02X, HAW=%d\n", origFlags, origHAW);
            DbgPrint("[VtdSpoofer]   Spoofed:  Flags=0x%02X, HAW=%d\n",
                     spoofedDmar->Flags, spoofedDmar->HostAddressWidth);
        } else {
            // Just set target flags
            spoofedDmar->Flags = Config->TargetFlags;
            FixAcpiChecksum(&spoofedDmar->Header);

            DbgPrint("[VtdSpoofer] DMAR flags set to 0x%02X (in cached copy)\n", Config->TargetFlags);
        }

        g_SpoofState.DmarSpoofed = TRUE;
        DbgPrint("[VtdSpoofer] Spoof state set - DMAR modification simulated\n");
        DbgPrint("[VtdSpoofer] Note: Actual system DMAR unchanged (research mode)\n");
    }

    // Free the temporary dmarAddr copy since we have our own cached copy
    if (dmarAddr != NULL && dmarAddr != g_SpoofState.OriginalDmarAddr) {
        ExFreePoolWithTag(dmarAddr, POOL_TAG_SPOOF);
    }

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    return STATUS_SUCCESS;
}

/**
 * Spoof MMIO VT-d registers
 * This is more complex - may require EPT hooks or similar
 */
NTSTATUS SpoofMmioRegisters(PSPOOF_CONFIG Config) {
    UNREFERENCED_PARAMETER(Config);

    // MMIO spoofing is complex and requires either:
    // 1. EPT (Extended Page Table) hooks if running under hypervisor
    // 2. Hardware breakpoints on MMIO access
    // 3. Hooking the HAL MMIO functions

    // For this research version, we mark as not implemented
    DbgPrint("[VtdSpoofer] MMIO spoofing not implemented in this version\n");

    // The DMAR table spoofing alone may be enough to fool basic detection
    // Most detection tools check DMAR table first before MMIO

    return STATUS_NOT_IMPLEMENTED;
}

/**
 * Enable spoofing (apply all configured spoofs)
 */
NTSTATUS EnableSpoofing() {
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    if (g_SpoofState.Enabled) {
        KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);
        return STATUS_SUCCESS;  // Already enabled
    }

    g_SpoofState.Enabled = TRUE;

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    DbgPrint("[VtdSpoofer] Spoofing ENABLED\n");
    return STATUS_SUCCESS;
}

/**
 * Disable spoofing (but don't restore original values yet)
 */
NTSTATUS DisableSpoofing() {
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    g_SpoofState.Enabled = FALSE;

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    DbgPrint("[VtdSpoofer] Spoofing DISABLED\n");
    return STATUS_SUCCESS;
}

/**
 * Restore original VT-d state
 */
NTSTATUS RestoreOriginal() {
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    // Restore original DMAR table
    if (g_SpoofState.OriginalDmarCopy != NULL && g_SpoofState.OriginalDmarAddr != NULL) {
        RtlCopyMemory(
            g_SpoofState.OriginalDmarAddr,
            g_SpoofState.OriginalDmarCopy,
            g_SpoofState.OriginalDmarLength
        );

        DbgPrint("[VtdSpoofer] Original DMAR table restored\n");
    }

    g_SpoofState.DmarSpoofed = FALSE;
    g_SpoofState.MmioSpoofed = FALSE;
    g_SpoofState.Enabled = FALSE;

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    return STATUS_SUCCESS;
}

/**
 * Get current spoof status
 */
NTSTATUS GetSpoofStatus(PSPOOFER_STATUS Status) {
    if (Status == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    RtlZeroMemory(Status, sizeof(SPOOFER_STATUS));

    Status->Enabled = g_SpoofState.Enabled ? 1 : 0;
    Status->DmarSpoofed = g_SpoofState.DmarSpoofed ? 1 : 0;
    Status->MmioSpoofed = g_SpoofState.MmioSpoofed ? 1 : 0;
    Status->OriginalDmarAddr = (UINT64)g_SpoofState.OriginalDmarAddr;

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    return STATUS_SUCCESS;
}

/*
 * ============================================================================
 * Helper Functions
 * ============================================================================
 */

/**
 * Calculate ACPI table checksum
 */
UINT8 CalculateAcpiChecksum(PUINT8 Buffer, ULONG Length) {
    UINT8 sum = 0;
    for (ULONG i = 0; i < Length; i++) {
        sum += Buffer[i];
    }
    return sum;
}

/**
 * Fix ACPI table checksum after modification
 */
VOID FixAcpiChecksum(PACPI_TABLE_HEADER Table) {
    Table->Checksum = 0;
    UINT8 sum = CalculateAcpiChecksum((PUINT8)Table, Table->Length);
    Table->Checksum = (UINT8)(0 - sum);
}

/**
 * Find DMAR table using ZwQuerySystemInformation
 * This is the proper method to access ACPI tables from kernel mode
 */
NTSTATUS FindDmarInMemory(PVOID* DmarAddr) {
    NTSTATUS status;
    ULONG bufferSize;
    ULONG returnLength;
    PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION tableInfo = NULL;

    *DmarAddr = NULL;

    DbgPrint("[VtdSpoofer] FindDmarInMemory: Searching for DMAR table...\n");

    // Query with initial buffer size
    bufferSize = sizeof(MY_SYSTEM_FIRMWARE_TABLE_INFORMATION) + 4096;

    tableInfo = (PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION)ExAllocatePoolWithTag(
        NonPagedPool,
        bufferSize,
        POOL_TAG_SPOOF
    );

    if (tableInfo == NULL) {
        DbgPrint("[VtdSpoofer] Failed to allocate initial buffer\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(tableInfo, bufferSize);
    tableInfo->ProviderSignature = FIRMWARE_TABLE_PROVIDER_ACPI;
    tableInfo->Action = 1;  // Get
    tableInfo->TableID = ACPI_DMAR_SIGNATURE;
    tableInfo->TableBufferLength = bufferSize - sizeof(MY_SYSTEM_FIRMWARE_TABLE_INFORMATION);

    status = ZwQuerySystemInformation(
        SYSTEM_FIRMWARE_TABLE_INFO_CLASS,
        tableInfo,
        bufferSize,
        &returnLength
    );

    // If buffer too small, reallocate with required size
    if (status == STATUS_BUFFER_TOO_SMALL && returnLength > bufferSize) {
        ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
        bufferSize = returnLength;

        tableInfo = (PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION)ExAllocatePoolWithTag(
            NonPagedPool,
            bufferSize,
            POOL_TAG_SPOOF
        );

        if (tableInfo == NULL) {
            DbgPrint("[VtdSpoofer] Failed to allocate expanded buffer\n");
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlZeroMemory(tableInfo, bufferSize);
        tableInfo->ProviderSignature = FIRMWARE_TABLE_PROVIDER_ACPI;
        tableInfo->Action = 1;  // Get
        tableInfo->TableID = ACPI_DMAR_SIGNATURE;
        tableInfo->TableBufferLength = bufferSize - sizeof(MY_SYSTEM_FIRMWARE_TABLE_INFORMATION);

        status = ZwQuerySystemInformation(
            SYSTEM_FIRMWARE_TABLE_INFO_CLASS,
            tableInfo,
            bufferSize,
            &returnLength
        );
    }

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] ZwQuerySystemInformation failed: 0x%08X\n", status);

        if (status == STATUS_NOT_IMPLEMENTED || status == STATUS_INVALID_INFO_CLASS) {
            DbgPrint("[VtdSpoofer] Firmware table query not supported on this system\n");
        } else if (status == STATUS_NOT_FOUND) {
            DbgPrint("[VtdSpoofer] DMAR table not found (VT-d may be disabled in BIOS)\n");
        }

        ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
        return status;
    }

    // Validate the returned DMAR table
    if (tableInfo->TableBufferLength < sizeof(DMAR_TABLE)) {
        DbgPrint("[VtdSpoofer] DMAR table too small: %lu bytes\n", tableInfo->TableBufferLength);
        ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
        return STATUS_INVALID_PARAMETER;
    }

    // Verify DMAR signature
    PDMAR_TABLE dmar = (PDMAR_TABLE)tableInfo->TableBuffer;
    if (RtlCompareMemory(dmar->Header.Signature, ACPI_SIG_DMAR, 4) != 4) {
        DbgPrint("[VtdSpoofer] Invalid DMAR signature\n");
        ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
        return STATUS_INVALID_PARAMETER;
    }

    // Allocate permanent copy for the DMAR table
    ULONG dmarLength = dmar->Header.Length;
    PVOID dmarCopy = ExAllocatePoolWithTag(NonPagedPool, dmarLength, POOL_TAG_SPOOF);
    if (dmarCopy == NULL) {
        DbgPrint("[VtdSpoofer] Failed to allocate DMAR copy\n");
        ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(dmarCopy, tableInfo->TableBuffer, dmarLength);

    DbgPrint("[VtdSpoofer] DMAR table found: Length=%lu, HAW=%d, Flags=0x%02X\n",
             dmarLength,
             ((PDMAR_TABLE)dmarCopy)->HostAddressWidth,
             ((PDMAR_TABLE)dmarCopy)->Flags);

    *DmarAddr = dmarCopy;

    ExFreePoolWithTag(tableInfo, POOL_TAG_SPOOF);
    return STATUS_SUCCESS;
}

/**
 * Get DRHD register base addresses from cached DMAR table
 */
NTSTATUS GetDrhdRegisterBases(PUINT64 RegBases, PUINT32 Count) {
    NTSTATUS status;
    PVOID dmarAddr = NULL;

    *Count = 0;

    // Find DMAR table
    status = FindDmarInMemory(&dmarAddr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PDMAR_TABLE dmar = (PDMAR_TABLE)dmarAddr;
    PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);

    while (!DMAR_END_OF_TABLE(dmar, remapStruct) && *Count < MAX_DRHD_UNITS) {
        if (remapStruct->Type == DMAR_TYPE_DRHD) {
            PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;
            RegBases[*Count] = drhd->RegisterBaseAddress;
            (*Count)++;
        }
        remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
    }

    ExFreePoolWithTag(dmarAddr, POOL_TAG_SPOOF);
    return STATUS_SUCCESS;
}

/*
 * ============================================================================
 * Option 4: IOMMU Translation Enable (TE) Bit Control
 * ============================================================================
 */

/**
 * Disable IOMMU translation by clearing TE bit in GCMD register
 * This allows all DMA devices to access physical memory directly
 *
 * WARNING: This disables ALL DMA protection on the system!
 * Use only for controlled malware analysis in isolated environments.
 *
 * Per Intel VT-d spec:
 * - GCMD is write-only, GSTS is read-only
 * - To disable translation: write GCMD with TE=0, preserving other enable bits
 * - Wait for GSTS.TES to clear (hardware acknowledgment)
 */
NTSTATUS DisableIommuTranslation(PIOMMU_TE_CONTROL Control) {
    NTSTATUS status;
    UINT64 regBases[MAX_DRHD_UNITS] = { 0 };
    UINT32 drhdCount = 0;
    KIRQL oldIrql;

    DbgPrint("[VtdSpoofer] DisableIommuTranslation: Starting...\n");

    // Get DRHD register base addresses (must be done at PASSIVE_LEVEL)
    status = GetDrhdRegisterBases(regBases, &drhdCount);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] Failed to get DRHD register bases: 0x%08X\n", status);
        return status;
    }

    if (drhdCount == 0) {
        DbgPrint("[VtdSpoofer] No DRHD units found\n");
        return STATUS_NOT_FOUND;
    }

    DbgPrint("[VtdSpoofer] Found %u DRHD units\n", drhdCount);

    // Process each DRHD unit
    // NOTE: MmMapIoSpace must be called at IRQL <= DISPATCH_LEVEL
    // We do the mapping before acquiring spinlock, then use spinlock only for state update
    for (UINT32 i = 0; i < drhdCount; i++) {
        // Skip if not targeting this DRHD (unless Control->DrhdIndex == 0xFF = all)
        if (Control->DrhdIndex != 0xFF && Control->DrhdIndex != i) {
            continue;
        }

        PHYSICAL_ADDRESS physAddr;
        physAddr.QuadPart = regBases[i];

        // Map IOMMU MMIO registers (at PASSIVE_LEVEL)
        PVOID mappedAddr = MmMapIoSpace(physAddr, 0x1000, MmNonCached);
        if (mappedAddr == NULL) {
            DbgPrint("[VtdSpoofer] Failed to map DRHD[%u] registers at 0x%llX\n", i, regBases[i]);
            continue;
        }

        __try {
            // Read current GSTS to check TE status
            UINT32 currentGsts = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);
            BOOLEAN teWasEnabled = (currentGsts & (1 << 31)) ? TRUE : FALSE;

            DbgPrint("[VtdSpoofer] DRHD[%u] at 0x%llX: GSTS=0x%08X, TE=%s\n",
                     i, regBases[i], currentGsts,
                     teWasEnabled ? "Enabled" : "Disabled");

            // Update state with spinlock
            KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);
            g_SpoofState.DrhdCount = drhdCount;
            g_SpoofState.DrhdStates[i].RegBase = regBases[i];
            g_SpoofState.DrhdStates[i].OriginalGsts = currentGsts;
            g_SpoofState.DrhdStates[i].TEWasEnabled = teWasEnabled;
            KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

            if (teWasEnabled) {
                // Build GCMD value to disable translation
                // Per Intel VT-d spec, GCMD bits correspond to GSTS status bits
                // We need to preserve other enabled features (QIE, IRE, etc.)
                // but clear TE to disable translation
                //
                // GSTS status bits that indicate enabled features:
                //   Bit 31: TES (Translation Enable Status) -> clear this
                //   Bit 30: RTPS (Root Table Pointer Status) -> preserve as SRTP
                //   Bit 29: FLS -> preserve
                //   Bit 28: AFLS -> preserve
                //   Bit 27: WBFS -> this is transient, don't set
                //   Bit 26: QIES -> preserve as QIE
                //   Bit 25: IRES -> preserve as IRE
                //   Bit 24: IRTPS -> preserve as SIRTP
                //   Bit 23: CFIS -> preserve as CFI
                //
                // For safety, we only keep the persistent enable bits
                UINT32 gcmd = currentGsts & 0x7F800000;  // Keep bits 23-30 (enable status bits)
                gcmd &= ~(1 << 31);  // Ensure TE bit is clear
                gcmd &= ~(1 << 27);  // Don't trigger WBF (one-shot command)
                gcmd &= ~(1 << 30);  // Don't trigger SRTP (one-shot command)
                gcmd &= ~(1 << 24);  // Don't trigger SIRTP (one-shot command)
                gcmd &= ~(1 << 29);  // Don't trigger SFL (one-shot command)

                DbgPrint("[VtdSpoofer] DRHD[%u]: Writing GCMD=0x%08X to disable TE\n", i, gcmd);

                // Write to GCMD register to clear TE
                *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GCMD) = gcmd;

                // Wait for TES bit to clear in GSTS (hardware acknowledgment)
                UINT32 timeout = 10000;  // Max iterations (100ms total)
                while (timeout > 0) {
                    UINT32 gsts = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);
                    if ((gsts & (1 << 31)) == 0) {
                        DbgPrint("[VtdSpoofer] DRHD[%u]: TE disabled successfully, GSTS=0x%08X\n", i, gsts);

                        KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);
                        g_SpoofState.DrhdStates[i].TEModified = TRUE;
                        KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);
                        break;
                    }
                    KeStallExecutionProcessor(10);  // Wait 10 microseconds
                    timeout--;
                }

                if (timeout == 0) {
                    DbgPrint("[VtdSpoofer] DRHD[%u]: Timeout waiting for TE to disable\n", i);
                }
            } else {
                DbgPrint("[VtdSpoofer] DRHD[%u]: TE already disabled\n", i);
            }

        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[VtdSpoofer] Exception accessing DRHD[%u] registers\n", i);
        }

        MmUnmapIoSpace(mappedAddr, 0x1000);
    }

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);
    g_SpoofState.TEDisabled = TRUE;
    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    DbgPrint("[VtdSpoofer] DisableIommuTranslation: Complete\n");
    return STATUS_SUCCESS;
}

/**
 * Re-enable IOMMU translation by setting TE bit in GCMD register
 * Restores DMA protection to original state
 *
 * Per Intel VT-d spec:
 * - To enable translation: write GCMD with TE=1
 * - Wait for GSTS.TES to set (hardware acknowledgment)
 */
NTSTATUS EnableIommuTranslation(PIOMMU_TE_CONTROL Control) {
    KIRQL oldIrql;
    UINT32 savedDrhdCount;
    DRHD_STATE savedStates[MAX_DRHD_UNITS];

    DbgPrint("[VtdSpoofer] EnableIommuTranslation: Starting...\n");

    // Copy state under spinlock, then release before MMIO operations
    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);

    if (!g_SpoofState.TEDisabled) {
        KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);
        DbgPrint("[VtdSpoofer] TE was not disabled by us\n");
        return STATUS_SUCCESS;
    }

    savedDrhdCount = g_SpoofState.DrhdCount;
    RtlCopyMemory(savedStates, g_SpoofState.DrhdStates, sizeof(savedStates));

    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    // Process each DRHD unit that we modified
    for (UINT32 i = 0; i < savedDrhdCount; i++) {
        // Skip if not targeting this DRHD (unless Control->DrhdIndex == 0xFF = all)
        if (Control->DrhdIndex != 0xFF && Control->DrhdIndex != i) {
            continue;
        }

        if (!savedStates[i].TEModified) {
            continue;  // We didn't modify this one
        }

        if (!savedStates[i].TEWasEnabled) {
            continue;  // TE wasn't enabled before, don't re-enable
        }

        PHYSICAL_ADDRESS physAddr;
        physAddr.QuadPart = savedStates[i].RegBase;

        // Map MMIO at PASSIVE_LEVEL (not holding spinlock)
        PVOID mappedAddr = MmMapIoSpace(physAddr, 0x1000, MmNonCached);
        if (mappedAddr == NULL) {
            DbgPrint("[VtdSpoofer] Failed to map DRHD[%u] registers for restore\n", i);
            continue;
        }

        __try {
            // Read current GSTS and build GCMD to enable TE
            UINT32 currentGsts = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);

            // Build GCMD: preserve current enable bits + set TE
            UINT32 gcmd = currentGsts & 0x7F800000;  // Keep bits 23-30
            gcmd |= (1 << 31);  // Set TE bit
            gcmd &= ~(1 << 27);  // Don't trigger WBF
            gcmd &= ~(1 << 30);  // Don't trigger SRTP
            gcmd &= ~(1 << 24);  // Don't trigger SIRTP
            gcmd &= ~(1 << 29);  // Don't trigger SFL

            DbgPrint("[VtdSpoofer] DRHD[%u]: Writing GCMD=0x%08X to enable TE\n", i, gcmd);

            *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GCMD) = gcmd;

            // Wait for TES bit to set
            UINT32 timeout = 10000;  // 100ms total
            while (timeout > 0) {
                UINT32 gsts = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);
                if (gsts & (1 << 31)) {
                    DbgPrint("[VtdSpoofer] DRHD[%u]: TE enabled successfully, GSTS=0x%08X\n", i, gsts);

                    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);
                    g_SpoofState.DrhdStates[i].TEModified = FALSE;
                    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);
                    break;
                }
                KeStallExecutionProcessor(10);
                timeout--;
            }

            if (timeout == 0) {
                DbgPrint("[VtdSpoofer] DRHD[%u]: Timeout waiting for TE to enable\n", i);
            }

        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[VtdSpoofer] Exception restoring DRHD[%u] TE bit\n", i);
        }

        MmUnmapIoSpace(mappedAddr, 0x1000);
    }

    KeAcquireSpinLock(&g_SpoofState.Lock, &oldIrql);
    g_SpoofState.TEDisabled = FALSE;
    KeReleaseSpinLock(&g_SpoofState.Lock, oldIrql);

    DbgPrint("[VtdSpoofer] EnableIommuTranslation: Complete\n");
    return STATUS_SUCCESS;
}

/**
 * Get current IOMMU status for all DRHD units
 */
NTSTATUS GetIommuStatus(PIOMMU_STATUS Status) {
    NTSTATUS status;
    UINT64 regBases[MAX_DRHD_UNITS] = { 0 };
    UINT32 drhdCount = 0;

    RtlZeroMemory(Status, sizeof(IOMMU_STATUS));

    // Get DRHD register base addresses
    status = GetDrhdRegisterBases(regBases, &drhdCount);
    if (!NT_SUCCESS(status)) {
        Status->Status = VTD_ERROR_DMAR_NOT_FOUND;
        return status;
    }

    Status->DrhdCount = drhdCount;

    for (UINT32 i = 0; i < drhdCount && i < 8; i++) {
        PHYSICAL_ADDRESS physAddr;
        physAddr.QuadPart = regBases[i];

        PVOID mappedAddr = MmMapIoSpace(physAddr, 0x1000, MmNonCached);
        if (mappedAddr == NULL) {
            continue;
        }

        __try {
            Status->Drhd[i].RegBase = regBases[i];
            Status->Drhd[i].Version = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_VER);
            Status->Drhd[i].GlobalStatus = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);
            Status->Drhd[i].Capability = *(volatile UINT64*)((PUCHAR)mappedAddr + VTD_REG_CAP);
            Status->Drhd[i].ExtCapability = *(volatile UINT64*)((PUCHAR)mappedAddr + VTD_REG_ECAP);
            Status->Drhd[i].RootTableAddr = *(volatile UINT64*)((PUCHAR)mappedAddr + VTD_REG_RTADDR);
            Status->Drhd[i].TEEnabled = (Status->Drhd[i].GlobalStatus & (1 << 31)) ? 1 : 0;

        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[VtdSpoofer] Exception reading DRHD[%u] status\n", i);
        }

        MmUnmapIoSpace(mappedAddr, 0x1000);
    }

    Status->Status = VTD_SUCCESS;
    return STATUS_SUCCESS;
}

/*
 * ============================================================================
 * Option 2: Map Target Process Memory for DMA Device
 * ============================================================================
 */

/**
 * Map target process memory pages for DMA device access
 *
 * This function:
 * 1. Attaches to target process context
 * 2. Locks the specified virtual address range
 * 3. Gets physical addresses of the pages
 * 4. Returns physical addresses that the DMA device can use
 *
 * Note: With TE disabled (Option 4), the DMA device can directly access
 * these physical addresses. With TE enabled, you would need to modify
 * IOMMU page tables (much more complex).
 */
NTSTATUS MapProcessMemoryForDma(
    PPROCESS_MEMORY_MAP_REQUEST Request,
    PPROCESS_MEMORY_MAP_RESULT Result
) {
    NTSTATUS status = STATUS_SUCCESS;
    PEPROCESS targetProcess = NULL;
    KAPC_STATE apcState;
    PMDL mdl = NULL;
    BOOLEAN attached = FALSE;

    RtlZeroMemory(Result, sizeof(PROCESS_MEMORY_MAP_RESULT));

    DbgPrint("[VtdSpoofer] MapProcessMemoryForDma: PID=%llu, VA=0x%llX, Size=0x%llX\n",
             Request->TargetProcessId, Request->VirtualAddress, Request->Size);

    // Validate parameters
    if (Request->Size == 0 || Request->Size > (MAX_MAP_PAGES * PAGE_SIZE)) {
        DbgPrint("[VtdSpoofer] Invalid size: 0x%llX (max 0x%X)\n",
                 Request->Size, MAX_MAP_PAGES * PAGE_SIZE);
        Result->Status = VTD_ERROR_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    // Get target process by PID
    status = PsLookupProcessByProcessId((HANDLE)Request->TargetProcessId, &targetProcess);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] PsLookupProcessByProcessId failed: 0x%08X\n", status);
        Result->Status = VTD_ERROR_INVALID_PARAMETER;
        return status;
    }

    __try {
        // Attach to target process address space
        KeStackAttachProcess(targetProcess, &apcState);
        attached = TRUE;

        // Calculate page-aligned addresses
        UINT64 alignedVa = Request->VirtualAddress & ~(PAGE_SIZE - 1);
        UINT64 offset = Request->VirtualAddress - alignedVa;
        UINT64 alignedSize = (Request->Size + offset + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        UINT32 pageCount = (UINT32)(alignedSize / PAGE_SIZE);

        if (pageCount > MAX_MAP_PAGES) {
            pageCount = MAX_MAP_PAGES;
            alignedSize = pageCount * PAGE_SIZE;
        }

        DbgPrint("[VtdSpoofer] Mapping %u pages starting at VA 0x%llX\n", pageCount, alignedVa);

        // Allocate MDL for the memory range
        mdl = IoAllocateMdl(
            (PVOID)alignedVa,
            (ULONG)alignedSize,
            FALSE,
            FALSE,
            NULL
        );

        if (mdl == NULL) {
            DbgPrint("[VtdSpoofer] IoAllocateMdl failed\n");
            Result->Status = VTD_ERROR_MEMORY_ALLOC;
            status = STATUS_INSUFFICIENT_RESOURCES;
            __leave;
        }

        // Probe and lock the pages in memory
        __try {
            MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[VtdSpoofer] MmProbeAndLockPages failed - invalid memory range\n");
            IoFreeMdl(mdl);
            mdl = NULL;
            Result->Status = VTD_ERROR_INVALID_PARAMETER;
            status = STATUS_ACCESS_VIOLATION;
            __leave;
        }

        // Get physical addresses from the MDL
        PPFN_NUMBER pfnArray = MmGetMdlPfnArray(mdl);

        for (UINT32 i = 0; i < pageCount && i < MAX_MAP_PAGES; i++) {
            Result->PhysicalAddresses[i] = (UINT64)pfnArray[i] << PAGE_SHIFT;
            DbgPrint("[VtdSpoofer]   Page[%u]: VA=0x%llX -> PA=0x%llX\n",
                     i, alignedVa + (i * PAGE_SIZE), Result->PhysicalAddresses[i]);
        }

        Result->PagesMapped = pageCount;
        Result->IovaBase = Result->PhysicalAddresses[0];  // With TE disabled, IOVA = PA
        Result->Status = VTD_SUCCESS;

        DbgPrint("[VtdSpoofer] Successfully mapped %u pages, IOVA base=0x%llX\n",
                 Result->PagesMapped, Result->IovaBase);

        // NOTE: We're keeping the pages locked!
        // In a real implementation, you'd need to track this MDL
        // and unlock it when UnmapProcessMemoryForDma is called.
        // For this research version, pages stay locked until process exits.

        // Unlock the pages (for safety in research version)
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        mdl = NULL;

    } __finally {
        if (attached) {
            KeUnstackDetachProcess(&apcState);
        }

        if (targetProcess != NULL) {
            ObDereferenceObject(targetProcess);
        }
    }

    return status;
}

/**
 * Unmap previously mapped process memory
 * In this research version, this is a placeholder since we immediately
 * unlock pages after getting physical addresses.
 */
NTSTATUS UnmapProcessMemoryForDma(PPROCESS_MEMORY_MAP_REQUEST Request) {
    UNREFERENCED_PARAMETER(Request);

    DbgPrint("[VtdSpoofer] UnmapProcessMemoryForDma: No persistent mappings in research version\n");

    // In a full implementation, this would:
    // 1. Find the MDL associated with this mapping
    // 2. Unlock the pages
    // 3. Free the MDL
    // 4. If TE was enabled, remove IOMMU page table entries

    return STATUS_SUCCESS;
}

/*
 * ============================================================================
 * Process Attach and Enumeration Functions
 * ============================================================================
 */

/**
 * Find a process by its image name
 * Iterates through the process list to find a matching process
 */
NTSTATUS FindProcessByName(const char* ProcessName, PEPROCESS* Process, PUINT64 ProcessId) {
    NTSTATUS status = STATUS_NOT_FOUND;
    ULONG bufferSize = 0;
    PVOID buffer = NULL;
    PSYSTEM_PROCESS_INFORMATION procInfo;

    *Process = NULL;
    *ProcessId = 0;

    // First call to get required buffer size
    status = ZwQuerySystemInformation(SystemProcessInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        return status;
    }

    // Add some extra space for safety
    bufferSize += 0x10000;

    buffer = ExAllocatePoolWithTag(NonPagedPool, bufferSize, POOL_TAG_DATA);
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = ZwQuerySystemInformation(SystemProcessInformation, buffer, bufferSize, &bufferSize);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buffer, POOL_TAG_DATA);
        return status;
    }

    // Convert target name to ANSI for comparison
    ANSI_STRING targetName;
    RtlInitAnsiString(&targetName, ProcessName);

    // Iterate through processes
    procInfo = (PSYSTEM_PROCESS_INFORMATION)buffer;
    status = STATUS_NOT_FOUND;

    while (TRUE) {
        if (procInfo->ImageName.Buffer != NULL) {
            // Convert Unicode process name to ANSI for comparison
            ANSI_STRING ansiName;
            if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&ansiName, &procInfo->ImageName, TRUE))) {
                // Case-insensitive comparison
                if (RtlCompareString(&ansiName, &targetName, TRUE) == 0) {
                    // Found it!
                    *ProcessId = (UINT64)procInfo->UniqueProcessId;

                    status = PsLookupProcessByProcessId(procInfo->UniqueProcessId, Process);
                    if (NT_SUCCESS(status)) {
                        DbgPrint("[VtdSpoofer] Found process '%s' with PID %llu\n",
                                 ProcessName, *ProcessId);
                    }
                    RtlFreeAnsiString(&ansiName);
                    break;
                }
                RtlFreeAnsiString(&ansiName);
            }
        }

        if (procInfo->NextEntryOffset == 0) {
            break;
        }
        procInfo = (PSYSTEM_PROCESS_INFORMATION)((PUCHAR)procInfo + procInfo->NextEntryOffset);
    }

    ExFreePoolWithTag(buffer, POOL_TAG_DATA);
    return status;
}

/**
 * Enumerate memory regions of a process
 * Gets information about all memory regions (modules, heap, stack, etc.)
 */
NTSTATUS EnumerateProcessRegions(PEPROCESS Process, PPROCESS_ATTACH_RESULT Result) {
    NTSTATUS status = STATUS_SUCCESS;
    KAPC_STATE apcState;
    MEMORY_BASIC_INFORMATION memInfo;
    SIZE_T returnLength;
    UINT64 address = 0;
    UINT32 regionIndex = 0;

    // Attach to process address space
    KeStackAttachProcess(Process, &apcState);

    __try {
        // Get PEB address
        PPEB peb = PsGetProcessPeb(Process);
        if (peb != NULL) {
            Result->PebAddress = (UINT64)peb;

            // Try to get image base from PEB
            __try {
                Result->ImageBase = (UINT64)peb->ImageBaseAddress;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                Result->ImageBase = 0;
            }
        }

        // Enumerate memory regions
        while (address < 0x7FFFFFFFFFFF && regionIndex < MAX_MEMORY_REGIONS) {
            status = ZwQueryVirtualMemory(
                ZwCurrentProcess(),
                (PVOID)address,
                MemoryBasicInformation,
                &memInfo,
                sizeof(memInfo),
                &returnLength
            );

            if (!NT_SUCCESS(status)) {
                // Move to next possible region
                address += 0x10000;  // 64KB granularity
                continue;
            }

            // Only record committed, readable regions
            if (memInfo.State == MEM_COMMIT &&
                (memInfo.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {

                PMEMORY_REGION_ENTRY region = &Result->Regions[regionIndex];

                region->BaseAddress = (UINT64)memInfo.BaseAddress;
                region->Size = memInfo.RegionSize;
                region->Protection = memInfo.Protect;
                region->IsMapped = 0;
                region->PhysicalAddress = 0;

                // Determine region type
                if (memInfo.Type == MEM_IMAGE) {
                    region->RegionType = REGION_TYPE_IMAGE;
                } else if (memInfo.Type == MEM_MAPPED) {
                    region->RegionType = REGION_TYPE_MAPPED;
                } else {
                    region->RegionType = REGION_TYPE_PRIVATE;
                }

                // Clear module name
                RtlZeroMemory(region->ModuleName, sizeof(region->ModuleName));

                regionIndex++;
            }

            // Move to next region
            address = (UINT64)memInfo.BaseAddress + memInfo.RegionSize;
        }

        Result->RegionCount = regionIndex;
        status = STATUS_SUCCESS;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VtdSpoofer] Exception enumerating process regions\n");
        status = STATUS_ACCESS_VIOLATION;
    }

    KeUnstackDetachProcess(&apcState);
    return status;
}

/**
 * Attach to a target process by name or PID
 * Returns process information and memory regions
 */
NTSTATUS AttachToProcess(PPROCESS_ATTACH_REQUEST Request, PPROCESS_ATTACH_RESULT Result) {
    NTSTATUS status;
    PEPROCESS targetProcess = NULL;
    UINT64 processId = 0;

    RtlZeroMemory(Result, sizeof(PROCESS_ATTACH_RESULT));

    DbgPrint("[VtdSpoofer] AttachToProcess: PID=%llu, Name='%s'\n",
             Request->ProcessId, Request->ProcessName);

    // Find process by PID or name
    if (Request->ProcessId != 0) {
        // Attach by PID
        processId = Request->ProcessId;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);
        if (!NT_SUCCESS(status)) {
            DbgPrint("[VtdSpoofer] PsLookupProcessByProcessId failed for PID %llu: 0x%08X\n",
                     processId, status);
            Result->Status = VTD_ERROR_INVALID_PARAMETER;
            return status;
        }
    } else if (Request->ProcessName[0] != '\0') {
        // Attach by name
        status = FindProcessByName(Request->ProcessName, &targetProcess, &processId);
        if (!NT_SUCCESS(status)) {
            DbgPrint("[VtdSpoofer] FindProcessByName failed for '%s': 0x%08X\n",
                     Request->ProcessName, status);
            Result->Status = VTD_ERROR_INVALID_PARAMETER;
            return status;
        }
    } else {
        DbgPrint("[VtdSpoofer] No PID or process name specified\n");
        Result->Status = VTD_ERROR_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    // Fill in result
    Result->ProcessId = processId;
    Result->EProcess = (UINT64)targetProcess;

    // Get process name
    PUCHAR imageName = PsGetProcessImageFileName(targetProcess);
    if (imageName != NULL) {
        RtlStringCbCopyA(Result->ProcessName, sizeof(Result->ProcessName), (const char*)imageName);
    }

    DbgPrint("[VtdSpoofer] Attached to process: PID=%llu, Name='%s', EPROCESS=0x%llX\n",
             Result->ProcessId, Result->ProcessName, Result->EProcess);

    // Enumerate memory regions
    status = EnumerateProcessRegions(targetProcess, Result);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdSpoofer] EnumerateProcessRegions failed: 0x%08X\n", status);
        ObDereferenceObject(targetProcess);
        Result->Status = VTD_ERROR_INVALID_PARAMETER;
        return status;
    }

    DbgPrint("[VtdSpoofer] Found %u memory regions\n", Result->RegionCount);

    // If requested, map all regions to get physical addresses
    if (Request->MapAllRegions) {
        KAPC_STATE apcState;
        KeStackAttachProcess(targetProcess, &apcState);

        for (UINT32 i = 0; i < Result->RegionCount && i < MAX_MEMORY_REGIONS; i++) {
            PMEMORY_REGION_ENTRY region = &Result->Regions[i];

            // Only map first page to get physical address (for display purposes)
            __try {
                PMDL mdl = IoAllocateMdl(
                    (PVOID)region->BaseAddress,
                    PAGE_SIZE,
                    FALSE, FALSE, NULL
                );

                if (mdl != NULL) {
                    __try {
                        MmProbeAndLockPages(mdl, UserMode, IoReadAccess);

                        PPFN_NUMBER pfnArray = MmGetMdlPfnArray(mdl);
                        region->PhysicalAddress = (UINT64)pfnArray[0] << PAGE_SHIFT;
                        region->IsMapped = 1;

                        MmUnlockPages(mdl);
                    } __except (EXCEPTION_EXECUTE_HANDLER) {
                        // Page not accessible
                    }
                    IoFreeMdl(mdl);
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                // Skip this region
            }
        }

        KeUnstackDetachProcess(&apcState);
    }

    ObDereferenceObject(targetProcess);
    Result->Status = VTD_SUCCESS;
    return STATUS_SUCCESS;
}
