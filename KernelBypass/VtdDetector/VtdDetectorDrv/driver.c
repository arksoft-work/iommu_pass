/**
 * @file driver.c
 * @brief VtdDetector Kernel Driver - Main driver implementation
 *
 * This driver provides kernel-level VT-d detection capabilities:
 * - Direct ACPI DMAR table reading
 * - DRHD structure parsing
 * - VT-d MMIO register access
 * - PCI configuration space reading
 * - MSR reading
 */

#include <ntddk.h>
#include <wdm.h>
#include <ntstrsafe.h>

// Use kernel-mode definitions
#define _KERNEL_MODE 1

#include "../../Common/acpi_defs.h"
#include "../../Common/vtd_defs.h"
#include "../../Common/ioctl_defs.h"

/*
 * ============================================================================
 * Firmware Table Access Structures (for ZwQuerySystemInformation)
 * ============================================================================
 */

// Use WDK-provided definitions - avoid redefinition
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
#define FIRMWARE_TABLE_PROVIDER_FIRM    'FIRM'
#define FIRMWARE_TABLE_PROVIDER_RSMB    'RSMB'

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

#define DRIVER_NAME         "VtdDetector"
#define DRIVER_VERSION_MAJ  1
#define DRIVER_VERSION_MIN  0
#define DRIVER_VERSION_BLD  1

// Pool tags
#define POOL_TAG_DMAR       'ramD'
#define POOL_TAG_GENERAL    'dteV'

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

// Internal functions
NTSTATUS FindDmarTable(PVOID* DmarTable, PULONG TableLength);
NTSTATUS ParseDrhdEntries(PVOID DmarTable, ULONG TableLength, PDRHD_READ_RESPONSE Response);
NTSTATUS ReadVtdMmioRegisters(UINT64 RegBase, PVTD_FULL_SCAN_RESULT Result);
NTSTATUS ReadMsrSafe(UINT32 MsrIndex, PUINT64 Value);
UINT8 CalculateAcpiChecksum(PUINT8 Buffer, ULONG Length);
NTSTATUS EnumerateDmaDevices(PVOID DmarTable, ULONG TableLength, PDMA_DEVICE_LIST DeviceList);
NTSTATUS ReadPciConfigSpace(UINT8 Bus, UINT8 Device, UINT8 Function, UINT8 Offset, PVOID Buffer, ULONG Size);
NTSTATUS EnumerateAllPciDevices(PVOID DmarTable, ULONG TableLength, PPCI_DEVICE_LIST DeviceList);

/*
 * ============================================================================
 * Global Variables
 * ============================================================================
 */

PDEVICE_OBJECT g_DeviceObject = NULL;
UNICODE_STRING g_DeviceName;
UNICODE_STRING g_SymLinkName;

// Cached DMAR table info
PVOID g_CachedDmarTable = NULL;
ULONG g_CachedDmarLength = 0;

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

    DbgPrint("[VtdDetector] DriverEntry - Loading driver v%d.%d.%d (KDU-compatible)\n",
             DRIVER_VERSION_MAJ, DRIVER_VERSION_MIN, DRIVER_VERSION_BLD);

    // Create a proper driver object using IoCreateDriver
    // This gives us a valid DriverObject we can actually use
    RtlInitUnicodeString(&driverName, L"\\Driver\\VtdDetector");
    status = IoCreateDriver(&driverName, &DriverInitialize);

    if (status == STATUS_OBJECT_NAME_COLLISION) {
        // Driver already exists from a previous load
        DbgPrint("[VtdDetector] Driver object \\Driver\\VtdDetector already exists\n");
        // This is not necessarily an error - driver is already loaded
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdDetector] IoCreateDriver failed: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[VtdDetector] IoCreateDriver succeeded\n");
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

    DbgPrint("[VtdDetector] DriverInitialize - Setting up driver\n");

    // Initialize device name
    RtlInitUnicodeString(&g_DeviceName, VTDDETECTOR_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymLinkName, VTDDETECTOR_SYMLINK_NAME);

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
        DbgPrint("[VtdDetector] Failed to create device: 0x%08X\n", status);
        return status;
    }

    DbgPrint("[VtdDetector] Device created: %wZ\n", &g_DeviceName);

    // Create symbolic link
    status = IoCreateSymbolicLink(&g_SymLinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdDetector] Failed to create symbolic link: 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        return status;
    }

    DbgPrint("[VtdDetector] Symbolic link created: %wZ\n", &g_SymLinkName);

    // Set up dispatch routines
    // Initialize all to unsupported first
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

    // Try to find and cache DMAR table
    status = FindDmarTable(&g_CachedDmarTable, &g_CachedDmarLength);
    if (NT_SUCCESS(status)) {
        DbgPrint("[VtdDetector] DMAR table found, length=%lu\n", g_CachedDmarLength);
    } else {
        DbgPrint("[VtdDetector] DMAR table not found (this is OK if VT-d disabled)\n");
    }

    DbgPrint("[VtdDetector] Driver initialized successfully\n");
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

    case IOCTL_VTDDETECTOR_GET_VERSION: {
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

    case IOCTL_VTDDETECTOR_READ_DMAR: {
        if (outputLength < sizeof(DMAR_READ_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PDMAR_READ_RESPONSE response = (PDMAR_READ_RESPONSE)outputBuffer;
        RtlZeroMemory(response, sizeof(DMAR_READ_RESPONSE));

        if (g_CachedDmarTable != NULL) {
            PDMAR_TABLE dmar = (PDMAR_TABLE)g_CachedDmarTable;

            response->Status = VTD_SUCCESS;
            response->TableLength = g_CachedDmarLength;
            response->HostAddressWidth = dmar->HostAddressWidth;
            response->Flags = dmar->Flags;

            // Check checksum
            UINT8 checksum = CalculateAcpiChecksum((PUINT8)g_CachedDmarTable, g_CachedDmarLength);
            response->ChecksumValid = (checksum == 0) ? 1 : 0;

            // Copy raw data (up to buffer limit)
            ULONG copySize = min(g_CachedDmarLength, sizeof(response->RawData));
            RtlCopyMemory(response->RawData, g_CachedDmarTable, copySize);

            // Count DRHD entries
            PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);
            while (!DMAR_END_OF_TABLE(dmar, remapStruct)) {
                if (remapStruct->Type == DMAR_TYPE_DRHD) {
                    response->DrhdCount++;
                }
                remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
            }

        } else {
            response->Status = VTD_ERROR_DMAR_NOT_FOUND;
        }

        bytesReturned = sizeof(DMAR_READ_RESPONSE);
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_VTDDETECTOR_READ_DRHD: {
        if (outputLength < sizeof(DRHD_READ_RESPONSE)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PDRHD_READ_RESPONSE response = (PDRHD_READ_RESPONSE)outputBuffer;
        RtlZeroMemory(response, sizeof(DRHD_READ_RESPONSE));

        if (g_CachedDmarTable != NULL) {
            status = ParseDrhdEntries(g_CachedDmarTable, g_CachedDmarLength, response);
        } else {
            response->Status = VTD_ERROR_DMAR_NOT_FOUND;
            status = STATUS_SUCCESS;
        }

        bytesReturned = sizeof(DRHD_READ_RESPONSE);
        break;
    }

    case IOCTL_VTDDETECTOR_READ_MSR: {
        if (inputLength < sizeof(MSR_READ_REQUEST) || outputLength < sizeof(MSR_READ_REQUEST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PMSR_READ_REQUEST request = (PMSR_READ_REQUEST)inputBuffer;
        UINT64 value = 0;

        status = ReadMsrSafe(request->MsrIndex, &value);
        if (NT_SUCCESS(status)) {
            request->Value = value;
            request->Status = VTD_SUCCESS;
        } else {
            request->Status = VTD_ERROR_MSR_ACCESS_FAILED;
        }

        bytesReturned = sizeof(MSR_READ_REQUEST);
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_VTDDETECTOR_FULL_SCAN: {
        if (outputLength < sizeof(VTD_FULL_SCAN_RESULT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PVTD_FULL_SCAN_RESULT result = (PVTD_FULL_SCAN_RESULT)outputBuffer;
        RtlZeroMemory(result, sizeof(VTD_FULL_SCAN_RESULT));

        // DMAR table check
        if (g_CachedDmarTable != NULL) {
            PDMAR_TABLE dmar = (PDMAR_TABLE)g_CachedDmarTable;

            result->DmarPresent = TRUE;
            result->DmarTableLength = g_CachedDmarLength;
            result->HostAddressWidth = dmar->HostAddressWidth;
            result->DmarFlags = dmar->Flags;

            UINT8 checksum = CalculateAcpiChecksum((PUINT8)g_CachedDmarTable, g_CachedDmarLength);
            result->DmarChecksumValid = (checksum == 0) ? TRUE : FALSE;

            // Parse DRHD entries
            PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);
            while (!DMAR_END_OF_TABLE(dmar, remapStruct) && result->DrhdCount < 8) {
                if (remapStruct->Type == DMAR_TYPE_DRHD) {
                    PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;
                    result->DrhdRegBase[result->DrhdCount] = drhd->RegisterBaseAddress;
                    result->DrhdCount++;
                }
                remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
            }

            // Read MMIO registers from first DRHD
            if (result->DrhdCount > 0) {
                ReadVtdMmioRegisters(result->DrhdRegBase[0], result);
            }
        }

        // MSR check for VT-x
        UINT64 vmxBasic = 0;
        if (NT_SUCCESS(ReadMsrSafe(IA32_VMX_BASIC, &vmxBasic))) {
            result->VtxSupported = TRUE;
            result->VmxBasic = vmxBasic;
        }

        // Determine overall VT-d status
        if (result->DmarPresent && result->DrhdCount > 0) {
            result->VtdEnabled = (result->DmarFlags & DMAR_FLAG_INTR_REMAP) ? TRUE : FALSE;
            result->Confidence = 80;

            if (result->TranslationEnabled) {
                result->Confidence = 100;
            }
        }

        result->Status = VTD_SUCCESS;
        bytesReturned = sizeof(VTD_FULL_SCAN_RESULT);
        status = STATUS_SUCCESS;
        break;
    }

    case IOCTL_VTDDETECTOR_ENUM_DMA_DEVICES: {
        if (outputLength < sizeof(DMA_DEVICE_LIST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PDMA_DEVICE_LIST deviceList = (PDMA_DEVICE_LIST)outputBuffer;
        RtlZeroMemory(deviceList, sizeof(DMA_DEVICE_LIST));

        if (g_CachedDmarTable != NULL) {
            status = EnumerateDmaDevices(g_CachedDmarTable, g_CachedDmarLength, deviceList);
        } else {
            deviceList->Status = VTD_ERROR_DMAR_NOT_FOUND;
            status = STATUS_SUCCESS;
        }

        bytesReturned = sizeof(DMA_DEVICE_LIST);
        break;
    }

    case IOCTL_VTDDETECTOR_ENUM_ALL_PCI: {
        if (outputLength < sizeof(PCI_DEVICE_LIST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        PPCI_DEVICE_LIST deviceList = (PPCI_DEVICE_LIST)outputBuffer;
        RtlZeroMemory(deviceList, sizeof(PCI_DEVICE_LIST));

        // Enumerate all PCI devices and check DMAR coverage
        status = EnumerateAllPciDevices(g_CachedDmarTable, g_CachedDmarLength, deviceList);

        bytesReturned = sizeof(PCI_DEVICE_LIST);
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
 * Internal Functions
 * ============================================================================
 */

/**
 * Find DMAR ACPI table using ZwQuerySystemInformation
 * This is the proper method to access ACPI tables from kernel mode
 */
NTSTATUS FindDmarTable(PVOID* DmarTable, PULONG TableLength) {
    NTSTATUS status;
    ULONG bufferSize;
    ULONG returnLength;
    PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION tableInfo = NULL;

    *DmarTable = NULL;
    *TableLength = 0;

    DbgPrint("[VtdDetector] FindDmarTable: Searching for DMAR table...\n");

    // First, query with minimal buffer to get required size
    bufferSize = sizeof(MY_SYSTEM_FIRMWARE_TABLE_INFORMATION) + 4096;

    tableInfo = (PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION)ExAllocatePoolWithTag(
        NonPagedPool,
        bufferSize,
        POOL_TAG_DMAR
    );

    if (tableInfo == NULL) {
        DbgPrint("[VtdDetector] Failed to allocate initial buffer\n");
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
        ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
        bufferSize = returnLength;

        tableInfo = (PMY_SYSTEM_FIRMWARE_TABLE_INFORMATION)ExAllocatePoolWithTag(
            NonPagedPool,
            bufferSize,
            POOL_TAG_DMAR
        );

        if (tableInfo == NULL) {
            DbgPrint("[VtdDetector] Failed to allocate expanded buffer\n");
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
        DbgPrint("[VtdDetector] ZwQuerySystemInformation failed: 0x%08X\n", status);

        if (status == STATUS_NOT_IMPLEMENTED || status == STATUS_INVALID_INFO_CLASS) {
            DbgPrint("[VtdDetector] Firmware table query not supported on this system\n");
        } else if (status == STATUS_NOT_FOUND) {
            DbgPrint("[VtdDetector] DMAR table not found (VT-d may be disabled in BIOS)\n");
        }

        ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
        return status;
    }

    // Validate the returned DMAR table
    if (tableInfo->TableBufferLength < sizeof(DMAR_TABLE)) {
        DbgPrint("[VtdDetector] DMAR table too small: %lu bytes\n", tableInfo->TableBufferLength);
        ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
        return STATUS_INVALID_PARAMETER;
    }

    // Verify DMAR signature
    PDMAR_TABLE dmar = (PDMAR_TABLE)tableInfo->TableBuffer;
    if (RtlCompareMemory(dmar->Header.Signature, ACPI_SIG_DMAR, 4) != 4) {
        DbgPrint("[VtdDetector] Invalid DMAR signature\n");
        ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
        return STATUS_INVALID_PARAMETER;
    }

    // Allocate permanent copy
    ULONG dmarLength = dmar->Header.Length;
    PVOID dmarCopy = ExAllocatePoolWithTag(NonPagedPool, dmarLength, POOL_TAG_DMAR);
    if (dmarCopy == NULL) {
        DbgPrint("[VtdDetector] Failed to allocate DMAR copy\n");
        ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(dmarCopy, tableInfo->TableBuffer, dmarLength);

    // Verify checksum
    UINT8 checksum = CalculateAcpiChecksum((PUINT8)dmarCopy, dmarLength);
    if (checksum != 0) {
        DbgPrint("[VtdDetector] DMAR checksum invalid (sum=0x%02X)\n", checksum);
        // Continue anyway - some systems have invalid checksums
    }

    DbgPrint("[VtdDetector] DMAR table found: Length=%lu, HAW=%d, Flags=0x%02X\n",
             dmarLength,
             ((PDMAR_TABLE)dmarCopy)->HostAddressWidth,
             ((PDMAR_TABLE)dmarCopy)->Flags);

    *DmarTable = dmarCopy;
    *TableLength = dmarLength;

    ExFreePoolWithTag(tableInfo, POOL_TAG_DMAR);
    return STATUS_SUCCESS;
}

/**
 * Parse DRHD entries from DMAR table
 */
NTSTATUS ParseDrhdEntries(PVOID DmarTable, ULONG TableLength, PDRHD_READ_RESPONSE Response) {
    if (DmarTable == NULL || TableLength < sizeof(DMAR_TABLE)) {
        Response->Status = VTD_ERROR_DMAR_INVALID;
        return STATUS_INVALID_PARAMETER;
    }

    PDMAR_TABLE dmar = (PDMAR_TABLE)DmarTable;
    Response->Status = VTD_SUCCESS;
    Response->DrhdCount = 0;

    PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);

    while (!DMAR_END_OF_TABLE(dmar, remapStruct) && Response->DrhdCount < 8) {
        if (remapStruct->Type == DMAR_TYPE_DRHD) {
            PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;

            Response->Drhd[Response->DrhdCount].Flags = drhd->Flags;
            Response->Drhd[Response->DrhdCount].SegmentNumber = drhd->SegmentNumber;
            Response->Drhd[Response->DrhdCount].RegisterBaseAddress = drhd->RegisterBaseAddress;

            // Count device scope entries
            ULONG scopeOffset = sizeof(DMAR_DRHD);
            Response->Drhd[Response->DrhdCount].DeviceScopeCount = 0;

            while (scopeOffset < remapStruct->Length) {
                Response->Drhd[Response->DrhdCount].DeviceScopeCount++;
                PDEVICE_SCOPE_ENTRY scope = (PDEVICE_SCOPE_ENTRY)((PUCHAR)drhd + scopeOffset);
                scopeOffset += scope->Length;
            }

            Response->DrhdCount++;
        }

        remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
    }

    return STATUS_SUCCESS;
}

/**
 * Read VT-d MMIO registers
 */
NTSTATUS ReadVtdMmioRegisters(UINT64 RegBase, PVTD_FULL_SCAN_RESULT Result) {
    if (RegBase == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    PHYSICAL_ADDRESS physAddr;
    physAddr.QuadPart = RegBase;

    // Map VT-d registers (typically 4KB page)
    PVOID mappedAddr = MmMapIoSpace(physAddr, 0x1000, MmNonCached);
    if (mappedAddr == NULL) {
        DbgPrint("[VtdDetector] Failed to map VT-d registers at 0x%llX\n", RegBase);
        return STATUS_UNSUCCESSFUL;
    }

    __try {
        // Read Version Register (offset 0x000)
        Result->VtdVersion = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_VER);

        // Read Capability Register (offset 0x008)
        Result->VtdCapability = *(volatile UINT64*)((PUCHAR)mappedAddr + VTD_REG_CAP);

        // Read Extended Capability Register (offset 0x010)
        Result->VtdExtCapability = *(volatile UINT64*)((PUCHAR)mappedAddr + VTD_REG_ECAP);

        // Read Global Status Register (offset 0x01C)
        Result->VtdGlobalStatus = *(volatile UINT32*)((PUCHAR)mappedAddr + VTD_REG_GSTS);

        // Check if translation is enabled (bit 31 of GSTS)
        Result->TranslationEnabled = (Result->VtdGlobalStatus & (1 << 31)) ? TRUE : FALSE;

        DbgPrint("[VtdDetector] VT-d registers: VER=0x%X, CAP=0x%llX, ECAP=0x%llX, GSTS=0x%X\n",
                 Result->VtdVersion, Result->VtdCapability,
                 Result->VtdExtCapability, Result->VtdGlobalStatus);

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VtdDetector] Exception reading VT-d registers\n");
        MmUnmapIoSpace(mappedAddr, 0x1000);
        return STATUS_UNSUCCESSFUL;
    }

    MmUnmapIoSpace(mappedAddr, 0x1000);
    return STATUS_SUCCESS;
}

/**
 * Safely read MSR
 */
NTSTATUS ReadMsrSafe(UINT32 MsrIndex, PUINT64 Value) {
    __try {
        *Value = __readmsr(MsrIndex);
        return STATUS_SUCCESS;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VtdDetector] Exception reading MSR 0x%X\n", MsrIndex);
        *Value = 0;
        return STATUS_UNSUCCESSFUL;
    }
}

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
 * Read PCI configuration space using port I/O
 * Standard PCI config access mechanism via ports 0xCF8/0xCFC
 */
NTSTATUS ReadPciConfigSpace(UINT8 Bus, UINT8 Device, UINT8 Function, UINT8 Offset, PVOID Buffer, ULONG Size) {
    if (Buffer == NULL || Size == 0 || Size > 4) {
        return STATUS_INVALID_PARAMETER;
    }

    // PCI Configuration Address format:
    // Bit 31: Enable bit (must be 1)
    // Bits 23-16: Bus number
    // Bits 15-11: Device number
    // Bits 10-8: Function number
    // Bits 7-0: Register offset (must be DWORD aligned for port access)

    ULONG address = 0x80000000 |
                    ((ULONG)Bus << 16) |
                    ((ULONG)Device << 11) |
                    ((ULONG)Function << 8) |
                    (Offset & 0xFC);  // Align to DWORD

    __try {
        // Write address to CONFIG_ADDRESS port (0xCF8)
        __outdword(0xCF8, address);

        // Read from CONFIG_DATA port (0xCFC)
        ULONG data = __indword(0xCFC);

        // Extract the requested bytes based on offset alignment
        ULONG shift = (Offset & 0x03) * 8;
        data >>= shift;

        // Copy requested size
        RtlCopyMemory(Buffer, &data, Size);

        return STATUS_SUCCESS;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VtdDetector] Exception reading PCI config %02X:%02X.%X offset 0x%02X\n",
                 Bus, Device, Function, Offset);
        return STATUS_UNSUCCESSFUL;
    }
}

/**
 * Read PCI device identification info
 */
void ReadPciDeviceInfo(PDMA_DEVICE_ENTRY Entry) {
    if (Entry->ScopeType != DEVICE_SCOPE_PCI_ENDPOINT &&
        Entry->ScopeType != DEVICE_SCOPE_PCI_SUB_HIERARCHY) {
        // Not a PCI device
        return;
    }

    UINT16 vendorId = 0xFFFF;
    UINT16 deviceId = 0xFFFF;
    UINT8 classCode[4] = {0};  // ProgIf, SubClass, ClassCode, RevisionId

    // Read Vendor ID (offset 0x00)
    if (NT_SUCCESS(ReadPciConfigSpace(Entry->Bus, Entry->Device, Entry->Function, 0x00, &vendorId, 2))) {
        if (vendorId != 0xFFFF && vendorId != 0x0000) {
            Entry->VendorId = vendorId;

            // Read Device ID (offset 0x02)
            if (NT_SUCCESS(ReadPciConfigSpace(Entry->Bus, Entry->Device, Entry->Function, 0x02, &deviceId, 2))) {
                Entry->DeviceId = deviceId;
            }

            // Read Class Code (offset 0x09-0x0B: ProgIf, SubClass, ClassCode)
            if (NT_SUCCESS(ReadPciConfigSpace(Entry->Bus, Entry->Device, Entry->Function, 0x09, classCode, 3))) {
                Entry->ProgIf = classCode[0];
                Entry->SubClass = classCode[1];
                Entry->ClassCode = classCode[2];
            }

            Entry->PciInfoValid = TRUE;

            DbgPrint("[VtdDetector]       PCI Info: VID=%04X DID=%04X Class=%02X.%02X.%02X\n",
                     Entry->VendorId, Entry->DeviceId,
                     Entry->ClassCode, Entry->SubClass, Entry->ProgIf);
        }
    }
}

/**
 * Enumerate all DMA-capable devices from DMAR table
 * Parses DRHD device scopes and RMRR entries
 */
NTSTATUS EnumerateDmaDevices(PVOID DmarTable, ULONG TableLength, PDMA_DEVICE_LIST DeviceList) {
    if (DmarTable == NULL || TableLength < sizeof(DMAR_TABLE) || DeviceList == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    PDMAR_TABLE dmar = (PDMAR_TABLE)DmarTable;
    DeviceList->Status = VTD_SUCCESS;
    DeviceList->TotalDevices = 0;

    UINT8 drhdIndex = 0;

    DbgPrint("[VtdDetector] EnumerateDmaDevices: Parsing DMAR table, length=%lu\n", TableLength);

    // Iterate through all remapping structures
    PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);

    while (!DMAR_END_OF_TABLE(dmar, remapStruct)) {

        if (remapStruct->Type == DMAR_TYPE_DRHD) {
            // Parse DRHD (DMA Remapping Hardware Unit Definition)
            PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;

            DbgPrint("[VtdDetector]   DRHD[%u]: RegBase=0x%llX, Flags=0x%02X, Segment=%u\n",
                     drhdIndex, drhd->RegisterBaseAddress, drhd->Flags, drhd->SegmentNumber);

            // Check INCLUDE_PCI_ALL flag
            if (drhd->Flags & DRHD_FLAG_INCLUDE_PCI_ALL) {
                DeviceList->DrhdWithIncludeAll++;
                DbgPrint("[VtdDetector]     -> INCLUDE_PCI_ALL: This DRHD covers all remaining PCI devices\n");
            }

            // Parse device scope entries within this DRHD
            ULONG scopeOffset = sizeof(DMAR_DRHD);
            while (scopeOffset < remapStruct->Length && DeviceList->TotalDevices < MAX_DMA_DEVICES) {
                PDEVICE_SCOPE_ENTRY scope = (PDEVICE_SCOPE_ENTRY)((PUCHAR)drhd + scopeOffset);

                if (scope->Length < sizeof(DEVICE_SCOPE_ENTRY)) {
                    break;  // Invalid entry
                }

                PDMA_DEVICE_ENTRY entry = &DeviceList->Devices[DeviceList->TotalDevices];
                RtlZeroMemory(entry, sizeof(DMA_DEVICE_ENTRY));

                entry->Valid = TRUE;
                entry->ScopeType = scope->Type;
                entry->SourceDrhd = drhdIndex;
                entry->DrhdFlags = drhd->Flags;
                entry->Segment = drhd->SegmentNumber;
                entry->Bus = scope->StartBusNumber;
                entry->EnumerationId = scope->EnumerationId;

                // Parse PCI path entries
                ULONG pathOffset = sizeof(DEVICE_SCOPE_ENTRY);
                entry->PathDepth = 0;

                while (pathOffset + sizeof(PCI_PATH_ENTRY) <= scope->Length &&
                       entry->PathDepth < MAX_PATH_DEPTH) {
                    PPCI_PATH_ENTRY pathEntry = (PPCI_PATH_ENTRY)((PUCHAR)scope + pathOffset);

                    entry->Path[entry->PathDepth].Device = pathEntry->Device;
                    entry->Path[entry->PathDepth].Function = pathEntry->Function;

                    // The last path entry gives the final device location
                    entry->Device = pathEntry->Device;
                    entry->Function = pathEntry->Function;

                    entry->PathDepth++;
                    pathOffset += sizeof(PCI_PATH_ENTRY);
                }

                // Update counters based on scope type
                switch (scope->Type) {
                    case DEVICE_SCOPE_PCI_ENDPOINT:
                        DeviceList->PciEndpoints++;
                        DbgPrint("[VtdDetector]     -> PCI Endpoint: %04X:%02X:%02X.%X\n",
                                 entry->Segment, entry->Bus, entry->Device, entry->Function);
                        break;
                    case DEVICE_SCOPE_PCI_SUB_HIERARCHY:
                        DeviceList->PciSubHierarchies++;
                        DbgPrint("[VtdDetector]     -> PCI Sub-hierarchy: %04X:%02X:%02X.%X (and children)\n",
                                 entry->Segment, entry->Bus, entry->Device, entry->Function);
                        break;
                    case DEVICE_SCOPE_IOAPIC:
                        DeviceList->Ioapics++;
                        DbgPrint("[VtdDetector]     -> IOAPIC: ID=%u\n", scope->EnumerationId);
                        break;
                    case DEVICE_SCOPE_MSI_HPET:
                        DeviceList->Hpets++;
                        DbgPrint("[VtdDetector]     -> HPET: Number=%u\n", scope->EnumerationId);
                        break;
                    default:
                        DbgPrint("[VtdDetector]     -> Unknown type %u\n", scope->Type);
                        break;
                }

                // Read PCI device info (Vendor/Device ID, Class)
                ReadPciDeviceInfo(entry);

                DeviceList->TotalDevices++;
                scopeOffset += scope->Length;
            }

            drhdIndex++;

        } else if (remapStruct->Type == DMAR_TYPE_RMRR) {
            // Parse RMRR (Reserved Memory Region Reporting)
            PDMAR_RMRR rmrr = (PDMAR_RMRR)remapStruct;

            DbgPrint("[VtdDetector]   RMRR: Base=0x%llX, Limit=0x%llX, Segment=%u\n",
                     rmrr->BaseAddress, rmrr->LimitAddress, rmrr->SegmentNumber);

            // Parse device scope entries in RMRR to find which devices need this memory
            ULONG scopeOffset = sizeof(DMAR_RMRR);
            while (scopeOffset < remapStruct->Length && DeviceList->TotalDevices < MAX_DMA_DEVICES) {
                PDEVICE_SCOPE_ENTRY scope = (PDEVICE_SCOPE_ENTRY)((PUCHAR)rmrr + scopeOffset);

                if (scope->Length < sizeof(DEVICE_SCOPE_ENTRY)) {
                    break;
                }

                // Check if this device already exists, or add new entry
                PDMA_DEVICE_ENTRY entry = &DeviceList->Devices[DeviceList->TotalDevices];
                RtlZeroMemory(entry, sizeof(DMA_DEVICE_ENTRY));

                entry->Valid = TRUE;
                entry->ScopeType = scope->Type;
                entry->Segment = rmrr->SegmentNumber;
                entry->Bus = scope->StartBusNumber;
                entry->EnumerationId = scope->EnumerationId;
                entry->HasRmrr = TRUE;
                entry->RmrrBase = rmrr->BaseAddress;
                entry->RmrrLimit = rmrr->LimitAddress;

                // Parse PCI path
                ULONG pathOffset = sizeof(DEVICE_SCOPE_ENTRY);
                entry->PathDepth = 0;

                while (pathOffset + sizeof(PCI_PATH_ENTRY) <= scope->Length &&
                       entry->PathDepth < MAX_PATH_DEPTH) {
                    PPCI_PATH_ENTRY pathEntry = (PPCI_PATH_ENTRY)((PUCHAR)scope + pathOffset);

                    entry->Path[entry->PathDepth].Device = pathEntry->Device;
                    entry->Path[entry->PathDepth].Function = pathEntry->Function;
                    entry->Device = pathEntry->Device;
                    entry->Function = pathEntry->Function;

                    entry->PathDepth++;
                    pathOffset += sizeof(PCI_PATH_ENTRY);
                }

                DeviceList->RmrrDevices++;

                DbgPrint("[VtdDetector]     -> RMRR Device: %04X:%02X:%02X.%X needs [0x%llX - 0x%llX]\n",
                         entry->Segment, entry->Bus, entry->Device, entry->Function,
                         rmrr->BaseAddress, rmrr->LimitAddress);

                // Read PCI device info for RMRR devices too
                ReadPciDeviceInfo(entry);

                DeviceList->TotalDevices++;
                scopeOffset += scope->Length;
            }
        }

        remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
    }

    DbgPrint("[VtdDetector] EnumerateDmaDevices: Found %u devices total\n", DeviceList->TotalDevices);
    DbgPrint("[VtdDetector]   PCI Endpoints: %u, Sub-hierarchies: %u\n",
             DeviceList->PciEndpoints, DeviceList->PciSubHierarchies);
    DbgPrint("[VtdDetector]   IOAPICs: %u, HPETs: %u, RMRR devices: %u\n",
             DeviceList->Ioapics, DeviceList->Hpets, DeviceList->RmrrDevices);
    DbgPrint("[VtdDetector]   DRHDs with INCLUDE_PCI_ALL: %u\n", DeviceList->DrhdWithIncludeAll);

    return STATUS_SUCCESS;
}

/**
 * Helper structure to track DMAR device scope entries
 */
typedef struct _DMAR_DEVICE_INFO {
    UINT8   Bus;
    UINT8   Device;
    UINT8   Function;
    UINT8   DrhdIndex;
    UINT8   ScopeType;
    UINT8   HasRmrr;
} DMAR_DEVICE_INFO;

#define MAX_DMAR_DEVICES 64

/**
 * Enumerate all PCI devices on the system bus and check DMAR coverage
 * This scans bus 0-255, device 0-31, function 0-7
 */
NTSTATUS EnumerateAllPciDevices(PVOID DmarTable, ULONG TableLength, PPCI_DEVICE_LIST DeviceList) {
    if (DeviceList == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    DeviceList->Status = VTD_SUCCESS;
    DeviceList->TotalDevices = 0;

    // First, collect all explicitly listed devices from DMAR table
    DMAR_DEVICE_INFO dmarDevices[MAX_DMAR_DEVICES];
    UINT32 dmarDeviceCount = 0;
    UINT8 catchAllDrhdIndex = 0xFF;

    if (DmarTable != NULL && TableLength >= sizeof(DMAR_TABLE)) {
        PDMAR_TABLE dmar = (PDMAR_TABLE)DmarTable;
        UINT8 drhdIndex = 0;

        // Iterate through DMAR structures to collect device info
        PDMAR_REMAP_HEADER remapStruct = DMAR_FIRST_REMAP_STRUCT(dmar);

        while (!DMAR_END_OF_TABLE(dmar, remapStruct)) {
            if (remapStruct->Type == DMAR_TYPE_DRHD) {
                PDMAR_DRHD drhd = (PDMAR_DRHD)remapStruct;

                DeviceList->DrhdCount++;

                // Check for catch-all DRHD
                if (drhd->Flags & DRHD_FLAG_INCLUDE_PCI_ALL) {
                    DeviceList->HasCatchAllDrhd = TRUE;
                    catchAllDrhdIndex = drhdIndex;
                }

                // Parse device scope entries
                ULONG scopeOffset = sizeof(DMAR_DRHD);
                while (scopeOffset < remapStruct->Length && dmarDeviceCount < MAX_DMAR_DEVICES) {
                    PDEVICE_SCOPE_ENTRY scope = (PDEVICE_SCOPE_ENTRY)((PUCHAR)drhd + scopeOffset);

                    if (scope->Length < sizeof(DEVICE_SCOPE_ENTRY)) {
                        break;
                    }

                    // Only track PCI devices (endpoints and sub-hierarchies)
                    if (scope->Type == DEVICE_SCOPE_PCI_ENDPOINT ||
                        scope->Type == DEVICE_SCOPE_PCI_SUB_HIERARCHY) {

                        UINT8 bus = scope->StartBusNumber;
                        UINT8 dev = 0;
                        UINT8 func = 0;

                        // Parse PCI path to get final device location
                        ULONG pathOffset = sizeof(DEVICE_SCOPE_ENTRY);
                        while (pathOffset + sizeof(PCI_PATH_ENTRY) <= scope->Length) {
                            PPCI_PATH_ENTRY pathEntry = (PPCI_PATH_ENTRY)((PUCHAR)scope + pathOffset);
                            dev = pathEntry->Device;
                            func = pathEntry->Function;
                            pathOffset += sizeof(PCI_PATH_ENTRY);
                        }

                        dmarDevices[dmarDeviceCount].Bus = bus;
                        dmarDevices[dmarDeviceCount].Device = dev;
                        dmarDevices[dmarDeviceCount].Function = func;
                        dmarDevices[dmarDeviceCount].DrhdIndex = drhdIndex;
                        dmarDevices[dmarDeviceCount].ScopeType = scope->Type;
                        dmarDevices[dmarDeviceCount].HasRmrr = FALSE;
                        dmarDeviceCount++;
                    }

                    scopeOffset += scope->Length;
                }

                drhdIndex++;

            } else if (remapStruct->Type == DMAR_TYPE_RMRR) {
                // Mark devices in RMRR as having reserved memory
                PDMAR_RMRR rmrr = (PDMAR_RMRR)remapStruct;

                ULONG scopeOffset = sizeof(DMAR_RMRR);
                while (scopeOffset < remapStruct->Length) {
                    PDEVICE_SCOPE_ENTRY scope = (PDEVICE_SCOPE_ENTRY)((PUCHAR)rmrr + scopeOffset);

                    if (scope->Length < sizeof(DEVICE_SCOPE_ENTRY)) {
                        break;
                    }

                    if (scope->Type == DEVICE_SCOPE_PCI_ENDPOINT ||
                        scope->Type == DEVICE_SCOPE_PCI_SUB_HIERARCHY) {

                        UINT8 bus = scope->StartBusNumber;
                        UINT8 dev = 0;
                        UINT8 func = 0;

                        ULONG pathOffset = sizeof(DEVICE_SCOPE_ENTRY);
                        while (pathOffset + sizeof(PCI_PATH_ENTRY) <= scope->Length) {
                            PPCI_PATH_ENTRY pathEntry = (PPCI_PATH_ENTRY)((PUCHAR)scope + pathOffset);
                            dev = pathEntry->Device;
                            func = pathEntry->Function;
                            pathOffset += sizeof(PCI_PATH_ENTRY);
                        }

                        // Find this device in our list and mark it as having RMRR
                        for (UINT32 i = 0; i < dmarDeviceCount; i++) {
                            if (dmarDevices[i].Bus == bus &&
                                dmarDevices[i].Device == dev &&
                                dmarDevices[i].Function == func) {
                                dmarDevices[i].HasRmrr = TRUE;
                                break;
                            }
                        }
                    }

                    scopeOffset += scope->Length;
                }
            }

            remapStruct = DMAR_NEXT_REMAP_STRUCT(remapStruct);
        }
    }

    DbgPrint("[VtdDetector] EnumerateAllPci: Found %u explicitly listed DMAR devices\n", dmarDeviceCount);
    DbgPrint("[VtdDetector] EnumerateAllPci: Catch-all DRHD: %s (index=%u)\n",
             DeviceList->HasCatchAllDrhd ? "Yes" : "No", catchAllDrhdIndex);

    // Now scan all PCI buses to find all devices
    // We'll scan bus 0-15 for efficiency (most systems don't have devices beyond bus 0-2)
    // To scan all buses (0-255) would take too long
    for (UINT16 bus = 0; bus < 16 && DeviceList->TotalDevices < MAX_PCI_DEVICES; bus++) {
        for (UINT8 dev = 0; dev < 32 && DeviceList->TotalDevices < MAX_PCI_DEVICES; dev++) {
            for (UINT8 func = 0; func < 8 && DeviceList->TotalDevices < MAX_PCI_DEVICES; func++) {

                // Read Vendor ID to check if device exists
                UINT16 vendorId = 0xFFFF;
                if (!NT_SUCCESS(ReadPciConfigSpace((UINT8)bus, dev, func, 0x00, &vendorId, 2))) {
                    if (func == 0) break;  // No device at this slot
                    continue;
                }

                if (vendorId == 0xFFFF || vendorId == 0x0000) {
                    if (func == 0) break;  // No device at this slot
                    continue;
                }

                // Device found - populate entry
                PPCI_DEVICE_ENTRY entry = &DeviceList->Devices[DeviceList->TotalDevices];
                RtlZeroMemory(entry, sizeof(PCI_DEVICE_ENTRY));

                entry->Valid = TRUE;
                entry->Bus = (UINT8)bus;
                entry->Device = dev;
                entry->Function = func;
                entry->VendorId = vendorId;

                // Read Device ID
                UINT16 deviceId = 0;
                ReadPciConfigSpace((UINT8)bus, dev, func, 0x02, &deviceId, 2);
                entry->DeviceId = deviceId;

                // Read Class Code (offset 0x09-0x0B)
                UINT8 classData[3] = {0};
                ReadPciConfigSpace((UINT8)bus, dev, func, 0x09, classData, 3);
                entry->ProgIf = classData[0];
                entry->SubClass = classData[1];
                entry->ClassCode = classData[2];

                // Read Header Type (offset 0x0E)
                UINT8 headerType = 0;
                ReadPciConfigSpace((UINT8)bus, dev, func, 0x0E, &headerType, 1);
                entry->HeaderType = headerType & 0x7F;
                entry->IsMultiFunction = (headerType & 0x80) ? TRUE : FALSE;

                // Check if this device is explicitly listed in DMAR
                entry->IsExplicitlyListed = FALSE;
                entry->DrhdIndex = 0xFF;

                for (UINT32 i = 0; i < dmarDeviceCount; i++) {
                    if (dmarDevices[i].Bus == (UINT8)bus &&
                        dmarDevices[i].Device == dev &&
                        dmarDevices[i].Function == func) {

                        entry->IsExplicitlyListed = TRUE;
                        entry->DrhdIndex = dmarDevices[i].DrhdIndex;
                        entry->HasRmrr = dmarDevices[i].HasRmrr;
                        entry->IsCoveredByDrhd = TRUE;

                        DeviceList->ExplicitlyListedDevices++;
                        if (entry->HasRmrr) {
                            DeviceList->RmrrDevices++;
                        }
                        break;
                    }
                }

                // If not explicitly listed, check if covered by catch-all DRHD
                if (!entry->IsExplicitlyListed && DeviceList->HasCatchAllDrhd) {
                    entry->IsCoveredByDrhd = TRUE;
                    entry->DrhdIndex = catchAllDrhdIndex;
                    DeviceList->CatchAllDevices++;
                }

                DeviceList->TotalDevices++;

                // For function 0, check if multi-function before scanning other functions
                if (func == 0 && !entry->IsMultiFunction) {
                    break;  // Single function device, skip functions 1-7
                }
            }
        }
    }

    DbgPrint("[VtdDetector] EnumerateAllPci: Total PCI devices found: %u\n", DeviceList->TotalDevices);
    DbgPrint("[VtdDetector]   Explicitly listed: %u, Catch-all: %u, RMRR: %u\n",
             DeviceList->ExplicitlyListedDevices,
             DeviceList->CatchAllDevices,
             DeviceList->RmrrDevices);

    return STATUS_SUCCESS;
}
