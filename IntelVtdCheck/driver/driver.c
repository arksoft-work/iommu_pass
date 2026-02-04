/**
 * @file driver.c
 * @brief Intel VT-d Check - Kernel Mode Driver
 *
 * This driver:
 * 1. Receives RegisterBase from user-mode via IOCTL
 * 2. Maps physical address using MmMapIoSpaceEx
 * 3. Reads VT-d MMIO registers
 * 4. Returns register snapshot to user-mode
 * 5. Unmaps immediately after reading
 *
 * For authorized security research only.
 */

#include <ntddk.h>
#include <wdm.h>

#define _KERNEL_MODE
#include "..\common\VtdCommon.h"

//=============================================================================
// Driver Globals
//=============================================================================

PDEVICE_OBJECT g_DeviceObject = NULL;
UNICODE_STRING g_DeviceName;
UNICODE_STRING g_SymLinkName;

//=============================================================================
// Forward Declarations
//=============================================================================

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DriverUnload;

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH DispatchCreateClose;

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH DispatchDeviceControl;

//=============================================================================
// VT-d Register Reading
//=============================================================================

/**
 * @brief Read VT-d registers from MMIO space
 * @param RegisterBase Physical address of VT-d MMIO registers
 * @param pSnapshot Output register snapshot
 * @return STATUS_SUCCESS on success, error code on failure
 */
NTSTATUS ReadVtdRegisterSnapshot(
    _In_ UINT64 RegisterBase,
    _Out_ PVTD_REGISTER_SNAPSHOT pSnapshot
)
{
    NTSTATUS status = STATUS_SUCCESS;
    PVOID mappedAddress = NULL;
    PHYSICAL_ADDRESS physAddr;

    // Initialize output
    RtlZeroMemory(pSnapshot, sizeof(VTD_REGISTER_SNAPSHOT));

    // Validate RegisterBase
    // VT-d MMIO base should be:
    // - Non-zero
    // - Page-aligned (4KB)
    // - Within reasonable physical address range
    if (RegisterBase == 0) {
        DbgPrint("[VtdCheck] ERROR: RegisterBase is zero\n");
        pSnapshot->Status = (UINT32)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    if ((RegisterBase & 0xFFF) != 0) {
        DbgPrint("[VtdCheck] ERROR: RegisterBase not page-aligned: 0x%llX\n", RegisterBase);
        pSnapshot->Status = (UINT32)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    // Basic sanity check - VT-d MMIO is typically in high memory
    // (e.g., 0xFED00000 range for Intel platforms)
    if (RegisterBase < 0x10000000 || RegisterBase > 0xFFFFFFFFFFFFULL) {
        DbgPrint("[VtdCheck] WARNING: RegisterBase 0x%llX looks unusual\n", RegisterBase);
        // Continue anyway - let MmMapIoSpaceEx validate
    }

    DbgPrint("[VtdCheck] Mapping RegisterBase: 0x%llX, Size: 0x%X\n",
             RegisterBase, VTD_MMIO_MAP_SIZE);

    // Map physical address to virtual address
    physAddr.QuadPart = RegisterBase;

    // MmMapIoSpaceEx with cache-disabled, non-executable
    // PAGE_READWRITE for MMIO (we only read, but some platforms need RW access)
    mappedAddress = MmMapIoSpaceEx(
        physAddr,
        VTD_MMIO_MAP_SIZE,
        PAGE_READWRITE | PAGE_NOCACHE
    );

    if (mappedAddress == NULL) {
        DbgPrint("[VtdCheck] ERROR: MmMapIoSpaceEx failed for 0x%llX\n", RegisterBase);
        pSnapshot->Status = (UINT32)STATUS_INSUFFICIENT_RESOURCES;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    DbgPrint("[VtdCheck] Mapped to virtual address: %p\n", mappedAddress);

    __try {
        // Read all registers using volatile reads
        volatile PUCHAR base = (volatile PUCHAR)mappedAddress;

        // VER_REG (offset 0x00, 32-bit)
        pSnapshot->Version = READ_REGISTER_ULONG((PULONG)(base + VTD_VER_REG));

        // Use READ_REGISTER_ULONG64 for atomic 64-bit reads (available on x64)
        // This prevents "torn reads" on registers that may change (IQH/IQT)

        // CAP_REG (offset 0x08, 64-bit) - static, but use atomic read for consistency
        pSnapshot->Capability = READ_REGISTER_ULONG64((PULONG64)(base + VTD_CAP_REG));

        // ECAP_REG (offset 0x10, 64-bit)
        pSnapshot->ExtCapability = READ_REGISTER_ULONG64((PULONG64)(base + VTD_ECAP_REG));

        // GSTS_REG (offset 0x1C, 32-bit)
        pSnapshot->GlobalStatus = READ_REGISTER_ULONG((PULONG)(base + VTD_GSTS_REG));

        // RTADDR_REG (offset 0x20, 64-bit)
        pSnapshot->RootTableAddr = READ_REGISTER_ULONG64((PULONG64)(base + VTD_RTADDR_REG));

        // CCMD_REG (offset 0x28, 64-bit)
        pSnapshot->ContextCmd = READ_REGISTER_ULONG64((PULONG64)(base + VTD_CCMD_REG));

        // FSTS_REG (offset 0x34, 32-bit)
        pSnapshot->FaultStatus = READ_REGISTER_ULONG((PULONG)(base + VTD_FSTS_REG));

        // FECTL_REG (offset 0x38, 32-bit)
        pSnapshot->FaultEventCtrl = READ_REGISTER_ULONG((PULONG)(base + VTD_FECTL_REG));

        // FEDATA_REG (offset 0x3C, 32-bit)
        pSnapshot->FaultEventData = READ_REGISTER_ULONG((PULONG)(base + VTD_FEDATA_REG));

        // FEADDR_REG (offset 0x40, 32-bit)
        pSnapshot->FaultEventAddr = READ_REGISTER_ULONG((PULONG)(base + VTD_FEADDR_REG));

        // FEUADDR_REG (offset 0x44, 32-bit)
        pSnapshot->FaultEventUpperAddr = READ_REGISTER_ULONG((PULONG)(base + VTD_FEUADDR_REG));

        // AFLOG_REG (offset 0x58, 64-bit)
        pSnapshot->AdvFaultLog = READ_REGISTER_ULONG64((PULONG64)(base + VTD_AFLOG_REG));

        // IQH_REG (offset 0x80, 64-bit) - can change, atomic read important
        pSnapshot->InvalidationQueueHead = READ_REGISTER_ULONG64((PULONG64)(base + VTD_IQH_REG));

        // IQT_REG (offset 0x88, 64-bit) - can change, atomic read important
        pSnapshot->InvalidationQueueTail = READ_REGISTER_ULONG64((PULONG64)(base + VTD_IQT_REG));

        // IQA_REG (offset 0x90, 64-bit)
        pSnapshot->InvalidationQueueAddr = READ_REGISTER_ULONG64((PULONG64)(base + VTD_IQA_REG));

        // ICS_REG (offset 0x9C, 32-bit)
        pSnapshot->InvalidationCompStatus = READ_REGISTER_ULONG((PULONG)(base + VTD_ICS_REG));

        pSnapshot->Status = 0;  // Success

        DbgPrint("[VtdCheck] Successfully read registers:\n");
        DbgPrint("  VER:  0x%08X\n", pSnapshot->Version);
        DbgPrint("  CAP:  0x%016llX\n", pSnapshot->Capability);
        DbgPrint("  ECAP: 0x%016llX\n", pSnapshot->ExtCapability);
        DbgPrint("  GSTS: 0x%08X\n", pSnapshot->GlobalStatus);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[VtdCheck] EXCEPTION while reading registers: 0x%08X\n",
                 GetExceptionCode());
        pSnapshot->Status = (UINT32)STATUS_ACCESS_VIOLATION;
        status = STATUS_ACCESS_VIOLATION;
    }

    // Unmap immediately after reading
    MmUnmapIoSpace(mappedAddress, VTD_MMIO_MAP_SIZE);
    DbgPrint("[VtdCheck] Unmapped MMIO region\n");

    return status;
}

//=============================================================================
// IRP Handlers
//=============================================================================

/**
 * @brief Handle IRP_MJ_CREATE and IRP_MJ_CLOSE
 */
NTSTATUS DispatchCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;
}

/**
 * @brief Handle IRP_MJ_DEVICE_CONTROL (IOCTL)
 */
NTSTATUS DispatchDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    NTSTATUS status = STATUS_SUCCESS;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioControlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG_PTR information = 0;

    DbgPrint("[VtdCheck] IOCTL received: 0x%08X\n", ioControlCode);

    switch (ioControlCode) {
    case IOCTL_VTD_READ_SNAPSHOT:
        {
            // Validate buffer sizes
            if (inputLength < sizeof(VTD_READ_REQUEST)) {
                DbgPrint("[VtdCheck] ERROR: Input buffer too small: %u < %u\n",
                         inputLength, (ULONG)sizeof(VTD_READ_REQUEST));
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            if (outputLength < sizeof(VTD_REGISTER_SNAPSHOT)) {
                DbgPrint("[VtdCheck] ERROR: Output buffer too small: %u < %u\n",
                         outputLength, (ULONG)sizeof(VTD_REGISTER_SNAPSHOT));
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            // Get request
            PVTD_READ_REQUEST pRequest = (PVTD_READ_REQUEST)buffer;
            DbgPrint("[VtdCheck] Request: RegisterBase=0x%llX\n", pRequest->RegisterBase);

            // Prepare output (reuse buffer for METHOD_BUFFERED)
            PVTD_REGISTER_SNAPSHOT pSnapshot = (PVTD_REGISTER_SNAPSHOT)buffer;

            // Read registers
            status = ReadVtdRegisterSnapshot(pRequest->RegisterBase, pSnapshot);

            // Always return the snapshot (it contains error status if failed)
            information = sizeof(VTD_REGISTER_SNAPSHOT);

            // Override NTSTATUS to success so user-mode gets the buffer
            // (actual error is in pSnapshot->Status)
            if (!NT_SUCCESS(status)) {
                DbgPrint("[VtdCheck] ReadVtdRegisterSnapshot returned 0x%08X\n", status);
            }
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_VTD_READ_PHYSICAL:
        {
            // Validate buffer sizes
            if (inputLength < sizeof(VTD_READ_PHYS_REQUEST)) {
                DbgPrint("[VtdCheck] ERROR: Phys read input buffer too small\n");
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            if (outputLength < sizeof(VTD_READ_PHYS_RESPONSE)) {
                DbgPrint("[VtdCheck] ERROR: Phys read output buffer too small\n");
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            // Get request parameters
            PVTD_READ_PHYS_REQUEST pPhysRequest = (PVTD_READ_PHYS_REQUEST)buffer;
            UINT64 physAddr = pPhysRequest->PhysicalAddress;
            UINT32 readSize = pPhysRequest->Size;

            // Validate read size
            if (readSize == 0 || readSize > VTD_MAX_PHYS_READ) {
                DbgPrint("[VtdCheck] ERROR: Invalid read size: %u\n", readSize);
                status = STATUS_INVALID_PARAMETER;
                break;
            }

            // Validate alignment (must be 8-byte aligned for safety)
            if ((physAddr & 0x7) != 0) {
                DbgPrint("[VtdCheck] WARNING: PhysAddr not 8-byte aligned: 0x%llX\n", physAddr);
            }

            DbgPrint("[VtdCheck] ReadPhysical: addr=0x%llX, size=%u\n", physAddr, readSize);

            // Prepare output
            PVTD_READ_PHYS_RESPONSE pPhysResponse = (PVTD_READ_PHYS_RESPONSE)buffer;
            RtlZeroMemory(pPhysResponse, sizeof(VTD_READ_PHYS_RESPONSE));

            // Map physical memory
            PHYSICAL_ADDRESS pa;
            pa.QuadPart = physAddr;

            PVOID mappedAddr = MmMapIoSpace(pa, readSize, MmNonCached);
            if (mappedAddr == NULL) {
                DbgPrint("[VtdCheck] ERROR: MmMapIoSpace failed for 0x%llX\n", physAddr);
                pPhysResponse->Status = (UINT32)STATUS_INSUFFICIENT_RESOURCES;
                pPhysResponse->BytesRead = 0;
                information = sizeof(VTD_READ_PHYS_RESPONSE);
                status = STATUS_SUCCESS;
                break;
            }

            __try {
                // Copy data
                RtlCopyMemory(pPhysResponse->Data, mappedAddr, readSize);
                pPhysResponse->Status = 0;
                pPhysResponse->BytesRead = readSize;
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                DbgPrint("[VtdCheck] EXCEPTION reading physical memory\n");
                pPhysResponse->Status = (UINT32)STATUS_ACCESS_VIOLATION;
                pPhysResponse->BytesRead = 0;
            }

            MmUnmapIoSpace(mappedAddr, readSize);

            information = sizeof(VTD_READ_PHYS_RESPONSE);
            status = STATUS_SUCCESS;
        }
        break;

    default:
        DbgPrint("[VtdCheck] Unknown IOCTL: 0x%08X\n", ioControlCode);
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return status;
}

//=============================================================================
// Driver Entry / Unload
//=============================================================================

/**
 * @brief Driver unload routine
 */
VOID DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);

    DbgPrint("[VtdCheck] Driver unloading...\n");

    // Delete symbolic link
    IoDeleteSymbolicLink(&g_SymLinkName);

    // Delete device
    if (g_DeviceObject != NULL) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }

    DbgPrint("[VtdCheck] Driver unloaded\n");
}

/**
 * @brief Driver entry point
 */
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;

    DbgPrint("[VtdCheck] Driver loading...\n");
    DbgPrint("[VtdCheck] Intel VT-d Register Snapshot Driver\n");

    // Initialize strings
    RtlInitUnicodeString(&g_DeviceName, VTD_DEVICE_NAME);
    RtlInitUnicodeString(&g_SymLinkName, VTD_SYMLINK_NAME);

    // Create device object
    status = IoCreateDevice(
        DriverObject,
        0,
        &g_DeviceName,
        FILE_DEVICE_VTD_CHECK,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_DeviceObject
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdCheck] ERROR: IoCreateDevice failed: 0x%08X\n", status);
        return status;
    }

    // Create symbolic link
    status = IoCreateSymbolicLink(&g_SymLinkName, &g_DeviceName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[VtdCheck] ERROR: IoCreateSymbolicLink failed: 0x%08X\n", status);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    // Set up dispatch routines
    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;

    // Use buffered I/O
    g_DeviceObject->Flags |= DO_BUFFERED_IO;
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrint("[VtdCheck] Driver loaded successfully\n");
    DbgPrint("[VtdCheck] Device: %wZ\n", &g_DeviceName);
    DbgPrint("[VtdCheck] SymLink: %wZ\n", &g_SymLinkName);

    return STATUS_SUCCESS;
}
