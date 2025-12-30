/*
 * Minimal FTD3XX header for USB Replay Tool
 * Based on FTDI D3XX library function signatures
 */
#ifndef FTD3XX_H
#define FTD3XX_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

// FT_STATUS return codes
typedef ULONG FT_STATUS;
#define FT_OK                          0
#define FT_INVALID_HANDLE              1
#define FT_DEVICE_NOT_FOUND            2
#define FT_DEVICE_NOT_OPENED           3
#define FT_IO_ERROR                    4
#define FT_INSUFFICIENT_RESOURCES      5
#define FT_INVALID_PARAMETER           6
#define FT_INVALID_BAUD_RATE           7
#define FT_DEVICE_NOT_OPENED_FOR_ERASE 8
#define FT_DEVICE_NOT_OPENED_FOR_WRITE 9
#define FT_FAILED_TO_WRITE_DEVICE      10
#define FT_EEPROM_READ_FAILED          11
#define FT_EEPROM_WRITE_FAILED         12
#define FT_EEPROM_ERASE_FAILED         13
#define FT_EEPROM_NOT_PRESENT          14
#define FT_EEPROM_NOT_PROGRAMMED       15
#define FT_INVALID_ARGS                16
#define FT_NOT_SUPPORTED               17
#define FT_NO_MORE_ITEMS               18
#define FT_TIMEOUT                     19
#define FT_OPERATION_ABORTED           20
#define FT_RESERVED_PIPE               21
#define FT_INVALID_CONTROL_REQUEST_DIRECTION 22
#define FT_INVALID_CONTROL_REQUEST_TYPE 23
#define FT_IO_PENDING                  24
#define FT_IO_INCOMPLETE               25
#define FT_HANDLE_EOF                  26
#define FT_BUSY                        27
#define FT_NO_SYSTEM_RESOURCES         28
#define FT_DEVICE_LIST_NOT_READY       29
#define FT_DEVICE_NOT_CONNECTED        30
#define FT_INCORRECT_DEVICE_PATH       31
#define FT_OTHER_ERROR                 1000

// FT_OPEN flags (FTD3XX values - different from D2XX!)
#define FT_OPEN_BY_SERIAL_NUMBER       0x01
#define FT_OPEN_BY_DESCRIPTION         0x02
#define FT_OPEN_BY_INDEX               0x10    // Note: 0x10 for FTD3XX, not 0x04
#define FT_OPEN_BY_GUID                0x08

// Handle type
typedef PVOID FT_HANDLE;

// Pipe IDs for FT601 (match USB endpoint addresses)
#define FT601_PIPE_OUT_1    0x01    // Endpoint 1 OUT
#define FT601_PIPE_OUT_2    0x02    // Endpoint 2 OUT
#define FT601_PIPE_IN_1     0x81    // Endpoint 1 IN
#define FT601_PIPE_IN_2     0x82    // Endpoint 2 IN

// Channel configuration options
typedef enum {
    CONFIGURATION_CHANNEL_CONFIG_4 = 0,       // 4 channels (EP1-4)
    CONFIGURATION_CHANNEL_CONFIG_2 = 1,       // 2 channels (EP1, EP2)
    CONFIGURATION_CHANNEL_CONFIG_1 = 2,       // 1 channel (EP2 only)
    CONFIGURATION_CHANNEL_CONFIG_1_OUTPIPE = 3,
    CONFIGURATION_CHANNEL_CONFIG_1_INPIPE = 4,
} CONFIGURATION_CHANNEL_CONFIG;

// FIFO mode
typedef enum {
    CONFIGURATION_FIFO_MODE_245 = 0,
    CONFIGURATION_FIFO_MODE_600 = 1,
} CONFIGURATION_FIFO_MODE;

// FT_60XCONFIGURATION structure (simplified)
#pragma pack(push, 1)
typedef struct {
    USHORT VendorID;
    USHORT ProductID;
    UCHAR StringDescriptors[128];
    UCHAR Reserved1;
    UCHAR PowerAttributes;
    USHORT PowerConsumption;
    UCHAR Reserved2;
    UCHAR FIFOClock;
    UCHAR FIFOMode;
    UCHAR ChannelConfig;
    USHORT OptionalFeatureSupport;
    UCHAR BatteryChargingGPIOConfig;
    UCHAR FlashEEPROMDetection;
    ULONG MSIO_Control;
    ULONG GPIO_Control;
} FT_60XCONFIGURATION, *PFT_60XCONFIGURATION;
#pragma pack(pop)

// Function pointer types
typedef FT_STATUS (WINAPI *PFN_FT_Create)(PVOID pvArg, DWORD dwFlags, FT_HANDLE *pftHandle);
typedef FT_STATUS (WINAPI *PFN_FT_Close)(FT_HANDLE ftHandle);
typedef FT_STATUS (WINAPI *PFN_FT_WritePipe)(FT_HANDLE ftHandle, UCHAR ucPipeID, PUCHAR pucBuffer, ULONG ulBufferLength, PULONG pulBytesTransferred, LPOVERLAPPED pOverlapped);
typedef FT_STATUS (WINAPI *PFN_FT_ReadPipe)(FT_HANDLE ftHandle, UCHAR ucPipeID, PUCHAR pucBuffer, ULONG ulBufferLength, PULONG pulBytesTransferred, LPOVERLAPPED pOverlapped);
typedef FT_STATUS (WINAPI *PFN_FT_AbortPipe)(FT_HANDLE ftHandle, UCHAR ucPipeID);
typedef FT_STATUS (WINAPI *PFN_FT_GetOverlappedResult)(FT_HANDLE ftHandle, LPOVERLAPPED pOverlapped, PULONG pulLengthTransferred, BOOL bWait);
typedef FT_STATUS (WINAPI *PFN_FT_InitializeOverlapped)(FT_HANDLE ftHandle, LPOVERLAPPED pOverlapped);
typedef FT_STATUS (WINAPI *PFN_FT_ReleaseOverlapped)(FT_HANDLE ftHandle, LPOVERLAPPED pOverlapped);
typedef FT_STATUS (WINAPI *PFN_FT_SetPipeTimeout)(FT_HANDLE ftHandle, UCHAR ucPipeID, DWORD dwTimeoutInMs);
typedef FT_STATUS (WINAPI *PFN_FT_GetDeviceInfo)(FT_HANDLE ftHandle, PVOID pDeviceInfo);
typedef FT_STATUS (WINAPI *PFN_FT_CreateDeviceInfoList)(LPDWORD lpdwNumDevs);
typedef FT_STATUS (WINAPI *PFN_FT_GetDeviceInfoList)(PVOID pDest, LPDWORD lpdwNumDevs);
typedef FT_STATUS (WINAPI *PFN_FT_GetChipConfiguration)(FT_HANDLE ftHandle, PFT_60XCONFIGURATION pConfig);
typedef FT_STATUS (WINAPI *PFN_FT_SetChipConfiguration)(FT_HANDLE ftHandle, PFT_60XCONFIGURATION pConfig);
typedef FT_STATUS (WINAPI *PFN_FT_GetDriverVersion)(FT_HANDLE ftHandle, LPDWORD lpdwVersion);
typedef FT_STATUS (WINAPI *PFN_FT_GetFirmwareVersion)(FT_HANDLE ftHandle, LPDWORD lpdwVersion);
typedef FT_STATUS (WINAPI *PFN_FT_GetLibraryVersion)(LPDWORD lpdwVersion);
typedef FT_STATUS (WINAPI *PFN_FT_ResetDevicePort)(FT_HANDLE ftHandle);
typedef FT_STATUS (WINAPI *PFN_FT_CycleDevicePort)(FT_HANDLE ftHandle);

#ifdef __cplusplus
}
#endif

#endif // FTD3XX_H
