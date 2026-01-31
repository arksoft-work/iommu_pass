# MainPC Software Analysis Document

**Version:** 1.1.0
**Analysis Date:** 2026-01-31
**File:** `main_pc/main.cpp`

---

## 1. Executive Summary

MainPC is a Windows desktop application designed to collect hardware system information and communicate with a secondary PC (AMD) for license validation. The software implements network-based license enforcement with automatic installation, scheduled execution, and forced shutdown mechanisms when the license expires.

### Key Characteristics
- **Language:** C++ (Win32 API)
- **UI Framework:** Native Win32 Controls
- **Target Platform:** Windows x64
- **Primary Function:** System information collection and license enforcement

---

## 2. Architecture Overview

### 2.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        MainPC Application                        │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │  UI Layer    │  │ System Info  │  │  Network Layer       │  │
│  │  (Win32)     │  │  Collector   │  │  (Winsock TCP)       │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Encryption   │  │  Registry    │  │  License Enforcement │  │
│  │ (AES-GCM)    │  │  Storage     │  │  (Forced Shutdown)   │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼ TCP Port 23762
┌─────────────────────────────────────────────────────────────────┐
│                     AMD (Secondary PC)                           │
│              License Validation via SProtect SDK                 │
└─────────────────────────────────────────────────────────────────┘
```

### 2.2 File Structure

| File | Purpose |
|------|---------|
| `main.cpp` | Main application logic (~1670 lines) |
| `FileEncryption.h/cpp` | AES-256-GCM encryption implementation |
| `resource.h` | Resource definitions |
| `MainPC.vcxproj` | Visual Studio project file |

---

## 3. Detailed Component Analysis

### 3.1 System Information Collection (Lines 66-278)

#### 3.1.1 CPU Detection
- Uses `__cpuid` intrinsic to detect CPU vendor
- Supports: Intel (`GenuineIntel`), AMD (`AuthenticAMD`, `AMDisbetter!`)
- Extracts CPU brand string via extended CPUID (0x80000002-0x80000004)

```cpp
enum class CpuVendor { Unknown, Intel, AMD };
```

#### 3.1.2 Memory Information
- Uses `GlobalMemoryStatusEx()` for total physical memory
- Reads physical memory map from registry:
  - Path: `HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated`
  - Parses `CM_RESOURCE_LIST` structure for RAM ranges
  - Handles both `CmResourceTypeMemory` (type 3) and `CmResourceTypeMemoryLarge` (type 7)

#### 3.1.3 PCI Device Enumeration (Lines 287-394)
- Uses SetupAPI (`SetupDiGetClassDevsW`, `SetupDiEnumDeviceInfo`)
- Extracts: Description, Bus/Device/Function numbers
- Multi-locale support for PCI location parsing (English, Chinese)

### 3.2 Encryption Layer (FileEncryption.cpp)

#### Algorithm Details
| Parameter | Value |
|-----------|-------|
| Algorithm | AES-256-GCM |
| Key Size | 256 bits (32 bytes) |
| IV/Nonce Size | 96 bits (12 bytes) |
| Auth Tag Size | 128 bits (16 bytes) |

#### File Format
```
[IV - 12 bytes][Auth Tag - 16 bytes][Ciphertext - variable]
```

#### Key Storage
- **CRITICAL FINDING:** Hardcoded encryption key in source code (Lines 34-39 of FileEncryption.h)
- Key is static and embedded in binary

### 3.3 Network Communication (Lines 694-801)

#### Protocol Specification
| Field | Size | Description |
|-------|------|-------------|
| Type | 4 bytes | Message type (network byte order) |
| Length | 4 bytes | Data length (network byte order) |
| Data | Variable | Payload |

#### Message Types
```cpp
#define MSG_TYPE_PING         0x01  // Connection test
#define MSG_TYPE_DEVICE_INFO  0x02  // Encrypted system info
#define MSG_TYPE_EXPIRATION   0x03  // License expiration timestamp
#define MSG_TYPE_ERROR        0x04  // Error response
```

#### Connection Parameters
- Default Port: `23762`
- Socket Timeout: `5000ms` (5 seconds)
- Protocol: TCP

### 3.4 Registry Storage (Lines 592-620)

#### Registry Key
```
HKEY_CURRENT_USER\SOFTWARE\HDC\MainPC
```

#### Stored Values
| Value Name | Type | Purpose |
|------------|------|---------|
| `SecondPC_IP` | REG_SZ | AMD PC IP address |
| `SecondPC_Port` | REG_SZ | Connection port |
| `ExpirationDate` | REG_SZ | Unix timestamp (int64 as string) |

### 3.5 License Enforcement (Lines 622-692)

#### Expiration Check Triggers
1. **Startup Check:** Immediately on application launch (Line 1589-1601)
2. **Periodic Check:** Every 1 hour via Windows Timer (Line 1111, 1115-1120)
3. **After Sync:** When receiving new expiration from AMD (Line 1360-1368)

#### Multi-Method Forced Shutdown (Lines 646-676)
The software implements 5 shutdown methods in sequence:

| Order | Method | API/Command |
|-------|--------|-------------|
| 1 | Windows API | `ExitWindowsEx(EWX_SHUTDOWN \| EWX_FORCE \| EWX_FORCEIFHUNG \| EWX_POWEROFF)` |
| 2 | System Shutdown | `InitiateSystemShutdownExW(NULL, NULL, 0, TRUE, FALSE, ...)` |
| 3 | Command Line | `shutdown /s /f /t 0` |
| 4 | Power Off | `shutdown /p /f` |
| 5 | Process Kill | `taskkill /F /IM winlogon.exe` |

#### Privilege Escalation
- Enables `SE_SHUTDOWN_NAME` privilege before shutdown (Lines 627-644)

### 3.6 Auto-Installation & Persistence (Lines 1468-1565)

#### Installation Location
```
%APPDATA%\HDC\MainPC.exe
```

#### Persistence Mechanism
- Creates Windows Scheduled Task: `HDC_MainPC`
- Trigger: On user logon (`ONLOGON`)
- Repeat: Every 60 minutes
- Privilege: Highest (`/RL HIGHEST`)
- Command: `schtasks /Create /F /SC ONLOGON /TN "HDC_MainPC" /TR "path --hide" /RL HIGHEST /IT /RI 60`

#### Instance Management
- Terminates existing instances on startup (Lines 1610-1628)
- Uses `FindWindowW()` to locate existing window
- Terminates via `TerminateProcess()`

### 3.7 User Interface (Lines 897-1443)

#### Window Properties
- Size: 620x450 pixels
- Title: `HDC - 主机 v1.1.0`
- DPI Aware: Per-monitor DPI awareness v2

#### UI Controls
| Control ID | Type | Purpose |
|------------|------|---------|
| IDC_NOTE (101) | Static | Instructions label |
| IDC_SEND_DATA (102) | Button | Send data to AMD |
| IDC_OUTPUT (103) | Edit (Multiline) | Log output display |
| IDC_PCI_DROPDOWN (104) | ComboBox | PCI device selection |
| IDC_BACKUP_CHECK (105) | Checkbox | Enable backup PCI |
| IDC_IP_EDIT (107) | Edit | AMD IP address input |
| IDC_PORT_EDIT (108) | Edit | Port number input |
| IDC_CONNECT_BTN (109) | Button | Test connection |
| IDC_STATUS_LABEL (110) | Static | Connection status |

#### Window Behavior
- **WM_CLOSE:** Hides window instead of closing (Line 1431-1434)
- **--hide flag:** Starts minimized to tray (Line 1571-1574)

---

## 4. Data Flow Analysis

### 4.1 Configuration Generation Flow

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│ Collect     │ -> │ Build JSON  │ -> │ Encrypt     │ -> │ Send to AMD │
│ System Info │    │ (UTF-8)     │    │ (AES-GCM)   │    │ (TCP)       │
└─────────────┘    └─────────────┘    └─────────────┘    └─────────────┘
```

### 4.2 JSON Data Structure

```json
{
  "generatedUtc": "2026-01-31T10:30:00Z",
  "cpuType": "Intel",
  "cpuBrand": "Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz",
  "ramSizeGB": 32,
  "ramSizeBytes": 34359738368,
  "bus": 255,
  "device": 255,
  "function": 255,
  "backupBus": 3,
  "backupDevice": 0,
  "backupFunction": 0,
  "memoryMap": "0-1073741824,4294967296-17179869184"
}
```

### 4.3 License Validation Flow

```
MainPC                                        AMD (Secondary PC)
   │                                               │
   │──── Connect TCP Port 23762 ──────────────────>│
   │                                               │
   │──── MSG_TYPE_DEVICE_INFO (encrypted) ────────>│
   │                                               │
   │                          Decrypt & Parse JSON │
   │                          Query SProtect SDK   │
   │                                               │
   │<─── MSG_TYPE_EXPIRATION (int64 timestamp) ────│
   │                                               │
   │  Store in Registry                            │
   │  Check if expired                             │
   │  If expired: ForceShutdownPC()                │
   │                                               │
```

---

## 5. Security Analysis

### 5.1 Encryption Concerns

| Issue | Severity | Description |
|-------|----------|-------------|
| Hardcoded Key | HIGH | 256-bit AES key embedded in binary (FileEncryption.h:34-39) |
| No Key Rotation | MEDIUM | Same key used for all encryption operations |
| Random IV | OK | Uses `std::random_device` for IV generation |

### 5.2 Network Security

| Issue | Severity | Description |
|-------|----------|-------------|
| No TLS | HIGH | Plain TCP socket, data encrypted at application layer |
| No Certificate Pinning | MEDIUM | No server authentication |
| Fixed Port | LOW | Predictable port number (23762) |

### 5.3 License Enforcement

| Issue | Severity | Description |
|-------|----------|-------------|
| Registry Storage | MEDIUM | Expiration stored as plaintext in registry |
| Time-based Check | MEDIUM | Relies on system clock (can be manipulated) |
| Multiple Shutdown Methods | N/A | Defensive design to prevent bypass |

### 5.4 Privilege Requirements
- Requires Administrator privileges for:
  - Creating scheduled tasks
  - Forced shutdown operations
  - Killing winlogon.exe (last resort)

---

## 6. Identified Issues & Bugs

### 6.1 Fixed Issues (This Session)

| Issue | Location | Fix |
|-------|----------|-----|
| Namespace scope error | Line 121 | Moved shutdown functions after `LoadFromRegistry` definition |
| Invalid timestamp crash | Line 1326 | Added validation for negative/zero timestamps |
| Wrong expiration check | Line 1360 | Changed from `daysRemaining <= 0` to `now >= expirationTimestamp` |

### 6.2 Remaining Issues

| Issue | Location | Severity | Description |
|-------|----------|----------|-------------|
| Macro redefinition | Lines 43, 45 | LOW | `IDC_NOTE` and `IDC_OUTPUT` defined in both main.cpp and resource.h |
| Double closesocket | Line 1325 | LOW | `closesocket(sock)` called after socket already closed at line 1299 |
| Memory leak potential | Line 1385 | LOW | `wchar_t* msgCopy` allocated in AMD but delete location unclear |

### 6.3 Code Quality Observations

1. **Positive:**
   - Clean namespace separation (anonymous namespace usage)
   - Proper error handling in most functions
   - Multi-locale support for PCI parsing
   - Comprehensive shutdown mechanism

2. **Areas for Improvement:**
   - Magic numbers should be constants (e.g., port 23762)
   - Some functions exceed 200 lines (WndProc)
   - Mixed error reporting (MessageBox + AppendOutput)

---

## 7. Configuration Constants

### 7.1 Timing Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `LICENSE_CHECK_INTERVAL` | 3,600,000 ms | 1 hour periodic check |
| Socket Timeout | 5,000 ms | Connection/send/receive timeout |
| Shutdown Delays | 1,000-2,000 ms | Between shutdown methods |

### 7.2 Size Limits

| Constant | Value | Description |
|----------|-------|-------------|
| Max File Size | 100 MB | FileEncryption read limit |
| Buffer Sizes | 512-1024 | Various string buffers |

---

## 8. Dependencies

### 8.1 Windows Libraries

| Library | Purpose |
|---------|---------|
| `ws2_32.lib` | Winsock 2 (TCP/IP) |
| `setupapi.lib` | Device enumeration |
| `bcrypt.lib` | Cryptography (AES-GCM) |
| `dwmapi.lib` | Desktop Window Manager |
| `comctl32.lib` | Common Controls |

### 8.2 Windows APIs Used

- **Networking:** Winsock2 (socket, connect, send, recv)
- **Registry:** RegCreateKeyExW, RegSetValueExW, RegQueryValueExW
- **Crypto:** BCrypt (AES-GCM)
- **System Info:** CPUID, GlobalMemoryStatusEx, SetupAPI
- **Process:** OpenProcess, TerminateProcess
- **Shutdown:** ExitWindowsEx, InitiateSystemShutdownExW

---

## 9. Build Information

### 9.1 Compiler Settings
- Platform: x64
- Runtime Library: Multi-threaded (/MT for Release)
- Character Set: Unicode
- Language Standard: C++17 (std::optional usage)

### 9.2 Output Paths
- Debug: `bin\Debug\MainPC.exe`
- Release: `bin\Release\Main.exe`

---

## 10. Recommendations

### 10.1 Security Improvements

1. **Key Management:** Implement secure key derivation or hardware-based key storage
2. **Transport Security:** Add TLS layer for network communication
3. **Clock Tampering:** Add NTP time verification or server-side timestamp validation
4. **Code Obfuscation:** Consider code protection for sensitive logic

### 10.2 Code Quality Improvements

1. Remove duplicate macro definitions
2. Fix double closesocket call
3. Extract large switch cases into separate functions
4. Add logging mechanism for debugging
5. Implement proper error codes instead of boolean returns

### 10.3 Feature Suggestions

1. Add network retry logic with exponential backoff
2. Implement configuration file support
3. Add telemetry for debugging (optional, user-controlled)
4. Consider adding a system tray icon for hidden mode

---

## 11. Appendix

### A. Control ID Definitions

```cpp
#define IDC_NOTE           101
#define IDC_SEND_DATA      102
#define IDC_OUTPUT         103
#define IDC_PCI_DROPDOWN   104
#define IDC_BACKUP_CHECK   105
#define IDC_PCI_LABEL      106
#define IDC_IP_EDIT        107
#define IDC_PORT_EDIT      108
#define IDC_CONNECT_BTN    109
#define IDC_STATUS_LABEL   110
#define IDC_IP_LABEL       111
#define IDC_PORT_LABEL     112
#define IDT_LICENSE_CHECK  1001
```

### B. Registry Schema

```
HKEY_CURRENT_USER
└── SOFTWARE
    └── HDC
        └── MainPC
            ├── SecondPC_IP      (REG_SZ) "192.168.1.100"
            ├── SecondPC_Port    (REG_SZ) "23762"
            └── ExpirationDate   (REG_SZ) "1769874509"
```

### C. Scheduled Task XML (Equivalent)

```xml
<Task>
  <Triggers>
    <LogonTrigger>
      <Repetition>
        <Interval>PT1H</Interval>
      </Repetition>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions>
    <Exec>
      <Command>%APPDATA%\HDC\MainPC.exe</Command>
      <Arguments>--hide</Arguments>
    </Exec>
  </Actions>
</Task>
```

---

*Document generated for internal review purposes.*
