# HDC Guard Service - License Protection Service

## Overview

HDC Guard Service is a Windows service that monitors license expiration and automatically blocks DMA access if the license expires. This provides continuous protection even when the main AMD application is not running.

## Features

- **Automatic License Monitoring**: Checks license status every 1 hour
- **DMA Blocking**: Automatically disables DMA read/write permissions when license expires
- **Protected Service**: Configured to prevent unauthorized stopping
  - Requires Administrator/SYSTEM privileges to stop
  - Auto-restarts on failure (up to 3 times)
  - Starts automatically with Windows
- **Detailed Logging**: All actions logged to `HDCGuardService.log`
- **Network Resilience**: Retries forever on network failure (doesn't block DMA on temporary network issues)

## Installation

### Prerequisites

1. Administrator privileges
2. AMD application must be run at least once to establish DMA bypass configuration
3. SProtectSDK64.dll must be in the same directory as HDCGuardService.exe

### Install Steps

1. Copy the following files to the service directory (e.g., `C:\HDC\Service\`):
   - `HDCGuardService.exe`
   - `SProtectSDK64.dll`
   - `leechcore.dll`
   - `FTD3XX.dll`

2. Open Command Prompt as **Administrator**

3. Navigate to the service directory:
   ```cmd
   cd C:\HDC\Service
   ```

4. Install the service:
   ```cmd
   HDCGuardService.exe install
   ```

5. The service will be installed and started automatically.

## Usage

### Command Line Options

```cmd
HDCGuardService.exe install   - Install and start the service
HDCGuardService.exe uninstall - Stop and uninstall the service
HDCGuardService.exe start     - Start the service
HDCGuardService.exe stop      - Stop the service
```

### Checking Service Status

1. Open Services console (`services.msc`)
2. Look for "HDC License Guard Service"
3. Check status (should be "Running")

### Viewing Logs

Service logs are written to `HDCGuardService.log` in the same directory as the service executable.

The log file contains:
- Service start/stop events
- License check results
- DMA blocking actions
- Error messages

## How It Works

### License Checking

1. Service checks license every **1 hour**
2. Connects to license server: `47.242.117.187:7896`
3. Queries days remaining on license

### DMA Blocking Behavior

- **License Valid**: No action, continues monitoring
- **License Expiring Soon (< 7 days)**: Logs warning
- **License Expired**:
  1. Shows popup message to user
  2. Blocks DMA by disabling R/W permissions in IOMMU page tables
  3. Logs action

### Network Failure Handling

If the service cannot connect to the license server:
- Logs the error
- **Does NOT block DMA** (fail-open on network issues)
- Retries on next check interval (1 hour later)

## Configuration

The service reads configuration from `guard_config.dat` (created automatically by AMD application after successful "开始操作").

Configuration includes:
- MMIO base address
- Device ID
- RAM size

**Important**: You must run the AMD application's "开始操作" at least once before the service can block DMA.

## Security Features

### Service Protection

The service is configured with the following protections:

1. **Security Descriptor**: Only SYSTEM and Administrators can stop/delete
2. **Auto-Restart**: Restarts automatically if stopped or crashed (3 attempts)
3. **Startup Type**: Automatic (starts with Windows)
4. **Process Privilege**: Runs as LocalSystem

### Why These Protections?

These prevent unauthorized users from bypassing license enforcement by stopping the service.

## Uninstallation

1. Open Command Prompt as **Administrator**

2. Navigate to service directory:
   ```cmd
   cd C:\HDC\Service
   ```

3. Uninstall:
   ```cmd
   HDCGuardService.exe uninstall
   ```

4. The service will be stopped and removed.

## Troubleshooting

### Service Won't Start

**Check:**
1. SProtectSDK64.dll is in the same directory
2. leechcore.dll and FTD3XX.dll are present
3. AMD application was run at least once (to create guard_config.dat)
4. DMA device is connected

**View logs:**
- Check `HDCGuardService.log` for error messages

### Service Stops Unexpectedly

**Check:**
1. Windows Event Viewer → Windows Logs → Application
2. Look for HDCGuardService errors
3. Check if service auto-restarted (configured to restart 3 times)

### DMA Not Blocked After License Expires

**Check:**
1. Service is running (`services.msc`)
2. guard_config.dat exists in service directory
3. Service has valid configuration (check logs)
4. License server is reachable (check logs for connection errors)

## Files

- `HDCGuardService.exe` - Service executable
- `HDCGuardService.log` - Service log file (created automatically)
- `guard_config.dat` - Configuration file (created by AMD app)

## Technical Details

### License Check Interval

- **Interval**: 1 hour (3,600,000 ms)
- **Configurable**: Edit `LICENSE_CHECK_INTERVAL_MS` in HDCGuardService.h and recompile

### DMA Blocking Method

The service blocks DMA by:
1. Rebuilding IOMMU page tables with R=0, W=0
2. Updating Device Table Entry to point to blocked page tables
3. Clearing IW/IR bits in DTE
4. Invalidating IOMMU caches

This makes all DMA accesses fail with IOMMU fault.

### Service Logging

Log format:
```
[YYYY-MM-DD HH:MM:SS] Message
```

Example:
```
[2026-01-30 14:23:45] HDC Guard Service started
[2026-01-30 14:23:46] Checking license status...
[2026-01-30 14:23:47] License valid. Days remaining: 30
```

## Version

- **Version**: 1.0
- **Build Date**: 2026-01-30
- **Compatible with**: HDC AMD v1.1.1+
