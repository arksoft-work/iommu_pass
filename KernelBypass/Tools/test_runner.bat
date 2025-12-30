@echo off
REM ============================================================================
REM VT-d Security Research - Test Runner
REM ============================================================================

setlocal enabledelayedexpansion

echo.
echo ================================================================================
echo                    VT-d Security Research Test Runner
echo ================================================================================
echo.

REM Check for admin rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] This script requires Administrator privileges.
    echo         Right-click and select "Run as administrator"
    pause
    exit /b 1
)

REM Set paths
set BASEDIR=%~dp0..
set DETECTOR_APP=%BASEDIR%\VtdDetector\bin\Release\VtdDetectorApp.exe
set DETECTOR_DRV=%BASEDIR%\VtdDetector\bin\Release\VtdDetectorDrv.sys
set SPOOFER_APP=%BASEDIR%\VtdSpoofer\bin\Release\VtdSpooferApp.exe
set SPOOFER_DRV=%BASEDIR%\VtdSpoofer\bin\Release\VtdSpooferDrv.sys

REM Parse command line
if "%1"=="" goto :usage
if /i "%1"=="detect" goto :detect
if /i "%1"=="collect" goto :collect
if /i "%1"=="spoof" goto :spoof
if /i "%1"=="restore" goto :restore
if /i "%1"=="full-test" goto :fulltest
goto :usage

:usage
echo Usage: test_runner.bat ^<command^> [options]
echo.
echo Commands:
echo   detect          Run VT-d detection only
echo   collect ^<file^>  Collect VT-d data (requires VT-d enabled)
echo   spoof ^<file^>    Apply VT-d spoofing
echo   restore         Restore original VT-d state
echo   full-test       Run full detection-spoof-detection cycle
echo.
echo Examples:
echo   test_runner.bat detect
echo   test_runner.bat collect vtd_data.bin
echo   test_runner.bat spoof vtd_data.bin
echo   test_runner.bat full-test
echo.
goto :end

:detect
echo [*] Running VT-d detection...
echo.
if not exist "%DETECTOR_APP%" (
    echo [ERROR] VtdDetectorApp.exe not found at:
    echo         %DETECTOR_APP%
    echo         Please build the VtdDetector project first.
    goto :end
)
"%DETECTOR_APP%"
goto :end

:collect
if "%2"=="" (
    echo [ERROR] Missing output file path
    echo Usage: test_runner.bat collect ^<output.bin^>
    goto :end
)
echo [*] Collecting VT-d data...
if not exist "%SPOOFER_APP%" (
    echo [ERROR] VtdSpooferApp.exe not found
    goto :end
)
"%SPOOFER_APP%" collect "%2"
goto :end

:spoof
if "%2"=="" (
    echo [ERROR] Missing input file path
    echo Usage: test_runner.bat spoof ^<input.bin^>
    goto :end
)
echo [*] Applying VT-d spoof...
if not exist "%SPOOFER_APP%" (
    echo [ERROR] VtdSpooferApp.exe not found
    goto :end
)
"%SPOOFER_APP%" spoof "%2"
goto :end

:restore
echo [*] Restoring original VT-d state...
if not exist "%SPOOFER_APP%" (
    echo [ERROR] VtdSpooferApp.exe not found
    goto :end
)
"%SPOOFER_APP%" restore
goto :end

:fulltest
echo [*] Running full detection-spoof-detection test cycle...
echo.
echo ========== PHASE 1: Initial Detection ==========
call :detect
echo.
echo ========== PHASE 2: Collect (skip if no VT-d) ==========
echo Skipping collection - use 'collect' command on VT-d enabled system
echo.
echo ========== PHASE 3: Spoof Status ==========
if exist "%SPOOFER_APP%" (
    "%SPOOFER_APP%" status
) else (
    echo VtdSpooferApp.exe not found
)
echo.
echo ========== Test Complete ==========
goto :end

:end
echo.
pause
