@echo off
setlocal
:: tracebox — Single-UAC Kernel Defense Provisioner
:: Right-click -> Run as administrator (or double-click to trigger Windows UAC prompt)
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%SCRIPT_DIR%\scripts\setup-kernel-telemetry.ps1\" -TargetUser \"%USERNAME%\"' -Wait"
echo.
if exist "%SCRIPT_DIR%\logs\kernel-setup-result.json" (
    type "%SCRIPT_DIR%\logs\kernel-setup-result.json"
)
echo.
pause
