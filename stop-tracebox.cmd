@echo off
setlocal
title tracebox - Turn Everything Off

:: Self-elevate via UAC if not already Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator permission to stop elevated tracebox and disable GuardDog...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop-tracebox.ps1"
echo.
pause
