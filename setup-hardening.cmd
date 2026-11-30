@echo off
setlocal EnableExtensions
:: =====================================================================
:: tracebox v1.0 - Single-UAC Hardening & Self-Protection
:: Right-click -> Run as administrator (or double-click for UAC prompt)
:: =====================================================================
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "PS_SCRIPT=%ROOT%\scripts\setup-hardening.ps1"
set "RESULT_JSON=%ROOT%\logs\hardening-result.json"

echo =====================================================================
echo   TRACEBOX v1.0 - ELEVATED HARDENING LAUNCHER
echo =====================================================================
echo   1. Self-Signed RSA-4096 Authenticode Code Signing (tracebox.exe)
echo   2. Non-Destructive NTFS SACL 4663 Auditing on Credential Vaults
echo   3. Updated SYSTEM Tracebox-SecTail (Canary + Credential Vaults)
echo   4. SYSTEM Recovery Watchdog (GuardDog) + Elevated Raw Wire DPI Launch
echo =====================================================================
echo.

if not exist "%PS_SCRIPT%" (
    echo [ERROR] Provisioning script not found: "%PS_SCRIPT%"
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel%==0 (
    echo [INFO] Already running with Administrator privileges. Executing directly...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -TargetUser "%USERNAME%"
) else (
    echo [INFO] Requesting Windows UAC elevation for user "%USERNAME%"...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%PS_SCRIPT%\" -TargetUser \"%USERNAME%\"' -Wait"
)

echo.
echo =====================================================================
echo   PROVISIONING SUMMARY
echo =====================================================================
if exist "%RESULT_JSON%" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$r = Get-Content -LiteralPath '%RESULT_JSON%' -Raw | ConvertFrom-Json; Write-Host ('  Overall OK        : ' + $r.ok); Write-Host ('  Target Profile    : ' + $r.user_profile + ' (' + $r.interactive_acct + ')'); Write-Host ('  Code Signing      : ok=' + $r.code_signing.ok + ' (' + $r.code_signing.status + ')'); Write-Host ('  Vault SACL 4663   : ok=' + $r.vault_sacl_4663.ok + ' (' + $r.vault_sacl_4663.count + ' paths armed)'); Write-Host ('  SecTail Task      : ok=' + $r.sec_tail_task.ok); Write-Host ('  GuardDog Watchdog : ok=' + $r.guarddog_watchdog.ok); Write-Host ('  tracebox Relaunch    : ok=' + $r.tracebox_relaunch.ok + ' - ' + $r.tracebox_relaunch.detail)"
) else (
    echo   [WARN] Result file not found: "%RESULT_JSON%"
    echo   Check if UAC prompt was cancelled or review "%ROOT%\logs\hardening.log".
)
echo =====================================================================
echo.
pause
endlocal
