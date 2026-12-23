@echo off
setlocal
title BitLocker Boot Recovery - Hardware Read-Only Check (Dell / HP)
set "HERE=%~dp0"
set "PS=%HERE%Invoke-HardwarePreflight.ps1"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights for read-only UEFI / TPM / BitLocker check...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS%"
echo.
pause
