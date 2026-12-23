@echo off
setlocal DisableDelayedExpansion
title BitLocker Boot Recovery - Hardware Read-Only Check (Dell / HP)
rem Paths are never expanded inside a ( ) block: a folder such as "kit (1)" breaks it.
rem The path travels to PowerShell in SELF, so an apostrophe in it cannot break the command.
set "SELF=%~f0"
set "PS=%~dp0Invoke-HardwarePreflight.ps1"

fltmc >nul 2>&1
if "%errorlevel%"=="0" goto :run
if /i "%~1"=="--elevation-attempted" goto :not_elevated

echo Requesting administrator rights for read-only UEFI / TPM / BitLocker check...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -ArgumentList '--elevation-attempted' -Verb RunAs"
if errorlevel 1 goto :elevation_failed
exit /b

:not_elevated
echo [ERROR] Still not elevated after the UAC request, so it will not ask again.
echo         Right-click this file and choose "Run as administrator".
pause
exit /b 1

:elevation_failed
echo [ERROR] Elevation could not be launched or was cancelled.
pause
exit /b 1

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS%"
echo.
pause
