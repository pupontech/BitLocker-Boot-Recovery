@echo off
setlocal
rem BitLocker Boot Recovery - evidence collector for a locked PC.
rem Run this from the WinRE command prompt:  D:\BitLockerBootRecovery\collect.cmd (use this drive's letter)
rem It reads the Secure Boot variables and the BitLocker metadata. It changes nothing.
"%~dp0sbx.exe" collect %*
echo.
if errorlevel 1 echo Collection did not finish. Read the messages above and check collect.log in the evidence folder.
echo Copy the evidence-... folder shown above (including collect.log) back to the bench PC.
pause
