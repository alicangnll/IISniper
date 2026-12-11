@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\OEM\setup.ps1" > C:\lab-setup.log 2>&1
exit /b %ERRORLEVEL%
