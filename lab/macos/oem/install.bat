@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" > C:\lab-setup.log 2>&1
exit /b %ERRORLEVEL%
