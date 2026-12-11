# Windows IIS + ASP.NET 4.x Docker lab target (Windows containers mode).
# Uses a Windows Server Core IIS image built before December 2026 with ASP.NET 4.x enabled.
# Requires Docker Engine / Docker Desktop switched to Windows containers.
ARG os=ltsc2019
ARG patchline=20261110
FROM mcr.microsoft.com/windows/servercore/iis:${patchline}-windowsservercore-${os}

SHELL ["powershell", "-NoProfile", "-Command"]

# The base image includes IIS without ASP.NET 4.x. Enable IIS-ASPNET45 and its dependencies.
# DISM exits with 3010 when a restart would be requested, which is expected during image build.
RUN dism.exe /online /enable-feature /quiet /norestart /all /featurename:IIS-ApplicationDevelopment /featurename:IIS-NetFxExtensibility45 /featurename:IIS-ASPNET45 /featurename:IIS-ISAPIExtensions /featurename:IIS-ISAPIFilter /featurename:NetFx4Extended-ASPNET45; \
    if ($LASTEXITCODE -notin 0, 3010) { exit $LASTEXITCODE }

# Configure DefaultAppPool as 64-bit, v4.0, Integrated pipeline (stock IIS 10 default, no web.config).
RUN & "$env:windir\system32\inetsrv\appcmd.exe" set apppool "DefaultAppPool" /managedRuntimeVersion:v4.0 /managedPipelineMode:Integrated; \
    if ($LASTEXITCODE) { exit $LASTEXITCODE }; \
    $handlers = & "$env:windir\system32\inetsrv\appcmd.exe" list config -section:system.webServer/handlers; \
    if ($LASTEXITCODE -or -not ($handlers -match 'PageHandlerFactory-Integrated-4\.0')) { Write-Error 'ASP.NET 4.x handler PageHandlerFactory-Integrated-4.0 is missing'; exit 1 }; \
    Write-Output ("System.Web.dll " + (Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion); \
    Get-ChildItem "$env:windir\WinSxS" -Filter *aspnet_webadmin* | ForEach-Object { Write-Output ("WinSxS " + $_.Name) }

EXPOSE 80
