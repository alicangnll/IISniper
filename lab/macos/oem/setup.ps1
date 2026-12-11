$ErrorActionPreference = 'Stop'

Write-Output "[lab] Starting NemesIIS (CVE-2026-142748) IIS/ASP.NET 4.x provisioning..."

# 1. Disable Windows Update so the lab stays on the unpatched .NET Framework build.
foreach ($svc in @('wuauserv', 'UsoSvc', 'WaaSMedicSvc')) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
    }
}
$auKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $auKey -Force | Out-Null
Set-ItemProperty -Path $auKey -Name 'NoAutoUpdate' -Type DWord -Value 1

# 2. Enable IIS and ASP.NET 4.x (Web-Asp-Net45 / IIS-ASPNET45 and dependencies).
# Works on Windows Server 2016/2019/2022/2025 as well as Windows 10/11 (x64 & ARM64).
# DISM exits with 3010 when a restart is pending, which is acceptable.
$dismArgs = @(
    '/online', '/enable-feature', '/quiet', '/norestart', '/all',
    '/featurename:IIS-WebServerRole',
    '/featurename:IIS-WebServer',
    '/featurename:IIS-CommonHttpFeatures',
    '/featurename:IIS-DefaultDocument',
    '/featurename:IIS-StaticContent',
    '/featurename:IIS-HttpErrors',
    '/featurename:IIS-ApplicationDevelopment',
    '/featurename:IIS-NetFxExtensibility45',
    '/featurename:IIS-ASPNET45',
    '/featurename:IIS-ISAPIExtensions',
    '/featurename:IIS-ISAPIFilter',
    '/featurename:NetFx4Extended-ASPNET45'
)
& dism.exe @dismArgs
if ($LASTEXITCODE -notin 0, 3010) {
    throw "dism.exe failed with exit code $LASTEXITCODE"
}

# 3. Configure DefaultAppPool: 64-bit, v4.0, Integrated pipeline.
# Leave C:\inetpub\wwwroot without a web.config so legacy path handling stays active.
$appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
& $appcmd set apppool "DefaultAppPool" /managedRuntimeVersion:v4.0 /managedPipelineMode:Integrated /enable32BitAppOnWin64:false
if ($LASTEXITCODE) {
    throw "appcmd.exe failed to configure DefaultAppPool (exit $LASTEXITCODE)"
}

if (Test-Path 'C:\inetpub\wwwroot\web.config') {
    Remove-Item 'C:\inetpub\wwwroot\web.config' -Force
}

# 4. Verify ASP.NET 4.x handler registration in IIS.
$handlers = & $appcmd list config -section:system.webServer/handlers
if ($LASTEXITCODE -or -not ($handlers -match 'PageHandlerFactory-Integrated-4\.0')) {
    throw "ASP.NET 4.x handler PageHandlerFactory-Integrated-4.0 is missing from IIS configuration"
}

# 5. Open TCP port 80 in Windows Firewall and start IIS (W3SVC).
& netsh.exe advfirewall firewall delete rule name="HTTP-80-Lab" | Out-Null
& netsh.exe advfirewall firewall add rule name="HTTP-80-Lab" dir=in action=allow protocol=TCP localport=80 | Out-Null

Set-Service -Name W3SVC -StartupType Automatic
Restart-Service -Name W3SVC -Force

# 6. Collect System.Web.dll version and WinSxS aspnet_webadmin candidates.
$metaDir = 'C:\lab-meta'
New-Item -Path $metaDir -ItemType Directory -Force | Out-Null

$sysWebPath = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if (-not (Test-Path $sysWebPath)) {
    $sysWebPath = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
}
$sysWebVer = (Get-Item $sysWebPath).VersionInfo.FileVersion
$winsxs = Get-ChildItem "$env:windir\WinSxS" -Filter *aspnet_webadmin* | ForEach-Object { $_.Name }
$carrierRegex = '^(x86|amd64|arm64)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_[0-9.]+_none_[0-9a-f]{16}$'
$carriers = $winsxs | Where-Object { $_ -match $carrierRegex }

[System.IO.File]::WriteAllText("$metaDir\system-web-version.txt", "$sysWebVer`n")
[System.IO.File]::WriteAllLines("$metaDir\winsxs-raw.txt", [string[]]$winsxs)
[System.IO.File]::WriteAllLines("$metaDir\winsxs-lab.txt", [string[]]$carriers)
[System.IO.File]::WriteAllText("$metaDir\handlers-ok.txt", "PageHandlerFactory-Integrated-4.0`n")
[System.IO.File]::WriteAllText("$metaDir\ready.txt", "ready`n")

Write-Output "[lab] System.Web.dll: $sysWebVer"
Write-Output "[lab] WinSxS carriers: $($carriers.Count) (saved to $metaDir\winsxs-lab.txt)"

# 7. Export metadata to dockurr/windows host share (\\host.lan\Data) if running in Docker mode.
$smbKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
New-Item -Path $smbKey -Force | Out-Null
Set-ItemProperty -Path $smbKey -Name 'AllowInsecureGuestAuth' -Type DWord -Value 1

$share = '\\host.lan\Data'
for ($i = 0; $i -lt 30; $i++) {
    if (Test-Path $share) {
        Copy-Item -Path "$metaDir\*" -Destination $share -Force
        Write-Output "[lab] Exported metadata to $share"
        break
    }
    Start-Sleep -Seconds 2
}

Write-Output "[lab] Provisioning complete."
