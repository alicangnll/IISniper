$ErrorActionPreference = 'Stop'

Write-Output "[lab] Starting IIS/ASP.NET 4.x lab provisioning (aligned with lab/LAB.md)..."

# 1. Disable Windows Update so the lab stays on the unpatched .NET Framework build.
$auKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $auKey -Force | Out-Null
Set-ItemProperty -Path $auKey -Name 'NoAutoUpdate' -Type DWord -Value 1
foreach ($svc in @('wuauserv', 'UsoSvc', 'WaaSMedicSvc')) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
    }
}

# 2. Enable IIS and ASP.NET 4.x.
# Use Install-WindowsFeature on Windows Server (matching lab/LAB.md); fall back to DISM on Windows 10/11.
if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
    $res = Install-WindowsFeature -Name Web-Server,Web-Net-Ext45,Web-Asp-Net45,Web-ISAPI-Ext,Web-ISAPI-Filter
    Write-Output "[lab] Install-WindowsFeature: Success=$($res.Success) RestartNeeded=$($res.RestartNeeded)"
    if (-not $res.Success) {
        throw "Install-WindowsFeature failed"
    }
} else {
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
}

# 3. Stock Default Web Site: ensure DefaultAppPool is 64-bit, v4.0, Integrated,
# and leave C:\inetpub\wwwroot without a web.config (matching lab/LAB.md).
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

# 5. Open TCP port 80 in Windows Firewall (idempotent) and start WAS + W3SVC.
if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
    if (-not (Get-NetFirewallRule -DisplayName "HTTP-80-In" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "HTTP-80-In" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -Profile Any | Out-Null
    }
} else {
    & netsh.exe advfirewall firewall delete rule name="HTTP-80-In" | Out-Null
    & netsh.exe advfirewall firewall add rule name="HTTP-80-In" dir=in action=allow protocol=TCP localport=80 | Out-Null
}

foreach ($svc in @('WAS', 'W3SVC')) {
    Set-Service -Name $svc -StartupType Automatic
    Restart-Service -Name $svc -Force
}

# 6. Collect Section 4 verification metadata (System.Web.dll, WinSxS dirs with default.aspx, web.config, HTTP 200).
$metaDir = 'C:\lab-meta'
New-Item -Path $metaDir -ItemType Directory -Force | Out-Null

$sysWebPath = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if (-not (Test-Path $sysWebPath)) {
    $sysWebPath = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
}
$sysWebVer = (Get-Item $sysWebPath).VersionInfo.FileVersion
$winsxsDirs = Get-ChildItem "$env:windir\WinSxS" -Directory -Filter '*netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.*'
$winsxsAll = Get-ChildItem "$env:windir\WinSxS" -Directory -Filter '*aspnet_webadmin*' | ForEach-Object { $_.Name }
$carriers = $winsxsDirs | Where-Object { Test-Path (Join-Path $_.FullName 'default.aspx') } | ForEach-Object { $_.Name }
if (-not $carriers) {
    $carrierRegex = '^(x86|amd64|arm64)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_[0-9.]+_none_[0-9a-f]{16}$'
    $carriers = $winsxsAll | Where-Object { $_ -match $carrierRegex }
}
$hasWebConfig = Test-Path 'C:\inetpub\wwwroot\web.config'
$httpCode = (Invoke-WebRequest 'http://127.0.0.1/' -UseBasicParsing).StatusCode

[System.IO.File]::WriteAllText("$metaDir\system-web-version.txt", "$sysWebVer`n")
[System.IO.File]::WriteAllLines("$metaDir\winsxs-raw.txt", [string[]]$winsxsAll)
[System.IO.File]::WriteAllLines("$metaDir\winsxs-lab.txt", [string[]]$carriers)
[System.IO.File]::WriteAllText("$metaDir\web-config.txt", "$hasWebConfig`n")
[System.IO.File]::WriteAllText("$metaDir\http-status.txt", "$httpCode`n")
[System.IO.File]::WriteAllText("$metaDir\handlers-ok.txt", "PageHandlerFactory-Integrated-4.0`n")
[System.IO.File]::WriteAllText("$metaDir\ready.txt", "ready`n")

Write-Output "[lab] System.Web.dll: $sysWebVer"
Write-Output "[lab] web.config present: $hasWebConfig (expected: False)"
Write-Output "[lab] HTTP http://127.0.0.1/: $httpCode (expected: 200)"
Write-Output "[lab] WinSxS default.aspx dirs: $($carriers.Count) (saved to $metaDir\winsxs-lab.txt)"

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
