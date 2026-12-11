$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Disable Windows Update so the lab stays on the unpatched .NET Framework build.
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name NoAutoUpdate -Type DWord -Value 1
foreach ($svc in @('wuauserv', 'UsoSvc', 'WaaSMedicSvc')) {
    Stop-Service $svc -Force -ErrorAction SilentlyContinue
    Set-Service $svc -StartupType Disabled -ErrorAction SilentlyContinue
}

# Install IIS and ASP.NET 4.x (matching lab/LAB.md).
$r = Install-WindowsFeature -Name Web-Server,Web-Net-Ext45,Web-Asp-Net45,Web-ISAPI-Ext,Web-ISAPI-Filter
"Success=$($r.Success) RestartNeeded=$($r.RestartNeeded)"

# Ensure stock Default Web Site has no web.config in C:\inetpub\wwwroot.
if (Test-Path 'C:\inetpub\wwwroot\web.config') {
    Remove-Item 'C:\inetpub\wwwroot\web.config' -Force
}

# Idempotent inbound firewall rule for TCP 80.
if (-not (Get-NetFirewallRule -DisplayName "HTTP-80-In" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "HTTP-80-In" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -Profile Any | Out-Null
}

Get-Service W3SVC, WAS | ForEach-Object { "service {0} {1}" -f $_.Name, $_.Status }
