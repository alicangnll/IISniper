$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Section 4 checks from lab/LAB.md.
$sysWebPath = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if (-not (Test-Path $sysWebPath)) {
    $sysWebPath = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
}
$sysWebVer = (Get-Item $sysWebPath).VersionInfo.FileVersion
$winsxs = Get-ChildItem "$env:windir\WinSxS" -Directory -Filter '*netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.*' |
    Where-Object { Test-Path (Join-Path $_.FullName 'default.aspx') } |
    Select-Object -ExpandProperty Name
$hasWebConfig = Test-Path 'C:\inetpub\wwwroot\web.config'
$httpStatus = (Invoke-WebRequest 'http://127.0.0.1/' -UseBasicParsing).StatusCode

"SYSTEM_WEB=$sysWebVer"
"WEB_CONFIG=$hasWebConfig"
"HTTP_STATUS=$httpStatus"
foreach ($w in $winsxs) {
    "WINSXS=$w"
}
