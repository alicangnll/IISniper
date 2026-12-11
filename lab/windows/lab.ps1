#Requires -Version 5.1
<#
.SYNOPSIS
    IIS + ASP.NET 4.x Windows container lab controller (Windows hosts).

.DESCRIPTION
    Commands:
      .\lab\windows\lab.ps1 up        Build image, start Windows IIS container, verify handlers & write winsxs-lab.txt
      .\lab\windows\lab.ps1 status    Show container status, System.Web.dll version, and WinSxS candidate count
      .\lab\windows\lab.ps1 logs      Tail container logs
      .\lab\windows\lab.ps1 down      Stop and remove the container (add -Purge to remove built image & winsxs-lab.txt)

    Environment variables:
      LAB_OS=ltsc2019         Windows Server base image (ltsc2019, ltsc2022, ltsc2025; default ltsc2019)
      LAB_PATCHLINE=20261110  Base image date tag (default 20261110)
      LAB_PORT=8080           Host HTTP port mapped to IIS port 80 (auto-picks next free port if unset and busy)
      LAB_BIND=127.0.0.1      Host interface to bind HTTP port on (keep local unless on an isolated lab network)
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "status", "logs", "down", "help")]
    [string]$Command = "help",

    [switch]$Purge
)

$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$ComposeFile = Join-Path $Here "docker-compose.yml"
$ContainerName = "iisniper-lab-windows"
$CandidatesFile = Join-Path $Here "winsxs-lab.txt"

$Os = if ($env:LAB_OS) { $env:LAB_OS } else { "ltsc2019" }
$Patchline = if ($env:LAB_PATCHLINE) { $env:LAB_PATCHLINE } else { "20261110" }
$Bind = if ($env:LAB_BIND) { $env:LAB_BIND } else { "127.0.0.1" }
$ExplicitPort = $env:LAB_PORT
$Port = if ($ExplicitPort) { [int]$ExplicitPort } else { 8080 }

function Fail([string]$Message) {
    [Console]::Error.WriteLine("lab/windows: $Message")
    exit 1
}

function Invoke-Compose([string[]]$ComposeArgs) {
    $env:LAB_OS = $Os
    $env:LAB_PATCHLINE = $Patchline
    $env:LAB_BIND = $Bind
    $env:LAB_PORT = "$Port"

    & docker compose -f $ComposeFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail "docker compose failed with exit code $LASTEXITCODE"
    }
}

function Assert-WindowsDocker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Fail "docker not found (install Docker Desktop for Windows or Docker Engine)"
    }
    $osType = (& docker info --format '{{.OSType}}' 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $osType) {
        Fail "cannot reach the Docker daemon"
    }
    $osType = $osType.Trim().ToLowerInvariant()
    if ($osType -ne "windows") {
        Fail "Docker engine is in '$osType' container mode; switch Docker Desktop to 'Windows containers' first"
    }
}

function Get-ProbeHost {
    if ($Bind -eq "0.0.0.0" -or $Bind -eq "::") {
        return "127.0.0.1"
    }
    return $Bind
}

function Test-PortInUse([int]$TestPort) {
    try {
        $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        foreach ($ep in $listeners) {
            if ($ep.Port -eq $TestPort) {
                return $true
            }
        }
        return $false
    } catch {
        return $false
    }
}

function Resolve-HostPort {
    $running = (& docker inspect -f '{{.State.Running}}' $ContainerName 2>$null)
    if ($LASTEXITCODE -eq 0 -and $running.Trim() -eq "true" -and -not $ExplicitPort) {
        $mapped = (& docker port $ContainerName 80/tcp 2>$null | Select-Object -First 1)
        if ($mapped -and $mapped -match ':(\d+)$') {
            $script:Port = [int]$Matches[1]
            return
        }
    }

    if (-not (Test-PortInUse $Port)) {
        return
    }

    if ($ExplicitPort) {
        Fail "port $Port (LAB_PORT) is already in use; stop the process using it or set a different LAB_PORT"
    }

    for ($candidate = $Port + 1; $candidate -le ($Port + 50); $candidate++) {
        if (-not (Test-PortInUse $candidate)) {
            Write-Host "lab/windows: port $Port (LAB_PORT) is already in use; using $candidate instead"
            $script:Port = $candidate
            return
        }
    }
    Fail "no free port found near $Port; set LAB_PORT explicitly"
}

function Get-PatchState([string]$VersionText) {
    $parts = $VersionText.Trim().Split('.')
    if ($parts.Length -lt 3) {
        return "unknown"
    }
    $minor = [int]$parts[1]
    $build = [int]$parts[2]
    $fixedMinor = 7
    $fixedBuild = 4152
    if ($minor -eq 8) {
        $fixedMinor = 8
        $fixedBuild = if ($build -ge 9000) { 9366 } else { 4813 }
    }
    if ($minor -gt $fixedMinor -or ($minor -eq $fixedMinor -and $build -ge $fixedBuild)) {
        return "patched"
    }
    return "unpatched"
}

function Invoke-ContainerPs([string]$Script) {
    $out = & docker exec $ContainerName powershell -NoProfile -Command $Script
    if ($LASTEXITCODE -ne 0) {
        Fail "container command failed (exit $LASTEXITCODE)"
    }
    return ($out -join "`n")
}

function Invoke-Up {
    Assert-WindowsDocker
    Resolve-HostPort

    Write-Host "lab/windows: building from mcr.microsoft.com/windows/servercore/iis:${Patchline}-windowsservercore-${Os}"
    Write-Host "lab/windows: HTTP -> http://$(Get-ProbeHost):${Port}/"
    Invoke-Compose @("up", "-d", "--build")

    $probeUrl = "http://$(Get-ProbeHost):${Port}/"
    $ok = $false
    $lastStatus = ""
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri $probeUrl -UseBasicParsing -TimeoutSec 3
            $lastStatus = "$($resp.StatusCode)"
            if ($resp.StatusCode -eq 200) {
                $ok = $true
                break
            }
        } catch {
            if ($_.Exception.Response) {
                $lastStatus = "$([int]$_.Exception.Response.StatusCode)"
            }
        }
        Start-Sleep -Seconds 2
    }
    if (-not $ok) {
        Fail "IIS did not answer HTTP 200 on $probeUrl (last status '$lastStatus'); check: .\lab\windows\lab.ps1 logs"
    }

    $handlers = Invoke-ContainerPs '& "$env:windir\system32\inetsrv\appcmd.exe" list config -section:system.webServer/handlers'
    if ($handlers -notmatch 'PageHandlerFactory-Integrated-4\.0') {
        Fail "IIS does not have the ASP.NET 4.x handler (PageHandlerFactory-Integrated-4.0) registered"
    }
    Write-Host "lab/windows: IIS handler check -> PageHandlerFactory-Integrated-4.0 OK"

    $version = (Invoke-ContainerPs '(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion').Trim()
    $state = Get-PatchState $version
    Write-Host "lab/windows: System.Web.dll $version -> $state"
    if ($state -eq "patched") {
        Fail "base image already carries the December 2026 fix; choose an older LAB_PATCHLINE"
    }

    $rawDirs = Invoke-ContainerPs 'Get-ChildItem "$env:windir\WinSxS" -Filter *aspnet_webadmin* | ForEach-Object { $_.Name }'
    $pattern = '^(x86|amd64|arm64)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_[0-9.]+_none_[0-9a-f]{16}$'
    $candidates = $rawDirs -split "`r?`n" | Where-Object { $_ -match $pattern }
    if (-not $candidates -or $candidates.Count -eq 0) {
        Fail "no aspnet_webadmin directory found in WinSxS"
    }

    [System.IO.File]::WriteAllLines($CandidatesFile, [string[]]$candidates)
    Write-Host "lab/windows: $($candidates.Count) WinSxS entries written to $CandidatesFile"
    Write-Host "lab/windows: ready on $probeUrl"
}

function Invoke-Status {
    Invoke-Compose @("ps")
    $running = (& docker inspect -f '{{.State.Running}}' $ContainerName 2>$null)
    if ($LASTEXITCODE -eq 0 -and $running.Trim() -eq "true") {
        $version = (Invoke-ContainerPs '(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion').Trim()
        Write-Host "System.Web.dll: $version ($(Get-PatchState $version))"
    }
    if (Test-Path $CandidatesFile) {
        $count = (Get-Content $CandidatesFile | Measure-Object -Line).Lines
        Write-Host "WinSxS entries: $count ($CandidatesFile)"
    }
}

function Invoke-Logs {
    Invoke-Compose @("logs", "-f")
}

function Invoke-Down {
    if ($Purge) {
        Invoke-Compose @("down", "--rmi", "local")
        Remove-Item -Force -ErrorAction SilentlyContinue $CandidatesFile
        Write-Host "lab/windows: container, built image, and metadata removed"
    } else {
        Invoke-Compose @("down")
        Write-Host "lab/windows: container stopped and removed (pass -Purge to delete the built image too)"
    }
}

switch ($Command) {
    "up"     { Invoke-Up }
    "status" { Invoke-Status }
    "logs"   { Invoke-Logs }
    "down"   { Invoke-Down }
    default  { Get-Help $MyInvocation.MyCommand.Path -Detailed }
}
