#!/usr/bin/env bash
# Windows IIS + ASP.NET 4.x Docker lab helper for Git Bash / MSYS2 on Windows hosts.
#
#   lab/windows/lab.sh up       build image, start container, verify IIS/ASP.NET & write winsxs-lab.txt
#   lab/windows/lab.sh status   show container status and metadata
#   lab/windows/lab.sh logs     tail container logs
#   lab/windows/lab.sh down     stop and remove container (pass --purge to remove built image too)
#
# Environment variables:
#   LAB_OS=ltsc2019             Windows Server build (ltsc2019, ltsc2022, ltsc2025; default ltsc2019)
#   LAB_PATCHLINE=20261110      Base image date tag (default 20261110)
#   LAB_PORT=8080               Host HTTP port mapped to IIS port 80
#   LAB_BIND=127.0.0.1          Host interface to bind HTTP port on (keep local unless on an isolated lab network)

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="$HERE/docker-compose.yml"
CONTAINER="iisniper-lab-windows"
CANDIDATES="$HERE/winsxs-lab.txt"

OS="${LAB_OS:-ltsc2019}"
PATCHLINE="${LAB_PATCHLINE:-20261110}"
PORT="${LAB_PORT:-8080}"
BIND="${LAB_BIND:-127.0.0.1}"

die() { echo "lab/windows: $*" >&2; exit 1; }

compose() {
    LAB_OS="$OS" \
    LAB_PATCHLINE="$PATCHLINE" \
    LAB_BIND="$BIND" \
    LAB_PORT="$PORT" \
    docker compose -f "$COMPOSE_FILE" "$@"
}

ps1() {
    MSYS_NO_PATHCONV=1 docker exec "$CONTAINER" powershell -NoProfile -Command "$1"
}

patch_state() {
    local minor build fixed_minor=7 fixed_build=4152
    IFS=. read -r _ minor build _ <<<"$1"
    if [ "$minor" = "8" ]; then
        fixed_minor=8
        if [ "$build" -ge 9000 ]; then fixed_build=9366; else fixed_build=4813; fi
    fi
    if [ "$minor" -gt "$fixed_minor" ] || { [ "$minor" -eq "$fixed_minor" ] && [ "$build" -ge "$fixed_build" ]; }; then
        echo patched
    else
        echo unpatched
    fi
}

carrier_names() {
    grep -E '^(x86|amd64|arm64)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_[0-9.]+_none_[0-9a-f]{16}$'
}

probe_host_for_bind() {
    if [ "$BIND" = "0.0.0.0" ] || [ "$BIND" = "::" ]; then
        echo "127.0.0.1"
    else
        echo "$BIND"
    fi
}

need_windows_engine() {
    command -v docker >/dev/null 2>&1 || die "docker not found"
    local ostype
    if ! ostype="$(docker info --format '{{.OSType}}' 2>/dev/null | tr -d '\r')"; then
        die "cannot reach the Docker daemon"
    fi
    [ "$ostype" = "windows" ] || die "Docker engine runs '$ostype' containers; switch Docker Desktop to 'Windows containers' first"
}

cmd_up() {
    need_windows_engine
    local probe_host
    probe_host="$(probe_host_for_bind)"

    echo "lab/windows: building from mcr.microsoft.com/windows/servercore/iis:${PATCHLINE}-windowsservercore-${OS}"
    echo "lab/windows: HTTP -> http://${probe_host}:${PORT}/"
    compose up -d --build

    local code="" i
    for i in $(seq 1 60); do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://${probe_host}:${PORT}/" || true)"
        [ "$code" = "200" ] && break
        sleep 2
    done
    [ "$code" = "200" ] || die "IIS did not answer HTTP 200 on http://${probe_host}:${PORT}/ (last HTTP '$code'); check '$0 logs'"

    if ! ps1 '& "$env:windir\system32\inetsrv\appcmd.exe" list config -section:system.webServer/handlers' | tr -d '\r' | grep -q 'PageHandlerFactory-Integrated-4\.0'; then
        die "IIS does not have the ASP.NET 4.x handler (PageHandlerFactory-Integrated-4.0) registered"
    fi
    echo "lab/windows: IIS handler check -> PageHandlerFactory-Integrated-4.0 OK"

    local version state
    version="$(ps1 '(Get-Item $env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll).VersionInfo.FileVersion' | tr -d '\r')"
    state="$(patch_state "$version")"
    echo "lab/windows: System.Web.dll $version -> $state"
    if [ "$state" = "patched" ]; then
        die "base image already carries the December 2026 fix; choose an older LAB_PATCHLINE"
    fi

    ps1 'Get-ChildItem $env:windir\WinSxS -Filter *aspnet_webadmin* | ForEach-Object { $_.Name }' | tr -d '\r' | carrier_names > "$CANDIDATES" || true
    [ -s "$CANDIDATES" ] || die "no aspnet_webadmin directory found in WinSxS"
    echo "lab/windows: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS entries written to $CANDIDATES"
    echo "lab/windows: ready on http://${probe_host}:${PORT}/"
}

cmd_status() {
    compose ps
    if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | tr -d '\r')" = "true" ]; then
        local version
        version="$(ps1 '(Get-Item $env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll).VersionInfo.FileVersion' | tr -d '\r')"
        echo "System.Web.dll: $version ($(patch_state "$version"))"
    fi
    if [ -s "$CANDIDATES" ]; then
        echo "WinSxS entries: $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_logs() {
    compose logs -f
}

cmd_down() {
    if [ "${1:-}" = "--purge" ]; then
        compose down --rmi local
        rm -f "$CANDIDATES"
        echo "lab/windows: container, built image, and metadata removed"
    else
        compose down
        echo "lab/windows: container stopped and removed (pass --purge to delete the built image too)"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) cmd_up ;;
        status) cmd_status ;;
        logs) cmd_logs ;;
        down) cmd_down "${2:-}" ;;
        *) sed -n '2,/^$/p' "$0" | cut -c3- ;;
    esac
fi
