#!/usr/bin/env bash
# NemesIIS lab: an unpatched IIS in a Windows container, plus a run of iisniper against it.
#
#   lab/lab.sh up      build the image, start the container, write lab/winsxs-lab.txt
#   lab/lab.sh test    run iisniper against the running lab
#   lab/lab.sh down    remove the container and the image
#
# Needs a Docker engine in Windows-container mode, so it does not run on macOS or Linux.
#
#   LAB_OS=ltsc2022      Windows Server build of the base image (default ltsc2019)
#   LAB_PATCHLINE=...    base image date tag; the default 20261110 predates the fixes
#   LAB_PORT=8080        host port
#   LAB_BIND=127.0.0.1   interface to publish the port on. The lab is unpatched RCE:
#                        publish it elsewhere only on a network you control.
#   LAB_HOST=host:port   where `test` should connect (default: the local published port)
#   LAB_CMD="whoami"     command that `test` runs after a successful check (default whoami)
#   PYTHON=python3       Python interpreter used by `test`

set -euo pipefail

NAME=iisniper-lab
OS="${LAB_OS:-ltsc2019}"
PATCHLINE="${LAB_PATCHLINE:-20261110}"
PORT="${LAB_PORT:-8080}"
BIND="${LAB_BIND:-127.0.0.1}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CANDIDATES="$HERE/winsxs-lab.txt"

die() { echo "lab: $*" >&2; exit 1; }

ps1() { docker exec "$NAME" powershell -NoProfile -Command "$1"; }

# System.Web.dll file version -> patched | unpatched. Fixed builds per Microsoft's
# December 2026 guidance: 4.8.1 = 4.8.9366.0, 4.8 = 4.8.4813.0, 4.6.2 to 4.7.2 = 4.7.4152.0.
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

need_windows_engine() {
    command -v docker >/dev/null 2>&1 || die "docker not found"
    local ostype
    if ! ostype="$(docker info --format '{{.OSType}}' 2>/dev/null)"; then
        die "cannot reach the Docker daemon"
    fi
    [ "$ostype" = "windows" ] || die "the Docker engine runs $ostype containers; this lab needs Windows containers. Docker Desktop for Windows: tray icon, 'Switch to Windows containers'. It cannot run on macOS or Linux."
}

cmd_up() {
    need_windows_engine
    echo "lab: building from mcr.microsoft.com/windows/servercore/iis:${PATCHLINE}-windowsservercore-${OS} (about 2.5 GB to pull)"
    docker build --build-arg "os=$OS" --build-arg "patchline=$PATCHLINE" -t "$NAME" "$HERE"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker run -d --name "$NAME" -p "${BIND}:${PORT}:80" "$NAME" >/dev/null

    local probe_host="$BIND"
    if [ "$probe_host" = "0.0.0.0" ] || [ "$probe_host" = "::" ]; then
        probe_host="127.0.0.1"
    fi
    local code="" i
    for i in $(seq 1 60); do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://${probe_host}:${PORT}/" || true)"
        [ "$code" = "200" ] && break
        sleep 2
    done
    [ "$code" = "200" ] || die "the lab did not answer on http://${probe_host}:${PORT}/ (last HTTP '$code'); try: docker logs $NAME"

    if ! ps1 '& "$env:windir\system32\inetsrv\appcmd.exe" list config -section:system.webServer/handlers' | tr -d '\r' | grep -q 'PageHandlerFactory-Integrated-4\.0'; then
        die "IIS does not have the ASP.NET 4.x handler (PageHandlerFactory-Integrated-4.0) registered"
    fi

    local version state
    version="$(ps1 '(Get-Item $env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll).VersionInfo.FileVersion' | tr -d '\r')"
    state="$(patch_state "$version")"
    echo "lab: System.Web.dll $version -> $state"
    if [ "$state" = "patched" ]; then
        die "the base image already carries the fix; pick an older LAB_PATCHLINE"
    fi

    ps1 'Get-ChildItem $env:windir\WinSxS -Filter *aspnet_webadmin* | ForEach-Object { $_.Name }' | tr -d '\r' | carrier_names > "$CANDIDATES" || true
    [ -s "$CANDIDATES" ] || die "the image has no aspnet_webadmin directory in WinSxS, so the exploit has nothing to compile"
    echo "lab: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS candidates written to $CANDIDATES"
    echo "lab: ready. Next: $0 test"
}

cmd_test() {
    [ -s "$CANDIDATES" ] || die "no $CANDIDATES; run '$0 up' first"
    local default_host="$BIND"
    if [ "$default_host" = "0.0.0.0" ] || [ "$default_host" = "::" ]; then
        default_host="127.0.0.1"
    fi
    local target="${LAB_HOST:-${default_host}:${PORT}}" python="${PYTHON:-python3}" cmd="${LAB_CMD-whoami}"
    local args=(--body --raw --scan -v --winsxs-file "$CANDIDATES")
    [ -n "$cmd" ] && args+=(--cmd "$cmd")
    echo "lab: iisniper against http://$target"
    (cd "$HERE/.." && "$python" iisniper.py -u "http://$target" "${args[@]}" < /dev/null)
}

cmd_down() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker rmi "$NAME" >/dev/null 2>&1 || true
    rm -f "$CANDIDATES"
    echo "lab: removed"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) cmd_up ;;
        test) cmd_test ;;
        down) cmd_down ;;
        *) sed -n '2,/^$/p' "$0" | cut -c3- ;;
    esac
fi
