#!/usr/bin/env bash
# NemesIIS (CVE-2026-142748) lab for Linux hosts (dockurr/windows + KVM).
#
#   lab/linux/lab.sh up       start the Windows Server VM, provision IIS/ASP.NET, write winsxs-lab.txt
#   lab/linux/lab.sh test     run iisniper against the running lab
#   lab/linux/lab.sh status   show container status and metadata
#   lab/linux/lab.sh logs     tail container logs
#   lab/linux/lab.sh down     stop and remove the container (pass --purge to delete VM disk too)
#
# Environment variables:
#   LAB_OS=2019               Windows Server edition (2019, 2022, 2016; default 2019)
#   LAB_RAM=4G                RAM allocated to the VM (default 4G)
#   LAB_CPUS=2                CPU cores allocated to the VM (default 2)
#   LAB_DISK=40G              Virtual disk size (default 40G)
#   LAB_PORT=8080             Host HTTP port mapped to IIS port 80
#   LAB_BIND=127.0.0.1        Host interface to bind HTTP port on (unpatched RCE: keep local!)
#   LAB_VNC_PORT=8006         Web VNC viewer port on 127.0.0.1
#   LAB_RDP_PORT=3389         RDP port on 127.0.0.1
#   LAB_WAIT_SECONDS=1800     Max wait time for first-boot Windows install + IIS setup (default 1800s)
#   LAB_HOST=host:port        Target for `test` (default: BIND:PORT or 127.0.0.1:PORT)
#   LAB_CMD="whoami"          Command that `test` runs after a successful check (default whoami)
#   PYTHON=python3            Python interpreter used by `test`

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
COMPOSE_FILE="$HERE/docker-compose.yml"
SHARED="$HERE/shared"
STORAGE="$HERE/storage"
CANDIDATES="$HERE/winsxs-lab.txt"

OS="${LAB_OS:-2019}"
PORT="${LAB_PORT:-8080}"
BIND="${LAB_BIND:-127.0.0.1}"
VNC_PORT="${LAB_VNC_PORT:-8006}"
WAIT_SECONDS="${LAB_WAIT_SECONDS:-1800}"

die() { echo "lab/linux: $*" >&2; exit 1; }

compose() {
    if docker compose version >/dev/null 2>&1; then
        docker compose -f "$COMPOSE_FILE" "$@"
    elif command -v docker-compose >/dev/null 2>&1; then
        docker-compose -f "$COMPOSE_FILE" "$@"
    else
        die "docker compose plugin (or docker-compose) not found"
    fi
}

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

probe_host_for_bind() {
    if [ "$BIND" = "0.0.0.0" ] || [ "$BIND" = "::" ]; then
        echo "127.0.0.1"
    else
        echo "$BIND"
    fi
}

need_linux_env() {
    [ "$(uname -s)" = "Linux" ] || die "this script is for Linux hosts (detected $(uname -s)); use lab/macos/lab.sh on macOS or lab/lab.sh on Windows"
    command -v docker >/dev/null 2>&1 || die "docker not found"
    docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon"
    [ -e /dev/kvm ] || die "/dev/kvm not found; enable KVM virtualization in BIOS/UEFI or kernel (kvm_intel/kvm_amd) before running the Linux lab"
    [ -r /dev/kvm ] && [ -w /dev/kvm ] || die "current user cannot read/write /dev/kvm; add your user to the 'kvm' group or run with appropriate permissions"
}

cmd_up() {
    need_linux_env
    mkdir -p "$SHARED" "$STORAGE"
    rm -f "$SHARED/ready.txt" "$SHARED/system-web-version.txt" "$SHARED/winsxs-raw.txt" "$SHARED/winsxs-lab.txt" "$SHARED/handlers-ok.txt"

    echo "lab/linux: starting Windows Server ${OS} VM via dockurr/windows (KVM)"
    echo "lab/linux: watch install/boot progress in your browser at http://127.0.0.1:${VNC_PORT}"
    compose up -d

    local probe_host elapsed=0 code=""
    probe_host="$(probe_host_for_bind)"

    echo "lab/linux: waiting for IIS on http://${probe_host}:${PORT}/ and provisioning metadata (first boot takes ~10-15 min)..."
    while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://${probe_host}:${PORT}/" || true)"
        if [ "$code" = "200" ] && [ -f "$SHARED/ready.txt" ]; then
            break
        fi
        # On subsequent boots (disk already provisioned), ready.txt might not be rewritten by OEM install.bat.
        if [ "$code" = "200" ] && [ -s "$CANDIDATES" ]; then
            break
        fi
        sleep 5
        elapsed=$((elapsed + 5))
    done

    [ "$code" = "200" ] || die "IIS did not answer HTTP 200 on http://${probe_host}:${PORT}/ within ${WAIT_SECONDS}s (last HTTP '$code'); check http://127.0.0.1:${VNC_PORT} or '$0 logs'"

    if [ -f "$SHARED/handlers-ok.txt" ]; then
        echo "lab/linux: IIS handler check -> $(tr -d '\r\n' < "$SHARED/handlers-ok.txt") OK"
    fi

    if [ -f "$SHARED/system-web-version.txt" ]; then
        local version state
        version="$(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
        state="$(patch_state "$version")"
        echo "lab/linux: System.Web.dll $version -> $state"
        if [ "$state" = "patched" ]; then
            die "the Windows VM already carries the December 2026 fix; use an older ISO/LAB_OS"
        fi
    fi

    if [ -f "$SHARED/winsxs-raw.txt" ]; then
        tr -d '\r' < "$SHARED/winsxs-raw.txt" | carrier_names > "$CANDIDATES" || true
    fi
    [ -s "$CANDIDATES" ] || die "no aspnet_webadmin WinSxS candidates found in $SHARED/winsxs-raw.txt (check C:\\lab-setup.log inside the VM via http://127.0.0.1:${VNC_PORT})"

    echo "lab/linux: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS candidates written to $CANDIDATES"
    echo "lab/linux: ready on http://${probe_host}:${PORT}/. Next: $0 test"
}

cmd_test() {
    [ -s "$CANDIDATES" ] || die "no $CANDIDATES; run '$0 up' first"
    local default_host target python="${PYTHON:-python3}" cmd="${LAB_CMD-whoami}"
    default_host="$(probe_host_for_bind)"
    target="${LAB_HOST:-${default_host}:${PORT}}"
    local args=(--body --raw --scan -v --winsxs-file "$CANDIDATES")
    [ -n "$cmd" ] && args+=(--cmd "$cmd")
    echo "lab/linux: iisniper against http://$target"
    (cd "$REPO_ROOT" && "$python" iisniper.py -u "http://$target" "${args[@]}" < /dev/null)
}

cmd_status() {
    compose ps
    if [ -f "$SHARED/system-web-version.txt" ]; then
        echo "System.Web.dll: $(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
    fi
    if [ -s "$CANDIDATES" ]; then
        echo "WinSxS candidates: $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_logs() {
    compose logs -f
}

cmd_down() {
    compose down
    if [ "${1:-}" = "--purge" ]; then
        rm -rf "$STORAGE" "$SHARED" "$CANDIDATES"
        echo "lab/linux: container, VM disk, and metadata removed"
    else
        echo "lab/linux: container stopped (VM disk kept in $STORAGE; pass --purge to delete it)"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) cmd_up ;;
        test) cmd_test ;;
        status) cmd_status ;;
        logs) cmd_logs ;;
        down) cmd_down "${2:-}" ;;
        *) sed -n '2,/^$/p' "$0" | cut -c3- ;;
    esac
fi
