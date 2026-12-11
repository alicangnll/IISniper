#!/usr/bin/env bash
# NemesIIS (CVE-2026-142748) lab for macOS hosts.
#
#   lab/macos/lab.sh up       Docker mode (dockurr/windows with KVM=N; automated, slow)
#   lab/macos/lab.sh qemu     Native Homebrew QEMU mode (HVF hardware accel on Intel / ARM64)
#   lab/macos/lab.sh test     run iisniper against the running lab (Docker, QEMU, or UTM/VMware)
#   lab/macos/lab.sh status   show Docker container status and metadata
#   lab/macos/lab.sh logs     tail Docker container logs
#   lab/macos/lab.sh down     stop and remove the Docker container (--purge removes disk too)
#
# Environment variables:
#   LAB_OS=2019               Docker mode: Windows Server edition (2019, 2022, 2016; default 2019)
#   LAB_RAM=4G                RAM allocated to the VM (default 4G)
#   LAB_CPUS=2                CPU cores allocated to the VM (default 2)
#   LAB_DISK=40G              Virtual disk size (default 40G)
#   LAB_PORT=8080             Host HTTP port mapped to IIS port 80
#   LAB_BIND=127.0.0.1        Host interface to bind HTTP port on (unpatched RCE: keep local!)
#   LAB_VNC_PORT=8006         Docker mode: Web VNC viewer port on 127.0.0.1
#   LAB_RDP_PORT=3389         Docker mode: RDP port on 127.0.0.1
#   LAB_WAIT_SECONDS=3600     Docker mode: max wait time (TCG emulation takes longer on first boot)
#   LAB_ISO=/path/to/win.iso  QEMU mode: Windows ISO for first installation
#   LAB_ARCH=x86_64|arm64     QEMU mode: guest arch (default: host arch via uname -m)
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
RAM="${LAB_RAM:-4G}"
CPUS="${LAB_CPUS:-1}"
DISK="${LAB_DISK:-40G}"
PORT="${LAB_PORT:-8080}"
BIND="${LAB_BIND:-127.0.0.1}"
VNC_PORT="${LAB_VNC_PORT:-8006}"
RDP_PORT="${LAB_RDP_PORT:-3389}"
WAIT_SECONDS="${LAB_WAIT_SECONDS:-3600}"

die() { echo "lab/macos: $*" >&2; exit 1; }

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

need_macos() {
    [ "$(uname -s)" = "Darwin" ] || die "this script is for macOS hosts (detected $(uname -s)); use lab/linux/lab.sh on Linux or lab/lab.sh on Windows"
}

need_docker() {
    need_macos
    command -v docker >/dev/null 2>&1 || die "docker not found (install Docker Desktop, OrbStack, or Colima)"
    docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon"
}

port_in_use() {
    local port="$1"
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    else
        return 1
    fi
}

pick_free_port() {
    local port="$1"
    local max=$((port + 100))
    while [ "$port" -le "$max" ]; do
        if ! port_in_use "$port"; then
            echo "$port"
            return 0
        fi
        port=$((port + 1))
    done
    return 1
}

container_running() {
    [ -n "$(docker ps -q --filter name='^/iisniper-lab-macos$' --filter status=running 2>/dev/null || true)" ]
}

container_mapped_port() {
    docker port iisniper-lab-macos "$1" 2>/dev/null | head -n 1 | awk -F: '{print $NF}'
}

resolve_port() {
    local name="$1" env_val="$2" current="$3"
    if ! port_in_use "$current"; then
        echo "$current"
        return 0
    fi
    if [ -n "$env_val" ]; then
        local owner
        owner="$(lsof -nP -iTCP:"$current" -sTCP:LISTEN 2>/dev/null | awk 'NR==2 {print $1 " (pid " $2 ")"}')"
        die "port $current ($name) is already in use${owner:+ by $owner}; choose another with ${name}=<port>"
    fi
    local next
    next="$(pick_free_port $((current + 1)))" || die "could not find a free port near $current for $name"
    echo "lab/macos: port $current ($name) is already in use; using $next instead" >&2
    echo "$next"
}

cmd_up() {
    need_docker
    mkdir -p "$SHARED" "$STORAGE"
    rm -f "$SHARED/ready.txt" "$SHARED/system-web-version.txt" "$SHARED/winsxs-raw.txt" "$SHARED/winsxs-lab.txt" "$SHARED/handlers-ok.txt"

    if container_running; then
        local mapped
        if [ -z "${LAB_PORT:-}" ]; then
            mapped="$(container_mapped_port 80/tcp)"
            [ -n "$mapped" ] && PORT="$mapped"
        fi
        if [ -z "${LAB_VNC_PORT:-}" ]; then
            mapped="$(container_mapped_port 8006/tcp)"
            [ -n "$mapped" ] && VNC_PORT="$mapped"
        fi
        if [ -z "${LAB_RDP_PORT:-}" ]; then
            mapped="$(container_mapped_port 3389/tcp)"
            [ -n "$mapped" ] && RDP_PORT="$mapped"
        fi
    else
        PORT="$(resolve_port LAB_PORT "${LAB_PORT:-}" "$PORT")"
        VNC_PORT="$(resolve_port LAB_VNC_PORT "${LAB_VNC_PORT:-}" "$VNC_PORT")"
        RDP_PORT="$(resolve_port LAB_RDP_PORT "${LAB_RDP_PORT:-}" "$RDP_PORT")"
    fi
    export LAB_PORT="$PORT" LAB_VNC_PORT="$VNC_PORT" LAB_RDP_PORT="$RDP_PORT"

    echo "lab/macos: starting Windows Server ${OS} via dockurr/windows (KVM=N software emulation)"
    echo "lab/macos: note: macOS Docker has no /dev/kvm, so first install is slow; for fast HVF acceleration use '$0 qemu' or UTM/VMware Fusion (see lab/macos/README.md)"
    echo "lab/macos: HTTP -> http://$(probe_host_for_bind):${PORT} | Web VNC -> http://127.0.0.1:${VNC_PORT}"
    compose up -d

    local probe_host elapsed=0 code=""
    probe_host="$(probe_host_for_bind)"

    echo "lab/macos: waiting for IIS on http://${probe_host}:${PORT}/ and provisioning metadata..."
    while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://${probe_host}:${PORT}/" || true)"
        if [ "$code" = "200" ] && [ -f "$SHARED/ready.txt" ]; then
            break
        fi
        if [ "$code" = "200" ] && [ -s "$CANDIDATES" ]; then
            break
        fi
        sleep 10
        elapsed=$((elapsed + 10))
    done

    [ "$code" = "200" ] || die "IIS did not answer HTTP 200 on http://${probe_host}:${PORT}/ within ${WAIT_SECONDS}s (last HTTP '$code'); check http://127.0.0.1:${VNC_PORT} or '$0 logs'"

    if [ -f "$SHARED/handlers-ok.txt" ]; then
        echo "lab/macos: IIS handler check -> $(tr -d '\r\n' < "$SHARED/handlers-ok.txt") OK"
    fi

    if [ -f "$SHARED/system-web-version.txt" ]; then
        local version state
        version="$(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
        state="$(patch_state "$version")"
        echo "lab/macos: System.Web.dll $version -> $state"
        if [ "$state" = "patched" ]; then
            die "the Windows VM already carries the December 2026 fix; use an older ISO/LAB_OS"
        fi
    fi

    if [ -f "$SHARED/winsxs-raw.txt" ]; then
        tr -d '\r' < "$SHARED/winsxs-raw.txt" | carrier_names > "$CANDIDATES" || true
    fi
    [ -s "$CANDIDATES" ] || die "no aspnet_webadmin WinSxS candidates found in $SHARED/winsxs-raw.txt (check C:\\lab-setup.log inside the VM via http://127.0.0.1:${VNC_PORT})"

    echo "lab/macos: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS candidates written to $CANDIDATES"
    echo "lab/macos: ready on http://${probe_host}:${PORT}/. Next: $0 test"
}

build_oem_disk() {
    local img="$STORAGE/oem.img"
    rm -f "$img"
    dd if=/dev/zero of="$img" bs=1m count=4 >/dev/null 2>&1
    newfs_msdos -F 16 -v LABOEM "$img" >/dev/null 2>&1
    local mount_out dev mnt
    mount_out="$(hdiutil attach -nobrowse "$img")"
    dev="$(echo "$mount_out" | awk 'NR==1 {print $1}')"
    mnt="$(echo "$mount_out" | awk -F'\t' '{print $NF}' | tr -d '\r' | tail -n 1)"
    cp "$HERE/oem/install.bat" "$HERE/oem/setup.ps1" "$mnt/"
    hdiutil detach "$dev" >/dev/null
    echo "$img"
}

cmd_qemu() {
    need_macos
    mkdir -p "$STORAGE"

    local host_arch guest_arch disk oem_img iso="${LAB_ISO:-}"
    host_arch="$(uname -m)"
    guest_arch="${LAB_ARCH:-$host_arch}"
    disk="$STORAGE/windows-qemu-${guest_arch}.qcow2"

    if [ ! -f "$disk" ]; then
        [ -n "$iso" ] || die "first boot requires LAB_ISO=/path/to/windows.iso (Windows Server 2019/2022 x64 or Windows 11 ARM64 pre-Dec 2026)"
        [ -f "$iso" ] || die "ISO not found: $iso"
        command -v qemu-img >/dev/null 2>&1 || die "qemu-img not found (install with: brew install qemu)"
        qemu-img create -f qcow2 "$disk" "$DISK"
    fi

    oem_img="$(build_oem_disk)"
    PORT="$(resolve_port LAB_PORT "${LAB_PORT:-}" "$PORT")"
    local net_args="user,id=net0,hostfwd=tcp:${BIND}:${PORT}-:80"
    local iso_args=()
    if [ -n "$iso" ]; then
        [ -f "$iso" ] || die "ISO not found: $iso"
        iso_args=(-cdrom "$iso" -boot d)
    fi

    echo "lab/macos: launching QEMU (host=$host_arch, guest=$guest_arch, http=${BIND}:${PORT} -> guest:80)"
    echo "lab/macos: once Windows boots, run 'install.bat' or 'setup.ps1' from the LABOEM drive, then copy C:\\lab-meta\\winsxs-lab.txt to $CANDIDATES"

    if [ "$guest_arch" = "arm64" ] || [ "$guest_arch" = "aarch64" ]; then
        command -v qemu-system-aarch64 >/dev/null 2>&1 || die "qemu-system-aarch64 not found (install with: brew install qemu)"
        local fw=""
        for p in /opt/homebrew/share/qemu/edk2-aarch64-code.fd /usr/local/share/qemu/edk2-aarch64-code.fd; do
            [ -f "$p" ] && fw="$p" && break
        done
        [ -n "$fw" ] || die "edk2-aarch64-code.fd not found; install qemu via Homebrew"
        local accel_args=(-accel tcg,thread=multi -cpu max)
        if [ "$host_arch" = "arm64" ]; then
            accel_args=(-accel hvf -cpu host)
        fi
        exec qemu-system-aarch64 \
            -name "iisniper-lab-macos" \
            -M virt,highmem=on \
            "${accel_args[@]}" \
            -m "$RAM" \
            -smp "$CPUS" \
            -bios "$fw" \
            -device qemu-xhci -device usb-kbd -device usb-tablet \
            -device ramfb \
            -drive "file=$disk,format=qcow2,if=none,id=hd0" \
            -device virtio-blk-pci,drive=hd0 \
            -drive "file=$oem_img,format=raw,if=none,id=oem0,readonly=on" \
            -device usb-storage,drive=oem0 \
            ${iso_args[@]+"${iso_args[@]}"} \
            -netdev "$net_args" \
            -device virtio-net-pci,netdev=net0 \
            -display cocoa
    else
        command -v qemu-system-x86_64 >/dev/null 2>&1 || die "qemu-system-x86_64 not found (install with: brew install qemu)"
        local accel_args=(-accel tcg,thread=multi -cpu max)
        if [ "$host_arch" = "x86_64" ]; then
            accel_args=(-accel hvf -cpu host)
        fi
        exec qemu-system-x86_64 \
            -name "iisniper-lab-macos" \
            -machine q35 \
            "${accel_args[@]}" \
            -m "$RAM" \
            -smp "$CPUS" \
            -drive "file=$disk,format=qcow2,if=ide" \
            -drive "file=$oem_img,format=raw,if=ide,readonly=on" \
            ${iso_args[@]+"${iso_args[@]}"} \
            -netdev "$net_args" \
            -device e1000,netdev=net0 \
            -display cocoa
    fi
}

cmd_test() {
    [ -s "$CANDIDATES" ] || die "no $CANDIDATES; run '$0 up' first (or copy C:\\lab-meta\\winsxs-lab.txt from your QEMU/UTM VM to $CANDIDATES)"
    if [ -z "${LAB_HOST:-}" ] && [ -z "${LAB_PORT:-}" ] && command -v docker >/dev/null 2>&1 && container_running; then
        local mapped
        mapped="$(container_mapped_port 80/tcp)"
        [ -n "$mapped" ] && PORT="$mapped"
    fi
    local default_host target python="${PYTHON:-python3}" cmd="${LAB_CMD-whoami}"
    default_host="$(probe_host_for_bind)"
    target="${LAB_HOST:-${default_host}:${PORT}}"
    local args=(--body --raw --scan -v --winsxs-file "$CANDIDATES")
    [ -n "$cmd" ] && args+=(--cmd "$cmd")
    echo "lab/macos: iisniper against http://$target"
    (cd "$REPO_ROOT" && "$python" iisniper.py -u "http://$target" "${args[@]}" < /dev/null)
}

cmd_status() {
    need_docker
    compose ps
    if [ -f "$SHARED/system-web-version.txt" ]; then
        echo "System.Web.dll: $(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
    fi
    if [ -s "$CANDIDATES" ]; then
        echo "WinSxS candidates: $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_logs() {
    need_docker
    compose logs -f
}

cmd_down() {
    need_docker
    compose down
    if [ "${1:-}" = "--purge" ]; then
        rm -rf "$STORAGE" "$SHARED" "$CANDIDATES"
        echo "lab/macos: container, VM disk, and metadata removed"
    else
        echo "lab/macos: container stopped (VM disk kept in $STORAGE; pass --purge to delete it)"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) cmd_up ;;
        qemu) cmd_qemu ;;
        test) cmd_test ;;
        status) cmd_status ;;
        logs) cmd_logs ;;
        down) cmd_down "${2:-}" ;;
        *) sed -n '2,/^$/p' "$0" | cut -c3- ;;
    esac
fi
