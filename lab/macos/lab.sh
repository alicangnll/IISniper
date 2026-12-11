#!/usr/bin/env bash
# NemesIIS (CVE-2026-142748) lab for macOS hosts.
#
#   lab/macos/lab.sh up         Start lab VM (default: native Homebrew QEMU; set LAB_BACKEND=docker for Docker)
#   lab/macos/lab.sh qemu       Start lab VM via native Homebrew QEMU (alias for LAB_BACKEND=qemu up)
#   lab/macos/lab.sh docker-up  Start lab VM via Docker (dockurr/windows, KVM=N; auto-downloads Server 2025)
#   lab/macos/lab.sh provision  Provision IIS/ASP.NET 4.x and clean up autologon over WinRM (requires LAB_PASS)
#   lab/macos/lab.sh check      Verify lab state against lab/LAB.md section 4 (System.Web.dll, WinSxS, web.config, HTTP 200)
#   lab/macos/lab.sh test       Run iisniper against the running lab (QEMU, Docker, or UTM/VMware)
#   lab/macos/lab.sh status     Show QEMU/Docker VM status, ports, and metadata
#   lab/macos/lab.sh logs       Tail QEMU or Docker VM logs
#   lab/macos/lab.sh down       Stop running QEMU/Docker VM (--purge removes disk and metadata too)
#
# Environment variables:
#   LAB_BACKEND=qemu          Backend for `up`: qemu (default, native macOS) or docker (dockurr/windows)
#   LAB_OS=2025               Windows Server edition to auto-download (2025, 2022, 2019, 2016; default 2025)
#   LAB_ISO=/path/to/win.iso  QEMU mode: local Windows ISO (if omitted, auto-downloads Windows Server LAB_OS Evaluation ISO)
#   LAB_ISO_URL=https://...   QEMU mode: override automatic ISO download URL
#   LAB_PASS='LabPass123!'    Unattended install / WinRM Administrator password (no |, &, or \; default LabPass123!)
#   LAB_RAM=4G                RAM allocated to the VM (default 4G)
#   LAB_CPUS=4                CPU cores allocated to the VM (default: 4 in QEMU, 1 in Docker)
#   LAB_DISK=60G              Virtual disk size for fresh QEMU/Docker images (default 60G per lab/LAB.md)
#   LAB_PORT=8080             Host HTTP port mapped to IIS port 80 (auto-picks next free port if busy)
#   LAB_BIND=0.0.0.0          Host interface to bind HTTP port on (set 127.0.0.1 to restrict to localhost)
#   LAB_WINRM_PORT=15997      Host WinRM port mapped to guest TCP 5985 in QEMU mode
#   LAB_RDP_PORT=3389         Host RDP port on 127.0.0.1 (auto-picks next free port if busy)
#   LAB_VNC_PORT=5900         Host VNC port on 127.0.0.1 (QEMU default: 5900; Docker Web VNC default: 8006)
#   LAB_RESTRICT=off          QEMU user-net restrict=on|off (auto 'on' during unattended ISO install, 'off' at runtime for 10.0.2.2)
#   LAB_DISPLAY=cocoa         QEMU display: cocoa (native window, default), vnc (headless), or none
#   LAB_WAIT_SECONDS=600      Max seconds to wait for IIS HTTP 200 / WinRM 405 (0 = return immediately)
#   LAB_IMAGE_INDEX=2         Unattended ISO image index (2 = Server 2025 Standard Desktop, 3 = Datacenter Core)
#   LAB_COMPUTERNAME=WS2025LAB Computer name for Autounattend.xml
#   LAB_ARCH=arm64|x86_64     QEMU mode: guest arch (auto-detected from existing disk or host uname -m)
#   LAB_DISK_IMAGE=/path/img  QEMU mode: explicit disk image path (overrides auto-detection)
#   LAB_HOST=host:port        Target for `test` (default: BIND:PORT or 127.0.0.1:PORT)
#   LAB_CMD="whoami"          Command that `test` runs after a successful check (default whoami)
#   PYTHON=python3            Python interpreter used by `provision` / `check` / `test`

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
COMPOSE_FILE="$HERE/docker-compose.yml"
SHARED="$HERE/shared"
STORAGE="$HERE/storage"
CANDIDATES="$HERE/winsxs-lab.txt"

QEMU_PID_FILE="$STORAGE/qemu.pid"
QEMU_ENV_FILE="$STORAGE/qemu.env"
QEMU_LOG_FILE="$STORAGE/qemu.log"
QEMU_BIOS_MARKER="$STORAGE/qemu.bios"
QEMU_MON_SOCK="/tmp/iisniper-lab-macos-mon.sock"
AUTOUNATTEND_TPL="$REPO_ROOT/lab/Autounattend.xml"
LAB_SCRIPTS_DIR="$REPO_ROOT/lab/scripts"

BACKEND="${LAB_BACKEND:-qemu}"
OS="${LAB_OS:-2025}"
RAM="${LAB_RAM:-4G}"
DISK="${LAB_DISK:-60G}"
PORT="${LAB_PORT:-8080}"
BIND="${LAB_BIND:-0.0.0.0}"
WINRM_PORT="${LAB_WINRM_PORT:-15997}"
RDP_PORT="${LAB_RDP_PORT:-3389}"
DISPLAY_MODE="${LAB_DISPLAY:-cocoa}"
IMAGE_INDEX="${LAB_IMAGE_INDEX:-2}"
COMPUTERNAME="${LAB_COMPUTERNAME:-WS2025LAB}"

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
    [ "$(uname -s)" = "Darwin" ] || die "this script is for macOS hosts (detected $(uname -s)); use lab/linux/lab.sh on Linux or lab/windows/lab.ps1 on Windows"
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
    command -v docker >/dev/null 2>&1 && [ -n "$(docker ps -q --filter name='^/iisniper-lab-macos$' --filter status=running 2>/dev/null || true)" ]
}

container_exists() {
    command -v docker >/dev/null 2>&1 && [ -n "$(docker ps -aq --filter name='^/iisniper-lab-macos$' 2>/dev/null || true)" ]
}

container_mapped_port() {
    docker port iisniper-lab-macos "$1" 2>/dev/null | head -n 1 | awk -F: '{print $NF}'
}

qemu_pid() {
    [ -f "$QEMU_PID_FILE" ] || return 1
    local pid
    pid="$(tr -d ' \r\n' < "$QEMU_PID_FILE")"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && echo "$pid"
}

qemu_running() {
    qemu_pid >/dev/null 2>&1
}

qemu_env_get() {
    local key="$1"
    [ -f "$QEMU_ENV_FILE" ] || return 1
    awk -F= -v k="$key" '$1 == k { print substr($0, index($0, "=") + 1); exit }' "$QEMU_ENV_FILE"
}

qemu_monitor_cmd() {
    local cmd="$1"
    [ -S "$QEMU_MON_SOCK" ] || return 1
    printf '%s\n' "$cmd" | nc -w 2 -U "$QEMU_MON_SOCK" >/dev/null 2>&1 || true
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

find_qemu_fw() {
    local name="$1"
    for p in "/opt/homebrew/share/qemu/$name" "/usr/local/share/qemu/$name"; do
        [ -f "$p" ] && echo "$p" && return 0
    done
    return 1
}

build_oem_disk() {
    local img="$STORAGE/oem.iso"
    rm -f "$img" "$STORAGE/oem.img"
    hdiutil makehybrid -iso -joliet -default-volume-name LABOEM -o "$img" "$HERE/oem" >/dev/null 2>&1
    echo "$img"
}

iso_download_url() {
    if [ -n "${LAB_ISO_URL:-}" ]; then
        echo "$LAB_ISO_URL"
        return 0
    fi
    case "$OS" in
        2025) echo "https://go.microsoft.com/fwlink/?linkid=2293312" ;;
        2022) echo "https://go.microsoft.com/fwlink/?linkid=2195280" ;;
        2019) echo "https://go.microsoft.com/fwlink/?linkid=2195167" ;;
        2016) echo "https://go.microsoft.com/fwlink/?linkid=2195174" ;;
        *) die "unsupported LAB_OS='$OS' for automatic ISO download (expected: 2025, 2022, 2019, 2016, or set LAB_ISO / LAB_ISO_URL)" ;;
    esac
}

ensure_windows_iso() {
    local iso_dir="$STORAGE/iso"
    local iso_path="$iso_dir/win${OS}-eval.iso"
    local iso_part="${iso_path}.part"
    if [ -s "$iso_path" ]; then
        echo "lab/macos: using cached Windows Server ${OS} ISO -> $iso_path" >&2
        echo "$iso_path"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || die "curl not found (needed to download Windows Server ${OS} ISO)"
    mkdir -p "$iso_dir"
    local url
    url="$(iso_download_url)"
    echo "lab/macos: downloading Windows Server ${OS} Evaluation ISO from Microsoft..." >&2
    echo "lab/macos: URL  -> $url" >&2
    echo "lab/macos: dest -> $iso_path" >&2
    curl -fL --retry 3 --retry-delay 5 -C - --progress-bar -o "$iso_part" "$url" \
        || die "failed to download Windows Server ${OS} ISO from $url (re-run to resume, or set LAB_ISO=/path/to/file.iso)"
    mv "$iso_part" "$iso_path"
    echo "$iso_path"
}

build_unattend_iso() {
    local pass="$1"
    [ -f "$AUTOUNATTEND_TPL" ] || die "Autounattend.xml template not found at $AUTOUNATTEND_TPL"
    if [[ "$pass" == *"|"* || "$pass" == *"&"* || "$pass" == *"\\"* ]]; then
        die "LAB_PASS cannot contain '|', '&', or '\\' (per lab/LAB.md)"
    fi
    local staging="$STORAGE/unattend"
    local img="$STORAGE/unattend.iso"
    rm -rf "$staging" "$img"
    mkdir -p "$staging"
    sed -e "s|@@PASSWORD@@|${pass}|g" \
        -e "s|@@COMPUTERNAME@@|${COMPUTERNAME}|g" \
        -e "s|@@IMAGEINDEX@@|${IMAGE_INDEX}|g" \
        "$AUTOUNATTEND_TPL" > "$staging/Autounattend.xml"
    chmod 600 "$staging/Autounattend.xml"
    hdiutil makehybrid -iso -joliet -default-volume-name UNATTEND -o "$img" "$staging" >/dev/null 2>&1
    chmod 600 "$img"
    echo "$img"
}

wait_for_winrm_qemu() {
    local wait_secs="$1" winrm_port="$2"
    local elapsed=0 code=""
    if [ "$wait_secs" -le 0 ]; then
        return 0
    fi
    echo "lab/macos: waiting for WinRM on http://127.0.0.1:${winrm_port}/wsman (HTTP 405 = ready, timeout ${wait_secs}s)..."
    while [ "$elapsed" -lt "$wait_secs" ]; do
        if ! qemu_running; then
            echo "lab/macos: QEMU exited while waiting for WinRM. Last log lines:" >&2
            tail -n 30 "$QEMU_LOG_FILE" >&2 || true
            return 1
        fi
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${winrm_port}/wsman" || true)"
        if [ "$code" = "405" ]; then
            echo "lab/macos: WinRM is ready (HTTP 405). Next: LAB_PASS='<password>' $0 provision"
            return 0
        fi
        sleep 10
        elapsed=$((elapsed + 10))
    done
    echo "lab/macos: WinRM did not return HTTP 405 within ${wait_secs}s (last HTTP '$code'); VM is still running (pid $(qemu_pid || echo '?'))."
    return 0
}

wait_for_iis_qemu() {
    local wait_secs="$1" probe_host="$2" http_port="$3"
    local elapsed=0 code=""
    if [ "$wait_secs" -le 0 ]; then
        return 0
    fi
    echo "lab/macos: waiting for IIS on http://${probe_host}:${http_port}/ (timeout ${wait_secs}s; set LAB_WAIT_SECONDS=0 to skip wait)..."
    while [ "$elapsed" -lt "$wait_secs" ]; do
        if ! qemu_running; then
            echo "lab/macos: QEMU exited while waiting for IIS. Last log lines:" >&2
            tail -n 30 "$QEMU_LOG_FILE" >&2 || true
            return 1
        fi
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://${probe_host}:${http_port}/" || true)"
        if [ "$code" = "200" ]; then
            echo "lab/macos: IIS is responding HTTP 200 on http://${probe_host}:${http_port}/"
            return 0
        fi
        sleep 5
        elapsed=$((elapsed + 5))
    done
    echo "lab/macos: IIS did not answer HTTP 200 within ${wait_secs}s (last HTTP '$code'); VM is still running (pid $(qemu_pid || echo '?'))."
    echo "lab/macos: check VM window/VNC or run '$0 status' / '$0 logs'."
    return 0
}

cmd_qemu_up() {
    need_macos
    mkdir -p "$STORAGE" "$SHARED"

    local wait_secs="${LAB_WAIT_SECONDS:-600}"
    local probe_host
    probe_host="$(probe_host_for_bind)"

    if container_running; then
        die "Docker container 'iisniper-lab-macos' is running and holds storage/data.img; stop it first with '$0 down'"
    fi

    if qemu_running; then
        local existing_pid existing_port existing_rdp existing_vnc existing_disp
        existing_pid="$(qemu_pid)"
        existing_port="$(qemu_env_get PORT || echo "$PORT")"
        existing_rdp="$(qemu_env_get RDP_PORT || echo "$RDP_PORT")"
        existing_vnc="$(qemu_env_get VNC_PORT || echo "")"
        existing_disp="$(qemu_env_get DISPLAY || echo "$DISPLAY_MODE")"
        echo "lab/macos: QEMU VM is already running (pid $existing_pid, display=$existing_disp)"
        echo "lab/macos: HTTP -> http://${probe_host}:${existing_port} | RDP -> 127.0.0.1:${existing_rdp}${existing_vnc:+ | VNC -> 127.0.0.1:${existing_vnc}}"
        wait_for_iis_qemu "$wait_secs" "$probe_host" "$existing_port"
        return 0
    fi

    local host_arch host_cpus default_cpus cpus guest_arch disk_mode disk oem_img iso="${LAB_ISO:-}"
    host_arch="$(uname -m)"
    host_cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
    default_cpus=4
    [ "$host_cpus" -lt 4 ] && default_cpus="$host_cpus"
    cpus="${LAB_CPUS:-$default_cpus}"

    # Decide which disk image and guest architecture to launch.
    local unattend_iso="" bios_mode=0 server_disk="$STORAGE/server${OS}.qcow2"
    if [ -n "${LAB_DISK_IMAGE:-}" ]; then
        disk="$LAB_DISK_IMAGE"
        [ -f "$disk" ] || die "LAB_DISK_IMAGE not found: $disk"
        guest_arch="${LAB_ARCH:-x86_64}"
        if [[ "$disk" == *.raw || "$disk" == *.img ]]; then
            disk_mode="raw-virtio"
        else
            disk_mode="qcow2"
        fi
    elif [ -z "$iso" ] && [ -f "$server_disk" ]; then
        disk="$server_disk"
        guest_arch="x86_64"
        disk_mode="bios-unattend"
        bios_mode=1
    elif [ -z "$iso" ] && [ -f "$STORAGE/server2025.qcow2" ]; then
        disk="$STORAGE/server2025.qcow2"
        guest_arch="x86_64"
        disk_mode="bios-unattend"
        bios_mode=1
    elif [ -z "$iso" ] && { [ -z "${LAB_ARCH:-}" ] || [ "${LAB_ARCH:-}" = "x86_64" ] || [ "${LAB_ARCH:-}" = "amd64" ]; } && [ -f "$STORAGE/data.img" ]; then
        disk="$STORAGE/data.img"
        guest_arch="x86_64"
        disk_mode="raw-virtio"
    else
        if [ -z "$iso" ] && { [ -z "${LAB_ARCH:-}" ] || [ "${LAB_ARCH:-}" = "x86_64" ] || [ "${LAB_ARCH:-}" = "amd64" ]; }; then
            iso="$(ensure_windows_iso)"
            if [ -z "${LAB_PASS:-}" ]; then
                LAB_PASS="LabPass123!"
                echo "lab/macos: LAB_PASS not set; using default '$LAB_PASS' for unattended install (override with LAB_PASS=...)"
            fi
        fi
        if [ -n "$iso" ] && [ -n "${LAB_PASS:-}" ] && { [ -z "${LAB_ARCH:-}" ] || [ "${LAB_ARCH:-}" = "x86_64" ] || [ "${LAB_ARCH:-}" = "amd64" ]; }; then
            guest_arch="x86_64"
            disk="$server_disk"
            disk_mode="bios-unattend"
            bios_mode=1
        else
            guest_arch="${LAB_ARCH:-$host_arch}"
            disk="$STORAGE/windows-qemu-${guest_arch}.qcow2"
            disk_mode="qcow2"
        fi
        if [ ! -f "$disk" ]; then
            if [ -z "$iso" ]; then
                die "no VM disk found in $STORAGE for arch '$guest_arch'. Pass LAB_ISO=/path/to/Win11_ARM64.iso $0 qemu (or omit LAB_ARCH to auto-download Windows Server ${OS} x64)."
            fi
            [ -f "$iso" ] || die "ISO not found: $iso"
            command -v qemu-img >/dev/null 2>&1 || die "qemu-img not found (install with: brew install qemu)"
            qemu-img create -f qcow2 "$disk" "$DISK"
        fi
    fi

    if [ -f "$QEMU_BIOS_MARKER" ] && [ "$disk_mode" = "qcow2" ]; then
        disk_mode="bios-unattend"
        bios_mode=1
    fi

    PORT="$(resolve_port LAB_PORT "${LAB_PORT:-}" "$PORT")"
    WINRM_PORT="$(resolve_port LAB_WINRM_PORT "${LAB_WINRM_PORT:-}" "$WINRM_PORT")"
    RDP_PORT="$(resolve_port LAB_RDP_PORT "${LAB_RDP_PORT:-}" "$RDP_PORT")"

    local restrict_mode="${LAB_RESTRICT:-}"
    if [ -z "$restrict_mode" ]; then
        if [ -n "$iso" ] && [ "$bios_mode" -eq 1 ]; then
            # Keep machine off internet during install (per lab/LAB.md section 2).
            restrict_mode="on"
        else
            # Allow guest -> host gateway (10.0.2.2) at runtime (per lab/LAB.md section 3).
            restrict_mode="off"
        fi
    fi

    local vnc_port="" vnc_disp=""
    local display_args=()
    case "$DISPLAY_MODE" in
        cocoa)
            display_args=(-display cocoa,zoom-to-fit=on)
            ;;
        vnc)
            vnc_port="${LAB_VNC_PORT:-5900}"
            vnc_port="$(resolve_port LAB_VNC_PORT "${LAB_VNC_PORT:-}" "$vnc_port")"
            [ "$vnc_port" -ge 5900 ] || die "LAB_VNC_PORT must be >= 5900 for QEMU VNC (got $vnc_port)"
            vnc_disp=$((vnc_port - 5900))
            display_args=(-display "vnc=127.0.0.1:${vnc_disp}")
            ;;
        none)
            display_args=(-display none)
            ;;
        *)
            die "invalid LAB_DISPLAY='$DISPLAY_MODE' (expected: cocoa, vnc, or none)"
            ;;
    esac

    oem_img="$(build_oem_disk)"
    if [ -n "$iso" ] && [ -n "${LAB_PASS:-}" ] && [ "$bios_mode" -eq 1 ]; then
        unattend_iso="$(build_unattend_iso "$LAB_PASS")"
    fi
    rm -f "$QEMU_MON_SOCK"

    local net_args="user,id=net0,hostfwd=tcp:${BIND}:${PORT}-:80,hostfwd=tcp:127.0.0.1:${WINRM_PORT}-:5985,hostfwd=tcp:127.0.0.1:${RDP_PORT}-:3389"
    if [ "$restrict_mode" = "on" ]; then
        net_args="user,id=net0,restrict=on,hostfwd=tcp:${BIND}:${PORT}-:80,hostfwd=tcp:127.0.0.1:${WINRM_PORT}-:5985,hostfwd=tcp:127.0.0.1:${RDP_PORT}-:3389"
    fi
    local qemu_cmd=()

    if [ "$guest_arch" = "arm64" ] || [ "$guest_arch" = "aarch64" ]; then
        command -v qemu-system-aarch64 >/dev/null 2>&1 || die "qemu-system-aarch64 not found (install with: brew install qemu)"
        local fw_code fw_vars
        fw_code="$(find_qemu_fw edk2-aarch64-code.fd)" || die "edk2-aarch64-code.fd not found; install qemu via Homebrew"
        fw_vars="$STORAGE/edk2-aarch64-vars.fd"
        if [ ! -f "$fw_vars" ]; then
            dd if=/dev/zero of="$fw_vars" bs=1m count=64 >/dev/null 2>&1
        fi
        local accel_args=(-accel tcg,thread=multi -cpu max)
        if [ "$host_arch" = "arm64" ]; then
            accel_args=(-accel hvf -cpu host)
        fi
        qemu_cmd=(
            qemu-system-aarch64
            -name "iisniper-lab-macos"
            -M virt,highmem=on
            "${accel_args[@]}"
            -m "$RAM"
            -smp "$cpus"
            -drive "file=$fw_code,if=pflash,format=raw,readonly=on"
            -drive "file=$fw_vars,if=pflash,format=raw"
            -device qemu-xhci,id=xhci
            -device usb-kbd
            -device usb-tablet
            -device ramfb
            -drive "file=$disk,format=qcow2,if=none,id=hd0,cache=writeback,aio=threads"
            -device virtio-blk-pci,drive=hd0
            -drive "file=$oem_img,media=cdrom,format=raw,if=none,id=oem0,readonly=on"
            -device usb-storage,drive=oem0
            -object rng-random,id=objrng0,filename=/dev/urandom
            -device virtio-rng-pci,rng=objrng0,id=rng0
            -netdev "$net_args"
            -device virtio-net-pci,netdev=net0
            -monitor "unix:${QEMU_MON_SOCK},server=on,wait=off,nodelay=on"
            -pidfile "$QEMU_PID_FILE"
            "${display_args[@]}"
        )
        if [ -n "$iso" ]; then
            [ -f "$iso" ] || die "ISO not found: $iso"
            qemu_cmd+=(
                -drive "file=$iso,media=cdrom,if=none,id=cd0,readonly=on"
                -device usb-storage,drive=cd0,bootindex=1
            )
        fi
    else
        command -v qemu-system-x86_64 >/dev/null 2>&1 || die "qemu-system-x86_64 not found (install with: brew install qemu)"
        local fw_code fw_vars
        if [ "$disk_mode" = "raw-virtio" ]; then
            if [ -f "$STORAGE/windows.rom" ]; then
                fw_code="$STORAGE/windows.rom"
            else
                fw_code="$(find_qemu_fw edk2-x86_64-code.fd)" || die "edk2-x86_64-code.fd not found; install qemu via Homebrew"
            fi
            fw_vars="$STORAGE/windows.vars"
            if [ ! -f "$fw_vars" ]; then
                local vars_tpl
                vars_tpl="$(find_qemu_fw edk2-i386-vars.fd)" || die "edk2-i386-vars.fd not found; install qemu via Homebrew"
                cp "$vars_tpl" "$fw_vars"
            fi

            local mac="02:06:DC:62:E4:5F"
            if [ -f "$STORAGE/windows.mac" ]; then
                mac="$(tr -d ' \r\n' < "$STORAGE/windows.mac")"
            fi

            local accel_args=(-accel tcg,thread=multi -cpu "Skylake-Client-v4,l3-cache=on,+hypervisor,vmx=off,-pcid,-tsc-deadline,-invpcid,-spec-ctrl,-xsavec,-xsaves")
            if [ "$host_arch" = "x86_64" ]; then
                accel_args=(-accel hvf -cpu host)
            fi

            qemu_cmd=(
                qemu-system-x86_64
                -nodefaults
                -name "iisniper-lab-macos"
                -machine "type=q35,smm=off,graphics=off,vmport=off,hpet=off"
                "${accel_args[@]}"
                -smp "${cpus},sockets=1,dies=1,cores=${cpus},threads=1"
                -m "$RAM"
                -device virtio-vga
                -device qemu-xhci,id=xhci,p2=7,p3=7
                -device usb-kbd
                -device usb-tablet
                -netdev "$net_args"
                -device "virtio-net-pci,id=net0,netdev=net0,romfile=,mac=${mac}"
                -object iothread,id=io2
                -drive "file=$disk,id=data3,format=raw,cache=writeback,aio=threads,discard=unmap,detect-zeroes=on,if=none"
                -device virtio-scsi-pci,id=data3,bus=pcie.0,addr=0xa,iothread=io2,hotplug=off
                -device scsi-hd,drive=data3,bus=data3.0,channel=0,scsi-id=0,lun=0,rotation_rate=1,bootindex=3
                -drive "file=$oem_img,media=cdrom,format=raw,if=none,id=oem0,readonly=on"
                -device usb-storage,drive=oem0
                -rtc base=localtime
                -global ICH9-LPC.disable_s3=1
                -global ICH9-LPC.disable_s4=1
                -drive "file=$fw_code,if=pflash,unit=0,format=raw,readonly=on"
                -drive "file=$fw_vars,if=pflash,unit=1,format=raw"
                -object rng-random,id=objrng0,filename=/dev/urandom
                -device virtio-rng-pci,rng=objrng0,id=rng0,bus=pcie.0
                -fw_cfg name=opt/org.tianocore/UninstallMemAttrProtocol,string=y
                -monitor "unix:${QEMU_MON_SOCK},server=on,wait=off,nodelay=on"
                -pidfile "$QEMU_PID_FILE"
                "${display_args[@]}"
            )
            if [ -n "$iso" ]; then
                [ -f "$iso" ] || die "ISO not found: $iso"
                qemu_cmd+=(
                    -drive "file=$iso,media=cdrom,if=none,id=cd0,readonly=on"
                    -device ide-cd,drive=cd0,bootindex=1
                )
            fi
        elif [ "$disk_mode" = "bios-unattend" ]; then
            # BIOS + MBR + IDE + e1000 layout matching lab/LAB.md section 2 & 3.
            local accel_args=(-accel tcg,thread=multi -cpu max)
            if [ "$host_arch" = "x86_64" ]; then
                accel_args=(-accel hvf -cpu host)
            fi

            qemu_cmd=(
                qemu-system-x86_64
                -name "iisniper-lab-macos"
                -machine pc
                "${accel_args[@]}"
                -m "$RAM"
                -smp "$cpus"
                -drive "file=$disk,if=ide,index=0,media=disk,cache=writeback,aio=threads"
                -device e1000,netdev=net0
                -netdev "$net_args"
                -boot order=c
                -vga std
                -rtc base=localtime
                -monitor "unix:${QEMU_MON_SOCK},server=on,wait=off,nodelay=on"
                -pidfile "$QEMU_PID_FILE"
                "${display_args[@]}"
            )
            if [ -n "$iso" ]; then
                [ -f "$iso" ] || die "ISO not found: $iso"
                qemu_cmd+=(-drive "file=$iso,if=ide,index=2,media=cdrom,readonly=on")
            fi
            if [ -n "$unattend_iso" ]; then
                qemu_cmd+=(-drive "file=$unattend_iso,if=ide,index=3,media=cdrom,readonly=on")
            else
                qemu_cmd+=(-drive "file=$oem_img,if=ide,index=3,media=cdrom,readonly=on")
            fi
            touch "$QEMU_BIOS_MARKER"
        else
            fw_code="$(find_qemu_fw edk2-x86_64-code.fd)" || die "edk2-x86_64-code.fd not found; install qemu via Homebrew"
            fw_vars="$STORAGE/edk2-x86_64-vars.fd"
            if [ ! -f "$fw_vars" ]; then
                local vars_tpl
                vars_tpl="$(find_qemu_fw edk2-i386-vars.fd)" || die "edk2-i386-vars.fd not found; install qemu via Homebrew"
                cp "$vars_tpl" "$fw_vars"
            fi

            local accel_args=(-accel tcg,thread=multi -cpu max)
            if [ "$host_arch" = "x86_64" ]; then
                accel_args=(-accel hvf -cpu host)
            fi

            qemu_cmd=(
                qemu-system-x86_64
                -name "iisniper-lab-macos"
                -machine q35
                "${accel_args[@]}"
                -m "$RAM"
                -smp "$cpus"
                -drive "file=$fw_code,if=pflash,unit=0,format=raw,readonly=on"
                -drive "file=$fw_vars,if=pflash,unit=1,format=raw"
                -drive "file=$disk,format=qcow2,if=ide,cache=writeback,aio=threads"
                -drive "file=$oem_img,media=cdrom,format=raw,if=ide,readonly=on"
                -device qemu-xhci
                -device usb-tablet
                -netdev "$net_args"
                -device e1000,netdev=net0
                -rtc base=localtime
                -monitor "unix:${QEMU_MON_SOCK},server=on,wait=off,nodelay=on"
                -pidfile "$QEMU_PID_FILE"
                "${display_args[@]}"
            )
            if [ -n "$iso" ]; then
                [ -f "$iso" ] || die "ISO not found: $iso"
                qemu_cmd+=(-cdrom "$iso" -boot d)
            fi
        fi
    fi

    local accel_label="TCG (native $host_arch binary)"
    if [ "$host_arch" = "$guest_arch" ] || { [ "$host_arch" = "arm64" ] && [ "$guest_arch" = "aarch64" ]; }; then
        accel_label="Apple HVF (hardware accelerated)"
    fi

    echo "lab/macos: launching native QEMU (host=$host_arch, guest=$guest_arch, accel=$accel_label, cpus=$cpus, ram=$RAM, restrict=$restrict_mode)"
    echo "lab/macos: disk -> $disk"
    echo "lab/macos: HTTP -> http://${BIND}:${PORT} (local: http://${probe_host}:${PORT}) | WinRM -> http://127.0.0.1:${WINRM_PORT}/wsman | RDP -> 127.0.0.1:${RDP_PORT}${vnc_port:+ | VNC -> 127.0.0.1:${vnc_port}} | display=${DISPLAY_MODE}"

    : > "$QEMU_LOG_FILE"
    rm -f "$QEMU_PID_FILE"
    if command -v perl >/dev/null 2>&1; then
        perl -MPOSIX=setsid -e '
            my $p = fork(); die "fork failed: $!" unless defined $p;
            exit 0 if $p;
            setsid() or die "setsid failed: $!";
            open STDIN, "<", "/dev/null";
            exec @ARGV or die "exec failed: $!";
        ' "${qemu_cmd[@]}" >> "$QEMU_LOG_FILE" 2>&1
    else
        nohup "${qemu_cmd[@]}" >> "$QEMU_LOG_FILE" 2>&1 </dev/null &
    fi

    local pid="" i=0
    while [ "$i" -lt 20 ]; do
        if [ -s "$QEMU_PID_FILE" ]; then
            pid="$(tr -d ' \r\n' < "$QEMU_PID_FILE")"
            break
        fi
        sleep 0.25
        i=$((i + 1))
    done

    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$QEMU_PID_FILE" "$QEMU_ENV_FILE" "$QEMU_MON_SOCK"
        echo "lab/macos: QEMU failed to start. Log output:" >&2
        cat "$QEMU_LOG_FILE" >&2 || true
        exit 1
    fi

    cat > "$QEMU_ENV_FILE" <<EOF
BIND=$BIND
PORT=$PORT
WINRM_PORT=$WINRM_PORT
RDP_PORT=$RDP_PORT
VNC_PORT=$vnc_port
RESTRICT=$restrict_mode
DISPLAY=$DISPLAY_MODE
ARCH=$guest_arch
DISK=$disk
CPUS=$cpus
RAM=$RAM
EOF

    if [ -n "$unattend_iso" ]; then
        echo "lab/macos: QEMU started (pid $pid) in unattended install mode (restrict=$restrict_mode)."
        wait_for_winrm_qemu "$wait_secs" "$WINRM_PORT"
    else
        echo "lab/macos: QEMU started (pid $pid). Once Windows boots, setup.ps1 runs automatically (or run it from the LABOEM drive)."
        wait_for_iis_qemu "$wait_secs" "$probe_host" "$PORT"
    fi
}

cmd_docker_up() {
    need_docker
    if qemu_running; then
        die "native QEMU VM is already running (pid $(qemu_pid)); stop it first with '$0 down'"
    fi

    mkdir -p "$SHARED" "$STORAGE"
    rm -f "$SHARED/ready.txt" "$SHARED/system-web-version.txt" "$SHARED/winsxs-raw.txt" "$SHARED/winsxs-lab.txt" "$SHARED/handlers-ok.txt"

    local vnc_port="${LAB_VNC_PORT:-8006}"
    local wait_secs="${LAB_WAIT_SECONDS:-3600}"
    local cpus="${LAB_CPUS:-1}"

    if container_running; then
        local mapped
        if [ -z "${LAB_PORT:-}" ]; then
            mapped="$(container_mapped_port 80/tcp)"
            [ -n "$mapped" ] && PORT="$mapped"
        fi
        if [ -z "${LAB_VNC_PORT:-}" ]; then
            mapped="$(container_mapped_port 8006/tcp)"
            [ -n "$mapped" ] && vnc_port="$mapped"
        fi
        if [ -z "${LAB_RDP_PORT:-}" ]; then
            mapped="$(container_mapped_port 3389/tcp)"
            [ -n "$mapped" ] && RDP_PORT="$mapped"
        fi
    else
        PORT="$(resolve_port LAB_PORT "${LAB_PORT:-}" "$PORT")"
        vnc_port="$(resolve_port LAB_VNC_PORT "${LAB_VNC_PORT:-}" "$vnc_port")"
        RDP_PORT="$(resolve_port LAB_RDP_PORT "${LAB_RDP_PORT:-}" "$RDP_PORT")"
    fi
    export LAB_BIND="$BIND" LAB_PORT="$PORT" LAB_VNC_PORT="$vnc_port" LAB_RDP_PORT="$RDP_PORT" LAB_CPUS="$cpus"

    echo "lab/macos: starting Windows Server ${OS} via dockurr/windows (KVM=N software emulation)"
    echo "lab/macos: tip: for much faster performance use native QEMU ('$0 up' or '$0 qemu')"
    echo "lab/macos: HTTP -> http://$(probe_host_for_bind):${PORT} | Web VNC -> http://127.0.0.1:${vnc_port}"
    compose up -d

    local probe_host elapsed=0 code=""
    probe_host="$(probe_host_for_bind)"

    echo "lab/macos: waiting for IIS on http://${probe_host}:${PORT}/ and provisioning metadata..."
    while [ "$elapsed" -lt "$wait_secs" ]; do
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

    [ "$code" = "200" ] || die "IIS did not answer HTTP 200 on http://${probe_host}:${PORT}/ within ${wait_secs}s (last HTTP '$code'); check http://127.0.0.1:${vnc_port} or '$0 logs'"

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
    [ -s "$CANDIDATES" ] || die "no aspnet_webadmin WinSxS candidates found in $SHARED/winsxs-raw.txt (check C:\\lab-setup.log inside the VM via http://127.0.0.1:${vnc_port})"

    echo "lab/macos: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS candidates written to $CANDIDATES"
    echo "lab/macos: ready on http://${probe_host}:${PORT}/. Next: $0 test"
}

cmd_up() {
    case "$BACKEND" in
        qemu) cmd_qemu_up ;;
        docker) cmd_docker_up ;;
        *) die "invalid LAB_BACKEND='$BACKEND' (expected: qemu or docker)" ;;
    esac
}

cmd_test() {
    [ -s "$CANDIDATES" ] || die "no $CANDIDATES; run '$0 up' first (or copy C:\\lab-meta\\winsxs-lab.txt from your QEMU/UTM VM to $CANDIDATES)"
    if [ -z "${LAB_HOST:-}" ] && [ -z "${LAB_PORT:-}" ]; then
        if qemu_running; then
            local qport
            qport="$(qemu_env_get PORT || true)"
            [ -n "$qport" ] && PORT="$qport"
        elif container_running; then
            local mapped
            mapped="$(container_mapped_port 80/tcp)"
            [ -n "$mapped" ] && PORT="$mapped"
        fi
    fi
    local default_host target python="${PYTHON:-python3}" cmd="${LAB_CMD-whoami}"
    default_host="$(probe_host_for_bind)"
    target="${LAB_HOST:-${default_host}:${PORT}}"
    local args=(--body --raw --scan -v --winsxs-file "$CANDIDATES")
    [ -n "$cmd" ] && args+=(--cmd "$cmd")
    echo "lab/macos: iisniper against http://$target"
    (cd "$REPO_ROOT" && "$python" iisniper.py -u "http://$target" "${args[@]}" < /dev/null)
}

pick_winrm_python() {
    if [ -n "${PYTHON:-}" ]; then
        echo "$PYTHON"
        return 0
    fi
    local cand
    for cand in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import winrm" >/dev/null 2>&1; then
            echo "$cand"
            return 0
        fi
    done
    echo "python3"
}

cmd_provision() {
    need_macos
    local pass="${LAB_PASS:-LabPass123!}"
    local qwinrm python
    python="$(pick_winrm_python)"
    qwinrm="$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")"
    local winrm_url="http://127.0.0.1:${qwinrm}/wsman"
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$winrm_url" || true)"
    [ "$code" = "405" ] || die "WinRM not ready at $winrm_url (HTTP '$code', expected 405)"

    echo "lab/macos: running iis.ps1 over WinRM ($winrm_url)..."
    "$python" "$LAB_SCRIPTS_DIR/winrm_exec.py" "$winrm_url" "$pass" "$LAB_SCRIPTS_DIR/iis.ps1"

    echo "lab/macos: running finish.ps1 over WinRM (removing AutoAdminLogon and unattend copies)..."
    "$python" "$LAB_SCRIPTS_DIR/winrm_exec.py" "$winrm_url" "$pass" "$LAB_SCRIPTS_DIR/finish.ps1"

    # Remove host-side plain-text unattend files after provisioning (per lab/LAB.md).
    rm -rf "$STORAGE/unattend" "$STORAGE/unattend.iso"

    LAB_PASS="$pass" cmd_check
    if [ "$(qemu_env_get RESTRICT || true)" = "on" ]; then
        echo "lab/macos: provisioning complete. Restart without install CDs and with restrict=off: $0 down && $0 qemu"
    fi
}

cmd_check() {
    need_macos
    local qport qwinrm probe_host python
    python="$(pick_winrm_python)"
    qport="$(qemu_env_get PORT || echo "$PORT")"
    qwinrm="$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")"
    probe_host="$(probe_host_for_bind)"

    if [ -n "${LAB_PASS:-}" ]; then
        local winrm_url="http://127.0.0.1:${qwinrm}/wsman"
        local out
        out="$("$python" "$LAB_SCRIPTS_DIR/winrm_exec.py" "$winrm_url" "$LAB_PASS" "$LAB_SCRIPTS_DIR/check.ps1")" || die "check.ps1 failed over WinRM"
        printf '%s\n' "$out"

        local sysweb webcfg httpst
        sysweb="$(printf '%s\n' "$out" | awk -F= '$1=="SYSTEM_WEB"{print $2}' | tr -d '\r')"
        webcfg="$(printf '%s\n' "$out" | awk -F= '$1=="WEB_CONFIG"{print $2}' | tr -d '\r')"
        httpst="$(printf '%s\n' "$out" | awk -F= '$1=="HTTP_STATUS"{print $2}' | tr -d '\r')"
        mkdir -p "$SHARED"
        if [ -n "$sysweb" ]; then
            printf '%s\n' "$sysweb" > "$SHARED/system-web-version.txt"
            local state
            state="$(patch_state "$sysweb")"
            echo "lab/macos: System.Web.dll $sysweb -> $state"
            [ "$state" = "unpatched" ] || die "VM is already patched ($sysweb); use an unpatched pre-December 2026 image"
        fi
        [ "$webcfg" = "False" ] || die "expected C:\\inetpub\\wwwroot\\web.config to be False, got '$webcfg'"
        [ "$httpst" = "200" ] || die "expected guest HTTP 200 on http://127.0.0.1/, got '$httpst'"

        printf '%s\n' "$out" | awk -F= '$1=="WINSXS"{print $2}' | tr -d '\r' > "$CANDIDATES"
        [ -s "$CANDIDATES" ] || die "no netfx4-aspnet_webadmin WinSxS directories containing default.aspx found"
        echo "lab/macos: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS directories written to $CANDIDATES"
    else
        local code
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://${probe_host}:${qport}/" || true)"
        echo "lab/macos: HTTP http://${probe_host}:${qport}/ -> ${code:-000} (expected: 200)"
        if [ -f "$SHARED/system-web-version.txt" ]; then
            local version state
            version="$(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
            state="$(patch_state "$version")"
            echo "lab/macos: System.Web.dll $version -> $state"
        fi
        if [ -s "$CANDIDATES" ]; then
            echo "lab/macos: WinSxS candidates -> $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
        else
            echo "lab/macos: tip: pass LAB_PASS='<password>' $0 check to run full Section 4 checks over WinRM"
        fi
    fi
}

cmd_status() {
    need_macos
    local active=0
    if qemu_running; then
        active=1
        local pid qbind qport qwinrm qrdp qvnc qrest qdisp qarch qdisk probe_host code wcode
        pid="$(qemu_pid)"
        qbind="$(qemu_env_get BIND || echo "$BIND")"
        qport="$(qemu_env_get PORT || echo "$PORT")"
        qwinrm="$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")"
        qrdp="$(qemu_env_get RDP_PORT || echo "$RDP_PORT")"
        qvnc="$(qemu_env_get VNC_PORT || echo "")"
        qrest="$(qemu_env_get RESTRICT || echo "off")"
        qdisp="$(qemu_env_get DISPLAY || echo "?")"
        qarch="$(qemu_env_get ARCH || echo "?")"
        qdisk="$(qemu_env_get DISK || echo "?")"
        probe_host="$(if [ "$qbind" = "0.0.0.0" ] || [ "$qbind" = "::" ]; then echo "127.0.0.1"; else echo "$qbind"; fi)"
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://${probe_host}:${qport}/" || true)"
        wcode="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${qwinrm}/wsman" || true)"
        echo "QEMU VM: running (pid $pid, arch=$qarch, display=$qdisp, restrict=$qrest)"
        echo "  Disk:  $qdisk"
        echo "  HTTP:  http://${qbind}:${qport}/ (status: ${code:-000})"
        echo "  WinRM: http://127.0.0.1:${qwinrm}/wsman (status: ${wcode:-000}, 405=ready)"
        echo "  RDP:   127.0.0.1:${qrdp}"
        [ -n "$qvnc" ] && echo "  VNC:   127.0.0.1:${qvnc}"
    fi
    if container_exists; then
        active=1
        compose ps
    fi
    if [ "$active" -eq 0 ]; then
        echo "lab/macos: no QEMU VM or Docker container is running"
    fi
    if [ -f "$SHARED/system-web-version.txt" ]; then
        echo "System.Web.dll: $(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
    fi
    if [ -s "$CANDIDATES" ]; then
        echo "WinSxS candidates: $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_logs() {
    need_macos
    if qemu_running || [ -f "$QEMU_LOG_FILE" ] && ! container_running; then
        [ -f "$QEMU_LOG_FILE" ] || die "no QEMU log file at $QEMU_LOG_FILE"
        tail -n 100 -f "$QEMU_LOG_FILE"
    else
        need_docker
        compose logs -f
    fi
}

cmd_down() {
    need_macos
    if qemu_running; then
        local pid
        pid="$(qemu_pid)"
        echo "lab/macos: sending ACPI shutdown to QEMU VM (pid $pid)..."
        qemu_monitor_cmd "system_powerdown"
        local i=0
        while [ "$i" -lt 25 ] && kill -0 "$pid" 2>/dev/null; do
            sleep 1
            i=$((i + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            echo "lab/macos: forcing QEMU quit (pid $pid)..."
            qemu_monitor_cmd "quit"
            sleep 2
            kill -TERM "$pid" 2>/dev/null || true
            sleep 2
            kill -KILL "$pid" 2>/dev/null || true
        fi
        rm -f "$QEMU_PID_FILE" "$QEMU_ENV_FILE" "$QEMU_MON_SOCK"
        echo "lab/macos: QEMU VM stopped"
    else
        rm -f "$QEMU_PID_FILE" "$QEMU_ENV_FILE" "$QEMU_MON_SOCK"
    fi

    if container_exists; then
        compose down
    fi

    if [ "${1:-}" = "--purge" ]; then
        rm -rf "$STORAGE" "$SHARED" "$CANDIDATES"
        echo "lab/macos: VM disk and metadata removed"
    else
        echo "lab/macos: VM stopped (disk kept in $STORAGE; pass --purge to delete it)"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) cmd_up ;;
        qemu) cmd_qemu_up ;;
        docker-up) cmd_docker_up ;;
        provision) cmd_provision ;;
        check) cmd_check ;;
        test) cmd_test ;;
        status) cmd_status ;;
        logs) cmd_logs ;;
        down) cmd_down "${2:-}" ;;
        *) sed -n '2,/^$/p' "$0" | cut -c3- ;;
    esac
fi
