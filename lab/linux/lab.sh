#!/usr/bin/env bash
# NemesIIS (CVE-2026-142748) lab for Linux hosts (QEMU/KVM per lab/LAB.md or dockurr/windows Docker).
#
#   lab/linux/lab.sh up         Start lab VM (auto-uses QEMU/KVM if LAB_ISO or server2025.qcow2 exists, else Docker)
#   lab/linux/lab.sh qemu       Start lab VM via native QEMU/KVM (matches lab/LAB.md section 2 & 3)
#   lab/linux/lab.sh docker-up  Start lab VM via dockurr/windows + KVM
#   lab/linux/lab.sh provision  Run iis.ps1 + finish.ps1 + check.ps1 over WinRM (requires LAB_PASS)
#   lab/linux/lab.sh check      Verify lab state against lab/LAB.md section 4
#   lab/linux/lab.sh test       Run iisniper against the running lab
#   lab/linux/lab.sh status     Show VM/container status and metadata
#   lab/linux/lab.sh logs       Tail QEMU or container logs
#   lab/linux/lab.sh down       Stop VM/container (--purge removes disk and metadata too)
#
# Environment variables:
#   LAB_BACKEND=auto          auto (default), qemu, or docker
#   LAB_OS=2025               Windows Server edition to auto-download (2025, 2022, 2019, 2016; default 2025)
#   LAB_RAM=4G                RAM allocated to the VM (default 4G)
#   LAB_CPUS=4                CPU cores allocated to the VM (default 4)
#   LAB_DISK=60G              Virtual disk size (default 60G per lab/LAB.md)
#   LAB_PORT=18287            Host HTTP port mapped to IIS port 80 (QEMU default: 18287; Docker default: 8080)
#   LAB_BIND=0.0.0.0          Host interface to bind HTTP port on (set 127.0.0.1 to restrict to localhost)
#   LAB_WINRM_PORT=15997      Host WinRM port mapped to guest TCP 5985 in QEMU mode
#   LAB_VNC_PORT=8006         Docker Web VNC viewer port on 127.0.0.1
#   LAB_RDP_PORT=3389         RDP port on 127.0.0.1
#   LAB_RESTRICT=off          QEMU user-net restrict=on|off (auto 'on' during install, 'off' at runtime for 10.0.2.2)
#   LAB_ISO=/path/to/win.iso  QEMU/KVM mode: local Windows ISO (if omitted, auto-downloads Windows Server LAB_OS Evaluation ISO)
#   LAB_ISO_URL=https://...   QEMU/KVM mode: override automatic ISO download URL
#   LAB_PASS='LabPass123!'    Unattended install / WinRM Administrator password (no |, &, or \; default LabPass123!)
#   LAB_IMAGE_INDEX=2         Unattended ISO image index (2 = Server 2025 Standard Desktop, 3 = Datacenter Core)
#   LAB_COMPUTERNAME=WS2025LAB Computer name for Autounattend.xml
#   LAB_WAIT_SECONDS=1800     Max wait time for install/boot (default 1800s)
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

OS="${LAB_OS:-2025}"
QEMU_DISK="$STORAGE/server${OS}.qcow2"
QEMU_PID_FILE="$STORAGE/qemu.pid"
QEMU_ENV_FILE="$STORAGE/qemu.env"
QEMU_LOG_FILE="$STORAGE/qemu.log"
QEMU_MON_SOCK="$STORAGE/server2025-mon.sock"
AUTOUNATTEND_TPL="$REPO_ROOT/lab/Autounattend.xml"
LAB_SCRIPTS_DIR="$REPO_ROOT/lab/scripts"

BACKEND="${LAB_BACKEND:-auto}"
RAM="${LAB_RAM:-4G}"
CPUS="${LAB_CPUS:-4}"
DISK="${LAB_DISK:-60G}"
BIND="${LAB_BIND:-0.0.0.0}"
WINRM_PORT="${LAB_WINRM_PORT:-15997}"
VNC_PORT="${LAB_VNC_PORT:-8006}"
WAIT_SECONDS="${LAB_WAIT_SECONDS:-1800}"
IMAGE_INDEX="${LAB_IMAGE_INDEX:-2}"
COMPUTERNAME="${LAB_COMPUTERNAME:-WS2025LAB}"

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

need_linux_kvm() {
    [ "$(uname -s)" = "Linux" ] || die "this script is for Linux hosts (detected $(uname -s)); use lab/macos/lab.sh on macOS or lab/windows/lab.ps1 on Windows"
    [ -e /dev/kvm ] || die "/dev/kvm not found; enable KVM virtualization in BIOS/UEFI or kernel (kvm_intel/kvm_amd) before running the Linux lab"
    [ -r /dev/kvm ] && [ -w /dev/kvm ] || die "current user cannot read/write /dev/kvm; add your user to the 'kvm' group or run with appropriate permissions"
}

need_linux_docker() {
    need_linux_kvm
    command -v docker >/dev/null 2>&1 || die "docker not found"
    docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon"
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

make_iso() {
    local vol="$1" out="$2" src="$3"
    if command -v genisoimage >/dev/null 2>&1; then
        genisoimage -quiet -J -r -V "$vol" -o "$out" "$src"
    elif command -v mkisofs >/dev/null 2>&1; then
        mkisofs -quiet -J -r -V "$vol" -o "$out" "$src"
    elif command -v xorriso >/dev/null 2>&1; then
        xorriso -as mkisofs -quiet -J -r -V "$vol" -o "$out" "$src"
    else
        die "genisoimage, mkisofs, or xorriso is required to build $out (e.g. sudo apt install genisoimage)"
    fi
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
        echo "lab/linux: using cached Windows Server ${OS} ISO -> $iso_path" >&2
        echo "$iso_path"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || die "curl not found (needed to download Windows Server ${OS} ISO)"
    mkdir -p "$iso_dir"
    local url
    url="$(iso_download_url)"
    echo "lab/linux: downloading Windows Server ${OS} Evaluation ISO from Microsoft..." >&2
    echo "lab/linux: URL  -> $url" >&2
    echo "lab/linux: dest -> $iso_path" >&2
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
    make_iso UNATTEND "$img" "$staging/Autounattend.xml"
    chmod 600 "$img"
    echo "$img"
}

cmd_qemu_up() {
    need_linux_kvm
    command -v qemu-system-x86_64 >/dev/null 2>&1 || die "qemu-system-x86_64 not found (sudo apt install qemu-kvm)"
    mkdir -p "$STORAGE" "$SHARED"

    local port="${LAB_PORT:-18287}"
    local probe_host iso="${LAB_ISO:-}"
    probe_host="$(probe_host_for_bind)"

    if qemu_running; then
        echo "lab/linux: QEMU VM is already running (pid $(qemu_pid))"
        echo "lab/linux: HTTP -> http://${probe_host}:$(qemu_env_get PORT || echo "$port") | WinRM -> http://127.0.0.1:$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")/wsman"
        return 0
    fi

    local unattend_iso="" install_mode=0
    if [ ! -f "$QEMU_DISK" ]; then
        if [ -z "$iso" ]; then
            iso="$(ensure_windows_iso)"
        fi
        [ -f "$iso" ] || die "ISO not found: $iso"
        if [ -z "${LAB_PASS:-}" ]; then
            LAB_PASS="LabPass123!"
            echo "lab/linux: LAB_PASS not set; using default '$LAB_PASS' for unattended install (override with LAB_PASS=...)"
        fi
        command -v qemu-img >/dev/null 2>&1 || die "qemu-img not found"
        qemu-img create -f qcow2 "$QEMU_DISK" "$DISK"
        unattend_iso="$(build_unattend_iso "$LAB_PASS")"
        install_mode=1
    elif [ -n "$iso" ] && [ -n "${LAB_PASS:-}" ]; then
        [ -f "$iso" ] || die "ISO not found: $iso"
        unattend_iso="$(build_unattend_iso "$LAB_PASS")"
        install_mode=1
    fi

    local restrict_mode="${LAB_RESTRICT:-}"
    if [ -z "$restrict_mode" ]; then
        if [ "$install_mode" -eq 1 ]; then restrict_mode="on"; else restrict_mode="off"; fi
    fi

    local net_args="user,id=n0,hostfwd=tcp:127.0.0.1:${WINRM_PORT}-:5985,hostfwd=tcp:${BIND}:${port}-:80"
    if [ "$restrict_mode" = "on" ]; then
        net_args="user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:${WINRM_PORT}-:5985,hostfwd=tcp:${BIND}:${port}-:80"
    fi

    rm -f "$QEMU_MON_SOCK" "$QEMU_PID_FILE"
    local qemu_cmd=(
        qemu-system-x86_64
        -enable-kvm
        -cpu host
        -machine pc
        -m "$RAM"
        -smp "$CPUS"
        -name server2025
        -drive "file=$QEMU_DISK,if=ide,index=0,media=disk"
        -device e1000,netdev=n0
        -netdev "$net_args"
        -boot order=c
        -display none
        -vga std
        -monitor "unix:${QEMU_MON_SOCK},server,nowait"
        -pidfile "$QEMU_PID_FILE"
    )
    if [ "$install_mode" -eq 1 ]; then
        qemu_cmd+=(
            -drive "file=$iso,if=ide,index=2,media=cdrom,readonly=on"
            -drive "file=$unattend_iso,if=ide,index=3,media=cdrom,readonly=on"
        )
    fi

    echo "lab/linux: starting QEMU/KVM VM (cpus=$CPUS, ram=$RAM, restrict=$restrict_mode)"
    echo "lab/linux: HTTP -> http://${BIND}:${port} (local: http://${probe_host}:${port}) | WinRM -> http://127.0.0.1:${WINRM_PORT}/wsman"
    nohup "${qemu_cmd[@]}" > "$QEMU_LOG_FILE" 2>&1 </dev/null &

    local i=0 pid=""
    while [ "$i" -lt 20 ]; do
        if [ -s "$QEMU_PID_FILE" ]; then
            pid="$(tr -d ' \r\n' < "$QEMU_PID_FILE")"
            break
        fi
        sleep 0.25
        i=$((i + 1))
    done
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || { cat "$QEMU_LOG_FILE" >&2 || true; die "QEMU failed to start"; }

    cat > "$QEMU_ENV_FILE" <<EOF
BIND=$BIND
PORT=$port
WINRM_PORT=$WINRM_PORT
RESTRICT=$restrict_mode
DISK=$QEMU_DISK
EOF

    local elapsed=0 code=""
    if [ "$install_mode" -eq 1 ]; then
        echo "lab/linux: waiting for WinRM HTTP 405 on http://127.0.0.1:${WINRM_PORT}/wsman..."
        while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
            code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${WINRM_PORT}/wsman" || true)"
            [ "$code" = "405" ] && break
            sleep 10
            elapsed=$((elapsed + 10))
        done
        [ "$code" = "405" ] || die "WinRM did not answer HTTP 405 within ${WAIT_SECONDS}s (last HTTP '$code')"
        echo "lab/linux: WinRM ready (HTTP 405). Next: LAB_PASS='<password>' $0 provision"
    else
        echo "lab/linux: waiting for IIS HTTP 200 on http://${probe_host}:${port}/..."
        while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
            code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://${probe_host}:${port}/" || true)"
            [ "$code" = "200" ] && break
            sleep 5
            elapsed=$((elapsed + 5))
        done
        echo "lab/linux: IIS status on http://${probe_host}:${port}/ -> ${code:-000}"
    fi
}

cmd_docker_up() {
    need_linux_docker
    mkdir -p "$SHARED" "$STORAGE"
    rm -f "$SHARED/ready.txt" "$SHARED/system-web-version.txt" "$SHARED/winsxs-raw.txt" "$SHARED/winsxs-lab.txt" "$SHARED/handlers-ok.txt"

    local port="${LAB_PORT:-8080}"
    export LAB_BIND="$BIND" LAB_PORT="$port"
    echo "lab/linux: starting Windows Server ${OS} VM via dockurr/windows (KVM)"
    echo "lab/linux: watch install/boot progress in your browser at http://127.0.0.1:${VNC_PORT}"
    compose up -d

    local probe_host elapsed=0 code=""
    probe_host="$(probe_host_for_bind)"

    echo "lab/linux: waiting for IIS on http://${probe_host}:${port}/ and provisioning metadata (first boot takes ~10-15 min)..."
    while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://${probe_host}:${port}/" || true)"
        if [ "$code" = "200" ] && [ -f "$SHARED/ready.txt" ]; then
            break
        fi
        if [ "$code" = "200" ] && [ -s "$CANDIDATES" ]; then
            break
        fi
        sleep 5
        elapsed=$((elapsed + 5))
    done

    [ "$code" = "200" ] || die "IIS did not answer HTTP 200 on http://${probe_host}:${port}/ within ${WAIT_SECONDS}s (last HTTP '$code'); check http://127.0.0.1:${VNC_PORT} or '$0 logs'"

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

    if [ -f "$SHARED/winsxs-lab.txt" ]; then
        tr -d '\r' < "$SHARED/winsxs-lab.txt" > "$CANDIDATES" || true
    elif [ -f "$SHARED/winsxs-raw.txt" ]; then
        tr -d '\r' < "$SHARED/winsxs-raw.txt" | carrier_names > "$CANDIDATES" || true
    fi
    [ -s "$CANDIDATES" ] || die "no aspnet_webadmin WinSxS candidates found (check C:\\lab-setup.log inside the VM via http://127.0.0.1:${VNC_PORT})"

    echo "lab/linux: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS candidates written to $CANDIDATES"
    echo "lab/linux: ready on http://${probe_host}:${port}/. Next: $0 test"
}

cmd_up() {
    case "$BACKEND" in
        qemu) cmd_qemu_up ;;
        docker) cmd_docker_up ;;
        auto)
            if [ -n "${LAB_ISO:-}" ] || [ -f "$QEMU_DISK" ]; then
                cmd_qemu_up
            else
                cmd_docker_up
            fi
            ;;
        *) die "invalid LAB_BACKEND='$BACKEND' (expected: auto, qemu, or docker)" ;;
    esac
}

pick_winrm_python() {
    if [ -n "${PYTHON:-}" ]; then
        echo "$PYTHON"
        return 0
    fi
    local cand
    for cand in python3 /usr/bin/python3 /usr/local/bin/python3; do
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import winrm" >/dev/null 2>&1; then
            echo "$cand"
            return 0
        fi
    done
    echo "python3"
}

cmd_provision() {
    local pass="${LAB_PASS:-LabPass123!}"
    local qwinrm python
    python="$(pick_winrm_python)"
    qwinrm="$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")"
    local winrm_url="http://127.0.0.1:${qwinrm}/wsman"
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$winrm_url" || true)"
    [ "$code" = "405" ] || die "WinRM not ready at $winrm_url (HTTP '$code', expected 405)"

    echo "lab/linux: running iis.ps1 over WinRM ($winrm_url)..."
    "$python" "$LAB_SCRIPTS_DIR/winrm_exec.py" "$winrm_url" "$pass" "$LAB_SCRIPTS_DIR/iis.ps1"

    echo "lab/linux: running finish.ps1 over WinRM..."
    "$python" "$LAB_SCRIPTS_DIR/winrm_exec.py" "$winrm_url" "$pass" "$LAB_SCRIPTS_DIR/finish.ps1"

    rm -rf "$STORAGE/unattend" "$STORAGE/unattend.iso"
    LAB_PASS="$pass" cmd_check
    if [ "$(qemu_env_get RESTRICT || true)" = "on" ]; then
        echo "lab/linux: provisioning complete. Restart without install CDs and with restrict=off: $0 down && $0 qemu"
    fi
}

cmd_check() {
    local qport qwinrm probe_host python
    python="$(pick_winrm_python)"
    qport="$(qemu_env_get PORT || echo "${LAB_PORT:-8080}")"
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
            echo "lab/linux: System.Web.dll $sysweb -> $state"
            [ "$state" = "unpatched" ] || die "VM is already patched ($sysweb); use an unpatched pre-December 2026 image"
        fi
        [ "$webcfg" = "False" ] || die "expected C:\\inetpub\\wwwroot\\web.config to be False, got '$webcfg'"
        [ "$httpst" = "200" ] || die "expected guest HTTP 200 on http://127.0.0.1/, got '$httpst'"

        printf '%s\n' "$out" | awk -F= '$1=="WINSXS"{print $2}' | tr -d '\r' > "$CANDIDATES"
        [ -s "$CANDIDATES" ] || die "no netfx4-aspnet_webadmin WinSxS directories containing default.aspx found"
        echo "lab/linux: $(wc -l < "$CANDIDATES" | tr -d ' ') WinSxS directories written to $CANDIDATES"
    else
        local code
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://${probe_host}:${qport}/" || true)"
        echo "lab/linux: HTTP http://${probe_host}:${qport}/ -> ${code:-000} (expected: 200)"
        [ -f "$SHARED/system-web-version.txt" ] && echo "lab/linux: System.Web.dll $(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
        [ -s "$CANDIDATES" ] && echo "lab/linux: WinSxS candidates -> $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_test() {
    [ -s "$CANDIDATES" ] || die "no $CANDIDATES; run '$0 up' (and '$0 provision' for QEMU) first"
    local port="${LAB_PORT:-8080}"
    if [ -z "${LAB_PORT:-}" ] && qemu_running; then
        port="$(qemu_env_get PORT || echo 18287)"
    fi
    local default_host target python="${PYTHON:-python3}" cmd="${LAB_CMD-whoami}"
    default_host="$(probe_host_for_bind)"
    target="${LAB_HOST:-${default_host}:${port}}"
    local args=(--body --raw --scan -v --winsxs-file "$CANDIDATES")
    [ -n "$cmd" ] && args+=(--cmd "$cmd")
    echo "lab/linux: iisniper against http://$target"
    (cd "$REPO_ROOT" && "$python" iisniper.py -u "http://$target" "${args[@]}" < /dev/null)
}

cmd_status() {
    if qemu_running; then
        local pid qbind qport qwinrm qrest probe_host code wcode
        pid="$(qemu_pid)"
        qbind="$(qemu_env_get BIND || echo "$BIND")"
        qport="$(qemu_env_get PORT || echo 18287)"
        qwinrm="$(qemu_env_get WINRM_PORT || echo "$WINRM_PORT")"
        qrest="$(qemu_env_get RESTRICT || echo "off")"
        probe_host="$(if [ "$qbind" = "0.0.0.0" ] || [ "$qbind" = "::" ]; then echo "127.0.0.1"; else echo "$qbind"; fi)"
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://${probe_host}:${qport}/" || true)"
        wcode="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${qwinrm}/wsman" || true)"
        echo "QEMU/KVM VM: running (pid $pid, restrict=$qrest)"
        echo "  HTTP:  http://${qbind}:${qport}/ (status: ${code:-000})"
        echo "  WinRM: http://127.0.0.1:${qwinrm}/wsman (status: ${wcode:-000}, 405=ready)"
    fi
    if command -v docker >/dev/null 2>&1; then
        compose ps 2>/dev/null || true
    fi
    if [ -f "$SHARED/system-web-version.txt" ]; then
        echo "System.Web.dll: $(tr -d '\r\n' < "$SHARED/system-web-version.txt")"
    fi
    if [ -s "$CANDIDATES" ]; then
        echo "WinSxS candidates: $(wc -l < "$CANDIDATES" | tr -d ' ') ($CANDIDATES)"
    fi
}

cmd_logs() {
    if qemu_running || [ -f "$QEMU_LOG_FILE" ]; then
        tail -n 100 -f "$QEMU_LOG_FILE"
    else
        compose logs -f
    fi
}

cmd_down() {
    if qemu_running; then
        local pid
        pid="$(qemu_pid)"
        echo "lab/linux: stopping QEMU/KVM VM (pid $pid)..."
        if [ -S "$QEMU_MON_SOCK" ] && command -v nc >/dev/null 2>&1; then
            printf 'system_powerdown\n' | nc -w 2 -U "$QEMU_MON_SOCK" >/dev/null 2>&1 || true
            sleep 10
        fi
        kill -TERM "$pid" 2>/dev/null || true
        sleep 2
        kill -KILL "$pid" 2>/dev/null || true
        rm -f "$QEMU_PID_FILE" "$QEMU_ENV_FILE" "$QEMU_MON_SOCK"
    fi
    if command -v docker >/dev/null 2>&1; then
        compose down 2>/dev/null || true
    fi
    if [ "${1:-}" = "--purge" ]; then
        rm -rf "$STORAGE" "$SHARED" "$CANDIDATES"
        echo "lab/linux: VM disk and metadata removed"
    else
        echo "lab/linux: stopped (VM disk kept in $STORAGE; pass --purge to delete it)"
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
