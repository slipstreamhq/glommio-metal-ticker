#!/usr/bin/env bash
# Reproducible apples-to-apples KVM benchmark harness comparing:
#   Guest A: Bare-metal pure-Rust UEFI unikernel (glommio-metal-ticker.efi)
#   Guest B: Minimal Linux KVM VM running Glommio (io_uring + DmaFile O_DIRECT + rustls/ring)
#
# Both guests run under identical QEMU/KVM settings (-machine q35 -enable-kvm -cpu host),
# identical vCPU/RAM budget, identical VirtIO-Net (either single-queue `passt` `-m 1500` or
# rootless multi-queue kernel `tap0` RSS via `unshare -r -n`), identical PCIe NVMe disk,
# and the exact same multi-threaded Rust host load generator (`bench/src/bin/loadgen.rs`).
#
# Usage:
#   ./scripts/run-kvm-bench.sh [smp_cores=4] [label_suffix=baseline] [net_mode=passt|mq]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMP_CORES="${1:-4}"
LABEL_SUFFIX="${2:-baseline}"
NET_MODE="${3:-passt}"

if [[ "$NET_MODE" != "passt" && "$NET_MODE" != "mq" ]]; then
    echo "error: unsupported net_mode '$NET_MODE' (expected 'passt' or 'mq')" >&2
    exit 1
fi

# Pin both guests, passt/tap, and loadgen identically to a single local CCD (cores 0..7)
# on multi-chiplet hosts so cross-CCD fabric migration does not skew sub-20us RTTs.
# Override with BENCH_CPU_PIN=none to disable pinning.
BENCH_CPU_PIN="${BENCH_CPU_PIN:-auto}"
if [[ "$BENCH_CPU_PIN" == "auto" ]] && command -v taskset >/dev/null 2>&1; then
    if [[ "$(nproc)" -ge 8 ]]; then
        BENCH_CPU_PIN="0-7"
    else
        BENCH_CPU_PIN="none"
    fi
fi
if [[ "$BENCH_CPU_PIN" != "none" && "${_KVM_BENCH_PINNED:-0}" != "1" ]]; then
    export _KVM_BENCH_PINNED=1
    exec taskset -c "$BENCH_CPU_PIN" "$0" "$@"
fi

EFI_BIN="$ROOT_DIR/target/x86_64-unknown-uefi/release/glommio-metal-ticker.efi"
LOADGEN="$ROOT_DIR/bench/target/release/loadgen"
LINUX_GUEST_BIN="$ROOT_DIR/bench/target/release/linux_glommio_guest"

if [[ "${_KVM_BENCH_BUILT:-0}" != "1" ]]; then
    echo "==> Building release binaries (smp=${SMP_CORES}, tag=${LABEL_SUFFIX}, net=${NET_MODE})..."
    (cd "$ROOT_DIR" && cargo build --release --target x86_64-unknown-uefi --features qemu-exit)
    (cd "$ROOT_DIR/bench" && cargo build --release --offline)
    export _KVM_BENCH_BUILT=1
fi

# In multi-queue RSS mode (`mq`), re-exec inside a rootless user+net namespace so we
# can attach a real multi-queue kernel TAP (`tap0`, queues=SMP_CORES) without sudo.
if [[ "$NET_MODE" == "mq" && "${_KVM_BENCH_UNSHARED:-0}" != "1" ]]; then
    export _KVM_BENCH_UNSHARED=1
    exec unshare -r -n "$0" "$@"
fi

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
    exit 1
fi

KREL="$(uname -r)"
LINUX_KERNEL="/lib/modules/${KREL}/vmlinuz"
if [[ ! -r "$LINUX_KERNEL" ]]; then
    echo "error: readable Linux kernel not found at $LINUX_KERNEL" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
QEMU_PID=""
PASST_PID=""
cleanup() {
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    if [[ -n "$PASST_PID" ]] && kill -0 "$PASST_PID" 2>/dev/null; then
        kill "$PASST_PID" 2>/dev/null || true
        wait "$PASST_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

alloc_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}
alloc_udp_port() {
    python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

start_passt() {
    local sock="$1" http_p="$2" tls_p="$3" h3_p="$4" udp_p="$5"
    rm -f "$sock"
    passt -f -q -4 -m 1500 -a 10.0.2.15 -n 24 -g 10.0.2.2 \
        -s "$sock" \
        -t "127.0.0.1/${http_p}:8080" \
        -t "127.0.0.1/${tls_p}:8443" \
        -u "127.0.0.1/${h3_p}:8443" \
        -u "127.0.0.1/${udp_p}:9000" \
        </dev/null >/dev/null 2>&1 &
    PASST_PID=$!
    for _ in $(seq 1 100); do
        [[ -S "$sock" ]] && return 0
        sleep 0.02
    done
    echo "error: passt failed to create $sock" >&2
    exit 1
}

stop_passt() {
    if [[ -n "$PASST_PID" ]] && kill -0 "$PASST_PID" 2>/dev/null; then
        kill "$PASST_PID" 2>/dev/null || true
        wait "$PASST_PID" 2>/dev/null || true
    fi
    PASST_PID=""
}

setup_mq_tap() {
    ip link del tap0 2>/dev/null || true
    ip tuntap add dev tap0 mode tap multi_queue vnet_hdr
    ip addr add 10.0.2.2/24 dev tap0
    ip link set tap0 up
    ip link set lo up
    ip neigh flush dev tap0 2>/dev/null || true
}

teardown_mq_tap() {
    ip neigh flush dev tap0 2>/dev/null || true
    ip link del tap0 2>/dev/null || true
}

# Wait until first HTTP 200 OK from GET /health, returning boot wall time in ms.
wait_http_ready_ms() {
    local host_ip="$1" http_p="$2" t0_ns="$3" log_file="$4"
    python3 - "$host_ip" "$http_p" "$t0_ns" "$log_file" <<'PY'
import socket, sys, time
host = sys.argv[1]
port = int(sys.argv[2])
t0_ns = int(sys.argv[3])
deadline = time.time() + 15.0
while time.time() < deadline:
    try:
        s = socket.create_connection((host, port), timeout=0.25)
        s.sendall(f"GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        resp = s.recv(512)
        s.close()
        if b"200 OK" in resp:
            dt_ms = (time.time_ns() - t0_ns) / 1e6
            print(f"{dt_ms:.1f}")
            sys.exit(0)
    except OSError:
        pass
    time.sleep(0.01)
sys.exit(1)
PY
}

build_linux_initramfs() {
    local initrd="$1"
    local root="$WORK_DIR/initrd_root"
    mkdir -p "$root"/{bin,lib,lib64,lib/modules,proc,sys,dev,tmp}
    cp /usr/bin/busybox "$root/bin/busybox"
    cp "$LINUX_GUEST_BIN" "$root/bin/linux_glommio_guest"
    local extra_bins=()
    if command -v ethtool >/dev/null 2>&1; then
        local ethtool_bin
        ethtool_bin="$(command -v ethtool)"
        cp "$ethtool_bin" "$root/bin/ethtool"
        extra_bins+=("$ethtool_bin")
    fi

    # Copy dynamic libraries required by busybox, ethtool, and linux_glommio_guest.
    for bin in /usr/bin/busybox "$LINUX_GUEST_BIN" "${extra_bins[@]}"; do
        (ldd "$bin" 2>/dev/null || true) | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | while read -r lib; do
            [[ -f "$lib" ]] || continue
            local dir
            dir="$(dirname "$lib")"
            mkdir -p "$root$dir"
            cp -L "$lib" "$root$lib"
        done
    done

    # Extract virtio-net and nvme kernel modules for this exact host kernel.
    for mod in failover net_failover virtio_net nvme-keyring nvme-auth nvme-core nvme; do
        local path
        path="$(modinfo -F filename "$mod")"
        case "$path" in
            *.zst) zstd -dc "$path" > "$root/lib/modules/${mod}.ko" ;;
            *.xz)  xz -dc "$path" > "$root/lib/modules/${mod}.ko" ;;
            *.gz)  gzip -dc "$path" > "$root/lib/modules/${mod}.ko" ;;
            *)     cp "$path" "$root/lib/modules/${mod}.ko" ;;
        esac
    done

    cat > "$root/init" <<EOF
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mkdir -p /tmp
for m in failover net_failover virtio_net nvme-keyring nvme-auth nvme-core nvme; do
    /bin/busybox insmod /lib/modules/\${m}.ko
done
/bin/busybox ip link set lo up
if [ "${NET_MODE}" = "mq" ] && [ -x /bin/ethtool ]; then
    /bin/ethtool -L eth0 combined ${SMP_CORES} 2>/dev/null || true
fi
/bin/busybox ip link set eth0 up
/bin/busybox ip addr add 10.0.2.15/24 dev eth0
/bin/busybox ip route add default via 10.0.2.2
ulimit -l unlimited 2>/dev/null || true
/bin/linux_glommio_guest
/bin/busybox poweroff -f
EOF
    chmod +x "$root/init"
    (cd "$root" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "$initrd")
}

# =========================================================================
# GUEST A: Bare-Metal Pure-Rust UEFI Unikernel (glommio-metal-ticker)
# =========================================================================
DISK_IMG="$WORK_DIR/boot-uefi.img"
NVME_METAL="$WORK_DIR/nvme-metal.img"
truncate -s 4M "$NVME_METAL"
python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$DISK_IMG" 64 >/dev/null

METAL_LOG="$WORK_DIR/serial-metal.log"
METAL_NET_ARGS=()
if [[ "$NET_MODE" == "mq" ]]; then
    setup_mq_tap
    METAL_HOST="10.0.2.15"
    METAL_HTTP="8080"
    METAL_TLS="8443"
    METAL_H3="8443"
    METAL_UDP="9000"
    MQ_VECTORS="$((2 * SMP_CORES + 2))"
    METAL_NET_ARGS=(
        -netdev "tap,id=net0,ifname=tap0,script=no,downscript=no,queues=${SMP_CORES}"
        -device "virtio-net-pci,netdev=net0,disable-legacy=on,mq=on,vectors=${MQ_VECTORS}"
    )
else
    METAL_HOST="127.0.0.1"
    METAL_HTTP="$(alloc_port)"
    METAL_TLS="$(alloc_port)"
    METAL_H3="$(alloc_udp_port)"
    METAL_UDP="$(alloc_udp_port)"
    METAL_SOCK="$WORK_DIR/passt-metal.sock"
    start_passt "$METAL_SOCK" "$METAL_HTTP" "$METAL_TLS" "$METAL_H3" "$METAL_UDP"
    METAL_NET_ARGS=(
        -netdev "stream,id=net0,server=off,addr.type=unix,addr.path=$METAL_SOCK"
        -device "virtio-net-pci,netdev=net0,disable-legacy=on"
    )
fi

EFI_SIZE_KB="$(( $(stat -c%s "$EFI_BIN") / 1024 ))"
T0_NS="$(date +%s%N)"
qemu-system-x86_64 \
    -machine q35 -enable-kvm -cpu host -smp "$SMP_CORES" -m 256M \
    -nodefaults -nographic -vga none -serial "file:$METAL_LOG" -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -bios "$OVMF_BIOS" \
    -drive "id=boot,format=raw,if=none,file=$DISK_IMG" \
    -device virtio-blk-pci,drive=boot,bootindex=1 \
    -drive "id=nvme0,format=raw,if=none,file=$NVME_METAL" \
    -device nvme,drive=nvme0,serial=GLOMMIO-WAL-0 \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \
    "${METAL_NET_ARGS[@]}" \
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

METAL_BOOT_MS="$(wait_http_ready_ms "$METAL_HOST" "$METAL_HTTP" "$T0_NS" "$METAL_LOG")" || {
    echo "error: bare-metal guest failed to become ready" >&2
    cat "$METAL_LOG" >&2
    exit 1
}
echo ""
echo ">>> Guest A: Bare-Metal UEFI Unikernel (glommio-metal-ticker, ${LABEL_SUFFIX}, smp=${SMP_CORES}, net=${NET_MODE})"
echo "    artifact_size = ${EFI_SIZE_KB} KiB (zero Linux kernel)"
if [[ "$NET_MODE" == "mq" ]]; then
    echo "    cold_boot_ms  = ${METAL_BOOT_MS} ms (includes 1500ms static IP fallback timeout; no DHCP daemon on tap0)"
else
    echo "    cold_boot_ms  = ${METAL_BOOT_MS} ms (OVMF + UEFI + W^X + ${SMP_CORES}vCPU SMP + NVMe + TLS cert + DHCP -> HTTP 200)"
fi
"$LOADGEN" "bare-metal-${LABEL_SUFFIX}-${NET_MODE}" "$METAL_HTTP" "$METAL_TLS" "$METAL_UDP" "$METAL_HOST" "$METAL_H3"

curl -fsS --max-time 5 "http://${METAL_HOST}:${METAL_HTTP}/shutdown" >/dev/null || true
wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""
if [[ "$NET_MODE" == "mq" ]]; then
    teardown_mq_tap
else
    stop_passt
fi
grep -E "I/O topology:|TLS 1.3|RSS per-queue rx_pkts=|shutdown summary:" "$METAL_LOG" || true

# =========================================================================
# GUEST B: Matching Linux 7.3.8 KVM VM running Glommio (io_uring + DmaFile)
# =========================================================================
INITRD="$WORK_DIR/initramfs.cpio.gz"
build_linux_initramfs "$INITRD"
NVME_LINUX="$WORK_DIR/nvme-linux.img"
truncate -s 4M "$NVME_LINUX"

LINUX_LOG="$WORK_DIR/serial-linux.log"
LINUX_NET_ARGS=()
if [[ "$NET_MODE" == "mq" ]]; then
    setup_mq_tap
    LINUX_HOST="10.0.2.15"
    LINUX_HTTP="8080"
    LINUX_TLS="8443"
    LINUX_H3="8443"
    LINUX_UDP="9000"
    MQ_VECTORS="$((2 * SMP_CORES + 2))"
    LINUX_NET_ARGS=(
        -netdev "tap,id=net0,ifname=tap0,script=no,downscript=no,queues=${SMP_CORES}"
        -device "virtio-net-pci,netdev=net0,disable-legacy=on,mq=on,vectors=${MQ_VECTORS},romfile="
    )
else
    LINUX_HOST="127.0.0.1"
    LINUX_HTTP="$(alloc_port)"
    LINUX_TLS="$(alloc_port)"
    LINUX_H3="$(alloc_udp_port)"
    LINUX_UDP="$(alloc_udp_port)"
    LINUX_SOCK="$WORK_DIR/passt-linux.sock"
    start_passt "$LINUX_SOCK" "$LINUX_HTTP" "$LINUX_TLS" "$LINUX_H3" "$LINUX_UDP"
    LINUX_NET_ARGS=(
        -netdev "stream,id=net0,server=off,addr.type=unix,addr.path=$LINUX_SOCK"
        -device "virtio-net-pci,netdev=net0,disable-legacy=on,romfile="
    )
fi

LINUX_SIZE_KB="$(( ( $(stat -c%s "$LINUX_KERNEL") + $(stat -c%s "$INITRD") ) / 1024 ))"
T0_NS="$(date +%s%N)"
qemu-system-x86_64 \
    -machine q35 -enable-kvm -cpu host -smp "$SMP_CORES" -m 256M \
    -nodefaults -nographic -vga none -serial "file:$LINUX_LOG" -no-reboot \
    -kernel "$LINUX_KERNEL" \
    -initrd "$INITRD" \
    -append "console=ttyS0 quiet panic=-1" \
    -drive "id=nvme0,format=raw,if=none,file=$NVME_LINUX" \
    -device nvme,drive=nvme0,serial=GLOMMIO-WAL-0 \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \
    "${LINUX_NET_ARGS[@]}" \
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

LINUX_BOOT_MS="$(wait_http_ready_ms "$LINUX_HOST" "$LINUX_HTTP" "$T0_NS" "$LINUX_LOG")" || {
    echo "error: Linux Glommio guest failed to become ready" >&2
    cat "$LINUX_LOG" >&2
    exit 1
}
echo ""
echo ">>> Guest B: Linux ${KREL} KVM VM + Glommio io_uring (smp=${SMP_CORES}, net=${NET_MODE})"
echo "    artifact_size = ${LINUX_SIZE_KB} KiB (vmlinuz + minimal busybox initramfs)"
echo "    cold_boot_ms  = ${LINUX_BOOT_MS} ms (direct -kernel boot + insmod + static IP -> HTTP 200)"
"$LOADGEN" "linux-glommio-vm-${NET_MODE}" "$LINUX_HTTP" "$LINUX_TLS" "$LINUX_UDP" "$LINUX_HOST" "$LINUX_H3" || {
    echo "=== Linux guest serial log ===" >&2
    cat "$LINUX_LOG" >&2
    exit 1
}

curl -fsS --max-time 5 "http://${LINUX_HOST}:${LINUX_HTTP}/shutdown" >/dev/null || true
wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""
if [[ "$NET_MODE" == "mq" ]]; then
    teardown_mq_tap
else
    stop_passt
fi
grep "shutdown summary:" "$LINUX_LOG" || true
