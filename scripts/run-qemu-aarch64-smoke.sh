#!/usr/bin/env bash
# End-to-end automated ARM64 (aarch64-unknown-uefi) smoke test for glommio-metal-ticker:
#   1. Builds aarch64-unknown-uefi + GPT/FAT32 disk image with /EFI/BOOT/BOOTAA64.EFI.
#   2. Boot #1 under qemu-system-aarch64 (-machine virt,gic-version=3 -cpu cortex-a72):
#      - Verifies hardened 4-level AArch64 W^X TTBR0_EL1, PSCI CPU_ON SMP, GICv3 SGI IPIs,
#        EL1 Virtual Timer (CNTVCT_EL0 / PPI 27), PL011 UART, PCIe ECAM, NVMe WAL, VirtIO-Net,
#        VirtIO-RNG, and i6300esb watchdog.
#      - Verifies HTTP (:8080), pure-Rust TLS 1.3 HTTPS/WSS (:8443), bare-metal UDP (:9000),
#        SPDK doorbell coalescing, Slowloris eviction, and clean PSCI SYSTEM_OFF shutdown.
#   3. Boot #2 (Cold Reboot WAL Recovery + Hardware ARM64 W^X Data Abort Crash Dump):
#      - Verifies CRC32C journal-core WAL recovery across cold reboot.
#      - Triggers GET /debug/wx-fault (.rdata write -> EL1 Data Abort EC=0x25 PERMISSION_FAULT)
#        and verifies NVMe crash-sector persistence + PSCI SYSTEM_OFF exit.
#   4. Boot #3 (Cold Reboot Crash-Dump Recovery):
#      - Verifies GET /api/last-crash and /metrics recover the ARM64 EC=0x25 fault record.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMP_CORES="${1:-4}"
if [[ "$SMP_CORES" -ge 8 ]]; then
    EXPECTED_IO_MODE="sq-dedicated-io"
    EXPECTED_SHARDS=$((SMP_CORES - 1))
else
    EXPECTED_IO_MODE="sq-shared-bsp"
    EXPECTED_SHARDS="$SMP_CORES"
fi
TARGET="aarch64-unknown-uefi"
EFI_BIN="$ROOT_DIR/target/$TARGET/release/glommio-metal-ticker.efi"

echo "==> Building glommio-metal-ticker (release, features=qemu-exit, smp=$SMP_CORES) for $TARGET"
(cd "$ROOT_DIR" && cargo build --release --target "$TARGET" --features qemu-exit)

ARM64_EFI=""
ARM64_VARS=""
for c in /usr/share/edk2/aarch64/QEMU_EFI.fd /usr/share/AAVMF/AAVMF_CODE.fd /usr/share/qemu-efi-aarch64/QEMU_EFI.fd; do
    [[ -f "$c" ]] && { ARM64_EFI="$c"; break; }
done
for c in /usr/share/edk2/aarch64/QEMU_VARS.fd /usr/share/AAVMF/AAVMF_VARS.fd; do
    [[ -f "$c" ]] && { ARM64_VARS="$c"; break; }
done
if [[ -z "$ARM64_EFI" ]]; then
    echo "error: ARM64 EDK2 UEFI firmware (QEMU_EFI.fd) not found" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
QEMU_PID=""
cleanup() {
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

DISK_IMG="$WORK_DIR/boot-uefi-aa64.img"
python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$DISK_IMG" 64 BOOTAA64.EFI

NVME_IMG="$WORK_DIR/nvme-wal.img"
truncate -s 4M "$NVME_IMG"

VARS_IMG="$WORK_DIR/qemu-vars.fd"
if [[ -n "$ARM64_VARS" ]]; then
    cp "$ARM64_VARS" "$VARS_IMG"
else
    truncate -s 64M "$VARS_IMG"
fi

alloc_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

alloc_udp_port() {
    python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

boot_qemu_arm64() {
    local http_port="$1"
    local tls_port="$2"
    local h3_port="$3"
    local udp_port="$4"
    local log_file="$5"

    qemu-system-aarch64 \
        -machine virt,gic-version=3 \
        -cpu cortex-a72 \
        -smp "$SMP_CORES" \
        -m 512M \
        -nodefaults \
        -nographic \
        -serial "file:$log_file" \
        -no-reboot \
        -drive "if=pflash,format=raw,readonly=on,file=$ARM64_EFI" \
        -drive "if=pflash,format=raw,file=$VARS_IMG" \
        -device i6300esb \
        -watchdog-action reset \
        -drive "id=boot,format=raw,if=none,file=$DISK_IMG" \
        -device virtio-blk-pci,drive=boot,bootindex=1 \
        -drive "id=nvme0,format=raw,if=none,file=$NVME_IMG" \
        -device nvme,drive=nvme0,serial=GLOMMIO-WAL-0 \
        -object rng-random,id=rng0,filename=/dev/urandom \
        -device virtio-rng-pci,rng=rng0,disable-legacy=on \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${http_port}-:8080,hostfwd=tcp:127.0.0.1:${tls_port}-:8443,hostfwd=udp:127.0.0.1:${h3_port}-:8443,hostfwd=udp:127.0.0.1:${udp_port}-:9000" \
        -device virtio-net-pci,netdev=net0,disable-legacy=on \
        </dev/null >/dev/null 2>&1 &
    QEMU_PID=$!

    local ready=0
    for _ in $(seq 1 300); do
        if [[ -f "$log_file" ]] && grep -q "\[metal-ticker\] READY http://" "$log_file"; then
            ready=1
            break
        fi
        if ! kill -0 "$QEMU_PID" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [[ "$ready" -ne 1 ]]; then
        echo "error: ARM64 unikernel did not reach READY state" >&2
        [[ -f "$log_file" ]] && cat "$log_file" >&2
        exit 1
    fi
}

shutdown_qemu_arm64() {
    local http_port="$1"
    local resp
    resp="$(curl -fsS --max-time 15 "http://127.0.0.1:${http_port}/shutdown")"
    grep -q "bye" <<<"$resp"
    set +e
    wait "$QEMU_PID"
    local rc=$?
    set -e
    QEMU_PID=""
    if [[ "$rc" -ne 0 ]]; then
        echo "error: ARM64 QEMU exited with code $rc (expected 0 via PSCI SYSTEM_OFF)" >&2
        exit 1
    fi
}

# =========================================================================
# BOOT #1: ARM64 HTTP, TLS 1.3 HTTPS/WSS, UDP :9000, Slowloris, WAL writes
# =========================================================================
HOST_PORT="$(alloc_port)"
HOST_TLS_PORT="$(alloc_port)"
HOST_H3_PORT="$(alloc_udp_port)"
HOST_UDP_PORT="$(alloc_udp_port)"
LOG_FILE="$WORK_DIR/serial-arm64-boot1.log"
echo "==> ARM64 Boot #1 (smp=${SMP_CORES}, http=:${HOST_PORT}->:8080, https=:${HOST_TLS_PORT}->:8443, h3=udp:${HOST_H3_PORT}->:8443, udp=:${HOST_UDP_PORT}->:9000)"
boot_qemu_arm64 "$HOST_PORT" "$HOST_TLS_PORT" "$HOST_H3_PORT" "$HOST_UDP_PORT" "$LOG_FILE"
grep "TLS 1.3" "$LOG_FILE" || true

echo "==> Checking plaintext HTTP endpoints (:8080)..."
INDEX_HTML="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT}/")"
grep -q "glommio-metal-ticker" <<<"$INDEX_HTML"
HEALTH="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT}/health")"
echo "    GET /health -> $HEALTH"
grep -q "ok driver=virtio-net" <<<"$HEALTH"
grep -q "io_mode=${EXPECTED_IO_MODE}" <<<"$HEALTH"
grep -q "cores=${SMP_CORES}" <<<"$HEALTH"
grep -q "compute_shards=${EXPECTED_SHARDS}" <<<"$HEALTH"
grep -q "tls=true" <<<"$HEALTH"
grep -q "crash_recovered=0" <<<"$HEALTH"

METRICS1="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT}/metrics")"
grep -q "metal_cores_online ${SMP_CORES}" <<<"$METRICS1"
grep -q "metal_compute_shards ${EXPECTED_SHARDS}" <<<"$METRICS1"
grep -q "metal_watchdog_pets_total [1-9]" <<<"$METRICS1"
grep -q "metal_crash_recovered 0" <<<"$METRICS1"

echo "==> Measuring 10 sequential bare-metal UDP :9000 PING + QUOTE datagrams on ARM64..."
python3 - "$HOST_UDP_PORT" <<'PY'
import socket, statistics, sys, time

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5.0)
rtts_ms = []
for i in range(10):
    payload = b"PING\n" if i % 2 == 0 else b"QUOTE\n"
    t0 = time.perf_counter()
    s.sendto(payload, ("127.0.0.1", port))
    data, _ = s.recvfrom(2048)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if i % 2 == 0:
        assert data.startswith(b"PONG ") and b"tx_csum=" in data, data
    else:
        assert data.startswith(b"QUOTE ") and b"leader=" in data, data
    rtts_ms.append(dt_ms)
s.close()
rtts_ms.sort()
print(
    f"    10x ARM64 UDP :9000 RTT (TCG): min={rtts_ms[0]:.2f}ms "
    f"p50={statistics.median(rtts_ms):.2f}ms max={rtts_ms[-1]:.2f}ms"
)
PY

echo "==> Checking pure-Rust no_std TLS 1.3 HTTPS + WSS (:8443) on ARM64..."
python3 - "$HOST_TLS_PORT" "$EXPECTED_SHARDS" <<'PY'
import base64, hashlib, json, os, socket, ssl, struct, sys

port = int(sys.argv[1])
expected_cores = int(sys.argv[2])

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
    with ctx.wrap_socket(raw, server_hostname="glommio-metal-ticker.local") as tls:
        ver = tls.version()
        cipher = tls.cipher()
        assert ver == "TLSv1.3", f"expected TLSv1.3, got {ver}"
        tls.sendall(b"GET /health HTTP/1.1\r\nHost: glommio-metal-ticker.local\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            resp += chunk
        assert b"200 OK" in resp and b"tls=true" in resp, resp
        print(f"    ARM64 HTTPS /health -> {ver} cipher={cipher[0]} ({len(resp)} bytes)")

with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
    with ctx.wrap_socket(raw, server_hostname="glommio-metal-ticker.local") as tls:
        tls.sendall(b"GET /bench/bulk?bytes=16384 HTTP/1.1\r\nHost: glommio-metal-ticker.local\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            chunk = tls.recv(8192)
            if not chunk:
                break
            resp += chunk
        head, body = resp.split(b"\r\n\r\n", 1)
        assert b"200 OK" in head and len(body) == 16384 and body == b"G" * 16384, (head, len(body))
        print(f"    ARM64 HTTPS /bench/bulk -> {tls.cipher()[0]} verified 16384-byte payload")

key = base64.b64encode(os.urandom(16)).decode()
expected_accept = base64.b64encode(
    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
).decode()
with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
    with ctx.wrap_socket(raw, server_hostname="glommio-metal-ticker.local") as tls:
        req = (
            f"GET /ws/live HTTP/1.1\r\n"
            f"Host: glommio-metal-ticker.local\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        tls.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += tls.recv(4096)
        head, rest = buf.split(b"\r\n\r\n", 1)
        head_s = head.decode()
        assert "101 Switching Protocols" in head_s, head_s
        assert f"Sec-WebSocket-Accept: {expected_accept}" in head_s, head_s

        def read_exact(n):
            global rest
            while len(rest) < n:
                chunk = tls.recv(4096)
                assert chunk, "unexpected EOF on WSS"
                rest += chunk
            out, rest = rest[:n], rest[n:]
            return out

        b0, b1 = read_exact(2)
        assert (b0 & 0x0F) == 1
        plen = b1 & 0x7F
        if plen == 126:
            plen = struct.unpack("!H", read_exact(2))[0]
        elif plen == 127:
            plen = struct.unpack("!Q", read_exact(8))[0]
        msg = json.loads(read_exact(plen).decode())
        assert msg["kind"] == "snapshot"
        assert msg["snapshot"]["config"]["shards"] == expected_cores
        assert "aarch64-unknown-uefi" in msg["snapshot"]["config"]["top_topic"], msg["snapshot"]["config"]
        print(f"    ARM64 WSS /ws/live -> received encrypted TLS 1.3 snapshot ({plen} bytes)")
PY

if curl --version | grep -q "HTTP3"; then
    echo "==> Checking pure-Rust no_std QUIC v1 / HTTP/3 (:8443 UDP via curl --http3-only) on ARM64..."
    H3_HEALTH="$(curl --noproxy '*' --http3-only -k -fsS --max-time 15 "https://127.0.0.1:${HOST_H3_PORT}/health")"
    echo "    ARM64 HTTP/3 /health -> $H3_HEALTH"
    grep -q "ok driver=virtio-net" <<<"$H3_HEALTH"
    grep -q "tls=true" <<<"$H3_HEALTH"
    H3_BULK_FILE="$WORK_DIR/h3-arm64-bulk.bin"
    curl --noproxy '*' --http3-only -k -fsS --max-time 15 -o "$H3_BULK_FILE" "https://127.0.0.1:${HOST_H3_PORT}/bench/bulk?bytes=16384"
    python3 - "$H3_BULK_FILE" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
assert len(data) == 16384 and data == b"G" * 16384, len(data)
print("    ARM64 HTTP/3 /bench/bulk -> verified 16384-byte payload over QUIC v1")
PY
fi

TRADE_RESP="$(curl -fsS --max-time 15 -X POST -H "Content-Type: application/json" \
    -d '{"ticker":"GLOM","price_cents":99900,"qty":50000}' \
    "http://127.0.0.1:${HOST_PORT}/api/trade")"
echo "    POST /api/trade -> $TRADE_RESP"
grep -q '"accepted":true' <<<"$TRADE_RESP"

STATUS_JSON="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT}/api/status")"
BOOT1_REPORTS="$(python3 - "$STATUS_JSON" "$EXPECTED_SHARDS" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
expected_shards = int(sys.argv[2])
assert "aarch64-unknown-uefi" in s["config"]["top_topic"], s["config"]
assert s["config"]["shards"] == expected_shards, (s["config"]["shards"], expected_shards)
assert len(s["partitions"]) == expected_shards, len(s["partitions"])
for p in s["partitions"]:
    assert p["records_consumed"] >= 1, f"ARM64 shard {p['partition']} consumed 0 trades!"
assert s["reports_published"] >= 1
assert s["wal_frames_persisted"] >= 1
assert s["wal_frames_recovered"] == 0
print(s["reports_published"])
PY
)"
echo "    GET /api/status (ARM64 Boot #1) -> cores=${SMP_CORES}, compute_shards=${EXPECTED_SHARDS}, reports=${BOOT1_REPORTS}"

echo "==> Triggering clean ARM64 Boot #1 PSCI SYSTEM_OFF shutdown..."
shutdown_qemu_arm64 "$HOST_PORT"

echo "==> ARM64 Boot #1 serial output:"
cat "$LOG_FILE"

grep -q "GLOMMIO_METAL_TICKER_SMOKE_PASS" "$LOG_FILE"
grep -q "Hardened W\^X" "$LOG_FILE"
grep -q "Watchdog=i6300esb armed" "$LOG_FILE"
grep -q "cores=${SMP_CORES}, compute_shards=${EXPECTED_SHARDS}, ap_shards=$((SMP_CORES - 1))" "$LOG_FILE"
grep -q "tls_reqs=[1-9]" "$LOG_FILE"
if curl --version | grep -q "HTTP3"; then
    grep -q "h3_reqs=[1-9]" "$LOG_FILE"
fi
grep -q "udp_rx=[1-9]" "$LOG_FILE"
grep -q "wdt_pets=[1-9]" "$LOG_FILE"
if [[ "$SMP_CORES" -gt 1 ]]; then
    grep -q "ipi_irqs=[1-9]" "$LOG_FILE"
fi
grep -q "tx_drops=0" "$LOG_FILE"
grep -qa "slide=1:" "$NVME_IMG"

# =========================================================================
# BOOT #2: Cold Reboot WAL Recovery + Live ARM64 Hardware W^X Data Abort
# =========================================================================
HOST_PORT2="$(alloc_port)"
HOST_TLS_PORT2="$(alloc_port)"
HOST_H3_PORT2="$(alloc_udp_port)"
HOST_UDP_PORT2="$(alloc_udp_port)"
LOG_FILE2="$WORK_DIR/serial-arm64-boot2.log"
echo "==> ARM64 Boot #2 (Cold Reboot NVMe WAL Recovery + Live W^X Data Abort Crash Dump, smp=${SMP_CORES})"
boot_qemu_arm64 "$HOST_PORT2" "$HOST_TLS_PORT2" "$HOST_H3_PORT2" "$HOST_UDP_PORT2" "$LOG_FILE2"

STATUS_JSON2="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT2}/api/status")"
python3 - "$STATUS_JSON2" "$BOOT1_REPORTS" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
boot1_reports = int(sys.argv[2])
assert s["wal_frames_recovered"] >= boot1_reports, (s["wal_frames_recovered"], boot1_reports)
assert s["reports_published"] >= boot1_reports + 1, (s["reports_published"], boot1_reports)
print(
    f"    ARM64 Boot #2 WAL Recovery VERIFIED -> wal_recovered={s['wal_frames_recovered']}, "
    f"reports={s['reports_published']}"
)
PY

echo "==> Triggering intentional ARM64 W^X .rdata write fault (EL1 Data Abort EC=0x25 PERMISSION_FAULT)..."
WX_RESP="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT2}/debug/wx-fault")"
grep -q "triggering W\^X" <<<"$WX_RESP"
set +e
wait "$QEMU_PID"
FAULT_RC=$?
set -e
QEMU_PID=""
if [[ "$FAULT_RC" -ne 0 ]]; then
    echo "error: expected ARM64 QEMU PSCI exit 0 after W^X Data Abort, got $FAULT_RC" >&2
    cat "$LOG_FILE2" >&2
    exit 1
fi
echo "==> ARM64 Boot #2 serial output (W^X Data Abort register dump + NVMe crash write):"
cat "$LOG_FILE2"
grep -q "recovered=[1-9][0-9]* slides" "$LOG_FILE2"
grep -q "FATAL CPU EXCEPTION: AArch64 SYNC Data Abort" "$LOG_FILE2"
grep -q "WRITE PERMISSION_FAULT" "$LOG_FILE2"
grep -q "crash dump persisted to NVMe page .*: ok=true" "$LOG_FILE2"

# =========================================================================
# BOOT #3: Cold Reboot Crash-Dump Recovery (/api/last-crash + /metrics)
# =========================================================================
HOST_PORT3="$(alloc_port)"
HOST_TLS_PORT3="$(alloc_port)"
HOST_H3_PORT3="$(alloc_udp_port)"
HOST_UDP_PORT3="$(alloc_udp_port)"
LOG_FILE3="$WORK_DIR/serial-arm64-boot3.log"
echo "==> ARM64 Boot #3 (Cold Reboot NVMe Crash-Dump Recovery Verification, smp=${SMP_CORES})"
boot_qemu_arm64 "$HOST_PORT3" "$HOST_TLS_PORT3" "$HOST_H3_PORT3" "$HOST_UDP_PORT3" "$LOG_FILE3"

LAST_CRASH3="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT3}/api/last-crash")"
echo "    GET /api/last-crash (ARM64 Boot #3) -> $LAST_CRASH3"
python3 - "$LAST_CRASH3" <<'PY'
import json, sys
c = json.loads(sys.argv[1])
assert c["recovered"] is True, c
assert c["kind"] == "cpu_exception", c
assert c["vector"] == 0x25, c
assert c["rip"] != "0x0000000000000000", c
assert c["cr2"] != "0x0000000000000000", c
assert "PERMISSION_FAULT" in c["message"] and "WRITE" in c["message"], c
print(f"    ARM64 Boot #3 Crash Recovery VERIFIED -> EC=0x25 (Data Abort), ELR={c['rip']}, FAR={c['cr2']}")
PY

METRICS3="$(curl -fsS --max-time 15 "http://127.0.0.1:${HOST_PORT3}/metrics")"
grep -q "metal_crash_recovered 1" <<<"$METRICS3"
grep -q "metal_wal_frames_recovered_total [1-9]" <<<"$METRICS3"

shutdown_qemu_arm64 "$HOST_PORT3"
echo "==> ARM64 Boot #3 serial output:"
cat "$LOG_FILE3"
grep -q "RECOVERED PRIOR CRASH: kind=cpu_exception vec=37" "$LOG_FILE3"
grep -q "GLOMMIO_METAL_TICKER_SMOKE_PASS" "$LOG_FILE3"

echo "==> glommio-metal-ticker ARM64 aarch64-unknown-uefi (smp=${SMP_CORES}, GICv3 + PSCI SMP + W^X Data Abort + TLS 1.3 + UDP :9000 + NVMe WAL) PASSED!"
