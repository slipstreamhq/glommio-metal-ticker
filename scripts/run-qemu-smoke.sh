#!/usr/bin/env bash
# End-to-end automated smoke test for glommio-metal-ticker:
#   1. Builds the exact GPT + FAT32 UEFI disk image used for AWS EC2 Nitro AMIs.
#   2. Boot #1 under QEMU/KVM + OVMF with PCIe NVMe WAL + virtio-net (MSI-X, DHCPv4):
#      - HTTP (:8080) endpoints: /, /style.css, /app.js, /health (20x RTT), /api/trade, /api/status, WS /ws/live
#      - Pure-Rust no_std TLS 1.3 (:8443): HTTPS /health + /api/status + WSS /ws/live (verified by OpenSSL/Python ssl)
#      - Slowloris idle connection eviction (partial HTTP header stalled until server evicts slot)
#      - Clean /shutdown + host verification of persisted journal-core WAL slides in nvme-wal.img
#   3. Boot #2 (Cold Reboot Recovery) reusing the EXACT SAME nvme-wal.img:
#      - Verifies CRC32C journal-core WAL recovery on boot (`wal_frames_recovered >= 1`,
#        monotonic sequence continuation, and preserved slide history).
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
TARGET="x86_64-unknown-uefi"
EFI_BIN="$ROOT_DIR/target/$TARGET/debug/glommio-metal-ticker.efi"

echo "==> Building glommio-metal-ticker (features=qemu-exit, smp=$SMP_CORES) for $TARGET"
(cd "$ROOT_DIR" && cargo build --target "$TARGET" --features qemu-exit)

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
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

DISK_IMG="$WORK_DIR/boot-uefi.img"
python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$DISK_IMG" 64

NVME_IMG="$WORK_DIR/nvme-wal.img"
truncate -s 4M "$NVME_IMG"

alloc_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

alloc_udp_port() {
    python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

ACCEL_ARGS=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu host)
fi

boot_qemu() {
    local http_port="$1"
    local tls_port="$2"
    local h3_port="$3"
    local udp_port="$4"
    local log_file="$5"

    qemu-system-x86_64 \
        -machine q35 \
        "${ACCEL_ARGS[@]}" \
        -smp "$SMP_CORES" \
        -m 256M \
        -nodefaults \
        -nographic \
        -vga none \
        -serial "file:$log_file" \
        -no-reboot \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -device i6300esb \
        -watchdog-action reset \
        -bios "$OVMF_BIOS" \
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
    for _ in $(seq 1 150); do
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
        echo "error: unikernel did not reach READY state" >&2
        [[ -f "$log_file" ]] && cat "$log_file" >&2
        exit 1
    fi
}

shutdown_qemu() {
    local http_port="$1"
    curl -fsS --max-time 5 "http://127.0.0.1:${http_port}/shutdown" | grep -q "bye"
    set +e
    wait "$QEMU_PID"
    local rc=$?
    set -e
    QEMU_PID=""
    if [[ "$rc" -ne 33 ]]; then
        echo "error: QEMU exited with code $rc (expected 33)" >&2
        exit 1
    fi
}

# =========================================================================
# BOOT #1: HTTP, TLS 1.3 HTTPS/WSS, Slowloris timeout eviction, WAL writes
# =========================================================================
HOST_PORT="$(alloc_port)"
HOST_TLS_PORT="$(alloc_port)"
HOST_H3_PORT="$(alloc_udp_port)"
HOST_UDP_PORT="$(alloc_udp_port)"
LOG_FILE="$WORK_DIR/serial-boot1.log"
echo "==> Boot #1 (smp=${SMP_CORES}, http=:${HOST_PORT}->:8080, https=:${HOST_TLS_PORT}->:8443, h3=udp:${HOST_H3_PORT}->:8443, udp=:${HOST_UDP_PORT}->:9000)"
boot_qemu "$HOST_PORT" "$HOST_TLS_PORT" "$HOST_H3_PORT" "$HOST_UDP_PORT" "$LOG_FILE"
grep "TLS 1.3" "$LOG_FILE" || true

echo "==> Checking plaintext HTTP endpoints (:8080)..."
INDEX_HTML="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/")"
grep -q "glommio-metal-ticker" <<<"$INDEX_HTML"
STYLE_CSS="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/style.css")"
grep -q "topbar" <<<"$STYLE_CSS"
APP_JS="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/app.js")"
grep -q "connectWs" <<<"$APP_JS"

HEALTH="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/health")"
echo "    GET /health -> $HEALTH"
grep -q "ok driver=virtio-net" <<<"$HEALTH"
grep -q "io_mode=${EXPECTED_IO_MODE}" <<<"$HEALTH"
grep -q "net_q=1" <<<"$HEALTH"
grep -q "tx_csum=" <<<"$HEALTH"
grep -q "cores=${SMP_CORES}" <<<"$HEALTH"
grep -q "compute_shards=${EXPECTED_SHARDS}" <<<"$HEALTH"
grep -q "msix=true" <<<"$HEALTH"
grep -q "tls=true" <<<"$HEALTH"
grep -q "crash_recovered=0" <<<"$HEALTH"

METRICS1="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/metrics")"
grep -q "metal_cores_online ${SMP_CORES}" <<<"$METRICS1"
grep -q "metal_compute_shards ${EXPECTED_SHARDS}" <<<"$METRICS1"
grep -q "metal_watchdog_pets_total [1-9]" <<<"$METRICS1"
grep -q "metal_crash_recovered 0" <<<"$METRICS1"
LAST_CRASH1="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/api/last-crash")"
grep -q '"recovered":false' <<<"$LAST_CRASH1"
echo "    GET /metrics + /api/last-crash (Boot #1) OK (watchdog active, no prior crash)"

echo "==> Measuring 20 sequential HTTP /health RTTs (MSI-X interrupt wakeups)..."
python3 - "$HOST_PORT" <<'PY'
import socket, statistics, sys, time

port = int(sys.argv[1])
req = f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
rtts_ms = []
for _ in range(20):
    t0 = time.perf_counter()
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(req)
    resp = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        resp += chunk
    s.close()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert b"200 OK" in resp and b"msix=true" in resp, resp
    rtts_ms.append(dt_ms)

rtts_ms.sort()
print(
    f"    20x GET /health RTT: min={rtts_ms[0]:.2f}ms "
    f"p50={statistics.median(rtts_ms):.2f}ms "
    f"p95={rtts_ms[18]:.2f}ms max={rtts_ms[-1]:.2f}ms"
)
PY

echo "==> Measuring 20 sequential bare-metal UDP :9000 PING + QUOTE datagrams (zero-copy + TX csum offload)..."
python3 - "$HOST_UDP_PORT" <<'PY'
import socket, statistics, sys, time

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
rtts_ms = []
for i in range(20):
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
    f"    20x UDP :9000 RTT: min={rtts_ms[0]:.2f}ms "
    f"p50={statistics.median(rtts_ms):.2f}ms "
    f"p95={rtts_ms[18]:.2f}ms max={rtts_ms[-1]:.2f}ms"
)
PY

echo "==> Checking SPDK doorbell coalescing & UDP metrics in /metrics..."
METRICS_POST_UDP="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/metrics")"
python3 - "$METRICS_POST_UDP" <<'PY'
import sys
m = {}
for line in sys.argv[1].splitlines():
    if line and not line.startswith("#"):
        k, v = line.split()[:2]
        m[k] = float(v)
assert m["metal_net_tx_csum_offload"] in (0.0, 1.0), m
assert m["metal_udp_rx_datagrams_total"] >= 20, m
assert m["metal_udp_tx_datagrams_total"] >= 20, m
pkts = m["metal_net_rx_packets_total"] + m["metal_net_tx_packets_total"]
dbs = m["metal_net_doorbell_rings_total"]
assert pkts > dbs > 0, f"expected SPDK doorbell coalescing (pkts={pkts} > doorbells={dbs})"
print(
    f"    SPDK batching VERIFIED -> pkts={int(pkts)} (rx={int(m['metal_net_rx_packets_total'])}, "
    f"tx={int(m['metal_net_tx_packets_total'])}) with {int(dbs)} MMIO doorbells "
    f"({pkts / dbs:.2f}x pkts/doorbell)"
)
PY

echo "==> Checking pure-Rust no_std TLS 1.3 HTTPS + WSS (:8443 via OpenSSL/Python ssl)..."
python3 - "$HOST_TLS_PORT" "$EXPECTED_SHARDS" <<'PY'
import base64, hashlib, json, os, socket, ssl, struct, sys

port = int(sys.argv[1])
expected_cores = int(sys.argv[2])

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

# 1. HTTPS GET /health + 16 KiB /bench/bulk over TLS 1.3
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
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
        print(f"    HTTPS /health -> {ver} cipher={cipher[0]} ({len(resp)} bytes)")

with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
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
        print(f"    HTTPS /bench/bulk -> {tls.cipher()[0]} verified 16384-byte payload")

# 2. WSS /ws/live over TLS 1.3
key = base64.b64encode(os.urandom(16)).decode()
expected_accept = base64.b64encode(
    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
).decode()
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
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
        print(f"    WSS /ws/live -> received encrypted TLS 1.3 snapshot ({plen} bytes)")
PY

if curl --version | grep -q "HTTP3"; then
    echo "==> Checking pure-Rust no_std QUIC v1 / HTTP/3 (:8443 UDP via curl --http3-only)..."
    H3_HEALTH="$(curl --noproxy '*' --http3-only -k -fsS --max-time 8 "https://127.0.0.1:${HOST_H3_PORT}/health")"
    echo "    HTTP/3 /health -> $H3_HEALTH"
    grep -q "ok driver=virtio-net" <<<"$H3_HEALTH"
    grep -q "tls=true" <<<"$H3_HEALTH"
    H3_BULK_FILE="$WORK_DIR/h3-bulk.bin"
    curl --noproxy '*' --http3-only -k -fsS --max-time 8 -o "$H3_BULK_FILE" "https://127.0.0.1:${HOST_H3_PORT}/bench/bulk?bytes=16384"
    python3 - "$H3_BULK_FILE" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
assert len(data) == 16384 and data == b"G" * 16384, len(data)
print("    HTTP/3 /bench/bulk -> verified 16384-byte payload over QUIC v1")
PY
fi

echo "==> Verifying Slowloris HTTP idle timeout eviction..."
python3 - "$HOST_PORT" <<'PY'
import socket, sys, time

port = int(sys.argv[1])
# Open a Slowloris client that sends an incomplete HTTP header and stalls.
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(b"GET /health HTTP/1.1\r\nHost: slowloris")
s.settimeout(4.0)
t0 = time.perf_counter()
try:
    data = s.recv(64)
    # EOF or RST indicates the server evicted our stalled connection.
except (ConnectionResetError, BrokenPipeError, OSError):
    data = b""
dt = time.perf_counter() - t0
s.close()
assert data == b"", f"expected eviction, got {data!r}"
print(f"    Slowloris client evicted cleanly after {dt:.2f}s")
PY

TRADE_RESP="$(curl -fsS --max-time 5 -X POST -H "Content-Type: application/json" \
    -d '{"ticker":"GLOM","price_cents":99900,"qty":50000}' \
    "http://127.0.0.1:${HOST_PORT}/api/trade")"
echo "    POST /api/trade -> $TRADE_RESP"
grep -q '"accepted":true' <<<"$TRADE_RESP"

STATUS_JSON="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/api/status")"
BOOT1_REPORTS="$(python3 - "$STATUS_JSON" "$EXPECTED_SHARDS" "$EXPECTED_IO_MODE" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
expected_shards = int(sys.argv[2])
expected_mode = sys.argv[3]
assert s["config"]["partitions"] == expected_shards, (s["config"]["partitions"], expected_shards)
assert s["config"]["shards"] == expected_shards, (s["config"]["shards"], expected_shards)
assert len(s["partitions"]) == expected_shards, (len(s["partitions"]), expected_shards)
if expected_mode == "sq-dedicated-io":
    # Prove Core 0 (APIC 0) is excluded from compute shards in sq-dedicated-io mode!
    apics = [p["apic_id"] for p in s["partitions"]]
    assert 0 not in apics, f"Core 0 (APIC 0) must not host compute shards in sq-dedicated-io: {apics}"
for p in s["partitions"]:
    assert p["records_consumed"] >= 1, f"core/shard {p['partition']} consumed 0 trades!"
assert s["reports_published"] >= 1
assert s["wal_frames_persisted"] >= 1
assert s["wal_frames_recovered"] == 0
assert len(s["latest_report"]["top"]) >= 1
print(s["reports_published"])
PY
)"
echo "    GET /api/status (Boot #1) -> cores=${SMP_CORES}, compute_shards=${EXPECTED_SHARDS}, io_mode=${EXPECTED_IO_MODE}, reports=${BOOT1_REPORTS}"

echo "==> Triggering clean Boot #1 shutdown..."
shutdown_qemu "$HOST_PORT"

echo "==> Boot #1 serial output:"
cat "$LOG_FILE"

grep -q "GLOMMIO_METAL_TICKER_SMOKE_PASS" "$LOG_FILE"
grep -q "Hardened W\^X CR3 active" "$LOG_FILE"
grep -q "Watchdog=i6300esb armed" "$LOG_FILE"
grep -q "I/O topology: mode=${EXPECTED_IO_MODE}, net_q=1" "$LOG_FILE"
grep -q "cores=${SMP_CORES}, compute_shards=${EXPECTED_SHARDS}, ap_shards=$((SMP_CORES - 1))" "$LOG_FILE"
grep -q "tls_reqs=[1-9]" "$LOG_FILE"
if curl --version | grep -q "HTTP3"; then
    grep -q "h3_reqs=[1-9]" "$LOG_FILE"
fi
grep -q "timeouts=[1-9]" "$LOG_FILE"
grep -q "wdt_pets=[1-9]" "$LOG_FILE"
grep -q "msix_irqs=[1-9]" "$LOG_FILE"
if [[ "$SMP_CORES" -gt 1 ]]; then
    grep -q "ipi_irqs=[1-9]" "$LOG_FILE"
fi
grep -q "tx_drops=0" "$LOG_FILE"
grep -qa "slide=1:" "$NVME_IMG"

# =========================================================================
# BOOT #2: Cold Reboot WAL Recovery + Live Hardware W^X #PF Crash Injection
# =========================================================================
HOST_PORT2="$(alloc_port)"
HOST_TLS_PORT2="$(alloc_port)"
HOST_H3_PORT2="$(alloc_udp_port)"
HOST_UDP_PORT2="$(alloc_udp_port)"
LOG_FILE2="$WORK_DIR/serial-boot2.log"
echo "==> Boot #2 (Cold Reboot NVMe WAL Recovery + Live W^X #PF Crash Dump, smp=${SMP_CORES})"
boot_qemu "$HOST_PORT2" "$HOST_TLS_PORT2" "$HOST_H3_PORT2" "$HOST_UDP_PORT2" "$LOG_FILE2"

STATUS_JSON2="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT2}/api/status")"
python3 - "$STATUS_JSON2" "$BOOT1_REPORTS" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
boot1_reports = int(sys.argv[2])
assert s["wal_frames_recovered"] >= boot1_reports, (s["wal_frames_recovered"], boot1_reports)
assert s["reports_published"] >= boot1_reports + 1, (s["reports_published"], boot1_reports)
assert s["wal_frames_persisted"] >= boot1_reports + 1, (s["wal_frames_persisted"], boot1_reports)
assert len(s["recent_history"]) >= boot1_reports + 1, len(s["recent_history"])
print(
    f"    Boot #2 WAL Recovery VERIFIED -> wal_recovered={s['wal_frames_recovered']}, "
    f"reports={s['reports_published']}, history_len={len(s['recent_history'])}"
)
PY

echo "==> Triggering intentional W^X .rdata write fault (#PF PRESENT WRITE KERNEL)..."
curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT2}/debug/wx-fault" | grep -q "triggering W\^X"
set +e
wait "$QEMU_PID"
FAULT_RC=$?
set -e
QEMU_PID=""
if [[ "$FAULT_RC" -ne 35 ]]; then
    echo "error: expected QEMU exit 35 (0x11) after W^X #PF, got $FAULT_RC" >&2
    cat "$LOG_FILE2" >&2
    exit 1
fi
echo "==> Boot #2 serial output (W^X #PF register dump + NVMe crash write):"
cat "$LOG_FILE2"
grep -q "recovered=[1-9][0-9]* slides" "$LOG_FILE2"
grep -q "FATAL CPU EXCEPTION: #PF Page Fault" "$LOG_FILE2"
grep -q "PRESENT WRITE KERNEL" "$LOG_FILE2"
grep -q "crash dump persisted to NVMe page .*: ok=true" "$LOG_FILE2"

# =========================================================================
# BOOT #3: Cold Reboot Crash-Dump Recovery (/api/last-crash + /metrics)
# =========================================================================
HOST_PORT3="$(alloc_port)"
HOST_TLS_PORT3="$(alloc_port)"
HOST_H3_PORT3="$(alloc_udp_port)"
HOST_UDP_PORT3="$(alloc_udp_port)"
LOG_FILE3="$WORK_DIR/serial-boot3.log"
echo "==> Boot #3 (Cold Reboot NVMe Crash-Dump Recovery Verification, smp=${SMP_CORES})"
boot_qemu "$HOST_PORT3" "$HOST_TLS_PORT3" "$HOST_H3_PORT3" "$HOST_UDP_PORT3" "$LOG_FILE3"

LAST_CRASH3="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT3}/api/last-crash")"
echo "    GET /api/last-crash (Boot #3) -> $LAST_CRASH3"
python3 - "$LAST_CRASH3" <<'PY'
import json, sys
c = json.loads(sys.argv[1])
assert c["recovered"] is True, c
assert c["kind"] == "cpu_exception", c
assert c["vector"] == 14, c
assert c["error_code"] == 3, c
assert c["rip"] != "0x0000000000000000", c
assert c["cr2"] != "0x0000000000000000", c
assert "PRESENT WRITE KERNEL" in c["message"], c
print(f"    Boot #3 Crash Recovery VERIFIED -> vec=14 (#PF), err=0x3, rip={c['rip']}, cr2={c['cr2']}")
PY

METRICS3="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT3}/metrics")"
grep -q "metal_crash_recovered 1" <<<"$METRICS3"
grep -q "metal_watchdog_pets_total [1-9]" <<<"$METRICS3"
grep -q "metal_wal_frames_recovered_total [1-9]" <<<"$METRICS3"

shutdown_qemu "$HOST_PORT3"
echo "==> Boot #3 serial output:"
cat "$LOG_FILE3"
grep -q "RECOVERED PRIOR CRASH: kind=cpu_exception vec=14 err=0x3" "$LOG_FILE3"
grep -q "GLOMMIO_METAL_TICKER_SMOKE_PASS" "$LOG_FILE3"

echo "==> glommio-metal-ticker Items #4-#7 (TLS 1.3 + Auto I/O ${EXPECTED_IO_MODE} + W^X #PF Crash Sector + i6300esb Watchdog + SPDK Batching + TX Csum + UDP :9000) PASSED!"
