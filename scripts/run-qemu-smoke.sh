#!/usr/bin/env bash
# End-to-end automated smoke test for glommio-metal-ticker:
#   1. Builds the exact GPT + FAT32 UEFI disk image used for AWS EC2 Nitro AMIs.
#   2. Boots it under QEMU + OVMF with a real PCIe NVMe WAL disk + virtio-net (DHCPv4).
#   3. Verifies GET /, /style.css, /app.js, /health, /api/status, POST /api/trade,
#      live RFC 6455 WebSocket snapshot streaming on /ws/live, clean /shutdown,
#      and persisted journal-core WAL bytes inside nvme-wal.img on the host.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMP_CORES="${1:-4}"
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

HOST_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

ACCEL_ARGS=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu host)
fi

LOG_FILE="$WORK_DIR/serial.log"
echo "==> Booting GPT UEFI image in QEMU (smp=${SMP_CORES}, hostfwd=127.0.0.1:${HOST_PORT}->:8080)"
qemu-system-x86_64 \
    -machine q35 \
    "${ACCEL_ARGS[@]}" \
    -smp "$SMP_CORES" \
    -m 256M \
    -nodefaults \
    -nographic \
    -vga none \
    -serial "file:$LOG_FILE" \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -bios "$OVMF_BIOS" \
    -drive "id=boot,format=raw,if=none,file=$DISK_IMG" \
    -device virtio-blk-pci,drive=boot,bootindex=1 \
    -drive "id=nvme0,format=raw,if=none,file=$NVME_IMG" \
    -device nvme,drive=nvme0,serial=GLOMMIO-WAL-0 \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HOST_PORT}-:8080" \
    -device virtio-net-pci,netdev=net0,disable-legacy=on \
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

READY=0
for _ in $(seq 1 150); do
    if [[ -f "$LOG_FILE" ]] && grep -q "\[metal-ticker\] READY http://" "$LOG_FILE"; then
        READY=1
        break
    fi
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if [[ "$READY" -ne 1 ]]; then
    echo "error: unikernel did not reach READY state" >&2
    [[ -f "$LOG_FILE" ]] && cat "$LOG_FILE" >&2
    exit 1
fi

echo "==> Checking HTTP endpoints..."
curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/" | grep -q "glommio-metal-ticker"
curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/style.css" | grep -q "topbar"
curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/app.js" | grep -q "connectWs"

HEALTH="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/health")"
echo "    GET /health -> $HEALTH"
grep -q "ok driver=virtio-net" <<<"$HEALTH"
grep -q "cores=${SMP_CORES}" <<<"$HEALTH"
grep -q "msix=true" <<<"$HEALTH"

echo "==> Measuring 20 sequential HTTP /health RTTs (MSI-X interrupt wakeups, zero polling)..."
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

TRADE_RESP="$(curl -fsS --max-time 5 -X POST -H "Content-Type: application/json" \
    -d '{"ticker":"GLOM","price_cents":99900,"qty":50000}' \
    "http://127.0.0.1:${HOST_PORT}/api/trade")"
echo "    POST /api/trade -> $TRADE_RESP"
grep -q '"accepted":true' <<<"$TRADE_RESP"

STATUS_JSON="$(curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/api/status")"
python3 - "$STATUS_JSON" "$SMP_CORES" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
expected_cores = int(sys.argv[2])
assert s["config"]["partitions"] == expected_cores, (s["config"]["partitions"], expected_cores)
assert s["config"]["shards"] == expected_cores, (s["config"]["shards"], expected_cores)
assert len(s["partitions"]) == expected_cores
for p in s["partitions"]:
    assert p["records_consumed"] >= 1, f"core/shard {p['partition']} consumed 0 trades!"
assert s["reports_published"] >= 1
assert s["wal_frames_persisted"] >= 1
assert len(s["latest_report"]["top"]) >= 1
leader = s["latest_report"]["top"][0]
print(f"    GET /api/status -> cores={expected_cores}, reports={s['reports_published']}, wal={s['wal_frames_persisted']}, leader={leader['ticker']} ({leader['volume']} sh)")
PY

echo "==> Checking live RFC 6455 WebSocket (/ws/live)..."
python3 - "$HOST_PORT" <<'PY'
import base64, hashlib, json, os, socket, struct, sys

port = int(sys.argv[1])
key = base64.b64encode(os.urandom(16)).decode()
expected_accept = base64.b64encode(
    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
).decode()

sock = socket.create_connection(("127.0.0.1", port), timeout=5)
req = (
    f"GET /ws/live HTTP/1.1\r\n"
    f"Host: 127.0.0.1:{port}\r\n"
    f"Upgrade: websocket\r\n"
    f"Connection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\n"
    f"Sec-WebSocket-Version: 13\r\n\r\n"
).encode()
sock.sendall(req)

buf = b""
while b"\r\n\r\n" not in buf:
    buf += sock.recv(4096)
head, rest = buf.split(b"\r\n\r\n", 1)
head_s = head.decode()
assert "101 Switching Protocols" in head_s, head_s
assert f"Sec-WebSocket-Accept: {expected_accept}" in head_s, head_s

def read_exact(n):
    global rest
    while len(rest) < n:
        chunk = sock.recv(4096)
        assert chunk, "unexpected EOF"
        rest += chunk
    out, rest = rest[:n], rest[n:]
    return out

b0, b1 = read_exact(2)
assert (b0 & 0x0F) == 1, f"expected text frame, got opcode {b0 & 0x0F}"
plen = b1 & 0x7F
if plen == 126:
    plen = struct.unpack("!H", read_exact(2))[0]
elif plen == 127:
    plen = struct.unpack("!Q", read_exact(8))[0]
payload = read_exact(plen).decode()
msg = json.loads(payload)
assert msg["kind"] == "snapshot"
assert len(msg["snapshot"]["latest_report"]["top"]) >= 1
print(f"    WS /ws/live -> received live snapshot ({plen} bytes, top1={msg['snapshot']['latest_report']['top'][0]['ticker']})")
sock.close()
PY

echo "==> Triggering clean QEMU shutdown..."
curl -fsS --max-time 5 "http://127.0.0.1:${HOST_PORT}/shutdown" | grep -q "bye"

set +e
wait "$QEMU_PID"
QEMU_RC=$?
set -e
QEMU_PID=""

echo "==> Unikernel serial output:"
cat "$LOG_FILE"

if [[ "$QEMU_RC" -ne 33 ]]; then
    echo "error: QEMU exited with code $QEMU_RC (expected 33)" >&2
    exit 1
fi
grep -q "GLOMMIO_METAL_TICKER_SMOKE_PASS" "$LOG_FILE"
grep -q "Hardened W\^X CR3 active" "$LOG_FILE"
grep -q "cores=${SMP_CORES}, ap_shards=$((SMP_CORES - 1))" "$LOG_FILE"
grep -q "msix_irqs=[1-9]" "$LOG_FILE"
if [[ "$SMP_CORES" -gt 1 ]]; then
    grep -q "ipi_irqs=[1-9]" "$LOG_FILE"
fi
grep -q "tx_drops=0" "$LOG_FILE"
grep -qa "slide=1:" "$NVME_IMG"
echo "==> Host verified persisted journal-core WAL slides inside nvme-wal.img!"
echo "==> glommio-metal-ticker QEMU GPT + NVMe + DHCPv4 + HTTP + WebSocket smoke test PASSED!"
