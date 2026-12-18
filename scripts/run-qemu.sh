#!/usr/bin/env bash
# Interactive local QEMU runner for glommio-metal-ticker.
# Boots the bare-metal UEFI unikernel and forwards http://127.0.0.1:${PORT:-8080}/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="x86_64-unknown-uefi"
PORT="${PORT:-8080}"
PROFILE="${PROFILE:-release}"

if [[ "$PROFILE" == "release" ]]; then
    (cd "$ROOT_DIR" && cargo build --release --target "$TARGET")
    EFI_BIN="$ROOT_DIR/target/$TARGET/release/glommio-metal-ticker.efi"
else
    (cd "$ROOT_DIR" && cargo build --target "$TARGET")
    EFI_BIN="$ROOT_DIR/target/$TARGET/debug/glommio-metal-ticker.efi"
fi

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

DISK_IMG="$WORK_DIR/boot.img"
python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$DISK_IMG" 64

NVME_IMG="$WORK_DIR/nvme-wal.img"
truncate -s 4M "$NVME_IMG"

ACCEL_ARGS=(-cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu host)
fi

echo "==> Booting glommio-metal-ticker in QEMU (UEFI GPT + NVMe WAL + virtio-net)"
echo "==> Open http://127.0.0.1:${PORT}/ in your browser (Ctrl-A then X to stop QEMU)"
exec qemu-system-x86_64 \
    -machine q35 \
    "${ACCEL_ARGS[@]}" \
    -smp 4 \
    -m 256M \
    -nodefaults \
    -nographic \
    -vga none \
    -serial mon:stdio \
    -bios "$OVMF_BIOS" \
    -drive "id=boot,format=raw,if=none,file=$DISK_IMG" \
    -device virtio-blk-pci,drive=boot,bootindex=1 \
    -drive "id=nvme0,format=raw,if=none,file=$NVME_IMG" \
    -device nvme,drive=nvme0,serial=GLOMMIO-WAL-0 \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${PORT}-:8080" \
    -device virtio-net-pci,netdev=net0,disable-legacy=on
