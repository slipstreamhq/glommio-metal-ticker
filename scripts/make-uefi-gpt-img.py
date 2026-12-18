#!/usr/bin/env python3
"""Build a self-contained UEFI-bootable GPT + FAT32 raw disk image (.img)
containing /EFI/BOOT/BOOTX64.EFI with zero sudo and zero external tools.

The resulting image boots directly under both QEMU+OVMF and AWS EC2 Nitro UEFI.
"""

import os
import struct
import sys
import uuid
import zlib

SECTOR = 512
ESP_START_LBA = 2048  # 1 MiB aligned


def fat_short_name_11(filename: str) -> bytes:
    """Encode an uppercase 8.3 FAT filename (e.g. BOOTX64.EFI, BOOTAA64.EFI) to 11 bytes."""
    base = os.path.basename(filename).upper()
    if "." in base:
        stem, ext = base.split(".", 1)
    else:
        stem, ext = base, ""
    if len(stem) > 8 or len(ext) > 3:
        raise ValueError(f"EFI filename must fit FAT 8.3 format, got {filename!r}")
    return (stem.ljust(8) + ext.ljust(3)).encode("ascii")


def make_fat32_partition(
    efi_bytes: bytes, part_sectors: int, boot_filename: str = "BOOTX64.EFI"
) -> bytearray:
    """Create a minimal spec-compliant FAT32 filesystem containing /EFI/BOOT/<boot_filename>."""
    reserved_sectors = 32
    num_fats = 2
    spc = 1  # 512-byte clusters so small (~32 MiB) partitions easily stay >65525 clusters?
    # FAT32 requires >= 65525 clusters. With 512B sectors and spc=1, 65525 clusters ~= 32 MiB.
    # Ensure part_sectors >= 68000 (~33.2 MiB) so every UEFI firmware (OVMF + AWS Nitro) accepts FAT32.
    if part_sectors < 68000:
        raise ValueError(f"FAT32 ESP requires >= 68000 sectors (~34 MiB), got {part_sectors}")

    # Compute FAT size in sectors iteratively.
    fat_sectors = 0
    for _ in range(8):
        data_sectors = part_sectors - reserved_sectors - num_fats * fat_sectors
        clusters = data_sectors // spc
        needed = ((clusters + 2) * 4 + SECTOR - 1) // SECTOR
        if needed == fat_sectors:
            break
        fat_sectors = needed

    img = bytearray(part_sectors * SECTOR)

    # --- FAT32 Boot Sector (VBR) at LBA 0 ---
    vbr = bytearray(SECTOR)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", vbr, 11, SECTOR)             # BytesPerSec
    vbr[13] = spc                                       # SecPerClus
    struct.pack_into("<H", vbr, 14, reserved_sectors)   # RsvdSecCnt
    vbr[16] = num_fats                                  # NumFATs
    struct.pack_into("<H", vbr, 17, 0)                  # RootEntCnt (0 for FAT32)
    struct.pack_into("<H", vbr, 19, 0)                  # TotSec16
    vbr[21] = 0xF8                                      # Media (fixed disk)
    struct.pack_into("<H", vbr, 22, 0)                  # FATSz16
    struct.pack_into("<H", vbr, 24, 63)                 # SecPerTrk
    struct.pack_into("<H", vbr, 26, 255)                # NumHeads
    struct.pack_into("<I", vbr, 28, ESP_START_LBA)      # HiddSec
    struct.pack_into("<I", vbr, 32, part_sectors)       # TotSec32
    struct.pack_into("<I", vbr, 36, fat_sectors)        # FATSz32
    struct.pack_into("<H", vbr, 40, 0)                  # ExtFlags
    struct.pack_into("<H", vbr, 42, 0)                  # FSVer
    struct.pack_into("<I", vbr, 44, 2)                  # RootClus = 2
    struct.pack_into("<H", vbr, 48, 1)                  # FSInfo = 1
    struct.pack_into("<H", vbr, 50, 6)                  # BkBootSec = 6
    vbr[64] = 0x80                                      # DrvNum
    vbr[66] = 0x29                                      # BootSig
    struct.pack_into("<I", vbr, 67, 0x474C4F4D)         # VolID ("GLOM")
    vbr[71:82] = b"GLOMMIOEFI "                         # VolLab
    vbr[82:90] = b"FAT32   "                            # FilSysType
    vbr[510:512] = b"\x55\xAA"
    img[0:SECTOR] = vbr
    img[6 * SECTOR : 7 * SECTOR] = vbr  # Backup boot sector

    # --- FSInfo sector at LBA 1 ---
    fsi = bytearray(SECTOR)
    struct.pack_into("<I", fsi, 0, 0x41615252)
    struct.pack_into("<I", fsi, 484, 0x61417272)
    struct.pack_into("<I", fsi, 488, 0xFFFFFFFF)
    struct.pack_into("<I", fsi, 492, 0xFFFFFFFF)
    struct.pack_into("<H", fsi, 510, 0xAA55)
    img[SECTOR : 2 * SECTOR] = fsi
    img[7 * SECTOR : 8 * SECTOR] = fsi

    # Cluster layout:
    #   cluster 2: / (root directory)
    #   cluster 3: /EFI
    #   cluster 4: /EFI/BOOT
    #   cluster 5..5+N-1: /EFI/BOOT/BOOTX64.EFI
    cluster_bytes = spc * SECTOR
    efi_clusters = (len(efi_bytes) + cluster_bytes - 1) // cluster_bytes
    assert efi_clusters >= 1

    fat = bytearray(fat_sectors * SECTOR)
    def set_fat(clus: int, val: int) -> None:
        struct.pack_into("<I", fat, clus * 4, val & 0x0FFFFFFF)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)  # /
    set_fat(3, 0x0FFFFFFF)  # /EFI
    set_fat(4, 0x0FFFFFFF)  # /EFI/BOOT
    for i in range(efi_clusters):
        c = 5 + i
        set_fat(c, c + 1 if i + 1 < efi_clusters else 0x0FFFFFFF)

    fat0_off = reserved_sectors * SECTOR
    fat1_off = (reserved_sectors + fat_sectors) * SECTOR
    img[fat0_off : fat0_off + len(fat)] = fat
    img[fat1_off : fat1_off + len(fat)] = fat

    data_start_lba = reserved_sectors + num_fats * fat_sectors
    def cluster_off(clus: int) -> int:
        return (data_start_lba + (clus - 2) * spc) * SECTOR

    def dir_entry(name11: bytes, attr: int, first_clus: int, size: int) -> bytes:
        assert len(name11) == 11
        e = bytearray(32)
        e[0:11] = name11
        e[11] = attr
        struct.pack_into("<H", e, 20, (first_clus >> 16) & 0xFFFF)
        struct.pack_into("<H", e, 26, first_clus & 0xFFFF)
        struct.pack_into("<I", e, 28, size)
        return bytes(e)

    # Root dir (cluster 2): volume label + EFI/
    c2 = cluster_off(2)
    img[c2 : c2 + 32] = dir_entry(b"GLOMMIOEFI ", 0x08, 0, 0)
    img[c2 + 32 : c2 + 64] = dir_entry(b"EFI        ", 0x10, 3, 0)

    # /EFI (cluster 3): ., .., BOOT/
    c3 = cluster_off(3)
    img[c3 : c3 + 32] = dir_entry(b".          ", 0x10, 3, 0)
    img[c3 + 32 : c3 + 64] = dir_entry(b"..         ", 0x10, 0, 0)
    img[c3 + 64 : c3 + 96] = dir_entry(b"BOOT       ", 0x10, 4, 0)

    # /EFI/BOOT (cluster 4): ., .., <boot_filename> (BOOTX64.EFI or BOOTAA64.EFI)
    c4 = cluster_off(4)
    img[c4 : c4 + 32] = dir_entry(b".          ", 0x10, 4, 0)
    img[c4 + 32 : c4 + 64] = dir_entry(b"..         ", 0x10, 3, 0)
    img[c4 + 64 : c4 + 96] = dir_entry(
        fat_short_name_11(boot_filename), 0x20, 5, len(efi_bytes)
    )

    # Write BOOTX64.EFI starting at cluster 5
    c5 = cluster_off(5)
    img[c5 : c5 + len(efi_bytes)] = efi_bytes

    return img


def build_gpt_image(
    efi_path: str, out_path: str, total_mib: int, boot_filename: str | None = None
) -> None:
    with open(efi_path, "rb") as f:
        efi_bytes = f.read()

    if boot_filename is None:
        if "aarch64" in efi_path.lower() or "bootaa64" in efi_path.lower():
            boot_filename = "BOOTAA64.EFI"
        else:
            boot_filename = "BOOTX64.EFI"

    if total_mib < 40:
        raise ValueError("total_mib must be at least 40 MiB for FAT32 ESP + GPT")

    total_sectors = (total_mib * 1024 * 1024) // SECTOR
    esp_sectors = 70_000  # ~34.2 MiB FAT32 EFI System Partition
    esp_end_lba = ESP_START_LBA + esp_sectors - 1
    first_usable_lba = 34
    last_usable_lba = total_sectors - 34
    assert esp_end_lba <= last_usable_lba

    fat32 = make_fat32_partition(efi_bytes, esp_sectors, boot_filename)

    # Deterministic UUIDs for reproducible builds.
    disk_guid = uuid.UUID("776f6d6d-696f-4d65-7461-6c5469636b00").bytes_le
    part_guid = uuid.UUID("776f6d6d-696f-4d65-7461-6c5469636b01").bytes_le
    esp_type_guid = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le

    # Partition entry array (128 entries * 128 bytes = 16384 bytes = 32 sectors).
    entries = bytearray(128 * 128)
    name_utf16 = "GLOMMIO-EFI".encode("utf-16-le")
    entries[0:16] = esp_type_guid
    entries[16:32] = part_guid
    struct.pack_into("<QQQ", entries, 32, ESP_START_LBA, esp_end_lba, 0)
    entries[56 : 56 + len(name_utf16)] = name_utf16
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def make_gpt_header(current_lba: int, backup_lba: int, entries_lba: int) -> bytes:
        hdr = bytearray(SECTOR)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<I", hdr, 8, 0x00010000)   # Revision 1.0
        struct.pack_into("<I", hdr, 12, 92)          # HeaderSize
        struct.pack_into("<I", hdr, 16, 0)           # HeaderCRC32 placeholder
        struct.pack_into("<I", hdr, 20, 0)           # Reserved
        struct.pack_into("<Q", hdr, 24, current_lba)
        struct.pack_into("<Q", hdr, 32, backup_lba)
        struct.pack_into("<Q", hdr, 40, first_usable_lba)
        struct.pack_into("<Q", hdr, 48, last_usable_lba)
        hdr[56:72] = disk_guid
        struct.pack_into("<Q", hdr, 72, entries_lba)
        struct.pack_into("<I", hdr, 80, 128)         # NumberOfPartitionEntries
        struct.pack_into("<I", hdr, 84, 128)         # SizeOfPartitionEntry
        struct.pack_into("<I", hdr, 88, entries_crc)
        crc = zlib.crc32(hdr[0:92]) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, crc)
        return bytes(hdr)

    primary_hdr = make_gpt_header(1, total_sectors - 1, 2)
    backup_hdr = make_gpt_header(total_sectors - 1, 1, total_sectors - 33)

    # Protective MBR (LBA 0).
    mbr = bytearray(SECTOR)
    mbr[446 + 4] = 0xEE  # GPT protective partition type
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xAA"

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        # Allocate sparse file of exact `total_mib` size (so 1024 MiB EBS image uses ~4 MiB on disk).
        f.truncate(total_sectors * SECTOR)
        f.seek(0)
        f.write(mbr)
        f.seek(1 * SECTOR)
        f.write(primary_hdr)
        f.seek(2 * SECTOR)
        f.write(entries)
        f.seek(ESP_START_LBA * SECTOR)
        f.write(fat32)
        f.seek((total_sectors - 33) * SECTOR)
        f.write(entries)
        f.seek((total_sectors - 1) * SECTOR)
        f.write(backup_hdr)

    print(
        f"Built UEFI GPT disk image: {out_path} ({total_mib} MiB sparse, "
        f"/EFI/BOOT/{boot_filename}={len(efi_bytes)} bytes)"
    )


if __name__ == "__main__":
    if len(sys.argv) < 3 or len(sys.argv) > 5:
        print(
            f"usage: {sys.argv[0]} <EFI_BIN> <output.img> [size_mib=1024] [boot_filename=auto]",
            file=sys.stderr,
        )
        sys.exit(2)
    size_mib = int(sys.argv[3]) if len(sys.argv) >= 4 else 1024
    boot_name = sys.argv[4] if len(sys.argv) == 5 else None
    build_gpt_image(sys.argv[1], sys.argv[2], size_mib, boot_name)
