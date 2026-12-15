"""Read-only MBR/GPT and FAT32/NTFS boot-sector inspection for raw disk images."""
from __future__ import annotations

import os
import struct
import uuid
import zlib
from pathlib import Path

SECTOR_SIZE = 512
PARTITION_TYPES = {
    0x01: "FAT12", 0x04: "FAT16 (<32MB)", 0x06: "FAT16", 0x07: "NTFS/exFAT/HPFS",
    0x0B: "FAT32", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)",
    0x82: "Linux swap", 0x83: "Linux filesystem", 0xEE: "GPT protective MBR",
}


def _read_at(stream, offset: int, size: int) -> bytes:
    stream.seek(offset)
    return stream.read(size)


def parse_mbr(sector: bytes) -> dict:
    if len(sector) < 512:
        raise ValueError("Image is smaller than one 512-byte sector.")
    signature_ok = sector[510:512] == b"\x55\xaa"
    entries = []
    for index in range(4):
        raw = sector[446 + index * 16: 446 + (index + 1) * 16]
        boot_flag = raw[0]
        part_type = raw[4]
        start_lba = struct.unpack_from("<I", raw, 8)[0]
        sector_count = struct.unpack_from("<I", raw, 12)[0]
        if part_type == 0 and start_lba == 0 and sector_count == 0:
            continue
        entries.append({
            "index": index + 1,
            "bootable": boot_flag == 0x80,
            "boot_flag_hex": f"0x{boot_flag:02X}",
            "type_code": f"0x{part_type:02X}",
            "type_name": PARTITION_TYPES.get(part_type, "Unknown/other"),
            "start_lba": start_lba,
            "sector_count": sector_count,
            "start_offset_bytes": start_lba * SECTOR_SIZE,
            "size_bytes": sector_count * SECTOR_SIZE,
        })
    return {"signature_ok": signature_ok, "disk_signature_hex": sector[440:444].hex(), "partitions": entries}


def _guid_le(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def parse_gpt(stream, image_size: int) -> dict:
    header = _read_at(stream, SECTOR_SIZE, SECTOR_SIZE)
    if len(header) < SECTOR_SIZE or header[:8] != b"EFI PART":
        return {"present": False}
    revision, header_size, header_crc = struct.unpack_from("<III", header, 8)
    current_lba, backup_lba, first_usable, last_usable = struct.unpack_from("<QQQQ", header, 24)
    disk_guid = _guid_le(header[56:72])
    entries_lba, entry_count, entry_size, entries_crc = struct.unpack_from("<QIII", header, 72)
    crc_data = bytearray(header[:header_size])
    if len(crc_data) >= 20:
        crc_data[16:20] = b"\x00\x00\x00\x00"
    computed_header_crc = zlib.crc32(crc_data) & 0xFFFFFFFF
    header_crc_ok = computed_header_crc == header_crc
    partitions = []
    table_crc_ok = None
    if entry_size >= 128 and entry_count <= 4096 and entries_lba * SECTOR_SIZE < image_size:
        table_bytes = _read_at(stream, entries_lba * SECTOR_SIZE, min(entry_count * entry_size, 16 * 1024 * 1024))
        if len(table_bytes) >= entry_count * entry_size:
            table_crc_ok = (zlib.crc32(table_bytes[:entry_count * entry_size]) & 0xFFFFFFFF) == entries_crc
            for i in range(entry_count):
                raw = table_bytes[i * entry_size:(i + 1) * entry_size]
                type_guid = raw[:16]
                if type_guid == b"\x00" * 16:
                    continue
                first_lba, last_lba, attrs = struct.unpack_from("<QQQ", raw, 32)
                name_raw = raw[56: min(entry_size, 128)]
                name = name_raw.decode("utf-16le", errors="replace").split("\x00", 1)[0]
                partitions.append({
                    "index": i + 1,
                    "type_guid": _guid_le(type_guid),
                    "unique_guid": _guid_le(raw[16:32]),
                    "first_lba": first_lba,
                    "last_lba": last_lba,
                    "sector_count": max(0, last_lba - first_lba + 1),
                    "start_offset_bytes": first_lba * SECTOR_SIZE,
                    "size_bytes": max(0, last_lba - first_lba + 1) * SECTOR_SIZE,
                    "attributes": f"0x{attrs:016X}",
                    "name": name,
                })
    return {
        "present": True,
        "revision": f"{revision >> 16}.{revision & 0xFFFF}",
        "header_size": header_size,
        "header_crc_ok": header_crc_ok,
        "table_crc_ok": table_crc_ok,
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": disk_guid,
        "partition_entry_lba": entries_lba,
        "partition_entry_count": entry_count,
        "partition_entry_size": entry_size,
        "partitions": partitions,
    }


def parse_fat32_boot_sector(data: bytes) -> dict | None:
    if len(data) < 512:
        return None
    if data[510:512] != b"\x55\xaa":
        return None
    bytes_per_sector = struct.unpack_from("<H", data, 11)[0]
    sectors_per_cluster = data[13]
    reserved_sectors = struct.unpack_from("<H", data, 14)[0]
    number_of_fats = data[16]
    root_entry_count = struct.unpack_from("<H", data, 17)[0]
    total_sectors_16 = struct.unpack_from("<H", data, 19)[0]
    fat_size_16 = struct.unpack_from("<H", data, 22)[0]
    total_sectors_32 = struct.unpack_from("<I", data, 32)[0]
    fat_size_32 = struct.unpack_from("<I", data, 36)[0]
    root_cluster = struct.unpack_from("<I", data, 44)[0]
    fsinfo_sector = struct.unpack_from("<H", data, 48)[0]
    backup_boot_sector = struct.unpack_from("<H", data, 50)[0]
    if bytes_per_sector not in (512, 1024, 2048, 4096) or sectors_per_cluster == 0:
        return None
    if fat_size_16 != 0 or fat_size_32 == 0:
        return None
    total_sectors = total_sectors_16 or total_sectors_32
    return {
        "filesystem": "FAT32 (BPB signature/fields heuristic)",
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size_bytes": bytes_per_sector * sectors_per_cluster,
        "reserved_sectors": reserved_sectors,
        "number_of_fats": number_of_fats,
        "root_entry_count": root_entry_count,
        "total_sectors": total_sectors,
        "fat_size_sectors": fat_size_32,
        "root_cluster": root_cluster,
        "fsinfo_sector": fsinfo_sector,
        "backup_boot_sector": backup_boot_sector,
        "volume_size_bytes": total_sectors * bytes_per_sector,
        "note": "BPB fields only; this version does not traverse FAT chains or recover directory entries.",
    }


def parse_ntfs_boot_sector(data: bytes) -> dict | None:
    if len(data) < 512 or data[3:11] != b"NTFS    ":
        return None
    bytes_per_sector = struct.unpack_from("<H", data, 11)[0]
    sectors_per_cluster = data[13]
    total_sectors = struct.unpack_from("<Q", data, 40)[0]
    mft_cluster = struct.unpack_from("<Q", data, 48)[0]
    mftmirr_cluster = struct.unpack_from("<Q", data, 56)[0]
    clusters_per_file_record = struct.unpack_from("<b", data, 64)[0]
    if bytes_per_sector not in (512, 1024, 2048, 4096) or sectors_per_cluster == 0:
        return None
    cluster_size = bytes_per_sector * sectors_per_cluster
    if clusters_per_file_record < 0:
        record_size = 1 << abs(clusters_per_file_record)
    else:
        record_size = clusters_per_file_record * cluster_size
    return {
        "filesystem": "NTFS",
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size_bytes": cluster_size,
        "total_sectors": total_sectors,
        "volume_size_bytes": total_sectors * bytes_per_sector,
        "mft_start_cluster": mft_cluster,
        "mft_start_offset_bytes": mft_cluster * cluster_size,
        "mft_mirror_cluster": mftmirr_cluster,
        "mft_record_size_bytes": record_size,
        "volume_serial_hex": data[72:80][::-1].hex().upper(),
        "note": "NTFS boot-sector fields only; MFT records and file data are not parsed by this version.",
    }


def inspect_disk_image(path: str | os.PathLike[str]) -> dict:
    """Inspect a raw image file. Never opens physical devices or writes to the source."""
    image = Path(path)
    if not image.is_file():
        raise FileNotFoundError(image)
    size = image.stat().st_size
    if size < SECTOR_SIZE:
        raise ValueError("Image must contain at least one 512-byte sector.")
    with image.open("rb") as stream:
        sector0 = _read_at(stream, 0, SECTOR_SIZE)
        mbr = parse_mbr(sector0)
        gpt = parse_gpt(stream, size)
        partitions = gpt.get("partitions", []) if gpt.get("present") else mbr["partitions"]
        partition_details = []
        for part in partitions:
            offset = part.get("start_offset_bytes", part.get("first_lba", 0) * SECTOR_SIZE)
            if offset >= size:
                detail = {"partition": part, "filesystem_details": None, "warning": "Partition begins beyond the end of the image."}
            else:
                boot = _read_at(stream, offset, SECTOR_SIZE)
                fs = parse_ntfs_boot_sector(boot) or parse_fat32_boot_sector(boot)
                detail = {"partition": part, "filesystem_details": fs, "warning": None if fs else "Filesystem boot sector not identified by supported checks."}
            partition_details.append(detail)
        # Also inspect LBA 0 as a superfloppy-style volume if no partition entries were found.
        volume_at_zero = None
        if not partitions:
            volume_at_zero = parse_ntfs_boot_sector(sector0) or parse_fat32_boot_sector(sector0)
    return {
        "image_path": str(image.resolve()),
        "image_size_bytes": size,
        "logical_sector_size_assumption": SECTOR_SIZE,
        "mbr": mbr,
        "gpt": gpt,
        "partition_details": partition_details,
        "volume_at_lba0": volume_at_zero,
        "read_only": True,
        "limitations": [
            "This is a lightweight educational parser, not a validated forensic acquisition suite.",
            "The parser assumes 512-byte logical sectors when locating MBR/GPT structures.",
            "FAT32 and NTFS boot-sector fields are inspected; full directory/MFT traversal is not implemented.",
        ],
    }
