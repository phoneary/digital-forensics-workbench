"""Create a synthetic raw image for safe classroom testing (not real evidence)."""
from __future__ import annotations

import struct
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent


def make_minimal_jpeg() -> bytes:
    # A tiny marker-structure sample. It is suitable for parser/carver tests,
    # but it is not intended to be displayed as a photograph.
    data = bytearray(b"\xff\xd8")
    # APP0 JFIF segment: 16-byte segment length including its two length bytes.
    app0 = b"JFIF\x00" + bytes([1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0])
    data += b"\xff\xe0" + struct.pack(">H", len(app0) + 2) + app0
    # One 8-bit quantization table (all values set to 1).
    dqt = bytes([0]) + bytes([1] * 64)
    data += b"\xff\xdb" + struct.pack(">H", len(dqt) + 2) + dqt
    # SOF0: 8-bit, 1x1 pixels, one component, 1x1 sampling.
    sof = bytes([8, 0, 1, 0, 1, 1, 1, 0x11, 0])
    data += b"\xff\xc0" + struct.pack(">H", len(sof) + 2) + sof
    # Minimal DC and AC Huffman tables, each with one symbol.
    dht = bytes([0]) + bytes([1] + [0] * 15) + bytes([0])
    dht += bytes([0x10]) + bytes([1] + [0] * 15) + bytes([0])
    data += b"\xff\xc4" + struct.pack(">H", len(dht) + 2) + dht
    # SOS for the single component.
    sos = bytes([1, 1, 0, 0, 63, 0])
    data += b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos
    data += bytes([0x00, 0x00, 0x00])
    data += b"\xff\xd9"
    return bytes(data)


def make_minimal_png() -> bytes:
    signature = b"\x89PNG\r\n\x1a\n"
    # IEND chunk: zero data length, type IEND, four CRC bytes (synthetic CRC).
    return signature + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"


def make_demo_image(output: Path) -> None:
    size = 10 * 1024 * 1024
    image = bytearray(size)
    # MBR with one synthetic NTFS partition: LBA 2048 through end of image.
    entry = bytearray(16)
    entry[0] = 0
    entry[4] = 0x07
    struct.pack_into("<I", entry, 8, 2048)
    struct.pack_into("<I", entry, 12, size // 512 - 2048)
    image[446:462] = entry
    image[510:512] = b"\x55\xaa"

    # Synthetic NTFS boot-sector fields at the partition start.
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 8  # 4096-byte cluster
    struct.pack_into("<Q", boot, 40, (size // 512) - 2048)
    struct.pack_into("<Q", boot, 48, 4)  # MFT cluster
    struct.pack_into("<Q", boot, 56, 8)  # MFT mirror cluster
    struct.pack_into("<b", boot, 64, -10)  # 1024-byte MFT record
    boot[72:80] = bytes.fromhex("1122334455667788")
    boot[510:512] = b"\x55\xaa"
    image[2048 * 512:2049 * 512] = boot

    # Embed synthetic contiguous file samples in otherwise zero-filled space.
    offset = 2 * 1024 * 1024
    jpeg = make_minimal_jpeg()
    png = make_minimal_png()
    pdf = b"%PDF-1.4\n% Synthetic classroom PDF sample\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    for payload in (jpeg, png, pdf):
        image[offset:offset + len(payload)] = payload
        offset += 64 * 1024

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(image)


def make_copy_move_demo(output: Path) -> None:
    image = Image.new("RGB", (640, 360), (235, 235, 235))
    draw = ImageDraw.Draw(image)
    # A patterned patch is deliberately duplicated to create a known test example.
    for y in range(40, 168, 8):
        for x in range(40, 168, 8):
            value = (x * 13 + y * 7) % 190
            draw.rectangle((x, y, x + 7, y + 7), fill=(value, (value * 2) % 255, (value * 3) % 255))
    patch = image.crop((40, 40, 168, 168))
    image.paste(patch, (360, 40))
    output.parent.mkdir(parents=True, exist_ok=True)
    image.save(output)


if __name__ == "__main__":
    target = ROOT / "demo_data" / "synthetic_forensic_image.img"
    copy_move_target = ROOT / "demo_data" / "synthetic_copy_move_demo.png"
    make_demo_image(target)
    make_copy_move_demo(copy_move_target)
    print(f"Created synthetic classroom disk image: {target}")
    print(f"Created synthetic copy-move test image: {copy_move_target}")
    print("These are fabricated test data, not real evidence or real people's files.")
