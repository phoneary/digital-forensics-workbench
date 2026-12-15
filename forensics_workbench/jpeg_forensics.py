"""JPEG marker and header inspection based on the course's JPEG structure material."""
from __future__ import annotations

from pathlib import Path

SOF_MARKERS = {
    0xC0: "Baseline DCT", 0xC1: "Extended sequential DCT", 0xC2: "Progressive DCT",
    0xC3: "Lossless", 0xC5: "Differential sequential DCT", 0xC6: "Differential progressive DCT",
    0xC7: "Differential lossless", 0xC9: "Extended sequential DCT (arithmetic)",
    0xCA: "Progressive DCT (arithmetic)", 0xCB: "Lossless (arithmetic)",
    0xCD: "Differential sequential DCT (arithmetic)", 0xCE: "Differential progressive DCT (arithmetic)",
    0xCF: "Differential lossless (arithmetic)",
}
STANDALONE_MARKERS = {0x01, 0xD8, 0xD9, *range(0xD0, 0xD8)}


def _marker_name(marker: int) -> str:
    if marker == 0xD8: return "SOI"
    if marker == 0xD9: return "EOI"
    if marker == 0xDA: return "SOS"
    if marker == 0xDB: return "DQT"
    if marker == 0xC4: return "DHT"
    if marker == 0xE0: return "APP0"
    if marker == 0xE1: return "APP1"
    if marker == 0xFE: return "COM"
    if marker in SOF_MARKERS: return f"SOF ({SOF_MARKERS[marker]})"
    if 0xE0 <= marker <= 0xEF: return f"APP{marker - 0xE0}"
    if 0xD0 <= marker <= 0xD7: return f"RST{marker - 0xD0}"
    return f"0xFF{marker:02X}"


def analyze_jpeg(path: str | Path) -> dict:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(p)
    data = p.read_bytes()
    issues: list[str] = []
    markers: list[dict] = []
    dimensions = None
    components = []
    quant_tables = []
    huffman_tables = []
    exif_present = False
    jfif_present = False
    scan_count = 0
    has_soi = data.startswith(b"\xff\xd8")
    has_eoi = data.endswith(b"\xff\xd9")
    if not has_soi:
        issues.append("Missing JPEG Start Of Image marker (FF D8).")
        return _result(p, data, has_soi, has_eoi, markers, dimensions, components,
                       quant_tables, huffman_tables, exif_present, jfif_present, scan_count, issues)

    i = 2
    while i < len(data):
        if data[i] != 0xFF:
            issues.append(f"Unexpected non-marker byte at offset 0x{i:X} outside entropy data.")
            # Search for the next marker prefix to continue cautiously.
            next_prefix = data.find(b"\xff", i + 1)
            if next_prefix < 0:
                break
            i = next_prefix
        marker_offset = i
        while i < len(data) and data[i] == 0xFF:
            i += 1
        if i >= len(data):
            issues.append("Truncated marker at end of file.")
            break
        marker = data[i]
        i += 1
        if marker == 0x00:
            issues.append(f"Stuffed 00 byte encountered outside a scan at offset 0x{marker_offset:X}.")
            continue
        name = _marker_name(marker)
        if marker in STANDALONE_MARKERS:
            markers.append({"offset": marker_offset, "marker": f"FF{marker:02X}", "name": name})
            if marker == 0xD9:
                break
            if marker == 0xD8 and marker_offset != 0:
                issues.append("Unexpected nested SOI marker.")
            continue
        if i + 2 > len(data):
            issues.append(f"Truncated length field for {name} at offset 0x{marker_offset:X}.")
            break
        segment_length = int.from_bytes(data[i:i + 2], "big")
        if segment_length < 2:
            issues.append(f"Invalid segment length {segment_length} for {name}.")
            break
        segment_end = i + segment_length
        if segment_end > len(data):
            issues.append(f"Segment {name} extends beyond end of file.")
            break
        payload = data[i + 2:segment_end]
        markers.append({"offset": marker_offset, "marker": f"FF{marker:02X}", "name": name,
                        "segment_length": segment_length})
        if marker == 0xE0 and payload.startswith(b"JFIF\x00"):
            jfif_present = True
        if marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            exif_present = True
        if marker == 0xDB:
            pos = 0
            while pos < len(payload):
                info = payload[pos]
                precision, table_id = info >> 4, info & 0x0F
                value_bytes = 128 if precision else 64
                if pos + 1 + value_bytes > len(payload):
                    issues.append("Truncated quantization table in DQT segment.")
                    break
                quant_tables.append({"table_id": table_id, "precision_bits": 16 if precision else 8})
                pos += 1 + value_bytes
        elif marker == 0xC4:
            pos = 0
            while pos < len(payload):
                if pos + 17 > len(payload):
                    issues.append("Truncated Huffman table header in DHT segment.")
                    break
                info = payload[pos]
                table_class, table_id = info >> 4, info & 0x0F
                counts = payload[pos + 1:pos + 17]
                symbol_count = sum(counts)
                if pos + 17 + symbol_count > len(payload):
                    issues.append("Truncated Huffman table symbols in DHT segment.")
                    break
                huffman_tables.append({"class": "AC" if table_class else "DC", "table_id": table_id,
                                       "symbol_count": symbol_count})
                pos += 17 + symbol_count
        elif marker in SOF_MARKERS:
            if len(payload) < 6:
                issues.append("SOF segment is too short.")
            else:
                precision = payload[0]
                height = int.from_bytes(payload[1:3], "big")
                width = int.from_bytes(payload[3:5], "big")
                count = payload[5]
                if len(payload) < 6 + 3 * count:
                    issues.append("SOF component list is truncated.")
                else:
                    components = []
                    for n in range(count):
                        base = 6 + 3 * n
                        sampling = payload[base + 1]
                        components.append({"component_id": payload[base], "horizontal_sampling": sampling >> 4,
                                           "vertical_sampling": sampling & 0x0F,
                                           "quantization_table_id": payload[base + 2]})
                    dimensions = {"width": width, "height": height, "sample_precision_bits": precision,
                                  "component_count": count, "encoding": SOF_MARKERS[marker]}
        elif marker == 0xDA:
            scan_count += 1
        i = segment_end

        if marker == 0xDA:
            # Skip entropy-coded data until a real marker. FF00 byte stuffing and
            # restart markers are part of the compressed scan and are not segment starts.
            while i < len(data):
                if data[i] != 0xFF:
                    i += 1
                    continue
                j = i + 1
                while j < len(data) and data[j] == 0xFF:
                    j += 1
                if j >= len(data):
                    i = j
                    break
                code = data[j]
                if code == 0x00 or 0xD0 <= code <= 0xD7:
                    i = j + 1
                    continue
                # A non-stuffed, non-restart marker starts after the scan data.
                i = i
                break

    if not has_eoi:
        issues.append("File does not end with JPEG End Of Image marker (FF D9).")
    if dimensions is None:
        issues.append("No supported Start Of Frame (SOF) marker was found.")
    if scan_count == 0:
        issues.append("No Start Of Scan (SOS) marker was found.")
    return _result(p, data, has_soi, has_eoi, markers, dimensions, components,
                   quant_tables, huffman_tables, exif_present, jfif_present, scan_count, issues)


def _result(path, data, has_soi, has_eoi, markers, dimensions, components,
            quant_tables, huffman_tables, exif_present, jfif_present, scan_count, issues) -> dict:
    return {
        "file_path": str(path.resolve()),
        "file_size_bytes": len(data),
        "has_soi": has_soi,
        "has_eoi": has_eoi,
        "dimensions": dimensions,
        "components": components,
        "quantization_tables": quant_tables,
        "huffman_tables": huffman_tables,
        "exif_present": exif_present,
        "jfif_present": jfif_present,
        "scan_count": scan_count,
        "marker_count": len(markers),
        "markers": markers,
        "issues": issues,
        "structural_checks_passed": has_soi and has_eoi and dimensions is not None and scan_count > 0 and not issues,
        "interpretation_limit": "Structural checks only. A passing result does not prove authenticity or absence of manipulation.",
    }
