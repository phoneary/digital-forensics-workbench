"""Simple signature-based contiguous file carving from raw image files.

This module intentionally implements a transparent, limited header/footer carver.
It does not reconstruct fragmented files or interpret file-system metadata.
"""
from __future__ import annotations

import mmap
import os
from dataclasses import asdict, dataclass
from pathlib import Path

SIGNATURES = {
    "jpg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "png": (b"\x89PNG\r\n\x1a\n", b"IEND"),
    "pdf": (b"%PDF-", b"%%EOF"),
}


@dataclass
class CarvedFile:
    index: int
    file_type: str
    start_offset: int
    end_offset_exclusive: int
    size_bytes: int
    output_path: str
    validation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _find_candidates(data, file_type: str, max_file_size: int, max_files: int) -> list[tuple[int, int]]:
    header, footer = SIGNATURES[file_type]
    candidates: list[tuple[int, int]] = []
    search_from = 0
    while len(candidates) < max_files:
        start = data.find(header, search_from)
        if start < 0:
            break
        footer_pos = data.find(footer, start + len(header), min(len(data), start + max_file_size))
        if footer_pos < 0:
            search_from = start + len(header)
            continue
        if file_type == "jpg":
            end = footer_pos + len(footer)
        elif file_type == "png":
            # IEND is followed by a 4-byte CRC.
            end = min(len(data), footer_pos + 8)
        else:
            end = footer_pos + len(footer)
        if end > start:
            candidates.append((start, end))
        search_from = max(end, start + len(header))
    return candidates


def carve_files(image_path: str | os.PathLike[str], output_dir: str | os.PathLike[str],
                file_types: tuple[str, ...] = ("jpg", "png", "pdf"),
                max_file_size_mb: int = 50, max_files: int = 500) -> list[dict]:
    """Carve contiguous JPG/PNG/PDF files from an image using signatures.

    Source image is mapped read-only. Recovered files are written only to output_dir.
    """
    image = Path(image_path)
    output = Path(output_dir)
    if not image.is_file():
        raise FileNotFoundError(image)
    if image.stat().st_size == 0:
        raise ValueError("Cannot carve an empty image.")
    selected = tuple(dict.fromkeys(t.lower().lstrip(".") for t in file_types))
    unknown = set(selected) - set(SIGNATURES)
    if unknown:
        raise ValueError(f"Unsupported file types: {', '.join(sorted(unknown))}")
    if not selected:
        raise ValueError("Select at least one file type.")
    if max_file_size_mb < 1 or max_files < 1:
        raise ValueError("Maximum file size and file count must be positive.")
    max_size = max_file_size_mb * 1024 * 1024
    output.mkdir(parents=True, exist_ok=True)

    found: list[tuple[int, int, str]] = []
    with image.open("rb") as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            for file_type in selected:
                for start, end in _find_candidates(mapped, file_type, max_size, max_files):
                    found.append((start, end, file_type))
            # Deterministic ordering. Overlapping candidates are retained because a file
            # can legitimately contain another format as embedded content; the report
            # therefore exposes offsets for examiner review.
            found.sort(key=lambda item: (item[0], item[1], item[2]))
            results: list[dict] = []
            for index, (start, end, file_type) in enumerate(found[:max_files], start=1):
                suffix = {"jpg": ".jpg", "png": ".png", "pdf": ".pdf"}[file_type]
                target = output / f"carved_{index:04d}{suffix}"
                with target.open("wb") as recovered:
                    recovered.write(mapped[start:end])
                results.append(CarvedFile(
                    index=index,
                    file_type=file_type.upper(),
                    start_offset=start,
                    end_offset_exclusive=end,
                    size_bytes=end - start,
                    output_path=str(target.resolve()),
                    validation=f"Header/footer signatures found; content not fully decoded ({file_type.upper()}).",
                ).to_dict())
    return results
