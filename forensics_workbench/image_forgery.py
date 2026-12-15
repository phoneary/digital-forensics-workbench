"""A lightweight block-based copy-move candidate finder for course demonstrations.

This is a heuristic detector, not a court-ready authenticity test. It looks for
similar normalized grayscale blocks at different image locations.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from pathlib import Path

try:
    from PIL import Image, ImageDraw
except ImportError:  # pragma: no cover - exercised only when optional dependency is absent
    Image = None
    ImageDraw = None


def _descriptor(image, x: int, y: int, block_size: int) -> bytes:
    resampling = getattr(Image, "Resampling", Image).BILINEAR
    patch = image.crop((x, y, x + block_size, y + block_size)).resize((8, 8), resampling)
    values = list(patch.tobytes())
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    std = math.sqrt(variance)
    if std < 4.0:
        return b""  # Ignore flat blocks; they generate many meaningless matches.
    # Contrast-normalized and quantized descriptor. This tolerates small brightness
    # shifts but remains intentionally simple and can produce false positives.
    return bytes(max(0, min(255, round((v - mean) / std * 24 + 128))) for v in values)


def detect_copy_move_candidates(image_path: str | Path, output_path: str | Path | None = None,
                                block_size: int = 16, stride: int = 8,
                                max_dimension: int = 800, min_matches: int = 4,
                                max_candidates: int = 20) -> dict:
    if Image is None:
        raise RuntimeError("Copy-move analysis requires Pillow. Install dependencies with: python -m pip install -r requirements.txt")
    path = Path(image_path)
    if not path.is_file():
        raise FileNotFoundError(path)
    if block_size < 8 or stride < 1 or min_matches < 2:
        raise ValueError("Use block_size >= 8, stride >= 1, and min_matches >= 2.")
    with Image.open(path) as source:
        original_size = source.size
        gray = source.convert("L")
        scale = min(1.0, max_dimension / max(gray.size))
        if scale < 1.0:
            new_size = (max(1, round(gray.width * scale)), max(1, round(gray.height * scale)))
            resampling = getattr(Image, "Resampling", Image).LANCZOS
            gray = gray.resize(new_size, resampling)
        gray.load()

    width, height = gray.size
    if width < block_size or height < block_size:
        raise ValueError(f"Image is smaller than the selected block size ({block_size}px).")

    buckets: dict[bytes, list[tuple[int, int]]] = defaultdict(list)
    blocks_processed = 0
    for y in range(0, height - block_size + 1, stride):
        for x in range(0, width - block_size + 1, stride):
            desc = _descriptor(gray, x, y, block_size)
            blocks_processed += 1
            if desc and len(buckets[desc]) < 80:
                buckets[desc].append((x, y))

    displacement_counts: Counter[tuple[int, int]] = Counter()
    displacement_pairs: dict[tuple[int, int], list[tuple[tuple[int, int], tuple[int, int]]]] = defaultdict(list)
    min_distance = block_size * 2
    for positions in buckets.values():
        if len(positions) < 2:
            continue
        for i in range(len(positions)):
            x1, y1 = positions[i]
            for j in range(i + 1, len(positions)):
                x2, y2 = positions[j]
                dx, dy = x2 - x1, y2 - y1
                if math.hypot(dx, dy) < min_distance:
                    continue
                # Canonicalize direction so reversed pairs vote for the same offset.
                if dx < 0 or (dx == 0 and dy < 0):
                    dx, dy = -dx, -dy
                    first, second = (x2, y2), (x1, y1)
                else:
                    first, second = (x1, y1), (x2, y2)
                key = (dx, dy)
                displacement_counts[key] += 1
                if len(displacement_pairs[key]) < 200:
                    displacement_pairs[key].append((first, second))

    ranked = [(offset, count) for offset, count in displacement_counts.most_common() if count >= min_matches]
    candidates = []
    for (dx, dy), count in ranked[:max_candidates]:
        pairs = displacement_pairs[(dx, dy)]
        candidates.append({
            "translation_pixels": {"dx": dx, "dy": dy},
            "matching_block_pairs": count,
            "example_locations": [{"source": list(a), "possible_copy": list(b)} for a, b in pairs[:10]],
        })

    annotated_path = None
    if output_path:
        annotated = gray.convert("RGB")
        draw = ImageDraw.Draw(annotated)
        for candidate in candidates[:5]:
            dx = candidate["translation_pixels"]["dx"]
            dy = candidate["translation_pixels"]["dy"]
            for pair in candidate["example_locations"][:20]:
                x1, y1 = pair["source"]
                x2, y2 = pair["possible_copy"]
                draw.rectangle((x1, y1, x1 + block_size, y1 + block_size), outline=(255, 60, 60), width=2)
                draw.rectangle((x2, y2, x2 + block_size, y2 + block_size), outline=(40, 180, 255), width=2)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        annotated.save(out)
        annotated_path = str(out.resolve())

    return {
        "image_path": str(path.resolve()),
        "original_dimensions": {"width": original_size[0], "height": original_size[1]},
        "analysis_dimensions": {"width": width, "height": height},
        "block_size": block_size,
        "stride": stride,
        "blocks_processed": blocks_processed,
        "unique_descriptors": len(buckets),
        "candidate_displacements": candidates,
        "annotated_output": annotated_path,
        "interpretation_limit": "Repeated block patterns are candidate clues only. Natural textures and repeated objects can cause false positives; this does not prove copy-move forgery.",
    }
