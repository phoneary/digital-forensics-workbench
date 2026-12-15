"""Hashing and evidence-manifest helpers.

All operations in this module are read-only with respect to the source evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

DEFAULT_ALGORITHMS = ("md5", "sha1", "sha256")


def hash_file(path: str | os.PathLike[str], algorithms: Iterable[str] = DEFAULT_ALGORITHMS,
              chunk_size: int = 1024 * 1024) -> dict[str, str]:
    """Return requested digest values for *path* without loading it all into memory."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Not a regular file: {path}")
    digesters = {}
    for name in algorithms:
        normalized = name.lower().replace("-", "")
        if normalized not in hashlib.algorithms_available:
            raise ValueError(f"Unsupported hash algorithm: {name}")
        digesters[normalized] = hashlib.new(normalized)
    with path.open("rb") as stream:
        while True:
            block = stream.read(chunk_size)
            if not block:
                break
            for digester in digesters.values():
                digester.update(block)
    return {name: digester.hexdigest() for name, digester in digesters.items()}


def evidence_record(path: str | os.PathLike[str], evidence_id: str | None = None) -> dict:
    """Create a basic evidence record and cryptographic hashes for a file."""
    p = Path(path).expanduser().resolve()
    stat = p.stat()
    return {
        "evidence_id": evidence_id or f"EV-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "file_name": p.name,
        "source_path": str(p),
        "file_size_bytes": stat.st_size,
        "extension": p.suffix.lower(),
        "created_time_utc": datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat(),
        "modified_time_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
        "acquisition_recorded_time_utc": datetime.now(timezone.utc).isoformat(),
        "hashes": hash_file(p),
        "read_only_note": "The application calculated hashes; it did not modify the source file.",
    }


def save_manifest(records: list[dict], output_path: str | os.PathLike[str]) -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "application": "Digital Forensics Workbench",
        "manifest_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_records": records,
    }
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return output


def compare_files(original: str | os.PathLike[str], recovered: str | os.PathLike[str]) -> dict:
    """Compare file sizes and hashes. A SHA-256 match indicates byte-for-byte identity."""
    a, b = Path(original), Path(recovered)
    if not a.is_file() or not b.is_file():
        raise FileNotFoundError("Both comparison inputs must be regular files.")
    hashes_a = hash_file(a)
    hashes_b = hash_file(b)
    return {
        "original": str(a.resolve()),
        "recovered": str(b.resolve()),
        "original_size_bytes": a.stat().st_size,
        "recovered_size_bytes": b.stat().st_size,
        "original_hashes": hashes_a,
        "recovered_hashes": hashes_b,
        "sha256_match": hashes_a["sha256"] == hashes_b["sha256"],
        "md5_match": hashes_a["md5"] == hashes_b["md5"],
        "byte_for_byte_identical": hashes_a["sha256"] == hashes_b["sha256"] and a.stat().st_size == b.stat().st_size,
    }
