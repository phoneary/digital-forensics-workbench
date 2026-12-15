"""DRDF performance experiment: time the existing hashing and carving functions.

Use only the supplied synthetic 10 MiB test image. Larger workloads are copies
with zero padding, not new valid filesystems. All working files are disposable.
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import shutil
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from forensics_workbench.carving import carve_files
from forensics_workbench.hashing import hash_file

MIB = 1024 * 1024
SIZES = (10, 50, 100)
TRIALS = 5
EXPECTED_SHA256 = "c493426ecd1ea8cf8db72119b7b00239c9636817281e586e54638ec03b28234f"
EXPECTED = {("JPG", 2097152): "sample.jpg", ("PNG", 3145728): "sample.png", ("PDF", 4194304): "sample.pdf"}


def select_image() -> Path | None:
    import tkinter as tk
    from tkinter import filedialog
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        value = filedialog.askopenfilename(title="Select DRDF_Test_Data/test_disk.img", filetypes=[("Raw image", "*.img"), ("All files", "*.*")])
    finally:
        root.destroy()
    return Path(value) if value else None


def make_workload(source: Path, target: Path, size_mib: int) -> None:
    shutil.copyfile(source, target)
    remaining = size_mib * MIB - target.stat().st_size
    if remaining < 0:
        raise ValueError("Workload size is smaller than source.")
    zero_block = b"\x00" * MIB
    with target.open("ab") as f:
        while remaining:
            amount = min(remaining, MIB)
            f.write(zero_block[:amount])
            remaining -= amount


def output_paths(folder: Path) -> tuple[Path, Path]:
    stem = "08_performance_results"
    while (folder / f"{stem}.json").exists() or (folder / f"{stem}.csv").exists():
        stem = "08_performance_results_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    return folder / f"{stem}.json", folder / f"{stem}.csv"


def run(source: Path, results: Path) -> None:
    source = source.resolve()
    if source.stat().st_size != 10 * MIB or hash_file(source, ("sha256",))["sha256"] != EXPECTED_SHA256:
        raise ValueError("Please select the original supplied test_disk.img (10 MiB, matching SHA-256).")
    originals = {key: (source.parent / "original_files" / name).read_bytes() for key, name in EXPECTED.items()}
    results.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(results).free < 200 * MIB:
        raise OSError("At least 200 MiB free space is required in the results folder.")
    json_path, csv_path = output_paths(results)
    print("DRDF PERFORMANCE TEST | 5 trials per workload", flush=True)
    print("Uses existing project functions; original evidence is never written.", flush=True)
    print("Workloads: 10, 50, 100 MiB (zero-padded copies).", flush=True)
    print("OS:", platform.platform(), "| Python:", platform.python_version(), flush=True)
    print("Keep this window open until DONE appears.\n", flush=True)
    trials, summaries = [], []
    with tempfile.TemporaryDirectory(prefix="drdf_bench_", dir=results) as temp:
        work = Path(temp)
        for size in SIZES:
            workload = work / f"workload_{size}.img"
            make_workload(source, workload, size)
            group = []
            for trial in range(1, TRIALS + 1):
                target = work / f"out_{size}_{trial}"
                target.mkdir()
                start = time.perf_counter()
                digests = hash_file(workload)
                hash_seconds = time.perf_counter() - start
                start = time.perf_counter()
                carved = carve_files(workload, target, ("jpg", "png", "pdf"), 50)
                carve_seconds = time.perf_counter() - start
                matched, exact, seen = 0, 0, set()
                for item in carved:
                    key = (item["file_type"], item["start_offset"])
                    if key in originals and key not in seen:
                        seen.add(key)
                        matched += 1
                        exact += int(Path(item["output_path"]).read_bytes() == originals[key])
                entry = dict(size_mib=size, trial=trial, hash_seconds=hash_seconds,
                             carving_seconds=carve_seconds, candidates=len(carved),
                             expected_files=3, matched_expected=matched, exact_matches=exact,
                             other_candidates=len(carved)-matched, workload_sha256=digests["sha256"])
                trials.append(entry)
                group.append(entry)
                shutil.rmtree(target)
                print(f"{size:3d} MiB | trial {trial}/{TRIALS} | hash {hash_seconds:.4f} s | carve {carve_seconds:.4f} s | detected {matched}/3 | exact {exact}/3", flush=True)
            hm = statistics.median(x["hash_seconds"] for x in group)
            cm = statistics.median(x["carving_seconds"] for x in group)
            summaries.append(dict(size_mib=size, trials=TRIALS, median_hash_seconds=hm,
                                  median_carving_seconds=cm, hash_mib_per_second=size/hm,
                                  carving_mib_per_second=size/cm,
                                  mean_detection_percent=100*sum(x["matched_expected"] for x in group)/(3*TRIALS),
                                  mean_exact_percent=100*sum(x["exact_matches"] for x in group)/(3*TRIALS),
                                  total_other_candidates=sum(x["other_candidates"] for x in group)))
            workload.unlink()
    post_hash = hash_file(source, ("sha256",))["sha256"]
    payload = {
        "experiment": "DRDF performance benchmark v1",
        "utc_time": datetime.now(timezone.utc).isoformat(),
        "environment": {"os": platform.platform(), "python": platform.python_version(), "processor": platform.processor(), "architecture": platform.machine()},
        "method": "Five sequential trials per size. The 10 MiB synthetic image is copied and zero-padded to 50 and 100 MiB. Padding is for scan workload only. Each trial measures wall-clock time of existing hash_file (MD5/SHA-1/SHA-256 together) and carve_files (JPG/PNG/PDF, 50 MiB candidate limit). Workload creation, validation and cleanup are outside timed intervals. OS caches are not flushed; timings include normal buffered reads/writes, not forced durable writes. Only three known contiguous samples are present per workload.",
        "source_sha256_before": EXPECTED_SHA256, "source_sha256_after": post_hash,
        "source_hash_unchanged": post_hash == EXPECTED_SHA256,
        "summary": summaries, "trials": trials,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(trials[0]))
        writer.writeheader()
        writer.writerows(trials)
    print("\nSUMMARY (median of 5 trials)")
    print("MiB    Hash(s)  Carve(s)   Hash MiB/s   Carve MiB/s   Detected%   Exact%")
    for s in summaries:
        print(f"{s['size_mib']:3d}  {s['median_hash_seconds']:9.4f} {s['median_carving_seconds']:9.4f} {s['hash_mib_per_second']:12.2f} {s['carving_mib_per_second']:13.2f} {s['mean_detection_percent']:10.1f} {s['mean_exact_percent']:8.1f}")
    print("Source SHA-256 unchanged:", payload["source_hash_unchanged"])
    print("Saved JSON:", json_path.name)
    print("Saved CSV: ", csv_path.name)
    print("DONE - files saved in the test data results folder.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("image", nargs="?", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    source = args.image or select_image()
    if source is None:
        print("Cancelled. No changes made.")
        return 0
    run(source, args.output_dir or source.parent / "results")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        sys.exit(1)
