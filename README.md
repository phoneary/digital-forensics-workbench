# Digital Forensics Workbench

**Version:** 1.0.0  
**Project type:** Educational digital-forensics software prototype  
**Language:** Python 3.10+  
**Interface:** Tkinter desktop GUI

## 1. What the software does

Digital Forensics Workbench integrates several digital-forensics techniques into a single desktop application:

1. **Evidence intake and integrity** — records file metadata and calculates MD5, SHA-1, and SHA-256 hashes; exports an evidence manifest in JSON.
2. **Disk-image structure inspection** — reads MBR and GPT partition metadata and inspects selected FAT32 and NTFS volume boot-sector fields.
3. **Signature-based file carving** — searches raw image files for contiguous JPG, PNG, and PDF content using file headers and footers; writes recovered candidates to a separate output folder.
4. **JPEG forensics** — inspects JPEG markers and selected header fields, including SOI/EOI, SOF dimensions, component sampling factors, DQT/DHT tables, JFIF, and EXIF presence.
5. **Copy-move candidate finder** — compares normalized grayscale image blocks and reports repeated spatial displacements as possible copy-move clues.
6. **Hash verification** — compares original and recovered files using MD5, SHA-1, SHA-256, and file size.
7. **Report export** — exports the current application session to PDF, JSON, or HTML.

## 2. Safety and forensic handling

- Work on a forensic copy or a synthetic test image, not the only copy of original evidence.
- The application opens selected source files in read-only mode and writes recovered files/reports only to output locations chosen by the user.
- This prototype does not acquire physical disks, bypass encryption, or modify source images.
- Record the evidence source, acquisition method, timestamps, and handling steps separately when conducting a real investigation.
- A matching hash supports byte-for-byte identity; it does not prove authorship or provenance.

## 3. Important technical limitations

This is a transparent educational prototype, not a commercial forensic suite or a validated forensic acquisition tool.

- Disk parsing assumes 512-byte logical sectors for MBR/GPT location. It inspects MBR/GPT structures and selected FAT32/NTFS boot-sector fields only. It does **not** traverse full FAT chains, parse the full NTFS `$MFT`, or recover filesystem-deleted directory entries.
- File carving is header/footer based and assumes contiguous file content. It supports JPG, PNG, and PDF candidates. It does **not** reconstruct fragmented files or reconstruct orphaned JPEG fragments.
- JPEG analysis checks structural markers and selected headers. It does **not** prove that an image is authentic, unedited, or from a particular camera.
- Copy-move analysis is a simple block-matching heuristic. It may flag repeated textures or naturally repeated objects and does not implement rotation/scale-invariant matching.
- Signature matches can produce false positives. An examiner must inspect each recovered candidate.
- File timestamps reported by the operating system may not be original filesystem timestamps.

These limitations should be considered when interpreting the experimental results.

## 4. Requirements

- Windows 10/11, macOS, or Linux
- Python 3.10 or newer
- Tkinter (normally included with standard Python installers)
- `reportlab` for PDF export and `Pillow` for image analysis

## 5. Run on Windows

1. Extract the ZIP to a normal folder, for example `Desktop\Digital-Forensics-Workbench`.
2. Install Python 3.10 or newer from the official Python website. During installation, enable **Add Python to PATH**.
3. Open the extracted folder.
4. Double-click `run_windows.bat`.
5. The first run installs the dependencies in `requirements.txt` and opens the application.

If the batch file is blocked, open Command Prompt in the project folder and run:

```bat
python -m pip install -r requirements.txt
python app.py
```

## 6. Run on macOS/Linux

Open a terminal in the project folder and run:

```bash
python3 -m pip install -r requirements.txt
python3 app.py
```

If Tkinter is missing on Linux, install the operating-system package for `python3-tk` and try again.

## 7. Reproduce the experiments

Extract the included `DRDF_Test_Data.zip`. It contains a 10 MiB synthetic raw image, three original files, two copy-move test images, and a ground-truth manifest. The raw image contains a synthetic MBR entry and selected NTFS boot-sector fields; it is not a mountable NTFS volume. All samples are fabricated and contain no personal evidence.

1. In **Evidence & Hashes**, select `DRDF_Test_Data/test_disk.img` and calculate hashes.
2. In **Disk Image**, inspect the same image.
3. In **File Carving**, scan that image for JPG, PNG and PDF, with a separate output folder such as `DRDF_Test_Data/results/recovered`. Use the default 50 MiB candidate limit.
4. In **JPEG Forensics**, analyze the recovered JPG.
5. In **Copy-Move Check**, run the original and modified PNGs separately with block size 16 and stride 8. Save separate marked images.
6. In **Hash Verification**, compare each carved candidate with its matching file in `original_files`.
7. In **Reports**, export the current analysis session. Keep the separate comparison results, because the session retains only the most recent copy-move and hash comparison.

The supplied image has SHA-256 `c493426ecd1ea8cf8db72119b7b00239c9636817281e586e54638ec03b28234f`. All three files are expected to be located in this controlled fixture. JPG and PNG are expected to match byte-for-byte. The PDF carver stops at `%%EOF`, omitting the final newline in this particular sample; therefore its size and hash differ. This is a known limitation, not a claim of complete recovery.

### Performance benchmark

On Windows, double-click `run_performance_test.bat` and select the extracted `test_disk.img`. Alternatively, run:

```bash
python benchmark.py DRDF_Test_Data/test_disk.img
```

The benchmark uses the existing hash and carving functions, performs five trials each at 10, 50 and 100 MiB, and saves measured results in JSON and CSV under `DRDF_Test_Data/results/`. The larger workloads are zero-padded copies, with the same three embedded samples. OS caches are not flushed. Timings characterize this synthetic workload, not physical-disk performance or general forensic accuracy. The benchmark checks that the source SHA-256 remains unchanged.

The older `generate_demo.py` is retained for parser-level smoke testing; its minimal signature samples are not the displayable files used in the experiments described above.

## 8. Run the automated tests

From the project folder:

```bash
python -m unittest discover -s tests -v
```

All tests should pass before publishing a software release.

## 9. Project structure

- `app.py` — Tkinter user interface
- `forensics_workbench/hashing.py` — evidence hashes and manifests
- `forensics_workbench/disk_image.py` — MBR/GPT and FAT32/NTFS boot-sector inspection
- `forensics_workbench/carving.py` — signature-based file carving
- `forensics_workbench/jpeg_forensics.py` — JPEG marker/header analysis
- `forensics_workbench/image_forgery.py` — copy-move candidate heuristic
- `forensics_workbench/reporting.py` — PDF/JSON/HTML report export
- `tests/` — automated unit tests
- `generate_demo.py` — creates synthetic test data

## 10. Development and evaluation notes

The source code was developed with AI assistance. All functional experiments, performance tests, and experimental data collection were personally carried out by the author.

Do not publish real evidence, personal files, private account information, personal identifiers or session exports containing local user paths. The bundled synthetic fixture can be shared for reproduction.

## Chinese quick guide

See [`使用说明_中文.md`](使用说明_中文.md) for Windows setup and step-by-step experimental instructions.
