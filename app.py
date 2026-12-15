"""Digital Forensics Workbench - local, read-only educational GUI."""
from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from forensics_workbench.hashing import evidence_record, save_manifest, compare_files
from forensics_workbench.disk_image import inspect_disk_image
from forensics_workbench.carving import carve_files
from forensics_workbench.jpeg_forensics import analyze_jpeg
from forensics_workbench.image_forgery import detect_copy_move_candidates
from forensics_workbench.reporting import export_pdf_report, export_json_report, export_html_report

APP_TITLE = "Digital Forensics Workbench"


def enable_windows_dpi_awareness():
    """Render the Tk interface at native system DPI instead of bitmap scaling."""
    import sys
    if sys.platform != "win32":
        return
    import ctypes
    # System DPI awareness is generally compatible with Tk 8.6. Avoid
    # per-monitor v2 mode, which can cause widget scaling issues on some Tk builds.
    try:
        result = ctypes.windll.shcore.SetProcessDpiAwareness(1)
        if result == 0 or result == -2147024891:  # Already set / access denied
            return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError, OSError):
        pass


class WorkbenchApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_TITLE}  |  v1.0.0")
        self.geometry("1120x780")
        self.minsize(920, 650)
        self.session = {
            "evidence_records": [], "disk_image_analysis": None,
            "carved_files": [], "jpeg_analysis": None, "copy_move_analysis": None, "hash_comparison": None,
        }
        self._configure_style()
        self._build_header()
        self._build_tabs()
        self._build_status()

    def _configure_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background="#f4f7fb")
        style.configure("TLabel", background="#f4f7fb", foreground="#172033", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"), foreground="#12345a")
        style.configure("Subtitle.TLabel", font=("Segoe UI", 9), foreground="#5b6573")
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 6))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), foreground="#ffffff", background="#1769aa")
        style.map("Accent.TButton", background=[("active", "#0e548c")])
        style.configure("TNotebook", background="#f4f7fb", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 10, "bold"))
        style.configure("Treeview", rowheight=26, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def _build_header(self):
        header = ttk.Frame(self, padding=(20, 14, 20, 8))
        header.pack(fill="x")
        ttk.Label(header, text=APP_TITLE, style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Evidence intake  •  Disk layout  •  File carving  •  JPEG structure  •  Copy-move check  •  Hash verification",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 0))
        ttk.Label(header, text="Educational prototype | Source evidence is opened read-only", style="Subtitle.TLabel").pack(anchor="w", pady=(3, 0))

    def _build_tabs(self):
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(4, 10))
        self.evidence_tab = ttk.Frame(self.notebook, padding=14)
        self.disk_tab = ttk.Frame(self.notebook, padding=14)
        self.carve_tab = ttk.Frame(self.notebook, padding=14)
        self.jpeg_tab = ttk.Frame(self.notebook, padding=14)
        self.copy_move_tab = ttk.Frame(self.notebook, padding=14)
        self.hash_tab = ttk.Frame(self.notebook, padding=14)
        self.report_tab = ttk.Frame(self.notebook, padding=14)
        for tab, title in [(self.evidence_tab, "Evidence & Hashes"), (self.disk_tab, "Disk Image"),
                           (self.carve_tab, "File Carving"), (self.jpeg_tab, "JPEG Forensics"),
                           (self.copy_move_tab, "Copy-Move Check"), (self.hash_tab, "Hash Verification"), (self.report_tab, "Reports")]:
            self.notebook.add(tab, text=title)
        self._build_evidence_tab()
        self._build_disk_tab()
        self._build_carve_tab()
        self._build_jpeg_tab()
        self._build_copy_move_tab()
        self._build_hash_tab()
        self._build_report_tab()

    def _build_status(self):
        self.status = tk.StringVar(value="Ready. Select a function to begin.")
        bar = ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w", padding=(10, 5))
        bar.pack(fill="x", side="bottom")

    def _set_status(self, text):
        self.status.set(text)
        self.update_idletasks()

    def _file_row(self, parent, variable, label, command, filetypes=None):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=5)
        ttk.Label(row, text=label, width=18).pack(side="left")
        ttk.Entry(row, textvariable=variable).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(row, text="Browse…", command=command).pack(side="left")
        return row

    def _make_text(self, parent, height=20):
        box = tk.Text(parent, wrap="word", height=height, font=("Consolas", 9),
                      background="#fbfcfe", foreground="#172033", relief="solid", borderwidth=1)
        box.pack(fill="both", expand=True, pady=(8, 0))
        return box

    def _show_json(self, widget, payload):
        widget.delete("1.0", "end")
        widget.insert("1.0", json.dumps(payload, indent=2, ensure_ascii=False, default=str))

    # 1. Evidence intake
    def _build_evidence_tab(self):
        tab = self.evidence_tab
        ttk.Label(tab, text="Evidence intake and integrity record", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Choose a file or a raw disk-image file. The source is read and hashed; it is not modified.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.evidence_path = tk.StringVar()
        self._file_row(tab, self.evidence_path, "Evidence file", self._browse_evidence)
        actions = ttk.Frame(tab)
        actions.pack(fill="x", pady=8)
        ttk.Button(actions, text="Calculate evidence hashes", style="Accent.TButton", command=self._add_evidence).pack(side="left")
        ttk.Button(actions, text="Save manifest JSON…", command=self._save_manifest).pack(side="left", padx=8)
        self.evidence_tree = ttk.Treeview(tab, columns=("id", "name", "size", "sha256"), show="headings", height=8)
        for col, title, width in [("id", "Evidence ID", 160), ("name", "File", 250), ("size", "Size (bytes)", 130), ("sha256", "SHA-256", 450)]:
            self.evidence_tree.heading(col, text=title)
            self.evidence_tree.column(col, width=width, anchor="w")
        self.evidence_tree.pack(fill="both", expand=True, pady=(8, 0))
        self.evidence_output = self._make_text(tab, height=8)

    def _browse_evidence(self):
        path = filedialog.askopenfilename(title="Select evidence file")
        if path: self.evidence_path.set(path)

    def _add_evidence(self):
        path = self.evidence_path.get().strip()
        if not path:
            messagebox.showwarning("Select a file", "Choose an evidence file first.")
            return
        try:
            self._set_status("Calculating MD5, SHA-1 and SHA-256…")
            record = evidence_record(path)
            self.session["evidence_records"].append(record)
            self.evidence_tree.insert("", "end", values=(record["evidence_id"], record["file_name"],
                                     record["file_size_bytes"], record["hashes"]["sha256"]))
            self._show_json(self.evidence_output, record)
            self._set_status("Evidence record created. Source file was not modified.")
        except Exception as exc:
            self._set_status("Evidence hashing failed.")
            messagebox.showerror("Error", str(exc))

    def _save_manifest(self):
        if not self.session["evidence_records"]:
            messagebox.showinfo("No evidence", "Calculate at least one evidence record first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", initialfile="evidence_manifest.json",
                                            filetypes=[("JSON", "*.json")])
        if not path: return
        try:
            save_manifest(self.session["evidence_records"], path)
            messagebox.showinfo("Saved", f"Evidence manifest saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    # 2. Disk image analysis
    def _build_disk_tab(self):
        tab = self.disk_tab
        ttk.Label(tab, text="Read-only disk-image structure inspection", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Supports raw image files (.img, .dd, .bin): MBR, GPT, and selected FAT32/NTFS boot-sector fields.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.disk_path = tk.StringVar()
        self._file_row(tab, self.disk_path, "Disk image", self._browse_disk)
        ttk.Button(tab, text="Inspect disk image", style="Accent.TButton", command=self._inspect_disk).pack(anchor="w", pady=8)
        self.disk_output = self._make_text(tab, height=28)

    def _browse_disk(self):
        path = filedialog.askopenfilename(title="Select raw disk image", filetypes=[("Disk images", "*.img *.dd *.bin"), ("All files", "*.*")])
        if path: self.disk_path.set(path)

    def _inspect_disk(self):
        path = self.disk_path.get().strip()
        if not path:
            messagebox.showwarning("Select an image", "Choose a raw disk image first.")
            return
        try:
            self._set_status("Inspecting MBR/GPT and volume boot sectors…")
            result = inspect_disk_image(path)
            self.session["disk_image_analysis"] = result
            self._show_json(self.disk_output, result)
            self._set_status("Disk image inspection completed (read-only).")
        except Exception as exc:
            self._set_status("Disk image inspection failed.")
            messagebox.showerror("Error", str(exc))

    # 3. File carving
    def _build_carve_tab(self):
        tab = self.carve_tab
        ttk.Label(tab, text="Signature-based file carving", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Find contiguous JPG, PNG and PDF content by recognizable headers and footers.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.carve_image_path = tk.StringVar()
        self.carve_output_path = tk.StringVar()
        self._file_row(tab, self.carve_image_path, "Source image", self._browse_carve_image)
        self._file_row(tab, self.carve_output_path, "Output folder", self._browse_output_folder)
        options = ttk.Frame(tab)
        options.pack(fill="x", pady=8)
        self.carve_jpg = tk.BooleanVar(value=True)
        self.carve_png = tk.BooleanVar(value=True)
        self.carve_pdf = tk.BooleanVar(value=True)
        ttk.Label(options, text="File types:").pack(side="left")
        ttk.Checkbutton(options, text="JPG", variable=self.carve_jpg).pack(side="left", padx=5)
        ttk.Checkbutton(options, text="PNG", variable=self.carve_png).pack(side="left", padx=5)
        ttk.Checkbutton(options, text="PDF", variable=self.carve_pdf).pack(side="left", padx=5)
        ttk.Label(options, text="Max size per file (MB):").pack(side="left", padx=(24, 5))
        self.max_carve_size = tk.StringVar(value="50")
        ttk.Entry(options, textvariable=self.max_carve_size, width=7).pack(side="left")
        ttk.Button(tab, text="Run file carving", style="Accent.TButton", command=self._run_carving).pack(anchor="w", pady=5)
        self.carve_tree = ttk.Treeview(tab, columns=("type", "offset", "size", "path"), show="headings", height=9)
        for col, title, width in [("type", "Type", 80), ("offset", "Start offset (bytes)", 180),
                                  ("size", "Size (bytes)", 130), ("path", "Recovered file", 560)]:
            self.carve_tree.heading(col, text=title)
            self.carve_tree.column(col, width=width, anchor="w")
        self.carve_tree.pack(fill="both", expand=True, pady=(8, 0))
        self.carve_output = self._make_text(tab, height=8)

    def _browse_carve_image(self):
        path = filedialog.askopenfilename(title="Select raw disk image")
        if path: self.carve_image_path.set(path)

    def _browse_output_folder(self):
        path = filedialog.askdirectory(title="Select output folder")
        if path: self.carve_output_path.set(path)

    def _run_carving(self):
        image = self.carve_image_path.get().strip()
        output = self.carve_output_path.get().strip()
        selected = tuple(name for name, var in [("jpg", self.carve_jpg), ("png", self.carve_png), ("pdf", self.carve_pdf)] if var.get())
        if not image or not output:
            messagebox.showwarning("Missing path", "Choose both a source image and an output folder.")
            return
        if not selected:
            messagebox.showwarning("No file types", "Select at least one file type.")
            return
        try:
            max_mb = int(self.max_carve_size.get())
            self._set_status("Carving image. Large images may take some time…")
            results = carve_files(image, output, selected, max_file_size_mb=max_mb)
            self.session["carved_files"] = results
            for item in self.carve_tree.get_children(): self.carve_tree.delete(item)
            for item in results:
                self.carve_tree.insert("", "end", values=(item["file_type"], item["start_offset"], item["size_bytes"], item["output_path"]))
            self._show_json(self.carve_output, {"recovered_count": len(results), "results": results,
                                               "limitation": "Contiguous signature carving only; fragmented files may not be recovered."})
            self._set_status(f"Carving completed. {len(results)} candidate file(s) written to the selected output folder.")
        except Exception as exc:
            self._set_status("File carving failed.")
            messagebox.showerror("Error", str(exc))

    # 4. JPEG analysis
    def _build_jpeg_tab(self):
        tab = self.jpeg_tab
        ttk.Label(tab, text="JPEG marker and header analysis", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Checks SOI/EOI, SOF dimensions, sampling factors, DQT/DHT, APP0/JFIF and APP1/EXIF presence.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.jpeg_path = tk.StringVar()
        self._file_row(tab, self.jpeg_path, "JPEG file", self._browse_jpeg)
        ttk.Button(tab, text="Analyze JPEG", style="Accent.TButton", command=self._analyze_jpeg).pack(anchor="w", pady=8)
        self.jpeg_output = self._make_text(tab, height=30)

    def _browse_jpeg(self):
        path = filedialog.askopenfilename(title="Select JPEG", filetypes=[("JPEG images", "*.jpg *.jpeg"), ("All files", "*.*")])
        if path: self.jpeg_path.set(path)

    def _analyze_jpeg(self):
        path = self.jpeg_path.get().strip()
        if not path:
            messagebox.showwarning("Select a JPEG", "Choose a JPEG file first.")
            return
        try:
            self._set_status("Analyzing JPEG marker structure…")
            result = analyze_jpeg(path)
            self.session["jpeg_analysis"] = result
            self._show_json(self.jpeg_output, result)
            self._set_status("JPEG analysis completed. Review the issues and interpretation limits.")
        except Exception as exc:
            self._set_status("JPEG analysis failed.")
            messagebox.showerror("Error", str(exc))

    # 5. Copy-move candidate detection
    def _build_copy_move_tab(self):
        tab = self.copy_move_tab
        ttk.Label(tab, text="Block-based copy-move candidate finder", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="A lightweight passive-blind image-forensics demonstration based on repeated normalized grayscale blocks.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.copy_move_path = tk.StringVar()
        self.copy_move_output_path = tk.StringVar()
        self._file_row(tab, self.copy_move_path, "Input image", self._browse_copy_move)
        self._file_row(tab, self.copy_move_output_path, "Marked image", self._browse_copy_move_output)
        options = ttk.Frame(tab)
        options.pack(fill="x", pady=8)
        ttk.Label(options, text="Block size:").pack(side="left")
        self.copy_move_block = tk.StringVar(value="16")
        ttk.Entry(options, textvariable=self.copy_move_block, width=6).pack(side="left", padx=5)
        ttk.Label(options, text="Stride:").pack(side="left", padx=(12, 0))
        self.copy_move_stride = tk.StringVar(value="8")
        ttk.Entry(options, textvariable=self.copy_move_stride, width=6).pack(side="left", padx=5)
        ttk.Button(tab, text="Find copy-move candidates", style="Accent.TButton", command=self._run_copy_move).pack(anchor="w", pady=8)
        self.copy_move_output = self._make_text(tab, height=26)

    def _browse_copy_move(self):
        path = filedialog.askopenfilename(title="Select image", filetypes=[("Images", "*.jpg *.jpeg *.png *.bmp *.tif *.tiff"), ("All files", "*.*")])
        if path: self.copy_move_path.set(path)

    def _browse_copy_move_output(self):
        path = filedialog.asksaveasfilename(title="Save annotated candidate image", defaultextension=".png",
                                            initialfile="copy_move_candidates.png", filetypes=[("PNG image", "*.png")])
        if path: self.copy_move_output_path.set(path)

    def _run_copy_move(self):
        image = self.copy_move_path.get().strip()
        if not image:
            messagebox.showwarning("Select an image", "Choose an image file first.")
            return
        try:
            block = int(self.copy_move_block.get())
            stride = int(self.copy_move_stride.get())
            output = self.copy_move_output_path.get().strip() or None
            self._set_status("Checking repeated image blocks…")
            result = detect_copy_move_candidates(image, output_path=output, block_size=block, stride=stride)
            self.session["copy_move_analysis"] = result
            self._show_json(self.copy_move_output, result)
            self._set_status(f"Copy-move candidate check completed. {len(result['candidate_displacements'])} candidate displacement(s).")
        except Exception as exc:
            self._set_status("Copy-move candidate check failed.")
            messagebox.showerror("Error", str(exc))

    # 6. Hash verification
    def _build_hash_tab(self):
        tab = self.hash_tab
        ttk.Label(tab, text="Compare original and recovered files", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="A matching SHA-256 digest and file size support byte-for-byte identity.",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(3, 8))
        self.original_path = tk.StringVar()
        self.recovered_path = tk.StringVar()
        self._file_row(tab, self.original_path, "Original file", self._browse_original)
        self._file_row(tab, self.recovered_path, "Recovered file", self._browse_recovered)
        ttk.Button(tab, text="Compare hashes", style="Accent.TButton", command=self._compare_hashes).pack(anchor="w", pady=8)
        self.hash_output = self._make_text(tab, height=28)

    def _browse_original(self):
        path = filedialog.askopenfilename(title="Select original file")
        if path: self.original_path.set(path)

    def _browse_recovered(self):
        path = filedialog.askopenfilename(title="Select recovered file")
        if path: self.recovered_path.set(path)

    def _compare_hashes(self):
        a, b = self.original_path.get().strip(), self.recovered_path.get().strip()
        if not a or not b:
            messagebox.showwarning("Missing files", "Select both the original and recovered files.")
            return
        try:
            self._set_status("Calculating comparison hashes…")
            result = compare_files(a, b)
            self.session["hash_comparison"] = result
            self._show_json(self.hash_output, result)
            self._set_status("Hash comparison completed.")
        except Exception as exc:
            self._set_status("Hash comparison failed.")
            messagebox.showerror("Error", str(exc))

    # 7. Reports
    def _build_report_tab(self):
        tab = self.report_tab
        ttk.Label(tab, text="Export the current analysis session", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(tab, text="Export only records and results generated in this application session. Add your own interpretation in the final course report.",
                  style="Subtitle.TLabel", wraplength=900).pack(anchor="w", pady=(3, 12))
        ttk.Button(tab, text="Export PDF report…", style="Accent.TButton", command=self._export_pdf).pack(anchor="w", pady=5)
        ttk.Button(tab, text="Export JSON report…", command=self._export_json).pack(anchor="w", pady=5)
        ttk.Button(tab, text="Export HTML report…", command=self._export_html).pack(anchor="w", pady=5)
        ttk.Separator(tab).pack(fill="x", pady=14)
        limitation = (
            "Important scope and limitations\n\n"
            "• The app works on files and raw image files selected by the user. It does not acquire physical drives.\n"
            "• Disk parsing covers MBR/GPT metadata and selected FAT32/NTFS boot-sector fields only.\n"
            "• Carving is signature-based and assumes contiguous file content. It cannot reconstruct arbitrary fragments.\n"
            "• JPEG marker checks do not prove that an image is genuine or unedited.\n"
            "• Hash equality supports byte identity; it does not establish authorship, provenance, or legal authenticity.\n\n"
            "Forensic practice: preserve the original evidence, work on verified copies, document every action, and explain uncertainty."
        )
        box = tk.Text(tab, height=17, wrap="word", font=("Segoe UI", 10), background="#fbfcfe", relief="solid", borderwidth=1)
        box.pack(fill="both", expand=True)
        box.insert("1.0", limitation)
        box.configure(state="disabled")

    def _report_path(self, extension, initial):
        return filedialog.asksaveasfilename(defaultextension=extension, initialfile=initial,
                                            filetypes=[(extension.upper().lstrip("."), f"*{extension}")])

    def _export_pdf(self):
        path = self._report_path(".pdf", "forensic_analysis_report.pdf")
        if not path: return
        try:
            export_pdf_report(self.session, path)
            messagebox.showinfo("Report exported", f"PDF report saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("PDF export failed", str(exc))

    def _export_json(self):
        path = self._report_path(".json", "forensic_analysis_report.json")
        if not path: return
        try:
            export_json_report(self.session, path)
            messagebox.showinfo("Report exported", f"JSON report saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("JSON export failed", str(exc))

    def _export_html(self):
        path = self._report_path(".html", "forensic_analysis_report.html")
        if not path: return
        try:
            export_html_report(self.session, path)
            messagebox.showinfo("Report exported", f"HTML report saved to:\n{path}")
        except Exception as exc:
            messagebox.showerror("HTML export failed", str(exc))


if __name__ == "__main__":
    enable_windows_dpi_awareness()
    app = WorkbenchApp()
    app.mainloop()
