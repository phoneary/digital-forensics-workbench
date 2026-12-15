"""Generate a concise, auditable PDF report from the current analysis session."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path


def build_session_report(session: dict) -> dict:
    return {
        "report_title": "Digital Forensics Workbench - Analysis Report",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "application_version": "1.0.0",
        "evidence_records": session.get("evidence_records", []),
        "disk_image_analysis": session.get("disk_image_analysis"),
        "carved_files": session.get("carved_files", []),
        "jpeg_analysis": session.get("jpeg_analysis"),
        "copy_move_analysis": session.get("copy_move_analysis"),
        "hash_comparison": session.get("hash_comparison"),
        "methodology_notes": [
            "Source evidence was opened read-only by this application.",
            "Hashes are used to check file identity and integrity; matching hashes do not prove who created a file.",
            "Signature-based carving is limited to contiguous JPG, PNG, and PDF content with recognizable headers and footers.",
            "Disk parsing is limited to MBR/GPT partition metadata and selected FAT32/NTFS boot-sector fields.",
            "JPEG checks inspect marker structure and selected header fields; they do not prove authenticity.",
            "Copy-move detection uses repeated normalized blocks as candidate clues; natural repetition can cause false positives.",
        ],
    }


def export_json_report(session: dict, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_session_report(session), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def export_html_report(session: dict, output_path: str | Path) -> Path:
    data = build_session_report(session)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    sections = []
    for title, key in [("Evidence records", "evidence_records"), ("Carved files", "carved_files")]:
        rows = data.get(key) or []
        sections.append(f"<h2>{escape(title)}</h2><pre>{escape(json.dumps(rows, indent=2, ensure_ascii=False))}</pre>")
    for title, key in [("Disk image analysis", "disk_image_analysis"), ("JPEG analysis", "jpeg_analysis"), ("Copy-move analysis", "copy_move_analysis"), ("Hash comparison", "hash_comparison")]:
        sections.append(f"<h2>{escape(title)}</h2><pre>{escape(json.dumps(data.get(key), indent=2, ensure_ascii=False))}</pre>")
    notes = "".join(f"<li>{escape(note)}</li>" for note in data["methodology_notes"])
    html = f"""<!doctype html><html><head><meta charset='utf-8'><title>{escape(data['report_title'])}</title>
<style>body{{font-family:Arial,sans-serif;max-width:1000px;margin:36px auto;padding:0 24px;color:#172033;line-height:1.5}}
h1{{color:#12345a}}h2{{margin-top:28px;border-bottom:1px solid #ccd5e0;padding-bottom:6px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:14px;border-radius:8px}}
small{{color:#5b6573}}</style></head><body><h1>{escape(data['report_title'])}</h1><small>Generated {escape(data['generated_at_utc'])}</small>
{''.join(sections)}<h2>Methodology and limitations</h2><ul>{notes}</ul></body></html>"""
    path.write_text(html, encoding="utf-8")
    return path


def export_pdf_report(session: dict, output_path: str | Path) -> Path:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    except ImportError as exc:
        raise RuntimeError("PDF export requires reportlab. Run: python -m pip install -r requirements.txt") from exc

    data = build_session_report(session)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=17*mm, leftMargin=17*mm,
                            topMargin=16*mm, bottomMargin=16*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallMono", parent=styles["Code"], fontName="Courier", fontSize=7, leading=9, wordWrap="CJK"))
    story = [Paragraph(data["report_title"], styles["Title"]),
             Paragraph(f"Generated (UTC): {data['generated_at_utc']}", styles["Normal"]), Spacer(1, 10)]

    def add_json_section(title, value):
        story.append(Paragraph(title, styles["Heading2"]))
        if value in (None, [], {}):
            story.append(Paragraph("No result recorded in this session.", styles["Normal"]))
        else:
            raw = json.dumps(value, indent=2, ensure_ascii=False)
            # Keep report pages readable; split long JSON into manageable paragraphs.
            for start in range(0, len(raw), 2200):
                safe = raw[start:start + 2200].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br/>").replace(" ", "&#160;")
                story.append(Paragraph(safe, styles["SmallMono"]))
                story.append(Spacer(1, 4))

    add_json_section("1. Evidence records", data["evidence_records"])
    add_json_section("2. Disk image analysis", data["disk_image_analysis"])
    add_json_section("3. File carving results", data["carved_files"])
    add_json_section("4. JPEG analysis", data["jpeg_analysis"])
    add_json_section("5. Copy-move analysis", data["copy_move_analysis"])
    add_json_section("6. Hash comparison", data["hash_comparison"])
    story.append(Paragraph("7. Methodology and limitations", styles["Heading2"]))
    for note in data["methodology_notes"]:
        story.append(Paragraph("• " + note, styles["BodyText"]))
        story.append(Spacer(1, 4))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Examiner note: This report records the outputs produced by the application. Interpretations should be reviewed by the student/examiner and supported by the underlying evidence.", styles["Italic"]))
    doc.build(story)
    return path
