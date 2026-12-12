"""Generate a PDF report for a stored PhishGuard scan."""
from __future__ import annotations
from datetime import datetime, timezone
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether


def build_pdf_report(scan: dict) -> BytesIO:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                            topMargin=16*mm, bottomMargin=16*mm, title="PhishGuard Scan Report")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallGray", parent=styles["BodyText"], fontSize=8, textColor=colors.HexColor("#5f6b7a"), leading=11))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#1d3557"), spaceBefore=10, spaceAfter=6))
    report = scan.get("report", {})
    story = [Paragraph("PhishGuard Security Analysis Report", styles["Title"]),
             Paragraph("Generated " + escape(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")), styles["SmallGray"]), Spacer(1, 8)]
    data = [
        ["Scan ID", str(scan.get("id", ""))], ["Type", str(scan.get("scan_type", ""))],
        ["Title", str(scan.get("title", ""))], ["Verdict", str(report.get("verdict", ""))],
        ["Risk score", f"{report.get('score', 0)}/100"], ["Scanned at", str(scan.get("created_at", ""))],
    ]
    table = Table([[Paragraph(f"<b>{escape(str(k))}</b>", styles["BodyText"]), Paragraph(escape(str(v))[:1000], styles["BodyText"])] for k, v in data], colWidths=[34*mm, 135*mm])
    table.setStyle(TableStyle([("BACKGROUND", (0,0),(0,-1), colors.HexColor("#edf2f8")), ("GRID",(0,0),(-1,-1),.35,colors.HexColor("#d9e0e8")), ("VALIGN",(0,0),(-1,-1),"TOP"), ("LEFTPADDING",(0,0),(-1,-1),7), ("RIGHTPADDING",(0,0),(-1,-1),7), ("TOPPADDING",(0,0),(-1,-1),6), ("BOTTOMPADDING",(0,0),(-1,-1),6)]))
    story.append(table)

    def add_section(title, items):
        story.append(Paragraph(escape(title), styles["Section"]))
        if not items:
            story.append(Paragraph("No findings.", styles["BodyText"]))
            return

        def append_item(item, depth=0):
            if depth > 4:
                return
            if isinstance(item, dict):
                name = (item.get("flag") or item.get("provider") or item.get("filename")
                        or item.get("url") or item.get("indicator") or item.get("content") or item.get("selector")
                        or item.get("status") or "Finding")
                detail = item.get("detail") or item.get("message") or item.get("note") or ""
                if not detail:
                    pieces = []
                    for key in ("verdict", "score", "detected_type", "status", "malicious", "suspicious", "total_engines", "size_bytes", "sha256"):
                        if item.get(key) not in (None, ""):
                            pieces.append(f"{key.replace('_', ' ')}: {item[key]}")
                    detail = " · ".join(pieces)
                points = item.get("points")
                suffix = f" (+{points})" if points is not None else ""
                story.append(Paragraph(f"<b>{escape(str(name))}{suffix}</b><br/>{escape(str(detail))}", styles["BodyText"]))
                story.append(Spacer(1, 4))
                for nested_key in ("results", "flags", "dkim", "codes"):
                    nested = item.get(nested_key)
                    if isinstance(nested, list):
                        for child in nested[:25]:
                            append_item(child, depth + 1)
            else:
                story.append(Paragraph(escape(str(item)), styles["BodyText"]))
                story.append(Spacer(1, 4))

        for entry in items[:50]:
            append_item(entry)

    context_rows = []
    for field in ("url", "hostname", "registered_domain", "sender", "sender_domain", "reply_to", "reply_to_domain", "subject", "filename", "sha256", "detected_type"):
        if report.get(field):
            context_rows.append({"flag": field.replace("_", " ").title(), "detail": report.get(field)})
    if context_rows:
        add_section("Indicator context", context_rows)
    add_section("Triggered indicators", report.get("flags", []))
    if report.get("links"):
        add_section("Embedded links", report.get("links", []))
    if report.get("threat_intelligence"):
        add_section("Threat intelligence", report["threat_intelligence"].get("results", []))
    if report.get("authentication"):
        add_section("Email authentication DNS evidence", [report["authentication"]])
    if report.get("attachments"):
        add_section("Attachment analysis", report.get("attachments", []))
    if report.get("codes"):
        add_section("QR code results", report.get("codes", []))
    note = report.get("note") or "A low risk score does not guarantee that an item is safe."
    story.extend([Spacer(1, 10), Paragraph("Important limitations", styles["Section"]), Paragraph(escape(str(note)), styles["SmallGray"])])
    doc.build(story)
    buffer.seek(0)
    return buffer
