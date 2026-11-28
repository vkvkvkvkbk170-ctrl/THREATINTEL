"""PDF reports (ReportLab) built only from stored scan data."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from scanner.classification import DISCLAIMER

CLASS_COLORS = {"MALICIOUS": "#dc2626", "SUSPICIOUS": "#d97706", "CLEAN": "#15803d", "UNKNOWN": "#475569", "ERROR": "#7e22ce"}


def report_id(scan_id, timestamp=""):
    return f"RPT-{int(scan_id):06d}-{(timestamp or '')[:10].replace('-', '')}"


def _p(text, style, limit=700):
    return Paragraph(escape(str(text if text is not None else ""))[:limit], style)


def _table(rows, widths, header=None, small=None):
    data = ([[_p(h, small) for h in header]] if header else []) + [[_p(c, small) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]
    style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")) if header else ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")))
    t.setStyle(TableStyle(style))
    return t


def build_pdf(scan):
    """scan = the full result dictionary from the database. Returns a BytesIO positioned at 0."""
    buf = io.BytesIO()
    rid = report_id(scan.get("scan_id", 0), scan.get("timestamp", ""))
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"THREATINTEL {rid}", author="THREATINTEL")
    st = getSampleStyleSheet()
    title = ParagraphStyle("t", parent=st["Title"], textColor=colors.HexColor("#0f172a"), alignment=0, fontSize=22, spaceAfter=2)
    sub = ParagraphStyle("s", parent=st["BodyText"], textColor=colors.HexColor("#475569"), fontSize=9)
    h2 = ParagraphStyle("h", parent=st["Heading2"], textColor=colors.HexColor("#0b5f7a"), fontSize=12, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("b", parent=st["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("sm", parent=st["BodyText"], fontSize=8.5, leading=11)
    disc = ParagraphStyle("d", parent=st["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#7c2d12"),
                          backColor=colors.HexColor("#fff7ed"), borderPadding=7)
    cls = scan.get("classification", "UNKNOWN")
    badge = ParagraphStyle("c", parent=st["Title"], textColor=colors.HexColor(CLASS_COLORS.get(cls, "#475569")), alignment=0, fontSize=18, spaceBefore=8)

    story = [Paragraph("THREATINTEL", title), Paragraph("Threat Detection and Analysis Platform - Security Analysis Report", sub), Spacer(1, 8)]
    story.append(_table([["Report ID", rid], ["Scan ID", scan.get("scan_id")], ["Scan date (UTC)", scan.get("timestamp")],
                         ["Scan type", str(scan.get("scan_type", "")).upper()], ["Submitted", scan.get("subject")],
                         ["SHA-256", scan.get("sha256") or "n/a"], ["Analysis status", scan.get("analysis_status")],
                         ["Detections", f"{scan.get('detection_count', 0)} of {scan.get('engine_total', 0)} engines"]], [38 * mm, 136 * mm], small=small))
    story.append(Paragraph(f"Classification: {escape(cls)}", badge))
    story.append(Paragraph("Analysis summary", h2))
    story.append(_p(scan.get("summary") or "No summary available.", body, 1500))

    for sec in scan.get("sections", []):
        story.append(Paragraph(escape(sec.get("title", "")), h2))
        story.append(_table(sec.get("rows", []), [55 * mm, 119 * mm], small=small))

    story.append(Paragraph("Antivirus and intelligence engine results", h2))
    engines = scan.get("engines", [])
    if engines:
        story.append(_table([[e.get("engine"), e.get("status"), e.get("verdict"), e.get("detail")] for e in engines],
                            [32 * mm, 30 * mm, 28 * mm, 84 * mm], header=["Engine", "Status", "Verdict", "Detail"], small=small))
    else:
        story.append(_p("No detection engine was used for this scan.", body))
    if scan.get("detections"):
        story.append(Paragraph("VirusTotal detections", h2))
        story.append(_table([[d.get("engine"), d.get("category"), d.get("result")] for d in scan["detections"][:40]], [60 * mm, 40 * mm, 74 * mm],
                            header=["Engine", "Category", "Result"], small=small))

    story.append(Paragraph("Static indicators", h2))
    inds = scan.get("indicators", [])
    if inds:
        story.append(_table([[i["severity"].upper(), i["text"]] for i in inds], [24 * mm, 150 * mm], header=["Severity", "Finding"], small=small))
    else:
        story.append(_p("No static indicators were found.", body))

    story.append(Paragraph("Limitations and warnings", h2))
    notes = list(dict.fromkeys(scan.get("warnings", []) + scan.get("limitations_list", [])))
    for n in notes or ["No additional warnings."]:
        story.append(_p("- " + n, body, 600))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Disclaimer", h2))
    story.append(Paragraph(escape(DISCLAIMER), disc))
    doc.build(story)
    buf.seek(0)
    return buf
