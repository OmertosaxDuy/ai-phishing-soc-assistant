import json
import os
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate

from core.case_manager import CaseRecord


def _load_fonts():
    font_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    regular = font_dir / "arial.ttf"
    bold = font_dir / "arialbd.ttf"
    if regular.is_file() and bold.is_file():
        pdfmetrics.registerFont(TTFont("CaseArial", str(regular)))
        pdfmetrics.registerFont(TTFont("CaseArialBold", str(bold)))
        return "CaseArial", "CaseArialBold"
    return "Helvetica", "Helvetica-Bold"


REGULAR_FONT, BOLD_FONT = _load_fonts()


def _draw_footer(canvas, document):
    canvas.setFont(REGULAR_FONT, 9)
    canvas.setFillColor(HexColor("#526174"))
    canvas.drawString(48, 30, "AI Phishing SOC Assistant")
    canvas.drawRightString(A4[0] - 48, 30, f"Page {document.page}")


def build_case_pdf(case: CaseRecord) -> bytes:
    """Render the saved investigation snapshot as a PDF."""
    report = json.loads(case.report_json)
    risk = report["risk_assessment"]
    ai = report.get("ai_analysis")

    body = ParagraphStyle(
        "Body", fontName=REGULAR_FONT, fontSize=10, leading=14, spaceAfter=5
    )
    heading = ParagraphStyle(
        "Heading", parent=body, fontName=BOLD_FONT, fontSize=13,
        leading=17, spaceBefore=12, keepWithNext=True,
        textColor=HexColor("#1C4767"),
    )
    title = ParagraphStyle(
        "Title", parent=heading, fontSize=23, leading=28, spaceAfter=10
    )

    story = []

    def add(text, style=body):
        safe_text = escape(str(text)).replace("\n", "<br/>")
        story.append(Paragraph(safe_text, style))

    add("Investigation Report", title)
    add(case.subject or "(No subject)", heading)
    add(f"Case ID: {case.case_id}")
    add(f"Status: {case.status.value}")
    add(f"Created (UTC): {case.created_at:%Y-%m-%d %H:%M:%S}")
    add(f"SHA-256: {case.email_sha256}")

    add("Risk assessment", heading)
    add(f"{risk['risk_score']}/100 - {risk['risk_level']}")
    for finding in risk["findings"]:
        add(f"{finding['rule_id']}: {finding['description']}")

    add("AI analysis", heading)
    if ai:
        add(f"Verdict: {ai['verdict']} | Confidence: {ai['confidence']}")
        if ai["requires_human_review"]:
            add("Analyst review required.")
        add(ai["summary"])
        for recommendation in ai["recommendations"]:
            add(f"- {recommendation}")
    else:
        add("No AI analysis was saved with this case.")

    add("MITRE ATT&CK candidates", heading)
    mappings = report.get("mitre_mapping") or []
    if not mappings:
        add("No rule-based candidate.")
    for item in mappings:
        rules = ", ".join(item["evidence_rule_ids"])
        add(f"{item['technique_id']} - {item['name']} (candidate; {rules})")

    output = BytesIO()
    document = SimpleDocTemplate(
        output, pagesize=A4, leftMargin=48, rightMargin=48,
        topMargin=45, bottomMargin=52, title="Investigation Report",
    )
    document.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return output.getvalue()