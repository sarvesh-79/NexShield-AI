"""PDF report generator for NexShield AI scans using ReportLab."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app_core.db import get_scan


def build_pdf(
    scan_id: int,
    session_id: str | None = None,
    db_path: Path | None = None,
) -> bytes:
    """Generate a PDF summary report for a single scan and return raw PDF bytes."""
    scan = get_scan(scan_id, session_id=session_id, db_path=db_path)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
        title=f"NexShield AI Report - {scan['short_id']}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NexTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#1E1B4B"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "NexSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#4B5563"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "NexSection",
        parent=styles["Heading3"],
        fontSize=11,
        textColor=colors.HexColor("#312E81"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "NexBody",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#111827"),
    )
    mono_style = ParagraphStyle(
        "NexMono",
        parent=styles["Code"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#111827"),
        backColor=colors.HexColor("#F3F4F6"),
        borderPadding=8,
    )

    story = [
        Paragraph("NexShield AI — Threat Scan Report", title_style),
        Paragraph(
            "Your intelligent shield against digital threats | Guidance only — not a guarantee.",
            subtitle_style,
        ),
    ]

    type_label = scan["type"].upper()
    if scan["type"] == "message":
        type_label = "MESSAGE (email model applied to messages)"

    rows = [
        ["Scan ID", scan["short_id"]],
        ["Timestamp (UTC)", scan["timestamp"]],
        ["Scan Type", type_label],
        ["Prediction", scan["prediction"]],
        ["Risk Category", scan["risk_category"]],
        ["Model Score", f"{scan['model_score']:.4f}"],
        ["Status", scan["status"].capitalize()],
        ["Sample Origin", "Demo Sample" if scan["is_demo"] else "User Submission"],
    ]

    table = Table(rows, colWidths=[1.8 * inch, 5.0 * inch])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEF2FF")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#1E1B4B")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(table)

    story.append(Paragraph("Score Note", section_style))
    story.append(Paragraph(escape(scan["score_note"]), body_style))

    story.append(Paragraph("Model Explanation", section_style))
    story.append(Paragraph(escape(scan["explanation"]), body_style))

    story.append(Paragraph("Submitted Input (Untrusted Plain Text)", section_style))
    truncated_input = scan["input_text"][:4000]
    if len(scan["input_text"]) > 4000:
        truncated_input += "\n... [truncated for PDF report]"
    safe_input = escape(truncated_input).replace("\n", "<br/>")
    story.append(Paragraph(safe_input, mono_style))

    story.append(Spacer(1, 14))
    story.append(
        Paragraph(
            "Disclaimer: NexShield AI scores are uncalibrated logistic model scores (0-1), "
            "not calibrated probabilities. Scanned URLs are never fetched or opened.",
            subtitle_style,
        )
    )

    doc.build(story)
    return buffer.getvalue()
