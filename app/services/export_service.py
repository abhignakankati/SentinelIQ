"""CSV and PDF export helpers for filtered SentinelIQ alerts."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Iterable

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _csv_cell(value):
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def export_alerts_csv(alerts: Iterable) -> bytes:
    """Serialize filtered Alert rows into UTF-8 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Alert ID",
        "Created (UTC)",
        "Predicted Class",
        "Confidence (%)",
        "Risk Level",
        "Anomaly Flag",
        "Status",
        "Protocol",
        "Service",
        "Flag",
        "Src Bytes",
        "Dst Bytes",
        "Notes",
    ])
    for alert in alerts:
        pred = alert.prediction
        cells = [
            alert.id,
            alert.created_at.strftime("%Y-%m-%d %H:%M:%S") if alert.created_at else "",
            alert.predicted_class,
            f"{alert.confidence * 100:.2f}",
            alert.risk_level,
            "Suspicious / unknown" if alert.is_anomaly else "No",
            alert.status,
            pred.protocol_type if pred else "",
            pred.service if pred else "",
            pred.flag if pred else "",
            f"{pred.src_bytes:g}" if pred else "",
            f"{pred.dst_bytes:g}" if pred else "",
            alert.notes or "",
        ]
        writer.writerow(_csv_cell(value) for value in cells)
    return buf.getvalue().encode("utf-8")


def export_alerts_pdf(alerts: list, filters_summary: str = "All alerts") -> bytes:
    """Build a summary PDF report of filtered alerts using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=landscape(A4),
        leftMargin=1.4 * cm,
        rightMargin=1.4 * cm,
        topMargin=1.4 * cm,
        bottomMargin=1.4 * cm,
        title="SentinelIQ Alert Triage Summary",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleSOC",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0B1220"),
        spaceAfter=4,
    )
    meta_style = ParagraphStyle(
        "MetaSOC",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#334155"),
        spaceAfter=10,
    )

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(alerts)
    risk_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    status_counts = {}
    class_counts = {}
    for a in alerts:
        risk_counts[a.risk_level] = risk_counts.get(a.risk_level, 0) + 1
        status_counts[a.status] = status_counts.get(a.status, 0) + 1
        class_counts[a.predicted_class] = class_counts.get(a.predicted_class, 0) + 1

    elements = [
        Paragraph("SentinelIQ — Alert Triage Summary Report", title_style),
        Paragraph(
            f"Generated: {now_str} | Filter: {filters_summary} | Total Alerts: {total}<br/>"
            "Note: SentinelIQ classifies uploaded or simulated NSL-KDD connection records only. "
            "It does not perform live packet capture or automatic blocking; recommended actions are advice only.",
            meta_style,
        ),
    ]

    summary_data = [
        ["Risk Breakdown", "Count", "Status Breakdown", "Count", "Class Breakdown", "Count"],
        [
            "Critical", str(risk_counts.get("Critical", 0)),
            "New", str(status_counts.get("New", 0)),
            "DoS", str(class_counts.get("DoS", 0)),
        ],
        [
            "High", str(risk_counts.get("High", 0)),
            "Investigating", str(status_counts.get("Investigating", 0)),
            "Probe", str(class_counts.get("Probe", 0)),
        ],
        [
            "Medium", str(risk_counts.get("Medium", 0)),
            "Resolved", str(status_counts.get("Resolved", 0)),
            "R2L", str(class_counts.get("R2L", 0)),
        ],
        [
            "Low", str(risk_counts.get("Low", 0)),
            "False positive", str(status_counts.get("False positive", 0)),
            "U2R / Normal", f"{class_counts.get('U2R', 0)} / {class_counts.get('Normal', 0)}",
        ],
    ]
    summary_table = Table(summary_data, colWidths=[3.8 * cm, 2 * cm, 4 * cm, 2 * cm, 3.8 * cm, 2.5 * cm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
        ("ALIGN", (1, 1), (1, -1), "RIGHT"),
        ("ALIGN", (3, 1), (3, -1), "RIGHT"),
        ("ALIGN", (5, 1), (5, -1), "RIGHT"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 14))

    rows = [["ID", "Time (UTC)", "Class", "Conf.", "Risk", "Anomaly", "Status", "Proto/Svc/Flag", "Notes"]]
    for a in alerts[:150]:
        p = a.prediction
        meta = f"{p.protocol_type}/{p.service}/{p.flag}" if p else "-"
        note = (a.notes or "")[:45]
        rows.append([
            str(a.id),
            a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "",
            a.predicted_class,
            f"{a.confidence * 100:.1f}%",
            a.risk_level,
            "Yes" if a.is_anomaly else "No",
            a.status,
            meta,
            note,
        ])

    detail_table = Table(
        rows,
        colWidths=[1.3 * cm, 3.2 * cm, 1.9 * cm, 1.7 * cm, 2.0 * cm, 1.8 * cm, 2.7 * cm, 4.3 * cm, 7.6 * cm],
        repeatRows=1,
    )
    detail_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#131C2E")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(detail_table)

    if len(alerts) > 150:
        elements.append(Spacer(1, 8))
        elements.append(Paragraph(
            f"Showing first 150 of {len(alerts)} matching alerts. Use CSV export for the complete dataset.",
            meta_style,
        ))

    doc.build(elements)
    return buf.getvalue()
