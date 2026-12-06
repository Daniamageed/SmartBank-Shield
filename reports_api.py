"""PDF security reporting endpoints for SmartBank Shield."""
from __future__ import annotations

import io
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    KeepTogether, PageBreak,
)

from utils.config import DB_PATH
from database.atm_db import get_atm_device

router = APIRouter(prefix="/reports", tags=["Security Reports"])


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _fetch_report_data(days: int, atm_id: str | None) -> dict[str, Any]:
    cutoff = time.time() - days * 86400
    conn = _connect()
    try:
        data: dict[str, Any] = {}
        atm_device = get_atm_device(atm_id) if atm_id else None
        atm_ip = atm_device["ip_address"] if atm_device else None

        if atm_ip:
            network_where = "timestamp >= ? AND (src_ip = ? OR dst_ip = ?)"
            network_params: tuple[Any, ...] = (cutoff, atm_ip, atm_ip)
            atm_where = "timestamp >= ? AND atm_id = ?"
            atm_params: tuple[Any, ...] = (cutoff, atm_id)
            behavior_where = "created_at >= ? AND atm_id = ?"
            behavior_params: tuple[Any, ...] = (cutoff, atm_id)
            incident_where = "created_at >= ? AND atm_id = ?"
            incident_params: tuple[Any, ...] = (cutoff, atm_id)
        else:
            network_where, network_params = "timestamp >= ?", (cutoff,)
            atm_where, atm_params = "timestamp >= ?", (cutoff,)
            behavior_where, behavior_params = "created_at >= ?", (cutoff,)
            incident_where, incident_params = "created_at >= ?", (cutoff,)

        data["network_summary"] = dict(conn.execute(
            f"""SELECT COUNT(*) AS total_flows,
                SUM(CASE WHEN is_intrusion=1 THEN 1 ELSE 0 END) AS intrusions,
                SUM(CASE WHEN severity IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) AS high_threats
                FROM intrusion_logs WHERE {network_where}""", network_params
        ).fetchone()) if _table_exists(conn, "intrusion_logs") else {"total_flows": 0, "intrusions": 0, "high_threats": 0}

        data["atm_summary"] = dict(conn.execute(
            f"""SELECT COUNT(*) AS total_events,
                SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) AS failed_events
                FROM atm_events WHERE {atm_where}""", atm_params
        ).fetchone()) if _table_exists(conn, "atm_events") else {"total_events": 0, "failed_events": 0}

        data["behavior_summary"] = dict(conn.execute(
            f"""SELECT COUNT(*) AS total_alerts,
                SUM(CASE WHEN severity IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) AS high_alerts
                FROM atm_behavior_alerts WHERE {behavior_where}""", behavior_params
        ).fetchone()) if _table_exists(conn, "atm_behavior_alerts") else {"total_alerts": 0, "high_alerts": 0}

        data["incidents"] = [dict(row) for row in conn.execute(
            f"""SELECT id, created_at, atm_id, title, severity, risk_score, status
                FROM security_incidents WHERE {incident_where}
                ORDER BY risk_score DESC, created_at DESC LIMIT 15""", incident_params
        ).fetchall()] if _table_exists(conn, "security_incidents") else []

        data["network_threats"] = [dict(row) for row in conn.execute(
            f"""SELECT formatted_time, src_ip, dst_ip, attack_type, severity, confidence
                FROM intrusion_logs WHERE {network_where} AND is_intrusion=1
                ORDER BY timestamp DESC LIMIT 15""", network_params
        ).fetchall()] if _table_exists(conn, "intrusion_logs") else []

        data["behavior_alerts"] = [dict(row) for row in conn.execute(
            f"""SELECT created_at, atm_id, title, severity, risk_score, status
                FROM atm_behavior_alerts WHERE {behavior_where}
                ORDER BY risk_score DESC, created_at DESC LIMIT 15""", behavior_params
        ).fetchall()] if _table_exists(conn, "atm_behavior_alerts") else []
        return data
    finally:
        conn.close()


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _safe(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return str(value)


def _build_pdf(data: dict[str, Any], days: int, atm_id: str | None) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm,
        topMargin=16*mm, bottomMargin=16*mm,
        title="SmartBank Shield Security Report",
        author="SmartBank Shield",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, textColor=colors.HexColor("#12345A"), spaceAfter=5))
    styles.add(ParagraphStyle(name="Subtle", parent=styles["Normal"], textColor=colors.HexColor("#586579"), alignment=TA_CENTER, fontSize=8, spaceAfter=10))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#12345A"), spaceBefore=10, spaceAfter=6))
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=7.5, leading=9))

    story = [
        Paragraph("SMARTBANK SHIELD", styles["ReportTitle"]),
        Paragraph("Security Monitoring & Risk Assessment Report", styles["Heading2"]),
        Paragraph(
            f"Generated: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}  |  "
            f"Period: Last {days} day(s)  |  Scope: {_safe(atm_id, 'All demo ATMs')}",
            styles["Subtle"],
        ),
    ]

    ns, ats, bs = data["network_summary"], data["atm_summary"], data["behavior_summary"]
    metrics = [
        ["Network Flows", "Detected Intrusions", "High/Critical Flows", "ATM Events", "Behavior Alerts"],
        [str(ns.get("total_flows") or 0), str(ns.get("intrusions") or 0), str(ns.get("high_threats") or 0),
         str(ats.get("total_events") or 0), str(bs.get("total_alerts") or 0)],
    ]
    metric_table = Table(metrics, colWidths=[34*mm, 34*mm, 34*mm, 30*mm, 30*mm])
    metric_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#12345A")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("BACKGROUND", (0,1), (-1,1), colors.HexColor("#EAF0F7")),
        ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0,0), (-1,-1), 0.35, colors.HexColor("#CBD5E1")),
        ("TOPPADDING", (0,0), (-1,-1), 8), ("BOTTOMPADDING", (0,0), (-1,-1), 8),
    ]))
    story += [metric_table, Spacer(1, 5*mm)]

    story.append(Paragraph("Executive Summary", styles["Section"]))
    high_incidents = sum(1 for x in data["incidents"] if x.get("severity") in {"HIGH", "CRITICAL"})
    summary = (
        f"During the selected period, the system recorded {ns.get('total_flows') or 0} network flows, "
        f"including {ns.get('intrusions') or 0} intrusion classifications. It also recorded "
        f"{ats.get('total_events') or 0} ATM audit events, {bs.get('total_alerts') or 0} behavioral alerts, "
        f"and {len(data['incidents'])} listed security incidents ({high_incidents} high/critical among those listed)."
    )
    story.append(Paragraph(summary, styles["BodyText"]))

    def add_table_section(title: str, rows: list[dict], headers: list[str], keys: list[str], widths: list[float], time_key: str | None = None):
        story.append(Paragraph(title, styles["Section"]))
        table_data = [headers]
        for row in rows:
            values = []
            for key in keys:
                value = row.get(key)
                if key == time_key and value is not None:
                    try:
                        value = datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M")
                    except (TypeError, ValueError, OSError):
                        pass
                values.append(Paragraph(_safe(value).replace("&", "&amp;"), styles["Small"]))
            table_data.append(values)
        if len(table_data) == 1:
            table_data.append([Paragraph("No records found for this period.", styles["Small"])] + [""] * (len(headers)-1))
        table = Table(table_data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#DCE6F1")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#12345A")),
            ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE", (0,0), (-1,0), 7),
            ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#F7F9FC")]),
            ("TOPPADDING", (0,0), (-1,-1), 5), ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(table)

    add_table_section("Security Incidents", data["incidents"],
        ["ID", "Time", "ATM", "Incident", "Severity", "Risk", "Status"],
        ["id", "created_at", "atm_id", "title", "severity", "risk_score", "status"],
        [10*mm, 25*mm, 17*mm, 59*mm, 19*mm, 13*mm, 20*mm], "created_at")
    add_table_section("Network Intrusions", data["network_threats"],
        ["Time", "Source IP", "Destination IP", "Classification", "Severity", "Confidence"],
        ["formatted_time", "src_ip", "dst_ip", "attack_type", "severity", "confidence"],
        [27*mm, 29*mm, 29*mm, 45*mm, 20*mm, 20*mm])
    add_table_section("ATM Behavioral Alerts", data["behavior_alerts"],
        ["Time", "ATM", "Alert", "Severity", "Risk", "Status"],
        ["created_at", "atm_id", "title", "severity", "risk_score", "status"],
        [27*mm, 20*mm, 65*mm, 22*mm, 15*mm, 20*mm], "created_at")

    story += [Spacer(1, 5*mm), Paragraph("Scope & Limitations", styles["Section"]),
        Paragraph(
            "This report summarizes records currently stored by the SmartBank Shield demo backend. "
            "ATM and ATM-aware network scenarios may include synthetic/simulated data. An anomaly or NIDS "
            "classification is an alert for investigation, not proof of fraud or a confirmed cyberattack. "
            "This prototype is intended for academic demonstration and is not a production banking security assessment.",
            styles["Small"],
        )]

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(16*mm, 9*mm, "SmartBank Shield | Academic Demo Report")
        canvas.drawRightString(A4[0]-16*mm, 9*mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


@router.get("/security.pdf", summary="Download a PDF security report")
def download_security_report(
    days: int = Query(7, ge=1, le=90, description="Report period in days"),
    atm_id: str | None = Query(None, description="Optional ATM filter"),
):
    if atm_id and get_atm_device(atm_id) is None:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device")
    try:
        data = _fetch_report_data(days, atm_id)
        pdf_bytes = _build_pdf(data, days, atm_id)
        suffix = atm_id.lower() if atm_id else "all-atms"
        filename = f"smartbank-shield-report-{suffix}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pdf"
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not generate security report: {exc}") from exc
