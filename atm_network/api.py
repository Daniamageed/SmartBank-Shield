"""API routes for ATM-aware synthetic network monitoring."""
import time

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from database.atm_db import get_atm_device, list_atm_devices
from atm_network.service import simulate_atm_network
from database.db import get_connection
from predictor.unsw_predict import get_unsw_predictor

router = APIRouter(prefix="/atm-network", tags=["ATM Network Monitoring"])

_SEVERITY_SCORES = {"CRITICAL": 95, "HIGH": 80, "MEDIUM": 60, "LOW": 35}


def _risk_level(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


class SimulationRequest(BaseModel):
    atm_id: str = Field(min_length=1)
    scenario: str = Field(
        default="BENIGN",
        pattern="^(BENIGN|PORTSCAN|DOS|DDOS|RECON|EXPLOITS|FUZZERS|GENERIC|ANALYSIS|BACKDOOR|SHELLCODE|BRUTEFORCE)$",
    )
    count: int = Field(default=5, ge=1, le=50)


@router.post("/simulate")
def simulate_network(request: SimulationRequest):
    if get_atm_device(request.atm_id) is None:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device")
    try:
        return simulate_atm_network(
            request.atm_id,
            request.scenario,
            request.count,
            get_unsw_predictor(),
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ATM network simulation failed: {exc}") from exc


@router.get("/summary")
def atm_network_summary():
    conn = get_connection()
    try:
        result = []
        cutoff = time.time() - 24 * 60 * 60
        has_incidents = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_incidents'"
        ).fetchone() is not None
        for device in list_atm_devices():
            atm_id = device["atm_id"]
            ip = device["ip_address"]
            row = conn.execute(
                """SELECT COUNT(*) AS total_flows,
                          SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) AS recent_flows,
                          SUM(CASE WHEN is_intrusion = 1 THEN 1 ELSE 0 END) AS intrusions,
                          MAX(timestamp) AS last_seen
                   FROM intrusion_logs WHERE src_ip = ? OR dst_ip = ?""",
                (cutoff, ip, ip),
            ).fetchone()
            last_seen = row["last_seen"]
            network_risk = conn.execute(
                """SELECT COUNT(*) AS intrusions,
                          MAX(CASE UPPER(severity)
                              WHEN 'CRITICAL' THEN 95 WHEN 'HIGH' THEN 80
                              WHEN 'MEDIUM' THEN 60 WHEN 'LOW' THEN 35 ELSE 0 END) AS risk_score
                   FROM intrusion_logs
                   WHERE is_intrusion=1 AND timestamp >= ? AND (src_ip=? OR dst_ip=?)""",
                (cutoff, ip, ip),
            ).fetchone()
            atm_event_risk = conn.execute(
                """SELECT COUNT(*) AS total_events,
                          SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) AS failed_events,
                          SUM(CASE WHEN event_type='AUTHENTICATION' AND status='FAILED' THEN 1 ELSE 0 END) AS failed_auth,
                          MAX(CASE UPPER(severity)
                              WHEN 'CRITICAL' THEN 95 WHEN 'HIGH' THEN 80
                              WHEN 'MEDIUM' THEN 60 WHEN 'LOW' THEN 35 ELSE 0 END) AS risk_score,
                          MAX(timestamp) AS last_activity
                   FROM atm_events WHERE atm_id=? AND timestamp >= ?""",
                (atm_id, cutoff),
            ).fetchone()
            behavior_risk = conn.execute(
                """SELECT COUNT(*) AS alert_count, MAX(risk_score) AS risk_score,
                          MAX(created_at) AS last_activity
                   FROM atm_behavior_alerts
                   WHERE atm_id=? AND status='OPEN' AND created_at >= ?""",
                (atm_id, cutoff),
            ).fetchone()
            if has_incidents:
                incident_risk = conn.execute(
                    """SELECT COUNT(*) AS incident_count, MAX(risk_score) AS risk_score,
                              MAX(created_at) AS last_activity
                       FROM security_incidents
                       WHERE atm_id=? AND status!='CLOSED' AND created_at >= ?""",
                    (atm_id, cutoff),
                ).fetchone()
            else:
                incident_risk = {"incident_count": 0, "risk_score": 0, "last_activity": None}
            atm_event_activity = conn.execute(
                "SELECT MAX(timestamp) FROM atm_events WHERE atm_id=?",
                (atm_id,),
            ).fetchone()[0]
            behavior_activity = conn.execute(
                "SELECT MAX(created_at) FROM atm_behavior_alerts WHERE atm_id=?",
                (atm_id,),
            ).fetchone()[0]
            if has_incidents:
                incident_activity = conn.execute(
                    "SELECT MAX(created_at) FROM security_incidents WHERE atm_id=?",
                    (atm_id,),
                ).fetchone()[0]
            else:
                incident_activity = None

            failed_auth = int(atm_event_risk["failed_auth"] or 0)
            event_score = max(
                int(atm_event_risk["risk_score"] or 0),
                75 if failed_auth >= 3 else 0,
            )
            network_score = int(network_risk["risk_score"] or 0)
            behavior_score = int(behavior_risk["risk_score"] or 0)
            incident_score = int(incident_risk["risk_score"] or 0)
            assessed = bool(
                row["recent_flows"]
                or atm_event_risk["total_events"]
                or behavior_risk["alert_count"]
                or incident_risk["incident_count"]
            )
            risk_score = max(network_score, event_score, behavior_score, incident_score) if assessed else None
            risk_level = _risk_level(risk_score) if risk_score is not None else "Not Assessed"
            activity_times = [
                last_seen,
                atm_event_activity,
                behavior_activity,
                incident_activity,
            ]
            last_activity = max((float(value) for value in activity_times if value is not None), default=None)
            event_count = int(atm_event_risk["total_events"] or 0)
            failed_event_count = int(atm_event_risk["failed_events"] or 0)
            behavior_count = int(behavior_risk["alert_count"] or 0)
            incident_count = int(incident_risk["incident_count"] or 0)
            result.append({
                "atm_id": atm_id,
                "atm_name": device["atm_name"],
                "ip_address": ip,
                "location": device.get("location"),
                "status": device["status"],
                "risk_level": risk_level,
                "risk_score": risk_score,
                "risk_assessed": assessed,
                "open_incidents_24h": incident_count,
                "total_atm_events_24h": event_count,
                "failed_atm_events_24h": failed_event_count,
                "behavior_alerts_24h": behavior_count,
                "correlated_incidents_24h": incident_count,
                "risk_sources": {
                    "network_logs": {
                        "events_24h": int(row["recent_flows"] or 0),
                        "intrusions_24h": int(network_risk["intrusions"] or 0),
                        "risk_score": network_score,
                    },
                    "atm_events": {
                        "events_24h": event_count,
                        "failed_events_24h": failed_event_count,
                        "risk_score": event_score,
                    },
                    "behavior_alerts": {
                        "open_alerts_24h": behavior_count,
                        "risk_score": behavior_score,
                    },
                    "correlated_incidents": {
                        "open_incidents_24h": incident_count,
                        "risk_score": incident_score,
                    },
                },
                "last_activity": last_activity,
                "total_flows": int(row["total_flows"] or 0),
                "intrusions": int(row["intrusions"] or 0),
                "last_seen": last_activity,
            })
        return {"count": len(result), "devices": result, "mode": "SYNTHETIC_DEMO_AND_LOGGED_FLOWS"}
    finally:
        conn.close()
