"""Correlate ATM audit events with NIDS intrusion logs.

This is a transparent, rule-based correlation layer. It does not claim that an
anomaly is a confirmed attack; it creates reviewable potential-threat incidents.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from utils.config import DB_PATH

DEFAULT_WINDOW_SECONDS = 10 * 60


def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_security_db(db_path: Path | str | None = None) -> None:
    """Create the incident table; safe to call repeatedly."""
    conn = _connect(db_path)
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS security_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                atm_id TEXT,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                source_event_ids TEXT NOT NULL,
                evidence TEXT NOT NULL
            )"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_security_incidents_created_at "
            "ON security_incidents(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_security_incidents_atm_id "
            "ON security_incidents(atm_id, created_at DESC)"
        )
        conn.commit()
    finally:
        conn.close()


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _atm_ip_map(conn: sqlite3.Connection) -> dict[str, str]:
    if _table_exists(conn, "atm_devices"):
        rows = conn.execute(
            "SELECT atm_id, ip_address FROM atm_devices ORDER BY atm_id COLLATE NOCASE"
        ).fetchall()
        return {str(row["atm_id"]): str(row["ip_address"]) for row in rows}
    return {}


def get_atm_ip_map(db_path: Path | str | None = None) -> dict[str, str]:
    conn = _connect(db_path)
    try:
        return _atm_ip_map(conn)
    finally:
        conn.close()


def _fetch_recent_events(conn: sqlite3.Connection, cutoff: float) -> tuple[list[dict], list[dict], list[dict]]:
    atm_events: list[dict] = []
    network_events: list[dict] = []
    behavior_alerts: list[dict] = []

    if _table_exists(conn, "atm_events"):
        rows = conn.execute(
            """SELECT id, timestamp, atm_id, event_type, status, severity,
                      card_last4, amount, message
               FROM atm_events WHERE timestamp >= ? ORDER BY timestamp ASC""",
            (cutoff,),
        ).fetchall()
        atm_events = [dict(row) for row in rows]

    if _table_exists(conn, "intrusion_logs"):
        network_columns = {row["name"] for row in conn.execute("PRAGMA table_info(intrusion_logs)").fetchall()}
        atm_id_select = ", atm_id" if "atm_id" in network_columns else ""
        rows = conn.execute(
            """SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port,
                      protocol, attack_type, raw_label, severity, confidence,
                      is_intrusion, flow_duration, total_packets, total_bytes
                      """ + atm_id_select + """
               FROM intrusion_logs WHERE timestamp >= ? ORDER BY timestamp ASC""",
            (cutoff,),
        ).fetchall()
        network_events = [dict(row) for row in rows]

    if _table_exists(conn, "atm_behavior_alerts"):
        rows = conn.execute(
            """SELECT id, created_at, event_id, atm_id, card_last4, severity,
                      risk_score, title, description, evidence
               FROM atm_behavior_alerts WHERE created_at >= ? ORDER BY created_at ASC""",
            (cutoff,),
        ).fetchall()
        behavior_alerts = [dict(row) for row in rows]

    return atm_events, network_events, behavior_alerts


def _network_events_for_atm(network_events: Iterable[dict], atm_ip: str) -> list[dict]:
    return [
        event for event in network_events
        if int(event.get("is_intrusion") or 0) == 1
        and atm_ip in {event.get("src_ip"), event.get("dst_ip")}
    ]


def _fingerprint(rule_id: str, atm_id: str, source_ids: list[str]) -> str:
    raw = "|".join([rule_id, atm_id, *sorted(source_ids)])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _insert_incident(conn: sqlite3.Connection, incident: dict) -> bool:
    now = incident["created_at"]
    cursor = conn.execute(
        """INSERT OR IGNORE INTO security_incidents
           (fingerprint, created_at, updated_at, atm_id, rule_id, title,
            description, severity, risk_score, status, source_event_ids, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)""",
        (
            incident["fingerprint"], now, now, incident.get("atm_id"),
            incident["rule_id"], incident["title"], incident["description"],
            incident["severity"], incident["risk_score"],
            json.dumps(incident["source_event_ids"]),
            json.dumps(incident["evidence"], ensure_ascii=False),
        ),
    )
    return cursor.rowcount > 0


def run_correlations(
    db_path: Path | str | None = None,
    *,
    now: Optional[float] = None,
    window_minutes: int = 10,
) -> dict:
    """Evaluate recent ATM and network events and persist new incidents.

    Rules:
      * 3+ failed ATM authentications in the time window -> HIGH.
      * A NIDS intrusion flow involving a known ATM IP -> MEDIUM/HIGH.
      * Failed authentication plus linked network intrusion -> CRITICAL.
      * High-risk ATM behavior alone -> HIGH/CRITICAL review incident.
      * High-risk ATM behavior plus linked network intrusion -> CRITICAL.
    """
    if window_minutes < 1 or window_minutes > 1440:
        raise ValueError("window_minutes must be between 1 and 1440")

    current_time = float(now if now is not None else time.time())
    cutoff = current_time - window_minutes * 60
    initialize_security_db(db_path)
    conn = _connect(db_path)
    new_count = 0
    evaluated = []
    try:
        atm_events, network_events, behavior_alerts = _fetch_recent_events(conn, cutoff)
        atm_ip_map = _atm_ip_map(conn)

        for atm_id, atm_ip in atm_ip_map.items():
            failed_auth = [
                event for event in atm_events
                if str(event.get("atm_id", "")).casefold() == atm_id.casefold()
                and str(event.get("event_type", "")).upper() == "AUTHENTICATION"
                and str(event.get("status", "")).upper() == "FAILED"
            ]
            linked_network = _network_events_for_atm(network_events, atm_ip)
            atm_behavior = [
                item for item in behavior_alerts
                if str(item.get("atm_id", "")).casefold() == atm_id.casefold()
            ]
            high_behavior = [item for item in atm_behavior if str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"}]
            evaluated.append(atm_id)

            # Join an ATM behavioral anomaly with a network intrusion for the same ATM.
            if high_behavior and linked_network:
                sources = (
                    [f"behavior:{item['id']}" for item in high_behavior]
                    + [f"network:{item['id']}" for item in linked_network]
                )
                evidence = {
                    "behavior_alert_count": len(high_behavior),
                    "max_behavior_risk_score": max(int(item.get("risk_score") or 0) for item in high_behavior),
                    "linked_network_intrusion_count": len(linked_network),
                    "atm_ip": atm_ip,
                    "window_minutes": window_minutes,
                    "network_attack_types": sorted({str(e.get("attack_type") or "Unknown") for e in linked_network}),
                }
                incident = {
                    "fingerprint": _fingerprint("CROSS_LAYER_ATM_BEHAVIOR_NETWORK", atm_id, sources),
                    "created_at": current_time,
                    "atm_id": atm_id,
                    "rule_id": "CROSS_LAYER_ATM_BEHAVIOR_NETWORK",
                    "title": "Correlated ATM behavior and network threat",
                    "description": (
                        f"{atm_id} has a high-risk behavioral alert and a NIDS intrusion record "
                        "involving its registered IP. Review both signals; this is a potential "
                        "threat, not a confirmed attack."
                    ),
                    "severity": "CRITICAL",
                    "risk_score": 98,
                    "source_event_ids": sources,
                    "evidence": evidence,
                }
                new_count += int(_insert_incident(conn, incident))
                # One combined incident is more useful than also emitting a
                # duplicate network-only incident for the same ATM evidence.
                continue
            elif high_behavior:
                sources = [f"behavior:{item['id']}" for item in high_behavior]
                max_score = max(int(item.get("risk_score") or 0) for item in high_behavior)
                severity = "CRITICAL" if max_score >= 80 else "HIGH"
                incident = {
                    "fingerprint": _fingerprint("ATM_BEHAVIOR_ANOMALY", atm_id, sources),
                    "created_at": current_time,
                    "atm_id": atm_id,
                    "rule_id": "ATM_BEHAVIOR_ANOMALY",
                    "title": "High-risk ATM transaction behavior",
                    "description": (
                        f"{atm_id} has one or more high-risk behavioral alerts. "
                        "Review the transaction pattern; this is not proof of fraud."
                    ),
                    "severity": severity,
                    "risk_score": max_score,
                    "source_event_ids": sources,
                    "evidence": {
                        "behavior_alert_count": len(high_behavior),
                        "max_behavior_risk_score": max_score,
                        "alert_titles": sorted({str(item.get("title") or "ATM behavior alert") for item in high_behavior}),
                    },
                }
                new_count += int(_insert_incident(conn, incident))

            # Highest-priority rule: cross-layer evidence on the same ATM.
            if len(failed_auth) >= 2 and linked_network:
                sources = (
                    [f"atm:{e['id']}" for e in failed_auth]
                    + [f"network:{e['id']}" for e in linked_network]
                )
                evidence = {
                    "failed_authentication_count": len(failed_auth),
                    "linked_network_intrusion_count": len(linked_network),
                    "atm_ip": atm_ip,
                    "window_minutes": window_minutes,
                    "network_attack_types": sorted({str(e.get("attack_type") or "Unknown") for e in linked_network}),
                }
                incident = {
                    "fingerprint": _fingerprint("CROSS_LAYER_ATM_NETWORK", atm_id, sources),
                    "created_at": current_time,
                    "atm_id": atm_id,
                    "rule_id": "CROSS_LAYER_ATM_NETWORK",
                    "title": "Correlated ATM and network security activity",
                    "description": (
                        f"{atm_id} has repeated failed authentication attempts and "
                        "a NIDS intrusion record involving its registered IP. "
                        "Review both signals; this is a potential threat, not a confirmed attack."
                    ),
                    "severity": "CRITICAL",
                    "risk_score": 95,
                    "source_event_ids": sources,
                    "evidence": evidence,
                }
                new_count += int(_insert_incident(conn, incident))
                continue

            if len(failed_auth) >= 3:
                sources = [f"atm:{e['id']}" for e in failed_auth]
                incident = {
                    "fingerprint": _fingerprint("ATM_AUTH_FAILURE_BURST", atm_id, sources),
                    "created_at": current_time,
                    "atm_id": atm_id,
                    "rule_id": "ATM_AUTH_FAILURE_BURST",
                    "title": "Repeated failed ATM authentication",
                    "description": (
                        f"{atm_id} recorded {len(failed_auth)} failed authentication attempts "
                        f"within {window_minutes} minutes. Review for possible credential guessing."
                    ),
                    "severity": "HIGH",
                    "risk_score": 75,
                    "source_event_ids": sources,
                    "evidence": {
                        "failed_authentication_count": len(failed_auth),
                        "atm_ip": atm_ip,
                        "window_minutes": window_minutes,
                    },
                }
                new_count += int(_insert_incident(conn, incident))

            if linked_network:
                sources = [f"network:{e['id']}" for e in linked_network]
                max_severity = "HIGH" if any(
                    str(e.get("severity", "")).upper() in {"HIGH", "CRITICAL"}
                    for e in linked_network
                ) else "MEDIUM"
                incident = {
                    "fingerprint": _fingerprint("NIDS_INTRUSION_ATM_IP", atm_id, sources),
                    "created_at": current_time,
                    "atm_id": atm_id,
                    "rule_id": "NIDS_INTRUSION_ATM_IP",
                    "title": "Network intrusion record linked to ATM",
                    "description": (
                        f"A NIDS intrusion record involves the registered IP of {atm_id}. "
                        "Validate the flow and device context."
                    ),
                    "severity": max_severity,
                    "risk_score": 80 if max_severity == "HIGH" else 60,
                    "source_event_ids": sources,
                    "evidence": {
                        "atm_ip": atm_ip,
                        "network_event_count": len(linked_network),
                        "attack_types": sorted({str(e.get("attack_type") or "Unknown") for e in linked_network}),
                        "source_ips": sorted({str(e.get("src_ip") or "") for e in linked_network}),
                    },
                }
                new_count += int(_insert_incident(conn, incident))

        conn.commit()
        total_recent = conn.execute(
            "SELECT COUNT(*) AS n FROM security_incidents WHERE created_at >= ?",
            (cutoff,),
        ).fetchone()["n"]
        return {
            "status": "completed",
            "window_minutes": window_minutes,
            "evaluated_at": current_time,
            "atm_devices_evaluated": evaluated,
            "atm_events_analyzed": len(atm_events),
            "network_events_analyzed": len(network_events),
            "behavior_alerts_analyzed": len(behavior_alerts),
            "new_incidents_created": new_count,
            "incidents_in_window": total_recent,
            "note": "Incidents indicate potential threats and require human review.",
        }
    finally:
        conn.close()


def _decode_incident(row: sqlite3.Row) -> dict:
    item = dict(row)
    for key in ("source_event_ids", "evidence"):
        try:
            item[key] = json.loads(item[key])
        except (TypeError, json.JSONDecodeError):
            item[key] = [] if key == "source_event_ids" else {}
    item["created_at_iso"] = datetime.fromtimestamp(
        float(item["created_at"]), tz=timezone.utc
    ).isoformat()
    return item


def list_incidents(
    db_path: Path | str | None = None,
    *,
    limit: int = 100,
    severity: Optional[str] = None,
    atm_id: Optional[str] = None,
    status: Optional[str] = None,
) -> list[dict]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    initialize_security_db(db_path)
    clauses, params = [], []
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if atm_id:
        clauses.append("atm_id = ?")
        params.append(atm_id)
    if status:
        clauses.append("status = ?")
        params.append(status.upper())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            f"SELECT * FROM security_incidents{where} ORDER BY created_at DESC, id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [_decode_incident(row) for row in rows]
    finally:
        conn.close()


def get_atm_risk(
    atm_id: str,
    db_path: Path | str | None = None,
    *,
    now: Optional[float] = None,
) -> dict:
    current_time = float(now if now is not None else time.time())
    initialize_security_db(db_path)
    conn = _connect(db_path)
    try:
        atm_ip_map = _atm_ip_map(conn)
        registered_id = next(
            (registered for registered in atm_ip_map if registered.casefold() == atm_id.casefold()),
            None,
        )
        if registered_id is None:
            raise KeyError(atm_id)
        atm_ip = atm_ip_map[registered_id]
        cutoff = current_time - 24 * 60 * 60
        incident_rows = conn.execute(
            """SELECT severity, risk_score, rule_id, title, created_at
               FROM security_incidents
               WHERE atm_id = ? AND created_at >= ? AND status != 'CLOSED'
               ORDER BY risk_score DESC, created_at DESC""",
            (registered_id, cutoff),
        ).fetchall()
        incidents = [dict(row) for row in incident_rows]
        incident_score = max((int(row["risk_score"]) for row in incidents), default=0)

        network_score = 0
        network_count = 0
        if _table_exists(conn, "intrusion_logs"):
            network_rows = conn.execute(
                """SELECT severity, is_intrusion FROM intrusion_logs
                   WHERE timestamp >= ? AND (src_ip = ? OR dst_ip = ?)""",
                (cutoff, atm_ip, atm_ip),
            ).fetchall()
            network_count = len(network_rows)
            network_score = max(
                (
                    {"CRITICAL": 95, "HIGH": 80, "MEDIUM": 60, "LOW": 35}.get(
                        str(row["severity"] or "").upper(), 0
                    )
                    for row in network_rows
                    if int(row["is_intrusion"] or 0) == 1
                ),
                default=0,
            )

        atm_event_score = 0
        atm_event_count = 0
        if _table_exists(conn, "atm_events"):
            event_rows = conn.execute(
                """SELECT severity, event_type, status FROM atm_events
                   WHERE timestamp >= ? AND atm_id = ? COLLATE NOCASE""",
                (cutoff, registered_id),
            ).fetchall()
            atm_event_count = len(event_rows)
            atm_event_score = max(
                (
                    {"CRITICAL": 95, "HIGH": 80, "MEDIUM": 60, "LOW": 35}.get(
                        str(row["severity"] or "").upper(), 0
                    )
                    for row in event_rows
                ),
                default=0,
            )
            failed_authentications = sum(
                str(row["event_type"] or "").upper() == "AUTHENTICATION"
                and str(row["status"] or "").upper() == "FAILED"
                for row in event_rows
            )
            if failed_authentications >= 3:
                atm_event_score = max(atm_event_score, 75)

        behavior_score = 0
        behavior_count = 0
        if _table_exists(conn, "atm_behavior_alerts"):
            behavior_rows = conn.execute(
                """SELECT risk_score FROM atm_behavior_alerts
                   WHERE created_at >= ? AND atm_id = ? COLLATE NOCASE AND status = 'OPEN'""",
                (cutoff, registered_id),
            ).fetchall()
            behavior_count = len(behavior_rows)
            behavior_score = max(
                (int(row["risk_score"] or 0) for row in behavior_rows),
                default=0,
            )

        assessed = bool(network_count or atm_event_count or behavior_count or incidents)
        score = max(network_score, atm_event_score, behavior_score, incident_score) if assessed else None
        if score is None:
            level = "Not Assessed"
        elif score >= 85:
            level = "CRITICAL"
        elif score >= 70:
            level = "HIGH"
        elif score >= 40:
            level = "MEDIUM"
        else:
            level = "LOW"
        return {
            "atm_id": registered_id,
            "ip_address": atm_ip,
            "risk_score": score,
            "risk_level": level,
            "assessed": assessed,
            "open_incidents_24h": len(incidents),
            "top_incidents": incidents[:5],
            "risk_sources": {
                "network_logs": {"events_24h": network_count, "risk_score": network_score},
                "atm_events": {"events_24h": atm_event_count, "risk_score": atm_event_score},
                "behavior_alerts": {"open_alerts_24h": behavior_count, "risk_score": behavior_score},
                "correlated_incidents": {
                    "open_incidents_24h": len(incidents),
                    "risk_score": incident_score,
                },
            },
            "calculation": (
                "Highest applicable network intrusion severity, ATM event severity, "
                "open behavior-alert score, or open correlated-incident score in the "
                "last 24 hours. This is a rule-based indicator, not an AI prediction."
            ),
        }
    finally:
        conn.close()


def get_security_overview(db_path: Path | str | None = None) -> dict:
    initialize_security_db(db_path)
    conn = _connect(db_path)
    try:
        atm_ip_map = _atm_ip_map(conn)
        rows = conn.execute(
            """SELECT severity, COUNT(*) AS n FROM security_incidents
               WHERE status != 'CLOSED' GROUP BY severity"""
        ).fetchall()
        distribution = {str(row["severity"]): int(row["n"]) for row in rows}
        total = sum(distribution.values())
        atm_risks = [get_atm_risk(atm_id, db_path) for atm_id in atm_ip_map]
        return {
            "system": "SmartBank Shield",
            "active_incidents": total,
            "severity_distribution": distribution,
            "atm_devices_monitored": len(atm_ip_map),
            "atms_with_open_incidents": sum(1 for item in atm_risks if item["open_incidents_24h"]),
            "highest_atm_risk": max(
                atm_risks,
                key=lambda item: item["risk_score"] if item["risk_score"] is not None else -1,
                default=None,
            ),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        conn.close()


def get_network_threats(
    db_path: Path | str | None = None,
    *,
    limit: int = 100,
    atm_only: bool = True,
    atm_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    attack_type: Optional[str] = None,
    severity: Optional[str] = None,
) -> list[dict]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    conn = _connect(db_path)
    try:
        if not _table_exists(conn, "intrusion_logs"):
            return []
        clauses = ["is_intrusion = 1"]
        params: list[Any] = []
        network_columns = {row["name"] for row in conn.execute("PRAGMA table_info(intrusion_logs)").fetchall()}
        if atm_id:
            if "atm_id" in network_columns:
                clauses.append("atm_id = ?")
                params.append(atm_id)
            else:
                atm = conn.execute(
                    "SELECT ip_address FROM atm_devices WHERE atm_id = ?",
                    (atm_id,),
                ).fetchone()
                if atm:
                    clauses.append("(src_ip = ? OR dst_ip = ?)")
                    params.extend([atm["ip_address"], atm["ip_address"]])
        if ip_address:
            clauses.append("(src_ip = ? OR dst_ip = ?)")
            params.extend([ip_address, ip_address])
        if attack_type:
            clauses.append("attack_type = ?")
            params.append(attack_type)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if atm_only:
            known_ips = set(_atm_ip_map(conn).values())
            clauses.append("(" + " OR ".join(["src_ip IN (" + ",".join(["?"] * len(known_ips)) + ")", "dst_ip IN (" + ",".join(["?"] * len(known_ips)) + ")"]) + ")")
            params.extend(list(known_ips))
            params.extend(list(known_ips))
        rows = conn.execute(
            "SELECT * FROM intrusion_logs WHERE " + " AND ".join(clauses)
            + " ORDER BY timestamp DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
