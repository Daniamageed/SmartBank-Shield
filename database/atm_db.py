"""SQLite audit store for ATM and behavioral security events.

Only masked card suffixes are stored; full card numbers and PINs are never
written to the audit database.
"""
from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any

from utils.config import DB_PATH, DB_DIR

def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_atm_db(db_path: Path | str | None = None) -> None:
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE TABLE IF NOT EXISTS atm_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            atm_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            card_last4 TEXT,
            amount REAL,
            message TEXT
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_atm_events_time ON atm_events(timestamp DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_atm_events_card_time ON atm_events(atm_id, card_last4, timestamp DESC)")
        conn.execute("""CREATE TABLE IF NOT EXISTS atm_behavior_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            created_at REAL NOT NULL,
            event_id INTEGER NOT NULL,
            atm_id TEXT NOT NULL,
            card_last4 TEXT,
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN'
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_atm_behavior_alerts_time ON atm_behavior_alerts(created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_atm_behavior_alerts_atm ON atm_behavior_alerts(atm_id, created_at DESC)")
        conn.execute("""CREATE TABLE IF NOT EXISTS atm_devices (
            atm_id TEXT PRIMARY KEY COLLATE NOCASE,
            atm_name TEXT NOT NULL,
            ip_address TEXT NOT NULL COLLATE NOCASE UNIQUE,
            location TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Not Checked',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        )""")
        conn.commit()
    finally:
        conn.close()


def list_atm_devices(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM atm_devices ORDER BY atm_id COLLATE NOCASE"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_atm_device(atm_id: str, db_path: Path | str | None = None) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM atm_devices WHERE atm_id=? COLLATE NOCASE",
            (atm_id.strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_atm_device(
    *,
    atm_id: str,
    atm_name: str,
    ip_address: str,
    location: str,
    description: str = "",
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        try:
            conn.execute(
                """INSERT INTO atm_devices (atm_id, atm_name, ip_address, location, description)
                   VALUES (?, ?, ?, ?, ?)""",
                (atm_id.strip(), atm_name.strip(), ip_address.strip(), location.strip(), description.strip()),
            )
        except sqlite3.IntegrityError as exc:
            message = str(exc).lower()
            if "atm_devices.atm_id" in message:
                raise ValueError("ATM ID already exists") from exc
            if "atm_devices.ip_address" in message:
                raise ValueError("IP address already registered") from exc
            raise
        conn.commit()
        return dict(conn.execute(
            "SELECT * FROM atm_devices WHERE atm_id=? COLLATE NOCASE",
            (atm_id.strip(),),
        ).fetchone())
    finally:
        conn.close()


def update_atm_device(
    atm_id: str,
    *,
    atm_name: str,
    ip_address: str,
    location: str,
    description: str = "",
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        try:
            cursor = conn.execute(
                """UPDATE atm_devices
                   SET atm_name=?, ip_address=?, location=?, description=?,
                       updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now')
                   WHERE atm_id=? COLLATE NOCASE""",
                (atm_name.strip(), ip_address.strip(), location.strip(), description.strip(), atm_id.strip()),
            )
        except sqlite3.IntegrityError as exc:
            message = str(exc).lower()
            if "atm_devices.ip_address" in message:
                raise ValueError("IP address already registered") from exc
            raise
        if cursor.rowcount == 0:
            return None
        conn.commit()
        row = conn.execute(
            "SELECT * FROM atm_devices WHERE atm_id=? COLLATE NOCASE",
            (atm_id.strip(),),
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def delete_atm_device(atm_id: str, db_path: Path | str | None = None) -> bool:
    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            "DELETE FROM atm_devices WHERE atm_id=? COLLATE NOCASE",
            (atm_id.strip(),),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def add_atm_event(
    atm_id: str,
    event_type: str,
    status: str,
    severity: str = "INFO",
    card_last4: str = "",
    amount: float | None = None,
    message: str = "",
    *,
    timestamp: float | None = None,
    db_path: Path | str | None = None,
) -> int:
    ts = float(timestamp if timestamp is not None else datetime.datetime.now().timestamp())
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            """INSERT INTO atm_events
            (timestamp, atm_id, event_type, status, severity, card_last4, amount, message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, atm_id, event_type.upper(), status.upper(), severity.upper(), card_last4[-4:], amount, message[:300]),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_atm_events(limit: int = 100, db_path: Path | str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        rows = conn.execute("SELECT * FROM atm_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_atm_summary(db_path: Path | str | None = None) -> dict[str, int]:
    conn = _connect(db_path)
    try:
        total = conn.execute("SELECT COUNT(*) AS n FROM atm_events").fetchone()["n"]
        failed = conn.execute("SELECT COUNT(*) AS n FROM atm_events WHERE status='FAILED'").fetchone()["n"]
        high = conn.execute("SELECT COUNT(*) AS n FROM atm_events WHERE severity IN ('HIGH','CRITICAL')").fetchone()["n"]
        return {"total_events": int(total), "failed_events": int(failed), "high_severity_events": int(high)}
    finally:
        conn.close()


def get_transaction_events_for_analysis(
    *,
    since_timestamp: float,
    atm_id: str | None = None,
    db_path: Path | str | None = None,
    limit: int = 2000,
) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        query = """SELECT id, timestamp, atm_id, event_type, status, severity,
                          card_last4, amount, message
                   FROM atm_events
                   WHERE timestamp >= ? AND event_type IN ('WITHDRAW','DEPOSIT')
                     AND amount IS NOT NULL"""
        params: list[Any] = [float(since_timestamp)]
        if atm_id:
            query += " AND atm_id = ?"
            params.append(atm_id)
        query += " ORDER BY timestamp ASC, id ASC LIMIT ?"
        params.append(int(limit))
        return [dict(row) for row in conn.execute(query, params).fetchall()]
    finally:
        conn.close()


def insert_atm_behavior_alert(alert: dict[str, Any], db_path: Path | str | None = None) -> bool:
    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            """INSERT OR IGNORE INTO atm_behavior_alerts
               (fingerprint, created_at, event_id, atm_id, card_last4, severity,
                risk_score, title, description, evidence)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                alert["fingerprint"], float(alert["created_at"]), int(alert["event_id"]),
                alert["atm_id"], alert.get("card_last4"), alert["severity"],
                int(alert["risk_score"]), alert["title"], alert["description"],
                json.dumps(alert.get("evidence", {}), ensure_ascii=False),
            ),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def list_atm_behavior_alerts(
    *, limit: int = 100, severity: str | None = None,
    atm_id: str | None = None, db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        query = "SELECT * FROM atm_behavior_alerts WHERE 1=1"
        params: list[Any] = []
        if severity:
            query += " AND severity = ?"
            params.append(severity.upper())
        if atm_id:
            query += " AND atm_id = ?"
            params.append(atm_id)
        query += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(query, params).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["evidence"] = json.loads(item["evidence"] or "{}")
            items.append(item)
        return items
    finally:
        conn.close()


def get_atm_behavior_summary(db_path: Path | str | None = None) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        total = conn.execute("SELECT COUNT(*) AS n FROM atm_behavior_alerts").fetchone()["n"]
        open_count = conn.execute("SELECT COUNT(*) AS n FROM atm_behavior_alerts WHERE status='OPEN'").fetchone()["n"]
        critical = conn.execute("SELECT COUNT(*) AS n FROM atm_behavior_alerts WHERE severity='CRITICAL'").fetchone()["n"]
        high = conn.execute("SELECT COUNT(*) AS n FROM atm_behavior_alerts WHERE severity='HIGH'").fetchone()["n"]
        return {
            "total_alerts": int(total),
            "open_alerts": int(open_count),
            "critical_alerts": int(critical),
            "high_alerts": int(high),
        }
    finally:
        conn.close()
