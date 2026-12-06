import os
import sqlite3
import datetime
from typing import Dict, List, Any, Optional
import logging

from utils.config import DB_PATH, DB_DIR

logger = logging.getLogger("NIDS_DB")
logger.setLevel(logging.INFO)

def get_connection():
    if not os.path.exists(DB_DIR):
        os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the SQLite database table structure if it doesn't exist."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS intrusion_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            formatted_time TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT,
            attack_type TEXT,
            raw_label TEXT,
            severity TEXT,
            confidence REAL,
            is_intrusion INTEGER,
            flow_duration REAL,
            total_packets REAL,
            total_bytes REAL
        );
    """)
    # Safe additive migrations: preserve all existing rows and columns.
    cursor.execute("PRAGMA table_info(intrusion_logs)")
    existing_columns = {row["name"] for row in cursor.fetchall()}
    if "status" not in existing_columns:
        cursor.execute("ALTER TABLE intrusion_logs ADD COLUMN status TEXT NOT NULL DEFAULT 'Passed'")
    if "model_source" not in existing_columns:
        cursor.execute("ALTER TABLE intrusion_logs ADD COLUMN model_source TEXT NOT NULL DEFAULT 'CICIDS2017'")
    cursor.execute("PRAGMA table_info(intrusion_logs)")
    existing_columns = {row["name"] for row in cursor.fetchall()}
    if "atm_id" not in existing_columns:
        cursor.execute("ALTER TABLE intrusion_logs ADD COLUMN atm_id TEXT")
    if "scenario" not in existing_columns:
        cursor.execute("ALTER TABLE intrusion_logs ADD COLUMN scenario TEXT")
    if "simulation_marker" not in existing_columns:
        cursor.execute("ALTER TABLE intrusion_logs ADD COLUMN simulation_marker TEXT")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_intrusion_logs_atm ON intrusion_logs(atm_id, timestamp DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_intrusion_logs_marker ON intrusion_logs(simulation_marker)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_intrusion_logs_attack ON intrusion_logs(attack_type, timestamp DESC)")
    # Backfill status for historical records without deleting or rewriting their other data.
    cursor.execute("UPDATE intrusion_logs SET status = CASE WHEN is_intrusion = 1 THEN 'Unpassed' ELSE 'Passed' END")
    conn.commit()
    conn.close()
    logger.info(f"Database initialized at {DB_PATH}")

def insert_log(alert_data: Dict[str, Any]) -> int:
    """Inserts a new network traffic alert record into the database."""
    conn = get_connection()
    cursor = conn.cursor()
    
    ts = alert_data.get("timestamp", datetime.datetime.now().timestamp())
    formatted_time = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    
    cursor.execute("""
        INSERT INTO intrusion_logs (
            timestamp, formatted_time, src_ip, dst_ip, src_port, dst_port,
            protocol, attack_type, raw_label, severity, confidence, is_intrusion,
        flow_duration, total_packets, total_bytes, status, model_source,
        atm_id, scenario, simulation_marker
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        ts,
        formatted_time,
        alert_data.get("src_ip", "0.0.0.0"),
        alert_data.get("dst_ip", "0.0.0.0"),
        int(alert_data.get("src_port", 0)),
        int(alert_data.get("dst_port", 0)),
        alert_data.get("protocol", "TCP"),
        alert_data.get("attack_type", "Benign"),
        alert_data.get("raw_label", "BENIGN"),
        alert_data.get("severity", "INFO"),
        float(alert_data.get("confidence", 0.0)),
        1 if alert_data.get("is_intrusion") else 0,
        float(alert_data.get("flow_duration", 0.0)),
        float(alert_data.get("total_packets", 0.0)),
        float(alert_data.get("total_bytes", 0.0)),
        alert_data.get("status", "Unpassed" if alert_data.get("is_intrusion") else "Passed"),
        alert_data.get("model_source", "CICIDS2017"),
        alert_data.get("atm_id"),
        alert_data.get("scenario"),
        alert_data.get("simulation_marker"),
    ))
    
    log_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return log_id

def get_logs(
    limit: int = 100,
    offset: int = 0,
    attack_type: Optional[str] = None,
    severity: Optional[str] = None,
    only_intrusions: bool = False,
    atm_id: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieves paginated intrusion logs with optional filters."""
    conn = get_connection()
    cursor = conn.cursor()
    
    query = "SELECT * FROM intrusion_logs WHERE 1=1"
    params = []
    
    if attack_type and attack_type != "All":
        query += " AND attack_type = ?"
        params.append(attack_type)
        
    if severity and severity != "All":
        query += " AND severity = ?"
        params.append(severity)
        
    if only_intrusions:
        query += " AND is_intrusion = 1"
    if atm_id:
        query += " AND (atm_id = ? OR dst_ip IN (SELECT ip_address FROM atm_devices WHERE atm_id = ?) OR src_ip IN (SELECT ip_address FROM atm_devices WHERE atm_id = ?))"
        params.extend([atm_id, atm_id, atm_id])
    if ip_address:
        query += " AND (src_ip = ? OR dst_ip = ?)"
        params.extend([ip_address, ip_address])
        
    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    
    result = [dict(row) for row in rows]
    conn.close()
    return result

def get_statistics() -> Dict[str, Any]:
    """Calculates overall summary metrics and distribution for dashboard and APIs."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) as total FROM intrusion_logs;")
    total_flows = cursor.fetchone()["total"]
    
    cursor.execute("SELECT COUNT(*) as attacks FROM intrusion_logs WHERE is_intrusion = 1;")
    total_attacks = cursor.fetchone()["attacks"]
    
    cursor.execute("SELECT COUNT(*) as high FROM intrusion_logs WHERE severity = 'HIGH';")
    high_threats = cursor.fetchone()["high"]
    
    cursor.execute("""
        SELECT attack_type, COUNT(*) as count 
        FROM intrusion_logs 
        GROUP BY attack_type 
        ORDER BY count DESC;
    """)
    attack_counts = {row["attack_type"]: row["count"] for row in cursor.fetchall()}
    
    cursor.execute("""
        SELECT severity, COUNT(*) as count 
        FROM intrusion_logs 
        GROUP BY severity;
    """)
    severity_counts = {row["severity"]: row["count"] for row in cursor.fetchall()}
    
    conn.close()
    
    malicious_ratio = (total_attacks / total_flows * 100) if total_flows > 0 else 0.0
    
    return {
        "total_flows": total_flows,
        "total_attacks": total_attacks,
        "high_threats": high_threats,
        "malicious_ratio": round(malicious_ratio, 2),
        "attack_distribution": attack_counts,
        "severity_distribution": severity_counts
    }

def clear_logs():
    """Clears all historical intrusion logs."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM intrusion_logs;")
    conn.commit()
    conn.close()
