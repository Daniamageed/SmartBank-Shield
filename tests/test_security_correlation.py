import sqlite3

from security_engine.correlation import (
    get_atm_ip_map,
    get_atm_risk,
    get_security_overview,
    get_network_threats,
    initialize_security_db,
    list_incidents,
    run_correlations,
)


def _make_db(path, atm_devices=None):
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE atm_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL NOT NULL,
        atm_id TEXT NOT NULL, event_type TEXT NOT NULL, status TEXT NOT NULL,
        severity TEXT NOT NULL, card_last4 TEXT, amount REAL, message TEXT
    )""")
    conn.execute("""CREATE TABLE intrusion_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL,
        formatted_time TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER,
        dst_port INTEGER, protocol TEXT, attack_type TEXT, raw_label TEXT,
        severity TEXT, confidence REAL, is_intrusion INTEGER,
        flow_duration REAL, total_packets REAL, total_bytes REAL
    )""")
    conn.execute("""CREATE TABLE atm_behavior_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE,
        created_at REAL NOT NULL, event_id INTEGER NOT NULL, atm_id TEXT NOT NULL,
        card_last4 TEXT, severity TEXT NOT NULL, risk_score INTEGER NOT NULL,
        title TEXT NOT NULL, description TEXT NOT NULL, evidence TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN'
    )""")
    if atm_devices is not None:
        conn.execute(
            "CREATE TABLE atm_devices (atm_id TEXT PRIMARY KEY, ip_address TEXT NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO atm_devices (atm_id, ip_address) VALUES (?, ?)",
            atm_devices.items(),
        )
    conn.commit()
    conn.close()
    initialize_security_db(path)


def test_three_failed_authentications_create_high_incident(tmp_path):
    db = tmp_path / "test.db"
    _make_db(db, {"ATM-001": "192.168.10.11"})
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    for offset in (30, 20, 10):
        conn.execute(
            "INSERT INTO atm_events (timestamp, atm_id, event_type, status, severity, message) VALUES (?, ?, ?, ?, ?, ?)",
            (now - offset, "ATM-001", "AUTHENTICATION", "FAILED", "MEDIUM", "Invalid demo PIN"),
        )
    conn.commit()
    conn.close()

    result = run_correlations(db, now=now, window_minutes=10)
    incidents = list_incidents(db)

    assert result["new_incidents_created"] == 1
    assert incidents[0]["rule_id"] == "ATM_AUTH_FAILURE_BURST"
    assert incidents[0]["severity"] == "HIGH"
    assert get_atm_risk("ATM-001", db, now=now)["risk_level"] == "HIGH"


def test_cross_layer_correlation_is_critical_and_idempotent(tmp_path):
    db = tmp_path / "test.db"
    _make_db(db, {"ATM-002": "192.168.10.12"})
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    for offset in (30, 20):
        conn.execute(
            "INSERT INTO atm_events (timestamp, atm_id, event_type, status, severity, message) VALUES (?, ?, ?, ?, ?, ?)",
            (now - offset, "ATM-002", "AUTHENTICATION", "FAILED", "MEDIUM", "Invalid demo PIN"),
        )
    conn.execute(
        """INSERT INTO intrusion_logs
           (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, attack_type,
            raw_label, severity, confidence, is_intrusion)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now - 15, "192.168.10.12", "192.168.10.1", 45000, 443, "TCP", "PortScan", "PortScan", "HIGH", 0.98, 1),
    )
    conn.commit()
    conn.close()

    first = run_correlations(db, now=now, window_minutes=10)
    second = run_correlations(db, now=now, window_minutes=10)
    incidents = list_incidents(db)

    assert first["new_incidents_created"] == 1
    assert second["new_incidents_created"] == 0
    assert len(incidents) == 1
    assert incidents[0]["rule_id"] == "CROSS_LAYER_ATM_NETWORK"
    assert incidents[0]["severity"] == "CRITICAL"
    assert get_atm_risk("ATM-002", db, now=now)["risk_score"] == 95


def test_unrelated_network_intrusion_does_not_link_to_atm(tmp_path):
    db = tmp_path / "test.db"
    _make_db(db)
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    conn.execute(
        """INSERT INTO intrusion_logs
           (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, attack_type,
            raw_label, severity, confidence, is_intrusion)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now - 15, "10.0.0.50", "10.0.0.1", 45000, 443, "TCP", "PortScan", "PortScan", "HIGH", 0.98, 1),
    )
    conn.commit()
    conn.close()

    result = run_correlations(db, now=now)
    assert result["new_incidents_created"] == 0
    assert list_incidents(db) == []
    assert get_security_overview(db)["active_incidents"] == 0


def test_high_atm_behavior_and_network_intrusion_create_cross_layer_incident(tmp_path):
    db = tmp_path / "behavior_network.db"
    _make_db(db, {"ATM-003": "192.168.10.13"})
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    conn.execute(
        """INSERT INTO atm_behavior_alerts
           (fingerprint, created_at, event_id, atm_id, card_last4, severity,
            risk_score, title, description, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("behavior-fp", now - 20, 44, "ATM-003", "4242", "HIGH", 85,
         "Unusual ATM transaction behavior", "Rapid unusual transactions", "{}"),
    )
    conn.execute(
        """INSERT INTO intrusion_logs
           (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, attack_type,
            raw_label, severity, confidence, is_intrusion)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now - 10, "192.168.10.13", "192.168.10.1", 45000, 443, "TCP", "DDoS", "DDoS", "HIGH", 0.99, 1),
    )
    conn.commit()
    conn.close()

    result = run_correlations(db, now=now, window_minutes=10)
    incidents = list_incidents(db)
    assert result["behavior_alerts_analyzed"] == 1
    assert result["new_incidents_created"] == 1
    assert incidents[0]["rule_id"] == "CROSS_LAYER_ATM_BEHAVIOR_NETWORK"
    assert incidents[0]["severity"] == "CRITICAL"
    assert incidents[0]["risk_score"] == 98


def test_high_atm_behavior_alone_creates_review_incident(tmp_path):
    db = tmp_path / "behavior_only.db"
    _make_db(db, {"ATM-001": "192.168.10.11"})
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    conn.execute(
        """INSERT INTO atm_behavior_alerts
           (fingerprint, created_at, event_id, atm_id, card_last4, severity,
            risk_score, title, description, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("behavior-fp", now - 20, 45, "ATM-001", "1234", "CRITICAL", 90,
         "Unusual ATM transaction behavior", "Large anomalous amount", "{}"),
    )
    conn.commit()
    conn.close()

    result = run_correlations(db, now=now, window_minutes=10)
    incidents = list_incidents(db)
    assert result["new_incidents_created"] == 1
    assert incidents[0]["rule_id"] == "ATM_BEHAVIOR_ANOMALY"
    assert incidents[0]["risk_score"] == 90


def test_registered_atm_uses_existing_correlation_rules_without_touching_history(tmp_path):
    db = tmp_path / "registered_atm.db"
    _make_db(db)
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE atm_devices (atm_id TEXT PRIMARY KEY, ip_address TEXT NOT NULL)"
    )
    conn.execute(
        "INSERT INTO atm_devices (atm_id, ip_address) VALUES (?, ?)",
        ("ATM-NEW", "192.168.10.90"),
    )
    for offset in (30, 20):
        conn.execute(
            """INSERT INTO atm_events
               (timestamp, atm_id, event_type, status, severity, message)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (now - offset, "ATM-NEW", "AUTHENTICATION", "FAILED", "MEDIUM", "Invalid demo PIN"),
        )
    conn.execute(
        """INSERT INTO intrusion_logs
           (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, attack_type,
            raw_label, severity, confidence, is_intrusion)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now - 15, "198.51.100.40", "192.168.10.90", 45000, 443, "TCP", "PortScan", "PortScan", "HIGH", 0.98, 1),
    )
    conn.execute(
        """INSERT INTO security_incidents
           (fingerprint, created_at, updated_at, atm_id, rule_id, title, description,
            severity, risk_score, status, source_event_ids, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            "preserved-historical-incident", now - 86400, now - 86400, "ATM-001",
            "HISTORICAL_TEST", "Historical incident", "Must remain unchanged",
            "MEDIUM", 60, "OPEN", "[]", "{}",
        ),
    )
    conn.commit()
    conn.close()

    result = run_correlations(db, now=now, window_minutes=10)
    incidents = list_incidents(db)
    new_atm_risk = get_atm_risk("ATM-NEW", db, now=now)
    overview = get_security_overview(db)
    threats = get_network_threats(db)

    assert result["atm_devices_evaluated"] == ["ATM-NEW"]
    assert result["new_incidents_created"] == 1
    assert any(item["rule_id"] == "CROSS_LAYER_ATM_NETWORK" and item["atm_id"] == "ATM-NEW" for item in incidents)
    assert new_atm_risk["risk_score"] == 95
    assert overview["atm_devices_monitored"] == 1
    assert len(threats) == 1
    historical = next(item for item in incidents if item["fingerprint"] == "preserved-historical-incident")
    assert historical["title"] == "Historical incident"


def test_unregistered_demo_ip_is_not_correlated_and_unassessed_atm_is_not_low_risk(tmp_path):
    db = tmp_path / "dynamic_registry.db"
    _make_db(db)
    now = 1_800_000_000.0
    conn = sqlite3.connect(db)
    conn.execute(
        """INSERT INTO intrusion_logs
           (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, attack_type,
            raw_label, severity, confidence, is_intrusion)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now - 15, "192.168.10.11", "192.168.10.1", 45000, 443, "TCP", "PortScan", "PortScan", "HIGH", 0.98, 1),
    )
    conn.commit()
    conn.close()

    assert get_atm_ip_map(db) == {}
    assert run_correlations(db, now=now)["atm_devices_evaluated"] == []

    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE atm_devices (atm_id TEXT PRIMARY KEY, ip_address TEXT NOT NULL)")
    conn.execute(
        "INSERT INTO atm_devices (atm_id, ip_address) VALUES (?, ?)",
        ("ATM-NEW", "192.168.10.90"),
    )
    conn.commit()
    conn.close()

    risk = get_atm_risk("ATM-NEW", db, now=now)
    assert risk["risk_level"] == "Not Assessed"
    assert risk["risk_score"] is None
