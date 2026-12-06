"""Seed clearly-labelled synthetic records so every SmartBank Shield dashboard has demo data.

Run from project root: python scripts/seed_full_dashboard_demo.py
This does not train or invoke an ML model and does not represent real bank activity.
It is idempotent: it inserts the demo pack only once, identified by DEMO-SEED-v1.
"""
from __future__ import annotations
import json, random, sqlite3, time, sys
from datetime import datetime
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database.db import init_db, get_connection
from database.atm_db import init_atm_db
from security_engine.correlation import initialize_security_db, run_correlations

MARKER = "SYNTHETIC_DEMO:DEMO-SEED-v2"
ATMS = {
    "ATM-001": "192.168.10.11",
    "ATM-002": "192.168.10.12",
    "ATM-003": "192.168.10.13",
}


def main():
    init_db(); init_atm_db(); initialize_security_db()
    conn = get_connection()
    exists = conn.execute("SELECT 1 FROM intrusion_logs WHERE model_source = ? LIMIT 1", (MARKER,)).fetchone()
    if exists:
        print("Demo dataset already exists; no duplicate records inserted.")
        conn.close(); return

    now = time.time(); rng = random.Random(20261203)
    # Network flows: 15 benign + 18 suspicious events linked to the demo ATM IPs.
    benign_ports = [443, 53, 8443]
    attacks = [
        ("DoS", "HIGH", "198.51.100.23", 80, "TCP", .97),
        ("Reconnaissance", "MEDIUM", "203.0.113.77", 22, "TCP", .91),
        ("Exploits", "CRITICAL", "198.51.100.91", 445, "TCP", .99),
        ("Generic", "HIGH", "203.0.113.45", 53, "UDP", .94),
        ("Fuzzers", "MEDIUM", "198.51.100.62", 8080, "TCP", .89),
        ("Backdoor", "CRITICAL", "203.0.113.88", 4444, "TCP", .98),
    ]
    for i in range(15):
        atm_id = list(ATMS)[i % 3]; ip = ATMS[atm_id]; ts = now - (15-i)*210
        port = benign_ports[i % len(benign_ports)]
        conn.execute("""INSERT INTO intrusion_logs
            (timestamp,formatted_time,src_ip,dst_ip,src_port,dst_port,protocol,attack_type,raw_label,severity,confidence,is_intrusion,flow_duration,total_packets,total_bytes,status,model_source)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts,datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S'),ip,'192.168.10.1',rng.randint(40000,60000),port,'TCP','Normal','0','INFO',round(rng.uniform(.90,.99),4),0,rng.randint(1000,90000),rng.randint(5,80),rng.randint(1000,30000),'Passed',MARKER))
    for i in range(18):
        # Keep one ATM clean for the academic comparison: ATM-001 receives
        # benign flows only; ATM-002 and ATM-003 receive attack scenarios.
        atm_id = "ATM-002" if i < 12 else "ATM-003"
        ip = ATMS[atm_id]
        attack_index = (i % len(attacks)) if atm_id == "ATM-002" else [1, 4][(i - 12) % 2]
        typ,sev,src,port,proto,conf = attacks[attack_index]
        ts=now-(18-i)*95
        conn.execute("""INSERT INTO intrusion_logs
            (timestamp,formatted_time,src_ip,dst_ip,src_port,dst_port,protocol,attack_type,raw_label,severity,confidence,is_intrusion,flow_duration,total_packets,total_bytes,status,model_source)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts,datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S'),src,ip,rng.randint(1024,65000),port,proto,typ,'1',sev,conf,1,rng.randint(10000,900000),rng.randint(200,5000),rng.randint(50000,2000000),'Unpassed',MARKER))

    # ATM transactions / audit events: successful and failed demo activity.
    event_rows=[]
    for i in range(24):
        atm_id=list(ATMS)[i%3]; ts=now-(24-i)*160
        typ=['WITHDRAW','DEPOSIT','BALANCE','AUTHENTICATION'][i%4]
        failed = (i in {7, 11, 19})
        status='FAILED' if failed else 'SUCCESS'
        severity='HIGH' if failed else 'INFO'
        amount = rng.choice([20000,50000,75000,100000,150000]) if typ in {'WITHDRAW','DEPOSIT'} else None
        message = f"{MARKER}: synthetic demo {typ.lower()} event"
        conn.execute("""INSERT INTO atm_events(timestamp,atm_id,event_type,status,severity,card_last4,amount,message)
            VALUES(?,?,?,?,?,?,?,?)""",(ts,atm_id,typ,status,severity,'4242',amount,message))

    # Behavior alerts so AI Analytics is populated; scores are illustrative rule/model demo signals.
    for i,(atm_id,sev,score,title,desc) in enumerate([
        ('ATM-001','LOW',18,'Normal transaction pattern','No high-risk behavioral signal in this demo window.'),
        ('ATM-002','CRITICAL',94,'Repeated failed authentication','Several failed demo authentication attempts.'),
        ('ATM-003','MEDIUM',61,'Unusual transaction amount','Transaction amount differs from the demo baseline.'),
    ]):
        ts=now-(i+1)*75
        evidence={"source":MARKER,"synthetic":True,"sample_window_minutes":15,"risk_score_is_demo_indicator":True}
        conn.execute("""INSERT OR IGNORE INTO atm_behavior_alerts
            (fingerprint,created_at,event_id,atm_id,card_last4,severity,risk_score,title,description,evidence,status)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (f'{MARKER}-behavior-{i}',ts,0,atm_id,'4242',sev,score,title,desc,json.dumps(evidence),'OPEN'))
    conn.commit(); conn.close()

    # Correlate current synthetic ATM + network + behavior evidence into incidents.
    result = run_correlations(window_minutes=60)
    print(json.dumps({"status":"seeded","marker":MARKER,"network_events":33,"atm_events":24,"behavior_alerts":3,"correlation_result":result,"notice":"All inserted records are synthetic academic scenarios, not live ATM or bank telemetry.","provenance":MARKER}, indent=2))

if __name__ == '__main__': main()
