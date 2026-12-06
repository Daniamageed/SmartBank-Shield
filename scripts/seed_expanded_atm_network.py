"""Seed 50 synthetic ATMs and 20,000 labeled UNSW-NB15-based network records."""
from __future__ import annotations

import csv
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database.atm_db import create_atm_device, get_atm_device, init_atm_db
from database.db import get_connection, init_db
from predictor.unsw_predict import get_unsw_predictor
from security_engine.correlation import initialize_security_db, run_correlations

MARKER = "UNSW-NB15-SIMULATED-v1"
TARGET_RECORDS = 20_000
CSV_FILES = [
    Path(r"C:\Users\ASUS\Downloads\38833FF26BA1D.UnigramPreview_g9c9v27vpyspw!App\UNSW-NB15_1.csv"),
    Path(r"C:\Users\ASUS\Downloads\38833FF26BA1D.UnigramPreview_g9c9v27vpyspw!App\UNSW-NB15_2.csv"),
]

COLUMNS = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur",
    "sbytes", "dbytes", "sttl", "dttl", "sloss", "dloss", "service",
    "Sload", "Dload", "Spkts", "Dpkts", "swin", "dwin", "stcpb",
    "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
    "Sjit", "Djit", "Stime", "Ltime", "Sintpkt", "Dintpkt", "tcprtt",
    "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src",
    "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "label",
]

REQUIRED_ATTACK_TYPES = [
    "DoS", "DDoS", "Reconnaissance", "Exploits", "Fuzzers",
    "Generic", "Analysis", "Backdoor", "Shellcode", "Brute Force",
]

EXTERNAL_IPS = [
    "198.51.100.23", "198.51.100.62", "198.51.100.91",
    "203.0.113.45", "203.0.113.77", "203.0.113.88",
]


def normalize_attack_category(source_category: str, index: int) -> str:
    category = (source_category or "").strip().lower()
    if category in {"", "normal"}:
        return "Normal"
    if "dos" in category:
        return "DDoS" if index % 4 == 0 else "DoS"
    if "patator" in category or "brute" in category:
        return "Brute Force"
    if "recon" in category:
        return "Reconnaissance"
    if "exploit" in category:
        return "Exploits"
    if "fuzz" in category:
        return "Fuzzers"
    if "analysis" in category:
        return "Analysis"
    if "backdoor" in category:
        return "Backdoor"
    if "shellcode" in category:
        return "Shellcode"
    if "worm" in category or "generic" in category:
        return "Generic"
    return REQUIRED_ATTACK_TYPES[index % len(REQUIRED_ATTACK_TYPES)]


def ensure_atms() -> list[dict]:
    init_atm_db()
    devices = []
    for index in range(1, 51):
        atm_id = f"ATM-{index:03d}"
        device = get_atm_device(atm_id)
        if device is None:
            device = create_atm_device(
                atm_id=atm_id,
                atm_name=f"ATM Branch {index:03d}",
                ip_address=f"10.50.0.{index}",
                location=f"Synthetic Branch {index:03d}",
                description="Synthetic ATM device for local dashboard simulation only.",
            )
        devices.append(device)
    return devices


def iter_source_rows(total_needed: int):
    remaining = total_needed
    for csv_path in CSV_FILES:
        if remaining <= 0:
            return
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            for row in reader:
                if len(row) != len(COLUMNS):
                    continue
                yield row
                remaining -= 1
                if remaining <= 0:
                    return


def severity_for(prediction: dict) -> str:
    if not prediction["is_intrusion"]:
        return "INFO"
    probability = prediction["attack_probability"]
    if probability >= 0.90:
        return "CRITICAL"
    if probability >= 0.70:
        return "HIGH"
    if probability >= 0.50:
        return "MEDIUM"
    return "LOW"


def parse_integer(value: str) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        return int(text, 0)
    except ValueError:
        try:
            return int(text)
        except ValueError:
            return 0


def main() -> None:
    init_db()
    init_atm_db()
    initialize_security_db()
    devices = ensure_atms()

    conn = get_connection()
    existing = conn.execute(
        "SELECT COUNT(*) AS count FROM intrusion_logs WHERE simulation_marker = ?",
        (MARKER,),
    ).fetchone()["count"]
    conn.close()
    if existing >= TARGET_RECORDS:
        print(f"Expanded UNSW simulation already complete: {existing} marked records.")
        print(run_correlations(window_minutes=1440))
        return

    needed = TARGET_RECORDS - existing
    predictor = get_unsw_predictor()
    feature_names = predictor.feature_columns
    now = time.time()
    inserted = 0

    rows_buffer = []
    feature_buffer = []
    metadata_buffer = []

    def flush() -> None:
        nonlocal inserted
        if not rows_buffer:
            return
        connection = get_connection()
        connection.execute("BEGIN")
        connection.executemany(
            """INSERT INTO intrusion_logs
               (timestamp, formatted_time, src_ip, dst_ip, src_port, dst_port,
                protocol, attack_type, raw_label, severity, confidence,
                is_intrusion, flow_duration, total_packets, total_bytes,
                status, model_source, atm_id, scenario, simulation_marker)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            rows_buffer,
        )
        connection.commit()
        connection.close()
        inserted += len(rows_buffer)
        rows_buffer.clear()
        feature_buffer.clear()
        metadata_buffer.clear()

    for relative_index, row in enumerate(iter_source_rows(needed)):
        index = existing + relative_index
        source = dict(zip(COLUMNS, row))
        features = {name: source[name] for name in feature_names}
        device = devices[index % len(devices)]
        source_label = int(float(source["label"] or 0))
        category = normalize_attack_category(source["attack_cat"], index)
        if source_label == 0:
            category = "Normal"

        timestamp = now - (needed - relative_index) * 30
        formatted = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
        is_benign = source_label == 0
        if is_benign:
            src_ip = device["ip_address"]
            dst_ip = "10.50.0.254"
        else:
            src_ip = EXTERNAL_IPS[index % len(EXTERNAL_IPS)]
            dst_ip = device["ip_address"]

        feature_buffer.append(features)
        metadata_buffer.append((timestamp, category, source_label))
        rows_buffer.append((
            timestamp,
            formatted,
            src_ip,
            dst_ip,
            parse_integer(source["sport"]),
            parse_integer(source["dsport"]),
            str(source["proto"]).upper(),
            category,
            str(source_label),
            "INFO",
            0.0,
            0,
            float(source["dur"] or 0),
            float(source["Spkts"] or 0) + float(source["Dpkts"] or 0),
            float(source["sbytes"] or 0) + float(source["dbytes"] or 0),
            "Passed",
            "UNSW-NB15",
            device["atm_id"],
            "BENIGN" if is_benign else "MALICIOUS",
            MARKER,
        ))

        if len(feature_buffer) == 400:
            predictions = predictor.predict_batch(feature_buffer)
            for row_index, prediction in enumerate(predictions):
                metadata_timestamp, category, source_label = metadata_buffer[row_index]
                values = list(rows_buffer[row_index])
                values[8] = category
                values[9] = severity_for(prediction)
                values[10] = prediction["confidence"]
                values[11] = 1 if prediction["is_intrusion"] else 0
                values[14] = values[14]
                values[15] = prediction["status"]
                rows_buffer[row_index] = tuple(values)
            flush()

    if feature_buffer:
        predictions = predictor.predict_batch(feature_buffer)
        for row_index, prediction in enumerate(predictions):
            values = list(rows_buffer[row_index])
            metadata_timestamp, category, source_label = metadata_buffer[row_index]
            values[8] = category
            values[9] = severity_for(prediction)
            values[10] = prediction["confidence"]
            values[11] = 1 if prediction["is_intrusion"] else 0
            values[15] = prediction["status"]
            rows_buffer[row_index] = tuple(values)
        flush()

    print(f"Inserted {inserted} simulated UNSW-NB15 records across {len(devices)} ATMs.")
    print(run_correlations(window_minutes=1440))


if __name__ == "__main__":
    main()
