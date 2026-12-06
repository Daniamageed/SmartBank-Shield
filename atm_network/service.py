"""Generate ATM-associated synthetic network flows and classify them with NIDS."""
from __future__ import annotations

import random
import time
from typing import Any

from database.atm_db import get_atm_device
from database.db import insert_log
from packet_capture.sniffer import SyntheticTrafficSimulator
from utils.alert_engine import generate_alert

ATTACK_TYPES = {
    "PORTSCAN": "Reconnaissance",
    "DOS": "DoS",
    "DDOS": "DDoS",
    "RECON": "Reconnaissance",
    "EXPLOITS": "Exploits",
    "FUZZERS": "Fuzzers",
    "GENERIC": "Generic",
    "ANALYSIS": "Analysis",
    "BACKDOOR": "Backdoor",
    "SHELLCODE": "Shellcode",
    "BRUTEFORCE": "Brute Force",
}


def build_atm_flow(atm_id: str, scenario: str, *, rng: random.Random | None = None) -> tuple[dict, dict]:
    """Return metadata/features for a demo flow explicitly associated with an ATM IP.

    BENIGN traffic originates at the ATM. Simulated hostile traffic targets the ATM.
    No packets are captured or transmitted; these are synthetic flow records only.
    """
    rng = rng or random.Random()
    device = get_atm_device(atm_id)
    if device is None:
        raise ValueError(f"Unknown ATM: {atm_id}")
    scenario = scenario.upper()
    if scenario not in {"BENIGN", *ATTACK_TYPES.keys()}:
        raise ValueError(f"Unsupported scenario: {scenario}")

    atm_ip = device["ip_address"]
    generator = SyntheticTrafficSimulator(callback=lambda *_: None)
    flow_type = "BENIGN" if scenario == "BENIGN" else ATTACK_TYPES[scenario]
    meta, features = generator._generate_flow_signature(flow_type)

    if scenario == "BENIGN":
        meta["src_ip"] = atm_ip
        meta["dst_ip"] = "192.168.10.1"  # simulated bank gateway
        meta["dst_port"] = rng.choice([443, 8443, 53])
    else:
        meta["src_ip"] = rng.choice(["198.51.100.23", "203.0.113.77", "198.51.100.91"])
        meta["dst_ip"] = atm_ip

    meta["timestamp"] = time.time()
    meta["atm_id"] = atm_id
    meta["scenario"] = scenario
    features["Destination Port"] = float(meta["dst_port"])

    attack = scenario != "BENIGN"
    sport = int(meta["src_port"])
    dsport = int(meta["dst_port"])
    features.update({
        "sport": sport,
        "dsport": dsport,
        "proto": "tcp" if meta["protocol"] != "UDP" else "udp",
        "state": "INT" if attack else "FIN",
        "service": "-" if attack else ("dns" if dsport == 53 else "http"),
        "dur": float(features.get("Flow Duration", 0)) / 1_000_000,
        "sbytes": float(features.get("Total Length of Fwd Packets", 0)),
        "dbytes": float(features.get("Bwd Packet Length Max", 0)) * float(features.get("Total Fwd Packets", 1)),
        "sttl": 31 if attack else 60,
        "dttl": 29 if attack else 60,
        "sloss": float(features.get("FIN Flag Count", 0)),
        "dloss": 0.0,
        "Sload": float(features.get("Flow Bytes/s", 0)),
        "Dload": float(features.get("Bwd Packet Length Max", 0)),
        "Spkts": float(features.get("Total Fwd Packets", 1)),
        "Dpkts": float(features.get("Bwd Packets/s", 0)),
        "swin": float(features.get("Init_Win_bytes_forward", 0)),
        "dwin": float(features.get("Init_Win_bytes_backward", 0)),
        "stcpb": 0.0,
        "dtcpb": 0.0,
        "smeansz": float(features.get("Fwd Packet Length Mean", 0)),
        "dmeansz": float(features.get("Bwd Packet Length Max", 0)),
        "trans_depth": 1.0 if attack else 0.0,
        "res_bdy_len": 0.0,
        "Sjit": float(features.get("Flow IAT Std", 0)),
        "Djit": float(features.get("Bwd IAT Std", 0)),
        "Sintpkt": float(features.get("Flow IAT Mean", 0)),
        "Dintpkt": float(features.get("Bwd IAT Mean", 0)),
        "tcprtt": 0.0,
        "synack": 0.0,
        "ackdat": 0.0,
        "is_sm_ips_ports": 1.0 if sport == dsport else 0.0,
        "ct_state_ttl": 1.0 if attack else 0.0,
        "ct_flw_http_mthd": 1.0 if not attack and dsport in (80, 443, 8080) else 0.0,
        "is_ftp_login": 1.0 if scenario == "BRUTEFORCE" else 0.0,
        "ct_ftp_cmd": 1.0 if scenario == "BRUTEFORCE" else 0.0,
        "ct_srv_src": 1.0,
        "ct_srv_dst": 1.0,
        "ct_dst_ltm": 1.0,
        "ct_src_ltm": 1.0,
        "ct_src_dport_ltm": 1.0,
        "ct_dst_sport_ltm": 1.0,
        "ct_dst_src_ltm": 1.0,
    })
    return meta, features


def simulate_atm_network(atm_id: str, scenario: str, count: int, predictor) -> dict:
    """Classify and persist a batch of synthetic ATM-aware flows."""
    device = get_atm_device(atm_id)
    if device is None:
        raise ValueError(f"Unknown ATM: {atm_id}")
    atm_ip = device["ip_address"]
    results = []
    for _ in range(count):
        meta, features = build_atm_flow(atm_id, scenario)
        prediction = predictor.predict_single(features)
        alert = generate_alert(meta, prediction)
        log_id = insert_log(alert)
        results.append({
            "log_id": log_id,
            "atm_id": atm_id,
            "atm_ip": atm_ip,
            "scenario": scenario.upper(),
            "src_ip": meta["src_ip"],
            "dst_ip": meta["dst_ip"],
            "src_port": meta["src_port"],
            "dst_port": meta["dst_port"],
            "attack_type": alert["attack_type"],
            "is_intrusion": alert["is_intrusion"],
            "severity": alert["severity"],
            "confidence": alert["confidence"],
        })
    return {
        "status": "completed",
        "mode": "SYNTHETIC_ONLY",
        "atm_id": atm_id,
        "atm_ip": atm_ip,
        "scenario": scenario.upper(),
        "generated": len(results),
        "intrusions_detected": sum(bool(item["is_intrusion"]) for item in results),
        "flows": results,
        "notice": "Synthetic demo flow metadata only; no live packets were captured or transmitted.",
    }
