"""ATM behavior analysis and persistence service."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from atm_behavior.features import transaction_features
from atm_behavior.model import model_info, score_features
from database.atm_db import (
    get_transaction_events_for_analysis,
    insert_atm_behavior_alert,
    list_atm_behavior_alerts,
    get_atm_behavior_summary,
)


def _risk_for_event(event: dict[str, Any], features: dict[str, float], model_result: dict[str, Any]) -> dict[str, Any]:
    score = 0
    reasons: list[str] = []
    amount = float(event.get("amount") or 0.0)

    if model_result["is_anomaly"]:
        score += 30
        reasons.append("Isolation Forest marked the transaction pattern as unusual")
    if features["tx_count_1h"] >= 5:
        score += 25
        reasons.append("Five or more transactions for the same demo card within one hour")
    if features["failed_count_1h"] >= 2:
        score += 25
        reasons.append("Two or more failed transactions for the same demo card within one hour")
    if amount >= 100000:
        score += 20
        reasons.append("Transaction amount is unusually high for this demo profile")

    timestamp = float(event.get("timestamp") or time.time())
    hour = datetime.fromtimestamp(timestamp, tz=timezone.utc).hour
    if hour < 5:
        score += 10
        reasons.append("Transaction occurred during the configured overnight review window (UTC)")

    score = min(score, 100)
    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 35:
        severity = "MEDIUM"
    elif score > 0:
        severity = "LOW"
    else:
        severity = "INFO"

    return {
        "risk_score": score,
        "severity": severity,
        "is_flagged": score >= 35,
        "reasons": reasons,
    }


def run_behavior_analysis(
    *, atm_id: str | None = None,
    window_minutes: int = 60,
    now: float | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    if not 1 <= window_minutes <= 10080:
        raise ValueError("window_minutes must be between 1 and 10080")

    current = float(now if now is not None else time.time())
    cutoff = current - window_minutes * 60
    # Fetch an additional hour before the requested window to establish context.
    events = get_transaction_events_for_analysis(
        since_timestamp=cutoff - 3600,
        atm_id=atm_id,
        db_path=db_path,
        limit=2000,
    )
    events.sort(key=lambda row: (float(row.get("timestamp") or 0.0), int(row.get("id") or 0)))
    analyzed: list[dict[str, Any]] = []
    created = 0

    for index, event in enumerate(events):
        if float(event.get("timestamp") or 0.0) < cutoff:
            continue
        history = events[:index]
        features = transaction_features(event, history)
        model_result = score_features(features)
        risk = _risk_for_event(event, features, model_result)
        result = {
            "event_id": event.get("id"),
            "atm_id": event.get("atm_id"),
            "card_last4": event.get("card_last4"),
            "transaction_type": event.get("event_type"),
            "status": event.get("status"),
            "amount": event.get("amount"),
            "timestamp": event.get("timestamp"),
            "features": features,
            "model": model_result,
            **risk,
        }
        analyzed.append(result)

        if risk["is_flagged"]:
            fingerprint_raw = f"atm-behavior|{event.get('atm_id')}|{event.get('id')}|{model_result['model_version']}"
            fingerprint = hashlib.sha256(fingerprint_raw.encode("utf-8")).hexdigest()
            alert = {
                "fingerprint": fingerprint,
                "created_at": current,
                "event_id": event.get("id"),
                "atm_id": event.get("atm_id"),
                "card_last4": event.get("card_last4"),
                "severity": risk["severity"],
                "risk_score": risk["risk_score"],
                "title": "Unusual ATM transaction behavior",
                "description": "; ".join(risk["reasons"]),
                "evidence": {
                    "transaction_type": event.get("event_type"),
                    "amount": event.get("amount"),
                    "status": event.get("status"),
                    "features": features,
                    "model": model_result,
                    "reasons": risk["reasons"],
                },
            }
            created += int(insert_atm_behavior_alert(alert, db_path=db_path))

    return {
        "status": "completed",
        "atm_id": atm_id,
        "window_minutes": window_minutes,
        "analyzed_transactions": len(analyzed),
        "flagged_transactions": sum(item["is_flagged"] for item in analyzed),
        "new_alerts_created": created,
        "model_info": model_info(),
        "results": analyzed[-200:],
        "evaluated_at": datetime.fromtimestamp(current, tz=timezone.utc).isoformat(),
    }


def get_behavior_alerts(*, limit: int = 100, severity: str | None = None, atm_id: str | None = None, db_path=None):
    return list_atm_behavior_alerts(limit=limit, severity=severity, atm_id=atm_id, db_path=db_path)


def get_behavior_summary(*, db_path=None):
    return get_atm_behavior_summary(db_path=db_path)
