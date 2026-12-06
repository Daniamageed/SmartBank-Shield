"""Feature extraction for ATM transaction behavior.

Only masked card identifiers (last four digits) are used. Never pass a full
card number or PIN into this module.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from statistics import mean
from typing import Any, Iterable

FEATURE_NAMES = [
    "log_amount",
    "hour_sin",
    "hour_cos",
    "tx_count_1h",
    "failed_count_1h",
    "amount_ratio_1h",
    "is_withdrawal",
    "is_deposit",
]


def transaction_features(event: dict[str, Any], history: Iterable[dict[str, Any]]) -> dict[str, float]:
    """Build model features for one transaction using prior same-card activity."""
    amount = max(float(event.get("amount") or 0.0), 0.0)
    timestamp = float(event.get("timestamp") or 0.0)
    event_time = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    event_type = str(event.get("event_type") or "").upper()
    status = str(event.get("status") or "").upper()

    previous = [
        item for item in history
        if item.get("atm_id") == event.get("atm_id")
        and item.get("card_last4") == event.get("card_last4")
        and float(item.get("timestamp") or 0.0) < timestamp
        and timestamp - float(item.get("timestamp") or 0.0) <= 3600
    ]
    prior_amounts = [float(item.get("amount") or 0.0) for item in previous if item.get("amount") is not None]
    average_amount = mean(prior_amounts) if prior_amounts else 3000.0
    amount_ratio = amount / max(average_amount, 100.0)
    tx_count = len(previous) + 1
    failed_count = sum(str(item.get("status") or "").upper() == "FAILED" for item in previous)
    failed_count += int(status == "FAILED")
    hour = event_time.hour + event_time.minute / 60.0

    return {
        "log_amount": math.log1p(amount),
        "hour_sin": math.sin(2.0 * math.pi * hour / 24.0),
        "hour_cos": math.cos(2.0 * math.pi * hour / 24.0),
        "tx_count_1h": float(tx_count),
        "failed_count_1h": float(failed_count),
        "amount_ratio_1h": float(min(amount_ratio, 1000.0)),
        "is_withdrawal": float(event_type == "WITHDRAW"),
        "is_deposit": float(event_type == "DEPOSIT"),
    }
