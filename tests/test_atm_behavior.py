import sqlite3

from atm_behavior.features import FEATURE_NAMES, transaction_features
from atm_behavior.model import model_info, score_features
from atm_behavior.service import run_behavior_analysis
from database.atm_db import init_atm_db, add_atm_event, list_atm_behavior_alerts


def test_model_info_is_transparent_about_synthetic_training():
    info = model_info()
    assert info["model"] == "IsolationForest"
    assert info["training_rows"] == 5000
    assert "synthetic" in info["training_source"].lower()
    assert len(info["feature_names"]) == len(FEATURE_NAMES)


def test_feature_extraction_uses_prior_same_card_activity():
    previous = [{
        "id": 1, "timestamp": 1000.0, "atm_id": "ATM-001",
        "card_last4": "4242", "event_type": "WITHDRAW",
        "status": "FAILED", "amount": 1000,
    }]
    current = {
        "id": 2, "timestamp": 1100.0, "atm_id": "ATM-001",
        "card_last4": "4242", "event_type": "WITHDRAW",
        "status": "FAILED", "amount": 5000,
    }
    features = transaction_features(current, previous)
    assert features["tx_count_1h"] == 2
    assert features["failed_count_1h"] == 2
    assert features["amount_ratio_1h"] == 5
    assert set(features) == set(FEATURE_NAMES)


def test_behavior_analysis_creates_deduplicated_alerts(tmp_path):
    db = tmp_path / "behavior.db"
    init_atm_db(db)
    now = 1_800_000_000.0
    add_atm_event("ATM-002", "WITHDRAW", "FAILED", "MEDIUM", "4242", 6000,
                  "synthetic test", timestamp=now - 120, db_path=db)
    add_atm_event("ATM-002", "WITHDRAW", "FAILED", "MEDIUM", "4242", 7000,
                  "synthetic test", timestamp=now - 60, db_path=db)
    add_atm_event("ATM-002", "WITHDRAW", "SUCCESS", "INFO", "4242", 150000,
                  "synthetic test", timestamp=now - 30, db_path=db)

    first = run_behavior_analysis(atm_id="ATM-002", window_minutes=60, now=now, db_path=db)
    second = run_behavior_analysis(atm_id="ATM-002", window_minutes=60, now=now, db_path=db)
    alerts = list_atm_behavior_alerts(db_path=db)

    assert first["analyzed_transactions"] == 3
    assert first["flagged_transactions"] >= 1
    assert first["new_alerts_created"] >= 1
    assert second["new_alerts_created"] == 0
    assert len(alerts) == first["new_alerts_created"]
    assert alerts[0]["atm_id"] == "ATM-002"
    assert alerts[0]["card_last4"] == "4242"


def test_model_returns_anomaly_metadata():
    features = {
        "log_amount": 12.0, "hour_sin": 0.0, "hour_cos": 1.0,
        "tx_count_1h": 12.0, "failed_count_1h": 8.0,
        "amount_ratio_1h": 20.0, "is_withdrawal": 1.0, "is_deposit": 0.0,
    }
    result = score_features(features)
    assert result["model_version"] == model_info()["version"]
    assert isinstance(result["is_anomaly"], bool)
    assert isinstance(result["decision_score"], float)
