import pytest

import database.atm_db as atm_db
from atm_network.service import build_atm_flow, simulate_atm_network

TEST_ATMS = {
    "ATM-TEST-001": {"ip_address": "198.51.100.11"},
    "ATM-TEST-002": {"ip_address": "198.51.100.12"},
    "ATM-TEST-003": {"ip_address": "198.51.100.13"},
}


@pytest.fixture
def registered_atms(monkeypatch, tmp_path):
    db_path = tmp_path / "atm-network-service.sqlite3"
    monkeypatch.setattr(atm_db, "DB_PATH", db_path)
    atm_db.init_atm_db(db_path)
    for atm_id, device in TEST_ATMS.items():
        atm_db.create_atm_device(
            atm_id=atm_id,
            atm_name=atm_id,
            ip_address=device["ip_address"],
            location="Test branch",
            db_path=db_path,
        )
    return TEST_ATMS


@pytest.mark.parametrize("atm_id,ip", [(key, value["ip_address"]) for key, value in TEST_ATMS.items()])
def test_benign_flow_is_originated_by_registered_atm(registered_atms, atm_id, ip):
    meta, features = build_atm_flow(atm_id, "BENIGN")
    assert meta["src_ip"] == ip
    assert meta["dst_ip"] == "192.168.10.1"
    assert features["Destination Port"] == float(meta["dst_port"])
    assert meta["scenario"] == "BENIGN"


@pytest.mark.parametrize("scenario", ["PORTSCAN", "DOS", "DDOS", "BRUTEFORCE"])
def test_suspicious_flow_targets_registered_atm(registered_atms, scenario):
    atm_id = "ATM-TEST-002"
    meta, _ = build_atm_flow(atm_id, scenario)
    assert meta["dst_ip"] == registered_atms[atm_id]["ip_address"]
    assert meta["src_ip"] != meta["dst_ip"]
    assert meta["scenario"] == scenario


def test_unknown_atm_and_scenario_are_rejected(registered_atms):
    with pytest.raises(ValueError):
        build_atm_flow("ATM-TEST-999", "BENIGN")
    with pytest.raises(ValueError):
        build_atm_flow("ATM-TEST-001", "UNKNOWN")


def test_simulation_persists_atm_associated_flow(monkeypatch, registered_atms):
    import atm_network.service as service

    saved = []
    monkeypatch.setattr(service, "insert_log", lambda alert: saved.append(alert) or len(saved))

    class FakePredictor:
        def predict_single(self, features):
            return {
                "raw_label": "BENIGN",
                "predicted_attack": "Benign",
                "confidence": 0.99,
                "is_intrusion": False,
            }

    atm_id = "ATM-TEST-003"
    result = simulate_atm_network(atm_id, "BENIGN", 2, FakePredictor())
    assert result["generated"] == 2
    assert result["mode"] == "SYNTHETIC_ONLY"
    assert len(saved) == 2
    assert all(item["src_ip"] == registered_atms[atm_id]["ip_address"] for item in saved)
