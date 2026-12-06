import pytest
from fastapi.testclient import TestClient

import database.atm_db as atm_db
import database.db as core_db
from api.main import app
from database.atm_db import create_atm_device
from security_engine.correlation import initialize_security_db


@pytest.fixture
def client(monkeypatch, tmp_path):
    db_path = tmp_path / "atm-network.sqlite3"
    monkeypatch.setattr(atm_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_DIR", tmp_path)
    atm_db.init_atm_db(db_path)
    core_db.init_db()
    initialize_security_db(db_path)
    create_atm_device(
        atm_id="ATM-TEST",
        atm_name="Test ATM",
        ip_address="198.51.100.10",
        location="Test branch",
        db_path=db_path,
    )
    test_client = TestClient(app)
    yield test_client
    test_client.close()


def test_atm_network_summary_lists_registered_devices(client):
    response = client.get("/atm-network/summary")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["count"] == 1
    assert {item["atm_id"] for item in payload["devices"]} == {"ATM-TEST"}


def test_simulation_rejects_unknown_atm_before_model_loading(client):
    response = client.post("/atm-network/simulate", json={"atm_id": "ATM-999", "scenario": "BENIGN", "count": 1})
    assert response.status_code == 404


def test_simulation_uses_available_predictor_without_legacy_artifacts(client, monkeypatch):
    import atm_network.api as atm_network_api

    class FakeUNSWPredictor:
        def predict_single(self, features):
            return {
                "raw_label": "0",
                "predicted_attack": "Normal",
                "confidence": 0.99,
                "is_intrusion": False,
            }

    monkeypatch.setattr(atm_network_api, "get_unsw_predictor", lambda: FakeUNSWPredictor())
    response = client.post(
        "/atm-network/simulate",
        json={"atm_id": "ATM-TEST", "scenario": "BENIGN", "count": 2},
    )
    assert response.status_code == 200, response.text
    assert response.json()["generated"] == 2
