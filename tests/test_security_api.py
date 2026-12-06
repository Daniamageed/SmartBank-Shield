import pytest
from fastapi.testclient import TestClient

from api.main import app
import database.atm_db as atm_db
import database.db as core_db
from database.atm_db import create_atm_device
from security_engine.correlation import initialize_security_db
import security_engine.correlation as security_correlation


@pytest.fixture
def client(monkeypatch, tmp_path):
    db_path = tmp_path / "security-api.sqlite3"
    monkeypatch.setattr(atm_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_DIR", tmp_path)
    monkeypatch.setattr(security_correlation, "DB_PATH", db_path)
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


def test_security_endpoints_are_available(client):
    overview = client.get("/security/overview")
    incidents = client.get("/security/incidents")
    atm_risk = client.get("/security/atm/ATM-TEST/risk")
    network_threats = client.get("/security/network/threats")

    assert overview.status_code == 200, overview.text
    assert overview.json()["system"] == "SmartBank Shield"
    assert incidents.status_code == 200, incidents.text
    assert "incidents" in incidents.json()
    assert atm_risk.status_code == 200, atm_risk.text
    assert atm_risk.json()["risk_level"] == "Not Assessed"
    assert network_threats.status_code == 200, network_threats.text


def test_correlation_run_endpoint(client):
    response = client.post("/security/correlations/run?window_minutes=10")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "completed"
    assert payload["atm_devices_evaluated"] == ["ATM-TEST"]
