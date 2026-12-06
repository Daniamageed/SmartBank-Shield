import pytest
from fastapi.testclient import TestClient

import database.atm_db as atm_db
from api.main import app


@pytest.fixture
def client(monkeypatch, tmp_path):
    db_path = tmp_path / "atm-api.sqlite3"
    monkeypatch.setattr(atm_db, "DB_PATH", db_path)
    atm_db.init_atm_db(db_path)
    for index in range(1, 4):
        atm_db.create_atm_device(
            atm_id=f"ATM-00{index}",
            atm_name=f"Test ATM {index}",
            ip_address=f"192.168.10.{10 + index}",
            location=f"Test branch {index}",
            db_path=db_path,
        )
    test_client = TestClient(app)
    yield test_client
    test_client.close()


def test_devices_endpoint(client):
    response = client.get("/atm/devices")
    assert response.status_code == 200
    assert response.json()["count"] == 3

def test_demo_auth_and_balance(client):
    auth = client.post("/atm/authenticate", json={
        "atm_id": "ATM-001",
        "card_number": "1111-2222-3333-4444",
        "pin": "1234",
    })
    assert auth.status_code == 200, auth.text
    session_id = auth.json()["session_id"]
    txn = client.post("/atm/transactions", json={
        "session_id": session_id,
        "transaction_type": "BALANCE",
    })
    assert txn.status_code == 200, txn.text
    assert txn.json()["status"] == "SUCCESS"
    logout = client.post(f"/atm/logout/{session_id}")
    assert logout.status_code == 200

def test_invalid_atm_is_rejected(client):
    response = client.post("/atm/authenticate", json={
        "atm_id": "ATM-999",
        "card_number": "1111-2222-3333-4444",
        "pin": "1234",
    })
    assert response.status_code == 404


def test_authentication_requires_an_explicit_registered_atm(client):
    response = client.post("/atm/authenticate", json={
        "card_number": "1111-2222-3333-4444",
        "pin": "1234",
    })
    assert response.status_code == 422


def test_demo_withdrawal_is_audited(client):
    auth = client.post("/atm/authenticate", json={
        "atm_id": "ATM-002",
        "card_number": "1111-2222-3333-4444",
        "pin": "1234",
    })
    assert auth.status_code == 200, auth.text
    session_id = auth.json()["session_id"]
    txn = client.post("/atm/transactions", json={
        "session_id": session_id,
        "transaction_type": "WITHDRAW",
        "amount": 1000,
    })
    assert txn.status_code == 200, txn.text
    assert txn.json()["account"]["balance"] == 49000
    events = client.get("/atm/events")
    assert events.status_code == 200
    assert events.json()["summary"]["total_events"] >= 1
