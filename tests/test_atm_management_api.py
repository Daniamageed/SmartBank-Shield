import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

import database.atm_db as atm_db
import database.db as core_db
import database.users_db as users_db
from api.main import app
import security_engine.correlation as security_correlation


@pytest.fixture
def admin_client(monkeypatch, tmp_path):
    db_path = tmp_path / "atm-management.sqlite3"
    monkeypatch.setattr(atm_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_PATH", db_path)
    monkeypatch.setattr(core_db, "DB_DIR", tmp_path)
    monkeypatch.setattr(users_db, "DB_PATH", db_path)
    monkeypatch.setattr(security_correlation, "DB_PATH", db_path)
    atm_db.init_atm_db()
    for index in range(1, 4):
        atm_db.create_atm_device(
            atm_id=f"ATM-00{index}",
            atm_name=f"Test ATM {index}",
            ip_address=f"192.168.10.{10 + index}",
            location=f"Test Branch {index}",
            db_path=db_path,
        )
    core_db.init_db()
    security_correlation.initialize_security_db(db_path)
    users_db.init_users_db()

    users_db.create_user("atm_admin", "StrongPass123", db_path=db_path)
    users_db.create_user("atm_analyst", "StrongPass123", db_path=db_path)
    connection = sqlite3.connect(db_path)
    connection.execute("UPDATE users SET role='ADMIN' WHERE username='atm_admin'")
    connection.commit()
    connection.close()

    client = TestClient(app)
    admin_login = client.post("/users/login", json={
        "username": "atm_admin",
        "password": "StrongPass123",
    })
    analyst_login = client.post("/users/login", json={
        "username": "atm_analyst",
        "password": "StrongPass123",
    })
    assert admin_login.status_code == 200
    assert analyst_login.status_code == 200
    yield (
        client,
        {"Authorization": f"Bearer {admin_login.json()['access_token']}"},
        {"Authorization": f"Bearer {analyst_login.json()['access_token']}"},
        db_path,
    )
    client.close()


def _new_atm_payload(**overrides):
    payload = {
        "atm_id": "ATM-NEW",
        "atm_name": "New Branch ATM",
        "ip_address": "192.168.10.20",
        "location": "Branch D",
        "description": "Lobby device",
    }
    return {**payload, **overrides}


def test_atm_management_requires_admin(admin_client):
    client, admin_headers, analyst_headers, _ = admin_client
    assert client.get("/atm-management/devices").status_code == 401
    assert client.get("/atm-management/devices", headers=analyst_headers).status_code == 403
    assert client.get("/atm-management/devices", headers=admin_headers).status_code == 200


def test_create_atm_is_persisted_and_visible_to_monitoring(admin_client):
    client, headers, _, db_path = admin_client
    response = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(),
        headers=headers,
    )
    assert response.status_code == 201, response.text
    assert response.json()["device"]["status"] == "Not Checked"

    atm_db.init_atm_db(db_path)
    management_list = client.get("/atm-management/devices", headers=headers).json()["devices"]
    assert any(device["atm_id"] == "ATM-NEW" for device in management_list)

    monitoring = client.get("/atm-network/summary").json()["devices"]
    created = next(device for device in monitoring if device["atm_id"] == "ATM-NEW")
    assert created["atm_name"] == "New Branch ATM"
    assert created["status"] == "Not Checked"


@pytest.mark.parametrize(
    "overrides,expected_status,expected_detail",
    [
        ({"ip_address": "999.1.1.1"}, 422, "valid IPv4"),
        ({"atm_id": "ATM-001", "ip_address": "192.168.10.21"}, 409, "ATM ID already exists"),
        ({"ip_address": "192.168.10.11"}, 409, "IP address already registered"),
    ],
)
def test_create_atm_validation_and_duplicate_rejection(
    admin_client, overrides, expected_status, expected_detail,
):
    client, headers, _, _ = admin_client
    response = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(**overrides),
        headers=headers,
    )
    assert response.status_code == expected_status
    assert expected_detail in response.text


def test_get_edit_and_delete_atm(admin_client):
    client, headers, _, db_path = admin_client
    created = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(),
        headers=headers,
    )
    assert created.status_code == 201

    details = client.get("/atm-management/devices/ATM-NEW", headers=headers)
    assert details.status_code == 200
    assert details.json()["device"]["description"] == "Lobby device"

    edited = client.put(
        "/atm-management/devices/ATM-NEW",
        json={
            "atm_name": "Updated ATM",
            "ip_address": "192.168.10.22",
            "location": "Branch E",
            "description": "Updated details",
        },
        headers=headers,
    )
    assert edited.status_code == 200
    assert edited.json()["device"]["ip_address"] == "192.168.10.22"

    deleted = client.delete("/atm-management/devices/ATM-NEW", headers=headers)
    assert deleted.status_code == 200
    assert client.get("/atm-management/devices/ATM-NEW", headers=headers).status_code == 404
    atm_db.init_atm_db(db_path)
    assert atm_db.get_atm_device("ATM-NEW", db_path) is None


def test_update_rejects_an_existing_ip_address(admin_client):
    client, headers, _, _ = admin_client
    created = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(),
        headers=headers,
    )
    assert created.status_code == 201

    response = client.put(
        "/atm-management/devices/ATM-NEW",
        json={
            "atm_name": "Updated ATM",
            "ip_address": "192.168.10.11",
            "location": "Branch E",
            "description": "",
        },
        headers=headers,
    )
    assert response.status_code == 409
    assert response.json()["detail"] == "IP address already registered"


def test_monitoring_aggregates_all_registered_atm_risk_sources(admin_client):
    client, headers, _, db_path = admin_client
    created = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(),
        headers=headers,
    )
    assert created.status_code == 201

    now = time.time()
    for offset in (30, 20, 10):
        atm_db.add_atm_event(
            "ATM-NEW",
            "AUTHENTICATION",
            "FAILED",
            "MEDIUM",
            message="Failed demo authentication",
            timestamp=now - offset,
            db_path=db_path,
        )
    core_db.insert_log({
        "timestamp": now - 5,
        "src_ip": "198.51.100.10",
        "dst_ip": "192.168.10.20",
        "severity": "HIGH",
        "attack_type": "PortScan",
        "is_intrusion": True,
    })
    core_db.insert_log({
        "timestamp": now - 2,
        "src_ip": "198.51.100.20",
        "dst_ip": "203.0.113.20",
        "severity": "CRITICAL",
        "attack_type": "Unrelated intrusion",
        "is_intrusion": True,
    })
    atm_db.insert_atm_behavior_alert({
        "fingerprint": "new-atm-behavior-alert",
        "created_at": now - 4,
        "event_id": 1,
        "atm_id": "ATM-NEW",
        "severity": "HIGH",
        "risk_score": 82,
        "title": "Unusual transaction behavior",
        "description": "Test alert",
        "evidence": {},
    }, db_path=db_path)
    connection = sqlite3.connect(db_path)
    connection.execute(
        """INSERT INTO security_incidents
           (fingerprint, created_at, updated_at, atm_id, rule_id, title, description,
            severity, risk_score, status, source_event_ids, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)""",
        (
            "new-atm-correlated-incident", now - 3, now - 3, "ATM-NEW",
            "TEST_CORRELATED_RULE", "Test correlated signal", "Test incident",
            "CRITICAL", 98, '["network:1"]', '{"source":"test"}',
        ),
    )
    connection.commit()
    connection.close()

    response = client.get("/atm-network/summary")
    assert response.status_code == 200, response.text
    device = next(item for item in response.json()["devices"] if item["atm_id"] == "ATM-NEW")
    assert device["risk_level"] == "CRITICAL"
    assert device["risk_score"] == 98
    assert device["total_atm_events_24h"] == 3
    assert device["failed_atm_events_24h"] == 3
    assert device["behavior_alerts_24h"] == 1
    assert device["correlated_incidents_24h"] == 1
    assert device["risk_sources"]["network_logs"]["intrusions_24h"] == 1
    assert device["risk_sources"]["network_logs"]["risk_score"] == 80
    assert device["risk_sources"]["atm_events"]["risk_score"] == 75
    assert device["risk_sources"]["behavior_alerts"]["risk_score"] == 82
    assert device["risk_sources"]["correlated_incidents"]["risk_score"] == 98
    risk_api = client.get("/security/atm/ATM-NEW/risk")
    assert risk_api.status_code == 200
    assert risk_api.json()["risk_score"] == 98
    filtered_incidents = client.get("/security/incidents?atm_id=ATM-NEW")
    assert filtered_incidents.status_code == 200
    assert filtered_incidents.json()["count"] == 1


def test_monitoring_reports_not_assessed_without_associated_security_data(admin_client):
    client, headers, _, _ = admin_client
    created = client.post(
        "/atm-management/devices",
        json=_new_atm_payload(),
        headers=headers,
    )
    assert created.status_code == 201

    response = client.get("/atm-network/summary")
    assert response.status_code == 200, response.text
    device = next(item for item in response.json()["devices"] if item["atm_id"] == "ATM-NEW")
    assert device["ip_address"] == "192.168.10.20"
    assert device["status"] == "Not Checked"
    assert device["risk_level"] == "Not Assessed"
    assert device["risk_score"] is None

    risk_api = client.get("/security/atm/ATM-NEW/risk")
    assert risk_api.status_code == 200
    assert risk_api.json()["risk_level"] == "Not Assessed"


def test_initialization_does_not_seed_devices_and_preserves_registered_records(tmp_path):
    db_path = tmp_path / "empty-registry.sqlite3"
    atm_db.init_atm_db(db_path)
    assert atm_db.list_atm_devices(db_path) == []

    atm_db.create_atm_device(
        atm_id="ATM-TEST",
        atm_name="Registered Test ATM",
        ip_address="198.51.100.10",
        location="Test branch",
        db_path=db_path,
    )
    atm_db.init_atm_db(db_path)
    assert atm_db.get_atm_device("ATM-TEST", db_path)["atm_name"] == "Registered Test ATM"
