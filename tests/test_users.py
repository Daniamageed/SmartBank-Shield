import sqlite3
import pytest
from database.users_db import init_users_db, create_user, authenticate_user


def test_user_id_is_generated_and_increments(tmp_path):
    db = tmp_path / "users.sqlite3"
    init_users_db(db)
    first = create_user("dania", "StrongPass123", "dania@example.test", db)
    second = create_user("ahmed", "AnotherPass123", "ahmed@example.test", db)
    assert first["id"] == 1
    assert second["id"] == first["id"] + 1
    assert "password_hash" not in first


def test_password_is_hashed_and_login_keeps_same_user_id(tmp_path):
    db = tmp_path / "users.sqlite3"
    init_users_db(db)
    created = create_user("sara", "StrongPass123", "sara@example.test", db_path=db)
    logged_in = authenticate_user("SARA", "StrongPass123", db)
    assert logged_in["id"] == created["id"]
    logged_in_by_email = authenticate_user("SARA@example.test", "StrongPass123", db)
    assert logged_in_by_email["id"] == created["id"]
    assert authenticate_user("sara", "wrong-password", db) is None


def test_accounts_can_share_email_and_sign_in_by_username(tmp_path):
    db = tmp_path / "users.sqlite3"
    init_users_db(db)
    first = create_user("sara", "StrongPass123", "shared@example.test", db)
    second = create_user("sara2", "AnotherPass123", "shared@example.test", db)

    assert authenticate_user("sara", "StrongPass123", db)["id"] == first["id"]
    assert authenticate_user("sara2", "AnotherPass123", db)["id"] == second["id"]
    with pytest.raises(ValueError, match="sign in with your username"):
        authenticate_user("shared@example.test", "StrongPass123", db)


def test_existing_unique_email_schema_is_migrated(tmp_path):
    db = tmp_path / "users.sqlite3"
    conn = sqlite3.connect(db)
    conn.execute("""CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        email TEXT COLLATE NOCASE UNIQUE,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'ANALYST',
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
    )""")
    conn.commit()
    conn.close()

    original = create_user("legacy", "StrongPass123", "shared@example.test", db)
    init_users_db(db)
    duplicate_email = create_user("newaccount", "AnotherPass123", "shared@example.test", db)

    assert authenticate_user("legacy", "StrongPass123", db)["id"] == original["id"]
    assert duplicate_email["id"] > original["id"]


def test_duplicate_username_is_rejected(tmp_path):
    db = tmp_path / "users.sqlite3"
    init_users_db(db)
    create_user("ali", "StrongPass123", db_path=db)
    with pytest.raises(Exception):
        create_user("ALI", "AnotherPass123", db_path=db)


def test_user_register_and_login_api(monkeypatch, tmp_path):
    import database.users_db as users_db
    monkeypatch.setattr(users_db, "DB_PATH", tmp_path / "users.sqlite3")
    users_db.init_users_db()
    from fastapi.testclient import TestClient
    from api.main import app
    client = TestClient(app)
    import uuid
    username = "api_" + uuid.uuid4().hex[:10]
    email = "member-" + ("x" * 70) + "-" + uuid.uuid4().hex[:8] + "@example.test"
    registered = client.post("/users/register", json={
        "username": username,
        "password": "StrongPass123",
        "email": email,
    })
    assert registered.status_code == 201, registered.text
    user_id = registered.json()["user"]["id"]
    logged_in = client.post("/users/login", json={
        "username": username,
        "password": "StrongPass123",
    })
    assert logged_in.status_code == 200, logged_in.text
    assert logged_in.json()["user"]["id"] == user_id
    logged_in_by_email = client.post("/users/login", json={
        "username": email,
        "password": "StrongPass123",
    })
    assert logged_in_by_email.status_code == 200, logged_in_by_email.text
    assert logged_in_by_email.json()["user"]["id"] == user_id

    second_username = username + "_second"
    second_registered = client.post("/users/register", json={
        "username": second_username,
        "password": "AnotherPass123",
        "email": email,
    })
    assert second_registered.status_code == 201, second_registered.text
    second_user_id = second_registered.json()["user"]["id"]
    second_login = client.post("/users/login", json={
        "username": second_username,
        "password": "AnotherPass123",
    })
    assert second_login.status_code == 200, second_login.text
    assert second_login.json()["user"]["id"] == second_user_id
    ambiguous_email_login = client.post("/users/login", json={
        "username": email,
        "password": "StrongPass123",
    })
    assert ambiguous_email_login.status_code == 409
