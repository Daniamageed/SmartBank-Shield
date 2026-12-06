"""User accounts table with a database-generated, sequential integer ID."""
from __future__ import annotations
import hashlib
import hmac
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any
from utils.config import DB_PATH

_ITERATIONS = 310_000


class AmbiguousEmailError(ValueError):
    """Raised when an email address belongs to more than one account."""


def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _ITERATIONS)
    return salt.hex(), digest.hex()


def _verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    _, candidate = _hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, digest_hex)


def init_users_db(db_path: Path | str | None = None) -> None:
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            email TEXT COLLATE NOCASE,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'ANALYST',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        )""")
        for index in conn.execute("PRAGMA index_list(users)").fetchall():
            if not index["unique"]:
                continue
            index_name = index["name"].replace('"', '""')
            columns = conn.execute(
                f'PRAGMA index_info("{index_name}")'
            ).fetchall()
            if [column["name"] for column in columns] == ["email"]:
                conn.execute("""CREATE TABLE users_migration (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    email TEXT COLLATE NOCASE,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'ANALYST',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
                )""")
                conn.execute("""INSERT INTO users_migration
                    (id, username, email, password_salt, password_hash, role, is_active, created_at)
                    SELECT id, username, email, password_salt, password_hash, role, is_active, created_at
                    FROM users""")
                conn.execute("DROP TABLE users")
                conn.execute("ALTER TABLE users_migration RENAME TO users")
                break
        conn.execute("""CREATE TABLE IF NOT EXISTS user_sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at REAL NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_expiry ON user_sessions(expires_at)")
        conn.execute("DELETE FROM user_sessions WHERE expires_at <= ?", (time.time(),))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_user(username: str, password: str, email: str | None = None,
                db_path: Path | str | None = None) -> dict[str, Any]:
    salt, digest = _hash_password(password)
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO users (username,email,password_salt,password_hash) VALUES (?,?,?,?)",
            (username.strip(), email.strip() if email else None, salt, digest),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, username, email, role, is_active, created_at FROM users WHERE id=?",
            (cur.lastrowid,),
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def authenticate_user(username: str, password: str,
                      db_path: Path | str | None = None) -> dict[str, Any] | None:
    conn = _connect(db_path)
    try:
        identity = username.strip()
        row = conn.execute(
            "SELECT * FROM users WHERE username=? COLLATE NOCASE",
            (identity,),
        ).fetchone()
        if row is None:
            matches = conn.execute(
                "SELECT * FROM users WHERE email=? COLLATE NOCASE LIMIT 2",
                (identity,),
            ).fetchall()
            if len(matches) > 1:
                raise AmbiguousEmailError(
                    "Email is linked to multiple accounts; sign in with your username"
                )
            row = matches[0] if matches else None
        if row is None or not row["is_active"]:
            return None
        if not _verify_password(password, row["password_salt"], row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"], "email": row["email"],
                "role": row["role"], "created_at": row["created_at"]}
    finally:
        conn.close()


def create_user_session(
    user_id: int,
    *,
    ttl_seconds: int = 8 * 60 * 60,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    expires_at = time.time() + ttl_seconds
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = _connect(db_path)
    try:
        conn.execute("DELETE FROM user_sessions WHERE expires_at <= ?", (time.time(),))
        conn.execute(
            "INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (token_hash, user_id, expires_at),
        )
        conn.commit()
        return {"access_token": token, "token_type": "bearer", "expires_at": expires_at}
    finally:
        conn.close()


def get_user_for_session(
    token: str,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """SELECT users.id, users.username, users.email, users.role
               FROM user_sessions
               JOIN users ON users.id = user_sessions.user_id
               WHERE user_sessions.token_hash=? AND user_sessions.expires_at > ?
                 AND users.is_active=1""",
            (token_hash, time.time()),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def revoke_user_session(token: str, db_path: Path | str | None = None) -> None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = _connect(db_path)
    try:
        conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (token_hash,))
        conn.commit()
    finally:
        conn.close()
