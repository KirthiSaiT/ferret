"""Email + password accounts and sessions for multi-tenant SecretSentry.

Passwords are hashed with scrypt (stdlib, no dependency) and never stored in the
clear. A session is an opaque random token kept server-side (so it can be revoked)
and handed to the browser in an httponly cookie. Each user's connections, scans
and findings are isolated by user_id.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

COOKIE = "ss_session"
SESSION_TTL = 30 * 24 * 3600          # 30 days
_SCRYPT = dict(n=16384, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_hex, hash_hex = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def signup(store, email: str, password: str) -> dict:
    email = (email or "").strip().lower()
    if "@" not in email or len(email) < 3:
        raise ValueError("enter a valid email address")
    if len(password or "") < 8:
        raise ValueError("password must be at least 8 characters")
    if store.rows("SELECT 1 FROM users WHERE email=?", (email,)):
        raise ValueError("that email is already registered")
    uid = store.q("INSERT INTO users(email, password_hash, created) VALUES(?,?,?)",
                  (email, hash_password(password), time.time())).lastrowid
    return {"id": uid, "email": email}


def authenticate(store, email: str, password: str) -> dict | None:
    email = (email or "").strip().lower()
    rows = store.rows("SELECT id, email, password_hash FROM users WHERE email=?", (email,))
    if rows and verify_password(password, rows[0]["password_hash"]):
        return {"id": rows[0]["id"], "email": rows[0]["email"]}
    return None


def create_session(store, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    store.q("INSERT INTO sessions(token, user_id, created, expires) VALUES(?,?,?,?)",
            (token, user_id, now, now + SESSION_TTL))
    return token


def user_for_token(store, token: str | None) -> dict | None:
    if not token:
        return None
    rows = store.rows("SELECT s.user_id AS id, u.email, s.expires FROM sessions s"
                      " JOIN users u ON u.id = s.user_id WHERE s.token=?", (token,))
    if not rows or rows[0]["expires"] < time.time():
        return None
    return {"id": rows[0]["id"], "email": rows[0]["email"]}


def logout(store, token: str | None):
    if token:
        store.q("DELETE FROM sessions WHERE token=?", (token,))
