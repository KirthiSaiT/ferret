"""Email + password accounts and per-user isolation.

The point of multi-tenancy is that one account never sees another's data, so the
isolation test is the important one: two users each add a connection and neither
sees the other's.
"""
import importlib

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETSENTRY_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("SECRETSENTRY_SECRET_KEY", Fernet.generate_key().decode())
    import secretsentry.api as api_mod
    import secretsentry.crypto as crypto
    crypto._fernet.cache_clear()
    return importlib.reload(api_mod)


def test_signup_login_me_logout(api):
    c = TestClient(api.app)
    assert c.get("/auth/me").status_code == 401                                    # not signed in
    assert c.post("/auth/signup", json={"email": "a@x.com", "password": "password123"}).status_code == 201
    assert c.get("/auth/me").json()["email"] == "a@x.com"                          # cookie set by signup
    assert c.get("/findings").status_code == 200                                   # now authorised
    c.post("/auth/logout")
    assert c.get("/auth/me").status_code == 401                                    # session revoked


def test_signup_validation_and_duplicate(api):
    c = TestClient(api.app)
    assert c.post("/auth/signup", json={"email": "nope", "password": "password123"}).status_code == 400   # bad email
    assert c.post("/auth/signup", json={"email": "a@x.com", "password": "short"}).status_code == 400       # weak password
    assert c.post("/auth/signup", json={"email": "a@x.com", "password": "password123"}).status_code == 201
    assert c.post("/auth/signup", json={"email": "a@x.com", "password": "password123"}).status_code == 400 # duplicate


def test_login_rejects_wrong_password(api):
    c = TestClient(api.app)
    c.post("/auth/signup", json={"email": "a@x.com", "password": "password123"})
    fresh = TestClient(api.app)
    assert fresh.post("/auth/login", json={"email": "a@x.com", "password": "wrong"}).status_code == 401
    assert fresh.post("/auth/login", json={"email": "a@x.com", "password": "password123"}).status_code == 200


def test_data_endpoints_require_auth(api):
    c = TestClient(api.app)
    for path in ("/findings", "/scans", "/stats", "/connections"):
        assert c.get(path).status_code == 401


def test_connections_are_isolated_between_users(api):
    a, b = TestClient(api.app), TestClient(api.app)          # separate cookie jars -> separate users
    a.post("/auth/signup", json={"email": "a@x.com", "password": "password123"})
    b.post("/auth/signup", json={"email": "b@x.com", "password": "password123"})
    # user A adds a connection (localhost registry: unreachable -> status unknown, but stored)
    r = a.post("/connections", json={"type": "registry", "label": "A's registry",
                                     "secret": "tok", "host": "localhost:1", "username": "u"})
    assert r.status_code == 201
    assert len(a.get("/connections").json()) == 1
    assert b.get("/connections").json() == []               # B sees none of A's
    # and B cannot test or delete A's connection
    cid = r.json()["id"]
    assert b.post(f"/connections/{cid}/test").status_code == 404
    assert b.delete(f"/connections/{cid}").status_code == 404
