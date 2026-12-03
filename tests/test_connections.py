"""User connections: encrypted storage, read-only validation, and feeding a scan.

The token a user connects is the one live secret SecretSentry holds, so these
tests pin the invariants: it is validated read-only, encrypted at rest, and never
returned to the client or logged in the clear.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from secretsentry import connections, connectors, crypto
from secretsentry.api import app
from secretsentry.storage import Store

GOOD = "xoxb-" + "1" * 20
BAD = "xoxb-" + "9" * 20


@pytest.fixture(autouse=True)
def fixed_key(monkeypatch):
    monkeypatch.setenv("SECRETSENTRY_SECRET_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()
    yield
    crypto._fernet.cache_clear()


class FakeSlack(BaseHTTPRequestHandler):
    def do_POST(self):
        tok = self.headers.get("Authorization", "").removeprefix("Bearer ")
        ok = tok == GOOD
        body = json.dumps({"ok": True, "team": "Acme"} if ok else {"ok": False, "error": "invalid_auth"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a): pass


@pytest.fixture
def slack():
    srv = HTTPServer(("127.0.0.1", 0), FakeSlack)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_crypto_roundtrip_and_hides_plaintext():
    c = crypto.encrypt(GOOD)
    assert c != GOOD and GOOD not in c
    assert crypto.decrypt(c) == GOOD


def test_create_validates_and_never_exposes_the_secret(slack):
    store = Store(":memory:")
    conn = connections.create(store, "slack", "Acme workspace", GOOD, slack_base=slack)
    assert conn["status"] == "active"
    assert "secret_enc" not in conn and conn["masked"].startswith("xoxb")
    assert GOOD not in json.dumps(conn)                                   # nothing the client sees holds the token
    row = store.rows("SELECT secret_enc FROM connections WHERE id=?", (conn["id"],))[0]
    assert row["secret_enc"] != GOOD and crypto.decrypt(row["secret_enc"]) == GOOD   # stored encrypted, recoverable


def test_bad_token_is_marked_not_active(slack):
    store = Store(":memory:")
    conn = connections.create(store, "slack", "", BAD, slack_base=slack)
    assert conn["status"] == "revoked"


def test_listing_never_exposes_secret(slack):
    store = Store(":memory:")
    connections.create(store, "slack", "w", GOOD, slack_base=slack)
    assert GOOD not in json.dumps(connections.listing(store))


def test_creds_for_returns_token_and_connector_kind(slack):
    store = Store(":memory:")
    conn = connections.create(store, "slack", "w", GOOD, slack_base=slack)
    kind, creds = connections.creds_for(store, conn["id"])
    assert kind == "slack-live" and creds["SECRETSENTRY_SLACK_TOKEN"] == GOOD


def test_delete(slack):
    store = Store(":memory:")
    conn = connections.create(store, "slack", "w", GOOD, slack_base=slack)
    assert connections.delete(store, conn["id"]) is True
    assert connections.listing(store) == []
    assert connections.delete(store, 999) is False


def test_use_credentials_overrides_env_for_one_scan(monkeypatch):
    monkeypatch.delenv("SECRETSENTRY_SLACK_TOKEN", raising=False)
    assert connectors.cred("SECRETSENTRY_SLACK_TOKEN") is None
    with connectors.use_credentials({"SECRETSENTRY_SLACK_TOKEN": "xoxb-live"}):
        assert connectors.cred("SECRETSENTRY_SLACK_TOKEN") == "xoxb-live"
    assert connectors.cred("SECRETSENTRY_SLACK_TOKEN") is None            # reset after the scan


def _authed_client():
    import uuid
    c = TestClient(app)
    c.post("/auth/signup", json={"email": f"t{uuid.uuid4().hex[:8]}@example.com", "password": "password123"})
    return c


def test_api_requires_auth():
    assert TestClient(app).get("/connections").status_code == 401


def test_api_scan_with_unknown_connection_is_404():
    r = _authed_client().post("/scans", json={"path": "*", "kind": "slack-live", "connection_id": 999999})
    assert r.status_code == 404


def test_api_list_connections_ok():
    assert _authed_client().get("/connections").status_code == 200
