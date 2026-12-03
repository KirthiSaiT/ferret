"""User-added connections to third-party accounts (Slack, container registry, GitHub).

A connection lets a user scan their OWN account without the operator configuring
server environment variables. The credential is validated read-only, encrypted at
rest (crypto.py) and never returned to the client — only a masked preview. A scan
references a connection by id, and creds_for() hands its decrypted credentials to
the connector for that one run (connectors.use_credentials).
"""
from __future__ import annotations

import base64
import time
import urllib.error
import urllib.request

from . import crypto
from .validator import GitHubTokenValidator, SlackTokenValidator

TYPES = {"slack", "registry", "github"}
# the connector kind a connection of each type can scan (github connections validate
# access but there is no github-history connector yet, so they are not scannable)
KIND_FOR = {"slack": "slack-live", "registry": "registry", "github": None}

# fields the client may see — never secret_enc or the plaintext secret
PUBLIC = ("id", "type", "label", "host", "username", "masked", "status", "detail", "created", "last_used")


def _mask(s: str) -> str:
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * min(len(s) - 8, 8)}{s[-4:]}"


def public(row: dict) -> dict:
    return {k: row[k] for k in PUBLIC}


def validate(type_: str, host: str, username: str, secret: str, *, slack_base=None, github_base=None) -> tuple[str, str]:
    """Read-only check that the credential works. Returns (status, detail)."""
    if type_ == "slack":
        v = (SlackTokenValidator(slack_base) if slack_base else SlackTokenValidator()).validate("slack-token", secret, "")
        return (v.status if v.status != "unknown" else "unknown"), v.detail
    if type_ == "github":
        v = (GitHubTokenValidator(github_base) if github_base else GitHubTokenValidator()).validate("github-token", secret, "")
        return v.status, v.detail
    if type_ == "registry":
        return _registry_check(host, username, secret)
    return "unknown", ""


def _registry_check(host: str, username: str, secret: str) -> tuple[str, str]:
    if not host:
        return "unknown", "no host given"
    local = host.split(":")[0] in ("localhost", "127.0.0.1")
    url = f"{'http' if local else 'https'}://{host}/v2/"
    headers = {"User-Agent": "secretsentry-validator"}
    if username and secret:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{username}:{secret}".encode()).decode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=10) as r:
            r.read(1)
            return "active", "registry: /v2/ reachable"
    except urllib.error.HTTPError as e:
        return ("invalid", "registry: HTTP 401 (bad credentials)") if e.code == 401 else ("unknown", f"registry: HTTP {e.code}")
    except Exception as e:
        return "unknown", f"registry: {type(e).__name__}"


def create(store, type_: str, label: str, secret: str, host: str = "", username: str = "", *, user_id: int = 1, **val_kw) -> dict:
    if type_ not in TYPES:
        raise ValueError(f"unknown connection type {type_!r}; choose from {sorted(TYPES)}")
    if not secret:
        raise ValueError("a credential is required")
    status, detail = validate(type_, host, username, secret, **val_kw)
    now = time.time()
    cid = store.q(
        "INSERT INTO connections(user_id, type, label, host, username, secret_enc, masked, status, detail, created, last_used)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (user_id, type_, label or type_, host, username, crypto.encrypt(secret), _mask(secret), status, detail, now, now)).lastrowid
    return public(store.rows("SELECT * FROM connections WHERE id=?", (cid,))[0])


def listing(store, user_id: int = 1) -> list[dict]:
    return [public(r) for r in store.rows("SELECT * FROM connections WHERE user_id=? ORDER BY id DESC", (user_id,))]


def get(store, cid: int, user_id: int = 1) -> dict | None:
    rows = store.rows("SELECT * FROM connections WHERE id=? AND user_id=?", (cid, user_id))
    return public(rows[0]) if rows else None


def retest(store, cid: int, user_id: int = 1) -> dict | None:
    rows = store.rows("SELECT * FROM connections WHERE id=? AND user_id=?", (cid, user_id))
    if not rows:
        return None
    r = rows[0]
    status, detail = validate(r["type"], r["host"], r["username"], crypto.decrypt(r["secret_enc"]))
    store.q("UPDATE connections SET status=?, detail=? WHERE id=?", (status, detail, cid))
    return public(store.rows("SELECT * FROM connections WHERE id=?", (cid,))[0])


def creds_for(store, cid: int, user_id: int = 1) -> tuple[str | None, dict] | None:
    """(connector kind, creds dict) for a scan using this connection, or None if unknown or not the user's."""
    rows = store.rows("SELECT * FROM connections WHERE id=? AND user_id=?", (cid, user_id))
    if not rows:
        return None
    r = rows[0]
    secret = crypto.decrypt(r["secret_enc"])
    store.q("UPDATE connections SET last_used=? WHERE id=?", (time.time(), cid))
    if r["type"] == "slack":
        return "slack-live", {"SECRETSENTRY_SLACK_TOKEN": secret}
    if r["type"] == "registry":
        return "registry", {"SECRETSENTRY_REGISTRY_USER": r["username"], "SECRETSENTRY_REGISTRY_PASSWORD": secret}
    return KIND_FOR.get(r["type"]), {}


def delete(store, cid: int, user_id: int = 1) -> bool:
    existed = bool(store.rows("SELECT 1 FROM connections WHERE id=? AND user_id=?", (cid, user_id)))
    store.q("DELETE FROM connections WHERE id=? AND user_id=?", (cid, user_id))
    return existed
