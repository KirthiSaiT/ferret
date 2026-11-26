"""Read-only validators (Stripe, Slack) against fake provider servers.

Mirrors the fake-HTTP-server pattern in test_registry.py: no real network, no real
credentials. Each test asserts the validator classifies a live key as active, a
rolled key as revoked, and never touches a rule it does not own.
"""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secretsentry.validator import (ChainValidator, RegistryValidator, SlackTokenValidator,
                                     StripeKeyValidator, default_validator)

STRIPE_LIVE = "sk_live_" + "a" * 24
STRIPE_RESTRICTED = "rk_live_" + "b" * 24
STRIPE_DEAD = "sk_live_" + "c" * 24
SLACK_GOOD = "xoxb-" + "1" * 20
SLACK_USER = "xoxp-" + "2" * 20
SLACK_DEAD = "xoxb-" + "9" * 20


class FakeProvider(BaseHTTPRequestHandler):
    def _json(self, code, body):
        b = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/v1/balance":                    # Stripe: basic auth, key as username
            auth = self.headers.get("Authorization", "")
            user = ""
            if auth.startswith("Basic "):
                user = base64.b64decode(auth[6:]).decode().split(":")[0]
            if user in (STRIPE_LIVE, STRIPE_RESTRICTED):
                return self._json(200, {"object": "balance", "available": []})
            return self._json(401, {"error": {"type": "invalid_request_error"}})
        self.send_response(404); self.end_headers()

    def do_POST(self):
        if self.path == "/api/auth.test":                 # Slack: bearer token
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if tok in (SLACK_GOOD, SLACK_USER):
                return self._json(200, {"ok": True, "team": "Acme", "user": "bot"})
            return self._json(200, {"ok": False, "error": "invalid_auth"})
        self.send_response(404); self.end_headers()

    def log_message(self, *a): pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), FakeProvider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_stripe_live_key_is_active_full_reach(server):
    v = StripeKeyValidator(base=server).validate("stripe-live-key", STRIPE_LIVE, "fp")
    assert v.status == "active" and v.scope == 1.0 and "full key" in v.detail


def test_stripe_restricted_key_is_active_lower_reach(server):
    v = StripeKeyValidator(base=server).validate("stripe-live-key", STRIPE_RESTRICTED, "fp")
    assert v.status == "active" and v.scope == 0.6


def test_stripe_rolled_key_is_revoked(server):
    v = StripeKeyValidator(base=server).validate("stripe-live-key", STRIPE_DEAD, "fp")
    assert v.status == "revoked" and v.scope == 0.0


def test_stripe_ignores_other_rules(server):
    assert StripeKeyValidator(base=server).validate("github-token", STRIPE_LIVE, "fp").status == "unknown"


def test_slack_live_token_is_active(server):
    v = SlackTokenValidator(base=server).validate("slack-token", SLACK_GOOD, "fp")
    assert v.status == "active" and "Acme" in v.detail


def test_slack_user_token_has_higher_reach(server):
    bot = SlackTokenValidator(base=server).validate("slack-token", SLACK_GOOD, "fp")
    usr = SlackTokenValidator(base=server).validate("slack-token", SLACK_USER, "fp")
    assert usr.scope > bot.scope


def test_slack_dead_token_is_revoked(server):
    v = SlackTokenValidator(base=server).validate("slack-token", SLACK_DEAD, "fp")
    assert v.status == "revoked"


def test_network_failure_never_raises():
    # nothing listening on this port: the validator must return unknown, not crash
    v = StripeKeyValidator(base="http://127.0.0.1:1").validate("stripe-live-key", STRIPE_LIVE, "fp")
    assert v.status == "unknown"


def test_default_validator_is_offline_unless_enabled(monkeypatch):
    monkeypatch.delenv("SECRETSENTRY_LIVE_VALIDATION", raising=False)
    monkeypatch.delenv("SECRETSENTRY_REGISTRY", raising=False)
    chain = default_validator()
    assert isinstance(chain, ChainValidator)
    assert [type(v) for v in chain.validators] == [RegistryValidator]


def test_live_validation_adds_providers(monkeypatch):
    monkeypatch.setenv("SECRETSENTRY_LIVE_VALIDATION", "1")
    monkeypatch.delenv("SECRETSENTRY_REGISTRY", raising=False)
    kinds = {type(v).__name__ for v in default_validator().validators}
    assert {"GitHubTokenValidator", "StripeKeyValidator", "SlackTokenValidator"} <= kinds
