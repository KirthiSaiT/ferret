"""Read-only secret validation.

Validators only ever perform read-only checks and only run against credentials
you are authorised to test. Live network validation is OFF unless
SECRETSENTRY_LIVE_VALIDATION=1. The default is offline: a registry file of
simulated/test credentials (fingerprint -> status/scope) for controlled evaluation.

When live validation is on, the chain probes each provider with a single,
read-only call that only identifies the credential and its reach:
  - GitHub  GET /user                 (scopes from X-OAuth-Scopes)
  - Stripe  GET /v1/balance           (sk_live/rk_live; 401 => revoked)
  - Slack   POST /api/auth.test       (xox* tokens; {ok:false} => revoked)
Every call is read-only and never mutates the account. AWS GetCallerIdentity is
intentionally NOT here: it needs the access-key *and* secret-key pair, which this
one-secret-at-a-time interface cannot supply, so it would be unverifiable.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

GITHUB_API = os.environ.get("SECRETSENTRY_GITHUB_API", "https://api.github.com")
STRIPE_API = os.environ.get("SECRETSENTRY_STRIPE_API", "https://api.stripe.com")
SLACK_API = os.environ.get("SECRETSENTRY_SLACK_API", "https://slack.com")
_TIMEOUT = 10


@dataclass
class Validation:
    status: str = "unknown"      # active | revoked | unknown
    scope: float = 0.5           # 0-1
    detail: str = ""


class Validator:
    def validate(self, rule_id: str, secret: str, fingerprint: str) -> Validation:
        raise NotImplementedError


class RegistryValidator(Validator):
    """Looks up simulated credentials: {"<sha256 fingerprint>": {"status":..,"scope":..,"detail":..}}"""

    def __init__(self, path: str | None):
        self.table: dict = {}
        if path and Path(path).exists():
            self.table = json.loads(Path(path).read_text(encoding="utf-8"))

    def validate(self, rule_id, secret, fingerprint):
        e = self.table.get(fingerprint)
        if not e:
            return Validation()
        return Validation(e.get("status", "unknown"), float(e.get("scope", 0.5)), e.get("detail", "registry"))


def _get(url: str, headers: dict, data: bytes | None = None):
    req = urllib.request.Request(url, headers=headers, data=data)
    return urllib.request.urlopen(req, timeout=_TIMEOUT)


class GitHubTokenValidator(Validator):
    """GET /user with the token (read-only). Scope derived from X-OAuth-Scopes."""
    HIGH = {"repo", "admin:org", "delete_repo", "workflow", "admin:repo_hook"}

    def __init__(self, base: str = GITHUB_API):
        self.base = base.rstrip("/")

    def validate(self, rule_id, secret, fingerprint):
        if rule_id != "github-token":
            return Validation()
        try:
            with _get(f"{self.base}/user", {"Authorization": f"Bearer {secret}",
                                            "User-Agent": "secretsentry-validator"}) as r:
                scopes = {s.strip() for s in (r.headers.get("X-OAuth-Scopes") or "").split(",") if s.strip()}
                scope = 1.0 if scopes & self.HIGH else (0.5 if scopes else 0.3)
                return Validation("active", scope, f"github: scopes={sorted(scopes)}")
        except urllib.error.HTTPError as e:
            return Validation("revoked", 0.0, "github: HTTP 401") if e.code == 401 else Validation(detail=f"github: HTTP {e.code}")
        except Exception as e:  # network failure must never crash the pipeline
            return Validation(detail=f"github: error {type(e).__name__}")


class StripeKeyValidator(Validator):
    """GET /v1/balance with the key as HTTP basic-auth username (read-only).

    A 200 means the key is live; 401 means it has been rolled. A full secret key
    (sk_live_...) reaches the whole account, a restricted key (rk_live_...) less.
    """

    def __init__(self, base: str = STRIPE_API):
        self.base = base.rstrip("/")

    def validate(self, rule_id, secret, fingerprint):
        if rule_id != "stripe-live-key":
            return Validation()
        # Stripe uses HTTP basic auth with the secret key as the username and no password.
        try:
            with _get(f"{self.base}/v1/balance",
                      {"Authorization": "Basic " + _b64(f"{secret}:"),
                       "User-Agent": "secretsentry-validator"}) as r:
                r.read(1)  # read-only; we only care that the call was authorised
                reach = 1.0 if secret.startswith("sk_live_") else 0.6
                kind = "full key" if secret.startswith("sk_live_") else "restricted key"
                return Validation("active", reach, f"stripe: live {kind}")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return Validation("revoked", 0.0, "stripe: HTTP 401")
            return Validation(detail=f"stripe: HTTP {e.code}")
        except Exception as e:
            return Validation(detail=f"stripe: error {type(e).__name__}")


class SlackTokenValidator(Validator):
    """POST /api/auth.test with the token (read-only). {ok:false} means it is dead."""

    def __init__(self, base: str = SLACK_API):
        self.base = base.rstrip("/")

    def validate(self, rule_id, secret, fingerprint):
        if rule_id != "slack-token":
            return Validation()
        try:
            with _get(f"{self.base}/api/auth.test",
                      {"Authorization": f"Bearer {secret}", "Content-Type": "application/x-www-form-urlencoded",
                       "User-Agent": "secretsentry-validator"}, data=b"") as r:
                body = json.loads(r.read().decode("utf-8", "replace") or "{}")
                if not body.get("ok"):
                    return Validation("revoked", 0.0, f"slack: {body.get('error', 'not ok')}")
                # xoxp (user) and admin tokens reach more than a single-scope bot token.
                reach = 0.9 if secret.startswith(("xoxp-", "xoxa-", "xoxr-")) else 0.6
                return Validation("active", reach, f"slack: team={body.get('team', '?')}")
        except urllib.error.HTTPError as e:
            return Validation(detail=f"slack: HTTP {e.code}")
        except Exception as e:
            return Validation(detail=f"slack: error {type(e).__name__}")


class ChainValidator(Validator):
    def __init__(self, validators: list[Validator]):
        self.validators = validators

    def validate(self, rule_id, secret, fingerprint):
        for v in self.validators:
            r = v.validate(rule_id, secret, fingerprint)
            if r.status != "unknown":
                return r
        return Validation()


def _b64(s: str) -> str:
    import base64
    return base64.b64encode(s.encode()).decode()


def default_validator() -> Validator:
    chain: list[Validator] = [RegistryValidator(os.environ.get("SECRETSENTRY_REGISTRY"))]
    if os.environ.get("SECRETSENTRY_LIVE_VALIDATION") == "1":
        chain += [GitHubTokenValidator(), StripeKeyValidator(), SlackTokenValidator()]
    return ChainValidator(chain)
