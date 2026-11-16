"""Read-only secret validation.

Validators only ever perform read-only checks and only run against credentials
you are authorised to test. Live network validation is OFF unless
SECRETSENTRY_LIVE_VALIDATION=1. The default is offline: a registry file of
simulated/test credentials (fingerprint -> status/scope) for controlled evaluation.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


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


class GitHubTokenValidator(Validator):
    """GET /user with the token (read-only). Scope derived from X-OAuth-Scopes."""
    HIGH = {"repo", "admin:org", "delete_repo", "workflow", "admin:repo_hook"}

    def validate(self, rule_id, secret, fingerprint):
        if rule_id != "github-token":
            return Validation()
        req = urllib.request.Request("https://api.github.com/user", headers={
            "Authorization": f"Bearer {secret}", "User-Agent": "secretsentry-validator"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                scopes = {s.strip() for s in (r.headers.get("X-OAuth-Scopes") or "").split(",") if s.strip()}
                scope = 1.0 if scopes & self.HIGH else (0.5 if scopes else 0.3)
                return Validation("active", scope, f"scopes={sorted(scopes)}")
        except urllib.error.HTTPError as e:
            return Validation("revoked", 0.0, "HTTP 401") if e.code == 401 else Validation(detail=f"HTTP {e.code}")
        except Exception as e:  # network failure must never crash the pipeline
            return Validation(detail=f"error: {type(e).__name__}")


class ChainValidator(Validator):
    def __init__(self, validators: list[Validator]):
        self.validators = validators

    def validate(self, rule_id, secret, fingerprint):
        for v in self.validators:
            r = v.validate(rule_id, secret, fingerprint)
            if r.status != "unknown":
                return r
        return Validation()


def default_validator() -> Validator:
    chain: list[Validator] = [RegistryValidator(os.environ.get("SECRETSENTRY_REGISTRY"))]
    if os.environ.get("SECRETSENTRY_LIVE_VALIDATION") == "1":
        chain.append(GitHubTokenValidator())
    return ChainValidator(chain)
