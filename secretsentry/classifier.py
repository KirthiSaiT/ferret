"""Stage-2 ML classifier: dependency-free logistic regression over hand-built features.

Deliberately small and inspectable (weights live in model.json) so the contribution
can be explained and audited in the report. Trained by `python -m secretsentry.train`.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

from .detector import (LOW_VALUE_PATHS, PLACEHOLDER_HINTS, RULES, shannon_entropy)

MODEL_PATH = Path(__file__).parent / "model.json"
RULE_IDS = [r[0] for r in RULES]
ENV_REF = re.compile(r"(?i)(os\.environ|getenv|process\.env|System\.getenv|ENV\[|vault|secretsmanager|ssm:)")
TEST_PREFIX = re.compile(r"(?i)^(test|fake|mock|dummy|example|sample|demo)[_\-.]")
WEAK_WORDS = re.compile(r"(?i)(password|passwd|admin|letmein|qwerty|welcome|secret|12345|iloveyou|changeit)")
UUID = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX = re.compile(r"(?i)^[0-9a-f]{32,}$")
SECRET_NAME_REF = re.compile(r"^[a-z0-9_\-]+(/[a-z0-9_\-]+)+$")   # e.g. prod/db-credentials
SEQUENTIAL = re.compile(r"(?i)(abcd|1234|qwer|aaaa|0000)")

IDENT = re.compile(r"^[A-Za-z_][A-Za-z_.\->:]*$")              # no digits: foo, dns01-less names, a.b.c
CODE_EXT = re.compile(r"(?i)\.(go|py|js|jsx|ts|tsx|java|kt|cs|rb|php|c|cc|cpp|h|hpp|rs|swift|scala|m)$")

FEATURES = (["entropy", "length", "upper", "lower", "digit", "symbol", "digit_ratio", "unique_ratio",
             "is_uuid", "is_hex", "is_path_ref", "placeholder_secret", "placeholder_line", "test_prefix",
             "env_ref_line", "low_value_path", "weak_word", "sequential",
             "identifier_like", "camel_humps", "call_follows", "code_file"] + [f"rule:{r}" for r in RULE_IDS])

_HUMP = re.compile(r"[a-z0-9][A-Z]")


def features(rule_id: str, secret: str, line: str, path: str) -> list[float]:
    n = max(len(secret), 1)
    f = {
        "entropy": shannon_entropy(secret) / 6.0,
        "length": min(len(secret), 64) / 64.0,
        "upper": float(any(c.isupper() for c in secret)),
        "lower": float(any(c.islower() for c in secret)),
        "digit": float(any(c.isdigit() for c in secret)),
        "symbol": float(any(not c.isalnum() for c in secret)),
        "digit_ratio": sum(c.isdigit() for c in secret) / n,
        "unique_ratio": len(set(secret)) / n,
        "is_uuid": float(bool(UUID.match(secret))),
        "is_hex": float(bool(HEX.match(secret))),
        "is_path_ref": float(bool(SECRET_NAME_REF.match(secret))),
        "placeholder_secret": float(bool(PLACEHOLDER_HINTS.search(secret))),
        "placeholder_line": float(bool(PLACEHOLDER_HINTS.search(line))),
        "test_prefix": float(bool(TEST_PREFIX.search(secret))),
        "env_ref_line": float(bool(ENV_REF.search(line))),
        "low_value_path": float(bool(path and LOW_VALUE_PATHS.search(path))),
        "weak_word": float(bool(WEAK_WORDS.search(secret))),
        "sequential": float(bool(SEQUENTIAL.search(secret))),
        # code-vs-secret signals: `authZone = dns01.UnFqdn(authZone)`, `apiKey: correctAPIKey,`
        "identifier_like": float(bool(IDENT.match(secret))),
        "camel_humps": min(len(_HUMP.findall(secret)), 4) / 4.0,
        "call_follows": float(line.find(secret) >= 0 and line[line.find(secret) + len(secret):line.find(secret) + len(secret) + 1] == "("),
        "code_file": float(bool(path and CODE_EXT.search(path))),
    }
    f.update({f"rule:{r}": float(r == rule_id) for r in RULE_IDS})
    return [f[k] for k in FEATURES]


def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


class Model:
    def __init__(self, weights: list[float], bias: float, meta: dict | None = None):
        self.w, self.b, self.meta = weights, bias, meta or {}

    def predict_x(self, x: list[float]) -> float:
        return _sigmoid(sum(wi * xi for wi, xi in zip(self.w, x)) + self.b)

    def predict(self, rule_id, secret, line, path) -> float:
        return self.predict_x(features(rule_id, secret, line, path))

    def save(self, path: Path = MODEL_PATH):
        path.write_text(json.dumps({"features": FEATURES, "weights": self.w, "bias": self.b, "meta": self.meta},
                                   indent=1), encoding="utf-8")


def train(X: list[list[float]], y: list[int], epochs: int = 400, lr: float = 0.5, l2: float = 1e-3) -> Model:
    """Full-batch gradient descent, deterministic."""
    d, n = len(X[0]), len(X)
    w, b = [0.0] * d, 0.0
    for _ in range(epochs):
        gw, gb = [0.0] * d, 0.0
        for xi, yi in zip(X, y):
            err = _sigmoid(sum(a * c for a, c in zip(w, xi)) + b) - yi
            gb += err
            for j in range(d):
                gw[j] += err * xi[j]
        w = [wj - lr * (g / n + l2 * wj) for wj, g in zip(w, gw)]
        b -= lr * gb / n
    return Model(w, b)


@lru_cache(maxsize=1)
def load_model() -> Model | None:
    if not MODEL_PATH.exists():
        return None
    d = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    if d["features"] != FEATURES:   # stale model after a feature change: fall back safely
        return None
    return Model(d["weights"], d["bias"], d.get("meta"))
