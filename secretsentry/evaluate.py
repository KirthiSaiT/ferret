"""Evaluation harness: synthetic labeled corpus -> precision / recall / FPR / F1 / MCC / latency.

Compares the rules-only baseline (stage 1) with the full two-stage detector.
Each sample is one snippet with a ground-truth label (contains a real-looking secret or not).
All secrets are randomly generated; none are real credentials.

Run: python -m secretsentry.evaluate --n 1000 --seed 1 [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import math
import random
import string
import time
import uuid
from dataclasses import dataclass

from .detector import detect

B62 = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits


@dataclass
class Sample:
    text: str
    path: str
    label: bool       # True = contains a genuine secret
    kind: str


def _r(rng, alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def _wrap(rng, name, value):
    """Place a value in a realistic config/code line."""
    return rng.choice([
        f'{name} = "{value}"', f"{name}: \"{value}\"", f'export {name}="{value}"',
        f'  "{name}": "{value}",', f"{name}='{value}'", f'config.{name} = "{value}";'])


def positive(rng) -> Sample:
    k = rng.choice(["aws", "github", "slack", "stripe", "google", "privkey", "dburl", "generic", "generic"])
    path = rng.choice(["src/app.py", "config/settings.yml", "deploy/run.sh", "lib/client.js", ".env", "infra/main.tf"])
    if k == "aws":
        return Sample(_wrap(rng, "AWS_ACCESS_KEY_ID", "AKIA" + _r(rng, UP, 16)), path, True, k)
    if k == "github":
        return Sample(_wrap(rng, "GITHUB_TOKEN", "ghp_" + _r(rng, B62, 36)), path, True, k)
    if k == "slack":
        return Sample(f"SLACK_TOKEN=xoxb-{_r(rng, string.digits, 11)}-{_r(rng, B62, 24)}", path, True, k)
    if k == "stripe":
        return Sample(_wrap(rng, "STRIPE_KEY", "sk_live_" + _r(rng, B62, 28)), path, True, k)
    if k == "google":
        return Sample(_wrap(rng, "MAPS_KEY", "AIza" + _r(rng, B62 + "_-", 35)), path, True, k)
    if k == "privkey":
        return Sample("-----BEGIN RSA PRIVATE KEY-----\n" + _r(rng, B62, 64), "certs/server.pem", True, k)
    if k == "dburl":
        return Sample(_wrap(rng, "DATABASE_URL",
                            f"postgres://svc_{_r(rng, string.ascii_lowercase, 5)}:{_r(rng, B62, 14)}@10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}:5432/app"),
                      path, True, k)
    name = rng.choice(["api_key", "client_secret", "auth_token", "db_password", "secret_key"])
    return Sample(_wrap(rng, name, _r(rng, B62 + "!@#%^&*", rng.randint(16, 32))), path, True, "generic")


def negative(rng) -> Sample:
    k = rng.choice(["placeholder", "envref", "template", "uuid", "doc_example", "test_fixture",
                    "plain_code", "hash_digest", "weak_default", "lorem"])
    if k == "placeholder":
        v = rng.choice(["changeme", "your_api_key_here", "<API_KEY>", "xxxxxxxxxxxx", "REPLACE_ME_PLEASE", "dummy_secret_value"])
        return Sample(_wrap(rng, rng.choice(["api_key", "password", "secret"]), v), "src/app.py", False, k)
    if k == "envref":
        return Sample(f'password = os.environ["{rng.choice(["DB_PASS", "API_TOKEN"])}"]', "src/db.py", False, k)
    if k == "template":
        return Sample(_wrap(rng, "api_key", "${" + rng.choice(["API_KEY", "VAULT_SECRET"]) + "}"), "deploy/app.yml", False, k)
    if k == "uuid":
        return Sample(f'request_id = "{uuid.UUID(int=rng.getrandbits(128))}"', "src/trace.py", False, k)
    if k == "doc_example":
        return Sample("Set AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE in your shell", "docs/setup.md", False, k)
    if k == "test_fixture":
        return Sample(_wrap(rng, "api_key", "test_" + _r(rng, B62, 20)), "tests/fixtures/data.py", False, k)
    if k == "plain_code":
        return Sample(f"def get_user_{_r(rng, string.ascii_lowercase, 5)}(id): return db.query(id)", "src/users.py", False, k)
    if k == "hash_digest":
        return Sample(f'checksum = "{_r(rng, "0123456789abcdef", 64)}"', "src/build.py", False, k)
    if k == "weak_default":
        return Sample(_wrap(rng, "password", rng.choice(["password123", "admin12345", "letmein1234"])), "src/dev.py", False, k)
    return Sample("# TODO: rotate the token before release, see wiki for the secret policy", "README.md", False, k)


def build_corpus(n: int, seed: int, pos_ratio: float = 0.4) -> list[Sample]:
    rng = random.Random(seed)
    return [positive(rng) if rng.random() < pos_ratio else negative(rng) for _ in range(n)]


# ---- Held-out set: shapes the classifier was never trained on --------------------------------
def heldout_positive(rng) -> Sample:
    k = rng.choice(["jwt_secret", "b64_secret", "mysql", "mongo", "redis", "aws_secret", "privkey_ec"])
    path = rng.choice(["server/auth.ts", "charts/values.yaml", "scripts/seed.rb", "app/settings.toml"])
    if k == "jwt_secret":
        return Sample(_wrap(rng, rng.choice(["jwt_secret", "SESSION_SECRET", "private_token"]), _r(rng, B62, 40)), path, True, k)
    if k == "b64_secret":
        return Sample(_wrap(rng, "auth_key", _r(rng, B62 + "+/", 43) + "="), path, True, k)
    if k == "mysql":
        return Sample(_wrap(rng, "DB", f"mysql://root:{_r(rng, B62, 16)}@db-{rng.randint(1, 9)}.prod.internal/shop"), path, True, k)
    if k == "mongo":
        return Sample(_wrap(rng, "MONGO_URI", f"mongodb+srv://app:{_r(rng, B62, 18)}@cluster0.{_r(rng, string.ascii_lowercase, 5)}.mongodb.net/db"), path, True, k)
    if k == "redis":
        return Sample(_wrap(rng, "REDIS_URL", f"redis://default:{_r(rng, B62, 20)}@cache.prod.internal:6379"), path, True, k)
    if k == "aws_secret":
        return Sample(_wrap(rng, "aws_secret_access_key", _r(rng, B62 + "/+", 40)), path, True, k)
    return Sample("-----BEGIN EC PRIVATE KEY-----\n" + _r(rng, B62, 60), "keys/signing.pem", True, k)


def heldout_negative(rng) -> Sample:
    k = rng.choice(["git_sha", "version", "secret_name_ref", "field_name", "css_var", "b64_image",
                    "url_nocreds", "jwt_sample_doc", "bearer_word", "redis_noauth"])
    if k == "git_sha":
        return Sample(f'secret_hash = "{_r(rng, "0123456789abcdef", 40)}"', "src/release.py", False, k)
    if k == "version":
        return Sample(f'auth_version = "v{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 99)}-release"', "src/meta.py", False, k)
    if k == "secret_name_ref":
        return Sample(_wrap(rng, "db_password_secret", f"prod/{_r(rng, string.ascii_lowercase, 6)}/db-credentials"), "infra/vars.tf", False, k)
    if k == "field_name":
        return Sample(_wrap(rng, "password_field", rng.choice(["password_confirmation", "current_password", "new_password_input"])), "app/forms.py", False, k)
    if k == "css_var":
        return Sample(f'--auth-token-color: "#{_r(rng, "0123456789abcdef", 6)}";', "static/theme.css", False, k)
    if k == "b64_image":
        return Sample(f'auth_icon = "data:image/png;base64,{_r(rng, B62, 24)}"', "static/ui.js", False, k)
    if k == "url_nocreds":
        return Sample(_wrap(rng, "auth_endpoint", f"https://login.example.com/oauth/{_r(rng, string.ascii_lowercase, 8)}"), "src/oauth.py", False, k)
    if k == "jwt_sample_doc":
        return Sample(f'Authorization example: token = "eyJhbGciOiJIUzI1NiJ9.example.sample_{_r(rng, B62, 6)}"', "docs/api.md", False, k)
    if k == "bearer_word":
        return Sample(_wrap(rng, "token_type", "Bearer_token_type"), "src/oauth.py", False, k)
    return Sample(f'redis_url = "redis://localhost:6379/{rng.randint(0, 9)}"  # no auth, dev only', "src/dev.py", False, k)


def build_heldout_corpus(n: int, seed: int, pos_ratio: float = 0.4) -> list[Sample]:
    rng = random.Random(seed)
    return [heldout_positive(rng) if rng.random() < pos_ratio else heldout_negative(rng) for _ in range(n)]


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    div = lambda a, b: a / b if b else 0.0
    p, r = div(tp, tp + fp), div(tp, tp + fn)
    mcc_den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "fpr": round(div(fp, fp + tn), 4), "f1": round(div(2 * p * r, p + r), 4),
            "mcc": round(div(tp * tn - fp * fn, mcc_den), 4)}


def evaluate(corpus: list[Sample], mode: str) -> dict:
    tp = fp = tn = fn = 0
    misses: dict[str, int] = {}
    false_alarms: dict[str, int] = {}
    lat = []
    for s in corpus:
        t0 = time.perf_counter()
        hit = bool(detect(s.text, s.path, mode))
        lat.append((time.perf_counter() - t0) * 1000)
        if s.label and hit:
            tp += 1
        elif s.label:
            fn += 1
            misses[s.kind] = misses.get(s.kind, 0) + 1
        elif hit:
            fp += 1
            false_alarms[s.kind] = false_alarms.get(s.kind, 0) + 1
        else:
            tn += 1
    lat.sort()
    out = metrics(tp, fp, tn, fn)
    out.update(latency_ms_p50=round(lat[len(lat) // 2], 4), latency_ms_p95=round(lat[int(len(lat) * 0.95)], 4),
               missed_by_kind=misses, false_alarms_by_kind=false_alarms)
    return out


MODES = {"rules_only": "none", "heuristic": "heuristic", "ml": "ml"}


def run(n: int = 1000, seed: int = 1) -> dict:
    sets = {"in_distribution": build_corpus(n, seed), "held_out": build_heldout_corpus(n, seed + 1)}
    out = {"n": n, "seed": seed}
    for set_name, corpus in sets.items():
        out[set_name] = {"positives": sum(s.label for s in corpus)}
        for label, mode in MODES.items():
            if mode == "ml":
                from .classifier import load_model
                if load_model() is None:
                    continue
            out[set_name][label] = evaluate(corpus, mode)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json")
    a = ap.parse_args()
    res = run(a.n, a.seed)
    cols = ["precision", "recall", "fpr", "f1", "mcc", "latency_ms_p50"]
    for set_name in ("in_distribution", "held_out"):
        s = res[set_name]
        print(f"\n== {set_name}: {res['n']} samples ({s['positives']} positive), seed {res['seed']}")
        print(f"{'detector':<14}" + "".join(f"{c:>16}" for c in cols))
        for name in MODES:
            if name in s:
                print(f"{name:<14}" + "".join(f"{s[name][c]:>16}" for c in cols))
        for name in MODES:
            if name in s:
                print(f"  {name}: missed={s[name]['missed_by_kind']} false_alarms={s[name]['false_alarms_by_kind']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)


if __name__ == "__main__":
    main()
