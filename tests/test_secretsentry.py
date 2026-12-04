import json
import os

import pytest
from fastapi.testclient import TestClient

from secretsentry.detector import detect
from secretsentry.pipeline import run_scan
from secretsentry.scorer import ScoreInput, blast_radius
from secretsentry.storage import Store
from secretsentry.validator import RegistryValidator

# Built at runtime so no realistic secret literals sit in the repo.
AWS = "AKIA" + "QWERTYUIOPASDFGH"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
DB = "postgres://admin:S3cr3tPw0rd@db.internal:5432/prod"


def test_detects_real_secrets():
    text = f'aws = "{AWS}"\ntoken = {GH}\nurl = "{DB}"\n'
    rules = {m.rule_id for m in detect(text, "app/config.py")}
    assert {"aws-access-key", "github-token", "database-url"} <= rules


def test_filters_false_positives():
    assert detect("AWS_KEY=AKIAIOSFODNN7EXAMPLE", "a.py") == []                 # documented example key
    assert detect('password = "changeme_please"', "a.py") == []                  # placeholder
    assert detect('api_key = "${API_KEY_FROM_ENV}"', "a.py") == []               # template var
    assert detect('password = "aaaaaaaaaa"', "a.py") == []                       # low entropy


def test_test_paths_lower_confidence():
    prod = detect(f'secret = "{GH}"', "src/app.py")[0].confidence
    test = detect(f'secret = "{GH}"', "tests/app.py")[0].confidence
    assert test < prod


def test_masking_never_exposes_full_secret():
    m = detect(f"x = {GH}", "a.py")[0]
    assert GH not in m.masked and m.masked.startswith("ghp_")


def test_scoring_orders_by_exploitability():
    live_admin = blast_radius(ScoreInput(0.9, "active", 1.0, 3, 2))[0]
    live_narrow = blast_radius(ScoreInput(0.9, "active", 0.2, 1, 1))[0]
    unknown = blast_radius(ScoreInput(0.9, "unknown", 0.5, 1, 1))[0]
    revoked = blast_radius(ScoreInput(0.9, "revoked", 0.5, 1, 1))[0]
    assert live_admin > live_narrow > unknown > revoked
    assert blast_radius(ScoreInput(0.9, "active", 1.0, 3, 2))[1] == "critical"
    assert blast_radius(ScoreInput(0.9, "revoked", 1.0, 1, 1))[1] == "low"


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text(f'KEY = "{AWS}"\n')
    (tmp_path / "deploy.sh").write_text(f"export AWS_ACCESS_KEY_ID={AWS}\n")   # same secret, 2nd location
    (tmp_path / "src" / "b.py").write_text(f'TOKEN = "{GH}"\n')
    (tmp_path / "README.md").write_text("key: AKIAIOSFODNN7EXAMPLE\n")
    return tmp_path


def test_pipeline_dedupes_validates_and_scores(repo, tmp_path):
    import hashlib
    fp = hashlib.sha256(AWS.encode()).hexdigest()
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps({fp: {"status": "active", "scope": 1.0, "detail": "simulated admin"}}))
    store = Store(":memory:")
    res = run_scan(store, str(repo), include_history=False, validator=RegistryValidator(str(reg)))
    assert res["new_findings"] == 2                      # AWS key deduped across 2 files
    f = store.rows("SELECT * FROM findings ORDER BY score DESC")
    assert f[0]["service"] == "AWS" and f[0]["status"] == "active" and f[0]["severity"] in ("critical", "high")
    assert f[0]["score"] > f[1]["score"]
    assert store.rows("SELECT COUNT(*) n FROM locations WHERE finding_id=?", (f[0]["id"],))[0]["n"] == 2
    types = [e["type"] for e in store.rows("SELECT type FROM events WHERE finding_id=?", (f[0]["id"],))]
    assert "first_exposure" in types and "validated" in types
    # raw secret is never persisted
    dump = json.dumps(store.rows("SELECT * FROM findings") + store.rows("SELECT * FROM locations"))
    assert AWS not in dump and GH not in dump


def test_rescan_is_idempotent_and_detects_rotation(repo, tmp_path):
    import hashlib
    fp = hashlib.sha256(AWS.encode()).hexdigest()
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps({fp: {"status": "active", "scope": 1.0}}))
    store = Store(":memory:")
    run_scan(store, str(repo), False, validator=RegistryValidator(str(reg)))
    reg.write_text(json.dumps({fp: {"status": "revoked", "scope": 0.0}}))
    res = run_scan(store, str(repo), False, validator=RegistryValidator(str(reg)))
    assert res["new_findings"] == 0
    assert store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] == 2
    f = store.rows("SELECT * FROM findings WHERE service='AWS'")[0]
    assert f["status"] == "revoked" and f["severity"] == "low"
    assert "rotated" in [e["type"] for e in store.rows("SELECT type FROM events WHERE finding_id=?", (f["id"],))]


def test_api_flow_and_path_restriction(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETSENTRY_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SECRETSENTRY_SCAN_ROOTS", str(repo))
    import importlib
    import secretsentry.api as api
    api = importlib.reload(api)
    c = TestClient(api.app)
    assert c.post("/scans", json={"path": str(repo)}).status_code == 401       # scans require sign-in
    assert c.post("/auth/signup", json={"email": "t@example.com", "password": "password123"}).status_code == 201
    assert c.post("/scans", json={"path": str(tmp_path.parent)}).status_code == 403
    sid = c.post("/scans", json={"path": str(repo), "include_history": False}).json()["scan_id"]
    assert c.get(f"/scans/{sid}").json()["status"] == "done"   # TestClient runs background tasks
    fs = c.get("/findings").json()
    assert len(fs) == 2
    assert c.get(f"/findings/{fs[0]['id']}").json()["timeline"]
    assert c.post(f"/findings/{fs[0]['id']}/remediate").json()["ok"]
    assert len(c.get("/findings").json()) == 1
    assert "SecretSentry" in c.get("/").text


def test_cli_fail_on_gates_the_build(tmp_path):
    """The --fail-on exit code is what makes SecretSentry a CI gate / pre-commit hook."""
    from secretsentry.__main__ import main
    clean = tmp_path / "clean"; clean.mkdir(); (clean / "app.py").write_text("print('hi')\n")
    dirty = tmp_path / "dirty"; dirty.mkdir(); (dirty / "deploy.env").write_text(f"AWS_ACCESS_KEY_ID={AWS}\n")
    base = ["scan", "--kind", "devops", "--no-history"]
    assert main([*base, str(clean), "--fail-on", "medium", "--db", str(tmp_path / "a.db")]) == 0   # clean -> pass
    assert main([*base, str(dirty), "--fail-on", "medium", "--db", str(tmp_path / "b.db")]) == 1   # leak -> block
    assert main([*base, str(dirty), "--db", str(tmp_path / "c.db")]) == 0                          # no --fail-on -> never blocks


def test_migrates_pre_multitenant_global_unique(tmp_path):
    """An old DB had a GLOBAL fingerprint UNIQUE; opening it must rebuild to per-user uniqueness."""
    import sqlite3
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE findings(id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, rule_id TEXT,"
        " service TEXT, masked TEXT, criticality REAL, confidence REAL, status TEXT DEFAULT 'unknown',"
        " scope REAL DEFAULT 0.5, validation_detail TEXT DEFAULT '', score REAL DEFAULT 0,"
        " severity TEXT DEFAULT 'low', state TEXT DEFAULT 'open', first_seen REAL, last_seen REAL);")
    con.execute("INSERT INTO findings(fingerprint, service) VALUES('abc', 'AWS')")
    con.commit(); con.close()

    s = Store(str(db))
    s.q("INSERT INTO findings(user_id, fingerprint, service) VALUES(2, 'abc', 'AWS')")   # same secret, another user: now allowed
    assert len(s.rows("SELECT * FROM findings WHERE fingerprint='abc'")) == 2
    assert s.rows("SELECT user_id FROM findings WHERE id=1")[0]["user_id"] == 1          # original kept, owned by user 1
