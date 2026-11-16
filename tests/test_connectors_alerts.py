import io
import json
import shutil
import subprocess
import tarfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secretsentry import alerts
from secretsentry.__main__ import main as cli
from secretsentry.pipeline import run_scan
from secretsentry.storage import Store
from secretsentry.validator import Validation, Validator

AWS = "AKIA" + "ZXCVBNMLKJHGFDSA"
GH = "ghp_" + "Zy9X8w7V6u5T4s3R2q1P0o9N8m7L6k5J4i3H"
DBU = "postgres://svc:" + "Qw3rTy9UiOp2AsDf" + "@10.1.2.3:5432/app"


class Active(Validator):
    def validate(self, rule_id, secret, fingerprint):
        return Validation("active", 1.0, "test")


def scan(path, kind, **kw):
    store = Store(":memory:")
    r = run_scan(store, str(path), False, kind=kind, validator=Active(), alert_sink=kw.get("sink"))
    return store, r


def surfaces(store):
    return {r["surface"] for r in store.rows("SELECT surface FROM locations")}


def test_docker_finds_secret_deleted_in_later_layer(tmp_path):
    def layer(files):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            for n, d in files.items():
                ti = tarfile.TarInfo(n)
                ti.size = len(d)
                t.addfile(ti, io.BytesIO(d))
        return b.getvalue()
    l0 = layer({"app/.env": f"AWS_ACCESS_KEY_ID={AWS}\n".encode()})
    l1 = layer({"app/.wh..env": b""})                      # whiteout: secret "deleted" in final image
    cfg = json.dumps({"config": {"Env": [f"GITHUB_TOKEN={GH}"]}}).encode()
    img = tmp_path / "img.tar"
    with tarfile.open(img, "w") as t:
        for n, d in {"manifest.json": json.dumps([{"Config": "cfg.json", "Layers": ["l0.tar", "l1.tar"]}]).encode(),
                     "cfg.json": cfg, "l0.tar": l0, "l1.tar": l1}.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    store, _ = scan(img, "docker")
    found = {r["service"] for r in store.rows("SELECT service FROM findings")}
    assert {"AWS", "GitHub"} <= found and surfaces(store) == {"container"}


def test_archive_package(tmp_path):
    whl = tmp_path / "pkg-1.0-py3-none-any.whl"
    with zipfile.ZipFile(whl, "w") as z:
        z.writestr("pkg/settings.py", f'KEY = "{AWS}"\n')
    store, _ = scan(whl, "archive")
    assert surfaces(store) == {"package"} and store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] == 1


def test_slack_and_jira_and_cross_surface_spread(tmp_path):
    ch = tmp_path / "slack" / "dev-team"
    ch.mkdir(parents=True)
    (ch / "2025-01-02.json").write_text(json.dumps([{"ts": "1.1", "text": f"use this token {GH} for deploy"}]))
    s_store, _ = scan(tmp_path / "slack", "slack")
    assert surfaces(s_store) == {"chat"}
    jira = tmp_path / "jira.json"
    jira.write_text(json.dumps({"issues": [{"key": "OPS-1", "fields": {"summary": "db down", "description": "",
                    "comment": {"comments": [{"body": f"conn string {DBU}"}]}}}]}))
    j_store, _ = scan(jira, "jira")
    assert surfaces(j_store) == {"issue-tracker"}
    # same secret on two surfaces -> one finding, higher exposure
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "a.py").write_text(f'T = "{GH}"\n')
    store = Store(":memory:")
    run_scan(store, str(tmp_path / "slack"), False, kind="slack", validator=Active(), alert_sink=None)
    run_scan(store, str(tmp_path / "code"), False, kind="filesystem", validator=Active(), alert_sink=None)
    f = store.rows("SELECT id FROM findings")
    assert len(f) == 1
    assert {r["surface"] for r in store.rows("SELECT surface FROM locations")} == {"chat", "filesystem"}


def test_alert_on_new_high_and_not_on_rescan(tmp_path):
    (tmp_path / "a.py").write_text(f'K = "{AWS}"\n')
    sent = []
    store = Store(":memory:")
    kw = dict(include_history=False, validator=Active(), alert_sink=sent.append)
    r1 = run_scan(store, str(tmp_path), **kw)
    r2 = run_scan(store, str(tmp_path), **kw)
    assert r1["alerts_sent"] == 1 and r2["alerts_sent"] == 0
    assert "AKIA" in sent[0]["masked"] and AWS not in json.dumps(sent[0])      # masked only
    assert "alerted" in [e["type"] for e in store.rows("SELECT type FROM events")]


def test_webhook_sink_delivers_slack_style_json(tmp_path):
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200); self.end_headers()
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "a.py").write_text(f'K = "{AWS}"\n')
    store = Store(":memory:")
    r = run_scan(store, str(tmp_path), False, validator=Active(),
                 alert_sink=alerts.webhook_sink(f"http://127.0.0.1:{srv.server_port}/hook"))
    srv.shutdown()
    assert r["alerts_sent"] == 1 and "SecretSentry" in got[0]["text"] and AWS not in got[0]["text"]


def test_failed_alert_does_not_break_scan(tmp_path):
    (tmp_path / "a.py").write_text(f'K = "{AWS}"\n')
    def boom(_): raise RuntimeError("down")
    r = run_scan(Store(":memory:"), str(tmp_path), False, validator=Active(), alert_sink=boom)
    assert r["new_findings"] == 1 and r["alerts_sent"] == 0


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_git_history_finds_deleted_secret(tmp_path):
    g = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True, capture_output=True)
    g("init", "-q")
    (tmp_path / "cfg.py").write_text(f'K = "{AWS}"\n')
    g("add", "."); g("commit", "-qm", "add")
    (tmp_path / "cfg.py").write_text("K = None\n")
    g("commit", "-qam", "remove secret")
    store = Store(":memory:")
    run_scan(store, str(tmp_path), True, validator=Active(), alert_sink=None)
    locs = store.rows("SELECT surface, in_history FROM locations")
    assert any(l["surface"] == "git-history" and l["in_history"] for l in locs)


def test_cli_fail_on_gate(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f'K = "{AWS}"\n')
    code = cli(["scan", str(tmp_path), "--no-history", "--db", str(tmp_path / "x.db"), "--fail-on", "low"])
    assert code == 1 and "AWS" in capsys.readouterr().out
