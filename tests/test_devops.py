import base64
import json
import os
import stat
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from secretsentry.connectors import devops_surface, expand_devops
from secretsentry.pipeline import run_scan
from secretsentry.storage import Store
from secretsentry.validator import Validation, Validator

PW = "Xk9" + "mQ2vL8pR4tZw7Nc3Bd"
AWS = "AKIA" + "MNBVCXZLKJHGFDSQ"
GH = "ghp_" + "Qq1Ww2Ee3Rr4Tt5Yy6Uu7Ii8Oo9Pp0Aa1Ss2"


class Active(Validator):
    def validate(self, rule_id, secret, fingerprint):
        return Validation("active", 1.0, "test")


def run(path, kind, **kw):
    store = Store(":memory:")
    r = run_scan(store, str(path), False, kind=kind, validator=Active(), alert_sink=None, **kw)
    return store, r


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_surface_labels():
    assert devops_surface(".github/workflows/ci.yml") == "ci-cd"
    assert devops_surface("svc/Dockerfile.prod") == "container-build"
    assert devops_surface("infra/main.tf") == "iac"
    assert devops_surface("home/.npmrc") == "devops-config"
    assert devops_surface("src/app.py") == "filesystem"


def test_devops_repo_finds_realistic_leaks_across_surfaces(tmp_path):
    write(tmp_path, ".github/workflows/deploy.yml",
          f"env:\n  AWS_ACCESS_KEY_ID: {AWS}\n  TOKEN: ${{{{ secrets.DEPLOY_TOKEN }}}}\n")
    write(tmp_path, "Dockerfile", f"FROM python:3.12\nRUN docker login -u bot -p {PW} registry.example.io\nENV API_TOKEN={GH}\n")
    write(tmp_path, ".npmrc", f"//registry.npmjs.org/:_authToken={GH}\n//npm.corp.internal/:_authToken=Zq8vT3nL5xK1wR7yB2mC\n")
    write(tmp_path, "infra/main.tf", f'resource "aws_db_instance" "d" {{\n  password = "{PW}x"\n}}\n')
    write(tmp_path, "scripts/pull.sh", f"curl -u deploy:{PW} https://artifacts.example.com/x.tgz\n"
                                       f"git clone https://ci-bot:{GH}@github.com/org/repo.git\n")
    store, _ = run(tmp_path, "devops")
    surf = {r["surface"] for r in store.rows("SELECT surface FROM locations")}
    assert {"ci-cd", "container-build", "iac", "devops-config"} <= surf
    rules = {r["rule_id"] for r in store.rows("SELECT rule_id FROM findings")}
    assert {"aws-access-key", "docker-login-password", "npm-auth-token", "curl-credentials", "basic-auth-url"} <= rules
    # the same GitHub token in Dockerfile + .npmrc + clone URL is ONE finding with several locations
    gh = store.rows("SELECT id FROM findings WHERE service IN ('GitHub')")
    assert gh and store.rows("SELECT COUNT(*) n FROM locations WHERE finding_id=?", (gh[0]["id"],))[0]["n"] >= 2


def test_devops_ignores_references_and_templates(tmp_path):
    write(tmp_path, ".github/workflows/ci.yml",
          "env:\n  TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n  PASSWORD: ${DB_PASSWORD}\njobs:\n  x:\n    steps:\n      - run: echo hi\n")
    write(tmp_path, "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n")
    write(tmp_path, ".env.example", f"API_KEY={PW}\n")        # example files are skipped
    store, _ = run(tmp_path, "devops")
    assert store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] == 0


def test_kubernetes_secret_base64_is_decoded(tmp_path):
    enc = base64.b64encode(f"postgres://app:{PW}@db.prod:5432/x".encode()).decode()
    manifest = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  DB_CONN: {enc}\n"
    assert PW in expand_devops("k8s/db.yaml", manifest)
    write(tmp_path, "k8s/db.yaml", manifest)
    store, _ = run(tmp_path, "devops")
    assert store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] >= 1
    assert {r["surface"] for r in store.rows("SELECT surface FROM locations")} == {"iac"}


def test_docker_config_registry_auth_is_decoded(tmp_path):
    auth = base64.b64encode(f"bot:{PW}".encode()).decode()
    write(tmp_path, "home/.docker/config.json", json.dumps({"auths": {"registry.example.io": {"auth": auth}}}))
    store, _ = run(tmp_path, "devops")
    assert store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] >= 1


def _fake_docker(tmp_path, monkeypatch, image_tar):
    """A stub `docker` executable whose `save -o <file> <image>` copies a prepared tarball.
    This verifies our subprocess handling, NOT the real Docker daemon."""
    stub = tmp_path / "bin" / ("docker.bat" if os.name == "nt" else "docker")
    stub.parent.mkdir()
    if os.name == "nt":
        stub.write_text(f'@echo off\r\ncopy /Y "{image_tar}" %3 >nul\r\n')
    else:
        stub.write_text(f'#!/bin/sh\ncp "{image_tar}" "$3"\n')
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(stub.parent) + os.pathsep + os.environ["PATH"])


def _image_tar(tmp_path):
    import io

    def add(t, n, d):
        ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    lb = io.BytesIO()
    with tarfile.open(fileobj=lb, mode="w") as lt:
        add(lt, "app/.env", f"AWS_ACCESS_KEY_ID={AWS}\n".encode())
    img = tmp_path / "saved.tar"
    with tarfile.open(img, "w") as t:
        add(t, "manifest.json", json.dumps([{"Config": "c.json", "Layers": ["l0.tar"]}]).encode())
        add(t, "c.json", b"{}")
        add(t, "l0.tar", lb.getvalue())
    return img


def test_docker_image_reference_via_daemon_stub(tmp_path, monkeypatch):
    _fake_docker(tmp_path, monkeypatch, _image_tar(tmp_path))
    store, r = run("myorg/app:1.2", "docker")
    assert r["new_findings"] == 1 and {x["surface"] for x in store.rows("SELECT surface FROM locations")} == {"container"}


def test_docker_rejects_option_injection():
    with pytest.raises(ValueError):
        run("--privileged", "docker")


class FakeSlack(BaseHTTPRequestHandler):
    calls = {"history": 0, "limited": False}

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if self.headers.get("Authorization") != "Bearer xoxb-test-token":
            return self._send({"ok": False, "error": "invalid_auth"})
        m = u.path.rsplit("/", 1)[-1]
        if m == "conversations.list":
            return self._send({"ok": True, "channels": [{"id": "C1", "name": "deploys"}, {"id": "C2", "name": "random"}]})
        if m == "conversations.history":
            if not FakeSlack.calls["limited"]:          # first call: simulate 429 rate limit
                FakeSlack.calls["limited"] = True
                self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers(); return
            FakeSlack.calls["history"] += 1
            if q["channel"][0] == "C1" and not q.get("cursor", [""])[0]:
                return self._send({"ok": True, "has_more": True, "response_metadata": {"next_cursor": "p2"},
                                   "messages": [{"ts": "1.1", "text": f"prod key {AWS}"}]})
            if q["channel"][0] == "C1":
                return self._send({"ok": True, "has_more": False, "messages": [{"ts": "1.2", "text": f"use {GH} for ci"}]})
            return self._send({"ok": True, "has_more": False, "messages": [{"ts": "2.1", "text": f"pw {PW} lol"}]})
        self._send({"ok": False, "error": "unknown_method"})

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a): pass


@pytest.fixture
def slack(monkeypatch):
    FakeSlack.calls.update(history=0, limited=False)
    srv = HTTPServer(("127.0.0.1", 0), FakeSlack)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("SECRETSENTRY_SLACK_API", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setenv("SECRETSENTRY_SLACK_TOKEN", "xoxb-test-token")
    yield
    srv.shutdown()


def test_slack_live_paginates_retries_and_filters(slack):
    store, r = run("deploys", "slack-live")          # channel filter: only #deploys, 2 pages, 1 rate-limit retry
    assert r["items"] == 2 and r["new_findings"] == 2
    assert {x["surface"] for x in store.rows("SELECT surface FROM locations")} == {"chat"}
    assert all(PW not in x["location"] for x in store.rows("SELECT location FROM locations"))


def test_slack_live_all_channels(slack):
    _, r = run("*", "slack-live")
    assert r["items"] == 3


def test_slack_live_requires_token(monkeypatch):
    monkeypatch.delenv("SECRETSENTRY_SLACK_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="SECRETSENTRY_SLACK_TOKEN"):
        run("*", "slack-live")


class FakeSlackPartial(BaseHTTPRequestHandler):
    """A token with public scopes only, and a bot that is in one channel but not the other."""
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        m = u.path.rsplit("/", 1)[-1]
        if m == "conversations.list":
            if "private_channel" in q.get("types", [""])[0]:          # no groups:* scope on this token
                return self._send({"ok": False, "error": "missing_scope"})
            return self._send({"ok": True, "channels": [{"id": "C1", "name": "ok"}, {"id": "C2", "name": "blocked"}]})
        if m == "conversations.history":
            if q["channel"][0] == "C2":                                # bot is not a member here
                return self._send({"ok": False, "error": "not_in_channel"})
            return self._send({"ok": True, "has_more": False, "messages": [{"ts": "1.1", "text": f"prod key {AWS}"}]})
        return self._send({"ok": False, "error": "unknown_method"})

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a): pass


@pytest.fixture
def slack_partial(monkeypatch):
    srv = HTTPServer(("127.0.0.1", 0), FakeSlackPartial)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("SECRETSENTRY_SLACK_API", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setenv("SECRETSENTRY_SLACK_TOKEN", "xoxb-test-token")
    yield
    srv.shutdown()


def test_slack_live_falls_back_to_public_and_skips_unreadable_channels(slack_partial):
    # private-channel listing is refused (missing_scope) -> falls back to public; C2 is not_in_channel -> skipped.
    store, r = run("*", "slack-live")
    assert r["items"] == 1 and r["new_findings"] == 1                 # only C1 was readable, and it did not crash
    assert [x["service"] for x in store.rows("SELECT service FROM findings")] == ["AWS"]


def test_slack_live_bad_token_fails_cleanly(slack, monkeypatch):
    monkeypatch.setenv("SECRETSENTRY_SLACK_TOKEN", "xoxb-wrong")
    with pytest.raises(RuntimeError, match="invalid_auth"):
        run("*", "slack-live")


def test_api_gates_for_live_and_daemon_kinds(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import importlib
    monkeypatch.setenv("SECRETSENTRY_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SECRETSENTRY_SCAN_ROOTS", str(tmp_path))
    monkeypatch.delenv("SECRETSENTRY_SLACK_TOKEN", raising=False)
    monkeypatch.delenv("SECRETSENTRY_ALLOW_DOCKER_DAEMON", raising=False)
    import secretsentry.api as api
    c = TestClient(importlib.reload(api).app)
    c.post("/auth/signup", json={"email": "t@example.com", "password": "password123"})
    assert c.post("/scans", json={"path": "*", "kind": "slack-live"}).status_code == 400
    assert c.post("/scans", json={"path": "nginx:latest", "kind": "docker"}).status_code == 403
    monkeypatch.setenv("SECRETSENTRY_ALLOW_DOCKER_DAEMON", "1")
    assert c.post("/scans", json={"path": "--privileged", "kind": "docker"}).status_code == 400
    assert c.post("/scans", json={"path": str(tmp_path.parent), "kind": "devops"}).status_code == 403
