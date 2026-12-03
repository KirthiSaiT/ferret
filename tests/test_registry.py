import gzip
import hashlib
import io
import json
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secretsentry.connectors import parse_image_ref
from secretsentry.pipeline import run_scan
from secretsentry.storage import Store
from secretsentry.validator import Validation, Validator

AWS = "AKIA" + "PLMOKNIJBUHVYGCT"
GH = "ghp_" + "Mm1Nn2Bb3Vv4Cc5Xx6Zz7Aa8Ss9Dd0Ff1Gg2"


class Active(Validator):
    def validate(self, rule_id, secret, fingerprint):
        return Validation("active", 1.0, "t")


def _layer(files: dict) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for n, d in files.items():
            ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    return gzip.compress(raw.getvalue())


def _d(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


LAYER0 = _layer({"app/.env": f"AWS_ACCESS_KEY_ID={AWS}\n".encode()})
LAYER1 = _layer({"app/.wh..env": b""})                                    # secret "deleted" in a later layer
CONFIG = json.dumps({"config": {"Env": [f"GITHUB_TOKEN={GH}"]}, "history": []}).encode()
MANIFEST = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
    "config": {"digest": _d(CONFIG), "size": len(CONFIG)},
    "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": _d(LAYER0), "size": len(LAYER0)},
               {"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": _d(LAYER1), "size": len(LAYER1)}]}).encode()
INDEX = json.dumps({"manifests": [
    {"digest": "sha256:" + "a" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
    {"digest": _d(MANIFEST), "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
BLOBS = {_d(CONFIG): CONFIG, _d(LAYER0): LAYER0, _d(LAYER1): LAYER1}


class FakeRegistry(BaseHTTPRequestHandler):
    seen_auth_on_cdn = []

    def _ok(self, body, ctype="application/json"):
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        host = f"127.0.0.1:{self.server.server_port}"
        if p == "/token":
            return self._ok(json.dumps({"token": "tok123"}).encode())
        if p.startswith("/cdn/"):                                      # blob served from a "CDN": must NOT get our token
            FakeRegistry.seen_auth_on_cdn.append(self.headers.get("Authorization"))
            return self._ok(BLOBS["sha256:" + p.split("/")[-1]], "application/octet-stream")
        if self.headers.get("Authorization") != "Bearer tok123":
            self.send_response(401)
            self.send_header("WWW-Authenticate", f'Bearer realm="http://{host}/token",service="fake"')
            self.end_headers(); return
        if "/manifests/" in p:
            ref = p.split("/manifests/")[1]
            if ref == "latest":
                return self._ok(INDEX, "application/vnd.oci.image.index.v1+json")
            if ref == _d(MANIFEST):
                return self._ok(MANIFEST)
        if "/blobs/" in p:
            d = p.split("/blobs/")[1]
            self.send_response(307); self.send_header("Location", f"http://{host}/cdn/{d.split(':')[1]}"); self.end_headers(); return
        self.send_response(404); self.end_headers()

    def log_message(self, *a): pass


@pytest.fixture
def registry():
    FakeRegistry.seen_auth_on_cdn.clear()
    srv = HTTPServer(("127.0.0.1", 0), FakeRegistry)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_parse_image_ref():
    assert parse_image_ref("nginx") == ("registry-1.docker.io", "library/nginx", "latest")
    assert parse_image_ref("bitnami/redis:7.2") == ("registry-1.docker.io", "bitnami/redis", "7.2")
    assert parse_image_ref("ghcr.io/org/app:1.0")[:2] == ("ghcr.io", "org/app")
    assert parse_image_ref("localhost:5000/x/y@sha256:" + "b" * 64)[2] == "sha256:" + "b" * 64
    with pytest.raises(ValueError):
        parse_image_ref("--privileged")


def test_registry_scan_auth_index_redirect_and_layers(registry):
    store = Store(":memory:")
    r = run_scan(store, f"{registry}/team/app:latest", False, kind="registry", validator=Active(), alert_sink=None)
    found = {x["service"] for x in store.rows("SELECT service FROM findings")}
    assert {"AWS", "GitHub"} <= found                       # layer0 secret (deleted in layer1) + config ENV
    assert FakeRegistry.seen_auth_on_cdn and all(a is None for a in FakeRegistry.seen_auth_on_cdn)   # token not leaked to CDN
    assert r["items"] == 3                                  # config + 2 layer files


def test_third_party_suppression_keeps_provider_keys_and_is_reported(tmp_path):
    """Generic/keyword matches inside node_modules etc. are ignored in images; AWS/GitHub-format keys are still reported."""
    import io, tarfile, json as _j
    def add(t, n, d):
        ti = tarfile.TarInfo(n); ti.size = len(d); t.addfile(ti, io.BytesIO(d))
    lb = io.BytesIO()
    with tarfile.open(fileobj=lb, mode="w") as lt:
        add(lt, "usr/lib/node_modules/lib/README.md", b'api_key = "Zq8vT3nL5xK1wR7yB2mC9dF4"\n')   # generic, third-party
        add(lt, "usr/lib/node_modules/lib/cfg.js", f'const k = "{AWS}";\n'.encode())                  # provider format, third-party
        add(lt, "app/settings.py", b'api_key = "Zq8vT3nL5xK1wR7yB2mC9dF4"\n')                          # generic, first-party
    img = tmp_path / "i.tar"
    with tarfile.open(img, "w") as t:
        add(t, "manifest.json", _j.dumps([{"Config": "c.json", "Layers": ["l0.tar"]}]).encode())
        add(t, "c.json", b"{}"); add(t, "l0.tar", lb.getvalue())
    store = Store(":memory:")
    r = run_scan(store, str(img), False, kind="docker", validator=Active(), alert_sink=None)
    locs = [x["location"] for x in store.rows("SELECT location FROM scan_locations")]
    assert any("cfg.js" in l for l in locs) and any("app/settings.py" in l for l in locs)
    assert not any("README.md" in l for l in locs)
    assert r["suppressed_third_party"] == 1
    assert store.rows("SELECT suppressed FROM scans")[0]["suppressed"] == 1


def test_scan_scoped_api_results(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import importlib
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    (tmp_path / "a" / "x.py").write_text(f'K = "{AWS}"\n')
    (tmp_path / "b" / "y.py").write_text(f'T = "{GH}"\n')
    monkeypatch.setenv("SECRETSENTRY_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SECRETSENTRY_SCAN_ROOTS", str(tmp_path))
    import secretsentry.api as api
    c = TestClient(importlib.reload(api).app)
    c.post("/auth/signup", json={"email": "t@example.com", "password": "password123"})
    a = c.post("/scans", json={"path": str(tmp_path / "a"), "kind": "filesystem", "include_history": False}).json()["scan_id"]
    b = c.post("/scans", json={"path": str(tmp_path / "b"), "kind": "filesystem", "include_history": False}).json()["scan_id"]
    fa, fb = c.get(f"/scans/{a}/findings").json(), c.get(f"/scans/{b}/findings").json()
    assert [f["service"] for f in fa] == ["AWS"] and [f["service"] for f in fb] == ["GitHub"]   # each scan sees only its own
    assert len(c.get("/findings").json()) == 2                                                  # global view still has both
    assert {s["id"] for s in c.get("/scans").json()} == {a, b}


def test_friendly_registry_errors():
    import urllib.error
    from secretsentry.api import friendly_error
    e404 = urllib.error.HTTPError("u", 404, "nf", {}, None)
    e401 = urllib.error.HTTPError("u", 401, "no", {}, None)
    assert "not found" in friendly_error(e404) and "private" in friendly_error(e401)


def test_registry_api_is_gated(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import importlib
    monkeypatch.setenv("SECRETSENTRY_DB", str(tmp_path / "t.db"))
    monkeypatch.delenv("SECRETSENTRY_ALLOW_REGISTRY_PULL", raising=False)
    import secretsentry.api as api
    c = TestClient(importlib.reload(api).app)
    c.post("/auth/signup", json={"email": "t@example.com", "password": "password123"})
    assert c.post("/scans", json={"path": "nginx", "kind": "registry"}).status_code == 403
    monkeypatch.setenv("SECRETSENTRY_ALLOW_REGISTRY_PULL", "1")
    assert c.post("/scans", json={"path": "--bad", "kind": "registry"}).status_code == 400
