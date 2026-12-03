"""FastAPI service + dashboard. Run: uvicorn secretsentry.api:app"""
from __future__ import annotations

import os
import time
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, connections, connectors
from .pipeline import run_scan
from .storage import open_store

app = FastAPI(title="SecretSentry")
# SECRETSENTRY_DB is a SQLite path by default, or a postgresql:// URL for the Postgres backend.
store = open_store(os.environ.get("SECRETSENTRY_DB", "secretsentry.db"))


def allowed_roots() -> list[Path]:
    raw = os.environ.get("SECRETSENTRY_SCAN_ROOTS")
    return [Path(p).resolve() for p in raw.split(os.pathsep)] if raw else [Path.cwd().resolve()]


# --- Auth: email + password accounts; each account's connections, scans and findings are isolated ---
def current_user(request: Request) -> dict:
    user = auth.user_for_token(store, request.cookies.get(auth.COOKIE))
    if not user:
        raise HTTPException(401, "sign in required")
    return user


class Credentials(BaseModel):
    email: str
    password: str


def _set_session_cookie(resp: Response, token: str):
    resp.set_cookie(auth.COOKIE, token, max_age=auth.SESSION_TTL, httponly=True, samesite="lax", path="/")


@app.post("/auth/signup", status_code=201)
def auth_signup(body: Credentials, resp: Response):
    try:
        user = auth.signup(store, body.email, body.password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    _set_session_cookie(resp, auth.create_session(store, user["id"]))
    return user


@app.post("/auth/login")
def auth_login(body: Credentials, resp: Response):
    user = auth.authenticate(store, body.email, body.password)
    if not user:
        raise HTTPException(401, "wrong email or password")
    _set_session_cookie(resp, auth.create_session(store, user["id"]))
    return user


@app.post("/auth/logout", status_code=204)
def auth_logout(request: Request, resp: Response):
    auth.logout(store, request.cookies.get(auth.COOKIE))
    resp.delete_cookie(auth.COOKIE, path="/")


@app.get("/auth/me")
def auth_me(user: dict = Depends(current_user)):
    return user


class ScanRequest(BaseModel):
    path: str
    include_history: bool = True
    kind: str = "devops"
    connection_id: int | None = None   # scan a user's connected Slack/registry account


class ConnectionRequest(BaseModel):
    type: str                          # slack | registry | github
    label: str = ""
    secret: str
    host: str = ""                     # registry host, e.g. ghcr.io or registry-1.docker.io
    username: str = ""                 # registry username


def friendly_error(e: Exception) -> str:
    import urllib.error
    if isinstance(e, urllib.error.HTTPError):
        if e.code in (401, 403):
            return ("registry denied access: the image doesn't exist (Docker Hub reports missing images this way) or it is "
                    "private. Check the name, or set SECRETSENTRY_REGISTRY_USER and SECRETSENTRY_REGISTRY_PASSWORD on the server")
        if e.code == 404:
            return "image or tag not found. Check the name, e.g. nginx:1.27 or ghcr.io/org/app:tag"
        if e.code == 429:
            return "registry rate limit reached (Docker Hub limits anonymous pulls); try later or set registry credentials"
    if isinstance(e, urllib.error.URLError):
        return f"could not reach the registry: {e.reason}"
    return str(e)


def _do_scan(scan_id: int, path: str, history: bool, kind: str = "filesystem", creds: dict | None = None, user_id: int = 1):
    try:
        run_scan(store, path, history, scan_id, kind=kind, creds=creds, user_id=user_id)   # records done/failed itself
    except Exception as e:
        store.q("UPDATE scans SET error=? WHERE id=?", (friendly_error(e), scan_id))


@app.post("/scans", status_code=202)
def start_scan(req: ScanRequest, bg: BackgroundTasks, user: dict = Depends(current_user)):
    if req.kind not in connectors.KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(connectors.KINDS)}")
    mode = connectors.KINDS[req.kind][1]
    target = req.path
    creds: dict = {}
    if req.connection_id is not None:
        resolved = connections.creds_for(store, req.connection_id, user["id"])
        if resolved is None:
            raise HTTPException(404, "connection not found")
        conn_kind, creds = resolved
        if conn_kind != req.kind:
            raise HTTPException(400, f"connection is for {conn_kind!r} scans, not {req.kind!r}")
    if mode == "live":
        # No filesystem access: req.path is only a channel filter. The token comes from the connection or the server env.
        if not (creds.get("SECRETSENTRY_SLACK_TOKEN") or os.environ.get("SECRETSENTRY_SLACK_TOKEN")):
            raise HTTPException(400, "no Slack token: add a Slack connection or set SECRETSENTRY_SLACK_TOKEN")
        if len(target) > 500:
            raise HTTPException(400, "channel filter too long")
    elif mode == "registry":
        # Outbound network pull of an image's layers (read-only, in memory). Off unless the operator enables it.
        if os.environ.get("SECRETSENTRY_ALLOW_REGISTRY_PULL") != "1":
            raise HTTPException(403, "registry scans disabled (set SECRETSENTRY_ALLOW_REGISTRY_PULL=1)")
        try:
            connectors.parse_image_ref(target)
        except ValueError:
            raise HTTPException(400, "not a valid image reference")
    elif mode == "docker" and not Path(target).is_file():
        # Image reference for the local Docker daemon: off unless the operator enables it.
        if os.environ.get("SECRETSENTRY_ALLOW_DOCKER_DAEMON") != "1":
            raise HTTPException(403, "daemon image scans disabled (set SECRETSENTRY_ALLOW_DOCKER_DAEMON=1) "
                                     "or pass a `docker save` tarball under SECRETSENTRY_SCAN_ROOTS")
        if not connectors.IMAGE_REF.fullmatch(target):
            raise HTTPException(400, "not a valid image reference")
    else:
        p = Path(target).resolve()
        # Restrict scans to configured roots so the API cannot be used to read arbitrary paths.
        if not any(p == r or r in p.parents for r in allowed_roots()):
            raise HTTPException(403, "path outside SECRETSENTRY_SCAN_ROOTS")
        if mode == "dir" and not p.is_dir():
            raise HTTPException(400, "path is not a directory")
        if mode in ("file", "docker") and not p.is_file():
            raise HTTPException(400, "path is not a file")
        target = str(p)
    sid = store.q("INSERT INTO scans(user_id, root, status, started, kind) VALUES(?,?,?,?,?)",
                  (user["id"], target, "running", time.time(), req.kind)).lastrowid
    bg.add_task(_do_scan, sid, target, req.include_history, req.kind, creds, user["id"])
    return {"scan_id": sid}


@app.get("/scans")
def recent_scans(limit: int = 15, user: dict = Depends(current_user)):
    return store.rows("SELECT id, root, kind, status, started, finished, items, new_findings, error"
                      " FROM scans WHERE user_id=? ORDER BY id DESC LIMIT ?", (user["id"], min(limit, 100)))


@app.get("/scans/{sid}")
def get_scan(sid: int, user: dict = Depends(current_user)):
    r = store.rows("SELECT * FROM scans WHERE id=? AND user_id=?", (sid, user["id"]))
    if not r:
        raise HTTPException(404)
    return r[0]


@app.get("/scans/{sid}/findings")
def scan_findings(sid: int, user: dict = Depends(current_user)):
    """Only what THIS scan found (e.g. one image), ranked, with where in the scan it was seen."""
    if not store.rows("SELECT 1 FROM scans WHERE id=? AND user_id=?", (sid, user["id"])):
        raise HTTPException(404)
    out = store.rows("SELECT f.* FROM findings f WHERE f.id IN (SELECT finding_id FROM scan_locations WHERE scan_id=?)"
                     " ORDER BY f.score DESC", (sid,))
    for f in out:
        f["locations"] = store.rows("SELECT surface, location, line, in_history FROM scan_locations"
                                    " WHERE scan_id=? AND finding_id=? ORDER BY location", (sid, f["id"]))
    return out


@app.get("/findings")
def list_findings(state: str = "open", min_score: float = 0, user: dict = Depends(current_user)):
    return store.rows("SELECT f.*, (SELECT COUNT(*) FROM locations l WHERE l.finding_id=f.id) AS location_count"
                      " FROM findings f WHERE state=? AND score>=? AND user_id=? ORDER BY score DESC",
                      (state, min_score, user["id"]))


@app.get("/findings/{fid}")
def get_finding(fid: int, user: dict = Depends(current_user)):
    r = store.rows("SELECT * FROM findings WHERE id=? AND user_id=?", (fid, user["id"]))
    if not r:
        raise HTTPException(404)
    return {**r[0],
            "locations": store.rows("SELECT surface, location, line, in_history FROM locations WHERE finding_id=?", (fid,)),
            "timeline": store.rows("SELECT ts, type, detail FROM events WHERE finding_id=? ORDER BY ts, id", (fid,))}


@app.post("/findings/{fid}/remediate")
def remediate(fid: int, user: dict = Depends(current_user)):
    if not store.rows("SELECT 1 FROM findings WHERE id=? AND user_id=?", (fid, user["id"])):
        raise HTTPException(404)
    store.q("UPDATE findings SET state='remediated' WHERE id=?", (fid,))
    store.event(fid, "remediated", "marked remediated")
    return {"ok": True}


@app.get("/stats")
def stats(user: dict = Depends(current_user)):
    return store.stats(user["id"])


# --- Connections: a user's own Slack / registry / GitHub accounts, validated and stored encrypted ---
@app.get("/connections")
def list_connections(user: dict = Depends(current_user)):
    return connections.listing(store, user["id"])


@app.post("/connections", status_code=201)
def add_connection(req: ConnectionRequest, user: dict = Depends(current_user)):
    if req.type not in connections.TYPES:
        raise HTTPException(400, f"type must be one of {sorted(connections.TYPES)}")
    try:
        return connections.create(store, req.type, req.label, req.secret, req.host, req.username, user_id=user["id"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/connections/{cid}/test")
def test_connection(cid: int, user: dict = Depends(current_user)):
    c = connections.retest(store, cid, user["id"])
    if c is None:
        raise HTTPException(404)
    return c


@app.delete("/connections/{cid}", status_code=204)
def remove_connection(cid: int, user: dict = Depends(current_user)):
    if not connections.delete(store, cid, user["id"]):
        raise HTTPException(404)


# The dashboard is a React + shadcn/ui app built from frontend/ (npm run build). When that build exists it is served;
# otherwise the single-file fallback dashboard.html is used so the server still works without Node.
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if (FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")


@app.get("/", response_class=HTMLResponse)
def dashboard():
    built = FRONTEND_DIST / "index.html"
    page = built if built.is_file() else Path(__file__).parent / "dashboard.html"
    return HTMLResponse(page.read_text(encoding="utf-8"), headers={"Cache-Control": "no-cache"})
