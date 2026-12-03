"""scan -> detect -> dedupe -> validate -> score -> store -> lifecycle events -> alert."""
from __future__ import annotations

import time

from . import alerts, connectors
from .detector import STRICT_RULES, THIRD_PARTY_PATH, detect
from .scorer import DEFAULT_SCOPE, ScoreInput, blast_radius
from .storage import Store
from .validator import Validator, default_validator


def _stream(root: str, kind: str, include_history: bool):
    if kind not in connectors.KINDS:
        raise ValueError(f"unknown kind {kind!r}; choose from {sorted(connectors.KINDS)}")
    fn, _ = connectors.KINDS[kind]
    yield from fn(root)
    if kind in ("filesystem", "devops") and include_history:
        yield from connectors.scan_git_history(root)


def run_scan(store: Store, root: str, include_history: bool = True, scan_id: int | None = None,
             validator: Validator | None = None, kind: str = "filesystem", alert_sink="default",
             creds: dict | None = None, user_id: int = 1) -> dict:
    """Runs a scan and records it in the scans table (created here if the caller didn't).

    creds, when given, come from a user's connection and override the server
    environment for this scan only (e.g. that user's Slack token or registry login).
    user_id owns the scan and its findings, so each account sees only its own.
    """
    if scan_id is None:
        scan_id = store.q("INSERT INTO scans(user_id, root, status, started, kind) VALUES(?,?,?,?,?)",
                          (user_id, root, "running", time.time(), kind)).lastrowid
    try:
        with connectors.use_credentials(creds):
            res = _run(store, root, include_history, scan_id, validator or default_validator(), kind, alert_sink, user_id)
    except Exception as e:
        store.q("UPDATE scans SET status='failed', finished=?, error=? WHERE id=?", (time.time(), str(e), scan_id))
        raise
    store.q("UPDATE scans SET status='done', finished=?, items=?, new_findings=?, suppressed=?, detail=NULL WHERE id=?",
            (time.time(), res["items"], res["new_findings"], res["suppressed_third_party"], scan_id))
    return {**res, "scan_id": scan_id}


def _run(store, root, include_history, scan_id, validator, kind, alert_sink, user_id=1) -> dict:
    sink = alerts.default_sink() if alert_sink == "default" else alert_sink
    n_items, suppressed, touched, new_ids = 0, 0, {}, set()   # touched: finding_id -> (rule_id, secret)

    for item in _stream(root, kind, include_history):
        n_items += 1
        if n_items % 25 == 0:                  # live progress for the dashboard
            store.q("UPDATE scans SET items=?, detail=? WHERE id=?",
                    (n_items, f"scanning {item.location[:80]}", scan_id))
        matches = detect(item.text, item.location)
        if item.surface == "container" and THIRD_PARTY_PATH.search(item.location):
            kept = [m for m in matches if m.rule_id in STRICT_RULES]
            suppressed += len(matches) - len(kept)
            matches = kept
        for m in matches:
            now = time.time()
            row = store.rows("SELECT id FROM findings WHERE user_id=? AND fingerprint=?", (user_id, m.fingerprint))
            if row:
                fid = row[0]["id"]
                store.q("UPDATE findings SET last_seen=? WHERE id=?", (now, fid))
            else:
                fid = store.q(
                    "INSERT INTO findings(user_id, fingerprint, rule_id, service, masked, criticality, confidence,"
                    " first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
                    (user_id, m.fingerprint, m.rule_id, m.service, m.masked, m.criticality, m.confidence, now, now)).lastrowid
                new_ids.add(fid)
                store.event(fid, "first_exposure", f"{item.surface}:{item.location}")
            cur = store.q("INSERT OR IGNORE INTO locations(finding_id, surface, location, line, in_history)"
                          " VALUES(?,?,?,?,?)", (fid, item.surface, item.location, m.line_no, int(item.in_history)))
            store.q("INSERT OR IGNORE INTO scan_locations(scan_id, finding_id, surface, location, line, in_history)"
                    " VALUES(?,?,?,?,?,?)", (scan_id, fid, item.surface, item.location, m.line_no, int(item.in_history)))
            if cur.rowcount and fid not in new_ids:
                store.event(fid, "spread", f"{item.surface}:{item.location}")
            touched[fid] = (m.rule_id, m.secret)   # secret lives in memory only for this scan

    alerted = 0
    for fid, (rule_id, secret) in touched.items():
        f = store.rows("SELECT * FROM findings WHERE id=?", (fid,))[0]
        v = validator.validate(rule_id, secret, f["fingerprint"])
        if v.status != f["status"]:
            store.event(fid, "validated" if f["status"] == "unknown" else "status_changed",
                        f"{f['status']} -> {v.status} ({v.detail})")
            if f["status"] == "active" and v.status == "revoked":
                store.event(fid, "rotated", "credential no longer valid")
        # An unvalidated private key can sign or decrypt anything its owner can, so it starts at full reach instead of the
        # neutral 0.5 a validator reports when it knows nothing.
        scope = DEFAULT_SCOPE.get(rule_id, v.scope) if v.status == "unknown" else v.scope
        store.q("UPDATE findings SET status=?, scope=?, validation_detail=? WHERE id=?",
                (v.status, scope, v.detail, fid))
        old_sev = f["severity"] if fid not in new_ids else None
        rescore(store, fid)
        if sink and _should_notify(store, fid, old_sev):
            alert = store.rows("SELECT f.*, (SELECT COUNT(*) FROM locations l WHERE l.finding_id=f.id) AS location_count"
                               " FROM findings f WHERE id=?", (fid,))[0]
            ms = alerts.deliver(sink, alert)
            store.event(fid, "alerted" if ms is not None else "alert_failed",
                        f"{alert['severity']}; delivery {ms} ms; {round((time.time() - alert['first_seen']) * 1000)} ms since first seen"
                        if ms is not None else alert["severity"])
            alerted += ms is not None

    return {"items": n_items, "findings_touched": len(touched), "new_findings": len(new_ids), "alerts_sent": alerted,
            "suppressed_third_party": suppressed}


def _should_notify(store: Store, fid: int, old_severity: str | None) -> bool:
    """Alert on new findings and on severity escalation (e.g. a key found to be active), not on every rescan."""
    f = store.rows("SELECT severity, state FROM findings WHERE id=?", (fid,))[0]
    if f["state"] != "open" or not alerts.should_alert(f["severity"]):
        return False
    return old_severity is None or alerts.RANK[f["severity"]] > alerts.RANK.get(old_severity, 0)


def rescore(store: Store, fid: int):
    f = store.rows("SELECT * FROM findings WHERE id=?", (fid,))[0]
    locs = store.rows("SELECT surface, location FROM locations WHERE finding_id=?", (fid,))
    score, sev = blast_radius(ScoreInput(
        f["criticality"], f["status"], f["scope"],
        locations=len(locs), surfaces=len({l["surface"] for l in locs})))
    store.q("UPDATE findings SET score=?, severity=? WHERE id=?", (score, sev, fid))
