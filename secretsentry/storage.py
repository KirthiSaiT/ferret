"""SQLite storage (single-file, zero setup). Raw secrets are NEVER stored: only a
SHA-256 fingerprint and a masked preview. For a shared server, point
SECRETSENTRY_DB at a postgresql:// URL and open_store() returns the Postgres
backend (secretsentry/pgstore.py), which speaks the same Store API."""
from __future__ import annotations

import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT, created REAL);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL, expires REAL);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 1, fingerprint TEXT NOT NULL, rule_id TEXT, service TEXT,
  masked TEXT, criticality REAL, confidence REAL,
  status TEXT DEFAULT 'unknown', scope REAL DEFAULT 0.5, validation_detail TEXT DEFAULT '',
  score REAL DEFAULT 0, severity TEXT DEFAULT 'low', state TEXT DEFAULT 'open',
  first_seen REAL, last_seen REAL, UNIQUE(user_id, fingerprint));
CREATE TABLE IF NOT EXISTS locations(
  id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, surface TEXT, location TEXT, line INTEGER,
  in_history INTEGER, UNIQUE(finding_id, surface, location, line));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, ts REAL, type TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 1, root TEXT, status TEXT, started REAL, finished REAL,
  items INTEGER DEFAULT 0, new_findings INTEGER DEFAULT 0, error TEXT, kind TEXT, detail TEXT,
  suppressed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS scan_locations(
  id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
  surface TEXT, location TEXT, line INTEGER, in_history INTEGER,
  UNIQUE(scan_id, finding_id, surface, location, line));
CREATE INDEX IF NOT EXISTS idx_scanloc_scan ON scan_locations(scan_id);
CREATE TABLE IF NOT EXISTS connections(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 1, type TEXT, label TEXT, host TEXT DEFAULT '', username TEXT DEFAULT '',
  secret_enc TEXT, masked TEXT, status TEXT DEFAULT 'unknown', detail TEXT DEFAULT '',
  created REAL, last_used REAL);
"""


class Store:
    def __init__(self, path: str = "secretsentry.db"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            for col in ("kind TEXT", "detail TEXT", "suppressed INTEGER DEFAULT 0"):          # migrate databases created by older versions
                try:
                    self.db.execute(f"ALTER TABLE scans ADD COLUMN {col}")
                except sqlite3.OperationalError:
                    pass
            for table in ("findings", "scans", "connections"):                               # add per-user ownership to older databases
                try:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
                except sqlite3.OperationalError:
                    pass
            # A pre-multitenant findings table has a GLOBAL "fingerprint UNIQUE", which breaks once two
            # accounts can hold the same secret. Rebuild it with UNIQUE(user_id, fingerprint), keeping the data.
            row = self.db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='findings'").fetchone()
            if row and "fingerprint TEXT UNIQUE" in row[0]:
                self.db.executescript("""
                    ALTER TABLE findings RENAME TO _findings_old;
                    CREATE TABLE findings(
                      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL DEFAULT 1, fingerprint TEXT NOT NULL, rule_id TEXT, service TEXT,
                      masked TEXT, criticality REAL, confidence REAL,
                      status TEXT DEFAULT 'unknown', scope REAL DEFAULT 0.5, validation_detail TEXT DEFAULT '',
                      score REAL DEFAULT 0, severity TEXT DEFAULT 'low', state TEXT DEFAULT 'open',
                      first_seen REAL, last_seen REAL, UNIQUE(user_id, fingerprint));
                    INSERT INTO findings(id, user_id, fingerprint, rule_id, service, masked, criticality, confidence,
                      status, scope, validation_detail, score, severity, state, first_seen, last_seen)
                      SELECT id, user_id, fingerprint, rule_id, service, masked, criticality, confidence,
                      status, scope, validation_detail, score, severity, state, first_seen, last_seen FROM _findings_old;
                    DROP TABLE _findings_old;
                """)
            self.db.commit()

    def q(self, sql: str, args: tuple = ()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def rows(self, sql: str, args: tuple = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def event(self, finding_id: int, type_: str, detail: str = ""):
        self.q("INSERT INTO events(finding_id, ts, type, detail) VALUES(?,?,?,?)",
               (finding_id, time.time(), type_, detail))

    def stats(self, user_id: int | None = None) -> dict:
        u = " AND user_id=?" if user_id is not None else ""
        a = (user_id,) if user_id is not None else ()
        by_sev = {r["severity"]: r["n"] for r in self.rows(
            f"SELECT severity, COUNT(*) n FROM findings WHERE state='open'{u} GROUP BY severity", a)}
        tot = self.rows(f"SELECT COUNT(*) n FROM findings WHERE 1=1{u}", a)[0]["n"]
        active = self.rows(f"SELECT COUNT(*) n FROM findings WHERE status='active' AND state='open'{u}", a)[0]["n"]
        return {"total": tot, "open_active": active, "open_by_severity": by_sev}


def open_store(target: str = "secretsentry.db"):
    """Pick the storage backend from the DB target.

    A postgresql:// (or postgres://) URL selects the PostgreSQL backend; anything
    else is treated as a SQLite file path. Both expose the same Store API, so the
    pipeline and API are unchanged either way.
    """
    if target.startswith(("postgresql://", "postgres://")):
        from .pgstore import PgStore
        return PgStore(target)
    return Store(target)
