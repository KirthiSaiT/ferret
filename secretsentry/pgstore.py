"""PostgreSQL storage backend, interface-compatible with storage.Store.

Why this exists: SQLite is the zero-setup default and the one the tests run against,
but a multi-user deployment wants a shared server. PgStore speaks the same
q()/rows()/event()/stats() API as Store, so the pipeline and API do not change;
you select it only by pointing SECRETSENTRY_DB at a postgresql:// URL.

The same SQL is written once (SQLite dialect) and `translate()` rewrites it for
Postgres: `?` placeholders become `%s`, a plain INSERT gets `RETURNING id` so
`.lastrowid` keeps working, and `INSERT OR IGNORE` becomes `ON CONFLICT DO NOTHING`
(which leaves `.rowcount` 0 on a conflict, exactly as SQLite does). That rewrite is
the only risky part and is unit-tested in tests/test_pgstore.py without a server.

psycopg is imported lazily, so the package has no hard dependency on it; install
with `pip install "psycopg[binary]"` to use this backend.
"""
from __future__ import annotations

import re
import threading
import time

# Postgres schema: same shape as storage.SCHEMA, with serial PKs and no SQLite-only types.
PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users(
        id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT, created DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY, user_id BIGINT NOT NULL, created DOUBLE PRECISION, expires DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS findings(
        id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL DEFAULT 1, fingerprint TEXT NOT NULL, rule_id TEXT, service TEXT,
        masked TEXT, criticality DOUBLE PRECISION, confidence DOUBLE PRECISION,
        status TEXT DEFAULT 'unknown', scope DOUBLE PRECISION DEFAULT 0.5, validation_detail TEXT DEFAULT '',
        score DOUBLE PRECISION DEFAULT 0, severity TEXT DEFAULT 'low', state TEXT DEFAULT 'open',
        first_seen DOUBLE PRECISION, last_seen DOUBLE PRECISION, UNIQUE(user_id, fingerprint))""",
    """CREATE TABLE IF NOT EXISTS locations(
        id BIGSERIAL PRIMARY KEY, finding_id BIGINT NOT NULL, surface TEXT, location TEXT, line INTEGER,
        in_history INTEGER, UNIQUE(finding_id, surface, location, line))""",
    """CREATE TABLE IF NOT EXISTS events(
        id BIGSERIAL PRIMARY KEY, finding_id BIGINT NOT NULL, ts DOUBLE PRECISION, type TEXT, detail TEXT)""",
    """CREATE TABLE IF NOT EXISTS scans(
        id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL DEFAULT 1, root TEXT, status TEXT, started DOUBLE PRECISION, finished DOUBLE PRECISION,
        items INTEGER DEFAULT 0, new_findings INTEGER DEFAULT 0, error TEXT, kind TEXT, detail TEXT,
        suppressed INTEGER DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS scan_locations(
        id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, finding_id BIGINT NOT NULL,
        surface TEXT, location TEXT, line INTEGER, in_history INTEGER,
        UNIQUE(scan_id, finding_id, surface, location, line))""",
    "CREATE INDEX IF NOT EXISTS idx_scanloc_scan ON scan_locations(scan_id)",
    """CREATE TABLE IF NOT EXISTS connections(
        id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL DEFAULT 1, type TEXT, label TEXT, host TEXT DEFAULT '', username TEXT DEFAULT '',
        secret_enc TEXT, masked TEXT, status TEXT DEFAULT 'unknown', detail TEXT DEFAULT '',
        created DOUBLE PRECISION, last_used DOUBLE PRECISION)""",
]


def translate(sql: str) -> tuple[str, bool]:
    """Rewrite one SQLite statement for Postgres. Returns (pg_sql, returns_id).

    returns_id is True for a plain INSERT, where we append RETURNING id so the
    caller's `.lastrowid` resolves. `INSERT OR IGNORE` maps to ON CONFLICT DO
    NOTHING and does NOT return an id (callers only read `.rowcount` there).
    """
    s = sql.strip()
    low = s.lower()
    if low.startswith("insert or ignore"):
        s = re.sub(r"(?i)^insert\s+or\s+ignore", "INSERT", s)
        s = s.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return s.replace("?", "%s"), False
    if low.startswith("insert"):
        s = s.rstrip().rstrip(";") + " RETURNING id"
        return s.replace("?", "%s"), True
    return s.replace("?", "%s"), False


class _Result:
    """Minimal stand-in for a DB-API cursor: exposes the two attributes callers use."""
    __slots__ = ("lastrowid", "rowcount")

    def __init__(self, lastrowid, rowcount):
        self.lastrowid = lastrowid
        self.rowcount = rowcount


class PgStore:
    """Same API as storage.Store, backed by PostgreSQL via psycopg (lazy import)."""

    def __init__(self, dsn: str):
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as e:  # pragma: no cover - exercised only without the driver
            raise RuntimeError('PostgreSQL backend needs psycopg: pip install "psycopg[binary]"') from e
        self._dict_row = dict_row
        self.db = psycopg.connect(dsn, autocommit=False)
        self.lock = threading.RLock()
        with self.lock:
            with self.db.cursor() as cur:
                for stmt in PG_SCHEMA:
                    cur.execute(stmt)
            self.db.commit()

    def q(self, sql: str, args: tuple = ()) -> _Result:
        pg, returns_id = translate(sql)
        with self.lock:
            with self.db.cursor() as cur:
                cur.execute(pg, args)
                last = cur.fetchone()[0] if returns_id else None
                rc = cur.rowcount
            self.db.commit()
            return _Result(last, rc)

    def rows(self, sql: str, args: tuple = ()) -> list[dict]:
        pg, _ = translate(sql)
        with self.lock:
            with self.db.cursor(row_factory=self._dict_row) as cur:
                cur.execute(pg, args)
                return list(cur.fetchall())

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
