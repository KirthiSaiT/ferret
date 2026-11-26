"""PostgreSQL backend.

The SQL-dialect rewrite (translate) is the only risky part and is tested here
WITHOUT a server. A full round-trip against a real Postgres runs only when
SECRETSENTRY_TEST_PG is set to a DSN (e.g. in CI); otherwise it is skipped, so
these tests pass on a machine with no database. SQLite remains the default that
the rest of the suite exercises.
"""
import os

import pytest

from secretsentry.pgstore import translate


def test_plain_insert_gets_returning_id_and_placeholders():
    sql, returns_id = translate("INSERT INTO scans(root, status) VALUES(?, ?)")
    assert returns_id is True
    assert sql == "INSERT INTO scans(root, status) VALUES(%s, %s) RETURNING id"


def test_insert_or_ignore_becomes_on_conflict_and_returns_no_id():
    sql, returns_id = translate("INSERT OR IGNORE INTO locations(finding_id, surface) VALUES(?, ?)")
    assert returns_id is False
    assert sql == "INSERT INTO locations(finding_id, surface) VALUES(%s, %s) ON CONFLICT DO NOTHING"


def test_insert_or_ignore_is_case_insensitive():
    sql, returns_id = translate("insert or ignore into t(a) values(?)")
    assert returns_id is False
    assert sql.endswith("ON CONFLICT DO NOTHING")
    assert "%s" in sql and "?" not in sql


def test_select_only_swaps_placeholders():
    sql, returns_id = translate("SELECT * FROM findings WHERE id=?")
    assert (sql, returns_id) == ("SELECT * FROM findings WHERE id=%s", False)


def test_update_is_not_treated_as_insert():
    sql, returns_id = translate("UPDATE findings SET score=? WHERE id=?")
    assert returns_id is False
    assert sql == "UPDATE findings SET score=%s WHERE id=%s"
    assert "RETURNING" not in sql


# --- live round-trip, only when a Postgres DSN is provided -----------------------------------------
PG_DSN = os.environ.get("SECRETSENTRY_TEST_PG")


@pytest.mark.skipif(not PG_DSN, reason="set SECRETSENTRY_TEST_PG to a postgresql:// DSN to run")
def test_pg_roundtrip_scan(tmp_path):
    from secretsentry.pgstore import PgStore
    from secretsentry.pipeline import run_scan

    class Active:
        def validate(self, rule_id, secret, fingerprint):
            from secretsentry.validator import Validation
            return Validation("active", 1.0, "t")

    (tmp_path / ".env").write_text("AWS_ACCESS_KEY_ID=AKIA" + "PLMOKNIJBUHVYGCT\n", encoding="utf-8")
    store = PgStore(PG_DSN)
    # clean slate
    for t in ("scan_locations", "events", "locations", "findings", "scans"):
        store.q(f"DELETE FROM {t}")
    res = run_scan(store, str(tmp_path), include_history=False, kind="devops",
                   validator=Active(), alert_sink=None)
    assert res["new_findings"] >= 1
    assert store.rows("SELECT COUNT(*) n FROM findings")[0]["n"] >= 1
    assert store.stats()["open_active"] >= 1
