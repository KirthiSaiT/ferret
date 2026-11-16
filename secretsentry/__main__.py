"""CLI: python -m secretsentry scan <path> [--kind K] | serve | kinds"""
from __future__ import annotations

import argparse
import os
import sys

from . import connectors
from .pipeline import run_scan
from .storage import Store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secretsentry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan a directory or artifact and print ranked findings")
    sc.add_argument("path")
    sc.add_argument("--kind", default="filesystem", choices=sorted(connectors.KINDS))
    sc.add_argument("--no-history", action="store_true", help="skip git history (filesystem kind)")
    sc.add_argument("--db", default=os.environ.get("SECRETSENTRY_DB", "secretsentry.db"))
    sc.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="exit 1 if any open finding is at/above this severity (for CI gates)")
    sv = sub.add_parser("serve", help="run the API + dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        import uvicorn
        # Local use: let the dashboard pull any image by name. When bound to a non-loopback address the
        # operator must opt in explicitly (SECRETSENTRY_ALLOW_REGISTRY_PULL=1), because it makes outbound requests.
        if a.host in ("127.0.0.1", "localhost", "::1"):
            os.environ.setdefault("SECRETSENTRY_ALLOW_REGISTRY_PULL", "1")
        uvicorn.run("secretsentry.api:app", host=a.host, port=a.port)
        return 0

    store = Store(a.db)
    r = run_scan(store, a.path, not a.no_history, kind=a.kind)
    print(f"scanned {r['items']} items: {r['new_findings']} new, {r['alerts_sent']} alerts sent\n")
    # only what THIS scan found, not everything ever stored in the database
    rows = store.rows("SELECT * FROM findings WHERE state='open' AND id IN"
                      " (SELECT finding_id FROM scan_locations WHERE scan_id=?) ORDER BY score DESC", (r["scan_id"],))
    for f in rows:
        loc = store.rows("SELECT location FROM scan_locations WHERE scan_id=? AND finding_id=? LIMIT 1", (r["scan_id"], f["id"]))[0]["location"]
        print(f"{f['score']:>5}  {f['severity']:<9} {f['service']:<14} {f['masked']:<24} {f['confidence']:<5} {loc[:60]}")
    if a.fail_on:
        from .alerts import RANK
        return 1 if any(RANK[f["severity"]] >= RANK[a.fail_on] for f in rows) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
