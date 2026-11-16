"""Benchmark on real, human-labelled data from Samsung CredData (Apache-2.0).

CredData ships only labels (meta/*.csv: file hash, line number, GroundTruth T/F/X); the source files come
from public GitHub repos at pinned commits. This module joins the two and scores the detector per labelled line.
Repos are split train/test BY REPO so the classifier never sees the repos it is evaluated on.

Run: python -m secretsentry.benchmark --meta <CredData/meta> --repos <dir of checkouts named by meta id>
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import zlib
from collections import defaultdict
from pathlib import Path

from .detector import detect
from .evaluate import metrics

MAX_LINE = 2000


def load_labelled_lines(meta_dir: str, repos_dir: str) -> list[dict]:
    """Return [{repo, path, line, label(bool), category, text}] for every labelled line we can resolve."""
    out = []
    for repo in sorted(Path(repos_dir).iterdir()):
        meta = Path(meta_dir) / f"{repo.name}.csv"
        if not repo.is_dir() or not meta.exists():
            continue
        by_id: dict[str, Path] = {}
        for p in repo.rglob("*"):
            if p.is_file() and ".git" not in p.relative_to(repo).parts:
                rel = p.relative_to(repo).as_posix()
                by_id[hashlib.sha256(rel.encode()).hexdigest()[:8]] = p
        cache: dict[str, list[str]] = {}
        for r in csv.DictReader(open(meta, encoding="utf-8")):
            gt = r["GroundTruth"]
            p = by_id.get(r["FileID"])
            if gt not in ("T", "F", "X") or p is None:
                continue
            if p not in cache:
                cache[p] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            lines, n = cache[p], int(r["LineStart"])
            if not 1 <= n <= len(lines) or len(lines[n - 1]) > MAX_LINE:
                continue
            out.append({"repo": repo.name, "path": p.relative_to(repo).as_posix(), "line": n,
                        "label": gt == "T", "category": r["Category"], "text": lines[n - 1]})
    return out


def split_by_repo(rows: list[dict], test_fraction: float = 0.3) -> tuple[list[dict], list[dict]]:
    """Deterministic repo-level split (hash of repo id) so no repo appears in both sets."""
    def is_test(repo: str) -> bool:
        return (zlib.crc32(repo.encode()) % 100) < test_fraction * 100
    return [r for r in rows if not is_test(r["repo"])], [r for r in rows if is_test(r["repo"])]


def evaluate_rows(rows: list[dict], mode: str) -> dict:
    tp = fp = tn = fn = 0
    cat = defaultdict(lambda: [0, 0])   # category -> [positives found, positives total]
    for r in rows:
        hit = bool(detect(r["text"], r["path"], mode))
        if r["label"]:
            tp += hit
            fn += not hit
            cat[r["category"]][0] += hit
            cat[r["category"]][1] += 1
        else:
            fp += hit
            tn += not hit
    out = metrics(tp, fp, tn, fn)
    out["recall_by_category"] = {k: f"{a}/{b}" for k, (a, b) in sorted(cat.items(), key=lambda kv: -kv[1][1])[:8]}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", required=True)
    ap.add_argument("--repos", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    rows = load_labelled_lines(a.meta, a.repos)
    train, test = split_by_repo(rows)
    print(f"labelled lines: {len(rows)} ({sum(r['label'] for r in rows)} true) | "
          f"train repos {len({r['repo'] for r in train})}, test repos {len({r['repo'] for r in test})}")
    res = {"test_lines": len(test), "test_true": sum(r["label"] for r in test)}
    cols = ["precision", "recall", "fpr", "f1", "mcc"]
    print(f"\n== held-out repos: {len(test)} lines ({res['test_true']} true)")
    print(f"{'detector':<14}" + "".join(f"{c:>12}" for c in cols))
    for name, mode in (("rules_only", "none"), ("heuristic", "heuristic"), ("ml", "auto")):
        res[name] = evaluate_rows(test, mode)
        print(f"{name:<14}" + "".join(f"{res[name][c]:>12}" for c in cols))
    print("recall by category (ml):", res["ml"]["recall_by_category"])
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
