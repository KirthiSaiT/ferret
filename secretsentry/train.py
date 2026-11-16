"""Train the stage-2 classifier.

Synthetic only:   python -m secretsentry.train
Add real data:    python -m secretsentry.train --meta <CredData/meta> --repos <checkouts> [--real-only]

Real rows come from the TRAIN side of the repo-level split in benchmark.py; the held-out test repos are
never used for training.
"""
from __future__ import annotations

import argparse

from .classifier import MODEL_PATH, features, train
from .detector import candidates
from .evaluate import build_corpus


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=8000)
    ap.add_argument("--seed", type=int, default=1000)
    ap.add_argument("--meta")
    ap.add_argument("--repos")
    ap.add_argument("--real-only", action="store_true")
    a = ap.parse_args()
    X, y = [], []
    if not a.real_only:
        for s in build_corpus(a.n, a.seed):
            for rule_id, _svc, secret, _ln, _crit, line in candidates(s.text):
                X.append(features(rule_id, secret, line, s.path))
                y.append(int(s.label))
    n_syn = len(y)
    if a.meta and a.repos:
        from .benchmark import load_labelled_lines, split_by_repo
        real_train, _ = split_by_repo(load_labelled_lines(a.meta, a.repos))
        for r in real_train:
            for rule_id, _svc, secret, _ln, _crit, line in candidates(r["text"]):
                X.append(features(rule_id, secret, line, r["path"]))
                y.append(int(r["label"]))
    model = train(X, y)
    model.meta = {"synthetic_candidates": n_syn, "real_candidates": len(y) - n_syn, "positives": sum(y)}
    model.save()
    print(f"trained on {len(y)} candidates ({n_syn} synthetic, {len(y) - n_syn} real; {sum(y)} positive) -> {MODEL_PATH}")


if __name__ == "__main__":
    main()
