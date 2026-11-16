from secretsentry.classifier import features, FEATURES, load_model
from secretsentry.evaluate import build_corpus, build_heldout_corpus, metrics, run


def test_metrics_math():
    m = metrics(tp=8, fp=2, tn=88, fn=2)
    assert m["precision"] == 0.8 and m["recall"] == 0.8 and m["fpr"] == round(2 / 90, 4)
    assert metrics(0, 0, 0, 0)["mcc"] == 0.0   # no division by zero


def test_corpus_is_reproducible():
    assert [s.text for s in build_corpus(50, 7)] == [s.text for s in build_corpus(50, 7)]
    assert [s.text for s in build_heldout_corpus(50, 7)] == [s.text for s in build_heldout_corpus(50, 7)]


def test_feature_vector_matches_schema():
    assert len(features("generic-secret", "abc123XYZ!", 'k = "abc123XYZ!"', "a.py")) == len(FEATURES)


def test_classifiers_beat_rules_baseline_without_losing_recall():
    r = run(600, seed=3)
    for s in ("in_distribution", "held_out"):
        base, heur = r[s]["rules_only"], r[s]["heuristic"]
        assert heur["mcc"] > base["mcc"] and heur["recall"] >= 0.98
        if load_model() is not None:
            ml = r[s]["ml"]
            assert ml["mcc"] > heur["mcc"] and ml["recall"] >= 0.98
