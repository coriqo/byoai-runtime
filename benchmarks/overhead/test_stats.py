"""Unit tests for stats.py with synthetic data. Run: python -m pytest benchmarks/overhead/test_stats.py
(not under tests/, so the repo's CI does not collect it)."""

from __future__ import annotations

import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stats  # noqa: E402


def test_percentile_known_values():
    xs = list(range(1, 101))  # 1..100
    assert stats.percentile(xs, 0.0) == 1
    assert stats.percentile(xs, 1.0) == 100
    assert math.isclose(stats.percentile(xs, 0.5), 50.5)
    assert math.isclose(stats.percentile(xs, 0.99), 99.01)
    assert stats.percentile([7], 0.99) == 7


def test_percentile_matches_manual_interpolation():
    xs = [10, 20, 30, 40]
    assert math.isclose(stats.percentile(xs, 0.5), 25.0)
    assert math.isclose(stats.percentile(xs, 0.25), 17.5)


def test_percentile_rejects_bad_input():
    for bad in (lambda: stats.percentile([], 0.5), lambda: stats.percentile([1], 1.5)):
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_mean_stdev():
    xs = [2, 4, 4, 4, 5, 5, 7, 9]
    assert math.isclose(stats.mean(xs), 5.0)
    assert math.isclose(stats.stdev(xs), math.sqrt(32 / 7))
    assert stats.stdev([3]) == 0.0


def test_summarize_keys_and_order():
    s = stats.summarize([5, 1, 3, 2, 4])
    assert s["min"] == 1 and s["max"] == 5 and s["p50"] == 3 and s["n"] == 5
    assert s["p50"] <= s["p90"] <= s["p99"] <= s["p99.9"] <= s["max"]


def test_trimmed_copy_is_a_copy_and_drops_only_the_top():
    xs = list(range(1000))
    t = stats.trimmed_copy(xs, 0.01)
    assert len(t) == 990 and max(t) == 989 and len(xs) == 1000


def test_bootstrap_ci_covers_true_median():
    rng = random.Random(5)
    xs = [rng.gauss(100, 10) for _ in range(200)]
    lo, hi = stats.bootstrap_ci(xs, stats._median, resamples=1500, rng=random.Random(1))
    assert lo < 100 < hi and hi - lo < 6


def test_bootstrap_ci_is_deterministic_for_a_seed():
    xs = [1, 2, 3, 4, 5, 6, 7]
    a = stats.bootstrap_ci(xs, stats._median, resamples=200, rng=random.Random(3))
    b = stats.bootstrap_ci(xs, stats._median, resamples=200, rng=random.Random(3))
    assert a == b


def _runs(rng, runs, calls, base, jitter, extra=0.0, tail=0.0):
    out = []
    for _ in range(runs):
        r = []
        for _ in range(calls):
            v = base + rng.expovariate(1 / jitter) + extra
            if tail and rng.random() < 0.03:
                v += tail
            r.append(v)
        out.append(r)
    return out


def test_paired_overhead_recovers_a_known_shift():
    rng = random.Random(11)
    direct = _runs(rng, 15, 600, 100.0, 5.0)
    through = _runs(rng, 15, 600, 100.0, 5.0, extra=40.0)
    res = stats.paired_overhead(direct, through, resamples=300, pair_resamples=1500)
    p50 = res["p50"]
    assert 38 < p50["pair_median"] < 42
    lo, hi = p50["pair_median_ci95"]
    assert lo < 40 < hi
    plo, phi = p50["pooled_ci95"]
    assert plo < 40 < phi
    assert len(p50["pair_deltas"]) == 15


def test_paired_overhead_sees_a_tail_only_effect():
    rng = random.Random(12)
    direct = _runs(rng, 15, 1000, 100.0, 2.0)
    through = _runs(rng, 15, 1000, 100.0, 2.0, tail=500.0)
    res = stats.paired_overhead(direct, through, resamples=300, pair_resamples=1500)
    assert abs(res["p50"]["pair_median"]) < 3          # median unchanged
    assert res["p99"]["pair_median"] > 100             # p99 shifted by the tail


def test_pairing_matters_when_drift_hits_both_arms():
    # Slow drift shared by both arms: paired deltas stay ~0 while the unpaired
    # run-medians spread widely.
    rng = random.Random(13)
    direct, through = [], []
    for i in range(15):
        drift = i * 20.0
        direct.append([100 + drift + rng.random() for _ in range(300)])
        through.append([100 + drift + rng.random() for _ in range(300)])
    res = stats.paired_overhead(direct, through, resamples=200, pair_resamples=1000)
    assert abs(res["p50"]["pair_median"]) < 1
    spread = res["p50"]["direct_run_spread"]
    assert spread["max"] - spread["min"] > 250


def test_single_pair_does_not_crash():
    res = stats.paired_overhead([[1, 2, 3]], [[2, 3, 4]], resamples=10, pair_resamples=10)
    assert res["p50"]["pair_median"] == 1


def test_mismatched_runs_rejected():
    try:
        stats.paired_overhead([[1]], [[1], [2]])
    except ValueError:
        return
    raise AssertionError("expected ValueError")
