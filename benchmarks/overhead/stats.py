"""Exact statistics for the overhead benchmark. Standard library only.

Conventions (stated once, used everywhere):

* Samples are integer nanoseconds from ``time.perf_counter_ns``.
* A percentile is the linear interpolation between closest ranks (the same
  definition as numpy's default): position ``q * (n - 1)`` in the sorted list.
  Percentiles are computed from raw samples, never from a histogram.
* A "run" is one process lifetime (one arm of one round). Calls inside a run
  are autocorrelated (same process, same cache state, same neighbour noise), so
  every confidence interval here resamples *runs*, not calls. Resampling calls
  would give intervals that are far too narrow.
* Overhead is ``through - direct``. A run of one arm is paired with the run of
  the other arm from the same round (they ran back to back, in alternating
  order, so drift and neighbour noise hit both).
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Sequence

QUANTILES = (0.5, 0.9, 0.99, 0.999)
QNAMES = {0.5: "p50", 0.9: "p90", 0.99: "p99", 0.999: "p99.9"}


def percentile(sorted_values: Sequence[float], q: float) -> float:
    """Linear-interpolated percentile of an already sorted sequence, q in [0, 1]."""
    n = len(sorted_values)
    if n == 0:
        raise ValueError("no values")
    if not 0.0 <= q <= 1.0:
        raise ValueError("q must be in [0, 1]")
    if n == 1:
        return float(sorted_values[0])
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac


def mean(values: Sequence[float]) -> float:
    return math.fsum(values) / len(values)


def stdev(values: Sequence[float]) -> float:
    """Sample standard deviation (n - 1). 0.0 for fewer than two values."""
    n = len(values)
    if n < 2:
        return 0.0
    m = mean(values)
    return math.sqrt(math.fsum((v - m) ** 2 for v in values) / (n - 1))


def summarize(samples: Sequence[float]) -> dict[str, float]:
    """p50/p90/p99/p99.9/max/min/mean/stdev/n of raw samples (same unit as input)."""
    ordered = sorted(samples)
    out: dict[str, float] = {"n": float(len(ordered))}
    for q in QUANTILES:
        out[QNAMES[q]] = percentile(ordered, q)
    out["min"] = float(ordered[0])
    out["max"] = float(ordered[-1])
    out["mean"] = mean(ordered)
    out["stdev"] = stdev(ordered)
    return out


def trimmed_copy(samples: Sequence[float], drop_fraction: float = 0.001) -> list[float]:
    """A COPY without the slowest ``drop_fraction`` of samples (default 0.1%).

    Only ever shown next to the untrimmed numbers and labelled as trimmed. It
    exists to show how much of a mean or stdev a handful of spikes carries.
    """
    ordered = sorted(samples)
    keep = len(ordered) - int(len(ordered) * drop_fraction)
    return ordered[:keep]


def bootstrap_ci(
    values: Sequence[float],
    stat: Callable[[list[float]], float],
    *,
    resamples: int = 10_000,
    alpha: float = 0.05,
    rng: random.Random | None = None,
) -> tuple[float, float]:
    """Percentile bootstrap interval for ``stat`` over ``values`` (iid resample)."""
    if len(values) == 0:
        raise ValueError("no values")
    rng = rng or random.Random(0)
    n = len(values)
    vals = list(values)
    reps = []
    for _ in range(resamples):
        reps.append(stat([vals[rng.randrange(n)] for _ in range(n)]))
    reps.sort()
    return percentile(reps, alpha / 2), percentile(reps, 1 - alpha / 2)


def _median(xs: list[float]) -> float:
    return percentile(sorted(xs), 0.5)


def run_quantiles(runs: Sequence[Sequence[float]], q: float) -> list[float]:
    """One value per run: that run's q-quantile."""
    return [percentile(sorted(r), q) for r in runs]


def spread(values: Sequence[float]) -> dict[str, float]:
    """min / median / max of per-run values: the honest run-to-run variance."""
    return {"min": min(values), "median": _median(list(values)), "max": max(values)}


def paired_overhead(
    direct_runs: Sequence[Sequence[float]],
    through_runs: Sequence[Sequence[float]],
    *,
    quantiles: Sequence[float] = (0.5, 0.99),
    resamples: int = 2_000,
    pair_resamples: int = 10_000,
    seed: int = 1,
) -> dict[str, dict[str, object]]:
    """Overhead (through - direct) per quantile, with two bootstrap intervals.

    ``direct_runs[i]`` and ``through_runs[i]`` are paired (same round).

    For each quantile q the result holds:

    * ``pair_deltas``: per-pair ``q(through_i) - q(direct_i)``, one per round.
    * ``pair_median`` and ``pair_median_ci95``: median of those deltas and a
      bootstrap 95% interval for it (resampling the pairs).
    * ``pair_spread``: min / median / max of the deltas.
    * ``pooled``: ``q(all through calls) - q(all direct calls)`` with a 95%
      interval from a cluster bootstrap (resample whole pairs of runs with
      replacement, pool their calls, recompute). The pooled figure is the
      "what do callers see across the whole benchmark" number; the cluster
      bootstrap keeps the autocorrelation inside a run.
    """
    if len(direct_runs) != len(through_runs):
        raise ValueError("direct and through need the same number of runs")
    n = len(direct_runs)
    if n == 0:
        raise ValueError("no runs")
    rng = random.Random(seed)
    sorted_d = [sorted(r) for r in direct_runs]
    sorted_t = [sorted(r) for r in through_runs]
    pooled_d = sorted(x for r in direct_runs for x in r)
    pooled_t = sorted(x for r in through_runs for x in r)
    out: dict[str, dict[str, object]] = {}
    # Pre-draw the cluster resamples once so every quantile uses the same ones.
    draws = [[rng.randrange(n) for _ in range(n)] for _ in range(resamples)]
    boot_d: list[list[float]] = []
    boot_t: list[list[float]] = []
    if n > 1:
        for idx in draws:
            boot_d.append(sorted(x for i in idx for x in sorted_d[i]))
            boot_t.append(sorted(x for i in idx for x in sorted_t[i]))
    for q in quantiles:
        deltas = [percentile(sorted_t[i], q) - percentile(sorted_d[i], q) for i in range(n)]
        if n > 1:
            lo, hi = bootstrap_ci(
                deltas, _median, resamples=pair_resamples, rng=random.Random(seed + 1)
            )
            diffs = sorted(percentile(boot_t[k], q) - percentile(boot_d[k], q)
                           for k in range(len(draws)))
            plo, phi = percentile(diffs, 0.025), percentile(diffs, 0.975)
        else:
            lo = hi = deltas[0]
            plo = phi = float("nan")
        out[QNAMES.get(q, f"q{q}")] = {
            "pair_deltas": deltas,
            "pair_median": _median(deltas),
            "pair_median_ci95": [lo, hi],
            "pair_spread": spread(deltas),
            "pooled": percentile(pooled_t, q) - percentile(pooled_d, q),
            "pooled_ci95": [plo, phi],
            "direct_pooled": percentile(pooled_d, q),
            "through_pooled": percentile(pooled_t, q),
            "direct_run_spread": spread(run_quantiles(direct_runs, q)),
            "through_run_spread": spread(run_quantiles(through_runs, q)),
        }
    return out
