"""Optional multivariate outlier detector using numpy/scipy ECOD (spendcomb[ml])."""

from __future__ import annotations

import bisect
import datetime
import math
from collections import defaultdict
from collections.abc import Callable, Sequence
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Finding, Transaction
from spendcomb.normalize import normalize_merchant

_FOUR_PLACES = Decimal("0.0001")


def _leave_one_out_median(sorted_vals: Sequence[Decimal], skip_value: Decimal | None) -> Decimal:
    """Return the exact Decimal median in O(log n), virtually skipping one occurrence."""
    n = len(sorted_vals)
    if skip_value is None:
        if n == 0:
            return Decimal("0")
        mid = n // 2
        if n % 2 == 1:
            return sorted_vals[mid]
        return (sorted_vals[mid - 1] + sorted_vals[mid]) / Decimal("2")
    m = n - 1
    if m <= 0:
        return Decimal("0")
    skip_idx = bisect.bisect_left(sorted_vals, skip_value)

    def _at(pos: int) -> Decimal:
        return sorted_vals[pos if pos < skip_idx else pos + 1]

    mid = m // 2
    if m % 2 == 1:
        return _at(mid)
    return (_at(mid - 1) + _at(mid)) / Decimal("2")


def _build_feature_rows(
    transactions: Sequence[Transaction],
    merchant_aliases: dict[str, str] | None,
) -> tuple[list[Transaction], list[str], list[Decimal], list[bool], list[list[float]]]:
    """Build 4D log-scaled feature rows using O(n log n) non-fraud baseline order stats."""
    eligible = sorted(transactions, key=lambda t: (t.posted_date, t.tx_id))
    baseline_by_key: dict[tuple[str, str], list[Decimal]] = defaultdict(list)
    baseline_all: list[Decimal] = []
    mkeys: list[str] = []
    for tx in eligible:
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        mkeys.append(mkey)
        if tx.verdict in (None, "legit"):
            baseline_by_key[(tx.account, mkey)].append(tx.amount)
            baseline_all.append(tx.amount)

    sorted_by_key = {k: sorted(vals) for k, vals in baseline_by_key.items()}
    sorted_all = sorted(baseline_all)

    last_seen: dict[tuple[str, str], datetime.date] = {}
    rows: list[list[float]] = []
    medians: list[Decimal] = []
    used_fallback: list[bool] = []
    gaps: list[float | None] = []
    gap_keys: list[tuple[str, str]] = []
    for tx, mkey in zip(eligible, mkeys, strict=True):
        key = (tx.account, mkey)
        is_base = tx.verdict in (None, "legit")
        key_vals = sorted_by_key.get(key, [])
        non_self_count = len(key_vals) - (1 if is_base else 0)
        if non_self_count >= 2:
            med = _leave_one_out_median(key_vals, tx.amount if is_base else None)
            is_fallback = False
        else:
            med = _leave_one_out_median(sorted_all, tx.amount if is_base else None)
            is_fallback = True
        prev_date = last_seen.get(key)
        gap_days = float((tx.posted_date - prev_date).days) if prev_date is not None else None
        if is_base:
            last_seen[key] = tx.posted_date
        gaps.append(gap_days)
        gap_keys.append(key)
        rows.append(
            [
                math.log1p(float(tx.amount)),
                math.log1p(float(non_self_count)),
                math.log1p(float(abs(tx.amount - med))),
                0.0,
            ]
        )
        medians.append(med)
        used_fallback.append(is_fallback)
    # Impute missing first-seen intervals from baseline-only intervals so non-baseline
    # verdicts cannot skew the overall fallback gap.
    known = sorted(
        g
        for tx, g in zip(eligible, gaps, strict=True)
        if g is not None and tx.verdict in (None, "legit")
    )
    overall = known[len(known) // 2] if known else 0.0
    per_key: dict[tuple[str, str], list[float]] = defaultdict(list)
    for tx, g, k in zip(eligible, gaps, gap_keys, strict=True):
        if g is not None and tx.verdict in (None, "legit"):
            per_key[k].append(g)
    for row, g, k in zip(rows, gaps, gap_keys, strict=True):
        if g is None:
            vals = sorted(per_key.get(k, []))
            g = vals[len(vals) // 2] if vals else overall
        row[3] = g
    return eligible, mkeys, medians, used_fallback, rows


def _fit_default_ecod(
    rows: list[list[float]], contamination: float
) -> tuple[list[int], list[float]]:
    """Compute vectorized ECOD tail-probability scores using numpy/scipy/scikit-learn."""
    try:
        import numpy as np  # type: ignore[import-not-found]
        import sklearn  # noqa: F401  # type: ignore[import-not-found]
        from scipy.stats import rankdata, skew  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ConfigurationError(
            "ML extra not installed. Install with: pip install 'spendcomb[ml]'"
        ) from exc

    matrix = np.asarray(rows, dtype=float)
    n_samples, n_features = matrix.shape
    u_left = np.empty_like(matrix)
    u_right = np.empty_like(matrix)
    skews = np.zeros(n_features, dtype=float)
    for col_idx in range(n_features):
        col = matrix[:, col_idx]
        u_left[:, col_idx] = -np.log(rankdata(col, method="max") / n_samples)
        u_right[:, col_idx] = -np.log(rankdata(-col, method="max") / n_samples)
        if float(np.ptp(col)) > 0.0:
            s_val = float(skew(col))
            skews[col_idx] = 0.0 if math.isnan(s_val) else s_val
    u_skew = np.where(skews < 0.0, u_left, u_right)
    raw_scores = np.maximum(
        np.maximum(u_left.sum(axis=1), u_right.sum(axis=1)),
        u_skew.sum(axis=1),
    )
    cutoff = float(np.quantile(raw_scores, 1.0 - contamination))
    labels = [1 if float(sc) > cutoff else 0 for sc in raw_scores]
    scores = [float(sc) for sc in raw_scores]
    return labels, scores


def _fit_custom_model(
    rows: list[list[float]],
    contamination: float,
    model_factory: Callable[[float], Any],
) -> tuple[list[int], list[float]]:
    model = model_factory(contamination)
    model.fit(rows)
    if hasattr(model, "labels_") and hasattr(model, "decision_scores_"):
        return [int(v) for v in model.labels_], [float(v) for v in model.decision_scores_]
    preds = [1 if int(v) == -1 else 0 for v in model.predict(rows)]
    raw_scores = [-float(v) for v in model.score_samples(rows)]
    return preds, raw_scores


def _score_currency_partition(
    txs: Sequence[Transaction],
    *,
    min_samples: int,
    contamination: float,
    merchant_aliases: dict[str, str] | None,
    model_factory: Callable[[float], Any] | None,
) -> list[Finding]:
    eligible, mkeys, medians, used_fallback, rows = _build_feature_rows(txs, merchant_aliases)
    if len(rows) < min_samples:
        return []
    if model_factory is not None:
        labels, scores = _fit_custom_model(rows, contamination, model_factory)
    else:
        labels, scores = _fit_default_ecod(rows, contamination)

    findings: list[Finding] = []
    for tx, mkey, med, is_fallback, label, score in zip(
        eligible, mkeys, medians, used_fallback, labels, scores, strict=True
    ):
        if not math.isfinite(score) or label != 1 or tx.amount <= med:
            continue
        try:
            score_dec = Decimal(str(score)).quantize(_FOUR_PLACES, rounding=ROUND_HALF_UP)
        except InvalidOperation:
            continue
        baseline_label = "currency baseline median" if is_fallback else "merchant median"
        findings.append(
            Finding(
                rule_id="ml_ecod_outlier",
                severity="low",
                title=f"ML outlier charge: {mkey}",
                detail=(
                    f"ECOD flagged {tx.amount} {tx.currency} at {mkey} on "
                    f"{tx.posted_date.isoformat()} above {baseline_label} {med} "
                    f"(score {score_dec})."
                ),
                account=tx.account,
                currency=tx.currency,
                amount=tx.amount,
                event_date=tx.posted_date,
                tx_id=tx.tx_id,
                merchant_key=mkey,
                score=score_dec,
            )
        )
    return findings


def detect_ml_outliers(
    transactions: Sequence[Transaction],
    *,
    min_samples: int = 12,
    contamination: float = 0.05,
    merchant_aliases: dict[str, str] | None = None,
    model_factory: Callable[[float], Any] | None = None,
) -> list[Finding]:
    """Flag upward multivariate spend outliers independently per currency."""
    if min_samples < 2:
        raise ConfigurationError("min_samples must be >= 2")
    if not (0.0 < contamination <= 0.5):
        raise ConfigurationError("contamination must be in (0, 0.5]")

    by_currency: dict[str, list[Transaction]] = defaultdict(list)
    for tx in transactions:
        if tx.amount > Decimal("0"):
            by_currency[tx.currency].append(tx)

    findings: list[Finding] = []
    for currency in sorted(by_currency):
        findings.extend(
            _score_currency_partition(
                by_currency[currency],
                min_samples=min_samples,
                contamination=contamination,
                merchant_aliases=merchant_aliases,
                model_factory=model_factory,
            )
        )
    findings.sort(key=lambda f: (f.event_date, f.account, f.tx_id or ""))
    return findings
