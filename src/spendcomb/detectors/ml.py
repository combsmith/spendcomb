"""Optional multivariate outlier detector using numpy/scipy ECOD (spendcomb[ml])."""

from __future__ import annotations

import datetime
import math
from collections import defaultdict
from collections.abc import Callable, Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Finding, Transaction
from spendcomb.normalize import normalize_merchant

_FOUR_PLACES = Decimal("0.0001")


def _decimal_median(values: Sequence[Decimal]) -> Decimal:
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / Decimal("2")


def _build_feature_rows(
    transactions: Sequence[Transaction],
    merchant_aliases: dict[str, str] | None,
) -> tuple[list[Transaction], list[str], list[Decimal], list[list[float]]]:
    """Build 4D log-scaled feature rows using non-fraud baseline stats and Decimal deltas."""
    eligible = sorted(transactions, key=lambda t: (t.posted_date, t.tx_id))
    baseline_by_key: dict[tuple[str, str], list[tuple[int, Decimal]]] = defaultdict(list)
    baseline_all: list[tuple[int, Decimal]] = []
    mkeys: list[str] = []
    for idx, tx in enumerate(eligible):
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        mkeys.append(mkey)
        if tx.verdict in (None, "legit"):
            baseline_by_key[(tx.account, mkey)].append((idx, tx.amount))
            baseline_all.append((idx, tx.amount))

    last_seen: dict[tuple[str, str], datetime.date] = {}
    rows: list[list[float]] = []
    medians: list[Decimal] = []
    gaps: list[float | None] = []
    gap_keys: list[tuple[str, str]] = []
    for idx, (tx, mkey) in enumerate(zip(eligible, mkeys, strict=True)):
        key = (tx.account, mkey)
        non_self_key = [amt for j, amt in baseline_by_key[key] if j != idx]
        if len(non_self_key) >= 2:
            med = _decimal_median(non_self_key)
        else:
            non_self_all = [amt for j, amt in baseline_all if j != idx]
            med = _decimal_median(non_self_all) if non_self_all else Decimal("0")
        prev_date = last_seen.get(key)
        gap_days = float((tx.posted_date - prev_date).days) if prev_date is not None else None
        if tx.verdict in (None, "legit"):
            last_seen[key] = tx.posted_date
        gaps.append(gap_days)
        gap_keys.append(key)
        rows.append(
            [
                math.log1p(float(tx.amount)),
                math.log1p(float(len(non_self_key))),
                math.log1p(float(abs(tx.amount - med))),
                0.0,
            ]
        )
        medians.append(med)
    # Impute missing first-seen intervals with a neutral (median) value so the
    # first transaction of a group is not an artificial temporal outlier.
    known = sorted(g for g in gaps if g is not None)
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
    return eligible, mkeys, medians, rows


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
    eligible, mkeys, medians, rows = _build_feature_rows(txs, merchant_aliases)
    if len(rows) < min_samples:
        return []
    if model_factory is not None:
        labels, scores = _fit_custom_model(rows, contamination, model_factory)
    else:
        labels, scores = _fit_default_ecod(rows, contamination)

    findings: list[Finding] = []
    for tx, mkey, med, label, score in zip(eligible, mkeys, medians, labels, scores, strict=True):
        if not math.isfinite(score) or label != 1 or tx.amount <= med:
            continue
        score_dec = Decimal(str(score)).quantize(_FOUR_PLACES, rounding=ROUND_HALF_UP)
        findings.append(
            Finding(
                rule_id="ml_ecod_outlier",
                severity="low",
                title=f"ML outlier charge: {mkey}",
                detail=(
                    f"ECOD flagged {tx.amount} {tx.currency} at {mkey} on "
                    f"{tx.posted_date.isoformat()} above merchant median {med} (score {score_dec})."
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
