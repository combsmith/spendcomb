"""Optional multivariate outlier detector powered by PyOD ECOD (spendcomb[ml])."""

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

_TWO_PLACES = Decimal("0.01")
_FOUR_PLACES = Decimal("0.0001")


def _decimal_median(values: Sequence[Decimal]) -> Decimal:
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return ((ordered[mid - 1] + ordered[mid]) / Decimal("2")).quantize(
        _TWO_PLACES, rounding=ROUND_HALF_UP
    )


def _build_feature_rows(
    transactions: Sequence[Transaction],
    merchant_aliases: dict[str, str] | None,
) -> tuple[list[Transaction], list[str], list[Decimal], list[list[float]]]:
    """Build 4D log-scaled feature rows for positive outflows in pure Python."""
    eligible = sorted(
        (tx for tx in transactions if tx.amount > Decimal("0")),
        key=lambda t: (t.posted_date, t.tx_id),
    )
    amounts_by_key: dict[tuple[str, str, str], list[Decimal]] = defaultdict(list)
    mkeys: list[str] = []
    for tx in eligible:
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        mkeys.append(mkey)
        amounts_by_key[(tx.account, tx.currency, mkey)].append(tx.amount)

    medians_by_key: dict[tuple[str, str, str], Decimal] = {
        k: _decimal_median(vals) for k, vals in amounts_by_key.items()
    }
    counts_by_key: dict[tuple[str, str, str], int] = {
        k: len(vals) for k, vals in amounts_by_key.items()
    }
    last_seen: dict[tuple[str, str, str], datetime.date] = {}
    rows: list[list[float]] = []
    medians: list[Decimal] = []
    for tx, mkey in zip(eligible, mkeys, strict=True):
        key = (tx.account, tx.currency, mkey)
        med = medians_by_key[key]
        prev_date = last_seen.get(key)
        gap_days = float((tx.posted_date - prev_date).days) if prev_date is not None else 365.0
        last_seen[key] = tx.posted_date
        amt_f = float(tx.amount)
        rows.append(
            [
                math.log1p(amt_f),
                math.log1p(float(counts_by_key[key])),
                math.log1p(abs(amt_f - float(med))),
                gap_days,
            ]
        )
        medians.append(med)
    return eligible, mkeys, medians, rows


def _fit_default_ecod(
    rows: list[list[float]], contamination: float
) -> tuple[list[int], list[float]]:
    try:
        import numpy as np  # type: ignore[import-not-found]
        from pyod.models.ecod import ECOD  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ConfigurationError(
            "ML extra not installed. Install with: pip install 'spendcomb[ml]'"
        ) from exc
    matrix = np.asarray(rows, dtype=float)
    model = ECOD(contamination=contamination)
    model.fit(matrix)
    labels = [int(v) for v in model.labels_]
    scores = [float(v) for v in model.decision_scores_]
    return labels, scores


def _detect_for_currency(
    transactions: Sequence[Transaction],
    min_samples: int,
    contamination: float,
    merchant_aliases: dict[str, str] | None,
    model_factory: Callable[[float], Any] | None,
) -> list[Finding]:
    eligible, mkeys, medians, rows = _build_feature_rows(transactions, merchant_aliases)
    if len(rows) < min_samples:
        return []
    if model_factory is not None:
        model = model_factory(contamination)
        model.fit(rows)
        labels = [int(v) for v in model.labels_]
        scores = [float(v) for v in model.decision_scores_]
    else:
        labels, scores = _fit_default_ecod(rows, contamination)

    findings: list[Finding] = []
    for tx, mkey, med, label, score in zip(eligible, mkeys, medians, labels, scores, strict=True):
        if label != 1 or tx.amount <= med:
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
    """Flag upward multivariate spend outliers using optional PyOD ECOD."""
    if min_samples < 2:
        raise ConfigurationError("min_samples must be >= 2")
    if not (0.0 < contamination <= 0.5):
        raise ConfigurationError("contamination must be in (0, 0.5]")
    by_currency: dict[str, list[Transaction]] = defaultdict(list)
    for tx in transactions:
        by_currency[tx.currency].append(tx)
    findings: list[Finding] = []
    for currency in sorted(by_currency):
        findings.extend(
            _detect_for_currency(
                by_currency[currency], min_samples, contamination, merchant_aliases, model_factory
            )
        )
    return findings
