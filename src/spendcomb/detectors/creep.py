"""FR-6 price-hike and multi-step subscription creep detector."""

from __future__ import annotations

import datetime
import json
from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal

from spendcomb.models import (
    Finding,
    SubscriptionRule,
    SubscriptionSeries,
    build_alert_key,
    canonical_decimal_str,
)
from spendcomb.normalize import merchant_pattern_matches

_TWO_PLACES = Decimal("0.01")


def _merchant_matches(pattern: str, merchant_key: str) -> bool:
    """Match like lifecycle detection (regex, case-insensitive); literal if invalid regex."""
    return merchant_pattern_matches(pattern, merchant_key)


def _baseline_for_series(
    series: SubscriptionSeries,
    rules: Sequence[SubscriptionRule],
) -> Decimal:
    for rule in rules:
        if (
            rule.account == series.account
            and rule.currency == series.currency
            and _merchant_matches(rule.merchant_match, series.merchant_key)
        ):
            return rule.expected_amount
    prior = series.amounts[:-1]
    if not prior:
        return series.median_amount
    ordered = sorted(prior)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return ((ordered[mid - 1] + ordered[mid]) / Decimal("2")).quantize(
        _TWO_PLACES, rounding=ROUND_HALF_UP
    )


def _recent_points(
    series: SubscriptionSeries, as_of_date: datetime.date
) -> list[tuple[datetime.date, Decimal, str]]:
    cutoff = as_of_date - datetime.timedelta(days=365)
    tx_ids = series.tx_ids if len(series.tx_ids) == len(series.dates) else ("",) * len(series.dates)
    return [
        (dt, amt, tid)
        for dt, amt, tid in zip(series.dates, series.amounts, tx_ids, strict=True)
        if cutoff <= dt <= as_of_date
    ]


def _is_monotonic_creep(recent: Sequence[Decimal]) -> bool:
    if len(recent) < 3:
        return False
    increases = sum(1 for i in range(1, len(recent)) if recent[i] > recent[i - 1])
    decreases = sum(1 for i in range(1, len(recent)) if recent[i] < recent[i - 1])
    return increases >= 2 and decreases == 0 and recent[-1] > recent[0]


def detect_price_creep(
    series_list: Sequence[SubscriptionSeries],
    rules: Sequence[SubscriptionRule],
    *,
    as_of_date: datetime.date,
    min_amount: Decimal = Decimal("1.00"),
    min_pct: Decimal = Decimal("5.0"),
) -> list[Finding]:
    """Emit price_hike for threshold breaches and price_creep for stepped 12m increases."""
    findings: list[Finding] = []
    for series in series_list:
        if len(series.amounts) < 2:
            continue
        baseline = _baseline_for_series(series, rules)
        if baseline <= Decimal("0"):
            continue
        delta = (series.latest_amount - baseline).quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
        pct = ((delta / baseline) * Decimal("100")).quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
        if delta >= min_amount and pct >= min_pct:
            findings.append(
                Finding(
                    rule_id="price_hike",
                    severity="medium" if pct < Decimal("25.0") else "high",
                    title=f"Subscription price hike: {series.merchant_key}",
                    detail=(
                        f"{series.merchant_key} rose from {baseline} to "
                        f"{series.latest_amount} {series.currency} (+{delta}, +{pct}%)."
                    ),
                    account=series.account,
                    currency=series.currency,
                    amount=series.latest_amount,
                    event_date=series.last_date,
                    tx_id=series.tx_ids[-1],
                    merchant_key=series.merchant_key,
                    delta_amount=delta,
                    delta_pct=pct,
                    alert_key=build_alert_key(
                        "price_hike",
                        json.dumps(
                            [
                                series.account,
                                series.currency,
                                series.merchant_key,
                                canonical_decimal_str(series.latest_amount),
                            ],
                            separators=(",", ":"),
                        ),
                    ),
                )
            )
        else:
            recent_pts = _recent_points(series, as_of_date)
            recent = [amt for _, amt, _ in recent_pts]
            if _is_monotonic_creep(recent):
                first_amt = recent[0]
                if first_amt <= Decimal("0"):
                    continue
                last_dt, last_amt, last_tx_id = recent_pts[-1]
                total_delta = (last_amt - first_amt).quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
                total_pct = ((total_delta / first_amt) * Decimal("100")).quantize(
                    _TWO_PLACES, rounding=ROUND_HALF_UP
                )
                findings.append(
                    Finding(
                        rule_id="price_creep",
                        severity="medium",
                        title=f"Multi-step price creep: {series.merchant_key}",
                        detail=(
                            f"{series.merchant_key} stepped up repeatedly over 12 months "
                            f"from {first_amt} to {last_amt} {series.currency} "
                            f"(+{total_delta}, +{total_pct}%)."
                        ),
                        account=series.account,
                        currency=series.currency,
                        amount=last_amt,
                        event_date=last_dt,
                        tx_id=last_tx_id or None,
                        merchant_key=series.merchant_key,
                        delta_amount=total_delta,
                        delta_pct=total_pct,
                        alert_key=build_alert_key(
                            "price_creep",
                            json.dumps(
                                [
                                    series.account,
                                    series.currency,
                                    series.merchant_key,
                                    canonical_decimal_str(last_amt),
                                ],
                                separators=(",", ":"),
                            ),
                        ),
                    )
                )
    return findings
