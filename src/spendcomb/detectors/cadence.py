"""FR-5 recurring charge cadence miner with strict Decimal arithmetic."""

from __future__ import annotations

import datetime
from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal
from statistics import median

from spendcomb.models import CadenceType, SubscriptionSeries, Transaction
from spendcomb.normalize import normalize_merchant

_CADENCE_WINDOWS: tuple[tuple[CadenceType, int, int, Decimal, int], ...] = (
    ("weekly", 5, 9, Decimal("52"), 4),
    ("biweekly", 12, 16, Decimal("26"), 3),
    ("monthly", 24, 35, Decimal("12"), 3),
    ("quarterly", 83, 97, Decimal("4"), 2),
    ("semiannual", 172, 192, Decimal("2"), 2),
    ("annual", 351, 379, Decimal("1"), 2),
)
_TWO_PLACES = Decimal("0.01")


def _decimal_median(values: Sequence[Decimal]) -> Decimal:
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid].quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
    avg = (ordered[mid - 1] + ordered[mid]) / Decimal("2")
    return avg.quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)


def _match_cadence(
    gaps: Sequence[int],
    charge_count: int,
) -> tuple[CadenceType, Decimal] | None:
    if not gaps:
        return None
    med_gap = median(gaps)
    for name, low, high, multiplier, min_charges in _CADENCE_WINDOWS:
        if charge_count < min_charges:
            continue
        if low <= med_gap <= high:
            in_band = sum(1 for g in gaps if low <= g <= high)
            if in_band * 2 >= len(gaps):
                return name, multiplier
    return None


def _group_debits(
    transactions: Sequence[Transaction],
    merchant_aliases: dict[str, str] | None,
) -> dict[tuple[str, str, str], list[Transaction]]:
    groups: dict[tuple[str, str, str], list[Transaction]] = {}
    for tx in transactions:
        if tx.amount <= Decimal("0") or tx.verdict == "fraud":
            continue
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        groups.setdefault((tx.account, tx.currency, mkey), []).append(tx)
    for tx_list in groups.values():
        tx_list.sort(key=lambda t: (t.posted_date, t.tx_id))
    return groups


def _dedup_same_day_charges(tx_list: Sequence[Transaction]) -> list[Transaction]:
    """Keep earliest debit per calendar day when inferring spacing."""
    seen: set[datetime.date] = set()
    unique: list[Transaction] = []
    for tx in tx_list:
        if tx.posted_date not in seen:
            seen.add(tx.posted_date)
            unique.append(tx)
    return unique


def _build_series(
    key: tuple[str, str, str],
    tx_list: list[Transaction],
    *,
    as_of_date: datetime.date,
) -> SubscriptionSeries | None:
    account, currency, merchant_key = key
    spaced = _dedup_same_day_charges(tx_list)
    if len(spaced) < 2:
        return None
    gaps = [
        (spaced[idx].posted_date - spaced[idx - 1].posted_date).days
        for idx in range(1, len(spaced))
    ]
    matched = _match_cadence(gaps, len(spaced))
    if matched is None:
        return None
    cadence, multiplier = matched
    amounts = tuple(tx.amount for tx in spaced)
    dates = tuple(tx.posted_date for tx in spaced)
    tx_ids = tuple(tx.tx_id for tx in spaced)
    med_amount = _decimal_median(amounts)
    latest_amount = amounts[-1].quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
    cutoff = as_of_date - datetime.timedelta(days=365)
    trailing = sum(
        (tx.amount for tx in spaced if tx.posted_date >= cutoff),
        Decimal("0.00"),
    ).quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
    annualized = (latest_amount * multiplier).quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)
    return SubscriptionSeries(
        merchant_key=merchant_key,
        account=account,
        currency=currency,
        cadence=cadence,
        median_amount=med_amount,
        latest_amount=latest_amount,
        trailing_12m_total=trailing,
        annualized_run_rate=annualized,
        last_date=dates[-1],
        charge_count=len(spaced),
        amounts=amounts,
        dates=dates,
        tx_ids=tx_ids,
    )


def detect_subscriptions(
    transactions: Sequence[Transaction],
    *,
    as_of_date: datetime.date,
    merchant_aliases: dict[str, str] | None = None,
) -> list[SubscriptionSeries]:
    """Detect recurring subscription series keyed by (account, currency, merchant)."""
    groups = _group_debits(transactions, merchant_aliases)
    series: list[SubscriptionSeries] = []
    for key in sorted(groups):
        detected = _build_series(key, groups[key], as_of_date=as_of_date)
        if detected is not None:
            series.append(detected)
    return series
