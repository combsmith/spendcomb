"""FR-9 stdlib deterministic anomaly rules (MAD, 0-7d duplicates, novelty, dormant)."""

from __future__ import annotations

import datetime
import math
from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal
from statistics import median

from spendcomb.models import Finding, SubscriptionSeries, Transaction
from spendcomb.normalize import normalize_merchant

_MAD_SCALE = 1.4826
_FOUR_PLACES = Decimal("0.0001")


def _compute_log_mad_score(
    value: Decimal,
    history: Sequence[Decimal],
    *,
    epsilon: Decimal,
) -> Decimal:
    logs = [math.log(float(amt)) for amt in history if amt > Decimal("0")]
    med = median(logs)
    mad = median([abs(x - med) for x in logs])
    denom = max(_MAD_SCALE * mad, float(epsilon))
    z = abs(math.log(float(value)) - med) / denom
    return Decimal(str(round(z, 4))).quantize(_FOUR_PLACES, rounding=ROUND_HALF_UP)


def _evaluate_merchant_mad_outliers(
    mkey: str,
    currency: str,
    tx_list: list[Transaction],
    *,
    z_threshold: Decimal,
    epsilon: Decimal,
    min_history: int,
) -> list[Finding]:
    tx_list.sort(key=lambda t: t.posted_date)  # stable: ties keep ledger order, not ID order
    history: list[Decimal] = []
    findings: list[Finding] = []
    for tx in tx_list:
        if history and len(history) >= min_history:
            score = _compute_log_mad_score(tx.amount, history, epsilon=epsilon)
            if score >= z_threshold:
                findings.append(
                    Finding(
                        rule_id="mad_outlier",
                        severity="high" if score >= z_threshold * Decimal("1.5") else "medium",
                        title=f"Amount outlier: {mkey}",
                        detail=(
                            f"{tx.amount} {currency} on {tx.posted_date} scored "
                            f"MAD log-Z={score} (threshold {z_threshold})."
                        ),
                        account=tx.account,
                        currency=currency,
                        amount=tx.amount,
                        event_date=tx.posted_date,
                        tx_id=tx.tx_id,
                        merchant_key=mkey,
                        score=score,
                    )
                )
        if tx.verdict in (None, "legit"):
            history.append(tx.amount)
    return findings


def detect_mad_outliers(
    transactions: Sequence[Transaction],
    *,
    z_threshold: Decimal = Decimal("3.5"),
    epsilon: Decimal = Decimal("0.15"),
    min_history: int = 5,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Unified epsilon-floored robust MAD log-amount Z-score detector (FR-9a)."""
    by_key: dict[tuple[str, str], list[Transaction]] = {}
    for tx in transactions:
        if tx.amount <= Decimal("0"):
            continue
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        by_key.setdefault((mkey, tx.currency), []).append(tx)

    findings: list[Finding] = []
    for (mkey, currency), tx_list in sorted(by_key.items()):
        findings.extend(
            _evaluate_merchant_mad_outliers(
                mkey,
                currency,
                tx_list,
                z_threshold=z_threshold,
                epsilon=epsilon,
                min_history=min_history,
            )
        )
    return findings


def _duplicate_gap_days(
    prev: Transaction,
    curr: Transaction,
    *,
    key: tuple[str, str, str],
    window_days: int,
    weekly_keys: set[tuple[str, str, str]],
) -> int | None:
    if prev.tx_id == curr.tx_id:
        return None
    if curr.reconciled_from_pending_id and curr.reconciled_from_pending_id == prev.tx_id:
        return None
    gap = (curr.posted_date - prev.posted_date).days
    if gap > window_days:
        return None
    if key in weekly_keys and 5 <= gap <= 9:
        return None
    return gap


def detect_duplicate_charges(
    transactions: Sequence[Transaction],
    recurring_series: Sequence[SubscriptionSeries],
    *,
    window_days: int = 7,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Flag 0-7d duplicate posted debits excluding linked pending pairs and weekly subs."""
    weekly_keys = {
        (s.account, s.currency, s.merchant_key) for s in recurring_series if s.cadence == "weekly"
    }
    by_key: dict[tuple[str, str, str, Decimal], list[Transaction]] = {}
    for tx in transactions:
        if tx.status != "posted" or tx.amount <= Decimal("0"):
            continue
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        by_key.setdefault((tx.account, tx.currency, mkey, tx.amount), []).append(tx)

    findings: list[Finding] = []
    for (account, currency, mkey, amount), tx_list in sorted(by_key.items()):
        tx_list.sort(key=lambda t: t.posted_date)  # stable: ties keep ledger order, not ID order
        for prev, curr in zip(tx_list, tx_list[1:], strict=False):
            gap = _duplicate_gap_days(
                prev,
                curr,
                key=(account, currency, mkey),
                window_days=window_days,
                weekly_keys=weekly_keys,
            )
            if gap is None:
                continue
            findings.append(
                Finding(
                    rule_id="duplicate_charge",
                    severity="high" if gap == 0 else "medium",
                    title=f"Possible duplicate charge: {mkey}",
                    detail=(
                        f"{amount} {currency} posted on {prev.posted_date} and "
                        f"{curr.posted_date} ({gap}d apart) on {account}."
                    ),
                    account=account,
                    currency=currency,
                    amount=amount,
                    event_date=curr.posted_date,
                    tx_id=curr.tx_id,
                    merchant_key=mkey,
                )
            )
    return findings


def detect_first_time_high(
    transactions: Sequence[Transaction],
    *,
    amount_threshold: Decimal = Decimal("250.00"),
    warmup_days: int = 30,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Flag first-time merchants exceeding amount_threshold after warmup history."""
    ordered = sorted(
        (tx for tx in transactions if tx.amount > Decimal("0")),
        key=lambda t: (t.posted_date, t.tx_id),
    )
    if not ordered:
        return []
    warmup_end = ordered[0].posted_date + datetime.timedelta(days=warmup_days)
    seen: set[tuple[str, str]] = set()
    findings: list[Finding] = []
    for tx in ordered:
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        key = (mkey, tx.currency)
        if key not in seen and tx.posted_date >= warmup_end and tx.amount >= amount_threshold:
            findings.append(
                Finding(
                    rule_id="first_time_high",
                    severity="medium",
                    title=f"High first-time merchant charge: {mkey}",
                    detail=(
                        f"First seen charge at {mkey} of {tx.amount} {tx.currency} "
                        f"on {tx.posted_date} (threshold {amount_threshold})."
                    ),
                    account=tx.account,
                    currency=tx.currency,
                    amount=tx.amount,
                    event_date=tx.posted_date,
                    tx_id=tx.tx_id,
                    merchant_key=mkey,
                )
            )
        seen.add(key)
    return findings


def _evaluate_account_dormancy(
    account: str,
    tx_list: list[Transaction],
    *,
    is_configured_dormant: bool,
    dormant_days: int,
) -> list[Finding]:
    tx_list.sort(key=lambda t: t.posted_date)  # stable: ties keep ledger order, not ID order
    last_date: datetime.date | None = None
    findings: list[Finding] = []
    for tx in tx_list:
        inactive_gap = (tx.posted_date - last_date).days if last_date else 0
        if is_configured_dormant or inactive_gap > dormant_days:
            reason = (
                "configured dormant account"
                if is_configured_dormant
                else f"after {inactive_gap}d inactivity"
            )
            findings.append(
                Finding(
                    rule_id="dormant_account",
                    severity="high",
                    title=f"Activity on dormant account: {account}",
                    detail=f"Charge of {tx.amount} {tx.currency} on {tx.posted_date} ({reason}).",
                    account=account,
                    currency=tx.currency,
                    amount=tx.amount,
                    event_date=tx.posted_date,
                    tx_id=tx.tx_id,
                )
            )
        last_date = tx.posted_date
    return findings


def detect_dormant_activity(
    transactions: Sequence[Transaction],
    *,
    dormant_accounts: Sequence[str] = (),
    dormant_days: int = 90,
) -> list[Finding]:
    """Flag debits on configured dormant accounts or after > dormant_days inactivity."""
    dormant_set = set(dormant_accounts)
    by_account: dict[str, list[Transaction]] = {}
    for tx in transactions:
        if tx.amount > Decimal("0"):
            by_account.setdefault(tx.account, []).append(tx)

    findings: list[Finding] = []
    for account, tx_list in sorted(by_account.items()):
        findings.extend(
            _evaluate_account_dormancy(
                account,
                tx_list,
                is_configured_dormant=account in dormant_set,
                dormant_days=dormant_days,
            )
        )
    return findings
