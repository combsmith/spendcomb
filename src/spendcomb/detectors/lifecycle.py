"""FR-7 and FR-8 lifecycle detectors: zombies, overdue refunds, trials, overlaps."""

from __future__ import annotations

import datetime
import json
from collections.abc import Sequence
from decimal import Decimal

from spendcomb.models import (
    CADENCE_MAX_AGE_DAYS,
    Finding,
    SubscriptionRule,
    SubscriptionSeries,
    Transaction,
    build_alert_key,
)
from spendcomb.normalize import merchant_pattern_matches, normalize_merchant, tx_sort_key

_CADENCE_PERIOD_DAYS: dict[str, int] = {
    "weekly": 7,
    "biweekly": 14,
    "monthly": 31,
    "quarterly": 92,
    "semiannual": 183,
    "annual": 366,
}


def _rule_matches_tx(
    rule: SubscriptionRule,
    tx: Transaction,
    merchant_aliases: dict[str, str] | None,
) -> bool:
    if tx.account != rule.account or tx.currency != rule.currency:
        return False
    mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
    return merchant_pattern_matches(rule.merchant_match, mkey)


def detect_zombie_renewals(
    transactions: Sequence[Transaction],
    rules: Sequence[SubscriptionRule],
    *,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Flag any debit post-dating canceled_at for a canceled subscription."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.status != "canceled" or rule.canceled_at is None:
            continue
        for tx in transactions:
            if tx.amount <= Decimal("0") or tx.posted_date <= rule.canceled_at:
                continue
            if not _rule_matches_tx(rule, tx, merchant_aliases):
                continue
            findings.append(
                Finding(
                    rule_id="zombie_renewal",
                    severity="high",
                    title=f"Zombie renewal after cancellation: {rule.slug}",
                    detail=(
                        f"Charge of {tx.amount} {tx.currency} on {tx.posted_date} "
                        f"after canceled_at {rule.canceled_at}."
                    ),
                    account=tx.account,
                    currency=tx.currency,
                    amount=tx.amount,
                    event_date=tx.posted_date,
                    tx_id=tx.tx_id,
                    merchant_key=rule.slug,
                )
            )
    return findings


def _matching_refund_received(
    rule: SubscriptionRule,
    transactions: Sequence[Transaction],
    merchant_aliases: dict[str, str] | None,
) -> bool:
    if rule.expected_refund is None:
        return True
    total_credit = Decimal("0.00")
    start = (
        rule.refund_requested_at
        or rule.canceled_at
        or (
            rule.refund_due_by - datetime.timedelta(days=90)
            if rule.refund_due_by is not None
            else datetime.date.min
        )
    )
    for tx in transactions:
        if tx.amount >= Decimal("0") or tx.posted_date < start:
            continue
        if _rule_matches_tx(rule, tx, merchant_aliases):
            total_credit += abs(tx.amount)
    return total_credit >= rule.expected_refund


def detect_refund_overdue(
    transactions: Sequence[Transaction],
    rules: Sequence[SubscriptionRule],
    *,
    as_of_date: datetime.date,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Fire refund_overdue independently of cancel_pending vs canceled status (FR-7)."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.expected_refund is None or rule.refund_due_by is None:
            continue
        if rule.refund_cleared_at is not None:
            continue
        if as_of_date <= rule.refund_due_by:
            continue
        if _matching_refund_received(rule, transactions, merchant_aliases):
            continue
        findings.append(
            Finding(
                rule_id="refund_overdue",
                severity="high",
                title=f"Overdue refund: {rule.slug}",
                detail=(
                    f"Expected refund of {rule.expected_refund} {rule.currency} was due "
                    f"{rule.refund_due_by} (status={rule.status}) with no matching credit."
                ),
                account=rule.account,
                currency=rule.currency,
                amount=rule.expected_refund,
                event_date=as_of_date,
                merchant_key=rule.slug,
                alert_key=build_alert_key(
                    "refund_overdue",
                    json.dumps(
                        [rule.slug, rule.refund_due_by.isoformat()],
                        separators=(",", ":"),
                    ),
                ),
            )
        )
    return findings


def detect_trial_conversions(
    transactions: Sequence[Transaction],
    *,
    trial_max_amount: Decimal = Decimal("5.00"),
    min_days: int = 3,
    max_days: int = 35,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Finding]:
    """Flag low-dollar intro/auth charges followed by full-tier billing."""
    by_key: dict[tuple[str, str, str], list[Transaction]] = {}
    for tx in transactions:
        if tx.amount <= Decimal("0"):
            continue
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        by_key.setdefault((tx.account, tx.currency, mkey), []).append(tx)

    findings: list[Finding] = []
    for (account, currency, mkey), tx_list in sorted(by_key.items()):
        tx_list.sort(key=tx_sort_key)
        if len(tx_list) < 2:
            continue
        first = tx_list[0]
        if first.amount > trial_max_amount:
            continue
        for later in tx_list[1:]:
            gap = (later.posted_date - first.posted_date).days
            if min_days <= gap <= max_days and later.amount > first.amount * Decimal("2"):
                findings.append(
                    Finding(
                        rule_id="trial_to_paid",
                        severity="medium",
                        title=f"Trial converted to paid: {mkey}",
                        detail=(
                            f"Intro charge {first.amount} {currency} on {first.posted_date} "
                            f"converted to {later.amount} {currency} on {later.posted_date}."
                        ),
                        account=account,
                        currency=currency,
                        amount=later.amount,
                        event_date=later.posted_date,
                        tx_id=later.tx_id,
                        merchant_key=mkey,
                    )
                )
                break
    return findings


def _pair_overlaps(a: SubscriptionSeries, b: SubscriptionSeries) -> bool:
    if a.account == b.account:
        return False
    if not a.dates and not b.dates and a.cadence == b.cadence:
        return abs((a.last_date - b.last_date).days) <= _CADENCE_PERIOD_DAYS.get(a.cadence, 366)
    span_a = CADENCE_MAX_AGE_DAYS.get(a.cadence, 380)
    span_b = CADENCE_MAX_AGE_DAYS.get(b.cadence, 380)
    start_a = a.dates[0] if a.dates else (a.last_date - datetime.timedelta(days=span_a))
    start_b = b.dates[0] if b.dates else (b.last_date - datetime.timedelta(days=span_b))
    if a.cadence == b.cadence:
        end_a, end_b = a.last_date, b.last_date
    else:
        end_a = a.last_date + datetime.timedelta(days=_CADENCE_PERIOD_DAYS.get(a.cadence, 31))
        end_b = b.last_date + datetime.timedelta(days=_CADENCE_PERIOD_DAYS.get(b.cadence, 31))
    return start_a <= end_b and start_b <= end_a


def _overlapping_cliques(items: Sequence[SubscriptionSeries]) -> list[list[SubscriptionSeries]]:
    ordered = sorted(items, key=lambda s: (s.last_date, s.account), reverse=True)
    seen: set[tuple[tuple[str, datetime.date], ...]] = set()
    cliques: list[list[SubscriptionSeries]] = []
    for anchor in ordered:
        clique = [anchor]
        accounts = {anchor.account}
        for cand in ordered:
            if cand.account in accounts:
                continue
            if all(_pair_overlaps(cand, member) for member in clique):
                clique.append(cand)
                accounts.add(cand.account)
        if len(clique) < 2:
            continue
        key = tuple(sorted((s.account, s.last_date) for s in clique))
        if key not in seen:
            seen.add(key)
            cliques.append(clique)
    return cliques


def detect_duplicate_subscriptions(
    series_list: Sequence[SubscriptionSeries],
    rules: Sequence[SubscriptionRule],
) -> list[Finding]:
    """Flag identical (merchant, currency) active subscriptions across distinct accounts."""
    canceled_rules = [r for r in rules if r.status == "canceled"]
    by_merchant: dict[tuple[str, str], list[SubscriptionSeries]] = {}
    for series in series_list:
        if any(
            r.account == series.account
            and r.currency == series.currency
            and merchant_pattern_matches(r.merchant_match, series.merchant_key)
            for r in canceled_rules
        ):
            continue
        by_merchant.setdefault((series.merchant_key, series.currency), []).append(series)

    findings: list[Finding] = []
    for (mkey, currency), items in sorted(by_merchant.items()):
        for clique in _overlapping_cliques(items):
            accounts = sorted({item.account for item in clique})
            clique_anchors = sorted(
                (item.account, (item.dates[0] if item.dates else item.last_date).isoformat())
                for item in clique
            )
            latest = max(clique, key=lambda s: s.last_date)
            total = sum((item.annualized_run_rate for item in clique), Decimal("0.00"))
            findings.append(
                Finding(
                    rule_id="duplicate_subscription",
                    severity="medium",
                    title=f"Overlapping subscription across accounts: {mkey}",
                    detail=(
                        f"{mkey} ({currency}) appears active on {len(accounts)} accounts "
                        f"({', '.join(accounts)}); combined annualized burn {total} {currency}."
                    ),
                    account=latest.account,
                    currency=currency,
                    amount=total,
                    event_date=latest.last_date,
                    merchant_key=mkey,
                    alert_key=build_alert_key(
                        "duplicate_subscription",
                        json.dumps([currency, mkey, clique_anchors], separators=(",", ":")),
                    ),
                )
            )
    return findings
