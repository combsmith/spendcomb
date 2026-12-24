"""FR-7 and FR-8 lifecycle detectors: zombies, overdue refunds, trials, overlaps."""

from __future__ import annotations

import datetime
import re
from collections.abc import Sequence
from decimal import Decimal

from spendcomb.models import Finding, SubscriptionRule, SubscriptionSeries, Transaction
from spendcomb.normalize import normalize_merchant


def _rule_matches_tx(
    rule: SubscriptionRule,
    tx: Transaction,
    merchant_aliases: dict[str, str] | None,
) -> bool:
    if tx.account != rule.account or tx.currency != rule.currency:
        return False
    mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
    return bool(re.search(rule.merchant_match, mkey, re.IGNORECASE))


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
    start = rule.canceled_at or datetime.date.min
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
        tx_list.sort(key=lambda t: (t.posted_date, t.tx_id))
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


def detect_duplicate_subscriptions(
    series_list: Sequence[SubscriptionSeries],
    rules: Sequence[SubscriptionRule],
) -> list[Finding]:
    """Flag identical (merchant, currency) active subscriptions across distinct accounts."""
    canceled_keys = {
        (r.account, r.currency, r.slug.lower()) for r in rules if r.status == "canceled"
    }
    by_merchant: dict[tuple[str, str], list[SubscriptionSeries]] = {}
    for series in series_list:
        if (series.account, series.currency, series.merchant_key.lower()) in canceled_keys:
            continue
        by_merchant.setdefault((series.merchant_key, series.currency), []).append(series)

    findings: list[Finding] = []
    for (mkey, currency), items in sorted(by_merchant.items()):
        accounts = sorted({item.account for item in items})
        if len(accounts) < 2:
            continue
        latest = max(items, key=lambda s: s.last_date)
        total = sum((item.annualized_run_rate for item in items), Decimal("0.00"))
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
            )
        )
    return findings
