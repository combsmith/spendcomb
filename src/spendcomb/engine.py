"""Deterministic SpendComb scan orchestrator (Ring 0 core engine)."""

from __future__ import annotations

import datetime
import json
from collections.abc import Sequence
from dataclasses import replace
from decimal import ROUND_HALF_UP, Decimal

from spendcomb.config import SpendCombConfig
from spendcomb.detectors import (
    detect_dormant_activity,
    detect_duplicate_charges,
    detect_duplicate_subscriptions,
    detect_first_time_high,
    detect_mad_outliers,
    detect_ml_outliers,
    detect_price_creep,
    detect_refund_overdue,
    detect_subscriptions,
    detect_trial_conversions,
    detect_zombie_renewals,
)
from spendcomb.models import (
    CADENCE_MAX_AGE_DAYS,
    Finding,
    ScanResult,
    SubscriptionSeries,
    Transaction,
    build_alert_key,
    canonical_decimal_str,
)
from spendcomb.normalize import normalize_merchant, reconcile_transactions
from spendcomb.state import StateStore, tx_fingerprint

_TWO_PLACES = Decimal("0.01")


def _filter_active_series(
    series_list: Sequence[SubscriptionSeries],
    as_of_date: datetime.date,
) -> list[SubscriptionSeries]:
    return [
        s
        for s in series_list
        if (as_of_date - s.last_date).days <= CADENCE_MAX_AGE_DAYS.get(s.cadence, 380)
    ]


def _hydrate_verdicts(
    transactions: Sequence[Transaction],
    state: StateStore,
    config: SpendCombConfig,
) -> list[Transaction]:
    hydrated: list[Transaction] = []
    for tx in transactions:
        mkey = normalize_merchant(tx.payee, tx.narration, config.merchant_aliases)
        fp = tx_fingerprint(tx.account, tx.currency, tx.posted_date, tx.amount, mkey)
        rec = state.lookup_verdict(tx.tx_id, fp)
        if rec is not None and tx.verdict is None:
            hydrated.append(replace(tx, verdict=rec.verdict))
        else:
            hydrated.append(tx)
    return hydrated


def _summarize_burn(
    series_list: Sequence[SubscriptionSeries],
) -> tuple[tuple[tuple[str, Decimal], ...], tuple[tuple[str, Decimal], ...]]:
    annual: dict[str, Decimal] = {}
    trailing: dict[str, Decimal] = {}
    for series in series_list:
        annual[series.currency] = annual.get(series.currency, Decimal("0.00")) + (
            series.annualized_run_rate
        )
        trailing[series.currency] = trailing.get(series.currency, Decimal("0.00")) + (
            series.trailing_12m_total
        )
    annual_items = tuple(
        (cur, val.quantize(_TWO_PLACES, rounding=ROUND_HALF_UP))
        for cur, val in sorted(annual.items())
    )
    trailing_items = tuple(
        (cur, val.quantize(_TWO_PLACES, rounding=ROUND_HALF_UP))
        for cur, val in sorted(trailing.items())
    )
    return annual_items, trailing_items


def _finding_subject_label(
    finding: Finding,
    tx_by_id: dict[str, Transaction],
    merchant_aliases: dict[str, str],
) -> str:
    if finding.merchant_key:
        return finding.merchant_key
    tx = tx_by_id.get(finding.tx_id) if finding.tx_id else None
    if tx is not None:
        return normalize_merchant(tx.payee, tx.narration, merchant_aliases)
    return finding.rule_id


def _assign_alert_keys(
    findings: Sequence[Finding],
    tx_by_id: dict[str, Transaction],
    merchant_aliases: dict[str, str],
) -> list[Finding]:
    """Assign stable hashed alert_key values before verdict suppression."""
    counts: dict[tuple[str, str, str, str, str, str], int] = {}
    out: list[Finding] = []
    for finding in findings:
        if finding.alert_key is not None:
            out.append(finding)
            continue
        amt_str = canonical_decimal_str(finding.amount)
        subject_label = _finding_subject_label(finding, tx_by_id, merchant_aliases)
        date_str = finding.event_date.isoformat()
        counter_key = (
            finding.rule_id,
            finding.account,
            finding.currency,
            date_str,
            amt_str,
            subject_label,
        )
        occ = counts.get(counter_key, 0)
        counts[counter_key] = occ + 1
        key = build_alert_key(
            finding.rule_id,
            json.dumps(
                [finding.account, finding.currency, date_str, amt_str, subject_label, occ],
                separators=(",", ":"),
            ),
        )
        out.append(replace(finding, alert_key=key))
    return out


def _filter_suppressed(
    findings: Sequence[Finding],
    transactions_by_id: dict[str, Transaction],
    state: StateStore,
) -> list[Finding]:
    kept: list[Finding] = []
    for finding in findings:
        fp = tx_fingerprint(
            finding.account,
            finding.currency,
            finding.event_date,
            finding.amount,
            finding.merchant_key or finding.rule_id,
        )
        enriched = replace(finding, fingerprint=fp)
        tx = transactions_by_id.get(finding.tx_id) if finding.tx_id else None
        if tx is not None and tx.verdict in ("legit", "ignore"):
            continue
        if finding.tx_id is not None:
            rec = state.lookup_verdict(finding.tx_id, fp)
            if rec is not None and rec.verdict in ("legit", "ignore"):
                continue
        kept.append(enriched)
    kept.sort(key=lambda f: (f.severity != "high", f.severity != "medium", f.event_date, f.rule_id))
    return kept


def run_scan(
    transactions: Sequence[Transaction],
    *,
    config: SpendCombConfig | None = None,
    state: StateStore | None = None,
    as_of_date: datetime.date | None = None,
    removed_ids: frozenset[str] = frozenset(),
) -> ScanResult:
    """Execute the deterministic Ring 0 pipeline across normalized transactions."""
    cfg = config or SpendCombConfig()
    store = state or StateStore()
    effective_date = as_of_date or (
        max((t.posted_date for t in transactions), default=datetime.date.today())
    )
    scoped_txs = (
        [t for t in transactions if t.posted_date <= effective_date]
        if as_of_date is not None
        else transactions
    )

    reconciled = reconcile_transactions(
        scoped_txs,
        removed_ids=removed_ids,
        pending_window_days=cfg.pending_match_window_days,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    hydrated = _hydrate_verdicts(reconciled.transactions, store, cfg)
    rules = list(store.subscriptions.values())

    all_series = detect_subscriptions(
        hydrated,
        as_of_date=effective_date,
        merchant_aliases=cfg.merchant_aliases,
    )
    series_list = (
        _filter_active_series(all_series, effective_date) if cfg.active_only else all_series
    )
    raw_findings: list[Finding] = [
        *reconciled.ambiguities,
        *detect_price_creep(
            series_list,
            rules,
            as_of_date=effective_date,
            min_amount=cfg.price_hike_min_amount,
            min_pct=cfg.price_hike_min_pct,
        ),
        *detect_zombie_renewals(hydrated, rules, merchant_aliases=cfg.merchant_aliases),
        *detect_refund_overdue(
            hydrated,
            rules,
            as_of_date=effective_date,
            merchant_aliases=cfg.merchant_aliases,
        ),
        *detect_trial_conversions(
            hydrated,
            trial_max_amount=cfg.trial_max_amount,
            min_days=cfg.trial_convert_min_days,
            max_days=cfg.trial_convert_max_days,
            merchant_aliases=cfg.merchant_aliases,
        ),
        *detect_duplicate_subscriptions(series_list, rules),
        *detect_mad_outliers(
            hydrated,
            z_threshold=cfg.mad_z_threshold,
            epsilon=cfg.mad_epsilon,
            min_history=cfg.mad_min_history,
            merchant_aliases=cfg.merchant_aliases,
        ),
        *detect_duplicate_charges(
            hydrated,
            all_series,
            window_days=cfg.duplicate_window_days,
            merchant_aliases=cfg.merchant_aliases,
        ),
        *detect_first_time_high(
            hydrated,
            amount_threshold=cfg.first_time_high_amount,
            merchant_aliases=cfg.merchant_aliases,
        ),
        *detect_dormant_activity(
            hydrated,
            dormant_accounts=cfg.dormant_accounts,
            dormant_days=cfg.dormant_days,
        ),
    ]
    if cfg.enable_ml:
        raw_findings.extend(
            detect_ml_outliers(
                hydrated,
                min_samples=cfg.ml_min_samples,
                merchant_aliases=cfg.merchant_aliases,
            )
        )

    tx_by_id = {tx.tx_id: tx for tx in hydrated}
    keyed_findings = _assign_alert_keys(raw_findings, tx_by_id, cfg.merchant_aliases)
    findings = _filter_suppressed(keyed_findings, tx_by_id, store)
    if cfg.lookback_days is not None:
        findings = [
            f for f in findings if (effective_date - f.event_date).days <= cfg.lookback_days
        ]
    annual_burn, trailing_burn = _summarize_burn(series_list)
    return ScanResult(
        as_of_date=effective_date,
        transactions_scanned=len(hydrated),
        subscriptions=tuple(series_list),
        findings=tuple(findings),
        annualized_burn_by_currency=annual_burn,
        trailing_12m_by_currency=trailing_burn,
        metadata={
            "dropped_removed": str(reconciled.dropped_removed),
            "linked_pairs": str(reconciled.linked_pairs),
            "fuzzy_pairs": str(reconciled.fuzzy_pairs),
        },
    )
