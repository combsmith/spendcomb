"""Shared Ring 0 subscription-slug and triage metadata helpers (HTML report & patch import)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import replace

from spendcomb.models import CadenceType, Finding, SubscriptionRule, SubscriptionSeries, Transaction
from spendcomb.normalize import merchant_pattern_matches, normalize_merchant

_SLUG_UNSAFE_RE = re.compile(r"[^a-z0-9._+-]+")


def slugify_merchant(label: str) -> str:
    """Convert a merchant label into a safe lowercase subscription slug base."""
    cleaned = _SLUG_UNSAFE_RE.sub("-", label.strip().lower()).strip("-._+")
    return cleaned or "sub"


def _account_currency_suffix(account: str, currency: str) -> str:
    digest = hashlib.sha256(f"{account}\x1f{currency.upper()}".encode()).hexdigest()
    return digest[:6]


def finding_subject_label(
    finding: Finding,
    tx_by_id: dict[str, Transaction],
    merchant_aliases: dict[str, str],
) -> str:
    """Return canonical merchant label for a finding, deriving from tx_id when absent."""
    if finding.merchant_key:
        return finding.merchant_key
    tx = tx_by_id.get(finding.tx_id) if finding.tx_id else None
    if tx is not None:
        return normalize_merchant(tx.payee, tx.narration, merchant_aliases)
    return finding.rule_id


def _find_matching_rule(
    account: str,
    currency: str,
    merchant_label: str,
    rules: Sequence[SubscriptionRule],
    *,
    is_zombie: bool = False,
) -> SubscriptionRule | None:
    cur = currency.upper()
    candidates = [r for r in rules if r.account == account and r.currency == cur]
    if is_zombie:
        for rule in sorted(candidates, key=lambda r: r.slug):
            if rule.slug == merchant_label:
                return rule
    for rule in sorted(candidates, key=lambda r: r.slug):
        if rule.slug == merchant_label or merchant_pattern_matches(
            rule.merchant_match, merchant_label
        ):
            return rule
    return None


def _match_series_cadence(
    account: str,
    currency: str,
    merchant_label: str,
    series_list: Sequence[SubscriptionSeries],
) -> CadenceType:
    cur = currency.upper()
    for series in series_list:
        if (
            series.account == account
            and series.currency == cur
            and series.merchant_key == merchant_label
        ):
            return series.cadence
    return "monthly"


def resolve_subscription_slug(
    *,
    account: str,
    currency: str,
    merchant_label: str,
    rules: Sequence[SubscriptionRule],
    conflicting_bases: set[str] | None = None,
    is_zombie: bool = False,
) -> tuple[str, str | None, SubscriptionRule | None]:
    """Pick a collision-free subscription slug and optional escaped merchant regex pattern.

    Returns ``(slug, merchant_pattern, matched_rule)``. ``merchant_pattern`` is
    ``re.escape(merchant_label)`` whenever ``slug != merchant_label`` so CLI regex flags
    still match the underlying merchant label after suffixing or rule lookup.
    """
    cur = currency.upper()
    matched = _find_matching_rule(account, cur, merchant_label, rules, is_zombie=is_zombie)
    if matched is not None:
        pat = (
            re.escape(merchant_label)
            if (not is_zombie and matched.slug != merchant_label)
            else None
        )
        return matched.slug, pat, matched
    base = slugify_merchant(merchant_label)
    claimed_other = any(
        r.slug == base and (r.account != account or r.currency != cur) for r in rules
    )
    needs_suffix = claimed_other or (conflicting_bases is not None and base in conflicting_bases)
    slug = f"{base}-{_account_currency_suffix(account, cur)}" if needs_suffix else base
    pat = re.escape(merchant_label) if slug != merchant_label else None
    return slug, pat, None


def attach_triage_metadata(
    findings: Sequence[Finding],
    *,
    rules: Sequence[SubscriptionRule],
    series_list: Sequence[SubscriptionSeries],
    tx_by_id: dict[str, Transaction],
    merchant_aliases: dict[str, str],
) -> list[Finding]:
    """Attach subscription_slug, merchant_pattern, and cadence without changing alert keys."""
    pairs_by_base: dict[str, set[tuple[str, str]]] = {}
    subjects: list[str] = []
    for finding in findings:
        label = finding_subject_label(finding, tx_by_id, merchant_aliases)
        subjects.append(label)
        if finding.rule_id == "zombie_renewal":
            continue
        base = slugify_merchant(label)
        pairs_by_base.setdefault(base, set()).add((finding.account, finding.currency.upper()))
    conflicting_bases = {base for base, pairs in pairs_by_base.items() if len(pairs) > 1}

    enriched: list[Finding] = []
    for finding, label in zip(findings, subjects, strict=True):
        slug, merchant_pat, matched_rule = resolve_subscription_slug(
            account=finding.account,
            currency=finding.currency,
            merchant_label=label,
            rules=rules,
            conflicting_bases=conflicting_bases,
            is_zombie=(finding.rule_id == "zombie_renewal"),
        )
        cadence: CadenceType = (
            matched_rule.cadence
            if matched_rule is not None
            else _match_series_cadence(finding.account, finding.currency, label, series_list)
        )
        enriched.append(
            replace(
                finding,
                subscription_slug=slug,
                merchant_pattern=merchant_pat,
                cadence=cadence,
            )
        )
    return enriched
