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


def _label_hash(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()[:6]


def _find_matching_rule(
    account: str,
    currency: str,
    merchant_label: str,
    rules: Sequence[SubscriptionRule],
) -> SubscriptionRule | None:
    cur = currency.upper()
    candidates = sorted(
        (r for r in rules if r.account == account and r.currency == cur),
        key=lambda r: r.slug,
    )
    for rule in candidates:
        if rule.slug == merchant_label:
            return rule
    for rule in candidates:
        if merchant_pattern_matches(rule.merchant_match, merchant_label):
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


def _pick_unused_slug(candidate: str, reserved_lower: set[str]) -> str:
    if candidate.lower() not in reserved_lower:
        return candidate
    counter = 2
    while f"{candidate}-{counter}".lower() in reserved_lower:
        counter += 1
    return f"{candidate}-{counter}"


def resolve_subscription_slug(
    *,
    account: str,
    currency: str,
    merchant_label: str,
    rules: Sequence[SubscriptionRule],
    conflicting_bases: set[str] | None = None,
    conflicting_label_keys: set[tuple[str, str, str]] | None = None,
    reserved_slugs: set[str] | None = None,
) -> tuple[str, str | None, SubscriptionRule | None]:
    """Pick a collision-free subscription slug and optional escaped merchant regex pattern.

    Returns ``(slug, merchant_pattern, matched_rule)``. ``merchant_pattern`` is always
    ``None`` for existing tracked rules (so ``refund set`` never overwrites their
    ``merchant_match``) and ``re.escape(merchant_label)`` for untracked rows when
    ``slug != merchant_label``.
    """
    cur = currency.upper()
    matched = _find_matching_rule(account, cur, merchant_label, rules)
    if matched is not None:
        return matched.slug, None, matched
    base = slugify_merchant(merchant_label)
    reserved_lower = {r.slug.lower() for r in rules}
    if reserved_slugs:
        reserved_lower.update(s.lower() for s in reserved_slugs)
    needs_label_suffix = (
        conflicting_label_keys is not None and (base, account, cur) in conflicting_label_keys
    )
    needs_acct_suffix = (
        base.lower() in reserved_lower
        or (conflicting_bases is not None and base in conflicting_bases)
        or needs_label_suffix
    )
    if needs_label_suffix:
        candidate = f"{base}-{_account_currency_suffix(account, cur)}-{_label_hash(merchant_label)}"
    elif needs_acct_suffix:
        candidate = f"{base}-{_account_currency_suffix(account, cur)}"
    else:
        candidate = base
    slug = _pick_unused_slug(candidate, reserved_lower)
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
    labels_by_base_acct: dict[tuple[str, str, str], set[str]] = {}
    subjects: list[str] = []
    for finding in findings:
        label = finding_subject_label(finding, tx_by_id, merchant_aliases)
        subjects.append(label)
        if finding.rule_id == "zombie_renewal":
            continue
        cur = finding.currency.upper()
        base = slugify_merchant(label)
        pairs_by_base.setdefault(base, set()).add((finding.account, cur))
        labels_by_base_acct.setdefault((base, finding.account, cur), set()).add(label)
    conflicting_bases = {base for base, pairs in pairs_by_base.items() if len(pairs) > 1}
    conflicting_label_keys = {k for k, labels in labels_by_base_acct.items() if len(labels) > 1}

    reserved_slugs: set[str] = {r.slug.lower() for r in rules}
    assigned: dict[tuple[str, str, str], tuple[str, str | None, SubscriptionRule | None]] = {}
    enriched: list[Finding] = []
    for finding, label in zip(findings, subjects, strict=True):
        cur = finding.currency.upper()
        assign_key = (finding.account, cur, label)
        if assign_key in assigned:
            slug, merchant_pat, matched_rule = assigned[assign_key]
        else:
            slug, merchant_pat, matched_rule = resolve_subscription_slug(
                account=finding.account,
                currency=cur,
                merchant_label=label,
                rules=rules,
                conflicting_bases=conflicting_bases,
                conflicting_label_keys=conflicting_label_keys,
                reserved_slugs=reserved_slugs,
            )
            assigned[assign_key] = (slug, merchant_pat, matched_rule)
            reserved_slugs.add(slug.lower())
        cadence: CadenceType = (
            matched_rule.cadence
            if matched_rule is not None
            else _match_series_cadence(finding.account, cur, label, series_list)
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
