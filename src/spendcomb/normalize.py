"""Payee/account normalization and 3-stage FR-1 pending-to-posted reconciliation."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from decimal import Decimal

from spendcomb.models import Finding, Transaction
from spendcomb.sanitizers import clean_text

_PREFIX_RE = re.compile(
    r"^(?:SQ\s*\*|TST\s*\*|PAYPAL\s*\*|SP\s*\*|PP\*|POS\s+(?:DEBIT|PURCHASE)\s+|"
    r"ACH\s+(?:DEBIT|WEB)\s+|STRIPE\s*\*)\s*",
    re.IGNORECASE,
)
_STORE_SUFFIX_RE = re.compile(r"(?:\s+#?\d{3,}|\s+\*?[A-Z0-9]{6,}|\s+USA?|\s+\d{2}/\d{2})+$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_merchant(
    payee: str,
    narration: str = "",
    aliases: dict[str, str] | None = None,
) -> str:
    """Normalize raw card/bank merchant strings into a stable lowercase key."""
    candidate = clean_text(payee) or clean_text(narration)
    if aliases:
        for pattern, canonical in aliases.items():
            if re.search(pattern, candidate, re.IGNORECASE):
                return canonical.strip().lower()
    stripped = _PREFIX_RE.sub("", candidate).strip()
    stripped = _STORE_SUFFIX_RE.sub("", stripped).strip()
    slug = _NON_ALNUM_RE.sub("-", stripped.lower()).strip("-")
    return slug or "unknown"


def normalize_account(account: str, aliases: dict[str, str] | None = None) -> str:
    """Map raw account identifiers through optional configured aliases."""
    cleaned = clean_text(account)
    if aliases and cleaned in aliases:
        return aliases[cleaned]
    return cleaned


@dataclass(frozen=True)
class ReconciliationResult:
    """Output of 3-stage FR-1 reconciliation."""

    transactions: tuple[Transaction, ...]
    ambiguities: tuple[Finding, ...] = ()
    dropped_removed: int = 0
    linked_pairs: int = 0
    fuzzy_pairs: int = 0


def _reconcile_explicit_links(
    pending: list[Transaction],
    posted: list[Transaction],
) -> tuple[list[Transaction], list[Transaction], int]:
    pending_by_id = {tx.tx_id: tx for tx in pending}
    consumed_pending: set[str] = set()
    updated_posted: list[Transaction] = []
    linked = 0
    for tx in posted:
        if tx.pending_tx_id and tx.pending_tx_id in pending_by_id:
            consumed_pending.add(tx.pending_tx_id)
            updated_posted.append(replace(tx, reconciled_from_pending_id=tx.pending_tx_id))
            linked += 1
        else:
            updated_posted.append(tx)
    remaining_pending = [tx for tx in pending if tx.tx_id not in consumed_pending]
    return remaining_pending, updated_posted, linked


def _fuzzy_match_pending(
    pending: list[Transaction],
    posted: list[Transaction],
    *,
    window_days: int,
    merchant_aliases: dict[str, str] | None,
) -> tuple[list[Transaction], list[Transaction], list[Finding], int]:
    def key_for(tx: Transaction) -> tuple[str, str, Decimal, str]:
        return (
            tx.account,
            tx.currency,
            tx.amount,
            normalize_merchant(tx.payee, tx.narration, merchant_aliases),
        )

    pend_groups: dict[tuple[str, str, Decimal, str], list[Transaction]] = {}
    post_groups: dict[tuple[str, str, Decimal, str], list[Transaction]] = {}
    for tx in pending:
        pend_groups.setdefault(key_for(tx), []).append(tx)
    for tx in posted:
        post_groups.setdefault(key_for(tx), []).append(tx)

    consumed_pending: set[str] = set()
    superseded_by_post: dict[str, str] = {}
    ambiguities: list[Finding] = []
    fuzzy_count = 0

    for key, p_list in pend_groups.items():
        q_list = post_groups.get(key, [])
        if not q_list:
            continue
        in_window = [
            (p, q)
            for p in p_list
            for q in q_list
            if 0 <= (q.posted_date - p.posted_date).days <= window_days
        ]
        if not in_window:
            continue
        if len(p_list) == 1 and len(q_list) == 1 and len(in_window) == 1:
            p_tx, q_tx = in_window[0]
            consumed_pending.add(p_tx.tx_id)
            superseded_by_post[q_tx.tx_id] = p_tx.tx_id
            fuzzy_count += 1
        else:
            account, currency, amount, merchant_key = key
            ambiguities.append(
                Finding(
                    rule_id="ambiguous_pending_match",
                    severity="low",
                    title="Ambiguous pending-to-posted match",
                    detail=(
                        f"{len(p_list)} pending and {len(q_list)} posted records matched "
                        f"{merchant_key} ({amount} {currency}) on {account}; retained all."
                    ),
                    account=account,
                    currency=currency,
                    amount=amount,
                    event_date=in_window[0][1].posted_date,
                    merchant_key=merchant_key,
                )
            )

    out_posted = [
        replace(tx, reconciled_from_pending_id=superseded_by_post[tx.tx_id])
        if tx.tx_id in superseded_by_post
        else tx
        for tx in posted
    ]
    out_pending = [tx for tx in pending if tx.tx_id not in consumed_pending]
    return out_pending, out_posted, ambiguities, fuzzy_count


def reconcile_transactions(
    transactions: Sequence[Transaction],
    *,
    removed_ids: frozenset[str] = frozenset(),
    pending_window_days: int = 4,
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
) -> ReconciliationResult:
    """Apply FR-1 3-stage reconciliation: removals, explicit links, 1:1 fuzzy match."""
    kept: list[Transaction] = []
    dropped = 0
    for tx in transactions:
        if tx.tx_id in removed_ids:
            dropped += 1
            continue
        kept.append(replace(tx, account=normalize_account(tx.account, account_aliases)))

    pending = [tx for tx in kept if tx.status == "pending"]
    posted = [tx for tx in kept if tx.status == "posted"]

    pending, posted, linked_count = _reconcile_explicit_links(pending, posted)
    pending, posted, ambiguities, fuzzy_count = _fuzzy_match_pending(
        pending,
        posted,
        window_days=pending_window_days,
        merchant_aliases=merchant_aliases,
    )
    combined = sorted(
        (*posted, *pending),
        key=lambda t: (t.posted_date, t.account, t.currency, t.tx_id),
    )
    return ReconciliationResult(
        transactions=tuple(combined),
        ambiguities=tuple(ambiguities),
        dropped_removed=dropped,
        linked_pairs=linked_count,
        fuzzy_pairs=fuzzy_count,
    )
