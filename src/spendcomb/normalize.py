"""Payee/account normalization and 3-stage FR-1 pending-to-posted reconciliation."""

from __future__ import annotations

import datetime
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
_STORE_NUM_RE = re.compile(r"^#?\d{3,}$")
_SHORT_DATE_RE = re.compile(r"^\d{2}/\d{2}$")
_STAR_CODE_RE = re.compile(r"^\*(?=[A-Za-z0-9]{4,}$)[A-Za-z0-9]*[0-9][A-Za-z0-9]*$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def merchant_pattern_matches(pattern: str, text: str) -> bool:
    """Match pattern against text case-insensitively; fall back to literal on invalid regex."""
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


def _is_store_suffix_token(token: str) -> bool:
    cleaned = token.rstrip(",.!?;:")
    if not cleaned or not any(ch.isalnum() for ch in cleaned):
        return True
    upper = cleaned.upper()
    if upper in ("US", "USA"):
        return True
    if cleaned.isascii() and (
        _STORE_NUM_RE.fullmatch(cleaned) or _SHORT_DATE_RE.fullmatch(cleaned)
    ):
        return True
    if _STAR_CODE_RE.fullmatch(cleaned):
        return True
    return (
        len(cleaned) >= 6
        and cleaned.isascii()
        and cleaned.isalnum()
        and any(ch.isdigit() for ch in cleaned)
        and any(ch.isalpha() for ch in cleaned)
    )


def _strip_store_suffixes(text: str) -> str:
    """Linear-time right-to-left suffix stripper preserving merchant words and >=1 token."""
    tokens = text.split()
    while len(tokens) > 1 and _is_store_suffix_token(tokens[-1]):
        tokens.pop()
    return " ".join(tokens)


def normalize_merchant(
    payee: str,
    narration: str = "",
    aliases: dict[str, str] | None = None,
) -> str:
    """Normalize raw card/bank merchant strings into a stable lowercase key."""
    candidate = clean_text(payee) or clean_text(narration)
    if aliases:
        for pattern, canonical in aliases.items():
            if not pattern:
                continue
            if merchant_pattern_matches(pattern, candidate):
                mapped = canonical.strip().lower()
                if mapped:
                    return mapped
    stripped = _PREFIX_RE.sub("", candidate).strip()
    stripped = _strip_store_suffixes(stripped)
    slug = _NON_ALNUM_RE.sub("-", stripped.lower()).strip("-")
    return slug or "unknown"


def normalize_account(account: str, aliases: dict[str, str] | None = None) -> str:
    """Map raw account identifiers through optional configured aliases."""
    cleaned = clean_text(account)
    if aliases and cleaned in aliases:
        return aliases[cleaned]
    return cleaned


@dataclass(frozen=True)
class CollapsedRow:
    """Record describing one overlapping row collapsed into an earlier source's row."""

    source_index: int
    source_label: str
    tx_id: str
    kept_source_index: int
    kept_source_label: str
    kept_tx_id: str


@dataclass(frozen=True)
class OverlapReport:
    """Summary of cross-source multiset-intersection overlap collapses."""

    collapsed: tuple[CollapsedRow, ...] = ()

    @property
    def collapsed_count(self) -> int:
        """Return total number of rows collapsed across sources."""
        return len(self.collapsed)


@dataclass(frozen=True)
class ReconciliationResult:
    """Output of 3-stage FR-1 reconciliation."""

    transactions: tuple[Transaction, ...]
    ambiguities: tuple[Finding, ...] = ()
    dropped_removed: int = 0
    linked_pairs: int = 0
    fuzzy_pairs: int = 0


def _disambiguate_tx_id(tx_id: str, src_idx: int, seen_ids: set[str]) -> str:
    if tx_id not in seen_ids:
        return tx_id
    candidate = f"{tx_id}#src{src_idx}"
    counter = 1
    while candidate in seen_ids:
        candidate = f"{tx_id}#src{src_idx}-{counter}"
        counter += 1
    return candidate


_OverlapKey = tuple[str, str, str, datetime.date, Decimal, str]


def _resolve_overlap_key(
    tx: Transaction,
    acct_cache: dict[str, str],
    merch_cache: dict[tuple[str, str], str],
    account_aliases: dict[str, str] | None,
    merchant_aliases: dict[str, str] | None,
) -> _OverlapKey:
    acct = acct_cache.get(tx.account)
    if acct is None:
        acct = normalize_account(tx.account, account_aliases)
        acct_cache[tx.account] = acct
    m_pair = (tx.payee, tx.narration)
    mkey = merch_cache.get(m_pair)
    if mkey is None:
        mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases)
        merch_cache[m_pair] = mkey
    return (tx.status, acct, tx.currency, tx.posted_date, tx.amount, mkey)


def _remap_src_pending_links(
    out: list[Transaction],
    start_idx: int,
    src_renamed: dict[str, str],
    donated_links: list[tuple[int, str]],
) -> None:
    if not src_renamed:
        return
    for idx in range(start_idx, len(out)):
        pid = out[idx].pending_tx_id
        if pid and pid in src_renamed:
            out[idx] = replace(out[idx], pending_tx_id=src_renamed[pid])
    for kept_idx, raw_pid in donated_links:
        if raw_pid in src_renamed:
            out[kept_idx] = replace(out[kept_idx], pending_tx_id=src_renamed[raw_pid])


def _merge_collapsed_row(
    out: list[Transaction],
    out_idx: int,
    tx: Transaction,
    prior_ids: set[str],
    donated_links: list[tuple[int, str]],
) -> Transaction:
    kept_tx = out[out_idx]
    updates: dict[str, object] = {}
    if not kept_tx.pending_tx_id and tx.pending_tx_id:
        updates["pending_tx_id"] = tx.pending_tx_id
        if tx.pending_tx_id not in prior_ids:
            donated_links.append((out_idx, tx.pending_tx_id))
    if kept_tx.verdict is None and tx.verdict is not None:
        updates["verdict"] = tx.verdict
    if updates:
        kept_tx = replace(kept_tx, **updates)  # type: ignore[arg-type]
        out[out_idx] = kept_tx
    return kept_tx


def _collapse_one_source(
    src_idx: int,
    src_label: str,
    batch: Sequence[Transaction],
    *,
    removed_ids: frozenset[str],
    account_aliases: dict[str, str] | None,
    merchant_aliases: dict[str, str] | None,
    acct_cache: dict[str, str],
    merch_cache: dict[tuple[str, str], str],
    kept_slots: dict[tuple[_OverlapKey, int], tuple[int, int, str]],
    out: list[Transaction],
    collapsed: list[CollapsedRow],
    seen_kept_ids: set[str],
) -> None:
    prior_ids = set(seen_kept_ids)
    reserved_ids = seen_kept_ids | removed_ids
    src_counts: dict[_OverlapKey, int] = {}
    src_start = len(out)
    src_renamed: dict[str, str] = {}
    donated_links: list[tuple[int, str]] = []
    for tx in batch:
        if tx.adapter == "plaid" and tx.tx_id in removed_ids:
            # Never allow a removed Plaid row to win an overlap; let reconcile drop it.
            out.append(tx)
            continue
        key = _resolve_overlap_key(tx, acct_cache, merch_cache, account_aliases, merchant_aliases)
        occ = src_counts.get(key, 0)
        src_counts[key] = occ + 1
        slot = (key, occ)
        if slot in kept_slots:
            out_idx, kept_src_idx, kept_src_label = kept_slots[slot]
            kept_tx = _merge_collapsed_row(out, out_idx, tx, prior_ids, donated_links)
            collapsed.append(
                CollapsedRow(
                    source_index=src_idx,
                    source_label=src_label,
                    tx_id=tx.tx_id,
                    kept_source_index=kept_src_idx,
                    kept_source_label=kept_src_label,
                    kept_tx_id=kept_tx.tx_id,
                )
            )
            continue
        collide_pool = reserved_ids if tx.adapter != "plaid" else seen_kept_ids
        new_id = _disambiguate_tx_id(tx.tx_id, src_idx, collide_pool)
        seen_kept_ids.add(new_id)
        reserved_ids.add(new_id)
        if new_id != tx.tx_id and (
            tx.tx_id in prior_ids or (tx.adapter != "plaid" and tx.tx_id in removed_ids)
        ):
            src_renamed.setdefault(tx.tx_id, new_id)
        kept_row = replace(tx, tx_id=new_id) if new_id != tx.tx_id else tx
        kept_slots[slot] = (len(out), src_idx, src_label)
        out.append(kept_row)
    _remap_src_pending_links(out, src_start, src_renamed, donated_links)


def collapse_cross_source_overlaps(
    source_batches: Sequence[tuple[str, Sequence[Transaction]]],
    *,
    removed_ids: frozenset[str] = frozenset(),
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
) -> tuple[list[Transaction], OverlapReport]:
    """Collapse exact cross-source overlaps in O(N) via multiset intersection.

    Rows sharing ``(status, canonical_account, currency, posted_date, amount,
    merchant_key)`` across different sources keep the earliest source's row for
    each occurrence ordinal so the merged set retains the max count seen in any
    single source. Intra-source rows are never collapsed against each other, and
    Plaid IDs in ``removed_ids`` pass through untouched for ``reconcile_transactions()``.
    """
    if len(source_batches) <= 1:
        return (list(source_batches[0][1]) if source_batches else [], OverlapReport())

    acct_cache: dict[str, str] = {}
    merch_cache: dict[tuple[str, str], str] = {}
    kept_slots: dict[tuple[_OverlapKey, int], tuple[int, int, str]] = {}
    out: list[Transaction] = []
    collapsed: list[CollapsedRow] = []
    seen_kept_ids: set[str] = set()

    for src_idx, (src_label, batch) in enumerate(source_batches):
        _collapse_one_source(
            src_idx,
            src_label,
            batch,
            removed_ids=removed_ids,
            account_aliases=account_aliases,
            merchant_aliases=merchant_aliases,
            acct_cache=acct_cache,
            merch_cache=merch_cache,
            kept_slots=kept_slots,
            out=out,
            collapsed=collapsed,
            seen_kept_ids=seen_kept_ids,
        )
    return out, OverlapReport(collapsed=tuple(collapsed))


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
        if tx.reconciled_from_pending_id is not None:
            continue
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
        qs_for_p: dict[str, list[Transaction]] = {}
        ps_for_q: dict[str, list[Transaction]] = {}
        for p_tx, q_tx in in_window:
            qs_for_p.setdefault(p_tx.tx_id, []).append(q_tx)
            ps_for_q.setdefault(q_tx.tx_id, []).append(p_tx)

        ambiguous_p: set[str] = set()
        ambiguous_q: set[str] = set()
        ambiguous_dates: list[datetime.date] = []
        for p_tx in p_list:
            cands = qs_for_p.get(p_tx.tx_id, [])
            if not cands:
                continue
            if len(cands) == 1 and len(ps_for_q.get(cands[0].tx_id, [])) == 1:
                consumed_pending.add(p_tx.tx_id)
                superseded_by_post[cands[0].tx_id] = p_tx.tx_id
                fuzzy_count += 1
            else:
                ambiguous_p.add(p_tx.tx_id)
                for q_tx in cands:
                    ambiguous_q.add(q_tx.tx_id)
                    ambiguous_dates.append(q_tx.posted_date)
        if ambiguous_p:
            account, currency, amount, merchant_key = key
            ambiguities.append(
                Finding(
                    rule_id="ambiguous_pending_match",
                    severity="low",
                    title="Ambiguous pending-to-posted match",
                    detail=(
                        f"{len(ambiguous_p)} pending and {len(ambiguous_q)} posted records matched "
                        f"{merchant_key} ({amount} {currency}) on {account}; retained all."
                    ),
                    account=account,
                    currency=currency,
                    amount=amount,
                    event_date=max(ambiguous_dates),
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


def tx_sort_key(tx: Transaction) -> tuple[datetime.date, str, str, int, str, int, str]:
    """Stable annotation-independent ordering favoring monotonic file:line over tx_id."""
    refs = dict(tx.external_refs)
    src_file = refs.get("source_file")
    src_line = refs.get("source_line")
    if src_file and src_line and src_line.isdigit():
        return (tx.posted_date, tx.account, tx.currency, 0, src_file, int(src_line), "")
    return (tx.posted_date, tx.account, tx.currency, 1, "", 0, tx.tx_id)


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
        key=tx_sort_key,
    )
    return ReconciliationResult(
        transactions=tuple(combined),
        ambiguities=tuple(ambiguities),
        dropped_removed=dropped,
        linked_pairs=linked_count,
        fuzzy_pairs=fuzzy_count,
    )
