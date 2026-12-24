"""Lossless, confined, locked, rollback-safe Beancount adapter (lazy-imports beancount)."""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import os
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import PinnedDir, read_bounded_text
from spendcomb.exceptions import ConfigurationError, LedgerRollbackError, UnsafeEndpointError
from spendcomb.models import SubscriptionSeries, Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import (
    clean_text,
    quote_beancount_string,
    validate_beancount_tag_or_link,
    validate_currency,
    validate_iso_date,
)

_PAYMENT_PREFIXES = ("Assets:", "Liabilities:")
_META_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:\s|$)")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _import_beancount() -> tuple[Any, Any]:
    try:
        from beancount import loader as bc_loader
        from beancount.core import data as bc_data
    except ImportError as exc:
        raise ConfigurationError(
            "Beancount extra not installed. Install with: pip install 'spendcomb[beancount]'"
        ) from exc
    return bc_loader, bc_data


def _load_beancount_uncached(main_path: Path) -> tuple[list[Any], list[Any], dict[str, Any]]:
    """Bypass Beancount's 1-second mtime pickle cache via internal _load."""
    bc_loader, _ = _import_beancount()
    resolved = str(main_path.resolve())
    entries, errors, options_map = bc_loader._load([(resolved, True)], None, None, None)
    return list(entries), list(errors), dict(options_map)


def _confine_path(target: Path, ledger_root: Path) -> Path:
    raw = str(target)
    if not raw or "\x00" in raw or ".." in target.parts:
        raise UnsafeEndpointError(f"Unsafe ledger path: {target!r}")
    root_resolved = ledger_root.resolve()
    resolved = target.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise UnsafeEndpointError(f"Ledger path escapes root {root_resolved}: {resolved}")
    return resolved


@contextmanager
def _ledger_lock(ledger_root: Path) -> Iterator[None]:
    """Acquire an exclusive flock on <ledger_root>/.spendcomb.lock via PinnedDir."""
    with PinnedDir(ledger_root) as pdir:
        if pdir.fd is not None:
            fd = os.open(
                ".spendcomb.lock",
                os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC,
                0o600,
                dir_fd=pdir.fd,
            )
        else:
            lock_path = _confine_path(ledger_root / ".spendcomb.lock", ledger_root)
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _is_payment_account(account: str) -> bool:
    return account.startswith(_PAYMENT_PREFIXES)


def _is_spend_or_refund_account(account: str) -> bool:
    if account.startswith("Expenses:"):
        return True
    low = account.lower()
    return low.startswith("income:") and any(
        tok in low for tok in ("refund", "rebate", "reimburse", "credit")
    )


def _group_payment_legs(
    postings: Sequence[Any],
) -> dict[tuple[str, str], tuple[Decimal, dict[str, Any]]]:
    """Sum eligible non-cost payment postings per (account, currency) within one directive."""
    grouped: dict[tuple[str, str], tuple[Decimal, dict[str, Any]]] = {}
    for posting in postings:
        account = str(posting.account)
        units = posting.units
        if (
            not _is_payment_account(account)
            or getattr(posting, "cost", None) is not None
            or units is None
            or units.number is None
        ):
            continue
        currency = str(units.currency or "USD").upper()
        # Negative posting on Assets:/Liabilities: is an outflow/debit.
        delta = -Decimal(str(units.number))
        key = (account, currency)
        if key in grouped:
            prev_amt, prev_meta = grouped[key]
            grouped[key] = (prev_amt + delta, prev_meta)
        else:
            grouped[key] = (delta, dict(posting.meta or {}))
    return grouped


def _relative_source(filename: str, ledger_root: Path) -> str | None:
    if not filename:
        return None
    try:
        return str(Path(filename).resolve().relative_to(ledger_root.resolve()))
    except ValueError:
        return None


def _build_leg_tx(
    *,
    p_idx: int,
    account: str,
    currency: str,
    amount: Decimal,
    p_meta: dict[str, Any],
    meta: dict[str, Any],
    entry: Any,
    rel_file: str | None,
    lineno: int,
    payee: str,
    narration: str,
    status: TxStatus,
    leg_count: int,
) -> Transaction:
    explicit_id = meta.get("spendcomb_id") or p_meta.get("spendcomb_id") or meta.get("plaid_tx_id")
    if explicit_id:
        tx_id = str(explicit_id) if leg_count == 1 else f"{explicit_id}-{p_idx}"
    else:
        digest = hashlib.sha256(
            f"{rel_file}:{lineno}:{p_idx}:{entry.date.isoformat()}:{account}:{currency}:{amount}:{payee}".encode()
        ).hexdigest()[:16]
        tx_id = f"bc-{digest}"
    refs: list[tuple[str, str]] = []
    if rel_file is not None and lineno > 0:
        refs.extend([("source_file", rel_file), ("source_line", str(lineno))])
    if meta.get("spendcomb_verdict"):
        refs.append(("beancount_verdict", str(meta["spendcomb_verdict"])))
    return Transaction(
        tx_id=tx_id,
        posted_date=entry.date,
        account=account,
        payee=payee or narration or "Unknown",
        narration=narration,
        amount=amount,
        currency=currency,
        status=status,
        adapter="beancount",
        external_refs=tuple(refs),
    )


def _entry_to_transactions(
    entry: Any,
    *,
    ledger_root: Path,
    bc_data: Any,
) -> list[Transaction]:
    if not isinstance(entry, bc_data.Transaction):
        return []
    postings = list(entry.postings or ())
    if not postings or not any(_is_spend_or_refund_account(str(p.account)) for p in postings):
        return []
    meta = dict(entry.meta or {})
    rel_file = _relative_source(str(meta.get("filename") or ""), ledger_root)
    lineno = int(meta.get("lineno") or 0)
    payee = clean_text(str(entry.payee or ""))
    narration = clean_text(str(entry.narration or "")) or payee
    status: TxStatus = "pending" if str(entry.flag) == "!" else "posted"
    grouped = _group_payment_legs(postings)
    return [
        _build_leg_tx(
            p_idx=p_idx,
            account=account,
            currency=currency,
            amount=amount,
            p_meta=p_meta,
            meta=meta,
            entry=entry,
            rel_file=rel_file,
            lineno=lineno,
            payee=payee,
            narration=narration,
            status=status,
            leg_count=len(grouped),
        )
        for p_idx, ((account, currency), (amount, p_meta)) in enumerate(grouped.items())
        if amount != Decimal("0")
    ]


def _scan_header_line(line: str) -> tuple[bool, int]:
    """Return (quotes_balanced, comment_index_or_len) respecting backslash escapes."""
    in_quotes = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quotes:
            escaped = ch == "\\"
            in_quotes = ch != '"'
            continue
        if ch == '"':
            in_quotes = True
        elif ch == ";":
            return True, idx
    return (not in_quotes), len(line)


def _split_line_ending(raw_line: str) -> tuple[str, str]:
    if raw_line.endswith("\r\n"):
        return raw_line[:-2], "\r\n"
    if raw_line.endswith("\n"):
        return raw_line[:-1], "\n"
    return raw_line, ""


def _rewrite_header_line(
    raw_line: str,
    *,
    expected_date: datetime.date,
    tags_to_add: Sequence[str],
    flag_transactions: bool,
) -> str | None:
    """Safely rewrite a single-line header; return None on multiline header."""
    body, ending = _split_line_ending(raw_line)
    if not _DATE_PREFIX_RE.match(body) or not body.startswith(expected_date.isoformat()):
        return None
    balanced, comment_idx = _scan_header_line(body)
    if not balanced:
        return None

    code_part = body[:comment_idx]
    comment_part = body[comment_idx:]
    if flag_transactions:
        date_len = len(expected_date.isoformat())
        code_part = code_part[:date_len] + re.sub(
            r"^(\s+)\*(\s+)", r"\1!\2", code_part[date_len:], count=1
        )
    existing_tokens = set(code_part.split())
    new_tags = [
        tag
        for raw_tag in tags_to_add
        if (tag := f"#{validate_beancount_tag_or_link(raw_tag.lstrip('#'))}") not in existing_tokens
    ]
    unique_new = list(dict.fromkeys(new_tags))
    if unique_new:
        stripped = code_part.rstrip(" \t")
        trailing_ws = code_part[len(stripped) :] or (" " if comment_part else "")
        code_part = f"{stripped} {' '.join(unique_new)}{trailing_ws}"
    return f"{code_part}{comment_part}{ending}"


def _index_metadata_block(lines: list[str], header_idx: int) -> tuple[str, dict[str, int]]:
    indent = "  "
    block_end = header_idx + 1
    meta_lines: dict[str, int] = {}
    while block_end < len(lines):
        candidate = lines[block_end]
        if not candidate.startswith((" ", "\t")) or not candidate.strip():
            break
        lead = candidate[: len(candidate) - len(candidate.lstrip(" \t"))]
        indent = lead or indent
        stripped = candidate.strip()
        if stripped.startswith(";"):
            block_end += 1
            continue
        match = re.match(r"^([a-z][a-z0-9_-]{0,63}):\s", stripped)
        if not match:
            break
        meta_lines[match.group(1)] = block_end
        block_end += 1
    return indent, meta_lines


def _update_metadata_block(
    lines: list[str],
    header_idx: int,
    metadata: dict[str, str],
) -> None:
    if not metadata:
        return
    eol = "\r\n" if lines[header_idx].endswith("\r\n") else "\n"
    indent, meta_lines = _index_metadata_block(lines, header_idx)
    to_insert: list[str] = []
    for raw_key, raw_val in metadata.items():
        if not _META_KEY_RE.match(raw_key):
            raise ValueError(f"Invalid Beancount metadata key: {raw_key!r}")
        formatted = f"{indent}{raw_key}: {quote_beancount_string(raw_val)}{eol}"
        if raw_key in meta_lines:
            lines[meta_lines[raw_key]] = formatted
        else:
            to_insert.append(formatted)
    if to_insert:
        lines[header_idx + 1 : header_idx + 1] = to_insert


def load_beancount_transactions(main_bean: Path) -> list[Transaction]:
    """Load canonical payment-leg transactions from a Beancount ledger uncached."""
    _, bc_data = _import_beancount()
    resolved = main_bean.resolve()
    ledger_root = resolved.parent
    entries, _, _ = _load_beancount_uncached(resolved)
    out: list[Transaction] = []
    for entry in entries:
        out.extend(_entry_to_transactions(entry, ledger_root=ledger_root, bc_data=bc_data))
    return out


class BeancountAdapter:
    """Lossless, confined, flock-serialized Beancount adapter with instant rollback."""

    name = "beancount"

    def __init__(
        self,
        main_bean: Path,
        *,
        ledger_root: Path | None = None,
        flag_transactions: bool = False,
    ) -> None:
        self.main_bean = main_bean.resolve()
        self.ledger_root = (ledger_root or self.main_bean.parent).resolve()
        self.flag_transactions = flag_transactions
        self._tx_locations: dict[str, tuple[Path, int, datetime.date]] = {}

    def load_transactions(self) -> list[Transaction]:
        """Load payment-leg transactions and cache source file/line coordinates."""
        _, bc_data = _import_beancount()
        entries, _, _ = _load_beancount_uncached(self.main_bean)
        self._tx_locations.clear()
        out: list[Transaction] = []
        for entry in entries:
            txs = _entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data)
            for tx in txs:
                refs = dict(tx.external_refs)
                rel_file = refs.get("source_file", "")
                lineno = int(refs.get("source_line", "0"))
                if rel_file and lineno > 0:
                    target = _confine_path(self.ledger_root / rel_file, self.ledger_root)
                    self._tx_locations[tx.tx_id] = (target, lineno, tx.posted_date)
                out.append(tx)
        return out

    def _find_tx_location(
        self,
        entries: Sequence[Any],
        tx_id: str,
        bc_data: Any,
    ) -> tuple[Path, int, datetime.date] | None:
        for entry in entries:
            for tx in _entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data):
                if tx.tx_id != tx_id:
                    continue
                refs = dict(tx.external_refs)
                rel_file = refs.get("source_file", "")
                lineno = int(refs.get("source_line", "0"))
                if rel_file and lineno > 0:
                    return (
                        _confine_path(self.ledger_root / rel_file, self.ledger_root),
                        lineno,
                        tx.posted_date,
                    )
        return None

    def annotate_transaction(
        self,
        tx_id: str,
        *,
        tags: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
        flag: bool | None = None,
        write: bool = False,
    ) -> bool:
        """Surgically tag/annotate a single transaction with atomic reload verification."""
        if not write:
            return False
        use_flag = self.flag_transactions if flag is None else flag

        with _ledger_lock(self.ledger_root):
            _, bc_data = _import_beancount()
            pre_entries, pre_errors, _ = _load_beancount_uncached(self.main_bean)
            fresh_loc = self._find_tx_location(pre_entries, tx_id, bc_data)
            if fresh_loc is None:
                return False
            raw_target, lineno, expected_date = fresh_loc
            target = _confine_path(raw_target, self.ledger_root)
            original = read_bounded_text(target)
            lines = original.splitlines(keepends=True)
            header_idx = lineno - 1
            if header_idx < 0 or header_idx >= len(lines):
                return False
            rewritten = _rewrite_header_line(
                lines[header_idx],
                expected_date=expected_date,
                tags_to_add=tags,
                flag_transactions=use_flag,
            )
            if rewritten is None:
                # Multiline header or shifted line — leave .bean untouched cleanly.
                return False
            lines[header_idx] = rewritten
            _update_metadata_block(lines, header_idx, metadata or {})
            updated = "".join(lines)
            if updated == original:
                return True
            with PinnedDir(target.parent) as pdir:
                pdir.write_atomic(target.name, lambda h: h.write(updated), mode=0o600)
            _, post_errors, _ = _load_beancount_uncached(self.main_bean)
            if len(post_errors) > len(pre_errors):
                with PinnedDir(target.parent) as pdir:
                    pdir.write_atomic(target.name, lambda h: h.write(original), mode=0o600)
                raise LedgerRollbackError(
                    f"Beancount reload errors increased from {len(pre_errors)} "
                    f"to {len(post_errors)}; rolled back {target.name}."
                )
        return True

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Persist a triage verdict onto the matching Beancount transaction safely."""
        if not write:
            return False
        tags = ["anomaly"] if verdict.verdict == "fraud" else []
        meta = {
            "spendcomb_verdict": verdict.verdict,
            "spendcomb_reviewed_at": validate_iso_date(verdict.reviewed_at.isoformat()),
        }
        if verdict.note:
            meta["spendcomb_note"] = verdict.note
        return self.annotate_transaction(
            verdict.tx_id,
            tags=tags,
            metadata=meta,
            flag=self.flag_transactions and verdict.verdict == "fraud",
            write=True,
        )

    def write_subscriptions_bean(
        self,
        series: Sequence[SubscriptionSeries],
        output_name: str = "subscriptions.bean",
    ) -> Path:
        """Atomically write custom spendcomb-subscription directives inside ledger_root."""
        if (
            "/" in output_name
            or "\\" in output_name
            or ".." in output_name
            or "\x00" in output_name
        ):
            raise UnsafeEndpointError(f"Invalid subscriptions filename: {output_name!r}")
        target = _confine_path(self.ledger_root / output_name, self.ledger_root)
        lines = ["; Managed by SpendComb — regenerated atomically.\n"]
        for item in sorted(series, key=lambda s: (s.account, s.currency, s.merchant_key)):
            cur = validate_currency(item.currency)
            dt = validate_iso_date(item.last_date.isoformat())
            slug = quote_beancount_string(item.merchant_key)
            lines.append(
                f'{dt} custom "spendcomb-subscription" {slug} {item.latest_amount} {cur}\n'
            )
            lines.append(f"  cadence: {quote_beancount_string(item.cadence)}\n")
            lines.append(f"  account: {quote_beancount_string(item.account)}\n")
            lines.append(f'  annualized_run_rate: "{item.annualized_run_rate} {cur}"\n')
        content = "".join(lines)
        with _ledger_lock(self.ledger_root), PinnedDir(target.parent) as pdir:
            return pdir.write_atomic(target.name, lambda h: h.write(content), mode=0o600)
