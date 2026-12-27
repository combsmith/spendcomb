"""Lossless, confined, locked, rollback-safe Beancount adapter (lazy-imports beancount)."""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import io
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

from spendcomb._safe_io import PinnedDir, read_bounded_bytes
from spendcomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerRollbackError,
    UnsafeEndpointError,
)
from spendcomb.models import (
    Finding,
    SubscriptionRule,
    SubscriptionSeries,
    Transaction,
    TxStatus,
    VerdictRecord,
    VerdictType,
)
from spendcomb.normalize import normalize_account, normalize_merchant
from spendcomb.sanitizers import (
    clean_text,
    quote_beancount_string,
    terminal_safe_text,
    validate_beancount_tag_or_link,
    validate_currency,
    validate_iso_date,
)
from spendcomb.state import tx_fingerprint

_PAYMENT_PREFIXES = ("Assets:", "Liabilities:")
_VALID_VERDICTS = frozenset({"legit", "cancel", "fraud", "ignore"})
_META_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:\s|$)")
_MISSING_INCLUDE_RE = re.compile(r'^File glob "([^"]+)" does not match any files$')
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


@dataclass(frozen=True)
class _FileSnapshot:
    target: Path
    existed: bool
    original_text: str
    raw_bytes: bytes
    mode: int
    was_included: bool
    pre_parse_errors: int


@dataclass(frozen=True)
class VerdictBatchPlan:
    """Prepared multi-file Beancount verdict annotations from one ledger load."""

    edits_by_path: dict[Path, tuple[str, str]]
    annotated: int
    unchanged: int
    skipped_no_tx: int
    skipped_multiline: int


@dataclass(frozen=True)
class _TxLocation:
    target: Path
    lineno: int
    expected_date: datetime.date
    prior_verdict: VerdictType | None
    prior_status: str
    prior_tagged: bool
    prior_flagged: bool


def _split_lf_keepends(text: str) -> list[str]:
    """Split strictly on LF so Unicode breaks (e.g. U+2028) never shift Beancount lineno."""
    if not text:
        return []
    parts = text.split("\n")
    out = [f"{p}\n" for p in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def _included_paths(main_bean: Path, options_map: Mapping[str, Any]) -> set[Path]:
    out: set[Path] = set()
    base = main_bean.resolve().parent
    for inc in options_map.get("include") or ():
        inc_path = Path(str(inc))
        if not inc_path.is_absolute():
            inc_path = base / inc_path
        out.add(inc_path.resolve())
    return out


def _parse_unincluded_error_count(raw: bytes, report_filename: str) -> int:
    """Count single-file Beancount syntax errors from bounded bytes (does not follow includes)."""
    try:
        from beancount.parser import parser as bc_parser
    except ImportError as exc:
        raise ConfigurationError(
            "Beancount extra not installed. Install with: pip install 'spendcomb[beancount]'"
        ) from exc
    _, errs, _ = bc_parser.parse_file(io.BytesIO(raw), report_filename=report_filename)
    return len(errs)


def _snapshot_target(
    target: Path,
    *,
    ledger_root: Path,
    main_bean: Path,
    included_resolved: set[Path],
) -> _FileSnapshot:
    confined = _confine_path(target, ledger_root)
    with PinnedDir(confined.parent) as pdir:
        try:
            st = (
                os.stat(confined.name, dir_fd=pdir.fd, follow_symlinks=False)
                if pdir.fd is not None
                else os.lstat(pdir._target(confined.name))
            )
        except FileNotFoundError:
            return _FileSnapshot(confined, False, "", b"", 0o600, False, 0)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ConfigurationError(
                f"Refusing symlink or non-regular Beancount target: {confined.name}"
            )
        orig_mode = st.st_mode & 0o777
        try:
            raw = pdir.open_bytes(confined.name)
        except (OSError, InputLimitError) as exc:
            raise ConfigurationError(f"Unable to read Beancount ledger {confined}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Non-UTF-8 bytes in Beancount file {confined.name}") from exc
    was_included = confined == main_bean.resolve() or confined in included_resolved
    pre_extra = 0 if was_included else _parse_unincluded_error_count(raw, confined.name)
    return _FileSnapshot(confined, True, text, raw, orig_mode, was_included, pre_extra)


def _import_beancount() -> tuple[Any, Any]:
    try:
        from beancount import loader as bc_loader
        from beancount.core import data as bc_data
    except ImportError as exc:
        raise ConfigurationError(
            "Beancount extra not installed. Install with: pip install 'spendcomb[beancount]'"
        ) from exc
    return bc_loader, bc_data


def _read_utf8_strict(path: Path) -> str:
    try:
        raw = read_bounded_bytes(path)
    except (OSError, InputLimitError) as exc:
        raise ConfigurationError(f"Unable to read Beancount ledger {path}: {exc}") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Non-UTF-8 bytes in Beancount file {path.name}") from exc


def _is_allowed_missing_include(err: Any, main_path: Path, allowed: set[Path]) -> bool:
    if not allowed:
        return False
    msg = str(getattr(err, "message", ""))
    match = _MISSING_INCLUDE_RE.fullmatch(msg)
    if match is None:
        return False
    raw_pat = match.group(1)
    candidate = Path(raw_pat)
    if not candidate.is_absolute():
        candidate = main_path.resolve().parent / candidate
    resolved = candidate.resolve()
    return resolved in allowed and not os.path.lexists(candidate)


def _load_beancount_uncached(
    main_path: Path,
    *,
    allow_missing_includes: Sequence[Path] = (),
) -> tuple[list[Any], list[Any], dict[str, Any]]:
    """Bypass Beancount's 1-second mtime pickle cache via internal _load."""
    bc_loader, _ = _import_beancount()
    _read_utf8_strict(main_path)
    resolved = str(main_path.resolve())
    entries, errors, options_map = bc_loader._load([(resolved, True)], None, None, None)
    opts = dict(options_map)
    for inc in opts.get("include") or ():
        inc_path = Path(str(inc))
        if not inc_path.is_absolute():
            inc_path = main_path.resolve().parent / inc_path
        if inc_path.is_file():
            _read_utf8_strict(inc_path)
    allowed = {p.resolve() for p in allow_missing_includes}
    err_list: list[Any] = []
    for err in errors:
        if type(err).__name__ == "LoadError":
            if _is_allowed_missing_include(err, main_path, allowed):
                continue
            msg = str(getattr(err, "message", err))
            raise ConfigurationError(f"Beancount load error: {msg}")
        err_list.append(err)
    return list(entries), err_list, opts


def _confine_path(target: Path, ledger_root: Path) -> Path:
    raw = str(target)
    if not raw or "\x00" in raw or ".." in target.parts:
        raise UnsafeEndpointError(f"Unsafe ledger path: {target!r}")
    root_resolved = ledger_root.resolve()
    abs_root = Path(os.path.abspath(str(ledger_root)))
    abs_candidate = (
        Path(os.path.abspath(raw))
        if target.is_absolute()
        else Path(os.path.abspath(str(root_resolved / target)))
    )
    for base in (root_resolved, abs_root):
        if abs_candidate.is_relative_to(base):
            cur = base
            for part in abs_candidate.relative_to(base).parts:
                cur = cur / part
                if os.path.islink(cur):
                    raise UnsafeEndpointError(f"Refusing symlink ledger path: {target!r}")
            break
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
    raw_verdict = str(meta.get("spendcomb_verdict") or "").strip().lower()
    hydrated_verdict: VerdictType | None = None
    if raw_verdict:
        refs.append(("beancount_verdict", str(meta["spendcomb_verdict"])))
        if raw_verdict in _VALID_VERDICTS:
            hydrated_verdict = cast(VerdictType, raw_verdict)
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
        verdict=hydrated_verdict,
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
    spendcomb_flagged = str(meta.get("spendcomb_flagged") or "").strip().lower() == "true"
    status: TxStatus = "pending" if (str(entry.flag) == "!" and not spendcomb_flagged) else "posted"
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


def _strip_unquoted_tags(code_part: str, remove_set: set[str]) -> tuple[str, set[str]]:
    """Remove matching #tag tokens strictly outside quoted strings and collect remaining tags."""
    out: list[str] = []
    existing_tags: set[str] = set()
    in_quotes = False
    escaped = False
    idx = 0
    n = len(code_part)
    while idx < n:
        ch = code_part[idx]
        if in_quotes:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            idx += 1
            continue
        if ch == '"':
            in_quotes = True
            out.append(ch)
            idx += 1
            continue
        if ch == "#" and (idx == 0 or code_part[idx - 1].isspace()):
            end = idx + 1
            while end < n and not code_part[end].isspace():
                end += 1
            tok = code_part[idx:end]
            if tok in remove_set:
                while out and out[-1] in (" ", "\t"):
                    out.pop()
                while end < n and code_part[end] in (" ", "\t"):
                    end += 1
                if out and end < n:
                    out.append(" ")
            else:
                existing_tags.add(tok)
                out.append(tok)
            idx = end
            continue
        out.append(ch)
        idx += 1
    return "".join(out), existing_tags


def _rewrite_header_line_with_delta(
    raw_line: str,
    *,
    expected_date: datetime.date,
    tags_to_add: Sequence[str],
    tags_to_remove: Sequence[str] = (),
    flag_transactions: bool,
    unflag: bool = False,
) -> tuple[str, bool, bool, bool, bool] | None:
    """Rewrite header; return (line, added_anomaly, flipped_bang, has_bang, has_anomaly)."""
    body, ending = _split_line_ending(raw_line)
    if not _DATE_PREFIX_RE.match(body) or not body.startswith(expected_date.isoformat()):
        return None
    balanced, comment_idx = _scan_header_line(body)
    if not balanced:
        return None

    code_part = body[:comment_idx]
    comment_part = body[comment_idx:]
    date_len = len(expected_date.isoformat())
    flipped_star_to_bang = False
    if flag_transactions:
        new_code = code_part[:date_len] + re.sub(
            r"^(\s+)\*(\s+)", r"\1!\2", code_part[date_len:], count=1
        )
        flipped_star_to_bang = new_code != code_part
        code_part = new_code
    elif unflag:
        code_part = code_part[:date_len] + re.sub(
            r"^(\s+)!(\s+)", r"\1*\2", code_part[date_len:], count=1
        )
    header_has_bang = bool(re.match(r"^\s+!(?:\s|$)", code_part[date_len:]))
    remove_set = {
        f"#{validate_beancount_tag_or_link(raw_tag.lstrip('#'))}" for raw_tag in tags_to_remove
    }
    code_part, existing_tokens = _strip_unquoted_tags(code_part, remove_set)
    new_tags = [
        tag
        for raw_tag in tags_to_add
        if (tag := f"#{validate_beancount_tag_or_link(raw_tag.lstrip('#'))}") not in existing_tokens
    ]
    unique_new = list(dict.fromkeys(new_tags))
    added_anomaly = "#anomaly" in unique_new
    header_has_anomaly = added_anomaly or "#anomaly" in existing_tokens
    if unique_new:
        stripped = code_part.rstrip(" \t")
        trailing_ws = code_part[len(stripped) :] or (" " if comment_part else "")
        code_part = f"{stripped} {' '.join(unique_new)}{trailing_ws}"
    elif comment_part and code_part and not code_part[-1].isspace():
        code_part = f"{code_part} "
    return (
        f"{code_part}{comment_part}{ending}",
        added_anomaly,
        flipped_star_to_bang,
        header_has_bang,
        header_has_anomaly,
    )


def _rewrite_header_line(
    raw_line: str,
    *,
    expected_date: datetime.date,
    tags_to_add: Sequence[str],
    tags_to_remove: Sequence[str] = (),
    flag_transactions: bool,
    unflag: bool = False,
) -> str | None:
    """Safely rewrite a single-line header; return None on multiline header."""
    result = _rewrite_header_line_with_delta(
        raw_line,
        expected_date=expected_date,
        tags_to_add=tags_to_add,
        tags_to_remove=tags_to_remove,
        flag_transactions=flag_transactions,
        unflag=unflag,
    )
    return None if result is None else result[0]


def _scan_quoted_state(text: str, *, in_quotes: bool, escaped: bool) -> tuple[bool, bool]:
    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_quotes:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
        elif ch == ";":
            break
    return in_quotes, escaped


def _index_metadata_block(
    lines: list[str], header_idx: int
) -> tuple[str, dict[str, tuple[int, int]]]:
    indent = "  "
    block_end = header_idx + 1
    meta_spans: dict[str, tuple[int, int]] = {}
    while block_end < len(lines):
        candidate = lines[block_end]
        if not candidate.startswith((" ", "\t")) or not candidate.strip():
            break
        lead = candidate[: len(candidate) - len(candidate.lstrip(" \t"))]
        indent = lead or indent
        line_body = candidate[len(lead) :]
        if line_body.lstrip().startswith(";"):
            block_end += 1
            continue
        match = re.match(r"^([a-z][a-z0-9_-]{0,63}):[ \t]*(.*)$", line_body, re.DOTALL)
        if not match:
            break
        key = match.group(1)
        start = block_end
        in_quotes, escaped = _scan_quoted_state(match.group(2), in_quotes=False, escaped=False)
        block_end += 1
        while in_quotes and block_end < len(lines):
            in_quotes, escaped = _scan_quoted_state(
                lines[block_end], in_quotes=in_quotes, escaped=escaped
            )
            block_end += 1
        meta_spans[key] = (start, block_end)
    return indent, meta_spans


def _resolve_verdict_ownership(loc: _TxLocation, *, flag_transactions: bool) -> tuple[bool, bool]:
    is_v01_fraud = loc.prior_verdict == "fraud" and not loc.prior_status
    owned_anomaly = loc.prior_tagged or is_v01_fraud
    owned_bang = loc.prior_flagged or (is_v01_fraud and flag_transactions)
    return owned_anomaly, owned_bang


def _extract_tx_location_meta(entry: Any) -> tuple[str, bool, bool]:
    entry_meta = dict(getattr(entry, "meta", None) or {})
    prior_status = str(entry_meta.get("spendcomb_status") or "").strip().lower()
    prior_tagged = str(entry_meta.get("spendcomb_tagged") or "").strip().lower() == "anomaly"
    prior_flagged = str(entry_meta.get("spendcomb_flagged") or "").strip().lower() == "true"
    return prior_status, prior_tagged, prior_flagged


def _resolve_header_actions(
    loc: _TxLocation,
    *,
    tags_to_remove: Sequence[str],
    flag_transactions: bool,
    unflag: bool,
    unflag_only_if_prior_fraud: bool,
    only_remove_owned_anomaly: bool,
) -> tuple[bool, bool, tuple[str, ...], bool]:
    owned_anomaly, owned_bang = _resolve_verdict_ownership(loc, flag_transactions=flag_transactions)
    if only_remove_owned_anomaly:
        eff_remove = tuple(
            t for t in tags_to_remove if t.lstrip("#").lower() != "anomaly" or owned_anomaly
        )
    else:
        eff_remove = tuple(tags_to_remove)
    effective_unflag = unflag and (not unflag_only_if_prior_fraud or owned_bang)
    return owned_anomaly, owned_bang, eff_remove, effective_unflag


def _apply_provenance_metadata(
    eff_meta: dict[str, str],
    eff_remove: list[str],
    *,
    is_fraud_verdict: bool,
    added_anomaly: bool,
    owned_anomaly: bool,
    flipped_star_to_bang: bool,
    header_has_bang: bool,
    header_has_anomaly: bool,
    effective_unflag: bool,
    owned_bang: bool,
) -> None:
    if is_fraud_verdict:
        if (added_anomaly or owned_anomaly) and header_has_anomaly:
            eff_meta["spendcomb_tagged"] = "anomaly"
        else:
            eff_remove.append("spendcomb_tagged")
        if (flipped_star_to_bang or owned_bang) and header_has_bang:
            eff_meta["spendcomb_flagged"] = "true"
        else:
            eff_remove.append("spendcomb_flagged")
        return
    eff_remove.append("spendcomb_tagged")
    if effective_unflag or not owned_bang or not header_has_bang:
        eff_remove.append("spendcomb_flagged")


@dataclass(frozen=True)
class BatchAnnotateResult:
    """Summary returned by BeancountAdapter.annotate_findings_batch()."""

    annotated: int = 0
    already_up_to_date: int = 0
    skipped_no_tx: int = 0
    skipped_already_reviewed: int = 0
    skipped_multiline_header: int = 0
    skipped_outside_root: int = 0
    files_written: tuple[Path, ...] = ()


@dataclass(frozen=True)
class _TxBatchInfo:
    raw_filename: str
    rel_file: str | None
    lineno: int
    expected_date: datetime.date
    has_verdict: bool
    prior_status: str
    prior_tagged: bool
    prior_flagged: bool


def _sanitize_meta_text(raw: str) -> str:
    return terminal_safe_text(raw.replace("\u2028", " ").replace("\u2029", " "))


def _apply_batch_provenance(
    eff_meta: dict[str, str],
    eff_remove: list[str],
    info: _TxBatchInfo,
    *,
    flag_transactions: bool,
    added_anomaly: bool,
    flipped_star_to_bang: bool,
    header_has_bang: bool,
    header_has_anomaly: bool,
) -> None:
    if flag_transactions:
        if (added_anomaly or info.prior_tagged) and header_has_anomaly:
            eff_meta["spendcomb_tagged"] = "anomaly"
        else:
            eff_remove.append("spendcomb_tagged")
        if (flipped_star_to_bang or info.prior_flagged) and header_has_bang:
            eff_meta["spendcomb_flagged"] = "true"
        else:
            eff_remove.append("spendcomb_flagged")
        return
    if not header_has_bang:
        eff_remove.append("spendcomb_flagged")
    if not header_has_anomaly:
        eff_remove.append("spendcomb_tagged")


def _find_unquoted_semicolon(rest: str) -> int:
    in_quotes = False
    escaped = False
    for idx, ch in enumerate(rest):
        if escaped:
            escaped = False
        elif in_quotes:
            escaped = ch == "\\"
            if ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
        elif ch == ";":
            return idx
    return len(rest)


def _split_meta_value_and_tail(line: str) -> tuple[str, str, str] | None:
    """Split a single metadata line into (prefix, value_token, trailing_comment_and_eol)."""
    eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
    body = line[: len(line) - len(eol)] if eol else line
    match = re.match(r"^([ \t]+[a-z][a-z0-9_-]*:[ \t]*)(.*)$", body)
    if not match:
        return None
    prefix, rest = match.group(1), match.group(2)
    end_idx = _find_unquoted_semicolon(rest)
    val_stripped = rest[:end_idx].rstrip(" \t")
    return prefix, val_stripped, rest[len(val_stripped) :] + eol


def _plan_existing_meta_replacement(
    lines: Sequence[str],
    start: int,
    end: int,
    *,
    formatted: str,
    quoted: str,
) -> tuple[int, int, list[str]] | None:
    if end - start == 1:
        parts = _split_meta_value_and_tail(lines[start])
        if parts is not None:
            prefix, existing_val, tail = parts
            if existing_val == quoted:
                return None
            return (start, end, [f"{prefix}{quoted}{tail}"])
    if lines[start:end] != [formatted]:
        return (start, end, [formatted])
    return None


def _update_metadata_block(
    lines: list[str],
    header_idx: int,
    metadata: dict[str, str],
    keys_to_remove: Sequence[str] = (),
) -> bool:
    if not metadata and not keys_to_remove:
        return False
    eol = "\r\n" if lines[header_idx].endswith("\r\n") else "\n"
    indent, meta_spans = _index_metadata_block(lines, header_idx)
    replacements: list[tuple[int, int, list[str]]] = []
    to_insert: list[str] = []
    for raw_key in set(keys_to_remove):
        if raw_key in meta_spans and raw_key not in metadata:
            start, end = meta_spans[raw_key]
            replacements.append((start, end, []))
    for raw_key, raw_val in metadata.items():
        if not _META_KEY_RE.match(raw_key):
            raise ValueError(f"Invalid Beancount metadata key: {raw_key!r}")
        quoted = quote_beancount_string(raw_val)
        formatted = f"{indent}{raw_key}: {quoted}{eol}"
        if raw_key in meta_spans:
            start, end = meta_spans[raw_key]
            repl = _plan_existing_meta_replacement(
                lines, start, end, formatted=formatted, quoted=quoted
            )
            if repl is not None:
                replacements.append(repl)
        else:
            to_insert.append(formatted)
    if not replacements and not to_insert:
        return False
    for start, end, new_lines in sorted(replacements, key=lambda item: item[0], reverse=True):
        lines[start:end] = new_lines
    if to_insert:
        lines[header_idx + 1 : header_idx + 1] = to_insert
    return True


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
        account_aliases: dict[str, str] | None = None,
        merchant_aliases: dict[str, str] | None = None,
    ) -> None:
        self.main_bean = main_bean.resolve()
        self.ledger_root = (ledger_root or self.main_bean.parent).resolve()
        self.flag_transactions = flag_transactions
        self.account_aliases = account_aliases
        self.merchant_aliases = merchant_aliases

    def load_transactions(self) -> list[Transaction]:
        """Load payment-leg transactions from the ledger uncached."""
        _, bc_data = _import_beancount()
        entries, _, _ = _load_beancount_uncached(self.main_bean)
        out: list[Transaction] = []
        for entry in entries:
            out.extend(_entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data))
        return out

    @staticmethod
    def _restore_target(target: Path, original: str, orig_mode: int) -> None:
        with PinnedDir(target.parent) as pdir:
            pdir.write_atomic(target.name, lambda h: h.write(original), mode=orig_mode)

    @classmethod
    def _restore_snapshots(cls, snapshots: Sequence[_FileSnapshot]) -> None:
        failures: list[str] = []
        restored: list[str] = []
        for snap in reversed(snapshots):
            try:
                if snap.existed:
                    cls._restore_target(snap.target, snap.original_text, snap.mode)
                else:
                    with PinnedDir(snap.target.parent) as pdir:
                        pdir.unlink_if_exists(snap.target.name)
                restored.append(snap.target.name)
            except BaseException as exc:
                failures.append(f"{snap.target.name} ({type(exc).__name__}: {exc})")
        if failures:
            raise LedgerRollbackError(
                f"Rollback incomplete; failed: {', '.join(failures)}; "
                f"restored: {', '.join(restored) or 'none'}."
            )

    def _collect_snapshots(
        self,
        edits: Sequence[tuple[Path, str]],
        pre_options: Mapping[str, Any],
    ) -> list[tuple[_FileSnapshot, str]]:
        included_pre = _included_paths(self.main_bean, pre_options)
        seen: set[Path] = set()
        changed: list[tuple[_FileSnapshot, str]] = []
        for target, new_text in edits:
            snap = _snapshot_target(
                target,
                ledger_root=self.ledger_root,
                main_bean=self.main_bean,
                included_resolved=included_pre,
            )
            if snap.target in seen:
                raise ConfigurationError(
                    f"Duplicate target in multi-file Beancount commit: {snap.target.name}"
                )
            seen.add(snap.target)
            if (not snap.existed) or new_text != snap.original_text:
                changed.append((snap, new_text))
        return changed

    def _validate_post_commit(
        self,
        changed: Sequence[tuple[_FileSnapshot, str]],
        *,
        pre_entries: Sequence[Any],
        pre_errors: Sequence[Any],
        expected_entry_count: int | None,
    ) -> list[Any]:
        post_entries, post_errors, post_options = _load_beancount_uncached(self.main_bean)
        if len(post_errors) > len(pre_errors):
            raise LedgerRollbackError(
                f"Beancount reload failed validation "
                f"(errors {len(pre_errors)}->{len(post_errors)}, "
                f"entries {len(pre_entries)}->{len(post_entries)}); "
                f"rolled back {', '.join(s.target.name for s, _ in changed)}."
            )
        if expected_entry_count is not None and len(post_entries) != expected_entry_count:
            raise LedgerRollbackError(
                f"Beancount entry count changed ({expected_entry_count}->{len(post_entries)}); "
                f"rolled back {', '.join(s.target.name for s, _ in changed)}."
            )
        included_post = _included_paths(self.main_bean, post_options)
        main_resolved = self.main_bean.resolve()
        for snap, _ in changed:
            if snap.target == main_resolved or snap.target in included_post:
                continue
            with PinnedDir(snap.target.parent) as pdir:
                post_raw = pdir.open_bytes(snap.target.name)
            post_file_errs = _parse_unincluded_error_count(post_raw, snap.target.name)
            if not snap.existed:
                pre_file_errs = 0
            elif snap.was_included:
                pre_file_errs = _parse_unincluded_error_count(snap.raw_bytes, snap.target.name)
            else:
                pre_file_errs = snap.pre_parse_errors
            if post_file_errs > pre_file_errs:
                raise LedgerRollbackError(
                    f"Beancount syntax check failed for {snap.target.name} "
                    f"(errors {pre_file_errs}->{post_file_errs}); "
                    f"rolled back {', '.join(s.target.name for s, _ in changed)}."
                )
        return post_entries

    def _commit_bean_edits(
        self,
        edits: Sequence[tuple[Path, str]],
        *,
        pre_entries: Sequence[Any],
        pre_errors: Sequence[Any],
        pre_options: Mapping[str, Any],
        expected_entry_count: int | None = None,
        post_commit: Callable[[list[Any]], None] | None = None,
    ) -> list[Any] | None:
        """Apply multi-file edits atomically under an already-held _ledger_lock."""
        if not edits:
            return None
        changed = self._collect_snapshots(edits, pre_options)
        if not changed:
            return None
        written: list[_FileSnapshot] = []
        try:
            for snap, new_text in changed:
                written.append(snap)
                self._restore_target(snap.target, new_text, snap.mode)
        except BaseException:
            self._restore_snapshots(written)
            raise
        try:
            post_entries = self._validate_post_commit(
                changed,
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                expected_entry_count=expected_entry_count,
            )
            if post_commit is not None:
                post_commit(post_entries)
            return post_entries
        except BaseException:
            self._restore_snapshots(written)
            raise

    def _find_tx_location(
        self,
        entries: Sequence[Any],
        tx_id: str,
        bc_data: Any,
        *,
        fallback_fingerprint: str = "",
    ) -> _TxLocation | None:
        fp_matches: list[_TxLocation] = []
        for entry in entries:
            prior_status, prior_tagged, prior_flagged = _extract_tx_location_meta(entry)
            for tx in _entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data):
                refs = dict(tx.external_refs)
                rel_file = refs.get("source_file", "")
                lineno = int(refs.get("source_line", "0"))
                if not rel_file or lineno <= 0:
                    continue
                loc = _TxLocation(
                    target=_confine_path(self.ledger_root / rel_file, self.ledger_root),
                    lineno=lineno,
                    expected_date=tx.posted_date,
                    prior_verdict=tx.verdict,
                    prior_status=prior_status,
                    prior_tagged=prior_tagged,
                    prior_flagged=prior_flagged,
                )
                if tx.tx_id == tx_id:
                    return loc
                if fallback_fingerprint:
                    acct = normalize_account(tx.account, self.account_aliases)
                    mkey = normalize_merchant(tx.payee, tx.narration, self.merchant_aliases)
                    fp = tx_fingerprint(acct, tx.currency, tx.posted_date, tx.amount, mkey)
                    if fp == fallback_fingerprint:
                        fp_matches.append(loc)
        return fp_matches[0] if len(fp_matches) == 1 else None

    def _apply_annotation_to_lines(
        self,
        lines: list[str],
        loc: _TxLocation,
        *,
        tags: Sequence[str] = (),
        tags_to_remove: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
        keys_to_remove: Sequence[str] = (),
        flag: bool | None = None,
        unflag: bool = False,
        unflag_only_if_prior_fraud: bool = False,
        only_remove_owned_anomaly: bool = False,
        track_verdict_provenance: bool = False,
        is_fraud_verdict: bool = False,
    ) -> str:
        header_idx = loc.lineno - 1
        if header_idx < 0 or header_idx >= len(lines):
            return "multiline"
        use_flag = self._resolve_annotation_flag(flag=flag, unflag=unflag)
        orig_header = lines[header_idx]
        owned_anomaly, owned_bang, eff_tags_to_remove, effective_unflag = _resolve_header_actions(
            loc,
            tags_to_remove=tags_to_remove,
            flag_transactions=self.flag_transactions,
            unflag=unflag,
            unflag_only_if_prior_fraud=unflag_only_if_prior_fraud,
            only_remove_owned_anomaly=only_remove_owned_anomaly,
        )
        delta = _rewrite_header_line_with_delta(
            orig_header,
            expected_date=loc.expected_date,
            tags_to_add=tags,
            tags_to_remove=eff_tags_to_remove,
            flag_transactions=use_flag,
            unflag=effective_unflag,
        )
        if delta is None:
            return "multiline"
        rewritten, added_anomaly, flipped_star_to_bang, header_has_bang, header_has_anomaly = delta
        eff_meta, eff_remove = self._finalize_annotation_meta(
            metadata=metadata,
            keys_to_remove=keys_to_remove,
            track_verdict_provenance=track_verdict_provenance,
            is_fraud_verdict=is_fraud_verdict,
            added_anomaly=added_anomaly,
            owned_anomaly=owned_anomaly,
            flipped_star_to_bang=flipped_star_to_bang,
            header_has_bang=header_has_bang,
            header_has_anomaly=header_has_anomaly,
            effective_unflag=effective_unflag,
            owned_bang=owned_bang,
        )
        lines[header_idx] = rewritten
        meta_changed = _update_metadata_block(
            lines, header_idx, eff_meta, keys_to_remove=eff_remove
        )
        return "annotated" if (rewritten != orig_header or meta_changed) else "unchanged"

    def _resolve_annotation_flag(self, *, flag: bool | None, unflag: bool) -> bool:
        if flag is not None:
            return flag
        return False if unflag else self.flag_transactions

    @staticmethod
    def _finalize_annotation_meta(
        *,
        metadata: dict[str, str] | None,
        keys_to_remove: Sequence[str],
        track_verdict_provenance: bool,
        is_fraud_verdict: bool,
        added_anomaly: bool,
        owned_anomaly: bool,
        flipped_star_to_bang: bool,
        header_has_bang: bool,
        header_has_anomaly: bool,
        effective_unflag: bool,
        owned_bang: bool,
    ) -> tuple[dict[str, str], list[str]]:
        eff_meta = dict(metadata or {})
        eff_remove = list(keys_to_remove)
        if track_verdict_provenance:
            _apply_provenance_metadata(
                eff_meta,
                eff_remove,
                is_fraud_verdict=is_fraud_verdict,
                added_anomaly=added_anomaly,
                owned_anomaly=owned_anomaly,
                flipped_star_to_bang=flipped_star_to_bang,
                header_has_bang=header_has_bang,
                header_has_anomaly=header_has_anomaly,
                effective_unflag=effective_unflag,
                owned_bang=owned_bang,
            )
            return eff_meta, eff_remove
        if effective_unflag or not header_has_bang:
            eff_remove.append("spendcomb_flagged")
        if not header_has_anomaly:
            eff_remove.append("spendcomb_tagged")
        return eff_meta, eff_remove

    def _prepare_annotation_edit(
        self,
        pre_entries: Sequence[Any],
        bc_data: Any,
        tx_id: str,
        *,
        tags: Sequence[str] = (),
        tags_to_remove: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
        keys_to_remove: Sequence[str] = (),
        flag: bool | None = None,
        unflag: bool = False,
        unflag_only_if_prior_fraud: bool = False,
        only_remove_owned_anomaly: bool = False,
        track_verdict_provenance: bool = False,
        is_fraud_verdict: bool = False,
        fallback_fingerprint: str = "",
    ) -> tuple[Path, str, str] | None:
        loc = self._find_tx_location(
            pre_entries, tx_id, bc_data, fallback_fingerprint=fallback_fingerprint
        )
        if loc is None:
            return None
        target = _confine_path(loc.target, self.ledger_root)
        original = _read_utf8_strict(target)
        lines = _split_lf_keepends(original)
        outcome = self._apply_annotation_to_lines(
            lines,
            loc,
            tags=tags,
            tags_to_remove=tags_to_remove,
            metadata=metadata,
            keys_to_remove=keys_to_remove,
            flag=flag,
            unflag=unflag,
            unflag_only_if_prior_fraud=unflag_only_if_prior_fraud,
            only_remove_owned_anomaly=only_remove_owned_anomaly,
            track_verdict_provenance=track_verdict_provenance,
            is_fraud_verdict=is_fraud_verdict,
        )
        if outcome == "multiline":
            # Multiline header or shifted line — leave .bean untouched cleanly.
            return None
        return target, original, "".join(lines)

    def _index_tx_locations(
        self, entries: Sequence[Any], bc_data: Any
    ) -> tuple[dict[str, _TxLocation], dict[tuple[str, int], _TxLocation]]:
        by_id: dict[str, _TxLocation] = {}
        by_coord: dict[tuple[str, int], _TxLocation] = {}
        for entry in entries:
            prior_status, prior_tagged, prior_flagged = _extract_tx_location_meta(entry)
            for tx in _entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data):
                refs = dict(tx.external_refs)
                rel_file = refs.get("source_file", "")
                lineno = int(refs.get("source_line", "0"))
                if not rel_file or lineno <= 0:
                    continue
                loc = _TxLocation(
                    target=_confine_path(self.ledger_root / rel_file, self.ledger_root),
                    lineno=lineno,
                    expected_date=tx.posted_date,
                    prior_verdict=tx.verdict,
                    prior_status=prior_status,
                    prior_tagged=prior_tagged,
                    prior_flagged=prior_flagged,
                )
                by_id.setdefault(tx.tx_id, loc)
                by_coord.setdefault((rel_file, lineno), loc)
        return by_id, by_coord

    def _group_verdict_batch(
        self,
        verdicts: Sequence[VerdictRecord],
        by_id: Mapping[str, _TxLocation],
        by_coord: Mapping[tuple[str, int], _TxLocation],
        *,
        targets_by_tx_id: Mapping[str, tuple[str, int]] | None = None,
    ) -> tuple[dict[Path, list[tuple[VerdictRecord, _TxLocation]]], int]:
        grouped: dict[Path, list[tuple[VerdictRecord, _TxLocation]]] = {}
        seen_directives: dict[tuple[Path, int], VerdictRecord] = {}
        skipped_no_tx = 0
        for rec in verdicts:
            coord = targets_by_tx_id.get(rec.tx_id) if targets_by_tx_id else None
            loc = by_coord.get(coord) if coord is not None else by_id.get(rec.tx_id)
            if loc is None:
                skipped_no_tx += 1
                continue
            key = (loc.target.resolve(), loc.lineno)
            prior = seen_directives.get(key)
            if prior is not None:
                if (prior.verdict, prior.reviewed_at, prior.note) != (
                    rec.verdict,
                    rec.reviewed_at,
                    rec.note,
                ):
                    raise ConfigurationError(
                        f"Conflicting verdicts for multi-posting directive "
                        f"{loc.target.name}:{loc.lineno} ({prior.tx_id!r} vs {rec.tx_id!r})"
                    )
                continue
            seen_directives[key] = rec
            grouped.setdefault(loc.target, []).append((rec, loc))
        return grouped, skipped_no_tx

    def prepare_verdict_batch_edits(
        self,
        verdicts: Sequence[VerdictRecord],
        *,
        pre_entries: Sequence[Any],
        bc_data: Any,
        targets_by_tx_id: Mapping[str, tuple[str, int]] | None = None,
    ) -> VerdictBatchPlan:
        """Prepare bottom-up multi-file verdict annotations from one pre-loaded ledger."""
        by_id, by_coord = self._index_tx_locations(pre_entries, bc_data)
        grouped, skipped_no_tx = self._group_verdict_batch(
            verdicts, by_id, by_coord, targets_by_tx_id=targets_by_tx_id
        )
        edits_by_path: dict[Path, tuple[str, str]] = {}
        annotated = 0
        unchanged = 0
        skipped_multiline = 0
        for target in sorted(grouped):
            original = _read_utf8_strict(target)
            lines = _split_lf_keepends(original)
            for rec, loc in sorted(grouped[target], key=lambda item: item[1].lineno, reverse=True):
                kwargs = self._verdict_annotation_kwargs(
                    rec, flag_transactions=self.flag_transactions
                )
                kwargs.pop("fallback_fingerprint", None)
                outcome = self._apply_annotation_to_lines(lines, loc, **kwargs)
                if outcome == "multiline":
                    skipped_multiline += 1
                elif outcome == "unchanged":
                    unchanged += 1
                else:
                    annotated += 1
            updated = "".join(lines)
            if updated != original:
                edits_by_path[target] = (original, updated)
        return VerdictBatchPlan(
            edits_by_path=edits_by_path,
            annotated=annotated,
            unchanged=unchanged,
            skipped_no_tx=skipped_no_tx,
            skipped_multiline=skipped_multiline,
        )

    @staticmethod
    def _verdict_annotation_kwargs(
        verdict: VerdictRecord, *, flag_transactions: bool
    ) -> dict[str, Any]:
        is_fraud = verdict.verdict == "fraud"
        tags = ["anomaly"] if is_fraud else []
        tags_to_remove = () if is_fraud else ("anomaly",)
        meta = {
            "spendcomb_verdict": verdict.verdict,
            "spendcomb_status": "reviewed",
            "spendcomb_reviewed_at": validate_iso_date(verdict.reviewed_at.isoformat()),
        }
        keys_to_remove: tuple[str, ...] = ()
        if verdict.note:
            meta["spendcomb_note"] = verdict.note
        else:
            keys_to_remove = ("spendcomb_note",)
        return {
            "tags": tags,
            "tags_to_remove": tags_to_remove,
            "metadata": meta,
            "keys_to_remove": keys_to_remove,
            "flag": flag_transactions and is_fraud,
            "unflag": not is_fraud,
            "unflag_only_if_prior_fraud": not is_fraud,
            "only_remove_owned_anomaly": True,
            "track_verdict_provenance": True,
            "is_fraud_verdict": is_fraud,
            "fallback_fingerprint": verdict.fingerprint,
        }

    def prepare_verdict_edit(
        self,
        verdict: VerdictRecord,
        *,
        pre_entries: Sequence[Any],
        bc_data: Any,
    ) -> tuple[Path, str, str] | None:
        """Prepare a verdict transaction annotation under an already-held _ledger_lock."""
        kwargs = self._verdict_annotation_kwargs(verdict, flag_transactions=self.flag_transactions)
        return self._prepare_annotation_edit(pre_entries, bc_data, verdict.tx_id, **kwargs)

    def annotate_transaction(
        self,
        tx_id: str,
        *,
        tags: Sequence[str] = (),
        tags_to_remove: Sequence[str] = (),
        metadata: dict[str, str] | None = None,
        keys_to_remove: Sequence[str] = (),
        flag: bool | None = None,
        unflag: bool = False,
        unflag_only_if_prior_fraud: bool = False,
        only_remove_owned_anomaly: bool = False,
        track_verdict_provenance: bool = False,
        is_fraud_verdict: bool = False,
        fallback_fingerprint: str = "",
        write: bool = False,
    ) -> bool:
        """Surgically tag/annotate a single transaction with atomic reload verification."""
        if not write:
            return False
        with _ledger_lock(self.ledger_root):
            _, bc_data = _import_beancount()
            pre_entries, pre_errors, pre_options = _load_beancount_uncached(self.main_bean)
            prepared = self._prepare_annotation_edit(
                pre_entries,
                bc_data,
                tx_id,
                tags=tags,
                tags_to_remove=tags_to_remove,
                metadata=metadata,
                keys_to_remove=keys_to_remove,
                flag=flag,
                unflag=unflag,
                unflag_only_if_prior_fraud=unflag_only_if_prior_fraud,
                only_remove_owned_anomaly=only_remove_owned_anomaly,
                track_verdict_provenance=track_verdict_provenance,
                is_fraud_verdict=is_fraud_verdict,
                fallback_fingerprint=fallback_fingerprint,
            )
            if prepared is None:
                return False
            target, original, updated = prepared
            if updated == original:
                return True
            self._commit_bean_edits(
                [(target, updated)],
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
                expected_entry_count=len(pre_entries),
            )
        return True

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Persist a triage verdict onto the matching Beancount transaction safely."""
        if not write:
            return False
        kwargs = self._verdict_annotation_kwargs(verdict, flag_transactions=self.flag_transactions)
        return self.annotate_transaction(verdict.tx_id, **kwargs, write=True)

    def _index_batch_transactions(
        self, entries: Sequence[Any], bc_data: Any
    ) -> dict[str, _TxBatchInfo]:
        index: dict[str, _TxBatchInfo] = {}
        for entry in entries:
            entry_meta = dict(getattr(entry, "meta", None) or {})
            raw_filename = str(entry_meta.get("filename") or "")
            raw_verdict = entry_meta.get("spendcomb_verdict")
            has_verdict = raw_verdict is not None and bool(str(raw_verdict).strip())
            prior_status, prior_tagged, prior_flagged = _extract_tx_location_meta(entry)
            for tx in _entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data):
                refs = dict(tx.external_refs)
                rel_file = refs.get("source_file")
                lineno = int(refs.get("source_line") or entry_meta.get("lineno") or 0)
                index.setdefault(
                    tx.tx_id,
                    _TxBatchInfo(
                        raw_filename=raw_filename,
                        rel_file=rel_file,
                        lineno=lineno,
                        expected_date=tx.posted_date,
                        has_verdict=has_verdict,
                        prior_status=prior_status,
                        prior_tagged=prior_tagged,
                        prior_flagged=prior_flagged,
                    ),
                )
        return index

    def _group_batch_findings(
        self,
        findings: Sequence[Finding],
        tx_index: Mapping[str, _TxBatchInfo],
    ) -> tuple[dict[Path, list[tuple[Finding, _TxBatchInfo]]], int, int, int]:
        grouped: dict[Path, list[tuple[Finding, _TxBatchInfo]]] = {}
        seen_directives: set[tuple[str, int] | tuple[str, str]] = set()
        skipped_no_tx = 0
        skipped_outside_root = 0
        skipped_already_reviewed = 0
        for finding in findings:
            if not finding.tx_id or finding.tx_id not in tx_index:
                skipped_no_tx += 1
                continue
            info = tx_index[finding.tx_id]
            loc_key = info.rel_file or info.raw_filename
            dir_key: tuple[str, int] | tuple[str, str] = (
                (loc_key, info.lineno) if loc_key else ("tx", finding.tx_id)
            )
            if dir_key in seen_directives:
                continue
            seen_directives.add(dir_key)
            if info.rel_file is None or info.lineno <= 0:
                skipped_outside_root += 1
                continue
            if info.has_verdict or info.prior_status == "reviewed":
                skipped_already_reviewed += 1
                continue
            target = _confine_path(self.ledger_root / info.rel_file, self.ledger_root)
            grouped.setdefault(target, []).append((finding, info))
        return grouped, skipped_no_tx, skipped_already_reviewed, skipped_outside_root

    def _apply_finding_to_lines(
        self,
        lines: list[str],
        finding: Finding,
        info: _TxBatchInfo,
    ) -> str:
        header_idx = info.lineno - 1
        if header_idx < 0 or header_idx >= len(lines):
            return "multiline"
        orig_header = lines[header_idx]
        delta = _rewrite_header_line_with_delta(
            orig_header,
            expected_date=info.expected_date,
            tags_to_add=("anomaly",) if self.flag_transactions else (),
            tags_to_remove=(),
            flag_transactions=self.flag_transactions,
            unflag=False,
        )
        if delta is None:
            return "multiline"
        rewritten, added_anomaly, flipped_star_to_bang, header_has_bang, header_has_anomaly = delta
        if finding.score is not None and not finding.score.is_finite():
            raise ValueError(f"Non-finite anomaly_score: {finding.score!r}")
        eff_meta = {
            "spendcomb_status": "flagged",
            "anomaly_rule": _sanitize_meta_text(finding.rule_id),
            "anomaly_detail": _sanitize_meta_text(finding.detail),
        }
        eff_remove: list[str] = []
        if finding.score is not None:
            eff_meta["anomaly_score"] = format(finding.score, "f")
        else:
            eff_remove.append("anomaly_score")
        _apply_batch_provenance(
            eff_meta,
            eff_remove,
            info,
            flag_transactions=self.flag_transactions,
            added_anomaly=added_anomaly,
            flipped_star_to_bang=flipped_star_to_bang,
            header_has_bang=header_has_bang,
            header_has_anomaly=header_has_anomaly,
        )
        lines[header_idx] = rewritten
        meta_changed = _update_metadata_block(
            lines, header_idx, eff_meta, keys_to_remove=eff_remove
        )
        return "annotated" if (rewritten != orig_header or meta_changed) else "unchanged"

    def _annotate_findings_batch_locked(
        self,
        findings: Sequence[Finding],
        *,
        write: bool = False,
        pre_loaded: tuple[list[Any], list[Any], dict[str, Any]] | None = None,
        post_commit: Callable[[list[Any]], None] | None = None,
    ) -> tuple[BatchAnnotateResult, list[Any] | None]:
        _, bc_data = _import_beancount()
        if pre_loaded is None:
            pre_entries, pre_errors, pre_options = _load_beancount_uncached(self.main_bean)
        else:
            pre_entries, pre_errors, pre_options = pre_loaded
        tx_index = self._index_batch_transactions(pre_entries, bc_data)
        grouped, skipped_no_tx, skipped_reviewed, skipped_outside = self._group_batch_findings(
            findings, tx_index
        )
        annotated = 0
        up_to_date = 0
        skipped_multiline = 0
        edits: list[tuple[Path, str]] = []
        for target in sorted(grouped):
            original = _read_utf8_strict(target)
            lines = _split_lf_keepends(original)
            file_changed = False
            for finding, info in sorted(
                grouped[target], key=lambda item: item[1].lineno, reverse=True
            ):
                outcome = self._apply_finding_to_lines(lines, finding, info)
                if outcome == "multiline":
                    skipped_multiline += 1
                elif outcome == "unchanged":
                    up_to_date += 1
                else:
                    annotated += 1
                    file_changed = True
            if file_changed:
                edits.append((target, "".join(lines)))
        post_entries: list[Any] | None = None
        files_written: tuple[Path, ...] = ()
        if write and edits:
            try:
                post_entries = self._commit_bean_edits(
                    edits,
                    pre_entries=pre_entries,
                    pre_errors=pre_errors,
                    pre_options=pre_options,
                    expected_entry_count=len(pre_entries),
                    post_commit=post_commit,
                )
            except LedgerRollbackError:
                raise
            except Exception as exc:
                raise LedgerRollbackError(
                    f"Batch annotation failed and rolled back: {type(exc).__name__}: {exc}"
                ) from exc
            if post_entries is not None:
                files_written = tuple(p for p, _ in edits)
        return (
            BatchAnnotateResult(
                annotated=annotated,
                already_up_to_date=up_to_date,
                skipped_no_tx=skipped_no_tx,
                skipped_already_reviewed=skipped_reviewed,
                skipped_multiline_header=skipped_multiline,
                skipped_outside_root=skipped_outside,
                files_written=files_written,
            ),
            post_entries,
        )

    def annotate_findings_batch(
        self,
        findings: Sequence[Finding],
        *,
        write: bool = False,
        lock_held: bool = False,
        pre_loaded: tuple[list[Any], list[Any], dict[str, Any]] | None = None,
    ) -> BatchAnnotateResult:
        """Annotate many findings in one locked, 2-load, rollback-safe batch.

        Callers passing ``pre_loaded`` should hold ``_ledger_lock`` and set
        ``lock_held=True`` to avoid stale-snapshot races.
        """
        if lock_held:
            res, _ = self._annotate_findings_batch_locked(
                findings, write=write, pre_loaded=pre_loaded
            )
            return res
        with _ledger_lock(self.ledger_root):
            res, _ = self._annotate_findings_batch_locked(
                findings, write=write, pre_loaded=pre_loaded
            )
            return res

    def write_subscriptions_bean(
        self,
        series: Sequence[SubscriptionSeries],
        output_name: str = "spendcomb-detected.bean",
    ) -> Path:
        """Atomically write generated spendcomb-detected.bean directives inside ledger_root."""
        if (
            not output_name
            or output_name in (".", "..")
            or "/" in output_name
            or "\\" in output_name
            or ".." in output_name
            or "\x00" in output_name
        ):
            raise UnsafeEndpointError(f"Invalid subscriptions filename: {output_name!r}")
        target = _confine_path(self.ledger_root / output_name, self.ledger_root)
        if target.name.lower() == "subscriptions.bean":
            raise ConfigurationError(
                "Refusing to overwrite user-owned subscriptions.bean; "
                "write generated series to spendcomb-detected.bean instead."
            )
        lines = [
            "; Generated by SpendComb — DO NOT EDIT (this file is regenerated and overwritten).\n"
        ]
        for item in sorted(series, key=lambda s: (s.account, s.currency, s.merchant_key)):
            cur = validate_currency(item.currency)
            dt = validate_iso_date(item.last_date.isoformat())
            slug = quote_beancount_string(item.merchant_key)
            latest_amt = format(item.latest_amount, "f")
            run_rate = format(item.annualized_run_rate, "f")
            lines.append(f'{dt} custom "spendcomb-subscription" {slug} {latest_amt} {cur}\n')
            lines.append(f"  cadence: {quote_beancount_string(item.cadence)}\n")
            lines.append(f"  account: {quote_beancount_string(item.account)}\n")
            lines.append(f'  annualized_run_rate: "{run_rate} {cur}"\n')
        content = "".join(lines)
        with _ledger_lock(self.ledger_root):
            pre_entries, pre_errors, pre_options = _load_beancount_uncached(
                self.main_bean,
                allow_missing_includes=(target,),
            )
            self._commit_bean_edits(
                [(target, content)],
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
                expected_entry_count=None,
            )
        return target

    def prepare_subscriptions_edit(
        self,
        slug: str,
        *,
        set_fields: Mapping[str, Any] | None = None,
        clear_fields: Sequence[str] = (),
        filename: str = "subscriptions.bean",
    ) -> tuple[Path, str, str]:
        """Prepare an in-place subscriptions.bean edit under an already-held _ledger_lock."""
        from spendcomb.adapters.beancount_subscriptions import (
            _read_subscriptions_bytes,
            apply_subscription_directive_edit,
        )

        loaded = _read_subscriptions_bytes(self.ledger_root, filename)
        if loaded is None:
            raise ConfigurationError(f"{filename}: unknown subscription slug {slug!r}")
        target, rel_file, raw = loaded
        original_text = raw.decode("utf-8")
        updated = apply_subscription_directive_edit(
            original_text,
            rel_file=rel_file,
            slug=slug,
            set_fields=set_fields,
            clear_fields=clear_fields,
        )
        return target, original_text, updated

    def prepare_subscriptions_append(
        self,
        rule: SubscriptionRule,
        *,
        directive_date: datetime.date,
        filename: str = "subscriptions.bean",
    ) -> tuple[Path, str | None, str]:
        """Prepare a subscriptions.bean append edit under an already-held _ledger_lock."""
        from spendcomb.adapters.beancount_subscriptions import (
            _read_subscriptions_bytes,
            _validate_filename,
            append_subscription_directive_text,
        )

        _validate_filename(filename)
        target = _confine_path(self.ledger_root / filename, self.ledger_root)
        loaded = _read_subscriptions_bytes(self.ledger_root, filename)
        original_text = loaded[2].decode("utf-8") if loaded is not None else None
        rel_file = loaded[1] if loaded is not None else target.name
        updated = append_subscription_directive_text(
            original_text,
            rel_file=rel_file,
            rule=rule,
            directive_date=directive_date,
        )
        return target, original_text, updated

    def edit_subscriptions_bean(
        self,
        slug: str,
        *,
        set_fields: Mapping[str, Any] | None = None,
        clear_fields: Sequence[str] = (),
        filename: str = "subscriptions.bean",
        write: bool = False,
    ) -> Path | None:
        """Atomically edit metadata fields on one directive in user-owned subscriptions.bean."""
        if not write:
            return None
        with _ledger_lock(self.ledger_root):
            target, original_text, updated = self.prepare_subscriptions_edit(
                slug,
                set_fields=set_fields,
                clear_fields=clear_fields,
                filename=filename,
            )
            if updated == original_text:
                return target
            pre_entries, pre_errors, pre_options = _load_beancount_uncached(self.main_bean)
            self._commit_bean_edits(
                [(target, updated)],
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
                expected_entry_count=len(pre_entries),
            )
        return target

    def append_subscription_bean(
        self,
        rule: SubscriptionRule,
        *,
        directive_date: datetime.date,
        filename: str = "subscriptions.bean",
        write: bool = False,
    ) -> Path | None:
        """Atomically append a new directive to user-owned subscriptions.bean."""
        if not write:
            return None
        with _ledger_lock(self.ledger_root):
            target, original_text, updated = self.prepare_subscriptions_append(
                rule,
                directive_date=directive_date,
                filename=filename,
            )
            pre_entries, pre_errors, pre_options = _load_beancount_uncached(
                self.main_bean,
                allow_missing_includes=(target,),
            )
            expected_count = (
                len(pre_entries) + 1
                if (
                    original_text is not None
                    and target.resolve() in _included_paths(self.main_bean, pre_options)
                )
                else (len(pre_entries) if original_text is not None else None)
            )
            self._commit_bean_edits(
                [(target, updated)],
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
                expected_entry_count=expected_count,
            )
        return target
