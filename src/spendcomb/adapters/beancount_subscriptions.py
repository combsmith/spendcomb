"""Parser and formatter for user-owned subscriptions.bean directives (lazy beancount import)."""

from __future__ import annotations

import datetime
import io
import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, cast

from spendcomb._safe_io import PinnedDir
from spendcomb.adapters.beancount_adapter import (
    _confine_path,
    _scan_header_line,
    _scan_quoted_state,
    _split_lf_keepends,
    _split_line_ending,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError, UnsafeEndpointError
from spendcomb.models import CADENCE_MAX_AGE_DAYS, CadenceType, SubscriptionRule, SubStatus
from spendcomb.sanitizers import (
    quote_beancount_string,
    validate_currency,
    validate_iso_date,
)

GENERATED_SUBSCRIPTIONS_FILENAME = "spendcomb-detected.bean"
USER_SUBSCRIPTIONS_FILENAME = "subscriptions.bean"
_CUSTOM_OWNED = "spendcomb-subscription"
_CUSTOM_FOREIGN = "subscription"
_VALID_CADENCES = frozenset(CADENCE_MAX_AGE_DAYS)
_VALID_STATUSES = frozenset({"active", "cancel_pending", "canceled"})
_TRACKED_META_FIELDS = frozenset(
    {
        "merchant_match",
        "account",
        "cadence",
        "status",
        "canceled_at",
        "expected_refund",
        "refund_due_by",
        "refund_cleared_at",
        "refund_requested_at",
    }
)
_REQUIRED_META_FIELDS = frozenset({"account", "cadence"})
_META_LINE_RE_CACHE: dict[str, re.Pattern[str]] = {}
_OPTIONAL_DATE_FIELDS = (
    "canceled_at",
    "refund_due_by",
    "refund_cleared_at",
    "refund_requested_at",
)


@dataclass(frozen=True)
class ParsedSubscriptionDirective:
    """Parsed directive from subscriptions.bean preserving field presence and provenance."""

    rule: SubscriptionRule
    present_fields: frozenset[str]
    explicit_status: SubStatus | None
    read_only: bool
    source_file: str
    source_line: int


def _import_beancount_parser() -> tuple[Any, Any, Any]:
    try:
        from beancount.core import amount as bc_amount
        from beancount.core import data as bc_data
        from beancount.parser import parser as bc_parser
    except ImportError as exc:
        raise ConfigurationError(
            "Beancount extra not installed. Install with: pip install 'spendcomb[beancount]'"
        ) from exc
    return bc_parser, bc_data, bc_amount


def _validate_filename(filename: str) -> None:
    if (
        not filename
        or filename in (".", "..")
        or "/" in filename
        or "\\" in filename
        or ".." in filename
        or "\x00" in filename
    ):
        raise UnsafeEndpointError(f"Invalid subscriptions filename: {filename!r}")


def _stat_no_follow(pdir: PinnedDir, name: str) -> os.stat_result:
    if pdir.fd is not None:
        return os.stat(name, dir_fd=pdir.fd, follow_symlinks=False)
    return os.lstat(pdir._target(name))


def _ensure_not_generated_hardlink(pdir: PinnedDir, target_name: str, st: os.stat_result) -> None:
    try:
        gen_st = _stat_no_follow(pdir, GENERATED_SUBSCRIPTIONS_FILENAME)
    except FileNotFoundError:
        return
    if (gen_st.st_dev, gen_st.st_ino) == (st.st_dev, st.st_ino):
        raise ConfigurationError(
            f"Refusing hard link to generated file {GENERATED_SUBSCRIPTIONS_FILENAME}: "
            f"{target_name}"
        )


def _read_subscriptions_bytes(ledger_root: Path, filename: str) -> tuple[Path, str, bytes] | None:
    _validate_filename(filename)
    target = _confine_path(ledger_root / filename, ledger_root)
    if target.name.lower() == GENERATED_SUBSCRIPTIONS_FILENAME.lower():
        raise ConfigurationError(
            f"Refusing to read generated file {GENERATED_SUBSCRIPTIONS_FILENAME} "
            "as user-owned subscription rules."
        )
    try:
        pdir_ctx = PinnedDir(target.parent)
        pdir = pdir_ctx.__enter__()
    except FileNotFoundError:
        return None
    try:
        try:
            st = _stat_no_follow(pdir, target.name)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ConfigurationError(
                f"Refusing symlink or non-regular subscriptions file: {target.name}"
            )
        _ensure_not_generated_hardlink(pdir, target.name, st)
        try:
            raw = pdir.open_bytes(target.name)
        except (OSError, InputLimitError) as exc:
            raise ConfigurationError(
                f"Unable to read subscriptions file {target.name}: {exc}"
            ) from exc
    finally:
        pdir_ctx.__exit__(None, None, None)
    if b"\x00" in raw:
        raise ConfigurationError(f"NUL byte in subscriptions file {target.name}")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Non-UTF-8 bytes in subscriptions file {target.name}") from exc
    return target, target.name, raw


def _validate_positive_decimal(raw: Any, *, field_name: str, loc: str) -> Decimal:
    if isinstance(raw, bool) or not isinstance(raw, Decimal):
        raise ConfigurationError(
            f"{loc}: {field_name} must be a positive Decimal, got {type(raw).__name__}"
        )
    if raw.is_nan() or raw.is_infinite():
        raise ConfigurationError(f"{loc}: {field_name} must be finite, got {raw!r}")
    if raw <= Decimal("0"):
        raise ConfigurationError(f"{loc}: {field_name} must be > 0, got {raw}")
    if abs(raw.adjusted()) > 28:
        raise ConfigurationError(f"{loc}: {field_name} exponent out of range, got {raw}")
    return raw


def _parse_currency_token(raw_cur: Any, *, field_name: str, loc: str) -> str:
    if not isinstance(raw_cur, str):
        raise ConfigurationError(
            f"{loc}: {field_name} currency must be a string, got {type(raw_cur).__name__}"
        )
    try:
        return validate_currency(raw_cur)
    except ValueError as exc:
        raise ConfigurationError(f"{loc}: invalid {field_name} currency {raw_cur!r}") from exc


def _parse_directive_amount(
    raw_val: Any,
    *,
    bc_amount: Any,
    field_name: str,
    loc: str,
    expected_currency: str | None = None,
) -> tuple[Decimal, str | None]:
    cur: str | None
    if isinstance(raw_val, bc_amount.Amount):
        num = _validate_positive_decimal(raw_val.number, field_name=field_name, loc=loc)
        cur = _parse_currency_token(raw_val.currency, field_name=field_name, loc=loc)
    elif isinstance(raw_val, Decimal):
        num = _validate_positive_decimal(raw_val, field_name=field_name, loc=loc)
        cur = expected_currency
    elif isinstance(raw_val, str):
        num, cur = _parse_quoted_amount(
            raw_val, field_name=field_name, loc=loc, expected_currency=expected_currency
        )
    else:
        raise ConfigurationError(
            f"{loc}: {field_name} must be a positive Decimal amount, got {type(raw_val).__name__}"
        )
    if expected_currency is not None and cur is not None and cur != expected_currency:
        raise ConfigurationError(
            f"{loc}: {field_name} currency {cur} does not match "
            f"subscription currency {expected_currency}"
        )
    return num, cur


def _parse_quoted_amount(
    raw_val: str,
    *,
    field_name: str,
    loc: str,
    expected_currency: str | None,
) -> tuple[Decimal, str | None]:
    parts = raw_val.strip().split()
    if len(parts) not in (1, 2):
        raise ConfigurationError(f"{loc}: invalid {field_name} value {raw_val!r}")
    try:
        num = Decimal(parts[0])
    except InvalidOperation as exc:
        raise ConfigurationError(f"{loc}: invalid {field_name} decimal {raw_val!r}") from exc
    _validate_positive_decimal(num, field_name=field_name, loc=loc)
    if len(parts) == 2:
        cur = _parse_currency_token(parts[1], field_name=field_name, loc=loc)
        return num, cur
    return num, expected_currency


def _parse_directive_date(raw_val: Any, *, field_name: str, loc: str) -> datetime.date:
    if isinstance(raw_val, (datetime.datetime, bool)):
        raise ConfigurationError(
            f"{loc}: {field_name} must be an ISO-8601 date, got {type(raw_val).__name__}"
        )
    if isinstance(raw_val, datetime.date):
        return raw_val
    if isinstance(raw_val, str):
        candidate = raw_val.strip()
        try:
            return datetime.date.fromisoformat(validate_iso_date(candidate))
        except ValueError as exc:
            raise ConfigurationError(
                f"{loc}: invalid {field_name} ISO-8601 date {raw_val!r}"
            ) from exc
    raise ConfigurationError(
        f"{loc}: {field_name} must be an ISO-8601 date, got {type(raw_val).__name__}"
    )


def _validate_slug(raw_slug: Any, *, loc: str) -> str:
    if not isinstance(raw_slug, str):
        raise ConfigurationError(f"{loc}: subscription slug must be a string")
    if not raw_slug.strip() or any(ch in raw_slug for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"{loc}: invalid subscription slug {raw_slug!r}")
    return raw_slug


def _parse_required_string(meta: Mapping[str, Any], key: str, *, loc: str) -> str:
    if key not in meta:
        raise ConfigurationError(f"{loc}: missing required metadata field {key!r}")
    raw = meta[key]
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(f"{loc}: metadata field {key!r} must be a non-empty string")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"{loc}: invalid {key} value {raw!r}")
    return raw.strip()


def _parse_enum(
    raw: Any,
    *,
    allowed: frozenset[str],
    field_name: str,
    loc: str,
) -> str:
    if not isinstance(raw, str):
        raise ConfigurationError(f"{loc}: {field_name} must be a string, got {type(raw).__name__}")
    val = raw.strip().lower()
    if val not in allowed:
        raise ConfigurationError(f"{loc}: unknown {field_name} {raw!r}")
    return val


def _parse_merchant_match(meta: Mapping[str, Any], slug: str, *, loc: str) -> str:
    if "merchant_match" not in meta:
        return re.escape(slug)
    raw = meta["merchant_match"]
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(f"{loc}: merchant_match must be a non-empty regex string")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(
            f"{loc}: merchant_match must not contain control characters or line breaks: {raw!r}"
        )
    try:
        re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise ConfigurationError(f"{loc}: invalid merchant_match regex {raw!r}: {exc}") from exc
    return raw


def _parse_optional_dates(meta: Mapping[str, Any], *, loc: str) -> dict[str, datetime.date | None]:
    return {
        key: _parse_directive_date(meta[key], field_name=key, loc=loc) if key in meta else None
        for key in _OPTIONAL_DATE_FIELDS
    }


def _matches_foreign_shape(entry: Any, bc_amount: Any) -> bool:
    values = list(entry.values or ())
    if len(values) != 2:
        return False
    slug_val = values[0].value
    price_val = values[1].value
    if not isinstance(slug_val, str) or not slug_val.strip():
        return False
    if not isinstance(price_val, bc_amount.Amount):
        return False
    meta = entry.meta or {}
    return isinstance(meta.get("account"), str) and isinstance(meta.get("cadence"), str)


def _parse_single_directive(
    entry: Any,
    *,
    bc_amount: Any,
    rel_file: str,
    read_only: bool,
) -> ParsedSubscriptionDirective:
    meta = dict(entry.meta or {})
    lineno = int(meta.get("lineno") or 0)
    loc = f"{rel_file}:{lineno}"
    values = list(entry.values or ())
    if len(values) != 2:
        raise ConfigurationError(
            f"{loc}: custom {_CUSTOM_OWNED!r} expects exactly 2 values "
            f"(slug and amount), got {len(values)}"
        )
    slug = _validate_slug(values[0].value, loc=loc)
    raw_price = values[1].value
    if not isinstance(raw_price, bc_amount.Amount):
        raise ConfigurationError(
            f"{loc}: expected_amount must be a Beancount Amount, got {type(raw_price).__name__}"
        )
    expected_amount = _validate_positive_decimal(
        raw_price.number, field_name="expected_amount", loc=loc
    )
    currency = _parse_currency_token(raw_price.currency, field_name="expected_amount", loc=loc)
    account = _parse_required_string(meta, "account", loc=loc)
    cadence_raw = _parse_required_string(meta, "cadence", loc=loc)
    cadence = cast(
        CadenceType,
        _parse_enum(cadence_raw, allowed=_VALID_CADENCES, field_name="cadence", loc=loc),
    )
    merchant_match = _parse_merchant_match(meta, slug, loc=loc)
    explicit_status: SubStatus | None = None
    if "status" in meta:
        explicit_status = cast(
            SubStatus,
            _parse_enum(meta["status"], allowed=_VALID_STATUSES, field_name="status", loc=loc),
        )
    dates = _parse_optional_dates(meta, loc=loc)
    expected_refund: Decimal | None = None
    if "expected_refund" in meta:
        expected_refund, _ = _parse_directive_amount(
            meta["expected_refund"],
            bc_amount=bc_amount,
            field_name="expected_refund",
            loc=loc,
            expected_currency=currency,
        )
        if dates["refund_due_by"] is None:
            raise ConfigurationError(
                f"{loc}: refund_due_by is required when expected_refund is set"
            )
    present_fields = frozenset(
        {"slug", "expected_amount", "currency"} | (meta.keys() & _TRACKED_META_FIELDS)
    )
    try:
        rule = SubscriptionRule(
            slug=slug,
            merchant_match=merchant_match,
            account=account,
            currency=currency,
            cadence=cadence,
            expected_amount=expected_amount,
            status=explicit_status or "active",
            canceled_at=dates["canceled_at"],
            expected_refund=expected_refund,
            refund_due_by=dates["refund_due_by"],
            refund_cleared_at=dates["refund_cleared_at"],
            refund_requested_at=dates["refund_requested_at"],
        )
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ConfigurationError(f"{loc}: invalid subscription rule {slug!r}: {exc}") from exc
    return ParsedSubscriptionDirective(
        rule=rule,
        present_fields=present_fields,
        explicit_status=explicit_status,
        read_only=read_only,
        source_file=rel_file,
        source_line=lineno,
    )


def _classify_directive(entry: Any, bc_data: Any, bc_amount: Any) -> bool | None:
    """Return read_only flag for supported custom directives, or None to skip."""
    if not isinstance(entry, bc_data.Custom):
        return None
    if entry.type == _CUSTOM_OWNED:
        return False
    if entry.type == _CUSTOM_FOREIGN and _matches_foreign_shape(entry, bc_amount):
        return True
    return None


def _parse_subscription_bytes(
    raw: bytes,
    *,
    rel_file: str,
    report_filename: str,
) -> list[ParsedSubscriptionDirective]:
    if b"\x00" in raw:
        raise ConfigurationError(f"NUL byte in subscriptions file {rel_file}")
    bc_parser, bc_data, bc_amount = _import_beancount_parser()
    entries, errors, _ = bc_parser.parse_file(io.BytesIO(raw), report_filename=report_filename)
    if errors:
        first = errors[0]
        src = getattr(first, "source", None) or {}
        lineno = int(src.get("lineno") or 0)
        msg = str(getattr(first, "message", first))
        raise ConfigurationError(f"{rel_file}:{lineno}: Beancount syntax error: {msg}")
    parsed: list[ParsedSubscriptionDirective] = []
    seen_slugs: dict[str, str] = {}
    for entry in entries:
        read_only = _classify_directive(entry, bc_data, bc_amount)
        if read_only is None:
            continue
        item = _parse_single_directive(
            entry, bc_amount=bc_amount, rel_file=rel_file, read_only=read_only
        )
        loc = f"{item.source_file}:{item.source_line}"
        if item.rule.slug in seen_slugs:
            raise ConfigurationError(
                f"{loc}: duplicate subscription slug {item.rule.slug!r} "
                f"(first defined at {seen_slugs[item.rule.slug]})"
            )
        seen_slugs[item.rule.slug] = loc
        parsed.append(item)
    return parsed


def parse_subscriptions_bean(
    ledger_root: Path,
    filename: str = USER_SUBSCRIPTIONS_FILENAME,
) -> list[ParsedSubscriptionDirective]:
    """Parse user-owned subscriptions.bean into validated rules without loading the whole ledger."""
    loaded = _read_subscriptions_bytes(ledger_root, filename)
    if loaded is None:
        return []
    target, rel_file, raw = loaded
    return _parse_subscription_bytes(raw, rel_file=rel_file, report_filename=str(target))


def load_user_subscription_directives(ledger_root: Path) -> list[ParsedSubscriptionDirective]:
    """Load user rules strictly from subscriptions.bean, ignoring spendcomb-detected.bean."""
    return parse_subscriptions_bean(ledger_root, filename=USER_SUBSCRIPTIONS_FILENAME)


def _reject_control_chars(value: str, field_name: str) -> str:
    if not value.strip() or any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"Invalid {field_name}: {value!r}")
    return value


def _validate_rule_for_format(
    rule: SubscriptionRule,
    directive_date: datetime.date,
) -> tuple[str, str, str]:
    if isinstance(directive_date, (datetime.datetime, bool)) or not isinstance(
        directive_date, datetime.date
    ):
        raise ConfigurationError(
            f"directive_date must be a datetime.date, got {type(directive_date).__name__}"
        )
    _reject_control_chars(rule.slug, "subscription slug")
    if rule.cadence not in _VALID_CADENCES:
        raise ConfigurationError(f"Unknown cadence: {rule.cadence!r}")
    if rule.status not in _VALID_STATUSES:
        raise ConfigurationError(f"Unknown status: {rule.status!r}")
    _reject_control_chars(rule.merchant_match, "merchant_match regex")
    try:
        re.compile(rule.merchant_match, re.IGNORECASE)
    except re.error as exc:
        raise ConfigurationError(
            f"Invalid merchant_match regex {rule.merchant_match!r}: {exc}"
        ) from exc
    acct = _reject_control_chars(rule.account, "account value").strip()
    try:
        dt = validate_iso_date(directive_date.isoformat())
        cur = validate_currency(rule.currency)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    return dt, cur, acct


def format_subscription_directive(
    rule: SubscriptionRule,
    *,
    directive_date: datetime.date,
) -> str:
    """Format a SubscriptionRule as a deterministic custom spendcomb-subscription directive."""
    dt, cur, acct = _validate_rule_for_format(rule, directive_date)
    lines = [
        f'{dt} custom "{_CUSTOM_OWNED}" {quote_beancount_string(rule.slug)} '
        f"{format(rule.expected_amount, 'f')} {cur}\n",
        f"  account: {quote_beancount_string(acct)}\n",
        f"  cadence: {quote_beancount_string(rule.cadence)}\n",
        f"  merchant_match: {quote_beancount_string(rule.merchant_match)}\n",
        f"  status: {quote_beancount_string(rule.status)}\n",
    ]
    optional_pairs: tuple[tuple[str, str | None], ...] = (
        (
            "canceled_at",
            validate_iso_date(rule.canceled_at.isoformat()) if rule.canceled_at else None,
        ),
        (
            "expected_refund",
            f"{format(rule.expected_refund, 'f')} {cur}"
            if rule.expected_refund is not None
            else None,
        ),
        (
            "refund_due_by",
            validate_iso_date(rule.refund_due_by.isoformat()) if rule.refund_due_by else None,
        ),
        (
            "refund_cleared_at",
            validate_iso_date(rule.refund_cleared_at.isoformat())
            if rule.refund_cleared_at
            else None,
        ),
        (
            "refund_requested_at",
            validate_iso_date(rule.refund_requested_at.isoformat())
            if rule.refund_requested_at
            else None,
        ),
    )
    for key, val in optional_pairs:
        if val is not None:
            lines.append(f"  {key}: {val}\n")
    return "".join(lines)


def _detect_eol(text: str) -> str:
    crlf_count = text.count("\r\n")
    lf_only_count = text.count("\n") - crlf_count
    if crlf_count > lf_only_count:
        return "\r\n"
    if lf_only_count > crlf_count:
        return "\n"
    if crlf_count == 0:
        return "\n"
    return "\r\n" if text.rfind("\r\n") == text.rfind("\n") - 1 else "\n"


def _is_single_line_directive_header(raw_header_line: str) -> bool:
    body, _ = _split_line_ending(raw_header_line)
    balanced, _ = _scan_header_line(body)
    if not balanced:
        return False
    bc_parser, bc_data, bc_amount = _import_beancount_parser()
    entries, errors, _ = bc_parser.parse_file(io.BytesIO(body.encode("utf-8")))
    if errors or len(entries) != 1:
        return False
    entry = entries[0]
    if not isinstance(entry, bc_data.Custom) or entry.type != _CUSTOM_OWNED:
        return False
    values = list(entry.values or ())
    return bool(
        len(values) == 2
        and isinstance(values[0].value, str)
        and isinstance(values[1].value, bc_amount.Amount)
    )


def _format_meta_field_value(
    key: str,
    value: Any,
    *,
    currency: str,
    loc: str,
) -> tuple[str, Any]:
    if key in _OPTIONAL_DATE_FIELDS:
        dt = _parse_directive_date(value, field_name=key, loc=loc)
        return validate_iso_date(dt.isoformat()), dt
    if key == "expected_refund":
        _, _, bc_amount = _import_beancount_parser()
        num, _ = _parse_directive_amount(
            value,
            bc_amount=bc_amount,
            field_name=key,
            loc=loc,
            expected_currency=currency,
        )
        return f"{format(num, 'f')} {currency}", num
    if key == "status":
        val = _parse_enum(value, allowed=_VALID_STATUSES, field_name="status", loc=loc)
        return quote_beancount_string(val), val
    if key == "cadence":
        val = _parse_enum(value, allowed=_VALID_CADENCES, field_name="cadence", loc=loc)
        return quote_beancount_string(val), val
    if key == "merchant_match":
        val = _parse_merchant_match({"merchant_match": value}, "", loc=loc)
        return quote_beancount_string(val), val
    if key == "account":
        val = _parse_required_string({"account": value}, "account", loc=loc)
        return quote_beancount_string(val), val
    raise ConfigurationError(f"{loc}: unsupported subscription metadata field {key!r}")


def _existing_field_matches(
    key: str,
    item: ParsedSubscriptionDirective,
    expected_val: Any,
) -> bool:
    if key not in item.present_fields:
        return False
    if key == "status":
        return bool(item.explicit_status == expected_val)
    cur_val = getattr(item.rule, key)
    if isinstance(expected_val, Decimal) and isinstance(cur_val, Decimal):
        return cur_val.as_tuple() == expected_val.as_tuple()
    return bool(cur_val == expected_val)


def _replace_meta_value_preserving_comment(
    raw_line: str,
    new_formatted: str,
    *,
    key: str,
    loc: str,
) -> str:
    body, eol = _split_line_ending(raw_line)
    balanced, comment_idx = _scan_header_line(body)
    if not balanced:
        raise ConfigurationError(
            f"{loc}: multiline metadata value for {key!r} cannot be edited in place"
        )
    code_part = body[:comment_idx]
    comment_part = body[comment_idx:]
    pat = _META_LINE_RE_CACHE.get(key)
    if pat is None:
        pat = re.compile(rf"^([ \t]*{re.escape(key)}:[ \t]*)(.*)$")
        _META_LINE_RE_CACHE[key] = pat
    match = pat.match(code_part)
    if match is None:
        raise ConfigurationError(f"{loc}: unable to locate metadata key {key!r}")
    prefix = match.group(1)
    val_and_ws = match.group(2)
    val_trimmed = val_and_ws.rstrip(" \t")
    gap = val_and_ws[len(val_trimmed) :]
    if comment_part and gap == "" and not new_formatted.endswith('"'):
        gap = " "
    return f"{prefix}{new_formatted}{gap}{comment_part}{eol}"


def _validate_edit_keys(
    set_fields: Mapping[str, Any],
    clear_fields: Sequence[str],
    rel_file: str,
) -> None:
    overlap = set(set_fields) & set(clear_fields)
    if overlap:
        raise ConfigurationError(
            f"{rel_file}: fields cannot be both set and cleared: {', '.join(sorted(overlap))}"
        )
    bad_set = set(set_fields) - _TRACKED_META_FIELDS
    if bad_set:
        raise ConfigurationError(
            f"{rel_file}: unsupported metadata fields to set: {', '.join(sorted(bad_set))}"
        )
    bad_clear = set(clear_fields) - (_TRACKED_META_FIELDS - _REQUIRED_META_FIELDS)
    if bad_clear:
        raise ConfigurationError(
            f"{rel_file}: cannot clear required or unsupported fields: "
            f"{', '.join(sorted(bad_clear))}"
        )


def _plan_directive_line_edits(
    lines: list[str],
    item: ParsedSubscriptionDirective,
    *,
    meta_spans: Mapping[str, tuple[int, int]],
    set_fields: Mapping[str, Any],
    clear_fields: Sequence[str],
) -> tuple[list[tuple[int, int, list[str]]], list[tuple[str, str]]]:
    loc = f"{item.source_file}:{item.source_line}"
    replacements: list[tuple[int, int, list[str]]] = []
    to_insert: list[tuple[str, str]] = []
    for key in dict.fromkeys(clear_fields):
        if key in meta_spans:
            start, end = meta_spans[key]
            replacements.append((start, end, []))
    for key, raw_val in set_fields.items():
        formatted, comparable = _format_meta_field_value(
            key, raw_val, currency=item.rule.currency, loc=loc
        )
        if _existing_field_matches(key, item, comparable):
            continue
        if key in meta_spans:
            start, end = meta_spans[key]
            if end - start != 1:
                raise ConfigurationError(
                    f"{loc}: multiline metadata value for {key!r} cannot be edited in place"
                )
            new_line = _replace_meta_value_preserving_comment(
                lines[start], formatted, key=key, loc=loc
            )
            replacements.append((start, end, [new_line]))
        else:
            to_insert.append((key, formatted))
    return replacements, to_insert


def _format_inserted_lines(
    to_insert: Sequence[tuple[str, str]],
    *,
    indent: str,
    use_eol: str,
    omit_final_eol: bool,
) -> list[str]:
    if not omit_final_eol:
        return [f"{indent}{key}: {val}{use_eol}" for key, val in to_insert]
    last_idx = len(to_insert) - 1
    return [
        f"{indent}{key}: {val}{'' if idx == last_idx else use_eol}"
        for idx, (key, val) in enumerate(to_insert)
    ]


def _apply_directive_line_edits(
    lines: list[str],
    *,
    header_idx: int,
    meta_spans: Mapping[str, tuple[int, int]],
    indent: str,
    replacements: Sequence[tuple[int, int, list[str]]],
    to_insert: Sequence[tuple[str, str]],
    file_eol: str,
    had_trailing_nl: bool,
) -> str:
    # Determine insertion position BEFORE applying replacements (only replaces/deletes above).
    insert_at = max((end for _, end in meta_spans.values()), default=header_idx + 1)
    shift = 0
    for start, end, new_lines in sorted(replacements, key=lambda entry: entry[0], reverse=True):
        if end <= insert_at:
            shift += len(new_lines) - (end - start)
        lines[start:end] = new_lines
    if to_insert:
        adj_insert = insert_at + shift
        prev_body, prev_eol = _split_line_ending(lines[adj_insert - 1])
        use_eol = prev_eol or file_eol
        at_eof = adj_insert == len(lines)
        omit_final_eol = (not prev_eol) or (at_eof and not had_trailing_nl)
        if not prev_eol:
            lines[adj_insert - 1] = f"{prev_body}{use_eol}"
        lines[adj_insert:adj_insert] = _format_inserted_lines(
            to_insert,
            indent=indent,
            use_eol=use_eol,
            omit_final_eol=omit_final_eol,
        )
    return "".join(lines)


def _index_subscription_metadata_block(
    lines: list[str], header_idx: int
) -> tuple[str, dict[str, tuple[int, int]]]:
    """Index directive metadata across indented ';' comments (unindented/blank stop in BC 3)."""
    indent = ""
    block_end = header_idx + 1
    meta_spans: dict[str, tuple[int, int]] = {}
    while block_end < len(lines):
        candidate = lines[block_end]
        if not candidate.startswith((" ", "\t")) or not candidate.strip():
            break
        lead = candidate[: len(candidate) - len(candidate.lstrip(" \t"))]
        line_body = candidate[len(lead) :]
        if line_body.lstrip().startswith(";"):
            block_end += 1
            continue
        match = re.match(r"^([a-z][a-z0-9_-]*):[ \t]*(.*)$", line_body, re.DOTALL)
        if not match:
            break
        if not indent:
            indent = lead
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
    return indent or "  ", meta_spans


def apply_subscription_directive_edit(
    original_text: str,
    *,
    rel_file: str,
    slug: str,
    set_fields: Mapping[str, Any] | None = None,
    clear_fields: Sequence[str] = (),
) -> str:
    """Apply minimal in-place metadata edits to one directive without touching other bytes."""
    eff_set = dict(set_fields or {})
    _validate_edit_keys(eff_set, clear_fields, rel_file)
    parsed = _parse_subscription_bytes(
        original_text.encode("utf-8"), rel_file=rel_file, report_filename=rel_file
    )
    target_item = next((p for p in parsed if p.rule.slug == slug), None)
    if target_item is None:
        raise ConfigurationError(f"{rel_file}: unknown subscription slug {slug!r}")
    loc = f"{rel_file}:{target_item.source_line}"
    if target_item.read_only:
        raise ConfigurationError(
            f'{loc}: cannot edit read-only custom "{_CUSTOM_FOREIGN}" directive for {slug!r}'
        )
    lines = _split_lf_keepends(original_text)
    header_idx = target_item.source_line - 1
    if header_idx < 0 or header_idx >= len(lines):
        raise ConfigurationError(f"{loc}: directive line out of range")
    if not _is_single_line_directive_header(lines[header_idx]):
        raise ConfigurationError(
            f"{loc}: multiline directive header for {slug!r} cannot be edited in place"
        )
    indent, meta_spans = _index_subscription_metadata_block(lines, header_idx)
    replacements, to_insert = _plan_directive_line_edits(
        lines,
        target_item,
        meta_spans=meta_spans,
        set_fields=eff_set,
        clear_fields=clear_fields,
    )
    if not replacements and not to_insert:
        return original_text
    updated = _apply_directive_line_edits(
        lines,
        header_idx=header_idx,
        meta_spans=meta_spans,
        indent=indent,
        replacements=replacements,
        to_insert=to_insert,
        file_eol=_detect_eol(original_text),
        had_trailing_nl=original_text.endswith("\n"),
    )
    _parse_subscription_bytes(updated.encode("utf-8"), rel_file=rel_file, report_filename=rel_file)
    return updated


def append_subscription_directive_text(
    original_text: str | None,
    *,
    rel_file: str,
    rule: SubscriptionRule,
    directive_date: datetime.date,
) -> str:
    """Append a formatted directive while preserving every existing byte and line ending."""
    block = format_subscription_directive(rule, directive_date=directive_date)
    if original_text is None:
        _parse_subscription_bytes(
            block.encode("utf-8"), rel_file=rel_file, report_filename=rel_file
        )
        return block
    parsed = _parse_subscription_bytes(
        original_text.encode("utf-8"), rel_file=rel_file, report_filename=rel_file
    )
    existing = next((p for p in parsed if p.rule.slug == rule.slug), None)
    if existing is not None:
        raise ConfigurationError(
            f"{rel_file}:{existing.source_line}: duplicate subscription slug {rule.slug!r}"
        )
    eol = _detect_eol(original_text)
    block_eol = block.replace("\n", eol)
    if not original_text:
        result = block_eol
    elif original_text.endswith("\n"):
        result = original_text + block_eol
    else:
        result = original_text + eol + block_eol
    _parse_subscription_bytes(result.encode("utf-8"), rel_file=rel_file, report_filename=rel_file)
    return result
