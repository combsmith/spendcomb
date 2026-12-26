"""Parser and formatter for user-owned subscriptions.bean directives (lazy beancount import)."""

from __future__ import annotations

import datetime
import io
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, cast

from spendcomb._safe_io import PinnedDir
from spendcomb.adapters.beancount_adapter import _confine_path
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


def parse_subscriptions_bean(
    ledger_root: Path,
    filename: str = USER_SUBSCRIPTIONS_FILENAME,
) -> list[ParsedSubscriptionDirective]:
    """Parse user-owned subscriptions.bean into validated rules without loading the whole ledger."""
    loaded = _read_subscriptions_bytes(ledger_root, filename)
    if loaded is None:
        return []
    target, rel_file, raw = loaded
    bc_parser, bc_data, bc_amount = _import_beancount_parser()
    entries, errors, _ = bc_parser.parse_file(io.BytesIO(raw), report_filename=str(target))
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
