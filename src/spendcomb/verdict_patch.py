"""Strict Ring 0 parser and fingerprint-first matcher for verdict patch YAML files."""

from __future__ import annotations

import datetime
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import yaml

from spendcomb._safe_io import load_bounded_yaml
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import CadenceType, SubscriptionRule, Transaction, VerdictType
from spendcomb.sanitizers import validate_currency, validate_iso_date
from spendcomb.state import tx_candidate_fingerprints

PATCH_SCHEMA_VERSION = 1
MAX_PATCH_BYTES = 4 * 1024 * 1024
MAX_PATCH_ROWS = 5000

_PLAIN_POSITIVE_DEC_RE = re.compile(r"^\d+(?:\.\d{1,4})?$")
_VALID_VERDICTS = frozenset({"legit", "cancel", "fraud", "ignore"})
_VALID_CADENCES = frozenset({"weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"})

_TOP_LEVEL_KEYS = frozenset({"schema_version", "scan_fingerprint", "verdicts", "refunds"})
_VERDICT_BASE_KEYS = frozenset({"tx_id", "fingerprint", "verdict", "reviewed_at", "note"})
_VERDICT_CANCEL_KEYS = frozenset(
    {
        "canceled_at",
        "subscription_slug",
        "merchant_key",
        "account",
        "currency",
        "expected_amount",
        "cadence",
    }
)
_REFUND_KEYS = frozenset(
    {
        "tx_id",
        "fingerprint",
        "subscription_slug",
        "expected_refund",
        "refund_due_by",
        "merchant_key",
        "account",
        "currency",
        "cadence",
    }
)


@dataclass(frozen=True)
class VerdictPatchRow:
    """Validated verdict entry parsed from a schema v1 patch file."""

    tx_id: str
    fingerprint: str
    verdict: VerdictType
    reviewed_at: datetime.date | None = None
    note: str = ""
    canceled_at: datetime.date | None = None
    subscription_slug: str | None = None
    merchant_key: str | None = None
    account: str | None = None
    currency: str | None = None
    expected_amount: Decimal | None = None
    cadence: CadenceType | None = None


@dataclass(frozen=True)
class RefundPatchRow:
    """Validated refund entry parsed from a schema v1 patch file."""

    tx_id: str
    fingerprint: str
    subscription_slug: str
    expected_refund: Decimal
    refund_due_by: datetime.date
    merchant_key: str | None = None
    account: str | None = None
    currency: str | None = None
    cadence: CadenceType | None = None


@dataclass(frozen=True)
class ParsedPatch:
    """Validated schema v1 verdict import patch."""

    schema_version: int
    scan_fingerprint: str | None
    verdicts: tuple[VerdictPatchRow, ...]
    refunds: tuple[RefundPatchRow, ...]


@dataclass(frozen=True)
class MatchedTransaction:
    """Canonical transaction metadata returned by fingerprint-first matching."""

    tx: Transaction
    canonical_account: str
    canonical_merchant_key: str
    canonical_fingerprint: str


@dataclass(frozen=True)
class MatchedPatch:
    """Result of matching all patch rows against loaded transactions."""

    verdict_matches: tuple[MatchedTransaction | None, ...]
    refund_matches: tuple[MatchedTransaction | None, ...]
    stale: tuple[str, ...]
    ambiguous: tuple[str, ...]


def _is_plain_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _req_nonempty_str(
    item: Mapping[Any, Any],
    key: str,
    prefix: str,
    errors: list[str],
) -> str | None:
    if key not in item:
        errors.append(f"{prefix}: missing required key {key!r}")
        return None
    val = item[key]
    if not isinstance(val, str) or not val.strip():
        errors.append(f"{prefix}.{key}: must be a non-empty quoted string")
        return None
    return val


def _opt_nonempty_str(
    item: Mapping[Any, Any],
    key: str,
    prefix: str,
    errors: list[str],
) -> str | None:
    if key not in item or item[key] is None:
        return None
    val = item[key]
    if not isinstance(val, str) or not val.strip():
        errors.append(f"{prefix}.{key}: must be a non-empty quoted string")
        return None
    return val


def _opt_note_str(
    item: Mapping[Any, Any],
    key: str,
    prefix: str,
    errors: list[str],
) -> str:
    if key not in item or item[key] is None:
        return ""
    val = item[key]
    if not isinstance(val, str):
        errors.append(f"{prefix}.{key}: must be a quoted string")
        return ""
    return val


def _parse_date_field(
    val: Any,
    label: str,
    errors: list[str],
) -> datetime.date | None:
    if isinstance(val, (datetime.datetime, bool)):
        errors.append(f"{label}: expected ISO date YYYY-MM-DD, got {type(val).__name__}")
        return None
    if isinstance(val, datetime.date):
        return val
    if not isinstance(val, str):
        errors.append(f"{label}: expected ISO date string YYYY-MM-DD")
        return None
    try:
        return datetime.date.fromisoformat(validate_iso_date(val))
    except ValueError:
        errors.append(f"{label}: invalid ISO date {val!r}")
        return None


def _parse_positive_plain_decimal(
    val: Any,
    label: str,
    errors: list[str],
) -> Decimal | None:
    if not isinstance(val, str) or not _PLAIN_POSITIVE_DEC_RE.fullmatch(val):
        errors.append(f"{label}: must be a positive plain decimal string (up to 4 decimals)")
        return None
    dec = Decimal(val)
    if not dec.is_finite() or dec <= Decimal("0"):
        errors.append(f"{label}: must be greater than zero")
        return None
    return dec


def _parse_opt_currency(
    item: Mapping[Any, Any],
    prefix: str,
    errors: list[str],
) -> str | None:
    raw = _opt_nonempty_str(item, "currency", prefix, errors)
    if raw is None:
        return None
    try:
        return validate_currency(raw)
    except ValueError as exc:
        errors.append(f"{prefix}.currency: {exc}")
        return None


def _parse_opt_cadence(
    item: Mapping[Any, Any],
    prefix: str,
    errors: list[str],
) -> CadenceType | None:
    raw = _opt_nonempty_str(item, "cadence", prefix, errors)
    if raw is None:
        return None
    if raw not in _VALID_CADENCES:
        errors.append(f"{prefix}.cadence: unsupported cadence {raw!r}")
        return None
    return cast(CadenceType, raw)


def _check_mapping_keys(
    item: Any,
    prefix: str,
    allowed: frozenset[str],
    errors: list[str],
) -> Mapping[Any, Any] | None:
    if not isinstance(item, dict):
        errors.append(f"{prefix}: entry must be a mapping")
        return None
    for key in item:
        if not isinstance(key, str) or key not in allowed:
            errors.append(f"{prefix}: unknown key {key!r}")
    return item


def _parse_cancel_fields(
    item: Mapping[Any, Any],
    prefix: str,
    errors: list[str],
) -> tuple[
    datetime.date | None,
    str | None,
    str | None,
    str | None,
    str | None,
    Decimal | None,
    CadenceType | None,
]:
    canceled_at = (
        _parse_date_field(item["canceled_at"], f"{prefix}.canceled_at", errors)
        if "canceled_at" in item and item["canceled_at"] is not None
        else None
    )
    slug = _opt_nonempty_str(item, "subscription_slug", prefix, errors)
    merchant_key = _opt_nonempty_str(item, "merchant_key", prefix, errors)
    account = _opt_nonempty_str(item, "account", prefix, errors)
    currency = _parse_opt_currency(item, prefix, errors)
    expected_amount = (
        _parse_positive_plain_decimal(item["expected_amount"], f"{prefix}.expected_amount", errors)
        if "expected_amount" in item and item["expected_amount"] is not None
        else None
    )
    cadence = _parse_opt_cadence(item, prefix, errors)
    return canceled_at, slug, merchant_key, account, currency, expected_amount, cadence


def _parse_verdict_row(
    item: Any,
    idx: int,
    seen_tx_ids: set[str],
    errors: list[str],
) -> VerdictPatchRow | None:
    prefix = f"verdicts[{idx}]"
    if not isinstance(item, dict):
        errors.append(f"{prefix}: entry must be a mapping")
        return None
    raw_verdict = item.get("verdict")
    verdict_str = raw_verdict if isinstance(raw_verdict, str) else None
    is_cancel = verdict_str == "cancel"
    allowed = _VERDICT_BASE_KEYS | (_VERDICT_CANCEL_KEYS if is_cancel else frozenset())
    for key in item:
        if not isinstance(key, str):
            errors.append(f"{prefix}: unknown key {key!r}")
        elif key not in allowed:
            if not is_cancel and key in _VERDICT_CANCEL_KEYS:
                errors.append(f"{prefix}: key {key!r} is only allowed for verdict 'cancel'")
            else:
                errors.append(f"{prefix}: unknown key {key!r}")

    tx_id = _req_nonempty_str(item, "tx_id", prefix, errors)
    fingerprint = _req_nonempty_str(item, "fingerprint", prefix, errors)
    if tx_id is not None:
        if tx_id in seen_tx_ids:
            errors.append(f"{prefix}.tx_id: duplicate tx_id {tx_id!r}")
        seen_tx_ids.add(tx_id)

    verdict_ok = verdict_str is not None and verdict_str in _VALID_VERDICTS
    if "verdict" not in item:
        errors.append(f"{prefix}: missing required key 'verdict'")
    elif not verdict_ok:
        errors.append(f"{prefix}.verdict: unsupported verdict {raw_verdict!r}")

    reviewed_at = (
        _parse_date_field(item["reviewed_at"], f"{prefix}.reviewed_at", errors)
        if "reviewed_at" in item and item["reviewed_at"] is not None
        else None
    )
    note = _opt_note_str(item, "note", prefix, errors)

    canceled_at: datetime.date | None = None
    slug: str | None = None
    merchant_key: str | None = None
    account: str | None = None
    currency: str | None = None
    expected_amount: Decimal | None = None
    cadence: CadenceType | None = None
    if is_cancel:
        canceled_at, slug, merchant_key, account, currency, expected_amount, cadence = (
            _parse_cancel_fields(item, prefix, errors)
        )

    if tx_id is None or fingerprint is None or not verdict_ok:
        return None
    assert verdict_str is not None
    return VerdictPatchRow(
        tx_id=tx_id,
        fingerprint=fingerprint,
        verdict=cast(VerdictType, verdict_str),
        reviewed_at=reviewed_at,
        note=note,
        canceled_at=canceled_at,
        subscription_slug=slug,
        merchant_key=merchant_key,
        account=account,
        currency=currency,
        expected_amount=expected_amount,
        cadence=cadence,
    )


def _parse_refund_row(
    item: Any,
    idx: int,
    seen_slugs: set[str],
    errors: list[str],
) -> RefundPatchRow | None:
    prefix = f"refunds[{idx}]"
    mapping = _check_mapping_keys(item, prefix, _REFUND_KEYS, errors)
    if mapping is None:
        return None
    tx_id = _req_nonempty_str(mapping, "tx_id", prefix, errors)
    fingerprint = _req_nonempty_str(mapping, "fingerprint", prefix, errors)
    slug = _req_nonempty_str(mapping, "subscription_slug", prefix, errors)
    if slug is not None:
        if slug in seen_slugs:
            errors.append(f"{prefix}.subscription_slug: duplicate subscription_slug {slug!r}")
        seen_slugs.add(slug)

    expected_refund: Decimal | None = None
    if "expected_refund" not in mapping:
        errors.append(f"{prefix}: missing required key 'expected_refund'")
    else:
        expected_refund = _parse_positive_plain_decimal(
            mapping["expected_refund"], f"{prefix}.expected_refund", errors
        )

    refund_due_by: datetime.date | None = None
    if "refund_due_by" not in mapping:
        errors.append(f"{prefix}: missing required key 'refund_due_by'")
    else:
        refund_due_by = _parse_date_field(
            mapping["refund_due_by"], f"{prefix}.refund_due_by", errors
        )

    merchant_key = _opt_nonempty_str(mapping, "merchant_key", prefix, errors)
    account = _opt_nonempty_str(mapping, "account", prefix, errors)
    currency = _parse_opt_currency(mapping, prefix, errors)
    cadence = _parse_opt_cadence(mapping, prefix, errors)

    if (
        tx_id is None
        or fingerprint is None
        or slug is None
        or expected_refund is None
        or refund_due_by is None
    ):
        return None
    return RefundPatchRow(
        tx_id=tx_id,
        fingerprint=fingerprint,
        subscription_slug=slug,
        expected_refund=expected_refund,
        refund_due_by=refund_due_by,
        merchant_key=merchant_key,
        account=account,
        currency=currency,
        cadence=cadence,
    )


def _extract_section_list(
    data: Mapping[Any, Any],
    key: str,
    errors: list[str],
) -> list[Any]:
    if key not in data or data[key] is None:
        return []
    raw = data[key]
    if not isinstance(raw, list):
        errors.append(f"{key}: must be a list")
        return []
    return raw


def parse_verdict_patch_data(data: Any) -> ParsedPatch:
    """Validate already-loaded patch YAML data and return typed rows or raise ConfigurationError."""
    errors: list[str] = []
    if not isinstance(data, dict):
        raise ConfigurationError("Patch root must be a YAML mapping")
    for key in data:
        if not isinstance(key, str) or key not in _TOP_LEVEL_KEYS:
            errors.append(f"Unknown top-level key {key!r}")

    schema_ver = data.get("schema_version")
    if "schema_version" not in data:
        errors.append("Missing required key 'schema_version'")
    elif not _is_plain_int(schema_ver) or schema_ver != PATCH_SCHEMA_VERSION:
        errors.append(
            f"Unsupported schema_version {schema_ver!r}; expected integer {PATCH_SCHEMA_VERSION}"
        )

    scan_fp = _opt_nonempty_str(data, "scan_fingerprint", "patch", errors)
    raw_verdicts = _extract_section_list(data, "verdicts", errors)
    raw_refunds = _extract_section_list(data, "refunds", errors)

    total_rows = len(raw_verdicts) + len(raw_refunds)
    if total_rows > MAX_PATCH_ROWS:
        errors.append(f"Patch has {total_rows} rows, exceeding maximum of {MAX_PATCH_ROWS}")

    seen_tx_ids: set[str] = set()
    parsed_verdicts: list[VerdictPatchRow] = []
    for idx, item in enumerate(raw_verdicts):
        row = _parse_verdict_row(item, idx, seen_tx_ids, errors)
        if row is not None:
            parsed_verdicts.append(row)

    seen_slugs: set[str] = set()
    parsed_refunds: list[RefundPatchRow] = []
    for idx, item in enumerate(raw_refunds):
        rrow = _parse_refund_row(item, idx, seen_slugs, errors)
        if rrow is not None:
            parsed_refunds.append(rrow)

    if errors:
        raise ConfigurationError("Invalid verdict patch:\n- " + "\n- ".join(errors))
    return ParsedPatch(
        schema_version=PATCH_SCHEMA_VERSION,
        scan_fingerprint=scan_fp,
        verdicts=tuple(parsed_verdicts),
        refunds=tuple(parsed_refunds),
    )


def parse_verdict_patch(source: Path | str | bytes, *, limit: int = MAX_PATCH_BYTES) -> ParsedPatch:
    """Load untrusted patch YAML with strict size cap and validate schema version 1."""
    try:
        data = load_bounded_yaml(source, limit=limit)
    except InputLimitError as exc:
        raise ConfigurationError(f"Patch file exceeds size limit ({limit} bytes)") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ConfigurationError(f"Malformed YAML in patch: {exc}") from exc
    return parse_verdict_patch_data(data)


def _match_single_row(
    label: str,
    tx_id: str,
    fingerprint: str,
    by_fp: Mapping[str, list[MatchedTransaction]],
    stale: list[str],
    ambiguous: list[str],
) -> MatchedTransaction | None:
    candidates = by_fp.get(fingerprint, [])
    if not candidates:
        stale.append(
            f"{label} (tx_id={tx_id!r}, fingerprint={fingerprint!r}): no matching fingerprint"
        )
        return None
    if len(candidates) == 1:
        return candidates[0]
    narrowed = [c for c in candidates if c.tx.tx_id == tx_id]
    if len(narrowed) == 1:
        return narrowed[0]
    ambiguous.append(
        f"{label} (tx_id={tx_id!r}, fingerprint={fingerprint!r}): "
        f"{len(candidates)} transactions share this fingerprint"
    )
    return None


def match_patch_rows(
    patch: ParsedPatch,
    transactions: Sequence[Transaction],
    *,
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
    subscriptions: Sequence[SubscriptionRule] = (),
) -> MatchedPatch:
    """Match patch rows to transactions by fingerprint first, disambiguating ties by tx_id."""
    by_fp: dict[str, list[MatchedTransaction]] = {}
    for tx in transactions:
        canonical_acct, canonical_mkey, canonical_fp, candidate_fps = tx_candidate_fingerprints(
            tx,
            account_aliases=account_aliases,
            merchant_aliases=merchant_aliases,
            subscriptions=subscriptions,
        )
        matched = MatchedTransaction(
            tx=tx,
            canonical_account=canonical_acct,
            canonical_merchant_key=canonical_mkey,
            canonical_fingerprint=canonical_fp,
        )
        for fp in candidate_fps:
            by_fp.setdefault(fp, []).append(matched)

    stale: list[str] = []
    ambiguous: list[str] = []
    verdict_matches = tuple(
        _match_single_row(
            f"verdicts[{idx}]",
            row.tx_id,
            row.fingerprint,
            by_fp,
            stale,
            ambiguous,
        )
        for idx, row in enumerate(patch.verdicts)
    )
    refund_matches = tuple(
        _match_single_row(
            f"refunds[{idx}]",
            row.tx_id,
            row.fingerprint,
            by_fp,
            stale,
            ambiguous,
        )
        for idx, row in enumerate(patch.refunds)
    )
    return MatchedPatch(
        verdict_matches=verdict_matches,
        refund_matches=refund_matches,
        stale=tuple(stale),
        ambiguous=tuple(ambiguous),
    )
