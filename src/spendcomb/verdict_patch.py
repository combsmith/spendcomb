"""Strict Ring 0 parser and fingerprint-first matcher for verdict patch YAML files."""

from __future__ import annotations

import datetime
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import yaml

from spendcomb._safe_io import max_document_bytes, read_bounded_bytes
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import CadenceType, SubscriptionRule, Transaction, VerdictType
from spendcomb.sanitizers import validate_currency, validate_iso_date
from spendcomb.state import tx_candidate_fingerprints

PATCH_SCHEMA_VERSION = 1
MAX_PATCH_BYTES = 4 * 1024 * 1024
MAX_PATCH_ROWS = 5000

_PLAIN_POSITIVE_DEC_RE = re.compile(r"^[0-9]+(?:\.[0-9]{1,4})?$")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_IDENT_FORBIDDEN_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\u061c]"
)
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


class _StrictPatchYamlLoader(yaml.SafeLoader):
    """SafeLoader rejecting anchors, aliases, merge keys, and duplicate mapping keys."""

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        event: Any = self.peek_event()  # type: ignore[no-untyped-call]
        anchor = getattr(event, "anchor", None)
        if anchor is not None:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML anchors are not allowed in verdict patches",
                cast(Any, event.start_mark),
            )
        if self.check_event(yaml.AliasEvent):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "YAML aliases are not allowed in verdict patches",
                cast(Any, event.start_mark),
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "YAML merge keys ('<<') are not allowed in verdict patches",
                    key_node.start_mark,
                )
            key = self.construct_object(key_node, deep=deep)
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key {_short_preview(key)} in verdict patch",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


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


def _short_preview(val: Any, *, max_len: int = 40) -> str:
    if isinstance(val, (dict, list, tuple, set)):
        return type(val).__name__
    rendered = repr(val)
    if len(rendered) > max_len:
        return f"{rendered[:max_len]}... ({type(val).__name__})"
    return rendered


def _is_plain_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_ident_str(val: str, label: str, errors: list[str]) -> bool:
    if _IDENT_FORBIDDEN_RE.search(val):
        errors.append(f"{label}: contains forbidden control, bidi, or surrogate characters")
        return False
    return True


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
    if not _check_ident_str(val, f"{prefix}.{key}", errors):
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
    if not _check_ident_str(val, f"{prefix}.{key}", errors):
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
    # Preserve line breaks, control chars, U+2028, and emoji for Story #82 round-trips;
    # reject only lone UTF-16 surrogates that fail UTF-8 output encoding.
    if _SURROGATE_RE.search(val):
        errors.append(f"{prefix}.{key}: contains lone UTF-16 surrogate code unit")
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
        errors.append(f"{label}: invalid ISO date {_short_preview(val)}")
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
        errors.append(f"{prefix}.cadence: unsupported cadence {_short_preview(raw)}")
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
            errors.append(f"{prefix}: unknown key {_short_preview(key)}")
    return item


def _check_verdict_keys(
    item: Mapping[Any, Any], prefix: str, is_cancel: bool, errors: list[str]
) -> None:
    allowed = _VERDICT_BASE_KEYS | (_VERDICT_CANCEL_KEYS if is_cancel else frozenset())
    for key in item:
        if not isinstance(key, str):
            errors.append(f"{prefix}: unknown key {_short_preview(key)}")
        elif key not in allowed:
            if not is_cancel and key in _VERDICT_CANCEL_KEYS:
                errors.append(f"{prefix}: key {key!r} is only allowed for verdict 'cancel'")
            else:
                errors.append(f"{prefix}: unknown key {_short_preview(key)}")


def _parse_verdict_value(
    item: Mapping[Any, Any], prefix: str, errors: list[str]
) -> tuple[str | None, bool]:
    if "verdict" not in item:
        errors.append(f"{prefix}: missing required key 'verdict'")
        return None, False
    raw_verdict = item["verdict"]
    if isinstance(raw_verdict, str) and raw_verdict in _VALID_VERDICTS:
        return raw_verdict, True
    errors.append(f"{prefix}.verdict: unsupported verdict {_short_preview(raw_verdict)}")
    return None, False


def _parse_opt_date(
    item: Mapping[Any, Any], key: str, prefix: str, errors: list[str]
) -> datetime.date | None:
    if key in item and item[key] is not None:
        return _parse_date_field(item[key], f"{prefix}.{key}", errors)
    return None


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
    canceled_at = _parse_opt_date(item, "canceled_at", prefix, errors)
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
    verdict_str, verdict_ok = _parse_verdict_value(item, prefix, errors)
    is_cancel = verdict_str == "cancel"
    _check_verdict_keys(item, prefix, is_cancel, errors)
    tx_id = _req_nonempty_str(item, "tx_id", prefix, errors)
    fingerprint = _req_nonempty_str(item, "fingerprint", prefix, errors)
    if tx_id is not None:
        if tx_id in seen_tx_ids:
            errors.append(f"{prefix}.tx_id: duplicate tx_id {_short_preview(tx_id)}")
        seen_tx_ids.add(tx_id)
    reviewed_at = _parse_opt_date(item, "reviewed_at", prefix, errors)
    note = _opt_note_str(item, "note", prefix, errors)
    cancel_vals = (
        _parse_cancel_fields(item, prefix, errors)
        if is_cancel
        else (None, None, None, None, None, None, None)
    )
    if tx_id is None or fingerprint is None or not verdict_ok or verdict_str is None:
        return None
    canceled_at, slug, merchant_key, account, currency, expected_amount, cadence = cancel_vals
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


def _req_decimal(
    mapping: Mapping[Any, Any], key: str, prefix: str, errors: list[str]
) -> Decimal | None:
    if key not in mapping:
        errors.append(f"{prefix}: missing required key {key!r}")
        return None
    return _parse_positive_plain_decimal(mapping[key], f"{prefix}.{key}", errors)


def _req_date(
    mapping: Mapping[Any, Any], key: str, prefix: str, errors: list[str]
) -> datetime.date | None:
    if key not in mapping:
        errors.append(f"{prefix}: missing required key {key!r}")
        return None
    return _parse_date_field(mapping[key], f"{prefix}.{key}", errors)


def _parse_refund_row(
    item: Any,
    idx: int,
    seen_slugs_lower: set[str],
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
        slug_key = slug.lower()
        if slug_key in seen_slugs_lower:
            errors.append(
                f"{prefix}.subscription_slug: duplicate subscription_slug {_short_preview(slug)}"
            )
        seen_slugs_lower.add(slug_key)
    expected_refund = _req_decimal(mapping, "expected_refund", prefix, errors)
    refund_due_by = _req_date(mapping, "refund_due_by", prefix, errors)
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


def _validate_top_level(data: Mapping[Any, Any], errors: list[str]) -> str | None:
    for key in data:
        if not isinstance(key, str) or key not in _TOP_LEVEL_KEYS:
            errors.append(f"Unknown top-level key {_short_preview(key)}")
    if "schema_version" not in data:
        errors.append("Missing required key 'schema_version'")
    else:
        schema_ver = data["schema_version"]
        if not _is_plain_int(schema_ver) or schema_ver != PATCH_SCHEMA_VERSION:
            errors.append(
                f"Unsupported schema_version {_short_preview(schema_ver)}; "
                f"expected integer {PATCH_SCHEMA_VERSION}"
            )
    return _opt_nonempty_str(data, "scan_fingerprint", "patch", errors)


def parse_verdict_patch_data(data: Any) -> ParsedPatch:
    """Validate already-loaded patch YAML data and return typed rows or raise ConfigurationError."""
    if not isinstance(data, dict):
        raise ConfigurationError("Patch root must be a YAML mapping")
    errors: list[str] = []
    scan_fp = _validate_top_level(data, errors)
    raw_verdicts = _extract_section_list(data, "verdicts", errors)
    raw_refunds = _extract_section_list(data, "refunds", errors)

    total_rows = len(raw_verdicts) + len(raw_refunds)
    if total_rows > MAX_PATCH_ROWS:
        raise ConfigurationError(
            f"Patch has {total_rows} rows, exceeding maximum of {MAX_PATCH_ROWS}"
        )

    seen_tx_ids: set[str] = set()
    parsed_verdicts = [
        row
        for idx, item in enumerate(raw_verdicts)
        if (row := _parse_verdict_row(item, idx, seen_tx_ids, errors)) is not None
    ]
    seen_slugs_lower: set[str] = set()
    parsed_refunds = [
        rrow
        for idx, item in enumerate(raw_refunds)
        if (rrow := _parse_refund_row(item, idx, seen_slugs_lower, errors)) is not None
    ]
    if errors:
        raise ConfigurationError("Invalid verdict patch:\n- " + "\n- ".join(errors))
    return ParsedPatch(
        schema_version=PATCH_SCHEMA_VERSION,
        scan_fingerprint=scan_fp,
        verdicts=tuple(parsed_verdicts),
        refunds=tuple(parsed_refunds),
    )


def _read_bounded_patch_text(source: Path | str | bytes, limit: int) -> str:
    cap = max_document_bytes() if limit is None else limit
    if isinstance(source, Path):
        return read_bounded_bytes(source, limit=cap).decode("utf-8")
    raw = source if isinstance(source, bytes) else source.encode("utf-8")
    if len(raw) > cap:
        raise InputLimitError(f"YAML payload exceeds {cap} bytes")
    return raw.decode("utf-8")


def parse_verdict_patch(source: Path | str | bytes, *, limit: int = MAX_PATCH_BYTES) -> ParsedPatch:
    """Load untrusted patch YAML strictly (no anchors/aliases/duplicates) and validate v1."""
    try:
        text = _read_bounded_patch_text(source, limit)
        data = yaml.load(text, Loader=_StrictPatchYamlLoader)  # noqa: S506 - SafeLoader subclass
    except InputLimitError as exc:
        raise ConfigurationError(f"Patch file exceeds size limit ({limit} bytes)") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ConfigurationError(f"Malformed YAML in patch: {exc}") from exc
    return parse_verdict_patch_data(data)


def _reject_duplicate_tx_id(
    label: str,
    chosen: MatchedTransaction,
    fingerprint: str,
    tx_id_counts: Mapping[str, int],
    ambiguous: list[str],
) -> MatchedTransaction | None:
    count = tx_id_counts.get(chosen.tx.tx_id, 0)
    if count > 1:
        ambiguous.append(
            f"{label} (tx_id={chosen.tx.tx_id!r}, fingerprint={fingerprint!r}): "
            f"duplicate tx_id {chosen.tx.tx_id!r} shared by {count} transactions"
        )
        return None
    return chosen


def _match_single_row(
    label: str,
    tx_id: str,
    fingerprint: str,
    by_fp: Mapping[str, list[MatchedTransaction]],
    tx_id_counts: Mapping[str, int],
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
        return _reject_duplicate_tx_id(label, candidates[0], fingerprint, tx_id_counts, ambiguous)
    narrowed = [c for c in candidates if c.tx.tx_id == tx_id]
    if len(narrowed) == 1:
        return _reject_duplicate_tx_id(label, narrowed[0], fingerprint, tx_id_counts, ambiguous)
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
    tx_id_counts = Counter(tx.tx_id for tx in transactions)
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
            tx_id_counts,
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
            tx_id_counts,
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
