"""CSV export adapter with flexible column aliases and collision-safe fallback IDs."""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import re
from collections import Counter
from collections.abc import Sequence
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

from spendcomb._safe_io import max_line_bytes, read_bounded_bytes
from spendcomb.adapters.constants import ISO_CURRENCY_RE
from spendcomb.csv_profiles import (
    MAX_PREAMBLE_ROWS,
    AmountSign,
    CsvProfile,
    DecimalSeparator,
    detect_csv_preset,
    find_header_row_index,
    match_preset_headers,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import clean_text

_DATE_KEYS = ("date", "posted_date", "transaction_date", "posted")
_PAYEE_KEYS = ("payee", "merchant", "name", "description")
_NARRATION_KEYS = ("narration", "memo", "notes", "detail")
_AMOUNT_KEYS = ("amount", "value")
_DEBIT_KEYS = ("debit", "outflow", "withdrawal")
_CREDIT_KEYS = ("credit", "inflow", "deposit")
_ACCOUNT_KEYS = ("account", "account_name", "card")
_CURRENCY_KEYS = ("currency", "curr")
_STATUS_KEYS = ("status", "state")
_ID_KEYS = ("tx_id", "transaction_id", "id", "fitid")
_PENDING_KEYS = ("pending_tx_id", "pending_transaction_id")
_SLASH_DATE_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})$")
_YEAR_FIRST_DATE_RE = re.compile(
    r"^(\d{4})(-|/)(\d{1,2})\2(\d{1,2})"
    r"(?:[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?))?$"
)
_YEAR_FIRST_DOT_DATE_RE = re.compile(r"^(\d{4})\.(\d{1,2})\.(\d{1,2})$")
_ISO_CURRENCY_RE = ISO_CURRENCY_RE
_SPACE_PAD_REGEX_PARTS: dict[str, str] = {
    "%%": "%",
    "%Y": r"\d{4}",
    "%y": r"\d{2}",
    "%m": r"\d{1,2}",
    "%-m": r"\d{1,2}",
    "%_m": r"[ 0]?[1-9]|1[0-2]",
    "%d": r"\d{1,2}",
    "%-d": r"\d{1,2}",
    "%_d": r"[ 0]?[1-9]|[12]\d|3[01]",
    "%e": r"[ 0]?[1-9]|[12]\d|3[01]",
    "%b": r"[A-Za-z]+",
    "%h": r"[A-Za-z]+",
    "%B": r"[A-Za-z]+",
    "%F": r"\d{4}-\d{1,2}-\d{1,2}",
    "%D": r"\d{1,2}/\d{1,2}/\d{2}",
    "%H": r"\d{1,2}",
    "%-H": r"\d{1,2}",
    "%I": r"\d{1,2}",
    "%-I": r"\d{1,2}",
    "%M": r"\d{1,2}",
    "%-M": r"\d{1,2}",
    "%S": r"\d{1,2}",
    "%-S": r"\d{1,2}",
    "%p": r"[APap][Mm]",
    "%z": r"[+-]\d{4}",
    "%Z": r"[A-Za-z/_+-]+",
}
_SPACE_PAD_TARGETS = frozenset({"%_m", "%_d", "%e"})


def _normalize_space_padded_date(token: str, space_fmt: str) -> str:
    """Normalize %_m/%_d/%e space-padded digits to two-digit form for strptime."""
    parts: list[str] = ["^"]
    pad_groups: list[str] = []
    idx = 0
    g_idx = 0
    while idx < len(space_fmt):
        if space_fmt[idx] != "%":
            parts.append(re.escape(space_fmt[idx]))
            idx += 1
            continue
        tok3 = space_fmt[idx : idx + 3]
        tok2 = space_fmt[idx : idx + 2]
        tok = tok3 if tok3 in _SPACE_PAD_REGEX_PARTS else tok2
        if tok not in _SPACE_PAD_REGEX_PARTS:
            return token
        piece = _SPACE_PAD_REGEX_PARTS[tok]
        if tok in _SPACE_PAD_TARGETS:
            gname = f"p{g_idx}"
            g_idx += 1
            pad_groups.append(gname)
            parts.append(f"(?P<{gname}>{piece})")
        else:
            parts.append(piece)
        idx += len(tok)
    parts.append("$")
    match = re.fullmatch("".join(parts), token)
    if match is None:
        return token
    chars = token
    for gname in sorted(pad_groups, key=lambda g: match.start(g), reverse=True):
        start, end = match.span(gname)
        chars = chars[:start] + match.group(gname).strip().zfill(2) + chars[end:]
    return chars


_CURRENCY_SYMBOLS = "$€£¥"
_ALLOWED_AMOUNT_CHARS_RE = re.compile(r"^[0-9.,]+$")
_ALLOWED_AMOUNT_CHARS_SPACE_RE = re.compile(r"^[0-9., \u00a0]+$")
_SPACE_THOU_CHARS = (" ", "\u00a0")
_SPACE_THOU_INFER_RE = re.compile(r"^[1-9]\d{0,2}(?:[ \u00a0]\d{3})+(?:[.,]\d+)?$")


def _validate_format_options(
    date_format: str | None,
    decimal_separator: DecimalSeparator | None,
) -> str | None:
    normalized_fmt: str | None = None
    if date_format is not None:
        normalized_fmt = date_format.strip()
        if not normalized_fmt:
            raise ConfigurationError(
                f"Invalid date_format={date_format!r}; provide a non-empty strptime pattern."
            )
    if decimal_separator not in (None, ".", ","):
        raise ConfigurationError(
            f"Invalid decimal_separator={decimal_separator!r}; expected '.' or ','."
        )
    return normalized_fmt


def _enforce_line_cap(raw: bytes) -> None:
    cap = max_line_bytes()
    for line_no, raw_line in enumerate(raw.splitlines(keepends=True), start=1):
        if len(raw_line) > cap:
            raise InputLimitError(
                f"CSV line {line_no} exceeds {cap} bytes (SPENDCOMB_MAX_LINE_BYTES)"
            )


def _decode_csv_bytes(raw: bytes, *, encoding: str, strict: bool) -> str:
    if strict:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError) as exc:
            raise ConfigurationError(
                f"Failed to decode CSV with encoding={encoding!r}: {exc}"
            ) from exc
    return raw.decode(encoding, errors="replace")


def _pick(row: dict[str, str], keys: tuple[str, ...]) -> str:
    for key in keys:
        if key in row and row[key] != "":
            return row[key].strip()
    return ""


def _pick_with_col(row: dict[str, str], keys: tuple[str, ...]) -> tuple[str, str]:
    first_present: str | None = None
    for key in keys:
        if key in row:
            if first_present is None:
                first_present = key
            cleaned = row[key].strip()
            if cleaned:
                return key, cleaned
    return first_present or keys[0], ""


def _parse_year_first_match(
    match: re.Match[str],
    raw: str,
    *,
    line_no: int,
    col: str,
) -> datetime.date:
    try:
        parsed = datetime.date(int(match.group(1)), int(match.group(3)), int(match.group(4)))
        time_part = match.group(5)
        if time_part is not None:
            datetime.datetime.fromisoformat(f"{parsed.isoformat()}T{time_part}")
        return parsed
    except ValueError as exc:
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid date {raw!r}; "
            "convert dates to YYYY-MM-DD or pass date_format."
        ) from exc


def _infer_date_order(
    rows: list[tuple[int, dict[str, str]]],
    *,
    allow_dotted_year_first: bool = False,
) -> str | None:
    """Infer whole-file slash date order (DMY vs MDY), failing closed on ambiguity."""
    evidence: str | None = None
    first_ambig: tuple[int, str, str] | None = None
    for line_no, row in rows:
        col, token = _pick_with_col(row, _DATE_KEYS)
        if not token:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} is missing a date; "
                "use YYYY-MM-DD or pass date_format."
            )
        if _YEAR_FIRST_DATE_RE.fullmatch(token) or (
            allow_dotted_year_first and _YEAR_FIRST_DOT_DATE_RE.fullmatch(token)
        ):
            continue
        match = _SLASH_DATE_RE.fullmatch(token)
        if match is None:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has unsupported date {token!r}; "
                "convert dates to YYYY-MM-DD or pass date_format."
            )
        first, second = int(match.group(1)), int(match.group(2))
        if first > 12 and second > 12:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has invalid date {token!r}; "
                "convert dates to YYYY-MM-DD, pass date_format, or use --csv-preset / csv_profiles."
            )
        if first > 12:
            row_order = "%d/%m/%Y"
        elif second > 12:
            row_order = "%m/%d/%Y"
        else:
            if first_ambig is None:
                first_ambig = (line_no, col, token)
            continue
        if evidence is not None and evidence != row_order:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} conflicts with earlier date order "
                f"({token!r}); convert dates to YYYY-MM-DD, pass date_format, "
                "or use --csv-preset / csv_profiles."
            )
        evidence = row_order
    if first_ambig is not None and evidence is None:
        ln, col, token = first_ambig
        raise ConfigurationError(
            f"CSV line {ln} column {col!r} has ambiguous slash date {token!r}; "
            "convert dates to YYYY-MM-DD, pass date_format, or use --csv-preset / csv_profiles."
        )
    return evidence


def _parse_date(
    raw: str,
    *,
    date_format: str | None,
    space_padded_date_format: str | None = None,
    inferred_order: str | None,
    allow_dotted_year_first: bool = False,
    line_no: int,
    col: str,
) -> datetime.date:
    token = raw.strip()
    if date_format is not None:
        candidate = (
            _normalize_space_padded_date(token, space_padded_date_format)
            if space_padded_date_format is not None
            else token
        )
        try:
            return datetime.datetime.strptime(candidate, date_format).date()
        except ValueError as exc:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} date {token!r} does not match "
                f"date_format={date_format!r}; convert dates to YYYY-MM-DD or adjust date_format."
            ) from exc
    if (year_match := _YEAR_FIRST_DATE_RE.fullmatch(token)) is not None:
        return _parse_year_first_match(year_match, token, line_no=line_no, col=col)
    if (
        allow_dotted_year_first
        and (dot_match := _YEAR_FIRST_DOT_DATE_RE.fullmatch(token)) is not None
    ):
        try:
            return datetime.date(
                int(dot_match.group(1)), int(dot_match.group(2)), int(dot_match.group(3))
            )
        except ValueError as exc:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has invalid date {token!r}; "
                "convert dates to YYYY-MM-DD or pass date_format."
            ) from exc
    if inferred_order is not None and _SLASH_DATE_RE.fullmatch(token):
        try:
            return datetime.datetime.strptime(token, inferred_order).date()
        except ValueError as exc:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has invalid date {token!r} for "
                f"date_format={inferred_order!r}; convert dates to YYYY-MM-DD or pass date_format."
            ) from exc
    raise ConfigurationError(
        f"CSV line {line_no} column {col!r} has unsupported date {token!r}; "
        "convert dates to YYYY-MM-DD or pass date_format."
    )


def _strip_amount_decorations(
    raw: str,
    *,
    line_no: int,
    col: str,
    thousands_separator: str | None = None,
) -> tuple[str, bool]:
    text = raw.strip()
    stripped_cur = False
    if text and text[0] in _CURRENCY_SYMBOLS:
        text = text[1:].strip()
        stripped_cur = True
    neg = False
    if text.startswith("(") and text.endswith(")"):
        neg = True
        text = text[1:-1].strip()
    if not stripped_cur and text and text[0] in _CURRENCY_SYMBOLS:
        text = text[1:].strip()
        stripped_cur = True
    if text.startswith(("-", "+")):
        if neg:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has sign inside parentheses {raw!r}; "
                "remove the inner sign."
            )
        neg = text.startswith("-")
        text = text[1:].strip()
    if not stripped_cur and text and text[0] in _CURRENCY_SYMBOLS:
        text = text[1:].strip()
        stripped_cur = True
    if not stripped_cur and text and text[-1] in _CURRENCY_SYMBOLS:
        text = text[:-1].strip()
    allowed_re = (
        _ALLOWED_AMOUNT_CHARS_SPACE_RE
        if thousands_separator in _SPACE_THOU_CHARS
        else _ALLOWED_AMOUNT_CHARS_RE
    )
    if not text or not allowed_re.fullmatch(text):
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid numeric amount {raw!r}; "
            "provide a plain decimal value."
        )
    return text, neg


def _classify_decimal_evidence(
    digits: str,
    *,
    raw: str,
    line_no: int,
    col: str,
    thousands_separator: str | None = None,
) -> Literal[".", ",", "ambig", "none"]:
    has_dot = "." in digits
    has_comma = "," in digits
    if has_dot and has_comma:
        dec_sep: DecimalSeparator = "." if digits.rfind(".") > digits.rfind(",") else ","
        thou_sep = "," if dec_sep == "." else "."
        both_re = rf"^[1-9]\d{{0,2}}(?:{re.escape(thou_sep)}\d{{3}})+{re.escape(dec_sep)}\d+$"
        if not re.fullmatch(both_re, digits):
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has malformed decimal grouping {raw!r}; "
                "pass decimal_separator='.' or ','."
            )
        if thousands_separator is not None and thou_sep != thousands_separator:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has malformed decimal grouping {raw!r} "
                f"for thousands_separator={thousands_separator!r}; pass decimal_separator."
            )
        return dec_sep
    if not has_dot and not has_comma:
        return "none"
    sep: DecimalSeparator = "." if has_dot else ","
    other: DecimalSeparator = "," if sep == "." else "."
    if digits.startswith(sep):
        if not re.fullmatch(rf"{re.escape(sep)}\d+", digits):
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has invalid decimal {raw!r}; "
                "pass decimal_separator='.' or ','."
            )
        return sep
    if digits.endswith(sep):
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid decimal {raw!r}; "
            "pass decimal_separator='.' or ','."
        )
    if digits.count(sep) > 1:
        multi_re = rf"^[1-9]\d{{0,2}}(?:{re.escape(sep)}\d{{3}})+$"
        if (
            thousands_separator == ""
            or (thousands_separator in (".", ",") and sep != thousands_separator)
            or not re.fullmatch(multi_re, digits)
        ):
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has malformed decimal grouping {raw!r}; "
                "pass decimal_separator='.' or ','."
            )
        return other
    if len(digits.split(sep)[1]) == 3:
        if thousands_separator == "":
            return sep
        if thousands_separator == sep:
            if not re.fullmatch(rf"^[1-9]\d{{0,2}}{re.escape(sep)}\d{{3}}$", digits):
                raise ConfigurationError(
                    f"CSV line {line_no} column {col!r} has malformed decimal grouping {raw!r}; "
                    "pass decimal_separator='.' or ','."
                )
            return "none"
        if thousands_separator is not None:
            return sep
        return "ambig"
    return sep


def _infer_decimal_separator(
    rows: list[tuple[int, dict[str, str]]],
    *,
    thousands_separator: str | None = None,
) -> DecimalSeparator | None:
    """Infer whole-file decimal separator matching _resolve_amount column precedence."""
    evidence: DecimalSeparator | None = None
    first_ambig: tuple[int, str, str] | None = None
    for line_no, row in rows:
        amt_col, raw_amt = _pick_with_col(row, _AMOUNT_KEYS)
        candidates = (
            [(amt_col, raw_amt)]
            if raw_amt
            else [
                _pick_with_col(row, _DEBIT_KEYS),
                _pick_with_col(row, _CREDIT_KEYS),
            ]
        )
        for col, raw in candidates:
            if not raw:
                continue
            digits, _ = _strip_amount_decorations(
                raw,
                line_no=line_no,
                col=col,
                thousands_separator=thousands_separator,
            )
            if thousands_separator in _SPACE_THOU_CHARS and any(
                ch in digits for ch in _SPACE_THOU_CHARS
            ):
                if not _SPACE_THOU_INFER_RE.fullmatch(digits):
                    raise ConfigurationError(
                        f"CSV line {line_no} column {col!r} has malformed decimal "
                        f"grouping {raw!r}; pass decimal_separator='.' or ','."
                    )
                digits = digits.replace(" ", "").replace("\u00a0", "")
            kind = _classify_decimal_evidence(
                digits,
                raw=raw,
                line_no=line_no,
                col=col,
                thousands_separator=thousands_separator,
            )
            if kind == "none":
                continue
            if kind == "ambig":
                if first_ambig is None:
                    first_ambig = (line_no, col, raw)
                continue
            if evidence is not None and evidence != kind:
                raise ConfigurationError(
                    f"CSV line {line_no} column {col!r} conflicts on decimal convention "
                    f"({raw!r}); pass decimal_separator='.' or ','."
                )
            evidence = kind
    if first_ambig is not None and evidence is None:
        ln, col, raw = first_ambig
        raise ConfigurationError(
            f"CSV line {ln} column {col!r} has ambiguous amount {raw!r}; "
            "pass decimal_separator='.' or ',', or use --csv-preset / csv_profiles."
        )
    return evidence


def _parse_decimal(
    raw: str,
    *,
    decimal_separator: DecimalSeparator = ".",
    thousands_separator: str | None = None,
    line_no: int = 0,
    col: str = "amount",
) -> Decimal:
    digits, neg = _strip_amount_decorations(
        raw,
        line_no=line_no,
        col=col,
        thousands_separator=thousands_separator,
    )
    dec_re = re.escape(decimal_separator)
    if thousands_separator == "":
        pattern = re.compile(rf"^(?:\d+(?:{dec_re}\d+)?|{dec_re}\d+)$")
        stripped = digits
    else:
        if thousands_separator is None:
            thou_sep = "," if decimal_separator == "." else "."
            thou_re = re.escape(thou_sep)
            stripped = digits.replace(thou_sep, "")
        elif thousands_separator in _SPACE_THOU_CHARS:
            thou_re = r"[ \u00a0]"
            stripped = digits.replace(" ", "").replace("\u00a0", "")
        else:
            if thousands_separator == decimal_separator:
                raise ConfigurationError(
                    f"CSV line {line_no} column {col!r} has conflicting "
                    f"decimal_separator={decimal_separator!r} and "
                    f"thousands_separator={thousands_separator!r}."
                )
            thou_re = re.escape(thousands_separator)
            stripped = digits.replace(thousands_separator, "")
        pattern = re.compile(
            rf"^(?:[1-9]\d{{0,2}}(?:{thou_re}\d{{3}})+(?:{dec_re}\d+)?|"
            rf"\d+(?:{dec_re}\d+)?|{dec_re}\d+)$"
        )
    if not pattern.fullmatch(digits):
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid decimal {raw!r} for "
            f"decimal_separator={decimal_separator!r}; pass decimal_separator='.' or ','."
        )
    normalized = stripped.replace(decimal_separator, ".")
    if neg:
        normalized = f"-{normalized}"
    try:
        # _ALLOWED_AMOUNT_CHARS_RE guarantees finite ASCII digits/separators only.
        return Decimal(normalized)
    except InvalidOperation as exc:
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid decimal {raw!r}; "
            "pass decimal_separator='.' or ','."
        ) from exc


def _resolve_amount(
    row: dict[str, str],
    amount_sign: AmountSign,
    *,
    decimal_separator: DecimalSeparator,
    thousands_separator: str | None = None,
    preserve_debit_credit_sign: bool = False,
    line_no: int,
) -> Decimal:
    amt_col, raw_amt = _pick_with_col(row, _AMOUNT_KEYS)
    if raw_amt:
        value = _parse_decimal(
            raw_amt,
            decimal_separator=decimal_separator,
            thousands_separator=thousands_separator,
            line_no=line_no,
            col=amt_col,
        )
        return value.copy_negate() if amount_sign == "outflow_negative" else value
    debit_col, raw_debit = _pick_with_col(row, _DEBIT_KEYS)
    credit_col, raw_credit = _pick_with_col(row, _CREDIT_KEYS)
    if not raw_debit and not raw_credit:
        raise ConfigurationError(
            f"CSV line {line_no} is missing amount, debit, or credit column values; "
            "add an amount, debit, or credit column value."
        )
    debit_raw_dec = (
        _parse_decimal(
            raw_debit,
            decimal_separator=decimal_separator,
            thousands_separator=thousands_separator,
            line_no=line_no,
            col=debit_col,
        )
        if raw_debit
        else Decimal("0")
    )
    credit_raw_dec = (
        _parse_decimal(
            raw_credit,
            decimal_separator=decimal_separator,
            thousands_separator=thousands_separator,
            line_no=line_no,
            col=credit_col,
        )
        if raw_credit
        else Decimal("0")
    )
    if preserve_debit_credit_sign:
        if debit_raw_dec != 0 and credit_raw_dec != 0:
            raise ConfigurationError(
                f"CSV line {line_no} has non-zero values in both debit and credit columns"
            )
        if credit_raw_dec != 0:
            return credit_raw_dec.copy_negate()
        if debit_raw_dec != 0:
            return debit_raw_dec
        return Decimal("0")
    debit_dec = debit_raw_dec.copy_abs()
    credit_dec = credit_raw_dec.copy_abs()
    if debit_dec > 0 and credit_dec > 0:
        raise ConfigurationError(
            f"CSV line {line_no} has non-zero values in both debit and credit columns"
        )
    if credit_dec > 0:
        return credit_dec.copy_negate()
    if debit_dec > 0:
        return debit_dec
    return Decimal("0")


def _resolve_status(raw: str) -> TxStatus:
    return "pending" if raw.lower() in ("pending", "unposted", "hold") else "posted"


def _row_to_transaction(
    row: dict[str, str],
    *,
    amount_sign: AmountSign,
    default_account: str,
    default_currency: str,
    seen_ids: dict[str, int],
    date_format: str | None,
    space_padded_date_format: str | None = None,
    inferred_order: str | None,
    decimal_separator: DecimalSeparator,
    thousands_separator: str | None = None,
    allow_dotted_year_first: bool = False,
    strict_iso_currency: bool = False,
    preserve_debit_credit_sign: bool = False,
    line_no: int,
) -> Transaction:
    date_col, date_raw = _pick_with_col(row, _DATE_KEYS)
    posted_date = _parse_date(
        date_raw,
        date_format=date_format,
        space_padded_date_format=space_padded_date_format,
        inferred_order=inferred_order,
        allow_dotted_year_first=allow_dotted_year_first,
        line_no=line_no,
        col=date_col,
    )
    payee = clean_text(_pick(row, _PAYEE_KEYS))
    narration = clean_text(_pick(row, _NARRATION_KEYS)) or payee
    amount = _resolve_amount(
        row,
        amount_sign,
        decimal_separator=decimal_separator,
        thousands_separator=thousands_separator,
        preserve_debit_credit_sign=preserve_debit_credit_sign,
        line_no=line_no,
    )
    account = clean_text(_pick(row, _ACCOUNT_KEYS)) or default_account
    currency = (_pick(row, _CURRENCY_KEYS) or default_currency).upper()
    if strict_iso_currency and not _ISO_CURRENCY_RE.fullmatch(currency):
        raise ConfigurationError(
            f"CSV line {line_no} has invalid currency {currency!r}; "
            "use a 3-letter ISO currency code (e.g., USD, EUR) instead of a symbol."
        )
    status = _resolve_status(_pick(row, _STATUS_KEYS))
    pending_id = _pick(row, _PENDING_KEYS) or None

    raw_id = _pick(row, _ID_KEYS)
    if raw_id:
        base_id = raw_id
    else:
        digest = hashlib.sha256(
            f"{posted_date.isoformat()}|{account}|{currency}|{amount}|{payee}|{narration}".encode()
        ).hexdigest()[:16]
        base_id = f"csv-{digest}"
    count = seen_ids.get(base_id, 0)
    seen_ids[base_id] = count + 1
    tx_id = base_id if count == 0 else f"{base_id}-{count}"

    return Transaction(
        tx_id=tx_id,
        posted_date=posted_date,
        account=account,
        payee=payee or narration or "Unknown",
        narration=narration,
        amount=amount,
        currency=currency,
        status=status,
        adapter="csv",
        pending_tx_id=pending_id,
    )


def _resolve_profile_indices(
    header: Sequence[str] | None,
    col_map: dict[str, str | int],
    *,
    profile_label: str,
    allow_missing_optional: bool = False,
) -> dict[str, int]:
    cleaned_header = [cell.lstrip("\ufeff").strip() for cell in header] if header else []
    required_fields = {"date", "amount", "debit", "credit"}
    indices: dict[str, int] = {}
    for logical, spec in col_map.items():
        if isinstance(spec, int):
            indices[logical] = spec
            continue
        matches = [i for i, h in enumerate(cleaned_header) if h == spec]
        if not matches:
            if allow_missing_optional and logical not in required_fields:
                continue
            raise ConfigurationError(
                f"CSV profile {profile_label!r} column {spec!r} (for {logical!r}) not found "
                f"in header {cleaned_header}"
            )
        if len(matches) > 1:
            raise ConfigurationError(
                f"CSV profile {profile_label!r} column {spec!r} (for {logical!r}) is duplicated "
                f"in header {cleaned_header}; reference it by 0-based index instead."
            )
        indices[logical] = matches[0]
    return indices


def _profile_row_to_dict(
    row: Sequence[str],
    indices: dict[str, int],
    *,
    line_no: int,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for logical, idx in indices.items():
        val = row[idx].strip() if idx < len(row) else ""
        if logical == "card_suffix" and val:
            out["account"] = f"Card Ending {val}"
        elif logical != "card_suffix":
            out[logical] = val
    if not out.get("date"):
        raise ConfigurationError(
            f"CSV line {line_no} column 'date' is missing; "
            "check skip_rows or column mapping in csv_profiles."
        )
    return out


def _load_with_profile(
    raw_bytes: bytes,
    *,
    profile: CsvProfile | None,
    preset_name: str | None,
    amount_sign_override: AmountSign | None,
    default_account_override: str | None,
    default_currency_override: str | None,
    date_format_override: str | None,
    decimal_separator_override: DecimalSeparator | None,
) -> list[Transaction]:
    detected_idx: int | None = None
    active_label = preset_name or "custom"
    if profile is None:
        active_label, active_profile, detected_idx = detect_csv_preset(raw_bytes)
    else:
        active_profile = profile
    text = _decode_csv_bytes(raw_bytes, encoding=active_profile.encoding, strict=True).removeprefix(
        "\ufeff"
    )
    physical_rows: list[tuple[int, list[str]]] = []
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=active_profile.delimiter)
        for raw_row in reader:
            physical_rows.append((reader.line_num, raw_row))
    except csv.Error as exc:
        raise ConfigurationError(
            f"Malformed CSV input for profile {active_label!r}: {exc}"
        ) from exc
    non_empty_all = [
        (line_no, raw_row)
        for line_no, raw_row in physical_rows
        if any(cell.strip() for cell in raw_row)
    ]
    if not non_empty_all:
        return []

    if detected_idx is not None:
        header_row: list[str] | None = non_empty_all[detected_idx][1]
        data_rows = non_empty_all[detected_idx + 1 :]
    elif active_profile.search_preamble and active_profile.expected_headers:
        found = find_header_row_index(
            [r for _, r in non_empty_all],
            active_profile,
            max_scan=MAX_PREAMBLE_ROWS,
        )
        if found is None:
            raise ConfigurationError(
                f"CSV header matching preset {active_label!r} not found within the first "
                f"{MAX_PREAMBLE_ROWS} non-empty rows."
            )
        header_row = non_empty_all[found][1]
        data_rows = non_empty_all[found + 1 :]
    elif active_profile.has_header:
        after_skip = physical_rows[active_profile.skip_rows :]
        non_empty_after = [
            (line_no, raw_row)
            for line_no, raw_row in after_skip
            if any(cell.strip() for cell in raw_row)
        ]
        if not non_empty_after:
            raise ConfigurationError(
                f"CSV skip_rows={active_profile.skip_rows} skips all {len(physical_rows)} rows"
            )
        header_row = non_empty_after[0][1]
        if active_profile.expected_headers:
            match_preset_headers(header_row, active_profile, active_label)
        data_rows = non_empty_after[1:]
    else:
        header_row = None
        if active_profile.skip_non_empty_rows:
            if active_profile.skip_rows > len(non_empty_all):
                raise ConfigurationError(
                    f"CSV skip_rows={active_profile.skip_rows} exceeds "
                    f"{len(non_empty_all)} non-empty rows"
                )
            data_rows = non_empty_all[active_profile.skip_rows :]
        else:
            if active_profile.skip_rows >= len(physical_rows):
                raise ConfigurationError(
                    f"CSV skip_rows={active_profile.skip_rows} skips all {len(physical_rows)} rows"
                )
            data_rows = [
                (line_no, raw_row)
                for line_no, raw_row in physical_rows[active_profile.skip_rows :]
                if any(cell.strip() for cell in raw_row)
            ]

    indices = _resolve_profile_indices(
        header_row,
        active_profile.column_map(),
        profile_label=active_label,
        allow_missing_optional=bool(active_profile.expected_headers),
    )
    rows: list[tuple[int, dict[str, str]]] = [
        (line_no, _profile_row_to_dict(raw_row, indices, line_no=line_no))
        for line_no, raw_row in data_rows
    ]
    if not rows:
        return []

    eff_fmt = (
        date_format_override if date_format_override is not None else active_profile.date_format
    )
    eff_dec = (
        decimal_separator_override
        if decimal_separator_override is not None
        else active_profile.decimal_separator
    )
    if eff_dec is not None and active_profile.thousands_separator == eff_dec:
        raise ConfigurationError(
            f"CSV profile {active_label!r} has conflicting decimal_separator={eff_dec!r} "
            f"and thousands_separator={active_profile.thousands_separator!r}."
        )
    eff_sign = amount_sign_override or active_profile.amount_sign
    eff_acct = default_account_override or active_profile.default_account
    eff_cur = default_currency_override or active_profile.default_currency

    inferred_order = (
        None
        if eff_fmt is not None
        else _infer_date_order(rows, allow_dotted_year_first=active_profile.allow_dotted_year_first)
    )
    default_dec: DecimalSeparator = "," if active_profile.thousands_separator == "." else "."
    resolved_sep: DecimalSeparator = (
        eff_dec
        if eff_dec is not None
        else (
            _infer_decimal_separator(
                rows,
                thousands_separator=active_profile.thousands_separator,
            )
            or default_dec
        )
    )
    seen_ids: dict[str, int] = {}
    eff_space_fmt = (
        None if date_format_override is not None else active_profile.space_padded_date_format
    )
    return [
        _row_to_transaction(
            row,
            amount_sign=eff_sign,
            default_account=eff_acct,
            default_currency=eff_cur,
            seen_ids=seen_ids,
            date_format=eff_fmt,
            space_padded_date_format=eff_space_fmt,
            inferred_order=inferred_order,
            decimal_separator=resolved_sep,
            thousands_separator=active_profile.thousands_separator,
            allow_dotted_year_first=active_profile.allow_dotted_year_first,
            strict_iso_currency=active_profile.strict_iso_currency,
            preserve_debit_credit_sign=active_profile.preserve_debit_credit_sign,
            line_no=line_no,
        )
        for line_no, row in rows
    ]


def load_csv_transactions(
    path: Path,
    *,
    amount_sign: AmountSign | None = None,
    default_account: str | None = None,
    default_currency: str | None = None,
    date_format: str | None = None,
    decimal_separator: DecimalSeparator | None = None,
    profile: CsvProfile | None = None,
    preset_name: str | None = None,
) -> list[Transaction]:
    """Parse transactions from a bounded CSV export file without silent misreads."""
    normalized_fmt = _validate_format_options(date_format, decimal_separator)
    raw_bytes = read_bounded_bytes(path)
    _enforce_line_cap(raw_bytes)
    if profile is None and preset_name is not None and preset_name != "auto":
        raise ConfigurationError(
            f"preset_name={preset_name!r} requires profile=CsvProfile (or preset_name='auto')."
        )
    if profile is not None or preset_name == "auto":
        return _load_with_profile(
            raw_bytes,
            profile=profile,
            preset_name=preset_name,
            amount_sign_override=amount_sign,
            default_account_override=default_account,
            default_currency_override=default_currency,
            date_format_override=normalized_fmt,
            decimal_separator_override=decimal_separator,
        )
    text = _decode_csv_bytes(raw_bytes, encoding="utf-8", strict=True).lstrip("\ufeff")
    rows: list[tuple[int, dict[str, str]]] = []
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames:
            return []
        norm_names = [
            f.lstrip("\ufeff").strip().lower().replace(" ", "_") for f in reader.fieldnames
        ]
        name_counts = Counter(norm_names)
        dups = sorted(n for n, c in name_counts.items() if n and c > 1)
        if dups:
            raise ConfigurationError(
                f"CSV header contains duplicate column(s) {dups}; use --csv-preset or csv_profiles."
            )
        for raw_row in reader:
            normalized = {
                k.lstrip("\ufeff").strip().lower().replace(" ", "_"): (v if v is not None else "")
                for k, v in raw_row.items()
                if k is not None
            }
            if not any(v.strip() for v in normalized.values()):
                continue
            rows.append((reader.line_num, normalized))
    except csv.Error as exc:
        raise ConfigurationError(f"Malformed CSV input: {exc}") from exc
    if not rows:
        return []
    inferred_order = None if normalized_fmt is not None else _infer_date_order(rows)
    effective_sep: DecimalSeparator = (
        decimal_separator
        if decimal_separator is not None
        else (_infer_decimal_separator(rows) or ".")
    )
    seen_ids: dict[str, int] = {}
    return [
        _row_to_transaction(
            row,
            amount_sign=amount_sign or "outflow_positive",
            default_account=default_account or "CSV:Default",
            default_currency=default_currency or "USD",
            seen_ids=seen_ids,
            date_format=normalized_fmt,
            inferred_order=inferred_order,
            decimal_separator=effective_sep,
            line_no=line_no,
        )
        for line_no, row in rows
    ]


class CsvAdapter:
    """Read-only LedgerAdapter wrapping a CSV export."""

    name = "csv"

    def __init__(
        self,
        path: Path,
        *,
        amount_sign: AmountSign | None = None,
        default_account: str | None = None,
        default_currency: str | None = None,
        date_format: str | None = None,
        decimal_separator: DecimalSeparator | None = None,
        profile: CsvProfile | None = None,
        preset_name: str | None = None,
    ) -> None:
        normalized_fmt = _validate_format_options(date_format, decimal_separator)
        if (
            profile is not None
            and decimal_separator is not None
            and profile.thousands_separator == decimal_separator
        ):
            raise ConfigurationError(
                f"CSV profile decimal_separator={decimal_separator!r} conflicts with "
                f"thousands_separator={profile.thousands_separator!r}."
            )
        self.path = path
        self.amount_sign = amount_sign
        self.default_account = default_account
        self.default_currency = default_currency
        self.date_format = normalized_fmt
        self.decimal_separator = decimal_separator
        self.profile = profile
        self.preset_name = preset_name

    def load_transactions(self) -> list[Transaction]:
        """Load normalized transactions from the configured CSV file."""
        return load_csv_transactions(
            self.path,
            amount_sign=self.amount_sign,
            default_account=self.default_account,
            default_currency=self.default_currency,
            date_format=self.date_format,
            decimal_separator=self.decimal_separator,
            profile=self.profile,
            preset_name=self.preset_name,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """CSV exports are immutable; verdicts persist in state.yaml instead."""
        return False
