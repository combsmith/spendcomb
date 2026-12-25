"""CSV export adapter with flexible column aliases and collision-safe fallback IDs."""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

from spendcomb._safe_io import read_bounded_text
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import clean_text

AmountSign = Literal["outflow_positive", "outflow_negative"]
DecimalSeparator = Literal[".", ","]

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
_CURRENCY_SYMBOLS = "$€£¥"
_ALLOWED_AMOUNT_CHARS_RE = re.compile(r"^[0-9.,]+$")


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


def _infer_date_order(rows: list[tuple[int, dict[str, str]]]) -> str | None:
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
        if _YEAR_FIRST_DATE_RE.fullmatch(token):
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
                "convert dates to YYYY-MM-DD or pass date_format."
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
                f"({token!r}); convert dates to YYYY-MM-DD or pass date_format."
            )
        evidence = row_order
    if first_ambig is not None and evidence is None:
        ln, col, token = first_ambig
        raise ConfigurationError(
            f"CSV line {ln} column {col!r} has ambiguous slash date {token!r}; "
            "convert dates to YYYY-MM-DD or pass date_format."
        )
    return evidence


def _parse_date(
    raw: str,
    *,
    date_format: str | None,
    inferred_order: str | None,
    line_no: int,
    col: str,
) -> datetime.date:
    token = raw.strip()
    if date_format is not None:
        try:
            return datetime.datetime.strptime(token, date_format).date()
        except ValueError as exc:
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} date {token!r} does not match "
                f"date_format={date_format!r}; convert dates to YYYY-MM-DD or adjust date_format."
            ) from exc
    if (year_match := _YEAR_FIRST_DATE_RE.fullmatch(token)) is not None:
        return _parse_year_first_match(year_match, token, line_no=line_no, col=col)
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


def _strip_amount_decorations(raw: str, *, line_no: int, col: str) -> tuple[str, bool]:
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
    if not text or not _ALLOWED_AMOUNT_CHARS_RE.fullmatch(text):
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
        if not re.fullmatch(multi_re, digits):
            raise ConfigurationError(
                f"CSV line {line_no} column {col!r} has malformed decimal grouping {raw!r}; "
                "pass decimal_separator='.' or ','."
            )
        return other
    return "ambig" if len(digits.split(sep)[1]) == 3 else sep


def _infer_decimal_separator(rows: list[tuple[int, dict[str, str]]]) -> DecimalSeparator | None:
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
            digits, _ = _strip_amount_decorations(raw, line_no=line_no, col=col)
            kind = _classify_decimal_evidence(digits, raw=raw, line_no=line_no, col=col)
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
            "pass decimal_separator='.' or ','."
        )
    return evidence


def _parse_decimal(
    raw: str,
    *,
    decimal_separator: DecimalSeparator = ".",
    line_no: int = 0,
    col: str = "amount",
) -> Decimal:
    digits, neg = _strip_amount_decorations(raw, line_no=line_no, col=col)
    thou_sep = "," if decimal_separator == "." else "."
    dec_re = re.escape(decimal_separator)
    thou_re = re.escape(thou_sep)
    pattern = re.compile(
        rf"^(?:[1-9]\d{{0,2}}(?:{thou_re}\d{{3}})+(?:{dec_re}\d+)?|\d+(?:{dec_re}\d+)?|{dec_re}\d+)$"
    )
    if not pattern.fullmatch(digits):
        raise ConfigurationError(
            f"CSV line {line_no} column {col!r} has invalid decimal {raw!r} for "
            f"decimal_separator={decimal_separator!r}; pass decimal_separator='.' or ','."
        )
    normalized = digits.replace(thou_sep, "").replace(decimal_separator, ".")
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
    line_no: int,
) -> Decimal:
    amt_col, raw_amt = _pick_with_col(row, _AMOUNT_KEYS)
    if raw_amt:
        value = _parse_decimal(
            raw_amt,
            decimal_separator=decimal_separator,
            line_no=line_no,
            col=amt_col,
        )
        return -value if amount_sign == "outflow_negative" else value
    debit_col, raw_debit = _pick_with_col(row, _DEBIT_KEYS)
    credit_col, raw_credit = _pick_with_col(row, _CREDIT_KEYS)
    if not raw_debit and not raw_credit:
        raise ConfigurationError(
            f"CSV line {line_no} is missing amount, debit, or credit column values; "
            "add an amount, debit, or credit column value."
        )
    debit_dec = (
        abs(
            _parse_decimal(
                raw_debit,
                decimal_separator=decimal_separator,
                line_no=line_no,
                col=debit_col,
            )
        )
        if raw_debit
        else Decimal("0")
    )
    credit_dec = (
        abs(
            _parse_decimal(
                raw_credit,
                decimal_separator=decimal_separator,
                line_no=line_no,
                col=credit_col,
            )
        )
        if raw_credit
        else Decimal("0")
    )
    if debit_dec > 0 and credit_dec > 0:
        return debit_dec - credit_dec
    if credit_dec > 0:
        return -credit_dec
    return debit_dec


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
    inferred_order: str | None,
    decimal_separator: DecimalSeparator,
    line_no: int,
) -> Transaction:
    date_col, date_raw = _pick_with_col(row, _DATE_KEYS)
    posted_date = _parse_date(
        date_raw,
        date_format=date_format,
        inferred_order=inferred_order,
        line_no=line_no,
        col=date_col,
    )
    payee = clean_text(_pick(row, _PAYEE_KEYS))
    narration = clean_text(_pick(row, _NARRATION_KEYS)) or payee
    amount = _resolve_amount(
        row,
        amount_sign,
        decimal_separator=decimal_separator,
        line_no=line_no,
    )
    account = clean_text(_pick(row, _ACCOUNT_KEYS)) or default_account
    currency = (_pick(row, _CURRENCY_KEYS) or default_currency).upper()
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


def load_csv_transactions(
    path: Path,
    *,
    amount_sign: AmountSign = "outflow_positive",
    default_account: str = "CSV:Default",
    default_currency: str = "USD",
    date_format: str | None = None,
    decimal_separator: DecimalSeparator | None = None,
) -> list[Transaction]:
    """Parse transactions from a bounded CSV export file without silent misreads."""
    normalized_fmt = _validate_format_options(date_format, decimal_separator)
    text = read_bounded_text(path).lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    rows: list[tuple[int, dict[str, str]]] = []
    for raw_row in reader:
        normalized = {
            k.lstrip("\ufeff").strip().lower().replace(" ", "_"): (v if v is not None else "")
            for k, v in raw_row.items()
            if k is not None
        }
        if not any(v.strip() for v in normalized.values()):
            continue
        rows.append((reader.line_num, normalized))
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
            amount_sign=amount_sign,
            default_account=default_account,
            default_currency=default_currency,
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
        amount_sign: AmountSign = "outflow_positive",
        default_account: str = "CSV:Default",
        default_currency: str = "USD",
        date_format: str | None = None,
        decimal_separator: DecimalSeparator | None = None,
    ) -> None:
        normalized_fmt = _validate_format_options(date_format, decimal_separator)
        self.path = path
        self.amount_sign = amount_sign
        self.default_account = default_account
        self.default_currency = default_currency
        self.date_format = normalized_fmt
        self.decimal_separator = decimal_separator

    def load_transactions(self) -> list[Transaction]:
        """Load normalized transactions from the configured CSV file."""
        return load_csv_transactions(
            self.path,
            amount_sign=self.amount_sign,
            default_account=self.default_account,
            default_currency=self.default_currency,
            date_format=self.date_format,
            decimal_separator=self.decimal_separator,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """CSV exports are immutable; verdicts persist in state.yaml instead."""
        return False
