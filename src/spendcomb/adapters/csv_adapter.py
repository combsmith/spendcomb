"""CSV export adapter with flexible column aliases and collision-safe fallback IDs."""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

from spendcomb._safe_io import read_bounded_text
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import clean_text

AmountSign = Literal["outflow_positive", "outflow_negative"]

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


def _pick(row: dict[str, str], keys: tuple[str, ...]) -> str:
    for key in keys:
        if key in row and row[key] != "":
            return row[key].strip()
    return ""


def _parse_date(raw: str) -> datetime.date:
    token = raw.strip()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y"):
        try:
            return datetime.datetime.strptime(token, fmt).date()
        except ValueError:
            continue
    return datetime.date.fromisoformat(token[:10])


def _parse_decimal(raw: str) -> Decimal:
    cleaned = raw.strip().replace(",", "").replace("$", "")
    if cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = f"-{cleaned[1:-1]}"
    try:
        val = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ConfigurationError(f"Invalid CSV decimal amount: {raw!r}") from exc
    if not val.is_finite():
        raise ConfigurationError(f"CSV decimal amount must be finite: {raw!r}")
    return val


def _resolve_amount(row: dict[str, str], amount_sign: AmountSign) -> Decimal:
    raw_amt = _pick(row, _AMOUNT_KEYS)
    if raw_amt:
        value = _parse_decimal(raw_amt)
        return -value if amount_sign == "outflow_negative" else value
    raw_debit = _pick(row, _DEBIT_KEYS)
    raw_credit = _pick(row, _CREDIT_KEYS)
    if not raw_debit and not raw_credit:
        raise ConfigurationError(f"CSV row missing amount/debit/credit columns: {row!r}")
    debit_dec = abs(_parse_decimal(raw_debit)) if raw_debit else Decimal("0")
    credit_dec = abs(_parse_decimal(raw_credit)) if raw_credit else Decimal("0")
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
) -> Transaction:
    posted_date = _parse_date(_pick(row, _DATE_KEYS))
    payee = clean_text(_pick(row, _PAYEE_KEYS))
    narration = clean_text(_pick(row, _NARRATION_KEYS)) or payee
    amount = _resolve_amount(row, amount_sign)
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
) -> list[Transaction]:
    """Parse transactions from a bounded CSV export file."""
    text = read_bounded_text(path).lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    seen_ids: dict[str, int] = {}
    out: list[Transaction] = []
    for raw_row in reader:
        normalized = {
            k.lstrip("\ufeff").strip().lower().replace(" ", "_"): (v if v is not None else "")
            for k, v in raw_row.items()
            if k is not None
        }
        if not any(v.strip() for v in normalized.values()):
            continue
        out.append(
            _row_to_transaction(
                normalized,
                amount_sign=amount_sign,
                default_account=default_account,
                default_currency=default_currency,
                seen_ids=seen_ids,
            )
        )
    return out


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
    ) -> None:
        self.path = path
        self.amount_sign = amount_sign
        self.default_account = default_account
        self.default_currency = default_currency

    def load_transactions(self) -> list[Transaction]:
        """Load normalized transactions from the configured CSV file."""
        return load_csv_transactions(
            self.path,
            amount_sign=self.amount_sign,
            default_account=self.default_account,
            default_currency=self.default_currency,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """CSV exports are immutable; verdicts persist in state.yaml instead."""
        return False
