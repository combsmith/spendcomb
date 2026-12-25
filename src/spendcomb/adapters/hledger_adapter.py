"""hledger adapter parsing `hledger print -O json` with exact Decimal quantities."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import subprocess
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import max_document_bytes, read_bounded_text, reject_symlink_ancestors
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import clean_text

_PAYMENT_PREFIXES = ("assets:", "liabilities:")


def _is_payment_account(account: str) -> bool:
    return account.lower().startswith(_PAYMENT_PREFIXES)


def _is_spend_or_refund_account(account: str) -> bool:
    low = account.lower()
    if low.startswith("expenses:"):
        return True
    return low.startswith("income:") and any(
        tok in low for tok in ("refund", "rebate", "reimburse", "credit")
    )


def _amount_from_hledger(raw_amt: dict[str, Any]) -> tuple[Decimal, str]:
    currency = str(raw_amt.get("acommodity") or "USD").strip().upper()
    qty = raw_amt.get("aquantity") or {}
    if "decimalMantissa" in qty and "decimalPlaces" in qty:
        mantissa = int(qty["decimalMantissa"])
        places = int(qty["decimalPlaces"])
        value = Decimal(mantissa).scaleb(-places)
        return value, currency
    if "amantissa" in qty and "adecimalplaces" in qty:
        mantissa = int(qty["amantissa"])
        places = int(qty["adecimalplaces"])
        value = Decimal(mantissa).scaleb(-places)
        return value, currency
    return Decimal(str(qty.get("floatingPoint", "0"))), currency


def _tx_status(raw_status: Any) -> TxStatus:
    return "pending" if str(raw_status).lower() in ("pending", "!") else "posted"


def _entry_to_transactions(entry: dict[str, Any], seen_ids: dict[str, int]) -> list[Transaction]:
    postings = [p for p in entry.get("tpostings", []) if isinstance(p, dict)]
    if not postings:
        return []
    if not any(_is_spend_or_refund_account(str(p.get("paccount", ""))) for p in postings):
        return []
    posted_date = datetime.date.fromisoformat(str(entry.get("tdate") or "")[:10])
    desc = clean_text(str(entry.get("tdescription") or ""))
    comment = clean_text(str(entry.get("tcomment") or "")) or desc
    status = _tx_status(entry.get("tstatus"))
    grouped: dict[tuple[str, str], Decimal] = {}
    first_idx: dict[tuple[str, str], int] = {}
    spend_total: dict[str, Decimal] = {}
    for p_idx, posting in enumerate(postings):
        account = str(posting.get("paccount", ""))
        is_pay = _is_payment_account(account)
        is_spend = _is_spend_or_refund_account(account)
        if not is_pay and not is_spend:
            continue
        for amt_entry in posting.get("pamount", []):
            if not isinstance(amt_entry, dict) or amt_entry.get("acost") is not None:
                continue
            qty, currency = _amount_from_hledger(amt_entry)
            if is_spend:
                spend_total[currency] = spend_total.get(currency, Decimal("0")) + qty
            if is_pay:
                key = (account, currency)
                # Negative posting on Assets:/Liabilities: is an outflow debit.
                grouped[key] = grouped.get(key, Decimal("0")) + (-qty)
                first_idx.setdefault(key, p_idx)
    has_inflow_by_cur = {cur for (_, cur), amt in grouped.items() if amt < Decimal("0")}
    out: list[Transaction] = []
    for (account, currency), amount in grouped.items():
        if amount == Decimal("0"):
            continue
        cur_spend = spend_total.get(currency, Decimal("0"))
        # Skip take-home paychecks and transfer destination inflows.
        if amount < Decimal("0") and cur_spend >= Decimal("0"):
            continue
        # Fee-bearing transfer: emit only the expense fee instead of principal + fee.
        if (
            amount > Decimal("0")
            and currency in has_inflow_by_cur
            and Decimal("0") < cur_spend < amount
        ):
            amount = cur_spend
        p_idx = first_idx[(account, currency)]
        digest = hashlib.sha256(
            f"{p_idx}|{posted_date.isoformat()}|{account}|{currency}|{amount}|{desc}".encode()
        ).hexdigest()[:16]
        base_id = f"hl-{digest}"
        count = seen_ids.get(base_id, 0)
        seen_ids[base_id] = count + 1
        tx_id = base_id if count == 0 else f"{base_id}-{count}"
        out.append(
            Transaction(
                tx_id=tx_id,
                posted_date=posted_date,
                account=account,
                payee=desc or "Unknown",
                narration=comment or desc,
                amount=amount,
                currency=currency,
                status=status,
                adapter="hledger",
            )
        )
    return out


def parse_hledger_json(payload: Any) -> list[Transaction]:
    """Parse decoded `hledger print -O json` list into canonical Transactions."""
    if not isinstance(payload, list):
        raise ConfigurationError("hledger JSON must be an array of transactions")
    seen_ids: dict[str, int] = {}
    out: list[Transaction] = []
    try:
        for entry in payload:
            if isinstance(entry, dict):
                out.extend(_entry_to_transactions(entry, seen_ids))
    except (ValueError, TypeError) as exc:
        raise ConfigurationError(f"Malformed hledger transaction entry: {exc}") from exc
    return out


def load_hledger_transactions(path: Path) -> list[Transaction]:
    """Load hledger transactions from JSON export or via `hledger` CLI if installed."""
    if "\x00" in str(path) or ".." in path.parts:
        raise ConfigurationError(f"Unsafe hledger path: {path!r}")
    checked = reject_symlink_ancestors(path)
    if checked.suffix.lower() == ".json":
        try:
            return parse_hledger_json(json.loads(read_bounded_text(checked)))
        except (json.JSONDecodeError, OSError) as exc:
            raise ConfigurationError(f"Invalid hledger JSON file {checked}: {exc}") from exc
    if checked.suffix.lower() not in (".journal", ".hledger"):
        raise ConfigurationError(f"Unsupported hledger file extension: {checked.suffix!r}")
    if not checked.is_file() or not checked.is_absolute():
        raise ConfigurationError(f"hledger journal must be an existing regular file: {checked}")
    binary = shutil.which("hledger")
    if binary is None:
        raise ConfigurationError(
            "hledger binary not found; export JSON with `hledger print -O json` first"
        )
    # Pass the journal via LEDGER_FILE so no user-derived value is part of argv.
    resolved = checked
    try:
        res = subprocess.run(  # noqa: S603
            [binary, "print", "-O", "json"],
            env={**os.environ, "LEDGER_FILE": str(resolved)},
            capture_output=True,
            text=False,
            timeout=30,
            check=True,
            shell=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise ConfigurationError(f"hledger invocation failed: {exc}") from exc
    raw_out = res.stdout
    cap = max_document_bytes()
    if len(raw_out) > cap:
        raise InputLimitError(f"hledger output exceeds {cap} bytes (SPENDCOMB_MAX_DOCUMENT_BYTES)")
    try:
        decoded = raw_out.decode("utf-8") if isinstance(raw_out, bytes) else str(raw_out)
        return parse_hledger_json(json.loads(decoded))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"Invalid JSON returned by hledger: {exc}") from exc


class HledgerAdapter:
    """Read-only LedgerAdapter for hledger JSON exports or journals."""

    name = "hledger"

    def __init__(self, path: Path) -> None:
        self.path = path

    def load_transactions(self) -> list[Transaction]:
        """Load canonical transactions from this hledger source."""
        return load_hledger_transactions(self.path)

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """hledger adapter is read-only; verdicts persist in state.yaml instead."""
        return False
