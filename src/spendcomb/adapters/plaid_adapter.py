"""Plaid JSON adapter supporting /transactions/sync and materialized snapshots."""

from __future__ import annotations

import datetime
import hashlib
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import read_bounded_text
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.normalize import reconcile_transactions
from spendcomb.sanitizers import clean_text


def _build_account_map(payload: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for acct in payload.get("accounts", []):
        if not isinstance(acct, dict):
            continue
        acct_id = str(acct.get("account_id") or acct.get("id") or "")
        if not acct_id:
            continue
        name = acct.get("name") or acct.get("official_name") or acct_id
        mapping[acct_id] = clean_text(str(name))
    return mapping


def _item_to_transaction(
    item: dict[str, Any],
    account_map: dict[str, str],
    seen_fallbacks: dict[str, int],
) -> Transaction:
    raw_date = str(item.get("date") or item.get("posted_date") or "")
    posted_date = datetime.date.fromisoformat(raw_date[:10])
    acct_id = str(item.get("account_id") or item.get("account") or "Plaid:Default")
    account = account_map.get(acct_id, acct_id)
    payee = clean_text(
        str(item.get("merchant_name") or item.get("name") or item.get("payee") or "")
    )
    narration = clean_text(str(item.get("name") or item.get("narration") or payee))
    # Plaid convention: positive amount is outflow/debit; negative is inflow/refund.
    amount = Decimal(str(item["amount"]))
    currency = str(item.get("iso_currency_code") or item.get("currency") or "USD").upper()
    raw_id = str(item.get("transaction_id") or item.get("id") or "").strip()
    if raw_id:
        tx_id = raw_id
    else:
        digest = hashlib.sha256(
            f"{posted_date.isoformat()}|{account}|{currency}|{amount}|{payee}|{narration}".encode()
        ).hexdigest()[:16]
        base_id = f"plaid-{digest}"
        count = seen_fallbacks.get(base_id, 0)
        seen_fallbacks[base_id] = count + 1
        tx_id = base_id if count == 0 else f"{base_id}-{count}"
    status: TxStatus = "pending" if item.get("pending") is True else "posted"
    pending_id_raw = item.get("pending_transaction_id")
    pending_tx_id = str(pending_id_raw) if pending_id_raw else None
    return Transaction(
        tx_id=tx_id,
        posted_date=posted_date,
        account=account,
        payee=payee or narration or "Unknown",
        narration=narration,
        amount=amount,
        currency=currency,
        status=status,
        adapter="plaid",
        pending_tx_id=pending_tx_id,
    )


def _extract_removed_ids(raw_removed: list[Any]) -> frozenset[str]:
    removed: set[str] = set()
    for rem in raw_removed:
        if isinstance(rem, dict) and rem.get("transaction_id"):
            removed.add(str(rem["transaction_id"]))
        elif isinstance(rem, str):
            removed.add(rem)
    return frozenset(removed)


def parse_plaid_payload(payload: dict[str, Any]) -> tuple[list[Transaction], frozenset[str]]:
    """Parse either /transactions/sync or materialized {accounts, transactions} JSON."""
    if not isinstance(payload, dict):
        raise ConfigurationError("Plaid JSON root must be an object")
    account_map = _build_account_map(payload)
    if any(k in payload for k in ("added", "modified", "removed")):
        raw_items = [
            x for key in ("added", "modified") for x in payload.get(key, []) if isinstance(x, dict)
        ]
        removed_ids = _extract_removed_ids(payload.get("removed", []))
    elif "transactions" in payload:
        raw_items = [x for x in payload.get("transactions", []) if isinstance(x, dict)]
        removed_ids = frozenset()
    else:
        raise ConfigurationError("Unrecognized Plaid JSON schema")

    # Apply modified overrides over added records sharing transaction_id.
    dedup: dict[str, Transaction] = {}
    seen_fallbacks: dict[str, int] = {}
    for item in raw_items:
        tx = _item_to_transaction(item, account_map, seen_fallbacks)
        dedup[tx.tx_id] = tx
    return list(dedup.values()), removed_ids


def load_plaid_raw(path: Path) -> tuple[list[Transaction], frozenset[str]]:
    """Load raw deduplicated Plaid transactions plus removed_ids for single-pass scan."""
    try:
        payload = json.loads(read_bounded_text(path))
    except (json.JSONDecodeError, OSError) as exc:
        raise ConfigurationError(f"Invalid Plaid JSON file {path}: {exc}") from exc
    return parse_plaid_payload(payload)


def load_plaid_transactions(
    path: Path,
    *,
    pending_window_days: int = 4,
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
) -> list[Transaction]:
    """Load and reconcile transactions from a Plaid JSON file."""
    txs, removed = load_plaid_raw(path)
    return list(
        reconcile_transactions(
            txs,
            removed_ids=removed,
            pending_window_days=pending_window_days,
            account_aliases=account_aliases,
            merchant_aliases=merchant_aliases,
        ).transactions
    )


class PlaidAdapter:
    """Read-only LedgerAdapter wrapping a Plaid sync or materialized JSON export."""

    name = "plaid"

    def __init__(
        self,
        path: Path,
        *,
        pending_window_days: int = 4,
        account_aliases: dict[str, str] | None = None,
        merchant_aliases: dict[str, str] | None = None,
    ) -> None:
        self.path = path
        self.pending_window_days = pending_window_days
        self.account_aliases = account_aliases
        self.merchant_aliases = merchant_aliases

    def load_transactions(self) -> list[Transaction]:
        """Load reconciled transactions from the Plaid JSON snapshot."""
        return load_plaid_transactions(
            self.path,
            pending_window_days=self.pending_window_days,
            account_aliases=self.account_aliases,
            merchant_aliases=self.merchant_aliases,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Plaid snapshots are read-only; verdicts persist in state.yaml instead."""
        return False
