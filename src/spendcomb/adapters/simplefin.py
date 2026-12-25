"""SimpleFIN Bridge adapter supporting local JSON snapshots and SSRF-safe HTTPS fetch."""

from __future__ import annotations

import datetime
import json
import os
import urllib.parse
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import (
    build_safe_opener,
    extract_basic_auth_from_url,
    read_bounded_response,
    read_bounded_text,
    redact_url,
    resolve_pinned_address,
    validate_endpoint_url,
)
from spendcomb.exceptions import ConfigurationError, SpendCombError
from spendcomb.models import Transaction, TxStatus, VerdictRecord
from spendcomb.sanitizers import clean_text


def _parse_simplefin_date(item: dict[str, Any]) -> tuple[datetime.date, TxStatus]:
    posted_ts = int(item.get("posted") or 0)
    if posted_ts > 0:
        return datetime.datetime.fromtimestamp(posted_ts, tz=datetime.UTC).date(), "posted"
    transacted_ts = int(item.get("transacted") or item.get("transacted_date") or 0)
    if transacted_ts > 0:
        return datetime.datetime.fromtimestamp(transacted_ts, tz=datetime.UTC).date(), "pending"
    raise ConfigurationError(f"SimpleFIN transaction missing posted/transacted_date: {item!r}")


def _parse_account_transactions(acct: dict[str, Any]) -> list[Transaction]:
    account = clean_text(str(acct.get("name") or acct.get("id") or "SimpleFIN:Default"))
    currency = str(acct.get("currency") or "USD").upper()
    out: list[Transaction] = []
    for item in acct.get("transactions", []):
        if not isinstance(item, dict):
            continue
        posted_date, status = _parse_simplefin_date(item)
        # SimpleFIN convention: negative string decimal is an outflow/debit.
        amount = -Decimal(str(item["amount"]))
        payee = clean_text(str(item.get("payee") or item.get("description") or ""))
        narration = clean_text(str(item.get("description") or item.get("memo") or payee))
        out.append(
            Transaction(
                tx_id=f"sfin-{item['id']}",
                posted_date=posted_date,
                account=account,
                payee=payee or narration or "Unknown",
                narration=narration,
                amount=amount,
                currency=currency,
                status=status,
                adapter="simplefin",
            )
        )
    return out


def parse_simplefin_payload(payload: dict[str, Any]) -> list[Transaction]:
    """Parse SimpleFIN /accounts JSON into canonical Transactions."""
    if not isinstance(payload, dict) or not isinstance(payload.get("accounts"), list):
        raise ConfigurationError("SimpleFIN JSON must contain an 'accounts' array")
    out: list[Transaction] = []
    for acct in payload["accounts"]:
        if isinstance(acct, dict):
            out.extend(_parse_account_transactions(acct))
    return out


def _ensure_accounts_path(clean_url: str) -> str:
    parsed = urllib.parse.urlsplit(clean_url)
    path = parsed.path.rstrip("/")
    if not path.endswith("/accounts"):
        path = f"{path}/accounts"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


def fetch_simplefin_payload(
    access_url: str,
    *,
    allow_local_targets: bool = False,
    timeout: int = 30,
) -> dict[str, Any]:
    """Fetch SimpleFIN /accounts JSON stripping user:pass@ into an Authorization header."""
    stripped_url, auth_header = extract_basic_auth_from_url(access_url)
    clean_url = _ensure_accounts_path(stripped_url)
    validate_endpoint_url(clean_url, allow_local_targets=allow_local_targets)
    pinned = resolve_pinned_address(clean_url, allow_local_targets=allow_local_targets)
    headers = {"Accept": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header
    req = urllib.request.Request(clean_url, headers=headers, method="GET")  # noqa: S310
    opener = build_safe_opener(allow_local_targets=allow_local_targets, pinned_address=pinned)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = read_bounded_response(resp)
        data = json.loads(raw.decode("utf-8"))
    except SpendCombError:
        raise
    except Exception as exc:
        raise ConfigurationError(
            f"SimpleFIN fetch failed for {redact_url(access_url)}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ConfigurationError("SimpleFIN response must be a JSON object")
    return data


def load_simplefin_transactions(
    source: Path | str,
    *,
    allow_local_targets: bool = False,
) -> list[Transaction]:
    """Load SimpleFIN transactions from a local JSON file or Access URL."""
    if isinstance(source, Path) or not str(source).startswith(("https://", "http://")):
        payload = json.loads(read_bounded_text(Path(source)))
    else:
        payload = fetch_simplefin_payload(str(source), allow_local_targets=allow_local_targets)
    return parse_simplefin_payload(payload)


class SimpleFinAdapter:
    """Read-only LedgerAdapter for SimpleFIN Bridge JSON or live Access URL."""

    name = "simplefin"

    def __init__(
        self,
        source: Path | str | None = None,
        *,
        allow_local_targets: bool = False,
    ) -> None:
        env_url = os.environ.get("SIMPLEFIN_ACCESS_URL")
        if source is None and not env_url:
            raise ConfigurationError("Provide a SimpleFIN JSON path or set SIMPLEFIN_ACCESS_URL")
        self.source: Path | str = source if source is not None else str(env_url)
        self.allow_local_targets = allow_local_targets

    def load_transactions(self) -> list[Transaction]:
        """Fetch or read and normalize SimpleFIN transactions."""
        return load_simplefin_transactions(
            self.source,
            allow_local_targets=self.allow_local_targets,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """SimpleFIN is read-only; verdicts persist in state.yaml instead."""
        return False
