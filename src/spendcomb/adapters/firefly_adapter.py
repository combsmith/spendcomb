"""Firefly III JSON snapshot and split-preserving live REST API adapter."""

from __future__ import annotations

import datetime
import json
import re
import urllib.parse
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

from spendcomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    read_bounded_text,
    resolve_pinned_address,
)
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction, VerdictRecord, VerdictType
from spendcomb.sanitizers import clean_text

_MARKER_RE = re.compile(r"\[spendcomb\](.*?)\[/spendcomb\]", re.IGNORECASE | re.DOTALL)
_VERDICT_KV_RE = re.compile(r"\bverdict=([a-z]+)\b", re.IGNORECASE)
_VALID_VERDICTS = frozenset({"legit", "cancel", "fraud", "ignore"})


def _extract_verdict(split: dict[str, Any]) -> VerdictType | None:
    raw_notes = str(split.get("notes") or "")
    matched_verdict: VerdictType | None = None
    for marker in _MARKER_RE.finditer(raw_notes):
        kv = _VERDICT_KV_RE.search(marker.group(1))
        if kv:
            candidate = kv.group(1).lower()
            if candidate in _VALID_VERDICTS:
                matched_verdict = cast(VerdictType, candidate)
    if matched_verdict is not None:
        return matched_verdict
    for tag in split.get("tags") or ():
        tag_str = str(tag).strip().lower()
        if tag_str.startswith("spendcomb:"):
            candidate = tag_str.split(":", 1)[1]
            if candidate in _VALID_VERDICTS:
                return cast(VerdictType, candidate)
    return None


def _is_refund_split(split: dict[str, Any], tx_type: str) -> bool:
    if tx_type == "refund":
        return True
    return tx_type == "deposit" and str(split.get("source_type") or "").lower() == "expense account"


def _split_to_transaction(
    split: dict[str, Any],
    *,
    group_id: str,
    split_index: int,
) -> Transaction | None:
    tx_type = str(split.get("type") or "").lower()
    raw_amt = Decimal(str(split["amount"]))
    if tx_type == "withdrawal":
        amount = abs(raw_amt)
        account = clean_text(str(split.get("source_name") or "Firefly:Asset"))
        payee = clean_text(str(split.get("destination_name") or split.get("description") or ""))
    elif _is_refund_split(split, tx_type):
        amount = -abs(raw_amt)
        account = clean_text(str(split.get("destination_name") or "Firefly:Asset"))
        payee = clean_text(str(split.get("source_name") or split.get("description") or ""))
    else:
        return None
    raw_date = str(split.get("date") or "")
    posted_date = datetime.date.fromisoformat(raw_date[:10])
    stripped_notes = _MARKER_RE.sub("", str(split.get("notes") or "")).strip()
    narration = clean_text(str(split.get("description") or "") or stripped_notes or payee)
    currency = str(split.get("currency_code") or "USD").upper()
    journal_id = str(split.get("transaction_journal_id") or f"{group_id}-{split_index}")
    return Transaction(
        tx_id=journal_id,
        posted_date=posted_date,
        account=account,
        payee=payee or narration or "Unknown",
        narration=narration,
        amount=amount,
        currency=currency,
        status="posted",
        adapter="firefly",
        verdict=_extract_verdict(split),
        external_refs=(("firefly_group_id", group_id),),
    )


def _parse_group(group: dict[str, Any]) -> list[Transaction]:
    group_id = str(group.get("id") or "")
    attrs = group.get("attributes") or {}
    out: list[Transaction] = []
    for idx, split in enumerate(attrs.get("transactions", [])):
        if not isinstance(split, dict):
            continue
        tx = _split_to_transaction(split, group_id=group_id, split_index=idx)
        if tx is not None:
            out.append(tx)
    return out


def parse_firefly_payload(payload: dict[str, Any]) -> list[Transaction]:
    """Parse Firefly III /api/v1/transactions JSON into canonical Transactions."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ConfigurationError("Firefly III JSON must contain a 'data' array")
    out: list[Transaction] = []
    for group in payload["data"]:
        if isinstance(group, dict):
            out.extend(_parse_group(group))
    return out


def load_firefly_transactions(path: Path) -> list[Transaction]:
    """Load transactions from a local Firefly III JSON export."""
    return parse_firefly_payload(json.loads(read_bounded_text(path)))


def _update_spendcomb_note(existing: str | None, verdict_value: str, note: str) -> str:
    body = f"verdict={verdict_value}" + (f" note={clean_text(note)}" if note else "")
    marker = f"[spendcomb]{body}[/spendcomb]"
    text = existing or ""
    if _MARKER_RE.search(text):
        return _MARKER_RE.sub(lambda _: marker, text)
    return f"{text.rstrip()}\n{marker}".lstrip()


class FireflyAdapter:
    """Firefly III adapter supporting local JSON snapshots and split-safe API writeback."""

    name = "firefly"

    def __init__(
        self,
        source: Path | None = None,
        *,
        base_url: str | None = None,
        api_token: str | None = None,
        allow_local_targets: bool = False,
        tx_group_map: dict[str, str] | None = None,
    ) -> None:
        self.source = source
        if base_url is not None:
            cleaned_base = base_url.strip().rstrip("/")
            if "?" in cleaned_base or "#" in cleaned_base:
                raise ConfigurationError("Firefly base_url must not contain query or fragment")
            self.base_url: str | None = cleaned_base
        else:
            self.base_url = None
        if api_token is not None and ("\r" in api_token or "\n" in api_token):
            raise ConfigurationError("Firefly api_token must not contain newlines")
        self.api_token = api_token
        self.allow_local_targets = allow_local_targets
        self.tx_group_map: dict[str, str] = dict(tx_group_map or {})

    def _api_request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self.base_url or not self.api_token:
            raise ConfigurationError("Firefly base_url and api_token are required for API calls")
        url = f"{self.base_url}{endpoint}"
        pinned = resolve_pinned_address(url, allow_local_targets=self.allow_local_targets)
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Accept": "application/json",
        }
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
        opener = build_safe_opener(
            allow_local_targets=self.allow_local_targets,
            pinned_address=pinned,
        )
        with opener.open(req, timeout=30) as resp:
            raw = read_bounded_response(resp)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ConfigurationError("Firefly API response must be a JSON object")
        return data

    def _fetch_all_pages(self) -> list[Transaction]:
        txs: list[Transaction] = []
        page = 1
        max_pages = 200
        while page <= max_pages:
            payload = self._api_request("GET", f"/api/v1/transactions?limit=500&page={page}")
            txs.extend(parse_firefly_payload(payload))
            pagination = ((payload.get("meta") or {}).get("pagination")) or {}
            total_pages = int(pagination.get("total_pages") or 1)
            if page >= total_pages:
                break
            page += 1
        return txs

    def load_transactions(self) -> list[Transaction]:
        """Load transactions from local JSON file or paginated Firefly III REST API."""
        if self.source is not None:
            txs = parse_firefly_payload(json.loads(read_bounded_text(self.source)))
        else:
            txs = self._fetch_all_pages()
        for tx in txs:
            for key, val in tx.external_refs:
                if key == "firefly_group_id":
                    self.tx_group_map[tx.tx_id] = val
        return txs

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Update only the matching split inside its Firefly group preserving siblings."""
        if not write or not self.base_url or not self.api_token:
            return False
        group_id = self.tx_group_map.get(verdict.tx_id)
        if not group_id:
            return False
        encoded_id = urllib.parse.quote(group_id, safe="")
        current = self._api_request("GET", f"/api/v1/transactions/{encoded_id}")
        splits = list(((current.get("data") or {}).get("attributes") or {}).get("transactions", []))
        matched = False
        updated_splits: list[dict[str, Any]] = []
        for idx, split in enumerate(splits):
            copy = dict(split)
            split_id = str(copy.get("transaction_journal_id") or f"{group_id}-{idx}")
            if split_id == verdict.tx_id:
                existing_tags = [
                    t
                    for t in (copy.get("tags") or [])
                    if not str(t).strip().lower().startswith("spendcomb:")
                ]
                existing_tags.append(f"spendcomb:{verdict.verdict}")
                copy["tags"] = existing_tags
                copy["notes"] = _update_spendcomb_note(
                    copy.get("notes"), verdict.verdict, verdict.note
                )
                matched = True
            updated_splits.append(copy)
        if not matched:
            return False
        self._api_request(
            "PUT",
            f"/api/v1/transactions/{encoded_id}",
            {
                "apply_rules": False,
                "fire_webhooks": False,
                "transactions": updated_splits,
            },
        )
        return True
