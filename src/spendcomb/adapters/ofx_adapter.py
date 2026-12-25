"""XXE-safe OFX v1 (SGML) and v2 (XML) adapter using linear-time tag scanning."""

from __future__ import annotations

import datetime
import hashlib
import re
import xml.etree.ElementTree as ET
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import read_bounded_text
from spendcomb.exceptions import InputLimitError
from spendcomb.models import Transaction, VerdictRecord
from spendcomb.sanitizers import clean_text

_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _reject_xml_declarations(text: str) -> None:
    if _FORBIDDEN_DECL_RE.search(text):
        raise InputLimitError("DOCTYPE/ENTITY declarations are forbidden in OFX input")


def _parse_ofx_date(raw: str) -> datetime.date:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if len(digits) < 8:
        raise ValueError(f"Invalid OFX DTPOSTED value: {raw!r}")
    return datetime.date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))


def _build_ofx_tx(
    fields: dict[str, str],
    *,
    account: str,
    currency: str,
    seen_ids: dict[str, int],
) -> Transaction | None:
    raw_date = fields.get("DTPOSTED", "")
    raw_amt = fields.get("TRNAMT", "")
    if not raw_date or not raw_amt:
        return None
    posted_date = _parse_ofx_date(raw_date)
    # OFX convention: negative TRNAMT is a debit outflow; positive is a credit/refund.
    amount = -Decimal(raw_amt.strip())
    payee = clean_text(fields.get("NAME") or fields.get("PAYEE") or "")
    narration = clean_text(fields.get("MEMO") or "") or payee
    raw_id = fields.get("FITID", "").strip()
    if raw_id:
        base_id = f"ofx-{raw_id}"
    else:
        digest = hashlib.sha256(
            f"{posted_date.isoformat()}|{account}|{currency}|{amount}|{payee}".encode()
        ).hexdigest()[:16]
        base_id = f"ofx-{digest}"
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
        status="posted",
        adapter="ofx",
    )


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].upper()


def _extract_xml_account(
    root: ET.Element, default_account: str, default_currency: str
) -> tuple[str, str]:
    account = default_account
    currency = default_currency.upper()

    def _walk(node: ET.Element) -> None:
        nonlocal account, currency
        name = _strip_ns(node.tag)
        if name == "STMTTRN":
            return
        if name == "CURDEF":
            val = (node.text or "").strip()
            if val:
                currency = val.upper()
            return
        if name in ("BANKACCTFROM", "CCACCTFROM", "INVACCTFROM"):
            found = _find_acctid(node)
            if found:
                account = found
            return
        for child in node:
            _walk(child)

    _walk(root)
    if account == default_account:
        # Fallback for flat OFX snippets without *ACCTFROM/*ACCTTO wrappers.
        for child in root:
            if _strip_ns(child.tag) == "ACCTID":
                val = (child.text or "").strip()
                if val:
                    account = f"OFX:{val}"
    return account, currency


_STMT_WRAPPERS = frozenset({"STMTRS", "CCSTMTRS", "INVSTMTRS"})


def _nested_payee_name(payee_elem: ET.Element) -> str:
    for sub in payee_elem:
        text = (sub.text or "").strip()
        if _strip_ns(sub.tag) == "NAME" and text:
            return text
    return ""


def _extract_stmttrn_fields(elem: ET.Element) -> dict[str, str]:
    fields: dict[str, str] = {}
    for child in elem:
        tag = _strip_ns(child.tag)
        if tag == "PAYEE":
            nested = _nested_payee_name(child)
            if nested:
                fields["PAYEE"] = nested
        text_val = (child.text or "").strip()
        if text_val:
            fields[tag] = text_val
    return fields


def _find_acctid(container: ET.Element) -> str | None:
    for leaf in container:
        text = (leaf.text or "").strip()
        if _strip_ns(leaf.tag) == "ACCTID" and text:
            return f"OFX:{text}"
    return None


def _extract_direct_account(
    elem: ET.Element, fallback_acct: str, fallback_cur: str
) -> tuple[str, str]:
    account = fallback_acct
    currency = fallback_cur
    for sub in elem:
        name = _strip_ns(sub.tag)
        val = (sub.text or "").strip()
        if name == "CURDEF" and val:
            currency = val.upper()
        elif name in ("BANKACCTFROM", "CCACCTFROM", "INVACCTFROM"):
            found = _find_acctid(sub)
            if found:
                account = found
    return account, currency


def _collect_stmttrns(
    scope: ET.Element,
    account: str,
    currency: str,
    seen_ids: dict[str, int],
) -> list[Transaction]:
    out: list[Transaction] = []
    for elem in scope.iter():
        if _strip_ns(elem.tag) != "STMTTRN":
            continue
        tx = _build_ofx_tx(
            _extract_stmttrn_fields(elem),
            account=account,
            currency=currency,
            seen_ids=seen_ids,
        )
        if tx is not None:
            out.append(tx)
    return out


def _parse_ofx_xml(text: str, default_account: str, default_currency: str) -> list[Transaction]:
    xml_start = text.find("<OFX")
    if xml_start < 0:
        xml_start = text.find("<ofx")
    root = ET.fromstring(text[xml_start:] if xml_start >= 0 else text)  # noqa: S314
    seen_ids: dict[str, int] = {}
    wrappers = [e for e in root.iter() if _strip_ns(e.tag) in _STMT_WRAPPERS]
    if not wrappers:
        account, currency = _extract_xml_account(root, default_account, default_currency)
        return _collect_stmttrns(root, account, currency, seen_ids)
    out: list[Transaction] = []
    for wrapper in wrappers:
        account, currency = _extract_direct_account(
            wrapper, default_account, default_currency.upper()
        )
        out.extend(_collect_stmttrns(wrapper, account, currency, seen_ids))
    return out


def _scan_sgml_tag_value(text: str, start: int) -> tuple[str, str, int] | None:
    """Linear-time single-tag reader returning (TAG, value, next_index)."""
    lt = text.find("<", start)
    if lt < 0:
        return None
    gt = text.find(">", lt + 1)
    if gt < 0:
        return None
    raw_tag = text[lt + 1 : gt].strip()
    next_lt = text.find("<", gt + 1)
    end = len(text) if next_lt < 0 else next_lt
    value = text[gt + 1 : end].strip()
    return raw_tag.upper(), value, end


def _iter_sgml_tokens(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while True:
        token = _scan_sgml_tag_value(text, pos)
        if token is None:
            return tokens
        tag, val, pos = token
        tokens.append((tag, val))


def _flush_sgml_trn(
    current: dict[str, str],
    account: str,
    currency: str,
    seen_ids: dict[str, int],
    out: list[Transaction],
) -> None:
    tx = _build_ofx_tx(current, account=account, currency=currency, seen_ids=seen_ids)
    if tx is not None:
        out.append(tx)


_ACCT_FROM_TAGS = frozenset({"BANKACCTFROM", "CCACCTFROM", "INVACCTFROM"})
_ACCT_TO_TAGS = frozenset({"BANKACCTTO", "CCACCTTO", "INVACCTTO"})


def _apply_sgml_token(tag: str, val: str, state: dict[str, Any]) -> None:
    if tag in _ACCT_FROM_TAGS:
        state["acct_scope"] = "from"
        return
    if tag in _ACCT_TO_TAGS:
        state["acct_scope"] = "to"
        return
    if tag.startswith("/") and tag[1:] in (_ACCT_FROM_TAGS | _ACCT_TO_TAGS):
        state["acct_scope"] = None
        return
    if tag == "CURDEF" and val and state["current"] is None:
        state["currency"] = val.upper()
        return
    if tag == "ACCTID" and val and state["current"] is None and state["acct_scope"] != "to":
        state["account"] = f"OFX:{val}"
        return
    if tag in _STMT_WRAPPERS or (tag.startswith("/") and tag[1:] in _STMT_WRAPPERS):
        state["acct_scope"] = None
        return
    if tag == "STMTTRN":
        if state["current"] is not None:
            _flush_sgml_trn(
                state["current"], state["account"], state["currency"], state["seen"], state["out"]
            )
        state["current"] = {}
        state["acct_scope"] = None
        return
    current = state["current"]
    if current is None:
        return
    if tag == "/STMTTRN":
        _flush_sgml_trn(current, state["account"], state["currency"], state["seen"], state["out"])
        state["current"] = None
        state["acct_scope"] = None
        return
    if not tag.startswith("/") and val:
        current[tag] = val


def _parse_ofx_sgml(text: str, default_account: str, default_currency: str) -> list[Transaction]:
    state: dict[str, Any] = {
        "account": default_account,
        "currency": default_currency.upper(),
        "current": None,
        "acct_scope": None,
        "seen": {},
        "out": [],
    }
    for tag, val in _iter_sgml_tokens(text):
        _apply_sgml_token(tag, val, state)
    if state["current"] is not None:
        _flush_sgml_trn(
            state["current"], state["account"], state["currency"], state["seen"], state["out"]
        )
    out: list[Transaction] = state["out"]
    return out


def load_ofx_transactions(
    path: Path,
    *,
    default_account: str = "OFX:Default",
    default_currency: str = "USD",
) -> list[Transaction]:
    """Load transactions from an OFX v1 SGML or OFX v2 XML file safely."""
    text = read_bounded_text(path)
    _reject_xml_declarations(text)
    if (
        "<?xml" in text[:200].lower()
        or "</TRNAMT>" in text.upper()
        or "</DTPOSTED>" in text.upper()
    ):
        try:
            return _parse_ofx_xml(text, default_account, default_currency)
        except ET.ParseError:
            return _parse_ofx_sgml(text, default_account, default_currency)
    return _parse_ofx_sgml(text, default_account, default_currency)


class OfxAdapter:
    """Read-only LedgerAdapter for OFX/QFX files."""

    name = "ofx"

    def __init__(
        self,
        path: Path,
        *,
        default_account: str = "OFX:Default",
        default_currency: str = "USD",
    ) -> None:
        self.path = path
        self.default_account = default_account
        self.default_currency = default_currency

    def load_transactions(self) -> list[Transaction]:
        """Parse normalized transactions from this OFX/QFX file."""
        return load_ofx_transactions(
            self.path,
            default_account=self.default_account,
            default_currency=self.default_currency,
        )

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """OFX files are immutable; verdicts persist in state.yaml instead."""
        return False
