"""Core frozen Decimal data models for SpendComb."""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Literal

TxStatus = Literal["posted", "pending"]
SubStatus = Literal["active", "cancel_pending", "canceled"]
VerdictType = Literal["legit", "cancel", "fraud", "ignore"]
CadenceType = Literal["weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"]
SeverityType = Literal["low", "medium", "high"]

CADENCE_MAX_AGE_DAYS: dict[str, int] = {
    "weekly": 21,
    "biweekly": 35,
    "monthly": 65,
    "quarterly": 190,
    "semiannual": 380,
    "annual": 740,
}


def _require_decimal(value: Decimal, field_name: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, Decimal):
        raise TypeError(f"{field_name} must be Decimal, got {type(value).__name__}")
    if value.is_nan() or value.is_infinite():
        raise ValueError(f"{field_name} must be finite, got {value!r}")
    return value


_MAX_PLAIN_DECIMAL_LEN = 64


def canonical_decimal_str(value: Decimal) -> str:
    """Format a finite Decimal canonically without ambient precision or huge expansion."""
    _require_decimal(value, "value")
    if value == Decimal("0"):
        return "0"
    sign, digits, exp = value.as_tuple()
    if not isinstance(exp, int):
        raise ValueError(f"value must be finite, got {value!r}")
    digits_str = "".join(str(d) for d in digits).lstrip("0")
    if not digits_str:
        return "0"
    stripped = digits_str.rstrip("0")
    eff_exp = exp + (len(digits_str) - len(stripped))
    prefix = "-" if sign else ""
    if eff_exp >= 0 and len(stripped) + eff_exp <= _MAX_PLAIN_DECIMAL_LEN:
        return f"{prefix}{stripped}{'0' * eff_exp}"
    if eff_exp < 0:
        frac_len = -eff_exp
        if max(len(stripped), frac_len + 1) <= _MAX_PLAIN_DECIMAL_LEN:
            if len(stripped) > frac_len:
                split = len(stripped) - frac_len
                return f"{prefix}{stripped[:split]}.{stripped[split:]}"
            return f"{prefix}0.{'0' * (frac_len - len(stripped))}{stripped}"
    adj_exp = eff_exp + len(stripped) - 1
    mantissa = f"{stripped[0]}.{stripped[1:]}" if len(stripped) > 1 else stripped
    return f"{prefix}{mantissa}e{adj_exp:+d}"


def build_alert_key(rule_id: str, subject: str) -> str:
    """Build a stable hashed alert key (`rule_id:<sha256[:24]>`) from rule and subject."""
    payload = f"{rule_id}\x1f{subject}".encode()
    digest = hashlib.sha256(payload).hexdigest()[:24]
    return f"{rule_id}:{digest}"


@dataclass(frozen=True)
class Transaction:
    """Canonical transaction record across all ledger adapters.

    Sign convention:
      - amount > 0: outflow / debit / charge
      - amount < 0: inflow / refund / credit
    """

    tx_id: str
    posted_date: datetime.date
    account: str
    payee: str
    narration: str
    amount: Decimal
    currency: str
    status: TxStatus = "posted"
    adapter: str = "generic"
    pending_tx_id: str | None = None
    reconciled_from_pending_id: str | None = None
    verdict: VerdictType | None = None
    external_refs: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        _require_decimal(self.amount, "amount")
        object.__setattr__(self, "currency", self.currency.strip().upper())
        if not self.currency:
            raise ValueError("currency must be non-empty")


@dataclass(frozen=True)
class SubscriptionRule:
    """Tracked subscription state persisted in state.yaml or subscriptions.bean."""

    slug: str
    merchant_match: str
    account: str
    currency: str
    cadence: CadenceType
    expected_amount: Decimal
    status: SubStatus = "active"
    canceled_at: datetime.date | None = None
    expected_refund: Decimal | None = None
    refund_due_by: datetime.date | None = None
    refund_cleared_at: datetime.date | None = None
    refund_requested_at: datetime.date | None = None

    def __post_init__(self) -> None:
        _require_decimal(self.expected_amount, "expected_amount")
        if self.expected_amount <= Decimal("0"):
            raise ValueError("expected_amount must be > 0")
        object.__setattr__(self, "currency", self.currency.strip().upper())
        if not self.currency:
            raise ValueError("currency must be non-empty")
        if self.expected_refund is not None:
            _require_decimal(self.expected_refund, "expected_refund")
            if self.expected_refund <= Decimal("0"):
                raise ValueError("expected_refund must be > 0")
            if self.refund_due_by is None:
                raise ValueError("refund_due_by is required when expected_refund is set")


@dataclass(frozen=True)
class SubscriptionSeries:
    """Detected recurring charge series for a single (account, currency, merchant)."""

    merchant_key: str
    account: str
    currency: str
    cadence: CadenceType
    median_amount: Decimal
    latest_amount: Decimal
    trailing_12m_total: Decimal
    annualized_run_rate: Decimal
    last_date: datetime.date
    charge_count: int
    amounts: tuple[Decimal, ...] = ()
    dates: tuple[datetime.date, ...] = ()
    tx_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """Structured anomaly or subscription finding emitted by detectors."""

    rule_id: str
    severity: SeverityType
    title: str
    detail: str
    account: str
    currency: str
    amount: Decimal
    event_date: datetime.date
    tx_id: str | None = None
    merchant_key: str | None = None
    score: Decimal | None = None
    delta_amount: Decimal | None = None
    delta_pct: Decimal | None = None
    fingerprint: str | None = None
    alert_key: str | None = None
    subscription_slug: str | None = None
    merchant_pattern: str | None = None
    cadence: CadenceType = "monthly"


@dataclass(frozen=True)
class VerdictRecord:
    """Persisted human triage decision linked by tx_id and fallback fingerprint."""

    tx_id: str
    fingerprint: str
    verdict: VerdictType
    reviewed_at: datetime.date
    merchant_key: str | None = None
    note: str = ""


@dataclass(frozen=True)
class ScanResult:
    """Deterministic output produced by a full SpendComb scan."""

    as_of_date: datetime.date
    transactions_scanned: int
    subscriptions: tuple[SubscriptionSeries, ...] = ()
    findings: tuple[Finding, ...] = ()
    annualized_burn_by_currency: tuple[tuple[str, Decimal], ...] = ()
    trailing_12m_by_currency: tuple[tuple[str, Decimal], ...] = ()
    metadata: dict[str, str] = field(default_factory=dict)
