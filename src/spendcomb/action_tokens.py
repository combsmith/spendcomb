"""Signed, expiring, single-use Home Assistant action tokens (Ring 0, stdlib only)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Literal

ActionVerdict = Literal["legit", "fraud", "cancel"]
ActionStatus = Literal["valid", "expired", "already_used", "unknown"]

ACTION_PREFIX = "SPENDCOMB_"
TOKEN_TTL_DAYS = 14
DEFAULT_PENDING_TTL_DAYS = 90
TOKEN_LEN = 26
_TOKEN_VERSION = 1

_VERDICT_MAP: dict[str, ActionVerdict] = {
    "LEGIT": "legit",
    "FRAUD": "fraud",
    "CANCEL": "cancel",
}
_UTC_Z_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
ACTION_ID_RE = re.compile(r"^SPENDCOMB_(LEGIT|FRAUD|CANCEL)_([A-Z2-7]{26})\Z")


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


def _validate_clean_identifier(value: str, field_name: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or _has_control_chars(value)
    ):
        raise ValueError(
            f"{field_name} must be a non-empty string without outer whitespace or control chars"
        )


@dataclass(frozen=True)
class PendingActionRecord:
    """Non-secret metadata for an issued Home Assistant action button set.

    Never stores the signing secret, raw action token, account, merchant, tx_id, or path.
    ``event_date`` is the transaction date shown in the push; it binds verdicts to that event
    even when a later same-priced renewal reuses the same (date-free) alert_key.
    """

    alert_key: str
    notifier: str
    issued_at: datetime.datetime
    expires_at: datetime.datetime
    used_at: datetime.datetime | None = None
    event_date: datetime.date | None = None

    def __post_init__(self) -> None:
        _validate_clean_identifier(self.alert_key, "PendingActionRecord.alert_key")
        _validate_clean_identifier(self.notifier, "PendingActionRecord.notifier")
        issued = normalize_utc(self.issued_at)
        expires = normalize_utc(self.expires_at)
        if expires <= issued:
            raise ValueError("PendingActionRecord.expires_at must be after issued_at")
        used = normalize_utc(self.used_at) if self.used_at is not None else None
        if used is not None and used < issued:
            raise ValueError("PendingActionRecord.used_at must not precede issued_at")
        object.__setattr__(self, "issued_at", issued)
        object.__setattr__(self, "expires_at", expires)
        object.__setattr__(self, "used_at", used)


@dataclass(frozen=True)
class ActionVerification:
    """Result of verifying an untrusted action ID against pending records."""

    status: ActionStatus
    alert_key: str | None = None
    notifier: str | None = None
    verdict: ActionVerdict | None = None
    record: PendingActionRecord | None = None


def normalize_utc(dt: datetime.datetime) -> datetime.datetime:
    """Require a timezone-aware datetime, convert to UTC, and truncate to whole seconds."""
    if not isinstance(dt, datetime.datetime) or dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Action token timestamps must be timezone-aware datetimes")
    return dt.astimezone(datetime.UTC).replace(microsecond=0)


def format_utc_z(dt: datetime.datetime) -> str:
    """Format a timezone-aware datetime as canonical UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)."""
    return normalize_utc(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_z(raw: str) -> datetime.datetime:
    """Parse a strict canonical UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)."""
    if not isinstance(raw, str) or not _UTC_Z_RE.fullmatch(raw):
        raise ValueError("Expected UTC ISO-8601 timestamp YYYY-MM-DDTHH:MM:SSZ")
    return datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)


def looks_like_spendcomb_action(text: str) -> bool:
    """Return True if an inbox item starts with the SpendComb action prefix."""
    return isinstance(text, str) and text.startswith(ACTION_PREFIX)


def compute_action_token(
    secret: str,
    *,
    notifier: str,
    alert_key: str,
    verdict: ActionVerdict,
    issued_at: datetime.datetime,
) -> str:
    """Compute the 26-char unpadded RFC 4648 base32 HMAC-SHA256 token for one button."""
    if not isinstance(secret, str) or not secret.strip() or _has_control_chars(secret):
        raise ValueError("Action signing secret must be non-empty without control chars")
    _validate_clean_identifier(notifier, "Notifier name")
    _validate_clean_identifier(alert_key, "alert_key")
    if not isinstance(verdict, str) or verdict not in ("legit", "fraud", "cancel"):
        raise ValueError("verdict must be one of 'legit', 'fraud', or 'cancel'")
    verdict_upper = verdict.upper()
    payload = json.dumps(
        [_TOKEN_VERSION, notifier, alert_key, verdict_upper, format_utc_z(issued_at)],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=")[:TOKEN_LEN]


def issue_action_ids(
    *,
    secret: str,
    notifier: str,
    alert_key: str,
    verdicts: Sequence[ActionVerdict],
    issued_at: datetime.datetime,
    ttl_days: int = TOKEN_TTL_DAYS,
    event_date: datetime.date | None = None,
) -> tuple[dict[ActionVerdict, str], PendingActionRecord]:
    """Issue signed button action IDs and the token-free PendingActionRecord."""
    if not verdicts:
        raise ValueError("At least one verdict button must be issued")
    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int) or ttl_days <= 0:
        raise ValueError("ttl_days must be a positive integer")
    issued_utc = normalize_utc(issued_at)
    expires_utc = issued_utc + datetime.timedelta(days=ttl_days)
    action_ids: dict[ActionVerdict, str] = {}
    for verdict in verdicts:
        token = compute_action_token(
            secret,
            notifier=notifier,
            alert_key=alert_key,
            verdict=verdict,
            issued_at=issued_utc,
        )
        action_ids[verdict] = f"{ACTION_PREFIX}{verdict.upper()}_{token}"
    record = PendingActionRecord(
        alert_key=alert_key,
        notifier=notifier,
        issued_at=issued_utc,
        expires_at=expires_utc,
        used_at=None,
        event_date=event_date,
    )
    return action_ids, record


def verify_action_id(
    action_id: str,
    *,
    secret: str,
    pending_actions: Sequence[PendingActionRecord],
    now: datetime.datetime,
    notifier: str | None = None,
) -> ActionVerification:
    """Verify an untrusted action ID using constant-time HMAC comparison across records."""
    now_utc = normalize_utc(now)
    if (
        not isinstance(secret, str)
        or not secret.strip()
        or _has_control_chars(secret)
        or not isinstance(action_id, str)
    ):
        return ActionVerification(status="unknown")
    match = ACTION_ID_RE.fullmatch(action_id)
    if match is None:
        return ActionVerification(status="unknown")
    verdict = _VERDICT_MAP[match.group(1)]
    presented_token = match.group(2)

    matched_records: list[PendingActionRecord] = []
    for rec in pending_actions:
        if notifier is not None and rec.notifier != notifier:
            continue
        expected_token = compute_action_token(
            secret,
            notifier=rec.notifier,
            alert_key=rec.alert_key,
            verdict=verdict,
            issued_at=rec.issued_at,
        )
        if hmac.compare_digest(presented_token, expected_token):
            matched_records.append(rec)

    if not matched_records:
        return ActionVerification(status="unknown")
    for rec in matched_records:
        if rec.used_at is not None:
            return ActionVerification(
                status="already_used",
                alert_key=rec.alert_key,
                notifier=rec.notifier,
                verdict=verdict,
                record=rec,
            )
    for rec in matched_records:
        if now_utc >= rec.expires_at:
            return ActionVerification(
                status="expired",
                alert_key=rec.alert_key,
                notifier=rec.notifier,
                verdict=verdict,
                record=rec,
            )
    for rec in matched_records:
        if now_utc >= rec.issued_at:
            return ActionVerification(
                status="valid",
                alert_key=rec.alert_key,
                notifier=rec.notifier,
                verdict=verdict,
                record=rec,
            )
    return ActionVerification(status="unknown")


def mark_action_used(
    pending_actions: Sequence[PendingActionRecord],
    *,
    notifier: str,
    alert_key: str,
    used_at: datetime.datetime,
) -> tuple[list[PendingActionRecord], int]:
    """Burn every pending record for (notifier, alert_key) so sibling buttons cannot replay."""
    used_utc = normalize_utc(used_at)
    updated: list[PendingActionRecord] = []
    burned = 0
    for rec in pending_actions:
        if rec.notifier == notifier and rec.alert_key == alert_key and rec.used_at is None:
            updated.append(replace(rec, used_at=used_utc))
            burned += 1
        else:
            updated.append(rec)
    return updated, burned


def prune_pending_actions(
    pending_actions: Sequence[PendingActionRecord],
    *,
    now: datetime.datetime,
    ttl_days: int = DEFAULT_PENDING_TTL_DAYS,
) -> list[PendingActionRecord]:
    """Keep active records and retain used/expired records for ttl_days so late taps resolve."""
    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int) or ttl_days < 0:
        raise ValueError("ttl_days must be a non-negative integer")
    now_utc = normalize_utc(now)
    cutoff = datetime.timedelta(days=ttl_days)
    kept: list[PendingActionRecord] = []
    for rec in pending_actions:
        if rec.used_at is not None:
            if (now_utc - rec.used_at) <= cutoff:
                kept.append(rec)
        elif now_utc < rec.expires_at or (now_utc - rec.expires_at) <= cutoff:
            kept.append(rec)
    return kept
