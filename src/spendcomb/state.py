"""Portable state.yaml store preserving expected_refund across cancel verdicts."""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, cast

import yaml

from spendcomb._safe_io import PinnedDir, load_bounded_yaml
from spendcomb.exceptions import (
    AmbiguousTransactionError,
    ConfigurationError,
    SubscriptionConflictError,
    TransactionNotFoundError,
)
from spendcomb.models import (
    CadenceType,
    SubscriptionRule,
    SubStatus,
    Transaction,
    VerdictRecord,
    VerdictType,
)
from spendcomb.normalize import merchant_pattern_matches, normalize_account, normalize_merchant
from spendcomb.sanitizers import validate_iso_date


def tx_fingerprint(
    account: str,
    currency: str,
    posted_date: datetime.date,
    amount: Decimal,
    merchant_key: str,
) -> str:
    """Build deterministic SHA-256 fallback fingerprint for verdict matching."""
    raw = f"{account}|{currency.upper()}|{posted_date.isoformat()}|{amount}|{merchant_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def tx_candidate_fingerprints(
    tx: Transaction,
    *,
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
    subscriptions: Sequence[SubscriptionRule] = (),
) -> tuple[str, str, str, frozenset[str]]:
    """Return canonical account, merchant key, primary fingerprint, and all finding variants."""
    canonical_acct = normalize_account(tx.account, account_aliases)
    canonical_mkey = normalize_merchant(tx.payee, tx.narration, merchant_aliases or {})
    canonical_fp = tx_fingerprint(
        canonical_acct, tx.currency, tx.posted_date, tx.amount, canonical_mkey
    )
    candidates = {
        canonical_fp,
        tx_fingerprint(canonical_acct, tx.currency, tx.posted_date, tx.amount, "dormant_account"),
    }
    for sub in subscriptions:
        if (
            sub.account == canonical_acct
            and sub.currency == tx.currency
            and merchant_pattern_matches(sub.merchant_match, canonical_mkey)
        ):
            candidates.add(
                tx_fingerprint(canonical_acct, tx.currency, tx.posted_date, tx.amount, sub.slug)
            )
    return canonical_acct, canonical_mkey, canonical_fp, frozenset(candidates)


def resolve_target_transaction(
    transactions: Sequence[Transaction],
    *,
    tx_id: str,
    supplied_fp: str = "",
    account_aliases: dict[str, str] | None = None,
    merchant_aliases: dict[str, str] | None = None,
    subscriptions: Sequence[SubscriptionRule] = (),
) -> tuple[str, str, Transaction]:
    """Resolve exact tx_id first, else require an unambiguous finding fingerprint match."""
    fp_matches: list[tuple[str, str, Transaction]] = []
    for tx in transactions:
        _, canonical_mkey, canonical_fp, candidates = tx_candidate_fingerprints(
            tx,
            account_aliases=account_aliases,
            merchant_aliases=merchant_aliases,
            subscriptions=subscriptions,
        )
        if tx.tx_id == tx_id:
            return canonical_fp, canonical_mkey, tx
        if not supplied_fp:
            continue
        if supplied_fp in candidates:
            fp_matches.append((canonical_fp, canonical_mkey, tx))
    if len(fp_matches) == 1:
        return fp_matches[0]
    if len(fp_matches) > 1:
        raise AmbiguousTransactionError(
            "Ambiguous transaction fingerprint matches multiple transactions"
        )
    raise TransactionNotFoundError("Transaction not found in target dataset")


def _parse_date(val: Any) -> datetime.date | None:
    if val is None or val == "":
        return None
    if isinstance(val, (datetime.datetime, bool)):
        raise ConfigurationError(f"Expected ISO date, got {type(val).__name__}: {val!r}")
    if isinstance(val, datetime.date):
        return val
    try:
        return datetime.date.fromisoformat(validate_iso_date(str(val)))
    except ValueError as exc:
        raise ConfigurationError(f"Invalid ISO date in state file: {val!r}") from exc


def _parse_subscription(item: Any) -> SubscriptionRule:
    if not isinstance(item, dict):
        raise ConfigurationError("Subscription entry in state file must be a mapping")
    slug = str(item["slug"])
    try:
        expected_refund = (
            Decimal(str(item["expected_refund"]))
            if item.get("expected_refund") is not None
            else None
        )
        return SubscriptionRule(
            slug=slug,
            merchant_match=str(item["merchant_match"]),
            account=str(item["account"]),
            currency=str(item["currency"]),
            cadence=cast(CadenceType, str(item["cadence"])),
            expected_amount=Decimal(str(item["expected_amount"])),
            status=cast(
                SubStatus,
                "active" if item.get("status") is None else str(item.get("status")),
            ),
            canceled_at=_parse_date(item.get("canceled_at")),
            expected_refund=expected_refund,
            refund_due_by=_parse_date(item.get("refund_due_by")),
            refund_cleared_at=_parse_date(item.get("refund_cleared_at")),
            refund_requested_at=_parse_date(item.get("refund_requested_at")),
        )
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ConfigurationError(
            f"Invalid subscription rule {slug!r} in state file: {exc}"
        ) from exc


def _dump_subscription(
    sub: SubscriptionRule,
    *,
    present_fields: frozenset[str] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "slug": sub.slug,
        "merchant_match": sub.merchant_match,
        "account": sub.account,
        "currency": sub.currency,
        "cadence": sub.cadence,
        "expected_amount": str(sub.expected_amount),
    }
    if present_fields is None or "status" in present_fields:
        out["status"] = sub.status
    out.update(
        {
            "canceled_at": sub.canceled_at.isoformat() if sub.canceled_at else None,
            "expected_refund": str(sub.expected_refund)
            if sub.expected_refund is not None
            else None,
            "refund_due_by": sub.refund_due_by.isoformat() if sub.refund_due_by else None,
            "refund_cleared_at": (
                sub.refund_cleared_at.isoformat() if sub.refund_cleared_at else None
            ),
            "refund_requested_at": (
                sub.refund_requested_at.isoformat() if sub.refund_requested_at else None
            ),
        }
    )
    return out


def relative_state_label(state_path: Path | None, ledger_root: Path) -> str:
    """Format state_path relative to ledger_root when inside it, else basename only."""
    if state_path is None:
        return "state.yaml"
    try:
        return str(state_path.resolve().relative_to(ledger_root.resolve()))
    except ValueError:
        return state_path.name


_MERGE_FIELDS = (
    "merchant_match",
    "account",
    "currency",
    "cadence",
    "expected_amount",
    "status",
    "canceled_at",
    "expected_refund",
    "refund_due_by",
    "refund_cleared_at",
    "refund_requested_at",
)
_REQUIRED_RULE_FIELDS = frozenset(
    {"merchant_match", "account", "currency", "cadence", "expected_amount", "status"}
)


def _infer_present_fields(rule: SubscriptionRule) -> frozenset[str]:
    return frozenset(
        _REQUIRED_RULE_FIELDS | {f for f in _MERGE_FIELDS if getattr(rule, f) is not None}
    )


def _present_fields_from_yaml(item: dict[str, Any]) -> frozenset[str]:
    return frozenset(k for k, v in item.items() if k in _MERGE_FIELDS and v is not None)


def _field_value(rule: SubscriptionRule, field_name: str, *, explicit_status: Any = None) -> Any:
    if field_name == "status":
        return explicit_status if explicit_status is not None else rule.status
    return getattr(rule, field_name)


def _resolve_merged_field(
    slug: str,
    field_name: str,
    state_rule: SubscriptionRule,
    state_present: frozenset[str],
    directive: Any,
    *,
    state_label: str,
) -> tuple[Any, bool]:
    bean_rule = directive.rule
    in_state = field_name in state_present
    in_bean = field_name in directive.present_fields
    if in_state and in_bean:
        s_val = _field_value(state_rule, field_name)
        b_val = _field_value(bean_rule, field_name, explicit_status=directive.explicit_status)
        if s_val != b_val:
            bean_loc = f"{directive.source_file}:{directive.source_line}"
            msg = (
                f"Subscription conflict for {slug!r} field {field_name!r}: "
                f"{state_label}={s_val!r} vs {bean_loc}={b_val!r}"
            )
            raise SubscriptionConflictError(
                msg,
                slug=slug,
                field_name=field_name,
                state_label=state_label,
                state_value=repr(s_val),
                bean_loc=bean_loc,
                bean_value=repr(b_val),
            )
        return b_val, True
    if in_bean:
        return (
            _field_value(bean_rule, field_name, explicit_status=directive.explicit_status),
            True,
        )
    if in_state:
        return _field_value(state_rule, field_name), True
    return ("active" if field_name == "status" else getattr(bean_rule, field_name)), False


def _merge_single_rule(
    slug: str,
    state_rule: SubscriptionRule,
    state_present: frozenset[str],
    directive: Any,
    *,
    state_label: str,
) -> tuple[SubscriptionRule, frozenset[str]]:
    merged: dict[str, Any] = {"slug": slug}
    combined_present: set[str] = set()
    for field_name in _MERGE_FIELDS:
        val, is_present = _resolve_merged_field(
            slug,
            field_name,
            state_rule,
            state_present,
            directive,
            state_label=state_label,
        )
        merged[field_name] = val
        if is_present:
            combined_present.add(field_name)
    return SubscriptionRule(**merged), frozenset(combined_present)


def merge_subscription_rules(
    store: StateStore,
    bean_directives: Sequence[Any],
    *,
    state_label: str = "state.yaml",
) -> StateStore:
    """Return a scan-only StateStore merging state.yaml and subscriptions.bean rules."""
    if not bean_directives:
        return store
    merged_subs = dict(store.subscriptions)
    merged_present = {
        slug: store.subscription_present_fields.get(slug, _infer_present_fields(rule))
        for slug, rule in store.subscriptions.items()
    }
    for directive in bean_directives:
        slug = directive.rule.slug
        if slug not in merged_subs:
            merged_subs[slug] = directive.rule
            merged_present[slug] = directive.present_fields
        else:
            merged_rule, combined_present = _merge_single_rule(
                slug,
                merged_subs[slug],
                merged_present[slug],
                directive,
                state_label=state_label,
            )
            merged_subs[slug] = merged_rule
            merged_present[slug] = combined_present
    return StateStore(
        subscriptions=merged_subs,
        verdicts=dict(store.verdicts),
        subscription_present_fields=merged_present,
    )


class StateStore:
    """In-memory and atomic 0600 YAML persistence for subscriptions and verdicts."""

    def __init__(
        self,
        subscriptions: dict[str, SubscriptionRule] | None = None,
        verdicts: dict[str, VerdictRecord] | None = None,
        subscription_present_fields: dict[str, frozenset[str]] | None = None,
    ) -> None:
        self.subscriptions: dict[str, SubscriptionRule] = dict(subscriptions or {})
        self.verdicts: dict[str, VerdictRecord] = dict(verdicts or {})
        given_present = dict(subscription_present_fields or {})
        self.subscription_present_fields: dict[str, frozenset[str]] = {
            slug: given_present.get(slug, _infer_present_fields(rule))
            for slug, rule in self.subscriptions.items()
        }

    @classmethod
    def load(cls, path: Path) -> StateStore:
        """Load state from path; return empty store when the file does not exist."""
        if not path.exists():
            return cls()
        try:
            data = load_bounded_yaml(path)
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise ConfigurationError(f"Malformed YAML in state file {path}: {exc}") from exc
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ConfigurationError(f"Expected mapping in state file {path}")
        raw_subs = data.get("subscriptions")
        raw_verdicts = data.get("verdicts")
        if raw_subs is None:
            raw_subs = []
        if raw_verdicts is None:
            raw_verdicts = []
        if not isinstance(raw_subs, list) or not isinstance(raw_verdicts, list):
            raise ConfigurationError(
                f"Expected lists for subscriptions/verdicts in state file {path}"
            )
        subs: dict[str, SubscriptionRule] = {}
        present_map: dict[str, frozenset[str]] = {}
        verdicts: dict[str, VerdictRecord] = {}
        try:
            for item in raw_subs:
                sub = _parse_subscription(item)
                subs[sub.slug] = sub
                present_map[sub.slug] = _present_fields_from_yaml(item)
            for item in raw_verdicts:
                if not isinstance(item, dict):
                    raise ConfigurationError("Verdict entry in state file must be a mapping")
                reviewed_at = _parse_date(item["reviewed_at"])
                if reviewed_at is None:
                    raise ConfigurationError("Verdict entry missing reviewed_at")
                rec = VerdictRecord(
                    tx_id=str(item["tx_id"]),
                    fingerprint=str(item["fingerprint"]),
                    verdict=cast(VerdictType, str(item["verdict"])),
                    reviewed_at=reviewed_at,
                    merchant_key=str(item["merchant_key"]) if item.get("merchant_key") else None,
                    note=str(item.get("note", "")),
                )
                verdicts[rec.tx_id] = rec
        except ConfigurationError:
            raise
        except (InvalidOperation, KeyError, ValueError, TypeError) as exc:
            raise ConfigurationError(f"Invalid entry in state file {path}: {exc}") from exc
        return cls(
            subscriptions=subs,
            verdicts=verdicts,
            subscription_present_fields=present_map,
        )

    def _serialize(self) -> str:
        payload = {
            "version": 1,
            "subscriptions": [
                _dump_subscription(s, present_fields=self.subscription_present_fields.get(s.slug))
                for s in self.subscriptions.values()
            ],
            "verdicts": [
                {
                    "tx_id": v.tx_id,
                    "fingerprint": v.fingerprint,
                    "verdict": v.verdict,
                    "reviewed_at": v.reviewed_at.isoformat(),
                    "merchant_key": v.merchant_key,
                    "note": v.note,
                }
                for v in self.verdicts.values()
            ],
        }
        return yaml.safe_dump(payload, sort_keys=False)

    def save(self, path: Path) -> Path:
        """Persist state atomically via PinnedDir with mode 0600."""
        serialized = self._serialize()
        with PinnedDir(path.parent, create=True) as pdir:
            return pdir.write_atomic(path.name, lambda h: h.write(serialized), mode=0o600)

    @contextmanager
    def staged_save(self, path: Path) -> Iterator[Callable[[], Path]]:
        """Write and fsync state to a sibling temp file; commit on callback."""
        serialized = self._serialize()
        with PinnedDir(path.parent, create=True) as pdir:
            tmp_name = pdir._write_temp(path.name, lambda h: h.write(serialized), mode=0o600)
            committed = False

            def _commit() -> Path:
                nonlocal committed
                out = pdir._replace_temp(tmp_name, path.name)
                committed = True
                return out

            try:
                yield _commit
            finally:
                if not committed:
                    pdir._discard(tmp_name)

    def lookup_verdict(self, tx_id: str, fingerprint: str) -> VerdictRecord | None:
        """Find a verdict by exact tx_id or fallback fingerprint."""
        if tx_id in self.verdicts:
            return self.verdicts[tx_id]
        for rec in self.verdicts.values():
            if rec.fingerprint == fingerprint:
                return rec
        return None

    def record_verdict(
        self,
        *,
        tx_id: str,
        fingerprint: str,
        verdict: VerdictType,
        reviewed_at: datetime.date,
        merchant_key: str | None = None,
        subscription_slug: str | None = None,
        canceled_at: datetime.date | None = None,
        note: str = "",
    ) -> VerdictRecord:
        """Record a triage verdict.

        CRITICAL FR-7 / FR-11 invariant: recording a 'cancel' verdict updates
        status='canceled' and canceled_at while permanently preserving any
        expected_refund, refund_due_by, and refund_cleared_at fields unchanged.
        """
        rec = VerdictRecord(
            tx_id=tx_id,
            fingerprint=fingerprint,
            verdict=verdict,
            reviewed_at=reviewed_at,
            merchant_key=merchant_key,
            note=note,
        )
        self.verdicts[tx_id] = rec
        if verdict == "cancel" and subscription_slug is not None:
            existing = self.subscriptions.get(subscription_slug)
            if existing is not None:
                self.subscriptions[subscription_slug] = replace(
                    existing,
                    status="canceled",
                    canceled_at=canceled_at or reviewed_at,
                )
                self.subscription_present_fields[subscription_slug] = (
                    self.subscription_present_fields.get(
                        subscription_slug, _infer_present_fields(existing)
                    )
                    | {"status", "canceled_at"}
                )
        return rec

    def set_refund(
        self,
        slug: str,
        *,
        expected_refund: Decimal,
        refund_due_by: datetime.date,
        requested_at: datetime.date | None = None,
    ) -> SubscriptionRule:
        """Set or update expected_refund and refund_due_by on a tracked subscription."""
        if slug not in self.subscriptions:
            raise ConfigurationError(f"Unknown subscription slug: {slug}")
        existing = self.subscriptions[slug]
        req_date = (
            requested_at.date() if isinstance(requested_at, datetime.datetime) else requested_at
        )
        eff_req = req_date or existing.refund_requested_at or existing.canceled_at
        updated = replace(
            existing,
            expected_refund=expected_refund,
            refund_due_by=refund_due_by,
            refund_cleared_at=None,
            refund_requested_at=eff_req,
        )
        self.subscriptions[slug] = updated
        added = {"expected_refund", "refund_due_by"}
        if eff_req is not None:
            added.add("refund_requested_at")
        self.subscription_present_fields[slug] = (
            self.subscription_present_fields.get(slug, _infer_present_fields(existing))
            - {"refund_cleared_at"}
        ) | added
        return updated

    def clear_refund(self, slug: str, *, cleared_at: datetime.date) -> SubscriptionRule:
        """Explicitly clear an expected refund after receipt or user waiver."""
        if slug not in self.subscriptions:
            raise ConfigurationError(f"Unknown subscription slug: {slug}")
        existing = self.subscriptions[slug]
        updated = replace(existing, refund_cleared_at=cleared_at)
        self.subscriptions[slug] = updated
        self.subscription_present_fields[slug] = self.subscription_present_fields.get(
            slug, _infer_present_fields(existing)
        ) | {"refund_cleared_at"}
        return updated
