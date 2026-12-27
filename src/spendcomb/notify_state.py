"""Separate mode-0600 notify-state.yaml store for alert deduplication."""

from __future__ import annotations

import datetime
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from spendcomb._safe_io import (
    PinnedDir,
    load_bounded_yaml,
    max_document_bytes,
    reject_symlink_ancestors,
)
from spendcomb.action_tokens import (
    PendingActionRecord,
    format_utc_z,
    mark_action_used,
    parse_utc_z,
    prune_pending_actions,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.sanitizers import validate_iso_date

DEFAULT_NOTIFY_TTL_DAYS = 90
_ALLOWED_TOP_KEYS = frozenset({"version", "notifiers", "pending_actions"})
_REQUIRED_PENDING_KEYS = frozenset({"alert_key", "notifier", "issued_at", "expires_at"})
_ALLOWED_PENDING_KEYS = _REQUIRED_PENDING_KEYS | frozenset({"used_at", "event_date"})


def _parse_last_seen(raw: Any, notifier_name: str, key: str) -> datetime.date:
    if isinstance(raw, datetime.datetime) or isinstance(raw, bool):
        raise ConfigurationError(
            f"Invalid last_seen date for notifiers.{notifier_name}.{key} in notify-state file"
        )
    if isinstance(raw, datetime.date):
        return raw
    if isinstance(raw, str):
        try:
            return datetime.date.fromisoformat(validate_iso_date(raw))
        except ValueError as exc:
            raise ConfigurationError(
                f"Invalid last_seen date for notifiers.{notifier_name}.{key} in notify-state file"
            ) from exc
    raise ConfigurationError(
        f"Invalid last_seen value for notifiers.{notifier_name}.{key} in notify-state file"
    )


def _parse_single_bucket(
    name: Any, entries: Any, path: Path
) -> tuple[str, dict[str, datetime.date]]:
    if not isinstance(name, str) or not name.strip():
        raise ConfigurationError(f"Invalid notifier name in notify-state file {path}")
    if not isinstance(entries, dict):
        raise ConfigurationError(f"notify-state entries for {name!r} in {path} must be a mapping")
    parsed_entries: dict[str, datetime.date] = {}
    for alert_key, raw_date in entries.items():
        if not isinstance(alert_key, str) or not alert_key.strip():
            raise ConfigurationError(f"Invalid alert_key under notifier {name!r} in {path}")
        parsed_entries[alert_key] = _parse_last_seen(raw_date, name, alert_key)
    return name, parsed_entries


def _parse_notifier_buckets(raw_notifiers: Any, path: Path) -> dict[str, dict[str, datetime.date]]:
    if not isinstance(raw_notifiers, dict):
        raise ConfigurationError(f"notify-state 'notifiers' in {path} must be a mapping")
    parsed: dict[str, dict[str, datetime.date]] = {}
    for name, entries in raw_notifiers.items():
        clean_name, bucket = _parse_single_bucket(name, entries, path)
        parsed[clean_name] = bucket
    return parsed


def _parse_pending_timestamp(raw: Any, field_name: str, idx: int, path: Path) -> datetime.datetime:
    if isinstance(raw, (bool, datetime.datetime, datetime.date)) or not isinstance(raw, str):
        raise ConfigurationError(
            f"Invalid {field_name} in pending_actions[{idx}] of notify-state file {path}"
        )
    try:
        return parse_utc_z(raw)
    except ValueError as exc:
        raise ConfigurationError(
            f"Invalid {field_name} in pending_actions[{idx}] of notify-state file {path}"
        ) from exc


def _parse_pending_actions(raw_pending: Any, path: Path) -> list[PendingActionRecord]:
    if not isinstance(raw_pending, list):
        raise ConfigurationError(f"notify-state 'pending_actions' in {path} must be a list")
    records: list[PendingActionRecord] = []
    for idx, entry in enumerate(raw_pending):
        if not isinstance(entry, dict):
            raise ConfigurationError(
                f"notify-state pending_actions[{idx}] in {path} must be a mapping"
            )
        keys = set(entry)
        if not _REQUIRED_PENDING_KEYS.issubset(keys) or not keys.issubset(_ALLOWED_PENDING_KEYS):
            raise ConfigurationError(
                f"Invalid keys in pending_actions[{idx}] of notify-state file {path}"
            )
        alert_key = entry["alert_key"]
        notifier = entry["notifier"]
        if (
            not isinstance(alert_key, str)
            or not alert_key.strip()
            or not isinstance(notifier, str)
            or not notifier.strip()
        ):
            raise ConfigurationError(
                f"Invalid alert_key or notifier in pending_actions[{idx}] of {path}"
            )
        issued_at = _parse_pending_timestamp(entry["issued_at"], "issued_at", idx, path)
        expires_at = _parse_pending_timestamp(entry["expires_at"], "expires_at", idx, path)
        used_at = (
            _parse_pending_timestamp(entry["used_at"], "used_at", idx, path)
            if "used_at" in entry
            else None
        )
        event_date: datetime.date | None = None
        if "event_date" in entry:
            event_date = _parse_last_seen(entry["event_date"], "pending_actions", "event_date")
        try:
            records.append(
                PendingActionRecord(
                    alert_key=alert_key,
                    notifier=notifier,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    used_at=used_at,
                    event_date=event_date,
                )
            )
        except ValueError as exc:
            raise ConfigurationError(
                f"Invalid pending_actions[{idx}] range in notify-state file {path}"
            ) from exc
    return records


@dataclass
class NotifyStateStore:
    """Per-notifier delivered alert keys and token-free pending action records."""

    version: int = 1
    notifiers: dict[str, dict[str, datetime.date]] = field(default_factory=dict)
    pending_actions: list[PendingActionRecord] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> NotifyStateStore:
        """Load notify-state.yaml fail-closed; missing file returns an empty store."""
        safe_path = reject_symlink_ancestors(path)
        if not safe_path.exists() and not safe_path.is_symlink():
            return cls()
        try:
            raw = load_bounded_yaml(safe_path)
        except (OSError, yaml.YAMLError, ValueError, InputLimitError) as exc:
            raise ConfigurationError(
                f"Unreadable or malformed notify-state file {safe_path}"
            ) from exc
        if raw is None:
            raise ConfigurationError(f"Notify-state file {safe_path} is empty or invalid")
        if not isinstance(raw, dict):
            raise ConfigurationError(
                f"Notify-state file {safe_path} must contain a mapping, got {type(raw).__name__}"
            )
        if any(k not in _ALLOWED_TOP_KEYS for k in raw):
            raise ConfigurationError(
                f"Unexpected top-level key(s) in notify-state file {safe_path}"
            )
        version = raw.get("version")
        if type(version) is not int or version != 1:
            raise ConfigurationError(
                f"Unsupported notify-state version in {safe_path}: expected 1, got {version!r}"
            )
        if "notifiers" not in raw:
            raise ConfigurationError(
                f"notify-state file {safe_path} is missing 'notifiers' mapping"
            )
        pending = (
            _parse_pending_actions(raw["pending_actions"], safe_path)
            if "pending_actions" in raw
            else []
        )
        return cls(
            version=1,
            notifiers=_parse_notifier_buckets(raw["notifiers"], safe_path),
            pending_actions=pending,
        )

    def seen_keys(self, notifier_name: str) -> set[str]:
        """Return a copy of stored alert keys for one notifier."""
        return set(self.notifiers.get(notifier_name, {}))

    def record_delivered_and_prune(
        self,
        notifier_name: str,
        delivered_keys: Iterable[str],
        *,
        active_keys: set[str],
        as_of_date: datetime.date,
        ttl_days: int = DEFAULT_NOTIFY_TTL_DAYS,
    ) -> None:
        """Record delivered keys, refresh active keys from full scan, and prune expired keys."""
        bucket = dict(self.notifiers.get(notifier_name, {}))
        for key in delivered_keys:
            prev = bucket.get(key)
            bucket[key] = as_of_date if prev is None else max(prev, as_of_date)
        kept: dict[str, datetime.date] = {}
        for key, last_seen in bucket.items():
            if key in active_keys:
                kept[key] = max(last_seen, as_of_date)
            elif (as_of_date - last_seen).days <= ttl_days:
                kept[key] = last_seen
        self.notifiers[notifier_name] = kept

    def add_pending_actions(
        self,
        records: Sequence[PendingActionRecord],
        *,
        now: datetime.datetime | None = None,
        ttl_days: int = DEFAULT_NOTIFY_TTL_DAYS,
    ) -> None:
        """Append non-secret pending action records and prune stale used/expired records."""
        eff_now = datetime.datetime.now(datetime.UTC) if now is None else now
        combined = [*self.pending_actions, *records]
        self.pending_actions = prune_pending_actions(combined, now=eff_now, ttl_days=ttl_days)

    def mark_pending_action_used(
        self,
        *,
        notifier: str,
        alert_key: str,
        used_at: datetime.datetime,
    ) -> int:
        """Mark all pending action records for (notifier, alert_key) as used."""
        self.pending_actions, burned = mark_action_used(
            self.pending_actions,
            notifier=notifier,
            alert_key=alert_key,
            used_at=used_at,
        )
        return burned

    def prune_pending(
        self,
        *,
        now: datetime.datetime,
        ttl_days: int = DEFAULT_NOTIFY_TTL_DAYS,
    ) -> None:
        """Prune used/expired pending action records older than ttl_days against UTC now."""
        self.pending_actions = prune_pending_actions(
            self.pending_actions, now=now, ttl_days=ttl_days
        )

    def _serialize(self) -> str:
        payload: dict[str, Any] = {
            "version": self.version,
            "notifiers": {
                name: {k: dt.isoformat() for k, dt in sorted(entries.items())}
                for name, entries in sorted(self.notifiers.items())
            },
        }
        if self.pending_actions:
            pending_rows: list[dict[str, str | None]] = []
            for rec in self.pending_actions:
                row: dict[str, str | None] = {
                    "alert_key": rec.alert_key,
                    "notifier": rec.notifier,
                    "issued_at": format_utc_z(rec.issued_at),
                    "expires_at": format_utc_z(rec.expires_at),
                }
                if rec.used_at is not None:
                    row["used_at"] = format_utc_z(rec.used_at)
                if rec.event_date is not None:
                    row["event_date"] = rec.event_date.isoformat()
                pending_rows.append(row)
            payload["pending_actions"] = pending_rows
        return yaml.safe_dump(payload, sort_keys=False)

    def save(
        self,
        path: Path,
        *,
        now: datetime.datetime | None = None,
        ttl_days: int = DEFAULT_NOTIFY_TTL_DAYS,
    ) -> Path:
        """Atomically persist notify-state.yaml via PinnedDir with mode 0600."""
        safe_path = reject_symlink_ancestors(path)
        if now is not None:
            self.prune_pending(now=now, ttl_days=ttl_days)
        serialized = self._serialize()
        if len(serialized.encode("utf-8")) > max_document_bytes():
            raise InputLimitError(
                "notify-state would exceed the document size limit "
                "(SPENDCOMB_MAX_DOCUMENT_BYTES); existing file left unchanged"
            )
        with PinnedDir(safe_path.parent, create=True) as pdir:
            return pdir.write_atomic(safe_path.name, lambda h: h.write(serialized), mode=0o600)

    @contextmanager
    def staged_save(self, path: Path) -> Iterator[Callable[[], Path]]:
        """Write and fsync notify-state to a sibling temp file; commit on callback."""
        safe_path = reject_symlink_ancestors(path)
        serialized = self._serialize()
        if len(serialized.encode("utf-8")) > max_document_bytes():
            raise InputLimitError(
                "notify-state would exceed the document size limit "
                "(SPENDCOMB_MAX_DOCUMENT_BYTES); existing file left unchanged"
            )
        with PinnedDir(safe_path.parent, create=True) as pdir:
            tmp_name = pdir._write_temp(safe_path.name, lambda h: h.write(serialized), mode=0o600)
            committed = False

            def _commit() -> Path:
                nonlocal committed
                out = pdir._replace_temp(tmp_name, safe_path.name)
                committed = True
                return out

            try:
                yield _commit
            finally:
                if not committed:
                    pdir._discard(tmp_name)
