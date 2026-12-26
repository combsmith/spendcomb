"""Separate mode-0600 notify-state.yaml store for alert deduplication."""

from __future__ import annotations

import datetime
from collections.abc import Iterable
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
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.sanitizers import validate_iso_date

DEFAULT_NOTIFY_TTL_DAYS = 90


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


@dataclass
class NotifyStateStore:
    """Per-notifier delivered alert keys with last-seen dates for TTL pruning."""

    version: int = 1
    notifiers: dict[str, dict[str, datetime.date]] = field(default_factory=dict)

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
        if any(k not in ("version", "notifiers") for k in raw):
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
        return cls(version=1, notifiers=_parse_notifier_buckets(raw["notifiers"], safe_path))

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

    def _serialize(self) -> str:
        payload = {
            "version": self.version,
            "notifiers": {
                name: {k: dt.isoformat() for k, dt in sorted(entries.items())}
                for name, entries in sorted(self.notifiers.items())
            },
        }
        return yaml.safe_dump(payload, sort_keys=False)

    def save(self, path: Path) -> Path:
        """Atomically persist notify-state.yaml via PinnedDir with mode 0600."""
        safe_path = reject_symlink_ancestors(path)
        serialized = self._serialize()
        if len(serialized.encode("utf-8")) > max_document_bytes():
            raise InputLimitError(
                "notify-state would exceed the document size limit "
                "(SPENDCOMB_MAX_DOCUMENT_BYTES); existing file left unchanged"
            )
        with PinnedDir(safe_path.parent, create=True) as pdir:
            return pdir.write_atomic(safe_path.name, lambda h: h.write(serialized), mode=0o600)
