"""Contributor extension Protocols and entry_points discovery."""

from __future__ import annotations

from collections.abc import Sequence
from importlib import metadata
from typing import Any, Protocol, runtime_checkable

from spendcomb.models import Finding, SubscriptionRule, Transaction, VerdictRecord


@runtime_checkable
class LedgerAdapter(Protocol):
    """Protocol implemented by every transaction ingestion/writeback backend."""

    name: str

    def load_transactions(self) -> list[Transaction]:
        """Load normalized transactions from this backend."""
        ...

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Persist a human verdict if supported; return True if written."""
        ...


@runtime_checkable
class Detector(Protocol):
    """Protocol for custom subscription or anomaly detectors."""

    name: str

    def detect(
        self,
        transactions: Sequence[Transaction],
        subscriptions: Sequence[SubscriptionRule],
    ) -> list[Finding]:
        """Inspect normalized transactions and return structured findings."""
        ...


@runtime_checkable
class Notifier(Protocol):
    """Protocol for alert delivery targets."""

    name: str

    def notify(self, findings: Sequence[Finding]) -> int:
        """Deliver findings and return count successfully sent."""
        ...


def discover_plugins(group: str) -> dict[str, Any]:
    """Discover third-party entry points registered under a SpendComb group."""
    plugins: dict[str, Any] = {}
    for ep in metadata.entry_points(group=group):
        plugins[ep.name] = ep.load()
    return plugins
