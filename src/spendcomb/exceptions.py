"""Typed domain exceptions for SpendComb."""

from __future__ import annotations


class SpendCombError(Exception):
    """Base error for all SpendComb failures."""


class ConfigurationError(SpendCombError):
    """Invalid or unsafe configuration or state schema."""


class InputLimitError(SpendCombError):
    """An input line, document, or archive exceeded its configured byte limit."""


class LedgerRollbackError(SpendCombError):
    """A ledger mutation failed validation and was rolled back byte-for-byte."""


class UnsafeEndpointError(SpendCombError):
    """A remote endpoint URL failed SSRF, scheme, or redirect safety checks."""


class TransactionNotFoundError(ConfigurationError):
    """No transaction matched the requested tx_id or fingerprint."""


class AmbiguousTransactionError(ConfigurationError):
    """Multiple transactions matched a fallback fingerprint without an exact tx_id."""


class SubscriptionConflictError(ConfigurationError):
    """Conflicting subscription rule fields between state.yaml and subscriptions.bean."""
