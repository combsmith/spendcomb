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

    def __init__(
        self,
        message: str,
        *,
        slug: str = "",
        field_name: str = "",
        state_label: str = "state.yaml",
        state_value: str = "",
        bean_loc: str = "subscriptions.bean",
        bean_value: str = "",
    ) -> None:
        super().__init__(message)
        self.slug = slug
        self.field_name = field_name
        self.state_label = state_label
        self.state_value = state_value
        self.bean_loc = bean_loc
        self.bean_value = bean_value

    def public_message(self) -> str:
        """Build a structured, trace-free message safe for UI and API responses."""
        if not self.slug:
            return "Subscription conflict between state.yaml and subscriptions.bean"
        return (
            f"Subscription conflict for {self.slug!r} field {self.field_name!r}: "
            f"{self.state_label}={self.state_value!r} vs {self.bean_loc}={self.bean_value!r}"
        )


class BeanWriteDisabledError(ConfigurationError):
    """Raised when a mutation targets subscriptions.bean while write_beancount is disabled."""

    def public_message(self) -> str:
        """Return a constant trace-free message safe for UI and API responses."""
        return "Cannot update rule in subscriptions.bean while write_beancount is disabled"
