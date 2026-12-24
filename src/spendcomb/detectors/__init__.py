"""Deterministic subscription and anomaly detectors for SpendComb."""

from __future__ import annotations

from spendcomb.detectors.cadence import detect_subscriptions
from spendcomb.detectors.creep import detect_price_creep
from spendcomb.detectors.lifecycle import (
    detect_duplicate_subscriptions,
    detect_refund_overdue,
    detect_trial_conversions,
    detect_zombie_renewals,
)
from spendcomb.detectors.ml import detect_ml_outliers
from spendcomb.detectors.statistical import (
    detect_dormant_activity,
    detect_duplicate_charges,
    detect_first_time_high,
    detect_mad_outliers,
)

__all__ = [
    "detect_dormant_activity",
    "detect_duplicate_charges",
    "detect_duplicate_subscriptions",
    "detect_first_time_high",
    "detect_mad_outliers",
    "detect_ml_outliers",
    "detect_price_creep",
    "detect_refund_overdue",
    "detect_subscriptions",
    "detect_trial_conversions",
    "detect_zombie_renewals",
]
