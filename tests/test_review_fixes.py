"""Regression tests for PR review findings (synthetic data only)."""

from __future__ import annotations

import datetime
from decimal import Decimal

import pytest

from spendcomb._safe_io import validate_endpoint_url
from spendcomb.detectors.creep import _baseline_for_series
from spendcomb.detectors.statistical import _evaluate_merchant_mad_outliers
from spendcomb.exceptions import UnsafeEndpointError
from spendcomb.models import SubscriptionRule, SubscriptionSeries, Transaction


def test_cgnat_endpoint_blocked() -> None:
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://100.64.0.1/hook")  # pii-ignore: CGNAT SSRF test


def test_creep_baseline_uses_regex_rule() -> None:
    series = SubscriptionSeries(
        merchant_key="streamflix",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("12.00"),
        latest_amount=Decimal("15.00"),
        trailing_12m_total=Decimal("0"),
        annualized_run_rate=Decimal("0"),
        last_date=datetime.date(2026, 1, 1),
        charge_count=2,
        amounts=(Decimal("12.00"), Decimal("15.00")),
        dates=(datetime.date(2025, 12, 1), datetime.date(2026, 1, 1)),
    )
    rule = SubscriptionRule(
        slug="streamflix",
        merchant_match="stream.*flix",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
    )
    assert _baseline_for_series(series, [rule]) == Decimal("10.00")


def test_mad_min_history_zero_does_not_crash() -> None:
    txs = [
        Transaction(
            tx_id=f"t{i}",
            posted_date=datetime.date(2026, 1, i + 1),
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("10.00"),
            payee="Shop",
            narration="",
        )
        for i in range(3)
    ]
    _evaluate_merchant_mad_outliers(
        "shop", "USD", txs, z_threshold=Decimal("3"), epsilon=Decimal("0.01"), min_history=0
    )
