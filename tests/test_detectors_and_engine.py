"""Tests for Ring 0 detectors, multi-currency isolation, sandbox, and engine pipeline."""

from __future__ import annotations

import datetime
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb.config import SpendCombConfig, load_config
from spendcomb.detectors import detect_dormant_activity, detect_price_creep, detect_refund_overdue
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import SubscriptionRule, SubscriptionSeries, Transaction
from spendcomb.sandbox import sandbox_dataset
from spendcomb.state import StateStore, tx_fingerprint


def test_sandbox_full_pipeline_catches_all_seeded_classes() -> None:
    txs, store, as_of = sandbox_dataset()
    cfg = SpendCombConfig(dormant_accounts=("Liabilities:DormantCard",))
    result = run_scan(txs, config=cfg, state=store, as_of_date=as_of)

    rules_fired = {f.rule_id for f in result.findings}
    assert {
        "price_hike",
        "duplicate_subscription",
        "trial_to_paid",
        "zombie_renewal",
        "refund_overdue",
        "duplicate_charge",
        "mad_outlier",
        "first_time_high",
        "dormant_account",
    }.issubset(rules_fired)

    # Steady tax-jitter StreamFlix and weekly MealBox Weekly must NOT false-positive.
    assert not any(f.merchant_key == "streamflix" for f in result.findings)
    assert not any(
        f.rule_id == "duplicate_charge" and f.merchant_key == "mealbox-weekly"
        for f in result.findings
    )
    assert not any(
        f.rule_id == "duplicate_charge" and f.merchant_key == "bistroone" for f in result.findings
    )
    assert len(result.annualized_burn_by_currency) == 1
    assert result.annualized_burn_by_currency[0][0] == "USD"


def test_multi_currency_isolation_prevents_bogus_hikes_and_mixes() -> None:
    txs = [
        Transaction(
            "USD-1",
            datetime.date(2026, 10, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("10.00"),
            "USD",
        ),
        Transaction(
            "USD-2",
            datetime.date(2026, 11, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("10.00"),
            "USD",
        ),
        Transaction(
            "USD-3",
            datetime.date(2026, 12, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("10.00"),
            "USD",
        ),
        Transaction(
            "JPY-1",
            datetime.date(2026, 10, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("1500"),
            "JPY",
        ),
        Transaction(
            "JPY-2",
            datetime.date(2026, 11, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("1500"),
            "JPY",
        ),
        Transaction(
            "JPY-3",
            datetime.date(2026, 12, 1),
            "Liabilities:CardA",
            "AppStore",
            "App",
            Decimal("1500"),
            "JPY",
        ),
    ]
    res = run_scan(txs, as_of_date=datetime.date(2026, 12, 20))
    assert not any(f.rule_id in ("price_hike", "mad_outlier") for f in res.findings)
    burn_map = dict(res.annualized_burn_by_currency)
    assert burn_map == {"JPY": Decimal("18000.00"), "USD": Decimal("120.00")}


def test_step_creep_and_refund_cleared_by_credit() -> None:
    series = SubscriptionSeries(
        merchant_key="streamer",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.40"),
        latest_amount=Decimal("10.80"),
        trailing_12m_total=Decimal("41.60"),
        annualized_run_rate=Decimal("129.60"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=4,
        amounts=(Decimal("10.00"), Decimal("10.20"), Decimal("10.50"), Decimal("10.80")),
        dates=(
            datetime.date(2026, 9, 1),
            datetime.date(2026, 10, 1),
            datetime.date(2026, 11, 1),
            datetime.date(2026, 12, 1),
        ),
        tx_ids=("1", "2", "3", "4"),
    )
    creep = detect_price_creep([series], [], as_of_date=datetime.date(2026, 12, 20))
    assert len(creep) == 1 and creep[0].rule_id == "price_creep"

    rule = SubscriptionRule(
        slug="gym",
        merchant_match="gym",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("25.00"),
        status="canceled",
        canceled_at=datetime.date(2026, 11, 1),
        expected_refund=Decimal("25.00"),
        refund_due_by=datetime.date(2026, 11, 15),
    )
    credit = Transaction(
        "REF-1",
        datetime.date(2026, 11, 12),
        "Liabilities:CardA",
        "Gym",
        "Refund",
        Decimal("-25.00"),
        "USD",
    )
    assert detect_refund_overdue([credit], [rule], as_of_date=datetime.date(2026, 12, 20)) == []


def test_legit_verdict_suppresses_repeat_alert() -> None:
    txs, store, as_of = sandbox_dataset()
    first = run_scan(txs, state=store, as_of_date=as_of)
    target = next(f for f in first.findings if f.rule_id == "mad_outlier")
    assert target.tx_id is not None
    fp = tx_fingerprint(
        target.account,
        target.currency,
        target.event_date,
        target.amount,
        target.merchant_key or "",
    )
    store.record_verdict(
        tx_id=target.tx_id,
        fingerprint=fp,
        verdict="legit",
        reviewed_at=as_of,
        merchant_key=target.merchant_key,
    )
    second = run_scan(txs, state=store, as_of_date=as_of)
    assert not any(f.rule_id == "mad_outlier" and f.tx_id == target.tx_id for f in second.findings)


def test_config_and_state_error_paths_and_dormancy(tmp_path: Path) -> None:
    empty_cfg = tmp_path / "empty.yaml"
    empty_cfg.write_text("", encoding="utf-8")
    assert load_config(empty_cfg) == SpendCombConfig()

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(bad_cfg)

    bool_cfg = tmp_path / "bool.yaml"
    bool_cfg.write_text("price_hike_min_amount: true\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(bool_cfg)

    missing_state = tmp_path / "does-not-exist.yaml"
    assert StateStore.load(missing_state).subscriptions == {}

    empty_state = tmp_path / "empty-state.yaml"
    empty_state.write_text("", encoding="utf-8")
    assert StateStore.load(empty_state).verdicts == {}

    bad_state = tmp_path / "bad-state.yaml"
    bad_state.write_text("- bad\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        StateStore.load(bad_state)

    store = StateStore()
    with pytest.raises(ConfigurationError):
        store.clear_refund("missing", cleared_at=datetime.date(2026, 12, 23))

    # Exercise inactivity-gap dormancy (> 90d between charges on non-configured account).
    gap_txs = [
        Transaction(
            "G1",
            datetime.date(2026, 1, 1),
            "Liabilities:SpareCard",
            "Hardware",
            "Tools",
            Decimal("19.99"),
            "USD",
        ),
        Transaction(
            "G2",
            datetime.date(2026, 6, 15),
            "Liabilities:SpareCard",
            "Hardware",
            "Parts",
            Decimal("49.99"),
            "USD",
        ),
    ]
    dormant_hits = detect_dormant_activity(gap_txs, dormant_days=90)
    assert len(dormant_hits) == 1 and "165d inactivity" in dormant_hits[0].detail


def test_detectors_exact_fields_and_boundaries() -> None:
    from spendcomb.detectors import (
        detect_duplicate_charges,
        detect_first_time_high,
        detect_mad_outliers,
        detect_subscriptions,
        detect_trial_conversions,
        detect_zombie_renewals,
    )

    # Cadence: monthly (30d), quarterly (90d), annual (365d), too-few ignored.
    q_txs = [
        Transaction(
            "Q1", datetime.date(2026, 3, 1), "Liabilities:A", "Tax", "Q", Decimal("100.00"), "USD"
        ),
        Transaction(
            "Q2", datetime.date(2026, 6, 1), "Liabilities:A", "Tax", "Q", Decimal("100.00"), "USD"
        ),
    ]
    q_series = detect_subscriptions(q_txs, as_of_date=datetime.date(2026, 12, 1))
    assert len(q_series) == 1
    assert q_series[0].cadence == "quarterly"
    assert q_series[0].annualized_run_rate == Decimal("400.00")
    assert q_series[0].trailing_12m_total == Decimal("200.00")

    # Creep: fixed-rule baseline + exact delta/pct/severity boundary (<25% medium, >=25% high).
    s_hike = SubscriptionSeries(
        merchant_key="music",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("12.00"),
        trailing_12m_total=Decimal("32.00"),
        annualized_run_rate=Decimal("144.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.00"), Decimal("12.00")),
        dates=(datetime.date(2026, 10, 1), datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("M1", "M2", "M3"),
    )
    rule = SubscriptionRule(
        slug="music",
        merchant_match="music",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
    )
    hikes = detect_price_creep([s_hike], [rule], as_of_date=datetime.date(2026, 12, 20))
    assert len(hikes) == 1
    assert hikes[0].rule_id == "price_hike"
    assert hikes[0].severity == "medium"
    assert hikes[0].delta_amount == Decimal("2.00")
    assert hikes[0].delta_pct == Decimal("20.00")
    assert "rose from 10.00 to 12.00 USD (+2.00, +20.00%)" in hikes[0].detail

    # Below min_amount / min_pct must NOT fire.
    assert (
        detect_price_creep(
            [s_hike],
            [rule],
            as_of_date=datetime.date(2026, 12, 20),
            min_amount=Decimal("2.01"),
        )
        == []
    )
    assert (
        detect_price_creep(
            [s_hike],
            [rule],
            as_of_date=datetime.date(2026, 12, 20),
            min_pct=Decimal("20.01"),
        )
        == []
    )

    # Duplicate charges: 0d -> high, 3d -> medium, 8d -> ignored; reconciled pending ignored.
    dups_txs = [
        Transaction(
            "D1", datetime.date(2026, 12, 1), "Liabilities:A", "Shop", "x", Decimal("12.00"), "USD"
        ),
        Transaction(
            "D2", datetime.date(2026, 12, 1), "Liabilities:A", "Shop", "x", Decimal("12.00"), "USD"
        ),
        Transaction(
            "D3", datetime.date(2026, 12, 4), "Liabilities:A", "Shop", "x", Decimal("12.00"), "USD"
        ),
        Transaction(
            "D4", datetime.date(2026, 12, 12), "Liabilities:A", "Shop", "x", Decimal("12.00"), "USD"
        ),
    ]
    dups = detect_duplicate_charges(dups_txs, [], window_days=7)
    assert [(d.tx_id, d.severity) for d in dups] == [("D2", "high"), ("D3", "medium")]
    assert "0d apart" in dups[0].detail and "3d apart" in dups[1].detail

    # Refund overdue: on due date (<=) must NOT fire; +1d fires high.
    ref_rule = SubscriptionRule(
        slug="gym",
        merchant_match="gym",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("30.00"),
        status="cancel_pending",
        canceled_at=datetime.date(2026, 11, 1),
        expected_refund=Decimal("30.00"),
        refund_due_by=datetime.date(2026, 11, 15),
    )
    assert detect_refund_overdue([], [ref_rule], as_of_date=datetime.date(2026, 11, 15)) == []
    overdue = detect_refund_overdue([], [ref_rule], as_of_date=datetime.date(2026, 11, 16))
    assert len(overdue) == 1 and overdue[0].severity == "high"
    assert "2026-11-15" in overdue[0].detail

    # Zombie renewal: charge ON canceled_at must NOT fire; +1d fires high.
    z_rule = SubscriptionRule(
        slug="gym",
        merchant_match="gym",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("30.00"),
        status="canceled",
        canceled_at=datetime.date(2026, 11, 1),
    )
    z_txs = [
        Transaction(
            "Z0", datetime.date(2026, 11, 1), "Liabilities:A", "Gym", "x", Decimal("30.00"), "USD"
        ),
        Transaction(
            "Z1", datetime.date(2026, 11, 2), "Liabilities:A", "Gym", "x", Decimal("30.00"), "USD"
        ),
    ]
    z_hits = detect_zombie_renewals(z_txs, [z_rule])
    assert [z.tx_id for z in z_hits] == ["Z1"]

    # Trial conversion boundary: <= 2x must NOT fire; > 2x within [3, 35] fires medium.
    tr_txs = [
        Transaction(
            "T0", datetime.date(2026, 11, 1), "Liabilities:A", "App", "x", Decimal("2.00"), "USD"
        ),
        Transaction(
            "T1", datetime.date(2026, 11, 10), "Liabilities:A", "App", "x", Decimal("4.00"), "USD"
        ),
    ]
    assert detect_trial_conversions(tr_txs) == []
    tr_txs[1] = Transaction(
        "T1", datetime.date(2026, 11, 10), "Liabilities:A", "App", "x", Decimal("19.99"), "USD"
    )
    tr_hits = detect_trial_conversions(tr_txs)
    assert len(tr_hits) == 1 and tr_hits[0].severity == "medium"

    # First-time high: warmup cutoff and exact threshold boundary.
    ft_txs = [
        Transaction(
            "F0", datetime.date(2026, 10, 1), "Liabilities:A", "Init", "x", Decimal("10.00"), "USD"
        ),
        Transaction(
            "F1",
            datetime.date(2026, 10, 30),
            "Liabilities:A",
            "Early",
            "x",
            Decimal("500.00"),
            "USD",
        ),
        Transaction(
            "F2",
            datetime.date(2026, 10, 31),
            "Liabilities:A",
            "Exact",
            "x",
            Decimal("250.00"),
            "USD",
        ),
        Transaction(
            "F3",
            datetime.date(2026, 11, 1),
            "Liabilities:A",
            "Below",
            "x",
            Decimal("249.99"),
            "USD",
        ),
    ]
    ft_hits = detect_first_time_high(ft_txs, amount_threshold=Decimal("250.00"), warmup_days=30)
    assert [f.tx_id for f in ft_hits] == ["F2"]

    # MAD outlier: min_history=5 gate and score magnitude.
    mad_txs = [
        Transaction(
            f"MAD{i}",
            datetime.date(2026, 1, 1) + datetime.timedelta(days=i),
            "Liabilities:A",
            "Store",
            "x",
            Decimal("10.00"),
            "USD",
        )
        for i in range(5)
    ] + [
        Transaction(
            "MAD5",
            datetime.date(2026, 1, 10),
            "Liabilities:A",
            "Store",
            "x",
            Decimal("100.00"),
            "USD",
        ),
    ]
    mad_hits = detect_mad_outliers(mad_txs, min_history=5, z_threshold=Decimal("3.5"))
    assert len(mad_hits) == 1
    assert mad_hits[0].severity == "high"
    assert mad_hits[0].score is not None and mad_hits[0].score > Decimal("10")


def test_mutation_killing_invariants() -> None:
    from spendcomb.detectors import (
        detect_duplicate_charges,
        detect_duplicate_subscriptions,
        detect_mad_outliers,
        detect_trial_conversions,
    )

    # 1. Price creep: len==1 skipped (continue, not break); len==2 fires high at >=25%.
    s_one = SubscriptionSeries(
        merchant_key="single",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("10.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=1,
        amounts=(Decimal("10.00"),),
        dates=(datetime.date(2026, 12, 1),),
        tx_ids=("S1",),
    )
    s_two_high = SubscriptionSeries(
        merchant_key="doubled",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.00"),
        latest_amount=Decimal("25.00"),
        trailing_12m_total=Decimal("45.00"),
        annualized_run_rate=Decimal("300.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=2,
        amounts=(Decimal("20.00"), Decimal("25.00")),
        dates=(datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("H1", "H2"),
    )
    s_creep_old = SubscriptionSeries(
        merchant_key="creep-bad",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.40"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("124.80"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.30"), Decimal("10.20"), Decimal("10.40")),
        dates=(
            datetime.date(2026, 9, 1),
            datetime.date(2026, 10, 1),
            datetime.date(2026, 11, 1),
            datetime.date(2026, 12, 1),
        ),
        tx_ids=("C1", "C2", "C3", "C4"),
    )
    s_creep_ok = SubscriptionSeries(
        merchant_key="creep-ok",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.20"),
        latest_amount=Decimal("10.40"),
        trailing_12m_total=Decimal("30.60"),
        annualized_run_rate=Decimal("124.80"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.20"), Decimal("10.40")),
        dates=(datetime.date(2026, 10, 1), datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("K1", "K2", "K3"),
    )
    creep_hits = detect_price_creep(
        [s_one, s_two_high, s_creep_old, s_creep_ok],
        [],
        as_of_date=datetime.date(2026, 12, 20),
    )
    assert [(f.merchant_key, f.rule_id, f.severity) for f in creep_hits] == [
        ("doubled", "price_hike", "high"),
        ("creep-ok", "price_creep", "medium"),
    ]
    assert creep_hits[0].delta_amount == Decimal("5.00")
    assert creep_hits[0].delta_pct == Decimal("25.00")
    assert creep_hits[1].delta_amount == Decimal("0.40")
    assert creep_hits[1].delta_pct == Decimal("4.00")
    assert creep_hits[1].tx_id == "K3"

    # 2. Duplicate charges: default window_days=7, skips zero & pending before real dup pair.
    d_txs = [
        Transaction(
            "ZERO",
            datetime.date(2026, 12, 1),
            "Liabilities:A",
            "Shop",
            "z",
            Decimal("0.00"),
            "USD",
        ),
        Transaction(
            "ZERO2",
            datetime.date(2026, 12, 1),
            "Liabilities:A",
            "Shop",
            "z",
            Decimal("0.00"),
            "USD",
        ),
        Transaction(
            "PEND",
            datetime.date(2026, 12, 1),
            "Liabilities:A",
            "Shop",
            "p",
            Decimal("9.99"),
            "USD",
            status="pending",
        ),
        Transaction(
            "P1",
            datetime.date(2026, 12, 1),
            "Liabilities:A",
            "Shop",
            "a",
            Decimal("9.99"),
            "USD",
        ),
        Transaction(
            "P2",
            datetime.date(2026, 12, 8),
            "Liabilities:A",
            "Shop",
            "a",
            Decimal("9.99"),
            "USD",
        ),
        Transaction(
            "P3",
            datetime.date(2026, 12, 16),
            "Liabilities:A",
            "Shop",
            "a",
            Decimal("9.99"),
            "USD",
        ),
    ]
    dup_hits = detect_duplicate_charges(d_txs, [])
    assert [f.tx_id for f in dup_hits] == ["P2"]
    assert dup_hits[0].merchant_key == "shop"
    assert dup_hits[0].severity == "medium"

    # 3. MAD outliers: skips zero, isolates distinct merchants, default min_history=5.
    mad_mix = [
        Transaction(
            "Z",
            datetime.date(2026, 1, 1),
            "Liabilities:A",
            "Alpha",
            "z",
            Decimal("0.00"),
            "USD",
        ),
        *[
            Transaction(
                f"A{i}",
                datetime.date(2026, 1, 2) + datetime.timedelta(days=i),
                "Liabilities:A",
                "Alpha",
                "a",
                Decimal("10.00"),
                "USD",
            )
            for i in range(5)
        ],
        Transaction(
            "B0",
            datetime.date(2026, 1, 10),
            "Liabilities:A",
            "Beta",
            "b",
            Decimal("500.00"),
            "USD",
        ),
    ]
    assert detect_mad_outliers(mad_mix) == []

    # 4. Trial conversion window bounds: 2d ignored, 3d fires, 35d fires, 36d ignored.
    tr_bounds = [
        Transaction(
            "TA0",
            datetime.date(2026, 10, 1),
            "Liabilities:A",
            "TooSoon",
            "t",
            Decimal("5.00"),
            "USD",
        ),
        Transaction(
            "TA1",
            datetime.date(2026, 10, 3),
            "Liabilities:A",
            "TooSoon",
            "t",
            Decimal("20.00"),
            "USD",
        ),
        Transaction(
            "TB0",
            datetime.date(2026, 10, 1),
            "Liabilities:A",
            "EdgeLow",
            "t",
            Decimal("5.00"),
            "USD",
        ),
        Transaction(
            "TB1",
            datetime.date(2026, 10, 4),
            "Liabilities:A",
            "EdgeLow",
            "t",
            Decimal("20.00"),
            "USD",
        ),
        Transaction(
            "TC0",
            datetime.date(2026, 10, 1),
            "Liabilities:A",
            "EdgeHigh",
            "t",
            Decimal("1.00"),
            "USD",
        ),
        Transaction(
            "TC1",
            datetime.date(2026, 11, 5),
            "Liabilities:A",
            "EdgeHigh",
            "t",
            Decimal("20.00"),
            "USD",
        ),
        Transaction(
            "TD0",
            datetime.date(2026, 10, 1),
            "Liabilities:A",
            "TooLate",
            "t",
            Decimal("1.00"),
            "USD",
        ),
        Transaction(
            "TD1",
            datetime.date(2026, 11, 6),
            "Liabilities:A",
            "TooLate",
            "t",
            Decimal("20.00"),
            "USD",
        ),
    ]
    tr_hits = detect_trial_conversions(tr_bounds)
    assert [f.merchant_key for f in tr_hits] == ["edgehigh", "edgelow"]

    # 5. Duplicate subscriptions: excludes canceled series and sums active annualized burn.
    s_card_a = SubscriptionSeries(
        merchant_key="reader",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
    )
    s_card_b = SubscriptionSeries(
        merchant_key="reader",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 5),
        charge_count=3,
    )
    canceled_b = SubscriptionRule(
        slug="reader",
        merchant_match="reader",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
        status="canceled",
        canceled_at=datetime.date(2026, 12, 10),
    )
    assert detect_duplicate_subscriptions([s_card_a, s_card_b], [canceled_b]) == []
    overlaps = detect_duplicate_subscriptions([s_card_a, s_card_b], [])
    assert len(overlaps) == 1
    assert overlaps[0].amount == Decimal("240.00")
    assert overlaps[0].account == "Liabilities:CardB"
    assert overlaps[0].event_date == datetime.date(2026, 12, 5)
    assert "2 accounts" in overlaps[0].detail


def test_price_creep_uses_recent_window_and_rounds_half_up() -> None:
    # Earlier $30 charge is outside trailing 12m; future charge is after as_of_date.
    # 10.00 -> 10.01 -> 10.025 tests ROUND_HALF_UP (0.025 -> 0.03, not 0.02).
    series = SubscriptionSeries(
        merchant_key="reader-app",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.01"),
        latest_amount=Decimal("9.00"),
        trailing_12m_total=Decimal("30.035"),
        annualized_run_rate=Decimal("120.30"),
        last_date=datetime.date(2027, 1, 1),
        charge_count=5,
        amounts=(
            Decimal("30.00"),
            Decimal("10.00"),
            Decimal("10.01"),
            Decimal("10.025"),
            Decimal("9.00"),
        ),
        dates=(
            datetime.date(2025, 1, 1),
            datetime.date(2026, 10, 1),
            datetime.date(2026, 11, 1),
            datetime.date(2026, 12, 1),
            datetime.date(2027, 1, 1),
        ),
        tx_ids=("P0", "P1", "P2", "P3", "P4"),
    )
    hits = detect_price_creep([series], [], as_of_date=datetime.date(2026, 12, 20))
    assert len(hits) == 1
    assert hits[0].rule_id == "price_creep"
    assert hits[0].delta_amount == Decimal("0.03")
    assert hits[0].delta_pct == Decimal("0.30")
    assert hits[0].amount == Decimal("10.025")
    assert hits[0].event_date == datetime.date(2026, 12, 1)
    assert hits[0].tx_id == "P3"

    # Zero baseline in recent[0] must not raise DivisionByZero.
    zero_series = SubscriptionSeries(
        merchant_key="free-then-paid",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("5.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("15.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
        amounts=(Decimal("0.00"), Decimal("5.00"), Decimal("10.00")),
        dates=(datetime.date(2026, 10, 1), datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("Z1", "Z2", "Z3"),
    )
    rule_eq = SubscriptionRule(
        slug="free-then-paid",
        merchant_match="free-then-paid",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
    )
    assert (
        detect_price_creep([zero_series], [rule_eq], as_of_date=datetime.date(2026, 12, 20)) == []
    )


def test_duplicate_subscriptions_merchant_match_and_card_switch() -> None:
    from spendcomb.detectors import detect_duplicate_subscriptions

    # Sequential non-overlapping card switch (Jan-Mar on CardA, Apr-Jun on CardB)
    old_card = SubscriptionSeries(
        merchant_key="netflix",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.99"),
        latest_amount=Decimal("15.99"),
        trailing_12m_total=Decimal("47.97"),
        annualized_run_rate=Decimal("191.88"),
        last_date=datetime.date(2026, 3, 1),
        charge_count=3,
        amounts=(Decimal("15.99"), Decimal("15.99"), Decimal("15.99")),
        dates=(datetime.date(2026, 1, 1), datetime.date(2026, 2, 1), datetime.date(2026, 3, 1)),
        tx_ids=("A1", "A2", "A3"),
    )
    new_card = SubscriptionSeries(
        merchant_key="netflix",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.99"),
        latest_amount=Decimal("15.99"),
        trailing_12m_total=Decimal("47.97"),
        annualized_run_rate=Decimal("191.88"),
        last_date=datetime.date(2026, 6, 1),
        charge_count=3,
        amounts=(Decimal("15.99"), Decimal("15.99"), Decimal("15.99")),
        dates=(datetime.date(2026, 4, 1), datetime.date(2026, 5, 1), datetime.date(2026, 6, 1)),
        tx_ids=("B1", "B2", "B3"),
    )
    assert detect_duplicate_subscriptions([old_card, new_card], []) == []

    # Canceled rule whose slug != merchant_key still suppresses the canceled series
    overlap_a = SubscriptionSeries(
        merchant_key="netflix",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.99"),
        latest_amount=Decimal("15.99"),
        trailing_12m_total=Decimal("47.97"),
        annualized_run_rate=Decimal("191.88"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
    )
    overlap_b = SubscriptionSeries(
        merchant_key="netflix",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.99"),
        latest_amount=Decimal("15.99"),
        trailing_12m_total=Decimal("47.97"),
        annualized_run_rate=Decimal("191.88"),
        last_date=datetime.date(2026, 12, 5),
        charge_count=3,
    )
    canceled = SubscriptionRule(
        slug="netflix-old-card",
        merchant_match="netflix",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("15.99"),
        status="canceled",
        canceled_at=datetime.date(2026, 12, 10),
    )
    assert detect_duplicate_subscriptions([overlap_a, overlap_b], [canceled]) == []

    # Invalid regex in merchant_match falls back safely without raising re.error
    bad_regex_rule = SubscriptionRule(
        slug="bad-re",
        merchant_match="[unclosed",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("15.99"),
        status="canceled",
        canceled_at=datetime.date(2026, 12, 10),
    )
    assert len(detect_duplicate_subscriptions([overlap_a, overlap_b], [bad_regex_rule])) == 1

    # 3-account chaining (A overlaps B, B overlaps C, A & C disjoint) must NOT report 3 accounts.
    s_a = SubscriptionSeries(
        merchant_key="cloud",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 10, 15),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.00"), Decimal("10.00")),
        dates=(datetime.date(2026, 8, 15), datetime.date(2026, 9, 15), datetime.date(2026, 10, 15)),
        tx_ids=("A1", "A2", "A3"),
    )
    s_b = SubscriptionSeries(
        merchant_key="cloud",
        account="Liabilities:B",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 11, 15),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.00"), Decimal("10.00")),
        dates=(
            datetime.date(2026, 9, 15),
            datetime.date(2026, 10, 15),
            datetime.date(2026, 11, 15),
        ),
        tx_ids=("B1", "B2", "B3"),
    )
    s_c = SubscriptionSeries(
        merchant_key="cloud",
        account="Liabilities:C",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("20.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=2,
        amounts=(Decimal("10.00"), Decimal("10.00")),
        dates=(datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("C1", "C2"),
    )
    chain_hits = detect_duplicate_subscriptions([s_a, s_b, s_c], [])
    assert all("3 accounts" not in h.detail and h.amount == Decimal("240.00") for h in chain_hits)
    assert len(chain_hits) >= 1

    # Active annual + active monthly overlap via coverage period.
    ann = SubscriptionSeries(
        merchant_key="suite",
        account="Liabilities:A",
        currency="USD",
        cadence="annual",
        median_amount=Decimal("120.00"),
        latest_amount=Decimal("120.00"),
        trailing_12m_total=Decimal("120.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 1, 1),
        charge_count=2,
        amounts=(Decimal("120.00"), Decimal("120.00")),
        dates=(datetime.date(2025, 1, 1), datetime.date(2026, 1, 1)),
        tx_ids=("AN1", "AN2"),
    )
    mo = SubscriptionSeries(
        merchant_key="suite",
        account="Liabilities:B",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("15.00"),
        latest_amount=Decimal("15.00"),
        trailing_12m_total=Decimal("45.00"),
        annualized_run_rate=Decimal("180.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=3,
        amounts=(Decimal("15.00"), Decimal("15.00"), Decimal("15.00")),
        dates=(datetime.date(2026, 10, 1), datetime.date(2026, 11, 1), datetime.date(2026, 12, 1)),
        tx_ids=("M1", "M2", "M3"),
    )
    assert len(detect_duplicate_subscriptions([ann, mo], [])) == 1

    # Empty dates=() monthly series 61 days apart must NOT false-positive.
    e_a = SubscriptionSeries(
        merchant_key="empty-d",
        account="Liabilities:A",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("20.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 10, 1),
        charge_count=2,
    )
    e_b = SubscriptionSeries(
        merchant_key="empty-d",
        account="Liabilities:B",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("20.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 12, 1),
        charge_count=2,
    )
    assert detect_duplicate_subscriptions([e_a, e_b], []) == []


def test_refund_overdue_ignores_stale_credits_and_persists_requested_at(tmp_path: Path) -> None:
    rule = SubscriptionRule(
        slug="gym",
        merchant_match="gym",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("25.00"),
        status="cancel_pending",
        expected_refund=Decimal("25.00"),
        refund_due_by=datetime.date(2026, 11, 15),
    )
    stale_credit = Transaction(
        "OLD-REF",
        datetime.date(2025, 5, 1),
        "Liabilities:CardA",
        "Gym",
        "Old refund",
        Decimal("-50.00"),
        "USD",
    )
    # Fallback floor refund_due_by - 90d ignores 2025-05-01 credit
    hits = detect_refund_overdue([stale_credit], [rule], as_of_date=datetime.date(2026, 11, 20))
    assert len(hits) == 1 and hits[0].rule_id == "refund_overdue"

    # Explicit refund_requested_at persisted via StateStore.set_refund
    store = StateStore(subscriptions={"gym": rule})
    updated = store.set_refund(
        "gym",
        expected_refund=Decimal("25.00"),
        refund_due_by=datetime.date(2026, 11, 15),
        requested_at=datetime.date(2026, 11, 1),
    )
    assert updated.refund_requested_at == datetime.date(2026, 11, 1)
    p = tmp_path / "req.yaml"
    store.save(p)
    reloaded = StateStore.load(p)
    assert reloaded.subscriptions["gym"].refund_requested_at == datetime.date(2026, 11, 1)


def test_run_scan_as_of_cutoff_and_active_only_weekly_duplicates() -> None:
    txs = [
        # Historical weekly subscription (inactive as of 2026-12-20)
        *[
            Transaction(
                f"W{i}",
                datetime.date(2026, 1, 1) + datetime.timedelta(days=i * 7),
                "Liabilities:CardA",
                "MealBox",
                "Weekly",
                Decimal("50.00"),
                "USD",
            )
            for i in range(6)
        ],
        # Future transaction past as_of_date must not enter scan or trigger findings
        Transaction(
            "FUTURE-HIGH",
            datetime.date(2026, 12, 30),
            "Liabilities:CardA",
            "FutureShop",
            "Future",
            Decimal("999.00"),
            "USD",
        ),
    ]
    res = run_scan(
        txs,
        config=SpendCombConfig(active_only=True),
        as_of_date=datetime.date(2026, 12, 20),
    )
    assert not any(f.tx_id == "FUTURE-HIGH" for f in res.findings)
    assert not any(
        f.rule_id == "duplicate_charge" and f.merchant_key == "mealbox" for f in res.findings
    )
    assert res.transactions_scanned == 6


def test_duplicate_charge_tie_break_ignores_tx_id_order() -> None:
    from spendcomb.detectors import detect_duplicate_charges

    day = datetime.date(2026, 12, 1)

    def _mk(tx_id: str) -> Transaction:
        return Transaction(tx_id, day, "Liabilities:A", "Shop8", "x", Decimal("35.00"), "USD")

    first = detect_duplicate_charges([_mk("bc:main:4"), _mk("bc:main:7")], [])
    shifted = detect_duplicate_charges([_mk("bc:main:10"), _mk("bc:main:7")], [])
    assert [f.tx_id for f in first] == ["bc:main:7"]
    # Ledger order (not ID order) decides: the second directive stays flagged.
    assert [f.tx_id for f in shifted] == ["bc:main:7"]
