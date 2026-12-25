"""Tests for models, config, 3-stage reconciliation, and FR-7/FR-11 refund preservation."""

from __future__ import annotations

import datetime
import os
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb.config import load_config
from spendcomb.exceptions import (
    AmbiguousTransactionError,
    ConfigurationError,
    TransactionNotFoundError,
)
from spendcomb.models import SubscriptionRule, Transaction
from spendcomb.normalize import normalize_merchant, reconcile_transactions
from spendcomb.state import StateStore, resolve_target_transaction, tx_fingerprint


def test_transaction_rejects_float_and_non_finite() -> None:
    with pytest.raises(TypeError):
        Transaction(
            tx_id="1",
            posted_date=datetime.date(2026, 12, 1),
            account="Assets:Checking",
            payee="Cafe",
            narration="Latte",
            amount=5.00,  # type: ignore[arg-type]
            currency="usd",
        )
    with pytest.raises(ValueError):
        Transaction(
            tx_id="2",
            posted_date=datetime.date(2026, 12, 1),
            account="Assets:Checking",
            payee="Cafe",
            narration="Latte",
            amount=Decimal("NaN"),
            currency="USD",
        )


def test_merchant_normalization_and_config(tmp_path: Path) -> None:
    assert normalize_merchant("SQ *CORNER CAFE #1234") == "corner-cafe"
    assert normalize_merchant("NETFLIX.COM", aliases={"NETFLIX": "streamflix"}) == "streamflix"
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        'price_hike_min_amount: "2.50"\ndormant_accounts:\n  - "Liabilities:Old"\n',
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert cfg.price_hike_min_amount == Decimal("2.50")
    assert cfg.dormant_accounts == ("Liabilities:Old",)
    assert load_config(None).flag_transactions is False


_INVALID_CONFIG_YAML = (
    'allow_local_targets: "false"\n',
    'flag_transactions: "false"\n',
    "price_hike_min_amount: .nan\n",
    "price_hike_min_amount: .inf\n",
    'price_hike_min_amount: "abc"\n',
    "mad_min_history: true\n",
    "lookback_days: true\n",
    "mad_min_history: 0\n",
    "mad_epsilon: 0\n",
    "mad_z_threshold: -1\n",
    "price_hike_min_amount: -1\n",
    "trial_convert_min_days: 50\ntrial_convert_max_days: 10\n",
    "account_aliases: [1]\n",
    "account_aliases:\n  Assets:A: null\n",
    "dormant_accounts:\n  - 123\n",
)


@pytest.mark.parametrize("raw_yaml", _INVALID_CONFIG_YAML)
def test_load_config_rejects_invalid_values(tmp_path: Path, raw_yaml: str) -> None:
    bad = tmp_path / "bad_cfg.yaml"
    bad.write_text(raw_yaml, encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(bad)


def test_load_config_null_defaults(tmp_path: Path) -> None:
    nulls = tmp_path / "null_cfg.yaml"
    nulls.write_text(
        "account_aliases: null\nmerchant_aliases: null\ndormant_accounts: null\n"
        "price_hike_min_amount: null\nallow_local_targets: null\n",
        encoding="utf-8",
    )
    cfg = load_config(nulls)
    assert cfg.account_aliases == {}
    assert cfg.merchant_aliases == {}
    assert cfg.dormant_accounts == ()
    assert cfg.price_hike_min_amount == Decimal("1.00")
    assert cfg.allow_local_targets is False


def test_three_stage_reconciliation() -> None:
    txs = [
        # Removed pending ID (must drop even though posted tx has pending_tx_id=rem-1)
        Transaction(
            "rem-1",
            datetime.date(2026, 12, 1),
            "Liabilities:CardA",
            "Gas",
            "Gas",
            Decimal("1.00"),
            "USD",
            status="pending",
        ),
        Transaction(
            "post-gas",
            datetime.date(2026, 12, 2),
            "Liabilities:CardA",
            "Gas",
            "Gas",
            Decimal("42.00"),
            "USD",
            pending_tx_id="rem-1",
        ),
        # Explicit tip-shift link ($50 pending -> $60 posted)
        Transaction(
            "pend-tip",
            datetime.date(2026, 12, 3),
            "Liabilities:CardA",
            "Bistro",
            "Dinner",
            Decimal("50.00"),
            "USD",
            status="pending",
        ),
        Transaction(
            "post-tip",
            datetime.date(2026, 12, 4),
            "Liabilities:CardA",
            "Bistro",
            "Dinner",
            Decimal("60.00"),
            "USD",
            pending_tx_id="pend-tip",
        ),
        # Unambiguous 1:1 fuzzy match
        Transaction(
            "pend-fuz",
            datetime.date(2026, 12, 5),
            "Liabilities:CardA",
            "BookShop",
            "Book",
            Decimal("20.00"),
            "USD",
            status="pending",
        ),
        Transaction(
            "post-fuz",
            datetime.date(2026, 12, 6),
            "Liabilities:CardA",
            "BookShop",
            "Book",
            Decimal("20.00"),
            "USD",
        ),
        # Ambiguous 1:2 fuzzy match (must retain all & emit ambiguity)
        Transaction(
            "pend-amb",
            datetime.date(2026, 12, 7),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("4.50"),
            "USD",
            status="pending",
        ),
        Transaction(
            "post-amb-1",
            datetime.date(2026, 12, 7),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("4.50"),
            "USD",
        ),
        Transaction(
            "post-amb-2",
            datetime.date(2026, 12, 8),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("4.50"),
            "USD",
        ),
    ]
    res = reconcile_transactions(txs, removed_ids=frozenset({"rem-1"}))
    ids = {t.tx_id for t in res.transactions}
    assert "rem-1" not in ids
    assert "post-gas" in ids
    assert "pend-tip" not in ids and "post-tip" in ids
    assert "pend-fuz" not in ids and "post-fuz" in ids
    assert {"pend-amb", "post-amb-1", "post-amb-2"}.issubset(ids)
    assert res.dropped_removed == 1
    assert res.linked_pairs == 1
    assert res.fuzzy_pairs == 1
    assert len(res.ambiguities) == 1


def test_cancel_verdict_permanently_preserves_refund_fields(tmp_path: Path) -> None:
    sub = SubscriptionRule(
        slug="cloud-app",
        merchant_match="cloud-app",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("29.99"),
        status="cancel_pending",
        expected_refund=Decimal("89.97"),
        refund_due_by=datetime.date(2026, 12, 20),
    )
    store = StateStore(subscriptions={"cloud-app": sub})
    fp = tx_fingerprint(
        "Liabilities:CardA",
        "USD",
        datetime.date(2026, 12, 1),
        Decimal("29.99"),
        "cloud-app",
    )
    store.record_verdict(
        tx_id="TX-CANCEL",
        fingerprint=fp,
        verdict="cancel",
        reviewed_at=datetime.date(2026, 12, 10),
        merchant_key="cloud-app",
        subscription_slug="cloud-app",
    )
    saved = store.subscriptions["cloud-app"]
    assert saved.status == "canceled"
    assert saved.canceled_at == datetime.date(2026, 12, 10)
    assert saved.expected_refund == Decimal("89.97")
    assert saved.refund_due_by == datetime.date(2026, 12, 20)
    assert saved.refund_cleared_at is None

    state_file = tmp_path / "state.yaml"
    store.save(state_file)
    assert (os.stat(state_file).st_mode & 0o777) == 0o600
    reloaded = StateStore.load(state_file)
    assert reloaded.subscriptions["cloud-app"].expected_refund == Decimal("89.97")
    assert reloaded.lookup_verdict("UNKNOWN", fp) is not None
    reloaded.clear_refund("cloud-app", cleared_at=datetime.date(2026, 12, 22))
    assert reloaded.subscriptions["cloud-app"].refund_cleared_at == datetime.date(2026, 12, 22)
    with pytest.raises(ConfigurationError):
        reloaded.set_refund(
            "missing", expected_refund=Decimal("10.00"), refund_due_by=datetime.date(2026, 12, 30)
        )


def test_normalize_and_state_exact_boundaries(tmp_path: Path) -> None:
    assert normalize_merchant("", "Backup Payee") == "backup-payee"
    assert normalize_merchant("!!!") == "unknown"
    assert normalize_merchant("ACME #9999 USA") == "acme"
    assert normalize_merchant("NETFLIX", aliases={"^netflix$": "Stream-Alias"}) == "stream-alias"

    # Fuzzy boundary: exact window_days=4 matches; 5 days does NOT match.
    p4 = Transaction(
        "p4",
        datetime.date(2026, 12, 1),
        "Liabilities:CardA",
        "Gym",
        "Fee",
        Decimal("30.00"),
        "USD",
        status="pending",
    )
    q4 = Transaction(
        "q4",
        datetime.date(2026, 12, 5),
        "Liabilities:CardA",
        "Gym",
        "Fee",
        Decimal("30.00"),
        "USD",
    )
    res4 = reconcile_transactions([p4, q4], pending_window_days=4)
    assert res4.fuzzy_pairs == 1
    assert res4.transactions[0].reconciled_from_pending_id == "p4"

    q5 = Transaction(
        "q5",
        datetime.date(2026, 12, 6),
        "Liabilities:CardA",
        "Gym",
        "Fee",
        Decimal("30.00"),
        "USD",
    )
    res5 = reconcile_transactions([p4, q5], pending_window_days=4)
    assert res5.fuzzy_pairs == 0 and len(res5.transactions) == 2

    # Account alias + explicit link metadata + state set_refund happy path.
    res_alias = reconcile_transactions(
        [p4, q4],
        account_aliases={"Liabilities:CardA": "Liabilities:Renamed"},
    )
    assert res_alias.transactions[0].account == "Liabilities:Renamed"

    sub = SubscriptionRule(
        slug="news",
        merchant_match="news",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
        status="cancel_pending",
    )
    store = StateStore(subscriptions={"news": sub})
    updated = store.set_refund(
        "news", expected_refund=Decimal("10.00"), refund_due_by=datetime.date(2026, 12, 31)
    )
    assert updated.expected_refund == Decimal("10.00")
    assert updated.refund_due_by == datetime.date(2026, 12, 31)
    assert updated.refund_cleared_at is None
    path = tmp_path / "roundtrip.yaml"
    store.save(path)
    loaded = StateStore.load(path)
    assert loaded.subscriptions["news"] == updated


def test_state_full_field_roundtrip_and_ambiguous_fuzzy_detail(tmp_path: Path) -> None:
    sub = SubscriptionRule(
        slug="suite",
        merchant_match="suite.*",
        account="Liabilities:CardX",
        currency="EUR",
        cadence="annual",
        expected_amount=Decimal("99.00"),
        status="canceled",
        canceled_at=datetime.date(2026, 11, 2),
        expected_refund=Decimal("49.50"),
        refund_due_by=datetime.date(2026, 11, 20),
        refund_cleared_at=datetime.date(2026, 11, 18),
    )
    store = StateStore(subscriptions={"suite": sub})
    rec = store.record_verdict(
        tx_id="TX-9",
        fingerprint="fp-9",
        verdict="legit",
        reviewed_at=datetime.date(2026, 11, 21),
        merchant_key="suite",
        note="approved",
    )
    path = tmp_path / "full.yaml"
    store.save(path)
    loaded = StateStore.load(path)
    assert loaded.subscriptions["suite"] == sub
    assert loaded.verdicts["TX-9"] == rec
    assert loaded.lookup_verdict("TX-9", "other") == rec
    assert loaded.lookup_verdict("missing", "missing") is None
    assert "version: 1" in path.read_text(encoding="utf-8")


def test_normalize_merchant_linear_time_and_preserves_allcaps_words() -> None:
    import time

    evil = "ACME " + "123456 " * 40 + "!"
    start = time.perf_counter()
    assert normalize_merchant(evil) == "acme"
    assert time.perf_counter() - start < 0.05

    assert normalize_merchant("APPLE ICLOUD") == "apple-icloud"
    assert normalize_merchant("APPLE ARCADE") == "apple-arcade"
    assert normalize_merchant("THE ATLANTIC MONTHLY") == "the-atlantic-monthly"
    assert normalize_merchant("THE ECONOMIST NEWSPAPER") == "the-economist-newspaper"
    assert normalize_merchant("COSTCO WHSE #1042 11/04 US") == "costco-whse"
    assert normalize_merchant("SQ *COFFEE12") == "coffee12"
    assert normalize_merchant("AMZN MKTP AB12CD34 USA") == "amzn-mktp"
    assert normalize_merchant("SHOP *ABCD12") == "shop"
    assert normalize_merchant("GOOGLE *CLOUD") == "google-cloud"
    assert normalize_merchant("GOOGLE *PLAY") == "google-play"
    assert normalize_merchant("GOOGLE *YOUTUBE") == "google-youtube"
    assert normalize_merchant("COSTCO WHSE #1042, US") == "costco-whse"
    assert normalize_merchant("AMZN MKTP AB12CD34!") == "amzn-mktp"
    assert normalize_merchant("ACME 11/04,") == "acme"
    assert normalize_merchant("ACME FOOBAR²") == "acme-foobar"
    assert normalize_merchant("Shop", aliases={"": "oops", "shop": "   "}) == "shop"
    assert normalize_merchant("#12345") == "12345"


def test_fuzzy_match_pending_handles_recurring_history_and_stage2_exclusion() -> None:
    txs = [
        # Three prior historical monthly charges at the same merchant/amount
        Transaction(
            "hist-1",
            datetime.date(2026, 8, 1),
            "Liabilities:CardA",
            "MusicApp",
            "Monthly",
            Decimal("12.99"),
            "USD",
        ),
        Transaction(
            "hist-2",
            datetime.date(2026, 9, 1),
            "Liabilities:CardA",
            "MusicApp",
            "Monthly",
            Decimal("12.99"),
            "USD",
        ),
        Transaction(
            "hist-3",
            datetime.date(2026, 10, 1),
            "Liabilities:CardA",
            "MusicApp",
            "Monthly",
            Decimal("12.99"),
            "USD",
        ),
        # Current month: 1 pending + 1 unmatched posted inside window_days
        Transaction(
            "pend-nov",
            datetime.date(2026, 11, 1),
            "Liabilities:CardA",
            "MusicApp",
            "Monthly",
            Decimal("12.99"),
            "USD",
            status="pending",
        ),
        Transaction(
            "post-nov",
            datetime.date(2026, 11, 2),
            "Liabilities:CardA",
            "MusicApp",
            "Monthly",
            Decimal("12.99"),
            "USD",
        ),
        # Stage-2 linked pair on same date/amount must NOT interfere with Stage-3 match
        Transaction(
            "p-exp",
            datetime.date(2026, 11, 10),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("5.00"),
            "USD",
            status="pending",
        ),
        Transaction(
            "q-exp",
            datetime.date(2026, 11, 10),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("5.00"),
            "USD",
            pending_tx_id="p-exp",
        ),
        Transaction(
            "p-fuz",
            datetime.date(2026, 11, 10),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("5.00"),
            "USD",
            status="pending",
        ),
        Transaction(
            "q-fuz",
            datetime.date(2026, 11, 11),
            "Liabilities:CardA",
            "Cafe",
            "Coffee",
            Decimal("5.00"),
            "USD",
        ),
    ]
    res = reconcile_transactions(txs, pending_window_days=4)
    assert res.linked_pairs == 1
    assert res.fuzzy_pairs == 2
    assert res.ambiguities == ()
    ids = {t.tx_id for t in res.transactions}
    assert "pend-nov" not in ids and "post-nov" in ids
    assert "p-fuz" not in ids and "q-fuz" in ids


def test_state_store_strict_dates_null_lists_and_yaml_errors(tmp_path: Path) -> None:
    from spendcomb.state import _parse_date

    with pytest.raises(ConfigurationError):
        _parse_date(datetime.datetime(2026, 12, 1, 12, 0))
    with pytest.raises(ConfigurationError):
        _parse_date(True)

    nulls = tmp_path / "null_lists.yaml"
    nulls.write_text("version: 1\nsubscriptions: null\nverdicts: null\n", encoding="utf-8")
    loaded = StateStore.load(nulls)
    assert loaded.subscriptions == {} and loaded.verdicts == {}

    for content in (
        "subscriptions: not-a-list\n",
        "verdicts: {}\n",
        "verdicts: [unclosed\n",
        "verdicts:\n  - tx_id: T1\n",
        "subscriptions:\n  - slug: s1\n    merchant_match: s1\n"
        "    account: A\n    currency: USD\n    cadence: monthly\n    expected_amount: bad\n",
    ):
        bad = tmp_path / "bad_state.yaml"
        bad.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigurationError):
            StateStore.load(bad)


def test_state_store_invalid_utf8_and_datetime_requested_at(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad_utf8.yaml"
    bad_utf8.write_bytes(b"\xff\xfe\x00invalid")
    with pytest.raises(ConfigurationError):
        StateStore.load(bad_utf8)

    sub = SubscriptionRule(
        slug="cloud",
        merchant_match="cloud",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
        status="cancel_pending",
    )
    store = StateStore(subscriptions={"cloud": sub})
    updated = store.set_refund(
        "cloud",
        expected_refund=Decimal("10.00"),
        refund_due_by=datetime.date(2026, 12, 31),
        requested_at=datetime.datetime(2026, 12, 1, 9, 30),
    )
    assert updated.refund_requested_at == datetime.date(2026, 12, 1)
    rt = tmp_path / "rt.yaml"
    store.save(rt)
    assert StateStore.load(rt).subscriptions["cloud"].refund_requested_at == datetime.date(
        2026, 12, 1
    )
    preserved = store.set_refund(
        "cloud",
        expected_refund=Decimal("12.00"),
        refund_due_by=datetime.date(2027, 1, 10),
    )
    assert preserved.refund_requested_at == datetime.date(2026, 12, 1)


def test_fuzzy_match_pending_ambiguous_date_order_deterministic() -> None:
    p_old = Transaction(
        "p-old",
        datetime.date(2026, 1, 1),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
        status="pending",
    )
    q_old1 = Transaction(
        "q-old1",
        datetime.date(2026, 1, 2),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
    )
    q_old2 = Transaction(
        "q-old2",
        datetime.date(2026, 1, 3),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
    )
    p_new = Transaction(
        "p-new",
        datetime.date(2026, 12, 1),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
        status="pending",
    )
    q_new1 = Transaction(
        "q-new1",
        datetime.date(2026, 12, 2),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
    )
    q_new2 = Transaction(
        "q-new2",
        datetime.date(2026, 12, 3),
        "Liabilities:CardA",
        "Cafe",
        "c",
        Decimal("5.00"),
        "USD",
    )
    r1 = reconcile_transactions([p_old, p_new, q_old1, q_old2, q_new1, q_new2])
    r2 = reconcile_transactions([p_new, p_old, q_new2, q_new1, q_old2, q_old1])
    assert r1.ambiguities[0].event_date == datetime.date(2026, 12, 3)
    assert r2.ambiguities[0].event_date == datetime.date(2026, 12, 3)
    assert r1.ambiguities[0].detail == r2.ambiguities[0].detail


def test_resolve_target_transaction_all_branches() -> None:
    d = datetime.date(2026, 11, 1)
    t1 = Transaction(
        "tx-1", d, " Liabilities:OldCard ", "AMZN*Shop", "order", Decimal("18.99"), "USD"
    )
    t2 = Transaction("tx-2", d, "Liabilities:Card", "StreamCo", "plan", Decimal("18.99"), "USD")
    t3 = Transaction("tx-3", d, "Liabilities:Card", "StreamCo", "plan", Decimal("18.99"), "USD")
    sub = SubscriptionRule(
        slug="stream-alias",
        merchant_match="streamco",
        account="Liabilities:Card",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("18.99"),
        status="canceled",
        canceled_at=datetime.date(2026, 10, 1),
    )
    wrong_acct_sub = SubscriptionRule(
        slug="wrong-acct",
        merchant_match="streamco",
        account="Liabilities:Other",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("18.99"),
    )
    wrong_cur_sub = SubscriptionRule(
        slug="wrong-cur",
        merchant_match="streamco",
        account="Liabilities:Card",
        currency="EUR",
        cadence="monthly",
        expected_amount=Decimal("18.99"),
    )
    wrong_pat_sub = SubscriptionRule(
        slug="wrong-pat",
        merchant_match="nomatch",
        account="Liabilities:Card",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("18.99"),
    )

    # Exact tx_id wins even when duplicate charges share fingerprint
    fp_exact, mkey_exact, tx_exact = resolve_target_transaction(
        [t2, t3], tx_id="tx-3", supplied_fp=""
    )
    assert tx_exact.tx_id == "tx-3"
    assert mkey_exact == "streamco"
    assert fp_exact == tx_fingerprint("Liabilities:Card", "USD", d, Decimal("18.99"), "streamco")

    # Canonical fingerprint + account_aliases (with whitespace clean_text) + merchant_aliases
    aliased_fp = tx_fingerprint("Liabilities:Card", "USD", d, Decimal("18.99"), "amazon")
    fp_a, mkey_a, tx_a = resolve_target_transaction(
        [t1],
        tx_id="stale",
        supplied_fp=aliased_fp,
        account_aliases={"Liabilities:OldCard": "Liabilities:Card"},
        merchant_aliases={r"amzn\*shop": "amazon"},
    )
    assert (fp_a, mkey_a, tx_a.tx_id) == (aliased_fp, "amazon", "tx-1")

    # dormant_account fallback matches when unique
    dorm_fp = tx_fingerprint("Liabilities:Card", "USD", d, Decimal("18.99"), "dormant_account")
    _, _, tx_dorm = resolve_target_transaction([t2], tx_id="stale", supplied_fp=dorm_fp)
    assert tx_dorm.tx_id == "tx-2"

    # SubscriptionRule.slug fallback matches only when account, currency, and pattern all match
    sub_fp = tx_fingerprint("Liabilities:Card", "USD", d, Decimal("18.99"), "stream-alias")
    _, mkey_sub, tx_sub = resolve_target_transaction(
        [t2],
        tx_id="stale",
        supplied_fp=sub_fp,
        subscriptions=(wrong_acct_sub, wrong_cur_sub, wrong_pat_sub, sub),
    )
    assert (mkey_sub, tx_sub.tx_id) == ("streamco", "tx-2")

    for bad_slug in ("wrong-acct", "wrong-cur", "wrong-pat"):
        bad_fp = tx_fingerprint("Liabilities:Card", "USD", d, Decimal("18.99"), bad_slug)
        with pytest.raises(TransactionNotFoundError):
            resolve_target_transaction(
                [t2],
                tx_id="stale",
                supplied_fp=bad_fp,
                subscriptions=(wrong_acct_sub, wrong_cur_sub, wrong_pat_sub),
            )

    # Ambiguous duplicate fingerprint raises AmbiguousTransactionError
    with pytest.raises(AmbiguousTransactionError):
        resolve_target_transaction([t2, t3], tx_id="stale", supplied_fp=fp_exact)

    # Missing with empty supplied_fp raises TransactionNotFoundError
    with pytest.raises(TransactionNotFoundError):
        resolve_target_transaction([t2], tx_id="missing", supplied_fp="")
