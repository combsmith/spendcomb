"""Tests for lossless, confined, flock-serialized, rollback-safe Beancount adapter."""

from __future__ import annotations

import datetime
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import pytest

from spendcomb.adapters import BeancountAdapter, load_beancount_transactions, load_transactions_auto
from spendcomb.exceptions import LedgerRollbackError, UnsafeEndpointError
from spendcomb.models import SubscriptionSeries, VerdictRecord


def _verdict(tx_id: str, verdict: str = "fraud", note: str = "double billed") -> VerdictRecord:
    return VerdictRecord(
        tx_id=tx_id,
        fingerprint="fp",
        verdict=verdict,  # type: ignore[arg-type]
        reviewed_at=datetime.date(2026, 12, 23),
        note=note,
    )


def test_beancount_loads_example_and_filters_transfers() -> None:
    path = Path("examples/household.bean")
    fmt, txs = load_transactions_auto(path)
    assert fmt == "beancount"
    # 17 payment-leg expenses; internal checking->CardA payment skipped.
    assert len(txs) == 17
    assert not any(t.payee == "Card Payment" for t in txs)
    assert all(t.amount > Decimal("0") for t in txs)
    assert load_beancount_transactions(path) == txs


def test_tag_insertion_preserves_inline_comment_and_default_star_flag(tmp_path: Path) -> None:
    main = tmp_path / "main.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Cloud USD\n"
        '2026-12-01 * "CloudCo" "Monthly; plan" ; keep this comment\n'
        '  spendcomb_id: "T1"\n'
        "  Liabilities:CardA -20.00 USD\n"
        "  Expenses:Cloud 20.00 USD\n",
        encoding="utf-8",
    )
    adapter = BeancountAdapter(main, flag_transactions=False)
    assert len(adapter.load_transactions()) == 1
    assert adapter.apply_verdict(_verdict("T1"), write=False) is False
    assert adapter.apply_verdict(_verdict("T1"), write=True) is True

    text = main.read_text(encoding="utf-8")
    header = text.splitlines()[3]
    # Flag stays `*` when flag_transactions=False; tag sits before unquoted `;`.
    assert header.startswith('2026-12-01 * "CloudCo" "Monthly; plan" #anomaly ; keep this comment')
    assert 'spendcomb_verdict: "fraud"' in text
    assert 'spendcomb_reviewed_at: "2026-12-23"' in text

    # Re-applying the exact same verdict is byte-idempotent.
    assert adapter.apply_verdict(_verdict("T1"), write=True) is True
    assert main.read_text(encoding="utf-8") == text

    # Opt-in flag_transactions=True flips `*` -> `!`.
    flagged = BeancountAdapter(main, flag_transactions=True)
    flagged.load_transactions()
    assert flagged.apply_verdict(_verdict("T1"), write=True) is True
    assert main.read_text(encoding="utf-8").splitlines()[3].startswith("2026-12-01 ! ")


def test_multiline_header_falls_back_cleanly_without_editing(tmp_path: Path) -> None:
    main = tmp_path / "multi.bean"
    original = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Store" "line one\n'
        'line two"\n'
        '  spendcomb_id: "ML1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
    )
    main.write_text(original, encoding="utf-8")
    adapter = BeancountAdapter(main)
    adapter.load_transactions()
    assert adapter.apply_verdict(_verdict("ML1"), write=True) is False
    assert main.read_text(encoding="utf-8") == original


def test_rollback_restores_exact_bytes_when_post_errors_increase(tmp_path: Path) -> None:
    main = tmp_path / "rb.bean"
    original = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Shop" "Test"\n'
        '  spendcomb_id: "RB1"\n'
        "  Liabilities:CardA -15.00 USD\n"
        "  Expenses:Misc 15.00 USD\n"
    )
    main.write_text(original, encoding="utf-8")
    adapter = BeancountAdapter(main)
    adapter.load_transactions()

    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load

    calls = 0

    def _fake_load(path: Path) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal calls
        calls += 1
        entries, errs, opts = real_load(path)
        if calls > 1:
            return (list(entries), [*errs, "simulated syntax error"], dict(opts))
        return (list(entries), list(errs), dict(opts))

    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached", side_effect=_fake_load
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        adapter.apply_verdict(_verdict("RB1"), write=True)
    assert main.read_text(encoding="utf-8") == original


def test_confine_path_blocks_escape_and_write_subscriptions_bean(tmp_path: Path) -> None:
    root = tmp_path / "ledger"
    root.mkdir()
    outside = tmp_path / "outside.bean"
    outside.write_text("", encoding="utf-8")
    main = root / "main.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        'include "../outside.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n",
        encoding="utf-8",
    )
    adapter = BeancountAdapter(main, ledger_root=root)
    with pytest.raises(UnsafeEndpointError):
        adapter.write_subscriptions_bean([], output_name="../evil.bean")

    subs_file = adapter.write_subscriptions_bean(
        [
            SubscriptionSeries(
                merchant_key="streamflix",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                median_amount=Decimal("14.99"),
                latest_amount=Decimal("14.99"),
                trailing_12m_total=Decimal("179.88"),
                annualized_run_rate=Decimal("179.88"),
                last_date=datetime.date(2026, 12, 5),
                charge_count=12,
            )
        ]
    )
    assert subs_file.parent == root.resolve()
    assert 'custom "spendcomb-subscription" "streamflix" 14.99 USD' in subs_file.read_text(
        encoding="utf-8"
    )


def test_excludes_cost_lots_pure_income_and_collapses_split_legs(tmp_path: Path) -> None:
    main = tmp_path / "filter.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Assets:Brokerage VTI\n"
        "2026-01-01 open Assets:Checking USD\n"
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Food USD\n"
        "2026-01-01 open Income:Salary USD\n"
        "2026-01-01 open Income:Dividends USD\n"
        "2026-01-01 open Income:Refunds USD\n"
        '2026-12-01 * "Fund" "DRIP"\n'
        "  Assets:Brokerage 1.25 VTI {280.00 USD}\n"
        "  Income:Dividends -350.00 USD\n"
        '2026-12-02 * "Employer" "Paycheck"\n'
        "  Assets:Checking 3000.00 USD\n"
        "  Income:Salary -3000.00 USD\n"
        '2026-12-03 * "Merchant" "Rebate"\n'
        "  Liabilities:CardA 15.00 USD\n"
        "  Income:Refunds -15.00 USD\n"
        '2026-12-04 * "Market" "Split payment"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Food 20.00 USD\n",
        encoding="utf-8",
    )
    txs = load_beancount_transactions(main)
    assert [(t.payee, t.amount, t.currency) for t in txs] == [
        ("Merchant", Decimal("-15.00"), "USD"),
        ("Market", Decimal("20.00"), "USD"),
    ]


def test_fresh_relocation_under_lock_and_outside_include_ignored(tmp_path: Path) -> None:
    root = tmp_path / "ledger"
    root.mkdir()
    outside = tmp_path / "outside.bean"
    outside.write_text(
        '2026-12-01 * "OutsideCo" "External"\n'
        '  spendcomb_id: "EXT-1"\n'
        "  Liabilities:CardA -9.00 USD\n"
        "  Expenses:Food 9.00 USD\n",
        encoding="utf-8",
    )
    main = root / "main.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        'include "../outside.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Food USD\n"
        '2026-12-01 * "Target" "Second"\n'
        '  spendcomb_id: "TGT-1"\n'
        "  Liabilities:CardA -20.00 USD\n"
        "  Expenses:Food 20.00 USD\n",
        encoding="utf-8",
    )
    adapter = BeancountAdapter(main, ledger_root=root)
    txs = adapter.load_transactions()
    ext_tx = next(t for t in txs if t.tx_id == "EXT-1")
    assert "source_file" not in dict(ext_tx.external_refs)
    assert adapter.apply_verdict(_verdict("EXT-1"), write=True) is False

    # Shift TGT-1 down by inserting a same-date directive above it after load_transactions().
    updated_src = main.read_text(encoding="utf-8").replace(
        '2026-12-01 * "Target" "Second"\n',
        '2026-12-01 * "Inserted" "Decoy"\n'
        "  Liabilities:CardA -5.00 USD\n"
        "  Expenses:Food 5.00 USD\n"
        '2026-12-01 * "Target" "Second"\n',
    )
    main.write_text(updated_src, encoding="utf-8")
    assert adapter.apply_verdict(_verdict("TGT-1"), write=True) is True
    final = main.read_text(encoding="utf-8")
    assert '"Inserted" "Decoy"\n' in final
    assert '"Target" "Second" #anomaly\n' in final
