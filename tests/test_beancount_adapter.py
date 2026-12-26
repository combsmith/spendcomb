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
    assert subs_file.name == "spendcomb-detected.bean"
    assert subs_file.parent == root.resolve()
    text = subs_file.read_text(encoding="utf-8")
    first_line = text.splitlines()[0]
    assert "generated" in first_line.lower() and "overwritten" in first_line.lower()
    assert 'custom "spendcomb-subscription" "streamflix" 14.99 USD' in text

    user_subs = root / "subscriptions.bean"
    user_orig = "; user-owned subscriptions\n"
    user_subs.write_text(user_orig, encoding="utf-8")
    from spendcomb.exceptions import ConfigurationError

    for forbidden in ("subscriptions.bean", "SUBSCRIPTIONS.BEAN"):
        with pytest.raises(ConfigurationError, match="user-owned"):
            adapter.write_subscriptions_bean([], output_name=forbidden)
    for bad_name in ("./subscriptions.bean", "", "."):
        with pytest.raises(UnsafeEndpointError):
            adapter.write_subscriptions_bean([], output_name=bad_name)
    assert user_subs.read_text(encoding="utf-8") == user_orig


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


def test_beancount_missing_ledger_and_missing_include_fail_closed(tmp_path: Path) -> None:
    from spendcomb.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError):
        load_beancount_transactions(tmp_path / "missing.bean")

    main = tmp_path / "bad_inc.bean"
    main.write_text('include "nope.bean"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError):
        BeancountAdapter(main).load_transactions()


def test_beancount_rollback_preserves_mode_utf8_and_entry_count(tmp_path: Path) -> None:
    import os

    from spendcomb.exceptions import ConfigurationError

    # 1. Non-UTF-8 bytes rejected before mutation
    non_utf8 = tmp_path / "latin.bean"
    raw_bad = (
        b'option "operating_currency" "USD"\n'
        b"2026-01-01 open Liabilities:CardA USD\n"
        b"2026-01-01 open Expenses:Misc USD\n"
        b'2026-12-01 * "Caf\xe9" "Test"\n'
        b'  spendcomb_id: "NU1"\n'
        b"  Liabilities:CardA -10.00 USD\n"
        b"  Expenses:Misc 10.00 USD\n"
    )
    non_utf8.write_bytes(raw_bad)
    adapter_bad = BeancountAdapter(non_utf8)
    with pytest.raises(ConfigurationError, match="UTF-8"):
        adapter_bad.apply_verdict(_verdict("NU1"), write=True)
    assert non_utf8.read_bytes() == raw_bad

    # 2. Preserves mode (0o700) on write/rollback; catches dropped entries and reload crash
    main = tmp_path / "perm.bean"
    original = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Shop" "Test"\n'
        '  spendcomb_id: "PM1"\n'
        "  Liabilities:CardA -15.00 USD\n"
        "  Expenses:Misc 15.00 USD\n"
    )
    main.write_text(original, encoding="utf-8")
    os.chmod(main, 0o700)
    adapter = BeancountAdapter(main)
    assert adapter.apply_verdict(_verdict("PM1"), write=True) is True
    assert (os.stat(main).st_mode & 0o777) == 0o700

    # Reset and simulate dropped directive count with equal error count
    main.write_text(original, encoding="utf-8")
    os.chmod(main, 0o700)
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load

    calls = 0

    def _drop_entry(path: Path) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal calls
        calls += 1
        entries, errs, opts = real_load(path)
        if calls > 1:
            return (list(entries[:-1]), list(errs), dict(opts))
        return (list(entries), list(errs), dict(opts))

    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
            side_effect=_drop_entry,
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        adapter.apply_verdict(_verdict("PM1"), write=True)
    assert main.read_text(encoding="utf-8") == original
    assert (os.stat(main).st_mode & 0o777) == 0o700

    # Simulate reload raising RuntimeError -> restores original bytes & mode
    calls = 0

    def _boom_reload(path: Path) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise RuntimeError("reload boom")
        return real_load(path)

    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
            side_effect=_boom_reload,
        ),
        pytest.raises(RuntimeError, match="reload boom"),
    ):
        adapter.apply_verdict(_verdict("PM1"), write=True)
    assert main.read_text(encoding="utf-8") == original
    assert (os.stat(main).st_mode & 0o777) == 0o700


def test_beancount_relocation_hydration_retriage_and_multiline_meta(tmp_path: Path) -> None:
    from spendcomb.normalize import normalize_merchant
    from spendcomb.state import tx_fingerprint

    main = tmp_path / "full.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Alpha" "First"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
        '2026-12-02 * "Beta" "Keep #anomaly inside quotes"\n'
        '  memo: "line one\n'
        'line two"\n'
        '  spendcomb_verdict: "ignore"\n'
        "  Liabilities:CardA -20.00 USD\n"
        "  Expenses:Misc 20.00 USD\n",
        encoding="utf-8",
    )
    adapter = BeancountAdapter(main, flag_transactions=True)
    txs = adapter.load_transactions()
    assert txs[1].verdict == "ignore"

    # Annotate first tx as fraud (shifts line numbers for second tx!)
    assert adapter.apply_verdict(_verdict(txs[0].tx_id, "fraud", "bad"), write=True) is True
    # Now annotate second tx using its STALE tx_id plus canonical fingerprint
    beta_fp = tx_fingerprint(
        txs[1].account,
        txs[1].currency,
        txs[1].posted_date,
        txs[1].amount,
        normalize_merchant(txs[1].payee, txs[1].narration),
    )
    stale_beta = VerdictRecord(
        tx_id="bc-stale",
        fingerprint=beta_fp,
        verdict="fraud",
        reviewed_at=datetime.date(2026, 12, 23),
        note="check",
    )
    assert adapter.apply_verdict(stale_beta, write=True) is True
    after_fraud = main.read_text(encoding="utf-8")
    assert '2026-12-02 ! "Beta" "Keep #anomaly inside quotes" #anomaly' in after_fraud
    assert after_fraud.count('spendcomb_verdict: "fraud"') == 2

    # Re-triage Beta from fraud -> legit with empty note: unflags, strips outer #anomaly,
    # keeps quoted #anomaly, removes stale spendcomb_note!
    legit_beta = VerdictRecord(
        tx_id="bc-stale",
        fingerprint=beta_fp,
        verdict="legit",
        reviewed_at=datetime.date(2026, 12, 24),
        note="",
    )
    assert adapter.apply_verdict(legit_beta, write=True) is True
    after_legit = main.read_text(encoding="utf-8")
    assert '2026-12-02 * "Beta" "Keep #anomaly inside quotes"\n' in after_legit
    assert "spendcomb_note" not in after_legit.split('"Beta"')[1]

    # Ambiguous fingerprint relocation across duplicate entries returns False without editing
    dup = tmp_path / "dup.bean"
    dup_src = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Twin" "Dup"\n'
        "  Liabilities:CardA -5.00 USD\n"
        "  Expenses:Misc 5.00 USD\n"
        '2026-12-01 * "Twin" "Dup"\n'
        "  Liabilities:CardA -5.00 USD\n"
        "  Expenses:Misc 5.00 USD\n"
    )
    dup.write_text(dup_src, encoding="utf-8")
    twin_fp = tx_fingerprint(
        "Liabilities:CardA",
        "USD",
        datetime.date(2026, 12, 1),
        Decimal("5.00"),
        "twin",
    )
    assert (
        BeancountAdapter(dup).apply_verdict(
            VerdictRecord("bc-missing", twin_fp, "fraud", datetime.date(2026, 12, 23)),
            write=True,
        )
        is False
    )
    assert dup.read_text(encoding="utf-8") == dup_src


def test_beancount_pr62_review_regressions(tmp_path: Path) -> None:
    from spendcomb.exceptions import ConfigurationError
    from spendcomb.state import tx_fingerprint

    # 1. Pending ! transaction triaged legit with flag_transactions=True keeps !
    #    and direct annotate_transaction(..., unflag=True, write=True) unflags ! -> *
    pend = tmp_path / "pend.bean"
    pend.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Travel USD\n"
        '2026-12-01 ! "Hotel" "Auth hold"\n'
        '  spendcomb_id: "H1"\n'
        "  Liabilities:CardA -200.00 USD\n"
        "  Expenses:Travel 200.00 USD\n",
        encoding="utf-8",
    )
    flagging = BeancountAdapter(pend, flag_transactions=True)
    assert flagging.apply_verdict(_verdict("H1", "legit", "pending hold"), write=True) is True
    assert '2026-12-01 ! "Hotel" "Auth hold"' in pend.read_text(encoding="utf-8")
    assert flagging.annotate_transaction("H1", unflag=True, write=True) is True
    assert '2026-12-01 * "Hotel" "Auth hold"' in pend.read_text(encoding="utf-8")

    # 2. Non-LoadError containing "No such file or directory" does NOT raise ConfigurationError
    msg_bean = tmp_path / "msg.bean"
    msg_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Shop" "No such file or directory"\n'
        "  Liabilities:CardA -5.00 USD\n"
        "  Expenses:Misc 5.00 USD\n"
        "2026-12-02 pad Liabilities:CardA Expenses:Misc\n",
        encoding="utf-8",
    )
    assert len(load_beancount_transactions(msg_bean)) == 1

    # 3. Non-UTF-8 included file fails closed with ConfigurationError
    inc_bad = tmp_path / "bad_inc.bean"
    inc_bad.write_bytes(b'2026-12-01 * "Caf\xe9" "x"\n')
    root_inc = tmp_path / "root_inc.bean"
    root_inc.write_text('include "bad_inc.bean"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="UTF-8"):
        load_beancount_transactions(root_inc)

    # 4. fallback_fingerprint honors account_aliases and merchant_aliases
    alias_bean = tmp_path / "alias.bean"
    alias_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:RawCard USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "NFLX-RAW" "Sub"\n'
        "  Liabilities:RawCard -15.00 USD\n"
        "  Expenses:Misc 15.00 USD\n",
        encoding="utf-8",
    )
    alias_fp = tx_fingerprint(
        "Liabilities:Main", "USD", datetime.date(2026, 12, 1), Decimal("15.00"), "streamflix"
    )
    alias_adapter = BeancountAdapter(
        alias_bean,
        account_aliases={"Liabilities:RawCard": "Liabilities:Main"},
        merchant_aliases={"NFLX-RAW": "streamflix"},
    )
    assert (
        alias_adapter.apply_verdict(
            VerdictRecord("bc-shifted", alias_fp, "fraud", datetime.date(2026, 12, 23)),
            write=True,
        )
        is True
    )
    assert "#anomaly" in alias_bean.read_text(encoding="utf-8")

    # 5. Multiline metadata ending in escaped backslash before newline must not swallow postings
    esc_bean = tmp_path / "esc.bean"
    esc_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Shop" "Test"\n'
        '  memo: "line\\\\\n'
        'end"\n'
        '  spendcomb_note: "stale"\n'
        '  spendcomb_id: "ESC1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n",
        encoding="utf-8",
    )
    esc_adapter = BeancountAdapter(esc_bean)
    assert esc_adapter.apply_verdict(_verdict("ESC1", "legit", ""), write=True) is True
    esc_out = esc_bean.read_text(encoding="utf-8")
    assert "spendcomb_note" not in esc_out
    assert 'spendcomb_verdict: "legit"' in esc_out

    # 6. _strip_unquoted_tags collapses spaces around removed #anomaly & keeps foo#anomaly
    from spendcomb.adapters.beancount_adapter import _strip_unquoted_tags

    cleaned, _ = _strip_unquoted_tags('2026-12-01 * "A" "B"  #anomaly  foo#anomaly', {"#anomaly"})
    assert cleaned == '2026-12-01 * "A" "B" foo#anomaly'


def test_multifile_commit_rollback_midwrite_and_new_file_cleanup(tmp_path: Path) -> None:
    from spendcomb.adapters.beancount_adapter import _ledger_lock, _load_beancount_uncached

    main = tmp_path / "main.bean"
    part_a = tmp_path / "part_a.bean"
    part_b = tmp_path / "part_b.bean"
    new_c = tmp_path / "new_c.bean"
    main_orig = (
        'option "operating_currency" "USD"\n'
        'include "part_a.bean"\n'
        'include "part_b.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
    )
    a_orig = (
        '2026-12-01 * "Alpha" "One"\n  Liabilities:CardA -10.00 USD\n  Expenses:Misc 10.00 USD\n'
    )
    b_orig = (
        '2026-12-02 * "Beta" "Two"\n  Liabilities:CardA -20.00 USD\n  Expenses:Misc 20.00 USD\n'
    )
    main.write_text(main_orig, encoding="utf-8")
    part_a.write_text(a_orig, encoding="utf-8")
    part_b.write_text(b_orig, encoding="utf-8")
    adapter = BeancountAdapter(main)

    # 1. Invalid 2nd file rolls back 1st AND deletes newly created 3rd file
    with _ledger_lock(adapter.ledger_root):
        pre_e, pre_err, pre_opts = _load_beancount_uncached(main)
        with pytest.raises(LedgerRollbackError, match="rolled back"):
            adapter._commit_bean_edits(
                [
                    (part_a, a_orig + "; harmless edit\n"),
                    (part_b, "2026-12-02 * BROKEN SYNTAX\n"),
                    (new_c, "; brand new file\n"),
                ],
                pre_entries=pre_e,
                pre_errors=pre_err,
                pre_options=pre_opts,
                expected_entry_count=None,
            )
    assert part_a.read_text(encoding="utf-8") == a_orig
    assert part_b.read_text(encoding="utf-8") == b_orig
    assert not new_c.exists()

    # 2. Failure midway during writing 2nd file restores 1st file to exact bytes
    real_restore = BeancountAdapter._restore_target
    write_count = 0

    def _fail_second(target: Path, original: str, orig_mode: int) -> None:
        nonlocal write_count
        write_count += 1
        if target == part_b and write_count == 2:
            raise OSError("disk full")
        real_restore(target, original, orig_mode)

    with (
        patch.object(BeancountAdapter, "_restore_target", side_effect=_fail_second),
        _ledger_lock(adapter.ledger_root),
    ):
        pre_e, pre_err, pre_opts = _load_beancount_uncached(main)
        with pytest.raises(OSError, match="disk full"):
            adapter._commit_bean_edits(
                [
                    (part_a, a_orig + "; edit 1\n"),
                    (part_b, b_orig + "; edit 2\n"),
                ],
                pre_entries=pre_e,
                pre_errors=pre_err,
                pre_options=pre_opts,
                expected_entry_count=None,
            )
    assert part_a.read_text(encoding="utf-8") == a_orig
    assert part_b.read_text(encoding="utf-8") == b_orig


def test_write_subscriptions_bean_rollback_included_and_unincluded(tmp_path: Path) -> None:
    bad_series = [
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

    # Case A: spendcomb-detected.bean IS included in main.bean
    inc_dir = tmp_path / "inc"
    inc_dir.mkdir()
    inc_main = inc_dir / "main.bean"
    inc_subs = inc_dir / "spendcomb-detected.bean"
    inc_subs_orig = "; prior valid\n"
    inc_subs.write_text(inc_subs_orig, encoding="utf-8")
    inc_main.write_text(
        'option "operating_currency" "USD"\ninclude "spendcomb-detected.bean"\n',
        encoding="utf-8",
    )
    inc_adapter = BeancountAdapter(inc_main)
    with (
        patch(
            "spendcomb.adapters.beancount_adapter.validate_iso_date",
            return_value="BAD-DATE",
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        inc_adapter.write_subscriptions_bean(bad_series)
    assert inc_subs.read_text(encoding="utf-8") == inc_subs_orig

    # Case B: spendcomb-detected.bean is NOT included in main.bean (pre-existing + newly created)
    uninc_dir = tmp_path / "uninc"
    uninc_dir.mkdir()
    uninc_main = uninc_dir / "main.bean"
    uninc_main.write_text('option "operating_currency" "USD"\n', encoding="utf-8")
    uninc_subs = uninc_dir / "spendcomb-detected.bean"
    uninc_adapter = BeancountAdapter(uninc_main)
    with (
        patch(
            "spendcomb.adapters.beancount_adapter.validate_iso_date",
            return_value="BAD-DATE",
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        uninc_adapter.write_subscriptions_bean(bad_series)
    assert not uninc_subs.exists()

    uninc_subs.write_text(inc_subs_orig, encoding="utf-8")
    with (
        patch(
            "spendcomb.adapters.beancount_adapter.validate_iso_date",
            return_value="BAD-DATE",
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        uninc_adapter.write_subscriptions_bean(bad_series)
    assert uninc_subs.read_text(encoding="utf-8") == inc_subs_orig


def test_u2028_comment_line_shift_crlf_and_two_load_invariant(tmp_path: Path) -> None:
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load

    # Four U+2028 chars in comment above two same-day transactions (live v0.1.0 bug)
    main = tmp_path / "u2028.bean"
    src = (
        'option "operating_currency" "USD"\r\n'
        "2026-01-01 open Liabilities:CardA USD\r\n"
        "2026-01-01 open Expenses:Misc USD\r\n"
        "; note \u2028a \u2028b \u2028c \u2028d\r\n"
        '2026-12-01 * "First" "Keep clean"\r\n'
        '  spendcomb_id: "FIRST-1"\r\n'
        "  Liabilities:CardA -10.00 USD\r\n"
        "  Expenses:Misc 10.00 USD\r\n"
        '2026-12-01 * "Second" "Tag me"\r\n'
        '  spendcomb_id: "SECOND-2"\r\n'
        "  Liabilities:CardA -20.00 USD\r\n"
        "  Expenses:Misc 20.00 USD\r\n"
    )
    main.write_bytes(src.encode("utf-8"))
    adapter = BeancountAdapter(main)
    calls = 0

    def _counting_load(path: Path) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal calls
        calls += 1
        return real_load(path)

    with patch(
        "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
        side_effect=_counting_load,
    ):
        assert adapter.apply_verdict(_verdict("SECOND-2", "fraud", "dup"), write=True) is True
    assert calls == 2
    out_bytes = main.read_bytes()
    out_text = out_bytes.decode("utf-8")
    assert b"\r\n" in out_bytes
    assert '"First" "Keep clean"\r\n' in out_text
    assert '"Second" "Tag me" #anomaly\r\n' in out_text
    assert 'spendcomb_verdict: "fraud"\r\n' in out_text


def test_pr67_review_regressions(tmp_path: Path) -> None:
    import os

    from spendcomb.adapters.beancount_adapter import (
        _FileSnapshot,
        _ledger_lock,
        _load_beancount_uncached,
        _split_lf_keepends,
    )
    from spendcomb.exceptions import ConfigurationError

    # P1-1: intra-root symlink (and broken symlink) refused before .resolve()
    root = tmp_path / "sym"
    root.mkdir()
    main = root / "main.bean"
    main_orig = 'option "operating_currency" "USD"\n2026-01-01 open Liabilities:CardA USD\n'
    main.write_text(main_orig, encoding="utf-8")
    (root / "spendcomb-detected.bean").symlink_to(main)
    (root / "broken.bean").symlink_to(root / "missing.bean")
    sym_adapter = BeancountAdapter(main, ledger_root=root)
    with pytest.raises(UnsafeEndpointError, match="symlink"):
        sym_adapter.write_subscriptions_bean([])
    assert main.read_text(encoding="utf-8") == main_orig
    with pytest.raises(UnsafeEndpointError, match="symlink"):
        sym_adapter.write_subscriptions_bean([], output_name="broken.bean")
    assert not (root / "missing.bean").exists()

    # P1-2: _restore_snapshots attempts every file and surfaces failed unlinks
    f1 = root / "f1.bean"
    f2 = root / "f2.bean"
    f3 = root / "f3.bean"
    f1.write_text("; mut1\n", encoding="utf-8")
    f2.write_text("; mut2\n", encoding="utf-8")
    f3.write_text("; new3\n", encoding="utf-8")
    snaps = [
        _FileSnapshot(f1, True, "; orig1\n", b"; orig1\n", 0o600, True, 0),
        _FileSnapshot(f2, True, "; orig2\n", b"; orig2\n", 0o600, True, 0),
        _FileSnapshot(f3, False, "", b"", 0o600, False, 0),
    ]
    real_restore = BeancountAdapter._restore_target

    def _fail_f2(target: Path, original: str, orig_mode: int) -> None:
        if target == f2:
            raise OSError("perm denied")
        real_restore(target, original, orig_mode)

    with (
        patch.object(BeancountAdapter, "_restore_target", side_effect=_fail_f2),
        patch(
            "spendcomb._safe_io.PinnedDir.unlink_if_exists",
            side_effect=OSError("unlink denied"),
        ),
        pytest.raises(LedgerRollbackError, match=r"Rollback incomplete.*f3\.bean.*f2\.bean"),
    ):
        BeancountAdapter._restore_snapshots(snaps)
    assert f1.read_text(encoding="utf-8") == "; orig1\n"

    # P2-1: cross-file masking & unincluded->included smuggling both roll back
    mask_dir = tmp_path / "mask"
    mask_dir.mkdir()
    m_main = mask_dir / "main.bean"
    m_uninc = mask_dir / "notes.bean"
    m_main_orig = 'option "operating_currency" "USD"\n2026-01-01 open Liabilities:CardA USD\n'
    m_uninc_bad = "2026-12-01 * BROKEN SYNTAX\n"
    m_main.write_text(m_main_orig, encoding="utf-8")
    m_uninc.write_text(m_uninc_bad, encoding="utf-8")
    m_adapter = BeancountAdapter(m_main, ledger_root=mask_dir)
    with _ledger_lock(m_adapter.ledger_root):
        pe, perr, popts = _load_beancount_uncached(m_main)
        with pytest.raises(LedgerRollbackError, match="rolled back"):
            m_adapter._commit_bean_edits(
                [
                    (m_uninc, "; fixed syntax\n"),
                    (m_main, m_main_orig + "2026-12-02 * BROKEN\n"),
                ],
                pre_entries=pe,
                pre_errors=perr,
                pre_options=popts,
            )
    assert m_main.read_text(encoding="utf-8") == m_main_orig
    assert m_uninc.read_text(encoding="utf-8") == m_uninc_bad

    # Smuggling: unincluded broken file newly included into main.bean
    with _ledger_lock(m_adapter.ledger_root):
        pe, perr, popts = _load_beancount_uncached(m_main)
        with pytest.raises(LedgerRollbackError, match="rolled back"):
            m_adapter._commit_bean_edits(
                [(m_main, m_main_orig + 'include "notes.bean"\n')],
                pre_entries=pe,
                pre_errors=perr,
                pre_options=popts,
            )
    assert m_main.read_text(encoding="utf-8") == m_main_orig

    # Included -> unincluded flip without adding errors succeeds; duplicate target rejected
    inc_flip = tmp_path / "flip"
    inc_flip.mkdir()
    fl_main = inc_flip / "main.bean"
    fl_part = inc_flip / "part.bean"
    fl_main.write_text('option "operating_currency" "USD"\ninclude "part.bean"\n', encoding="utf-8")
    fl_part.write_text("2026-12-01 * BROKEN\n", encoding="utf-8")
    fl_adapter = BeancountAdapter(fl_main, ledger_root=inc_flip)
    with _ledger_lock(fl_adapter.ledger_root):
        pe, perr, popts = _load_beancount_uncached(fl_main)
        with pytest.raises(ConfigurationError, match="Duplicate target"):
            fl_adapter._commit_bean_edits(
                [(fl_part, "; a\n"), (fl_part, "; b\n")],
                pre_entries=pe,
                pre_errors=perr,
                pre_options=popts,
            )
        fl_adapter._commit_bean_edits(
            [(fl_main, 'option "operating_currency" "USD"\n')],
            pre_entries=pe,
            pre_errors=perr,
            pre_options=popts,
        )
    assert 'include "part.bean"' not in fl_main.read_text(encoding="utf-8")

    # P3: BaseException cleanup of newly created file, 0o600 mode, and U+0085 / \x0c splitting
    fresh_subs = inc_flip / "spendcomb-detected.bean"
    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
            side_effect=[
                _load_beancount_uncached(fl_main),
                RuntimeError("boom"),
            ],
        ),
        pytest.raises(RuntimeError, match="boom"),
    ):
        fl_adapter.write_subscriptions_bean([])
    assert not fresh_subs.exists()
    out_subs = fl_adapter.write_subscriptions_bean([])
    assert (os.stat(out_subs).st_mode & 0o777) == 0o600

    assert _split_lf_keepends("a\u0085b\x0cc\nd\n") == ["a\u0085b\x0cc\n", "d\n"]
    assert _split_lf_keepends("") == []

    # Codex PRRT_kwDOWfeIgs7JAXKI: create missing spendcomb-detected.bean already included
    init_dir = tmp_path / "init_subs"
    init_dir.mkdir()
    init_main = init_dir / "main.bean"
    init_subs = init_dir / "spendcomb-detected.bean"
    init_main.write_text(
        'option "operating_currency" "USD"\ninclude "spendcomb-detected.bean"\n',
        encoding="utf-8",
    )
    init_adapter = BeancountAdapter(init_main, ledger_root=init_dir)
    created = init_adapter.write_subscriptions_bean([])
    assert created == init_subs.resolve() and init_subs.exists()
    # Unrelated missing include still fails closed
    init_main.write_text(
        'option "operating_currency" "USD"\n'
        'include "spendcomb-detected.bean"\n'
        'include "other_missing.bean"\n',
        encoding="utf-8",
    )
    init_subs.unlink()
    with pytest.raises(ConfigurationError, match="other_missing"):
        init_adapter.write_subscriptions_bean([])
    assert not init_subs.exists()


def test_story41_status_provenance_legacy_v01_and_posted_status(tmp_path: Path) -> None:
    main = tmp_path / "prov.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Clean" "Normal"\n'
        '  spendcomb_id: "C1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
        '2026-12-01 * "UserTagged" "Keep tag" #anomaly\n'
        '  spendcomb_id: "U1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
        '2026-12-01 * "Legacy" "From v01" #anomaly\n'
        '  spendcomb_id: "L1"\n'
        '  spendcomb_verdict: "fraud"\n'
        "  Liabilities:CardA -15.00 USD\n"
        "  Expenses:Misc 15.00 USD\n"
        '2026-12-02 * "Twin" "Dup"\n'
        '  spendcomb_id: "T1"\n'
        "  Liabilities:CardA -25.00 USD\n"
        "  Expenses:Misc 25.00 USD\n"
        '2026-12-02 * "Twin" "Dup"\n'
        '  spendcomb_id: "T2"\n'
        "  Liabilities:CardA -25.00 USD\n"
        "  Expenses:Misc 25.00 USD\n"
        '2026-12-03 ! "Hotel" "User pending"\n'
        '  spendcomb_id: "P1"\n'
        "  Liabilities:CardA -99.00 USD\n"
        "  Expenses:Misc 99.00 USD\n",
        encoding="utf-8",
    )
    default_adapter = BeancountAdapter(main, flag_transactions=False)
    assert default_adapter.apply_verdict(_verdict("C1", "fraud", "sus"), write=True) is True
    txt = main.read_text(encoding="utf-8")
    c_block = txt.split('"Clean"')[1].split('2026-12-01 * "UserTagged"')[0]
    assert 'spendcomb_status: "reviewed"' in c_block
    assert 'spendcomb_tagged: "anomaly"' in c_block
    assert "spendcomb_flagged" not in c_block
    assert '"Clean" "Normal" #anomaly\n' in txt

    # Re-triage C1 fraud -> legit removes SpendComb-added #anomaly and spendcomb_tagged
    assert default_adapter.apply_verdict(_verdict("C1", "legit", "ok"), write=True) is True
    txt = main.read_text(encoding="utf-8")
    c_block = txt.split('"Clean"')[1].split('2026-12-01 * "UserTagged"')[0]
    assert 'spendcomb_status: "reviewed"' in c_block
    assert "spendcomb_tagged" not in c_block
    assert '"Clean" "Normal"\n' in txt

    # User-written #anomaly survives fraud -> legit and direct legit
    assert default_adapter.apply_verdict(_verdict("U1", "fraud", "check"), write=True) is True
    u_block = main.read_text(encoding="utf-8").split('"UserTagged"')[1].split('"Legacy"')[0]
    assert "spendcomb_tagged" not in u_block
    assert default_adapter.apply_verdict(_verdict("U1", "legit", "mine"), write=True) is True
    assert '"UserTagged" "Keep tag" #anomaly\n' in main.read_text(encoding="utf-8")

    # Legacy v0.1.0 fraud entry (no spendcomb_status) clears stale #anomaly on ignore/cancel
    assert default_adapter.apply_verdict(_verdict("L1", "ignore", "old"), write=True) is True
    txt = main.read_text(encoding="utf-8")
    assert '"Legacy" "From v01"\n' in txt
    assert 'spendcomb_status: "reviewed"' in txt.split('"Legacy"')[1].split('"Twin"')[0]

    # flag_transactions=True flips T1 * -> ! with spendcomb_flagged: "true" yet stays posted
    flagging = BeancountAdapter(main, flag_transactions=True)
    assert flagging.apply_verdict(_verdict("T1", "fraud", "dup"), write=True) is True
    assert flagging.apply_verdict(_verdict("P1", "fraud", "pend"), write=True) is True
    loaded = {t.tx_id: t for t in flagging.load_transactions()}
    assert loaded["T1"].status == "posted"
    assert loaded["T2"].status == "posted"
    assert loaded["P1"].status == "pending"  # user-flagged ! stays pending
    assert '2026-12-02 ! "Twin" "Dup" #anomaly\n' in main.read_text(encoding="utf-8")
    assert 'spendcomb_flagged: "true"' in main.read_text(encoding="utf-8")

    # End-to-end duplicate_charge detection still fires on T1 + T2 even when T1 is `!`
    from spendcomb.engine import run_scan

    scan_res = run_scan(
        flagging.load_transactions(),
        as_of_date=datetime.date(2026, 12, 10),
    )
    assert any(
        f.rule_id == "duplicate_charge" and f.event_date == datetime.date(2026, 12, 2)
        for f in scan_res.findings
    )

    # Codex + CodeAnt + PR #68 review: legacy v0.1.0 fraud + `!` preserves ownership on
    # re-applied `fraud` and cleanly clears `!` + `#anomaly` on subsequent `legit`/`cancel`.
    leg_bang = tmp_path / "leg_bang.bean"
    leg_bang.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 ! "LegBang" "v01" #anomaly\n'
        '  spendcomb_id: "LB1"\n'
        '  spendcomb_verdict: "fraud"\n'
        "  Liabilities:CardA -20.00 USD\n"
        "  Expenses:Misc 20.00 USD\n"
        '2026-12-01 * "UserDirect" "Mine" #anomaly\n'
        '  spendcomb_id: "UD1"\n'
        "  Liabilities:CardA -5.00 USD\n"
        "  Expenses:Misc 5.00 USD\n",
        encoding="utf-8",
    )
    lb_adapter = BeancountAdapter(leg_bang, flag_transactions=True)
    assert lb_adapter.apply_verdict(_verdict("LB1", "fraud", "reapply"), write=True) is True
    lb_txt = leg_bang.read_text(encoding="utf-8")
    assert 'spendcomb_flagged: "true"' in lb_txt
    assert 'spendcomb_tagged: "anomaly"' in lb_txt
    assert {t.tx_id: t for t in lb_adapter.load_transactions()}["LB1"].status == "posted"

    assert lb_adapter.apply_verdict(_verdict("LB1", "cancel", "done"), write=True) is True
    lb_after = leg_bang.read_text(encoding="utf-8")
    assert '2026-12-01 * "LegBang" "v01"\n' in lb_after
    assert "spendcomb_flagged" not in lb_after
    assert "spendcomb_tagged" not in lb_after

    # Direct legit on user-tagged #anomaly preserves tag
    assert lb_adapter.apply_verdict(_verdict("UD1", "legit", "ok"), write=True) is True
    assert '2026-12-01 * "UserDirect" "Mine" #anomaly\n' in leg_bang.read_text(encoding="utf-8")

    # Direct annotate_transaction unflag + tags_to_remove clears stale provenance keys
    assert lb_adapter.apply_verdict(_verdict("LB1", "fraud", "again"), write=True) is True
    assert (
        lb_adapter.annotate_transaction("LB1", unflag=True, tags_to_remove=("anomaly",), write=True)
        is True
    )
    lb_cleared = leg_bang.read_text(encoding="utf-8")
    assert '2026-12-01 * "LegBang" "v01"\n' in lb_cleared
    assert "spendcomb_flagged" not in lb_cleared
    assert "spendcomb_tagged" not in lb_cleared


def _make_finding(
    tx_id: str | None,
    rule_id: str,
    detail: str,
    *,
    score: Decimal | None = None,
    severity: str = "high",
    event_date: datetime.date = datetime.date(2026, 12, 1),
) -> object:
    from spendcomb.models import Finding

    return Finding(
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        title=f"{rule_id}: {detail}",
        detail=detail,
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("25.00"),
        event_date=event_date,
        tx_id=tx_id,
        merchant_key="testco",
        score=score,
    )


def test_annotate_findings_batch_default_and_flagged_multi_file(tmp_path: Path) -> None:
    import os
    import shutil

    from spendcomb.adapters.beancount_adapter import BatchAnnotateResult, _ledger_lock
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load
    from spendcomb.engine import run_scan
    from spendcomb.models import Finding

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside = outside_dir / "ext.bean"
    outside.write_text(
        '2026-12-03 * "ExtShop" "Outside"\n'
        '  spendcomb_id: "EXT-1"\n'
        "  Liabilities:CardA -40.00 USD\n"
        "  Expenses:Misc 40.00 USD\n",
        encoding="utf-8",
    )
    inc = ledger_dir / "extra.bean"
    inc_src = (
        '2026-12-02 * "MultiLeg" "Split"\n'
        '  spendcomb_id: "MLG-1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Liabilities:CardB -15.00 USD\n"
        "  Expenses:Misc 25.00 USD\n"
        '2026-12-04 * "MultiLine" "line one\n'
        'line two"\n'
        '  spendcomb_id: "MLH-1"\n'
        "  Liabilities:CardA -12.00 USD\n"
        "  Expenses:Misc 12.00 USD\n"
    )
    inc.write_text(inc_src, encoding="utf-8")
    main = ledger_dir / "main.bean"
    main_src = (
        'option "operating_currency" "USD"\n'
        'include "extra.bean"\n'
        f'include "{outside}"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Liabilities:CardB USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "WinCo" "First wins" ; keep note\n'
        '  spendcomb_id: "WIN-1"\n'
        "  Liabilities:CardA -50.00 USD\n"
        "  Expenses:Misc 50.00 USD\n"
        '2026-12-05 * "RevCo" "Already reviewed"\n'
        '  spendcomb_id: "REV-1"\n'
        '  spendcomb_status: "reviewed"\n'
        "  Liabilities:CardA -18.00 USD\n"
        "  Expenses:Misc 18.00 USD\n"
        '2026-12-06 * "CustomVer" "Legacy verdict"\n'
        '  spendcomb_id: "CV-1"\n'
        '  spendcomb_verdict: "custom_keep"\n'
        "  Liabilities:CardA -19.00 USD\n"
        "  Expenses:Misc 19.00 USD\n"
        '2026-12-07 * "NoScore" "Clear stale score"\n'
        '  spendcomb_id: "NS-1"\n'
        '  anomaly_score: "0.99"\n'
        "  Liabilities:CardA -22.00 USD\n"
        "  Expenses:Misc 22.00 USD\n"
    )
    main.write_text(main_src, encoding="utf-8")
    findings: list[Finding] = [
        _make_finding("WIN-1", "high_rule", "Top finding", score=Decimal("0.9125")),  # type: ignore[list-item]
        _make_finding("WIN-1", "low_rule", "Should lose", severity="low"),  # type: ignore[list-item]
        _make_finding("MLG-1-0", "leg_rule", "Multi-leg wins"),  # type: ignore[list-item]
        _make_finding("MLG-1-1", "leg_second", "Second leg ignored", severity="low"),  # type: ignore[list-item]
        _make_finding("NS-1", "price_hike", "No score rule", score=None),  # type: ignore[list-item]
        _make_finding("MLH-1", "dup", "Multiline header"),  # type: ignore[list-item]
        _make_finding("REV-1", "dup", "Reviewed skip"),  # type: ignore[list-item]
        _make_finding("CV-1", "dup", "Verdict skip"),  # type: ignore[list-item]
        _make_finding("EXT-1", "dup", "Outside root"),  # type: ignore[list-item]
        _make_finding("EXT-1", "dup2", "Outside root second"),  # type: ignore[list-item]
        _make_finding(None, "refund_overdue", "No tx id"),  # type: ignore[list-item]
        _make_finding("MISSING-ID", "ghost", "Unknown tx id"),  # type: ignore[list-item]
    ]

    load_count = 0

    def _spy_load(
        path: Path, **kwargs: object
    ) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal load_count
        load_count += 1
        return real_load(path, **kwargs)  # type: ignore[arg-type]

    adapter = BeancountAdapter(main, flag_transactions=False)
    with patch("spendcomb.adapters.beancount_adapter._load_beancount_uncached", _spy_load):
        dry = adapter.annotate_findings_batch(findings, write=False)
    assert isinstance(dry, BatchAnnotateResult)
    assert load_count == 1
    assert dry.annotated == 3
    assert dry.already_up_to_date == 0
    assert dry.skipped_no_tx == 2
    assert dry.skipped_already_reviewed == 2
    assert dry.skipped_multiline_header == 1
    assert dry.skipped_outside_root == 1
    assert dry.files_written == ()
    assert main.read_text(encoding="utf-8") == main_src
    assert inc.read_text(encoding="utf-8") == inc_src

    load_count = 0
    with patch("spendcomb.adapters.beancount_adapter._load_beancount_uncached", _spy_load):
        written = adapter.annotate_findings_batch(findings, write=True)
    # Exactly 2 uncached loads regardless of findings/files count (AC #5).
    assert load_count == 2
    assert written.annotated == 3
    assert set(written.files_written) == {main.resolve(), inc.resolve()}

    main_after = main.read_text(encoding="utf-8")
    inc_after = inc.read_text(encoding="utf-8")
    assert '2026-12-01 * "WinCo" "First wins" ; keep note\n' in main_after
    assert 'spendcomb_status: "flagged"' in main_after
    assert 'anomaly_rule: "high_rule"' in main_after
    assert 'anomaly_detail: "Top finding"' in main_after
    assert 'anomaly_score: "0.9125"' in main_after
    assert "low_rule" not in main_after
    assert "#anomaly" not in main_after
    assert 'anomaly_rule: "leg_rule"' in inc_after
    assert "leg_second" not in inc_after
    assert 'anomaly_score: "0.99"' not in main_after
    assert "spendcomb_tagged" not in main_after
    assert "spendcomb_flagged" not in main_after
    ns_block = main_after.split('2026-12-07 * "NoScore"', 1)[1]
    assert 'spendcomb_status: "flagged"' in ns_block
    assert 'anomaly_rule: "price_hike"' in ns_block
    assert 'anomaly_detail: "No score rule"' in ns_block
    assert outside.read_text(encoding="utf-8").count("spendcomb_status") == 0
    assert main_after.count('spendcomb_status: "reviewed"') == 1
    assert main_after.count('spendcomb_verdict: "custom_keep"') == 1

    # Re-running the same batch leaves bytes & mtime untouched and does only 1 load (AC #8).
    main_mtime = os.stat(main).st_mtime_ns
    inc_mtime = os.stat(inc).st_mtime_ns
    load_count = 0
    with patch("spendcomb.adapters.beancount_adapter._load_beancount_uncached", _spy_load):
        rerun = adapter.annotate_findings_batch(findings, write=True)
    assert load_count == 1
    assert rerun.annotated == 0
    assert rerun.already_up_to_date == 3
    assert rerun.files_written == ()
    assert main.read_text(encoding="utf-8") == main_after
    assert inc.read_text(encoding="utf-8") == inc_after
    assert os.stat(main).st_mtime_ns == main_mtime
    assert os.stat(inc).st_mtime_ns == inc_mtime

    # flag_transactions=True adds #anomaly, flips * -> !, and records provenance (AC #2).
    flagging = BeancountAdapter(main, flag_transactions=True)
    pre_loaded = real_load(main)
    load_count = 0
    with (
        patch("spendcomb.adapters.beancount_adapter._load_beancount_uncached", _spy_load),
        _ledger_lock(flagging.ledger_root),
    ):
        flagged_res = flagging.annotate_findings_batch(
            findings, write=True, lock_held=True, pre_loaded=pre_loaded
        )
    # With lock_held=True + pre_loaded, only the post-commit validation load runs (1 load total).
    assert load_count == 1
    assert flagged_res.annotated == 3
    flagged_main = main.read_text(encoding="utf-8")
    assert '2026-12-01 ! "WinCo" "First wins" #anomaly ; keep note\n' in flagged_main
    assert 'spendcomb_tagged: "anomaly"' in flagged_main
    assert 'spendcomb_flagged: "true"' in flagged_main

    # Copy examples/household.bean and verify BC-0017 receives its highest-priority finding.
    hh_copy = tmp_path / "household.bean"
    shutil.copy2("examples/household.bean", hh_copy)
    hh_adapter = BeancountAdapter(hh_copy)
    hh_scan = run_scan(hh_adapter.load_transactions())
    bc17_findings = [f for f in hh_scan.findings if f.tx_id == "BC-0017"]
    assert len(bc17_findings) >= 1
    hh_res = hh_adapter.annotate_findings_batch(hh_scan.findings, write=True)
    assert hh_res.annotated >= 1
    hh_txt = hh_copy.read_text(encoding="utf-8")
    assert f'anomaly_rule: "{bc17_findings[0].rule_id}"' in hh_txt


def test_annotate_findings_batch_rolls_back_all_files_on_error(tmp_path: Path) -> None:
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load

    inc = tmp_path / "sub.bean"
    inc_src = (
        '2026-12-02 * "Beta" "Included"\n'
        '  spendcomb_id: "B1"\n'
        "  Liabilities:CardA -15.00 USD\n"
        "  Expenses:Misc 15.00 USD\n"
    )
    main = tmp_path / "main.bean"
    main_src = (
        'option "operating_currency" "USD"\n'
        'include "sub.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "Alpha" "Main"\n'
        '  spendcomb_id: "A1"\n'
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
    )
    main.write_text(main_src, encoding="utf-8")
    inc.write_text(inc_src, encoding="utf-8")

    calls = 0

    def _fail_second(
        path: Path, **kwargs: object
    ) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal calls
        calls += 1
        entries, errs, opts = real_load(path, **kwargs)  # type: ignore[arg-type]
        if calls > 1:
            return (list(entries), [*errs, "simulated batch error"], dict(opts))
        return (list(entries), list(errs), dict(opts))

    adapter = BeancountAdapter(main)
    findings = [
        _make_finding("A1", "dup", "Alpha dup"),
        _make_finding("B1", "dup", "Beta dup"),
    ]
    with (
        patch("spendcomb.adapters.beancount_adapter._load_beancount_uncached", _fail_second),
        pytest.raises(LedgerRollbackError),
    ):
        adapter.annotate_findings_batch(findings, write=True)  # type: ignore[arg-type]
    assert main.read_text(encoding="utf-8") == main_src
    assert inc.read_text(encoding="utf-8") == inc_src

    # Mid-write OSError rolls back all touched files and wraps as LedgerRollbackError (AC #6).
    real_restore = BeancountAdapter._restore_target
    write_calls = 0

    def _fail_second_write(target: Path, original: str, orig_mode: int) -> None:
        nonlocal write_calls
        write_calls += 1
        if write_calls == 2:
            raise OSError("disk full")
        real_restore(target, original, orig_mode)

    with (
        patch.object(BeancountAdapter, "_restore_target", staticmethod(_fail_second_write)),
        pytest.raises(LedgerRollbackError, match="disk full"),
    ):
        adapter.annotate_findings_batch(findings, write=True)  # type: ignore[arg-type]
    assert main.read_text(encoding="utf-8") == main_src
    assert inc.read_text(encoding="utf-8") == inc_src


def test_annotate_findings_batch_sanitizes_rejects_nonfinite_and_verdict_lifecycle(
    tmp_path: Path,
) -> None:
    main = tmp_path / "edge.bean"
    src = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        '2026-12-01 * "FalsyBool" "Keep"\n'
        '  spendcomb_id: "FB-1"\n'
        "  spendcomb_verdict: FALSE\n"
        "  Liabilities:CardA -10.00 USD\n"
        "  Expenses:Misc 10.00 USD\n"
        '2026-12-02 * "FalsyZero" "Keep"\n'
        '  spendcomb_id: "FZ-1"\n'
        "  spendcomb_verdict: 0\n"
        "  Liabilities:CardA -11.00 USD\n"
        "  Expenses:Misc 11.00 USD\n"
        '2026-12-03 * "CleanMe" "Control"\n'
        '  spendcomb_id: "CM-1"\n'
        "  Liabilities:CardA -12.00 USD\n"
        "  Expenses:Misc 12.00 USD\n"
        '2026-12-04 ! "UserBang" "Manual" #anomaly\n'
        '  spendcomb_id: "UB-1"\n'
        "  Liabilities:CardA -13.00 USD\n"
        "  Expenses:Misc 13.00 USD\n"
    )
    main.write_text(src, encoding="utf-8")
    adapter = BeancountAdapter(main, flag_transactions=True)

    # Non-finite Decimal scores fail closed before editing the ledger.
    for bad in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity"), Decimal("sNaN")):
        with pytest.raises(ValueError, match="Non-finite"):
            adapter.annotate_findings_batch(
                [_make_finding("CM-1", "ecod", "bad score", score=bad)],  # type: ignore[list-item]
                write=True,
            )
    assert main.read_text(encoding="utf-8") == src

    # Unquoted falsy verdicts (FALSE, 0) are skipped; control/line-sep chars stripped;
    # SpendComb-flagged CM-1 loads as posted while user-flagged UB-1 stays pending;
    # subsequent legit verdict clears SpendComb #anomaly/! and preserves UB-1's.
    res = adapter.annotate_findings_batch(
        [
            _make_finding("FB-1", "dup", "skip bool"),  # type: ignore[list-item]
            _make_finding("FZ-1", "dup", "skip zero"),  # type: ignore[list-item]
            _make_finding(
                "CM-1",
                "dup\x00\x1b[31m\u2028rule",
                "bad\x00\x07\x1b]52;c;xx\x07\u2029detail",
                score=Decimal("0.75"),
            ),  # type: ignore[list-item]
            _make_finding("UB-1", "dup", "manual flag"),  # type: ignore[list-item]
        ],
        write=True,
    )
    assert res.skipped_already_reviewed == 2
    assert res.annotated == 2
    after = main.read_text(encoding="utf-8")
    assert "\x00" not in after
    assert "\x1b" not in after
    assert "\x07" not in after
    assert "\u2028" not in after
    assert "\u2029" not in after
    assert 'anomaly_rule: "dup rule"' in after
    assert 'anomaly_detail: "bad detail"' in after
    assert 'spendcomb_tagged: "anomaly"' in after
    assert 'spendcomb_flagged: "true"' in after
    txs_by_id = {t.tx_id: t for t in adapter.load_transactions()}
    assert txs_by_id["CM-1"].status == "posted"
    assert txs_by_id["UB-1"].status == "pending"

    assert adapter.apply_verdict(_verdict("CM-1", "legit", "ok"), write=True) is True
    assert adapter.apply_verdict(_verdict("UB-1", "legit", "ok"), write=True) is True
    final_txt = main.read_text(encoding="utf-8")
    assert '2026-12-03 * "CleanMe" "Control"\n' in final_txt
    assert '2026-12-04 ! "UserBang" "Manual" #anomaly\n' in final_txt
