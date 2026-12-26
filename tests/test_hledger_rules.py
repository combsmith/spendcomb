"""Tests for the safe 6-directive hledger .csv.rules subset (#38)."""

from __future__ import annotations

import datetime
import json
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb.adapters.csv_adapter import load_csv_transactions
from spendcomb.adapters.hledger_rules import load_hledger_rules_profile
from spendcomb.cli import main
from spendcomb.exceptions import ConfigurationError, InputLimitError


def test_all_six_directives_and_signs(tmp_path: Path) -> None:
    rules = tmp_path / "bank.csv.rules"
    rules.write_text(
        """# synthetic rules written from scratch
; semicolon comment
skip 2
fields date, , description, comment, account1, amount, balance
date-format %-d/%-m/%Y
decimal-mark ,
separator ;
currency EUR
""",
        encoding="utf-8",
    )
    csv_path = tmp_path / "bank.csv"
    csv_path.write_text(
        "Bank Export\n"
        "\n"
        "Date;Unused;Desc;Memo;Acct;Amount;Bal\n"
        "4/1/2026;x;Demo Cafe;Coffee;Assets:Checking;-12,50;100,00\n"
        "15/11/2026;x;Demo Refund;Credit;Assets:Checking;5,25;105,25\n",
        encoding="utf-8",
    )
    profile = load_hledger_rules_profile(rules)
    txs = load_csv_transactions(csv_path, profile=profile)
    assert [
        (t.posted_date, t.payee, t.narration, t.account, t.amount, t.currency) for t in txs
    ] == [
        (
            datetime.date(2026, 1, 4),
            "Demo Cafe",
            "Coffee",
            "Assets:Checking",
            Decimal("12.50"),
            "EUR",
        ),
        (
            datetime.date(2026, 11, 15),
            "Demo Refund",
            "Credit",
            "Assets:Checking",
            Decimal("-5.25"),
            "EUR",
        ),
    ]
    # Rules file is never modified
    assert "skip 2" in rules.read_text(encoding="utf-8")


def test_amount_in_amount_out_and_skip_bare_and_separators(tmp_path: Path) -> None:
    rules_tab = tmp_path / "tab.csv.rules"
    rules_tab.write_text(
        "skip\nseparator TAB\nfields date, description, amount-in, amount-out, currency\n",
        encoding="utf-8",
    )
    csv_tab = tmp_path / "tab.csv"
    csv_tab.write_text(
        "Date\tDesc\tIn\tOut\tCur\n"
        "2026.11.02\tDemo Store\t0.00\t19.99\tusd\n"
        "2026.11.05\tDemo Refund\t4.50\t0.00\tUSD\n",
        encoding="utf-8",
    )
    txs = load_csv_transactions(csv_tab, profile=load_hledger_rules_profile(rules_tab))
    assert [(t.posted_date, t.amount, t.currency) for t in txs] == [
        (datetime.date(2026, 11, 2), Decimal("19.99"), "USD"),
        (datetime.date(2026, 11, 5), Decimal("-4.50"), "USD"),
    ]

    # Header-only CSV with bare `skip` returns []
    header_only = tmp_path / "hdr_only.csv"
    header_only.write_text("Date\tDesc\tIn\tOut\tCur\n", encoding="utf-8")
    assert load_csv_transactions(header_only, profile=load_hledger_rules_profile(rules_tab)) == []

    # Space separator (case-insensitive) and repeated directive (last wins)
    rules_sp = tmp_path / "sp.csv.rules"
    rules_sp.write_text(
        "separator ;\n"
        "separator space\n"
        "skip 5\n"
        "skip 0\n"
        "date-format %F\n"
        "fields date, description, amount\n",
        encoding="utf-8",
    )
    csv_sp = tmp_path / "sp.csv"
    csv_sp.write_text("2026-11-01 Shop -3.00\n", encoding="utf-8")
    assert load_csv_transactions(csv_sp, profile=load_hledger_rules_profile(rules_sp))[
        0
    ].amount == Decimal("3.00")


def test_unsupported_lines_all_reported_and_never_exec_or_open(tmp_path: Path) -> None:
    canary = tmp_path / "canary_must_not_exist"
    missing_inc = tmp_path / "missing_include.rules"
    rules = tmp_path / "unsafe.csv.rules"
    rules.write_text(
        f"fields date, description, amount\n"
        f"include {missing_inc}\n"
        f"source | touch {canary}\n"
        f"if DEMO\n"
        f"  account2 Expenses:Food\n"
        f"account1 Assets:Checking\n"
        f"amount -%amount\n"
        f"newest-first\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_info:
        load_hledger_rules_profile(rules)
    msg = str(exc_info.value)
    for expected in (
        "line 2 (include)",
        "line 3 (source)",
        "line 4 (if)",
        "line 5 (indented)",
        "line 6 (account1)",
        "line 7 (amount)",
        "line 8 (newest-first)",
    ):
        assert expected in msg, f"Missing {expected!r} in {msg!r}"
    assert not canary.exists()
    assert not missing_inc.exists()


def test_date_format_defaults_currency_and_field_validation(tmp_path: Path) -> None:
    # Unsupported % specifier and trailing %
    bad_fmt = tmp_path / "bad_fmt.csv.rules"
    bad_fmt.write_text("fields date, amount\ndate-format %Q\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"unsupported date-format specifier '%Q'"):
        load_hledger_rules_profile(bad_fmt)

    trail_fmt = tmp_path / "trail_fmt.csv.rules"
    trail_fmt.write_text("fields date, amount\ndate-format %Y-%m-%\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"trailing '%'"):
        load_hledger_rules_profile(trail_fmt)

    # %e and %_m translation
    pad_rules = tmp_path / "pad.csv.rules"
    pad_rules.write_text(
        "fields date, amount\ndate-format %e.%_m.%Y\n",
        encoding="utf-8",
    )
    pad_csv = tmp_path / "pad.csv"
    pad_csv.write_text("4.3.2026,-7.50\n", encoding="utf-8")
    assert load_csv_transactions(pad_csv, profile=load_hledger_rules_profile(pad_rules))[
        0
    ].posted_date == datetime.date(2026, 3, 4)

    # Ambiguous slash dates and decimals fail closed when omitted from rules
    plain_rules = tmp_path / "plain.csv.rules"
    plain_rules.write_text("fields date, amount\n", encoding="utf-8")
    prof = load_hledger_rules_profile(plain_rules)

    ambig_date = tmp_path / "ambig_date.csv"
    ambig_date.write_text("04/05/2026,-10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"ambiguous slash date"):
        load_csv_transactions(ambig_date, profile=prof)

    ambig_dec = tmp_path / "ambig_dec.csv"
    ambig_dec.write_text('2026-11-01,"1,234"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"ambiguous amount"):
        load_csv_transactions(ambig_dec, profile=prof)

    bad_dot_date = tmp_path / "bad_dot.csv"
    bad_dot_date.write_text("2026.13.40,-5.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"invalid date"):
        load_csv_transactions(bad_dot_date, profile=prof)

    # Currency symbol rejected both in directive and in CSV currency column
    sym_rules = tmp_path / "sym.csv.rules"
    sym_rules.write_text("fields date, amount\ncurrency $\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"3-letter ISO currency code"):
        load_hledger_rules_profile(sym_rules)

    cur_col_rules = tmp_path / "curcol.csv.rules"
    cur_col_rules.write_text("fields date, amount, currency\n", encoding="utf-8")
    cur_col_csv = tmp_path / "curcol.csv"
    cur_col_csv.write_text("2026-11-01,-5.00,$\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"3-letter ISO currency code"):
        load_csv_transactions(cur_col_csv, profile=load_hledger_rules_profile(cur_col_rules))

    # Numbered posting fields rejected; duplicate/conflicting/missing fields rejected
    for label, text in [
        ("numbered_amt", "fields date, amount, amount2\n"),
        ("numbered_cur", "fields date, amount, currency1\n"),
        ("dup_mapped", "fields date, description, description, amount\n"),
        ("combo", "fields date, amount, amount-in\n"),
        ("no_date", "fields description, amount\n"),
        ("no_amt", "fields date, description\n"),
        ("empty_fields", "fields  ,  \n"),
        ("missing_fields", "skip 1\n"),
        ("bad_skip", "skip abc\nfields date, amount\n"),
        ("bad_dec", "decimal-mark :\nfields date, amount\n"),
        ("bad_sep", "separator ::\nfields date, amount\n"),
    ]:
        p = tmp_path / f"{label}.rules"
        p.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigurationError):
            load_hledger_rules_profile(p)

    # skip_rows exceeding non-empty rows raises
    skip_over = tmp_path / "skip_over.rules"
    skip_over.write_text("skip 3\nfields date, amount\n", encoding="utf-8")
    one_row = tmp_path / "one.csv"
    one_row.write_text("2026-11-01,-1.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"exceeds 1 non-empty rows"):
        load_csv_transactions(one_row, profile=load_hledger_rules_profile(skip_over))


def test_cli_csv_rules_sibling_ignored_and_safety_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rules = tmp_path / "export.csv.rules"
    rules.write_text(
        "skip 1\nseparator ;\ndate-format %d.%m.%Y\ndecimal-mark ,\n"
        "fields date, description, amount\ncurrency EUR\n",
        encoding="utf-8",
    )
    csv_path = tmp_path / "export.csv"
    csv_path.write_text(
        "Datum;Name;Betrag\n02.11.2026;Demo Shop;-14,99\n",
        encoding="utf-8",
    )
    # Sibling export.csv.rules is NOT auto-discovered
    assert main(["scan", str(csv_path), "--json"]) == 1
    capsys.readouterr()

    # Works across scan subcommands when passed explicitly
    for cmd in ("scan", "subscriptions", "anomalies", "verify-refunds"):
        assert main([cmd, str(csv_path), "--csv-rules", str(rules), "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["transactions_scanned"] == 1

    # Mutual exclusivity and invalid targets fail closed (exit 1)
    assert main(["scan", str(csv_path), "--csv-rules", str(rules), "--csv-preset", "auto"]) == 1
    assert main(["scan", "--sandbox", "--csv-rules", str(rules)]) == 1
    assert main(["scan", "https://example.invalid/sfin", "--csv-rules", str(rules)]) == 1
    bean = Path(__file__).resolve().parent.parent / "examples" / "household.bean"
    assert main(["scan", str(bean), "--csv-rules", str(rules)]) == 1
    capsys.readouterr()

    # verdict set supports --csv-rules end-to-end
    state = tmp_path / "state.yaml"
    txs = load_csv_transactions(csv_path, profile=load_hledger_rules_profile(rules))
    assert (
        main(
            [
                "verdict",
                "set",
                txs[0].tx_id,
                "cancel",
                "--subscription-slug",
                "demo-shop",
                "--target",
                str(csv_path),
                "--csv-rules",
                str(rules),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    assert state.exists() and "demo-shop" in state.read_text(encoding="utf-8")
    # verdict set rejects combining --csv-rules with --csv-preset
    assert (
        main(
            [
                "verdict",
                "set",
                txs[0].tx_id,
                "cancel",
                "--subscription-slug",
                "demo-shop-2",
                "--target",
                str(csv_path),
                "--csv-rules",
                str(rules),
                "--csv-preset",
                "chase",
                "--state",
                str(state),
                "--write",
            ]
        )
        == 1
    )
    capsys.readouterr()

    # Symlink, line cap, document cap, and invalid UTF-8 checks
    link = tmp_path / "link.rules"
    link.symlink_to(rules)
    with pytest.raises(ConfigurationError, match=r"symlink"):
        load_hledger_rules_profile(link)

    bad_utf8 = tmp_path / "bad.rules"
    bad_utf8.write_bytes(b"fields date, amount\n# \xff\n")
    with pytest.raises(ConfigurationError, match=r"decode CSV rules"):
        load_hledger_rules_profile(bad_utf8)

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SPENDCOMB_MAX_LINE_BYTES", "10")
        with pytest.raises(InputLimitError, match=r"SPENDCOMB_MAX_LINE_BYTES"):
            load_hledger_rules_profile(rules)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SPENDCOMB_MAX_DOCUMENT_BYTES", "10")
        with pytest.raises(InputLimitError):
            load_hledger_rules_profile(rules)
