"""Tests for typed CsvProfile, 5 built-in bank presets, --csv-preset, and sign warnings (#37)."""

from __future__ import annotations

import datetime
import json
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb.adapters import load_transactions_bundle
from spendcomb.adapters.csv_adapter import load_csv_transactions
from spendcomb.cli import main
from spendcomb.config import SpendCombConfig, load_config
from spendcomb.csv_profiles import (
    BUILTIN_CSV_PRESETS,
    check_csv_sign_inversion,
    parse_csv_profile,
    resolve_csv_profile,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import Transaction

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "csv"


def test_all_five_builtin_presets_and_auto_detection(tmp_path: Path) -> None:
    # 1. Chase (with and without leading Card column)
    chase = load_csv_transactions(
        _FIXTURES / "chase.csv", profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase"
    )
    assert [(t.posted_date, t.amount, t.currency) for t in chase] == [
        (datetime.date(2026, 11, 2), Decimal("15.99"), "USD"),
        (datetime.date(2026, 11, 6), Decimal("42.50"), "USD"),
        (datetime.date(2026, 11, 11), Decimal("-15.99"), "USD"),
    ]
    chase_auto = load_csv_transactions(_FIXTURES / "chase.csv", preset_name="auto")
    assert chase_auto == chase

    chase_card = tmp_path / "chase_card.csv"
    chase_card.write_text(
        "Card,Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        "1111,11/01/2026,11/02/2026,DEMO APP,Bills,Sale,-9.99,Plan\n",
        encoding="utf-8",
    )
    cc_txs = load_csv_transactions(chase_card, preset_name="auto")
    assert cc_txs[0].account == "Card Ending 1111"
    assert cc_txs[0].amount == Decimal("9.99")

    # 2. Amex (charges positive, refunds negative)
    amex = load_csv_transactions(_FIXTURES / "amex.csv", preset_name="auto")
    assert [(t.account, t.amount) for t in amex] == [
        ("Card Ending 0001", Decimal("25.00")),
        ("Card Ending 0001", Decimal("6.50")),
        ("Card Ending 0001", Decimal("-10.00")),
    ]

    # 3. Capital One (zero-filled Debit/Credit columns)
    cap1 = load_csv_transactions(_FIXTURES / "capital-one.csv", preset_name="auto")
    assert [(t.posted_date, t.account, t.amount) for t in cap1] == [
        (datetime.date(2026, 11, 2), "Card Ending 1111", Decimal("12.50")),
        (datetime.date(2026, 11, 6), "Card Ending 1111", Decimal("-25.00")),
    ]

    # 4. ING Germany (dynamically converted to iso-8859-1; picks col 8 EUR, not col 6 USD)
    ing_latin = tmp_path / "ing-de.csv"
    ing_latin.write_bytes((_FIXTURES / "ing-de.csv").read_text(encoding="utf-8").encode("latin-1"))
    ing = load_csv_transactions(ing_latin, preset_name="auto")
    assert [(t.posted_date, t.payee, t.amount, t.currency) for t in ing] == [
        (datetime.date(2026, 11, 2), "Demo Bäckerei", Decimal("12.50"), "EUR"),
        (datetime.date(2026, 11, 10), "Demo Bäckerei", Decimal("-12.50"), "EUR"),
    ]
    ing_named = load_csv_transactions(
        ing_latin, profile=BUILTIN_CSV_PRESETS["ing-de"], preset_name="ing-de"
    )
    assert ing_named == ing

    # 5. Sparkasse CSV-CAMT (dynamically converted to cp1252)
    spk_cp = tmp_path / "sparkasse-camt.csv"
    spk_cp.write_bytes(
        (_FIXTURES / "sparkasse-camt.csv").read_text(encoding="utf-8").encode("cp1252")
    )
    spk = load_csv_transactions(spk_cp, preset_name="auto")
    assert [(t.posted_date, t.payee, t.amount, t.currency) for t in spk] == [
        (datetime.date(2026, 11, 3), "Demo Verlag", Decimal("9.99"), "EUR"),
        (datetime.date(2026, 11, 12), "Demo Verlag", Decimal("-9.99"), "EUR"),
    ]


def test_custom_csv_profile_yaml_and_validation(tmp_path: Path) -> None:
    cfg_file = tmp_path / "spendcomb.yaml"
    cfg_file.write_text(
        """csv_profiles:
  euro-bank:
    delimiter: ";"
    encoding: "utf-8"
    skip_rows: 3
    date_format: "%d/%m/%Y"
    decimal_separator: ","
    thousands_separator: "."
    amount_sign: "outflow_negative"
    default_account: "Assets:EuroBank"
    default_currency: "EUR"
    columns:
      date: "Booking"
      payee: "Merchant"
      amount: "Total"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    euro_csv = tmp_path / "euro.csv"
    euro_csv.write_text(
        "Bank Export Line 1\n"
        "Account: SYN-0001\n"
        "Range: 2026-11\n"
        "Booking;Merchant;Total\n"
        "04/11/2026;Demo Shop;-1.234,56\n",
        encoding="utf-8",
    )
    txs = load_csv_transactions(euro_csv, profile=cfg.csv_profiles["euro-bank"])
    assert len(txs) == 1
    assert txs[0].posted_date == datetime.date(2026, 11, 4)
    assert txs[0].amount == Decimal("1234.56")
    assert txs[0].currency == "EUR"
    assert txs[0].account == "Assets:EuroBank"

    # Validation errors name profile and key
    for bad_name, bad_raw in [
        ("chase", {"columns": {"date": "d", "amount": "a"}}),
        ("auto", {"columns": {"date": "d", "amount": "a"}}),
        ("x", {"unknown_key": 1, "columns": {"date": "d", "amount": "a"}}),
        ("x", {"delimiter": ";;", "columns": {"date": "d", "amount": "a"}}),
        ("x", {"encoding": "no-such-codec", "columns": {"date": "d", "amount": "a"}}),
        ("x", {"skip_rows": -1, "columns": {"date": "d", "amount": "a"}}),
        ("x", {"columns": {"date": "d", "amount": "a", "account": "ac", "card_suffix": "cs"}}),
        ("x", {"columns": {"date": "d"}}),
        ("x", {"columns": {"date": "d", "amount": "a", "debit": "db"}}),
        (
            "x",
            {
                "decimal_separator": ",",
                "thousands_separator": ",",
                "columns": {"date": "d", "amount": "a"},
            },
        ),
        ("x", {"amount_sign": "flipped", "columns": {"date": "d", "amount": "a"}}),
        ("x", {"default_currency": "123", "columns": {"date": "d", "amount": "a"}}),
    ]:
        with pytest.raises(ConfigurationError):
            parse_csv_profile(bad_name, bad_raw)

    with pytest.raises(ConfigurationError, match=r"amex.*chase.*auto"):
        resolve_csv_profile("missing-bank", cfg.csv_profiles)

    # Space/NBSP thousands separators work; empty string ("") rejects grouping
    space_profile = parse_csv_profile(
        "fr-space",
        {
            "delimiter": ";",
            "date_format": "%d/%m/%Y",
            "decimal_separator": ",",
            "thousands_separator": " ",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    space_csv = tmp_path / "space.csv"
    space_csv.write_text("Date;Payee;Amount\n04/11/2026;Demo;1 234,56\n", encoding="utf-8")
    assert load_csv_transactions(space_csv, profile=space_profile)[0].amount == Decimal("1234.56")
    nbsp_csv = tmp_path / "nbsp.csv"
    nbsp_csv.write_text("Date;Payee;Amount\n04/11/2026;Demo;1\u00a0234,56\n", encoding="utf-8")
    assert load_csv_transactions(nbsp_csv, profile=space_profile)[0].amount == Decimal("1234.56")

    # Space thousands separator with decimal_separator=None still infers cleanly
    space_infer = parse_csv_profile(
        "fr-infer",
        {
            "delimiter": ";",
            "date_format": "%d/%m/%Y",
            "thousands_separator": " ",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    assert load_csv_transactions(space_csv, profile=space_infer)[0].amount == Decimal("1234.56")

    no_group_profile = parse_csv_profile(
        "no-group",
        {
            "delimiter": ";",
            "date_format": "%d/%m/%Y",
            "decimal_separator": ",",
            "thousands_separator": "",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    grouped_csv = tmp_path / "grouped.csv"
    grouped_csv.write_text("Date;Payee;Amount\n04/11/2026;Demo;1.234,56\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"invalid decimal"):
        load_csv_transactions(grouped_csv, profile=no_group_profile)


def test_preset_header_mismatch_line_cap_strict_encoding_and_debit_credit(tmp_path: Path) -> None:
    # Header mismatch lists missing and unexpected columns even when preset chosen by name
    bad_hdr = tmp_path / "bad_chase.csv"
    bad_hdr.write_text(
        "Transaction Date,Post Date,Description,Extra,Amount,Memo\n"
        "11/01/2026,11/02/2026,Demo,x,-5.00,m\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"missing:.*Category.*unexpected:.*Extra"):
        load_csv_transactions(bad_hdr, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase")

    # Auto with zero matches raises listing headers and candidates
    with pytest.raises(ConfigurationError, match=r"Extra.*chase"):
        load_csv_transactions(bad_hdr, preset_name="auto")

    # Non-zero values in BOTH debit and credit raise ConfigurationError
    both_dc = tmp_path / "both_dc.csv"
    both_dc.write_text(
        "date,payee,debit,credit\n2026-11-01,Shop,10.00,5.00\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"both debit and credit"):
        load_csv_transactions(both_dc)

    # Zero-filled debit 0.00 with credit 25.00 -> -25.00
    zero_dc = tmp_path / "zero_dc.csv"
    zero_dc.write_text(
        "date,payee,debit,credit\n2026-11-01,Refund,0.00,25.00\n",
        encoding="utf-8",
    )
    assert load_csv_transactions(zero_dc)[0].amount == Decimal("-25.00")

    # Strict encoding rejects invalid UTF-8 bytes on profile path
    bad_enc = tmp_path / "bad_enc.csv"
    bad_enc.write_bytes(b"Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n\xff")
    with pytest.raises(ConfigurationError, match=r"decode CSV"):
        load_csv_transactions(bad_enc, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase")

    # Line cap enforced on CSV reads
    long_csv = tmp_path / "long.csv"
    long_csv.write_text("date,payee,amount\n2026-11-01," + ("A" * 100) + ",5.00\n")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SPENDCOMB_MAX_LINE_BYTES", "40")
        with pytest.raises(InputLimitError, match=r"SPENDCOMB_MAX_LINE_BYTES"):
            load_csv_transactions(long_csv)


def test_cli_csv_preset_and_sign_inversion_warning(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Preset scan succeeds via CLI --json, and explicit --csv-amount-sign overrides preset
    code = main(["scan", str(_FIXTURES / "chase.csv"), "--csv-preset", "chase", "--json"])
    assert code == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["transactions_scanned"] == 3
    assert captured.err == ""

    _, default_txs, _ = load_transactions_bundle(
        _FIXTURES / "chase.csv",
        config=SpendCombConfig(csv_preset="chase"),
    )
    _, flipped_txs, _ = load_transactions_bundle(
        _FIXTURES / "chase.csv",
        config=SpendCombConfig(
            csv_preset="chase",
            csv_amount_sign="outflow_positive",
            csv_amount_sign_overridden=True,
        ),
    )
    assert [t.amount for t in default_txs] == [
        Decimal("15.99"),
        Decimal("42.50"),
        Decimal("-15.99"),
    ]
    assert [t.amount for t in flipped_txs] == [
        Decimal("-15.99"),
        Decimal("-42.50"),
        Decimal("15.99"),
    ]

    # End-to-end CLI proof: 6 negative outflows under chase preset normally stay positive,
    # whereas --csv-amount-sign outflow_positive overrides chase and triggers inversion warning.
    chase_six = tmp_path / "chase_six.csv"
    chase_six.write_text(
        "Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        + "\n".join(
            f"11/{d:02d}/2026,11/{d:02d}/2026,DEMO SHOP,Bills,Sale,-12.00,m" for d in range(1, 7)
        )
        + "\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "scan",
                str(chase_six),
                "--csv-preset",
                "chase",
                "--csv-amount-sign",
                "outflow_positive",
                "--json",
            ]
        )
        == 0
    )
    ovr_out = capsys.readouterr()
    assert "amount_sign" in ovr_out.err
    assert json.loads(ovr_out.out)["transactions_scanned"] == 6

    # 2. Error exits 1 for unknown preset, --sandbox, and non-CSV input
    assert main(["scan", str(_FIXTURES / "chase.csv"), "--csv-preset", "bogus"]) == 1
    assert main(["scan", "--sandbox", "--csv-preset", "chase"]) == 1
    bean = Path(__file__).resolve().parent.parent / "examples" / "household.bean"
    assert main(["scan", str(bean), "--csv-preset", "chase"]) == 1
    capsys.readouterr()

    # 3. Sign-inversion warning emitted once on stderr without changing amounts/stdout/exit code
    inv_csv = tmp_path / "inverted.csv"
    rows = ["date,payee,amount"] + [f"2026-11-{day:02d},DemoShop,-10.00" for day in range(1, 7)]
    inv_csv.write_text("\n".join(rows) + "\n", encoding="utf-8")
    inv_code = main(["scan", str(inv_csv), "--json"])
    assert inv_code == 0
    inv_out = capsys.readouterr()
    assert "--csv-preset" in inv_out.err and "amount_sign" in inv_out.err
    assert json.loads(inv_out.out)["transactions_scanned"] == 6

    # Pure helper returns None below threshold
    few = [
        Transaction(
            f"t-{i}", datetime.date(2026, 11, 1), "Card", "Shop", "m", Decimal("-5.00"), "USD"
        )
        for i in range(4)
    ]
    assert check_csv_sign_inversion(few) is None
