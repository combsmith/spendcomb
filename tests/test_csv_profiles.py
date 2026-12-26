"""Tests for typed CsvProfile, 5 built-in bank presets, --csv-preset, and sign warnings (#37)."""

from __future__ import annotations

import datetime
import json
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb.adapters import CsvAdapter, load_transactions_bundle
from spendcomb.adapters.csv_adapter import load_csv_transactions
from spendcomb.cli import main
from spendcomb.config import SpendCombConfig, load_config
from spendcomb.csv_profiles import (
    BUILTIN_CSV_PRESETS,
    CsvProfile,
    check_csv_sign_inversion,
    detect_csv_preset,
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


def test_pr65_review_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # P1 #1: bare \r CSV and oversized (>128 KiB) CSV field wrap cleanly as ConfigurationError
    cr_chase = tmp_path / "cr_chase.csv"
    cr_chase.write_bytes(
        b"Transaction Date,Post Date,Description,Category,Type,Amount,Memo\r"
        b"11/01/2026,11/02/2026,DEMO,Bills,Sale,-9.99,Plan\r"
    )
    cr_txs = load_csv_transactions(
        cr_chase, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase"
    )
    assert len(cr_txs) == 1 and cr_txs[0].amount == Decimal("9.99")

    big_field = tmp_path / "big_field.csv"
    big_field.write_text(
        "Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        f"11/01/2026,11/02/2026,{'A' * 150_000},Bills,Sale,-9.99,Plan\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"Malformed CSV"):
        load_csv_transactions(big_field, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase")

    # Codex: auto-detection isolates csv.Error across delimiter candidates (70k + 70k Chase row)
    big_pair = tmp_path / "big_pair.csv"
    big_pair.write_text(
        "Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        f"11/01/2026,11/02/2026,{'D' * 70_000},Bills,Sale,-9.99,{'M' * 70_000}\n",
        encoding="utf-8",
    )
    assert len(load_csv_transactions(big_pair, preset_name="auto")) == 1

    # P2 #1: auto respects search_preamble (Chase with preamble must fail auto just like explicit)
    chase_pre = tmp_path / "chase_pre.csv"
    chase_pre.write_text(
        "Export Info\n"
        "Line 2\n"
        "Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        "11/01/2026,11/02/2026,DEMO,Bills,Sale,-9.99,Plan\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"No built-in CSV preset matched"):
        load_csv_transactions(chase_pre, preset_name="auto")

    # P2 #1: semicolon malformed UTF-8 file reports split headers instead of single comma cell
    bad_spk = tmp_path / "bad_spk.csv"
    bad_spk.write_text(
        "Auftragskonto;Buchungstag;Valutadatum;WrongCol\n1;2;3;4\n", encoding="utf-8"
    )
    with pytest.raises(ConfigurationError, match=r"Auftragskonto.*WrongCol"):
        load_csv_transactions(bad_spk, preset_name="auto")

    # P2 #2: column order mismatch, duplicate header count, closest variant, and 25-row preamble
    reordered = tmp_path / "reordered.csv"
    reordered.write_text(
        "Post Date,Transaction Date,Description,Category,Type,Amount,Memo\n"
        "11/02/2026,11/01/2026,DEMO,Bills,Sale,-9.99,Plan\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"column order mismatch"):
        load_csv_transactions(reordered, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase")

    chase_v2_typo = tmp_path / "chase_v2_typo.csv"
    chase_v2_typo.write_text(
        "Card,Transaction Date,Post Date,Description,Categor,Type,Amount,Memo\n"
        "1111,11/01/2026,11/02/2026,DEMO,Bills,Sale,-9.99,Plan\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"unexpected: \['Categor'\]"):
        load_csv_transactions(
            chase_v2_typo, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase"
        )

    ing_hdr = (_FIXTURES / "ing-de.csv").read_text(encoding="utf-8").splitlines()[-3:]
    ing_24 = tmp_path / "ing24.csv"
    ing_24.write_bytes(
        ("\n".join([f"Meta {i}" for i in range(24)] + ing_hdr) + "\n").encode("latin-1")
    )
    assert (
        len(
            load_csv_transactions(
                ing_24, preset_name="ing-de", profile=BUILTIN_CSV_PRESETS["ing-de"]
            )
        )
        == 2
    )
    ing_25 = tmp_path / "ing25.csv"
    ing_25.write_bytes(
        ("\n".join([f"Meta {i}" for i in range(25)] + ing_hdr) + "\n").encode("latin-1")
    )
    with pytest.raises(ConfigurationError, match=r"25 non-empty rows"):
        load_csv_transactions(ing_25, profile=BUILTIN_CSV_PRESETS["ing-de"], preset_name="ing-de")

    # Auto-detect bounds by CSV records, not physical lines (quoted multiline preamble)
    ing_ml = tmp_path / "ing-multiline.csv"
    ing_ml.write_bytes(
        ("\n".join([f"Meta {i}" for i in range(23)] + ['"Meta a', 'b"'] + ing_hdr) + "\n").encode(
            "latin-1"
        )
    )
    assert detect_csv_preset(ing_ml.read_bytes())[0] == "ing-de"

    # P2 #3: empty --csv-preset "" fails closed (exit 1) on sandbox, URL, and CSV
    assert main(["scan", "--sandbox", "--csv-preset", ""]) == 1
    assert main(["scan", "https://example.invalid/sfin", "--csv-preset", ""]) == 1
    assert main(["scan", str(_FIXTURES / "chase.csv"), "--csv-preset", ""]) == 1
    assert main(["scan", "https://example.invalid/sfin", "--csv-preset", "chase"]) == 1
    capsys.readouterr()

    # P2 #4, #5, #9: invalid default_currency, delimiters, codecs, has_header=False, __post_init__
    for bad_raw in [
        {"default_currency": None, "columns": {"date": "d", "amount": "a"}},
        {"default_currency": True, "columns": {"date": "d", "amount": "a"}},
        {"delimiter": "\n", "columns": {"date": "d", "amount": "a"}},
        {"delimiter": '"', "columns": {"date": "d", "amount": "a"}},
        {"delimiter": "\x00", "columns": {"date": "d", "amount": "a"}},
        {"encoding": "zlib", "columns": {"date": "d", "amount": "a"}},
        {"encoding": "rot_13", "columns": {"date": "d", "amount": "a"}},
        {"has_header": False, "columns": {"date": "Date", "amount": 1}},
    ]:
        with pytest.raises(ConfigurationError):
            parse_csv_profile("bad", bad_raw)

    with pytest.raises(ConfigurationError):
        CsvProfile(columns=(("date", 0), ("amount", -1)))
    with pytest.raises(ConfigurationError):
        CsvProfile(columns=(("date", 0), ("amount", 1), ("account", 2), ("card_suffix", 3)))
    with pytest.raises(ConfigurationError):
        CsvProfile(has_header=False, columns=(("date", "Date"), ("amount", 1)))
    with pytest.raises(ConfigurationError, match=r"not a text encoding"):
        CsvProfile(encoding="zlib", columns=(("date", 0), ("amount", 1)))

    # P2 #6: YAML trimmed key collision & invalid mapping/key types
    dup_cfg = tmp_path / "dup.yaml"
    dup_cfg.write_text(
        'csv_profiles:\n  bank:\n    columns: {date: "D", amount: "A"}\n'
        '  " bank ":\n    columns: {date: "D", amount: "A"}\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"Duplicate csv_profiles key"):
        load_config(dup_cfg)
    bad_map_cfg = tmp_path / "bad_map.yaml"
    bad_map_cfg.write_text("csv_profiles: [1, 2]\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"must be a mapping"):
        load_config(bad_map_cfg)
    bad_key_cfg = tmp_path / "bad_key.yaml"
    bad_key_cfg.write_text("csv_profiles:\n  123: {}\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"keys must be strings"):
        load_config(bad_key_cfg)

    # P2 #7: legacy non-profile path uses strict UTF-8 and rejects duplicate headers
    bad_legacy_utf8 = tmp_path / "bad_legacy.csv"
    bad_legacy_utf8.write_bytes(b"date,payee,amount\n2026-11-01,Caf\xffShop,5.00\n")
    with pytest.raises(ConfigurationError, match=r"decode CSV"):
        load_csv_transactions(bad_legacy_utf8)
    dup_hdr = tmp_path / "dup_hdr.csv"
    dup_hdr.write_text("date,payee,amount,amount\n2026-11-01,Shop,10.00,99.99\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"duplicate column"):
        load_csv_transactions(dup_hdr)

    # P2 #8 & Codex: skip_rows counts blank preamble lines; has_header=False out-of-range raises
    blank_pre = tmp_path / "blank_pre.csv"
    blank_pre.write_text("Report\n\nDate;Amount\n2026-11-01;12.50\n", encoding="utf-8")
    skip_profile = parse_csv_profile(
        "blankpre",
        {"delimiter": ";", "skip_rows": 2, "columns": {"date": "Date", "amount": "Amount"}},
    )
    bp_txs = load_csv_transactions(blank_pre, profile=skip_profile)
    assert len(bp_txs) == 1 and bp_txs[0].amount == Decimal("12.50")

    no_hdr_profile = parse_csv_profile(
        "nohdr",
        {
            "delimiter": ";",
            "has_header": False,
            "skip_rows": 1,
            "columns": {"date": 0, "payee": 1, "amount": 2},
        },
    )
    no_hdr_csv = tmp_path / "nohdr.csv"
    no_hdr_csv.write_text("skip me\n2026-11-01;Demo;7.25\n", encoding="utf-8")
    assert load_csv_transactions(no_hdr_csv, profile=no_hdr_profile)[0].amount == Decimal("7.25")
    with pytest.raises(ConfigurationError, match=r"skip_rows"):
        load_csv_transactions(
            no_hdr_csv,
            profile=CsvProfile(
                delimiter=";",
                has_header=False,
                skip_rows=10,
                columns=(("date", 0), ("amount", 2)),
            ),
        )

    # P2 #10 & P3 #4: preset_name without profile fails; eager decimal/thousands conflict
    with pytest.raises(ConfigurationError, match=r"requires profile"):
        load_csv_transactions(_FIXTURES / "chase.csv", preset_name="chase")
    with pytest.raises(ConfigurationError, match=r"conflicts with thousands_separator"):
        CsvAdapter(
            _FIXTURES / "chase.csv",
            profile=BUILTIN_CSV_PRESETS["chase"],
            decimal_separator=",",
        )

    # CodeAnt & Codex: explicit thousands_separator disambiguates inference when decimal is None
    comma_group_profile = parse_csv_profile(
        "us-grp",
        {
            "delimiter": ";",
            "date_format": "%Y-%m-%d",
            "thousands_separator": ",",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    cg_csv = tmp_path / "cg.csv"
    cg_csv.write_text("Date;Payee;Amount\n2026-11-01;Demo;1,234\n", encoding="utf-8")
    assert load_csv_transactions(cg_csv, profile=comma_group_profile)[0].amount == Decimal("1234")

    dot_group_profile = parse_csv_profile(
        "eu-grp",
        {
            "delimiter": ";",
            "date_format": "%Y-%m-%d",
            "thousands_separator": ".",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    dg_csv = tmp_path / "dg.csv"
    dg_csv.write_text("Date;Payee;Amount\n2026-11-01;Demo;1.234\n", encoding="utf-8")
    assert load_csv_transactions(dg_csv, profile=dot_group_profile)[0].amount == Decimal("1234")

    no_grp_infer = parse_csv_profile(
        "ng-inf",
        {
            "delimiter": ";",
            "date_format": "%Y-%m-%d",
            "thousands_separator": "",
            "columns": {"date": "Date", "payee": "Payee", "amount": "Amount"},
        },
    )
    assert load_csv_transactions(dg_csv, profile=no_grp_infer)[0].amount == Decimal("1.234")

    # P3 #7: exact 80% sign threshold, amex 3-col, empty CSV, CLI --config + subcommands
    def _mk(n_neg: int, total: int) -> list[Transaction]:
        return [
            Transaction(
                f"t-{i}",
                datetime.date(2026, 11, 1),
                "Card",
                "Shop",
                "m",
                Decimal("-1.00") if i < n_neg else Decimal("1.00"),
                "USD",
            )
            for i in range(total)
        ]

    assert check_csv_sign_inversion(_mk(4, 5)) is None
    assert check_csv_sign_inversion(_mk(5, 5)) is not None
    assert check_csv_sign_inversion(_mk(4, 6)) is None
    assert check_csv_sign_inversion(_mk(5, 6)) is not None
    assert check_csv_sign_inversion(_mk(8, 10)) is None
    assert check_csv_sign_inversion(_mk(9, 10)) is not None

    amex3 = tmp_path / "amex3.csv"
    amex3.write_text("Date,Description,Amount\n11/01/2026,Demo,14.50\n", encoding="utf-8")
    assert load_csv_transactions(amex3, preset_name="auto")[0].account == "CSV:Amex"

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("\n   \n", encoding="utf-8")
    assert (
        load_csv_transactions(empty_csv, profile=BUILTIN_CSV_PRESETS["chase"], preset_name="chase")
        == []
    )

    cfg_yaml = tmp_path / "custom.yaml"
    cfg_yaml.write_text(
        """csv_profiles:
  my-semi:
    delimiter: ";"
    columns:
      date: "Date"
      payee: "Payee"
      amount: "Amount"
""",
        encoding="utf-8",
    )
    my_csv = tmp_path / "my.csv"
    my_csv.write_text("Date;Payee;Amount\n2026-11-01;Demo;12.00\n", encoding="utf-8")
    for subcmd in ("subscriptions", "anomalies", "verify-refunds"):
        assert (
            main([subcmd, str(my_csv), "--config", str(cfg_yaml), "--csv-preset", "my-semi"]) == 0
        )
    capsys.readouterr()


def test_auto_detect_ignores_delimiter_only_blank_rows(tmp_path: Path) -> None:
    body = (_FIXTURES / "ing-de.csv").read_text(encoding="utf-8")
    p = tmp_path / "ing-blank.csv"
    p.write_bytes((";;;;;;;;\n" * 40 + body).encode("latin-1"))
    txs = load_csv_transactions(p, preset_name="auto")
    assert txs


def test_yaml_csv_amount_sign_marks_override(tmp_path: Path) -> None:
    cfg_path = tmp_path / "c.yaml"
    cfg_path.write_text("csv_amount_sign: outflow_negative\n", encoding="utf-8")
    cfg = load_config(cfg_path)
    assert cfg.csv_amount_sign == "outflow_negative"
    assert cfg.csv_amount_sign_overridden is True
    assert load_config(None).csv_amount_sign_overridden is False


def test_auto_detect_handles_bom_followed_by_blank_line(tmp_path):
    raw = (_FIXTURES / "chase.csv").read_bytes()
    p = tmp_path / "bom_chase.csv"
    p.write_bytes(b"\xef\xbb\xbf\n" + raw)
    assert load_csv_transactions(p, preset_name="auto") == load_csv_transactions(
        _FIXTURES / "chase.csv", preset_name="auto"
    )


def test_many_header_columns_load_quickly(tmp_path):
    p = tmp_path / "wide.csv"
    p.write_text("date,amount," + ",".join(f"c{i}" for i in range(20000)) + "\n")
    assert load_csv_transactions(p) == []
