"""Synthetic tests for multi-source merge-then-reconcile (Issue #33)."""

from __future__ import annotations

import datetime
import io
import json
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import pytest

from spendcomb import cli
from spendcomb.adapters import load_sources
from spendcomb.config import SpendCombConfig
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction
from spendcomb.normalize import collapse_cross_source_overlaps


def test_overlapping_bean_and_csv_gives_zero_duplicates_and_exit_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bean = tmp_path / "main.bean"
    csv_file = tmp_path / "card.csv"
    bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-11-01 * "StreamCo" "Monthly"\n'
        "  Expenses:Media  15.00 USD\n"
        "  Liabilities:CardA  -15.00 USD\n"
        '2026-12-01 * "StreamCo" "Monthly"\n'
        "  Expenses:Media  15.00 USD\n"
        "  Liabilities:CardA  -15.00 USD\n"
        '2026-12-03 * "CoffeeBar" "Latte"\n'
        "  Expenses:Media  6.50 USD\n"
        "  Liabilities:CardA  -6.50 USD\n",
        encoding="utf-8",
    )
    csv_file.write_text(
        "Date,Account,Description,Amount\n"
        "2026-11-01,Liabilities:CardA,StreamCo,15.00\n"
        "2026-12-01,Liabilities:CardA,StreamCo,15.00\n"
        "2026-12-03,Liabilities:CardA,CoffeeBar,6.50\n",
        encoding="utf-8",
    )
    rc = cli.main(
        [
            "scan",
            str(bean),
            str(csv_file),
            "--as-of",
            "2026-12-10",
            "--fail-on-high",
            "--json",
        ]
    )
    assert rc == 0
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["transactions_scanned"] == 3
    assert not any(f["rule_id"] == "duplicate_charge" for f in out["findings"])
    assert "Collapsed 3 overlapping row(s) across 2 sources." in cap.err


def test_intra_source_double_charge_preserved_for_1_and_2_copies_in_other_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = datetime.date(2026, 12, 5)
    src1 = [
        Transaction("a1", d, "Liabilities:CardA", "ShopX", "x", Decimal("22.00"), "USD"),
        Transaction("a2", d, "Liabilities:CardA", "ShopX", "x", Decimal("22.00"), "USD"),
    ]
    solo = run_scan(src1, as_of_date=d)
    solo_dups = [(f.rule_id, f.amount, f.event_date) for f in solo.findings]

    for other_copies in (1, 2):
        src2 = [
            Transaction(f"b{i}", d, "Liabilities:CardA", "ShopX", "x", Decimal("22.00"), "USD")
            for i in range(other_copies)
        ]
        merged, report = collapse_cross_source_overlaps([("s1", src1), ("s2", src2)])
        assert len(merged) == 2
        assert report.collapsed_count == other_copies
        merged_res = run_scan(merged, as_of_date=d)
        assert [(f.rule_id, f.amount, f.event_date) for f in merged_res.findings] == solo_dups

    # Subcommands accept --source and positional targets cleanly.
    c1 = tmp_path / "one.csv"
    c2 = tmp_path / "two.csv"
    c1.write_text(
        "Date,Account,Description,Amount\n2026-12-05,CardA,ShopX,22.00\n", encoding="utf-8"
    )
    c2.write_text(
        "Date,Account,Description,Amount\n2026-12-05,CardA,ShopX,22.00\n", encoding="utf-8"
    )
    for cmd in ("subscriptions", "anomalies", "verify-refunds"):
        assert cli.main([cmd, str(c1), "--source", str(c2), "--source-format", "csv"]) == 0
        capsys.readouterr()


def test_plaid_removed_unlinked_and_pending_with_bean_and_csv(tmp_path: Path) -> None:
    # Unlinked removed pending row + posted CSV at same AND different amounts (AC #6).
    plaid_rem = tmp_path / "plaid_rem.json"
    plaid_rem.write_text(
        json.dumps(
            {
                "accounts": [{"account_id": "acc1", "name": "Liabilities:CardA"}],
                "added": [
                    {
                        "transaction_id": "p-rem-same",
                        "account_id": "acc1",
                        "date": "2026-12-01",
                        "name": "Bistro",
                        "amount": 25.0,
                        "iso_currency_code": "USD",
                        "pending": True,
                    },
                    {
                        "transaction_id": "p-rem-diff",
                        "account_id": "acc1",
                        "date": "2026-12-02",
                        "name": "FuelStop",
                        "amount": 1.0,
                        "iso_currency_code": "USD",
                        "pending": True,
                    },
                ],
                "removed": [
                    {"transaction_id": "p-rem-same"},
                    {"transaction_id": "p-rem-diff"},
                ],
            }
        ),
        encoding="utf-8",
    )
    csv_posted = tmp_path / "posted.csv"
    csv_posted.write_text(
        "Date,Account,Description,Amount\n"
        "2026-12-01,Liabilities:CardA,Bistro,25.00\n"
        "2026-12-02,Liabilities:CardA,FuelStop,48.50\n",
        encoding="utf-8",
    )
    txs, removed, _ = load_sources([(plaid_rem, "plaid"), (csv_posted, "csv")])
    assert removed == frozenset({"p-rem-same", "p-rem-diff"})
    res = run_scan(txs, removed_ids=removed, as_of_date=datetime.date(2026, 12, 10))
    assert res.transactions_scanned == 2
    assert not any(
        f.rule_id in ("duplicate_charge", "ambiguous_pending_match") for f in res.findings
    )

    # Pending Plaid row + posted copies in .bean and CSV (AC #7), copying explicit link.
    d = datetime.date(2026, 12, 3)
    pend = Transaction(
        "p-1", d, "Liabilities:CardA", "Diner", "d", Decimal("40.00"), "USD", status="pending"
    )
    bean_post = Transaction(
        "b-1",
        d + datetime.timedelta(days=1),
        "Liabilities:CardA",
        "Diner",
        "d",
        Decimal("40.00"),
        "USD",
    )
    csv_post = Transaction(
        "c-1",
        d + datetime.timedelta(days=1),
        "Liabilities:CardA",
        "Diner",
        "d",
        Decimal("40.00"),
        "USD",
        pending_tx_id="p-1",
    )
    merged, rep = collapse_cross_source_overlaps(
        [("plaid", [pend]), ("bean", [bean_post]), ("csv", [csv_post])]
    )
    assert rep.collapsed_count == 1
    assert any(t.pending_tx_id == "p-1" for t in merged)
    res2 = run_scan(merged, as_of_date=datetime.date(2026, 12, 10))
    assert res2.transactions_scanned == 1
    assert not any(
        f.rule_id in ("duplicate_charge", "ambiguous_pending_match") for f in res2.findings
    )


def test_cross_source_tx_id_collision_distinct_charges_both_kept(tmp_path: Path) -> None:
    c1 = tmp_path / "a.csv"
    c2 = tmp_path / "b.csv"
    c1.write_text(
        "ID,Date,Account,Description,Amount\nrow-1,2026-12-01,CardA,CafeOne,10.00\n",
        encoding="utf-8",
    )
    c2.write_text(
        "ID,Date,Account,Description,Amount\nrow-1,2026-12-01,CardA,CafeTwo,25.00\n",
        encoding="utf-8",
    )
    txs, _, rep = load_sources([(c1, "csv"), (c2, "csv")])
    assert len(txs) == 2
    assert len({t.tx_id for t in txs}) == 2
    assert rep.collapsed_count == 0
    res = run_scan(txs, as_of_date=datetime.date(2026, 12, 10))
    assert res.transactions_scanned == 2


def test_removed_row_never_wins_overlap() -> None:
    d = datetime.date(2026, 12, 1)
    rem_row = Transaction(
        "rem-1", d, "CardA", "Bookshop", "b", Decimal("18.00"), "USD", adapter="plaid"
    )
    keep_row = Transaction(
        "csv-1", d, "CardA", "Bookshop", "b", Decimal("18.00"), "USD", adapter="csv"
    )
    merged, rep = collapse_cross_source_overlaps(
        [("plaid", [rem_row]), ("csv", [keep_row])],
        removed_ids=frozenset({"rem-1"}),
    )
    assert rep.collapsed_count == 0
    res = run_scan(merged, removed_ids=frozenset({"rem-1"}), as_of_date=d)
    assert res.transactions_scanned == 1
    assert res.findings == () or all(f.tx_id != "rem-1" for f in res.findings)


def test_simplefin_url_dns_pinned_and_credentials_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sfin_url = "https://user-token:supersecret@example.com/simplefin"
    payload = json.dumps(
        {
            "accounts": [
                {
                    "id": "sf1",
                    "name": "CardA",
                    "currency": "USD",
                    "transactions": [
                        {
                            "id": "t1",
                            "posted": int(
                                datetime.datetime(2026, 12, 1, tzinfo=datetime.UTC).timestamp()
                            ),
                            "amount": "-12.00",
                            "payee": "CloudCo",
                            "description": "CloudCo",
                        }
                    ],
                }
            ]
        }
    ).encode("utf-8")
    csv_dup = tmp_path / "dup.csv"
    csv_dup.write_text(
        "Date,Account,Description,Amount\n2026-12-01,CardA,CloudCo,12.00\n", encoding="utf-8"
    )

    class _Resp(io.BytesIO):
        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _Opener:
        def open(self, req: object, timeout: int = 30) -> _Resp:
            return _Resp(payload)

    with (
        patch(
            "spendcomb.adapters.simplefin.resolve_pinned_address", return_value="93.184.216.34"
        ) as spy_dns,
        patch("spendcomb.adapters.simplefin.build_safe_opener", return_value=_Opener()) as spy_open,
    ):
        txs, _, rep = load_sources([(sfin_url, "auto"), (csv_dup, "csv")])
    spy_dns.assert_called_once()
    assert spy_open.call_args.kwargs["pinned_address"] == "93.184.216.34"
    assert len(txs) == 1
    assert rep.collapsed_count == 1
    assert "supersecret" not in rep.collapsed[0].kept_source_label
    assert "user-token" not in rep.collapsed[0].kept_source_label

    with (
        patch("spendcomb.adapters.simplefin.resolve_pinned_address", return_value="93.184.216.34"),
        patch("spendcomb.adapters.simplefin.build_safe_opener", return_value=_Opener()),
    ):
        assert cli.main(["scan", sfin_url, str(csv_dup), "--json"]) == 0
    cap = capsys.readouterr()
    assert "supersecret" not in cap.out and "supersecret" not in cap.err
    assert "user-token" not in cap.out and "user-token" not in cap.err


def test_multi_source_error_exits_one_no_partial_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = tmp_path / "good.csv"
    good.write_text(
        "Date,Account,Description,Amount\n2026-12-01,CardA,Shop,10.00\n", encoding="utf-8"
    )
    missing = tmp_path / "missing.csv"
    assert cli.main(["scan", str(good), str(missing), "--json"]) == 1
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err

    # Bad flag combinations exit 1 (ConfigurationError), not argparse 2.
    assert (
        cli.main(
            [
                "scan",
                str(good),
                "--source",
                str(good),
                "--source-format",
                "csv",
                "--source-format",
                "plaid",
            ]
        )
        == 1
    )
    assert cli.main(["scan", str(good), "--source", str(good), "--source-format", "nope"]) == 1
    assert cli.main(["scan", "https://example.invalid/feed", "--format", "csv"]) == 1
    assert cli.main(["scan", "--sandbox", "--source", str(good)]) == 1
    assert cli.main(["scan", "--sandbox", "--source-format", "csv"]) == 1
    assert cli.main(["scan", str(good), str(good), "--annotate-ledger"]) == 1
    with pytest.raises(ConfigurationError):
        load_sources([])
    with pytest.raises(ConfigurationError):
        load_sources([(good, "csv")], config=SpendCombConfig(csv_preset="chase", csv_rules=good))
    # Mixed CSV + Plaid with csv_preset applies preset only to CSV sources.
    chase_csv = tmp_path / "chase.csv"
    chase_csv.write_text(
        "Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n"
        "12/01/2026,12/01/2026,Shop,Shopping,Sale,-10.00,order\n",
        encoding="utf-8",
    )
    plaid = tmp_path / "p.json"
    plaid.write_text(json.dumps({"accounts": [], "transactions": []}), encoding="utf-8")
    load_sources([(chase_csv, "csv"), (plaid, "plaid")], config=SpendCombConfig(csv_preset="auto"))
    # Non-CSV-only with csv_preset raises ConfigurationError.
    with pytest.raises(ConfigurationError):
        load_sources([(plaid, "plaid")], config=SpendCombConfig(csv_preset="auto"))


def test_intra_source_pending_link_survives_tx_id_disambiguation(tmp_path: Path) -> None:
    d = datetime.date(2026, 12, 1)
    src0 = [
        Transaction("p-1", d, "CardA", "OtherShop", "x", Decimal("9.00"), "USD", status="pending")
    ]
    # Source 1 reuses p-1 for a different pending charge linked by its own posted row.
    src1 = [
        Transaction("p-1", d, "CardA", "CafeZ", "c", Decimal("14.00"), "USD", status="pending"),
        Transaction(
            "q-1",
            d + datetime.timedelta(days=1),
            "CardA",
            "CafeZ",
            "c",
            Decimal("15.00"),
            "USD",
            pending_tx_id="p-1",
        ),
    ]
    merged, _ = collapse_cross_source_overlaps([("s0", src0), ("s1", src1)])
    p_s1 = next(t for t in merged if t.payee == "CafeZ" and t.status == "pending")
    q_s1 = next(t for t in merged if t.payee == "CafeZ" and t.status == "posted")
    assert p_s1.tx_id == "p-1#src1"
    assert q_s1.pending_tx_id == "p-1#src1"
    res = run_scan(merged, as_of_date=datetime.date(2026, 12, 10))
    assert res.transactions_scanned == 2

    # Sign-inverted CSV warning is evaluated per CSV batch (not diluted by healthy .bean).
    bean = tmp_path / "big.bean"
    lines = [
        'option "operating_currency" "USD"\n',
        "2026-01-01 open Liabilities:CardA USD\n",
        "2026-01-01 open Expenses:Misc USD\n",
    ]
    for i in range(10):
        lines.append(
            f'2026-12-{i + 1:02d} * "Shop{i}" "x"\n'
            "  Expenses:Misc  10.00 USD\n"
            "  Liabilities:CardA  -10.00 USD\n"
        )
    bean.write_text("".join(lines), encoding="utf-8")
    inv_csv = tmp_path / "inv.csv"
    inv_rows = ["Date,Account,Description,Amount"] + [
        f"2026-12-{i + 1:02d},CardA,Inv{i},-20.00" for i in range(6)
    ]
    inv_csv.write_text("\n".join(inv_rows) + "\n", encoding="utf-8")
    warnings: list[str] = []
    load_sources([(bean, "beancount"), (inv_csv, "csv")], csv_warnings_out=warnings)
    assert len(warnings) == 1


def test_cross_source_review_regressions_removed_donated_verdict_and_urls(
    tmp_path: Path,
) -> None:
    d = datetime.date(2026, 12, 1)

    # P1: non-Plaid row sharing a Plaid removed_id is disambiguated and NOT dropped.
    csv_row = Transaction(
        "row-1", d, "CardA", "RentCo", "rent", Decimal("1200.00"), "USD", adapter="csv"
    )
    plaid_rem = Transaction(
        "row-1",
        d,
        "CardA",
        "Cafe",
        "latte",
        Decimal("5.00"),
        "USD",
        status="pending",
        adapter="plaid",
    )
    merged, _ = collapse_cross_source_overlaps(
        [("csv", [csv_row]), ("plaid", [plaid_rem])],
        removed_ids=frozenset({"row-1"}),
    )
    res_p1 = run_scan(merged, removed_ids=frozenset({"row-1"}), as_of_date=d)
    assert res_p1.transactions_scanned == 1
    assert res_p1.metadata["dropped_removed"] == "1"

    # P2 + CodeAnt PRRT_kwDOWfeIgs7JBzZX: donated_links from src2 referencing prior_ids p-1
    # must NOT be rewritten to src2's unrelated CoffeeShop p-1#src2.
    s0 = [
        Transaction(
            "p-1",
            d,
            "CardA",
            "Diner",
            "d",
            Decimal("40.00"),
            "USD",
            status="pending",
            adapter="plaid",
        )
    ]
    s1 = [
        Transaction(
            "b-1",
            d,
            "CardA",
            "Diner",
            "d",
            Decimal("40.00"),
            "USD",
            status="posted",
            adapter="beancount",
        )
    ]
    s2 = [
        Transaction(
            "p-1",
            d,
            "CardA",
            "CoffeeShop",
            "c",
            Decimal("5.00"),
            "USD",
            status="pending",
            adapter="csv",
        ),
        Transaction(
            "c-1",
            d,
            "CardA",
            "Diner",
            "d",
            Decimal("40.00"),
            "USD",
            status="posted",
            pending_tx_id="p-1",
            adapter="csv",
        ),
    ]
    m_don, _ = collapse_cross_source_overlaps([("plaid", s0), ("bean", s1), ("csv", s2)])
    res_don = run_scan(m_don, as_of_date=d)
    assert res_don.transactions_scanned == 2
    assert res_don.metadata["linked_pairs"] == "1"

    # CodeAnt PRRT_kwDOWfeIgs7JBzZZ: two kept p-1 rows in src1 preserve first rename in src_renamed.
    t0 = [
        Transaction(
            "p-1",
            d,
            "CardA",
            "Prior",
            "x",
            Decimal("1.00"),
            "USD",
            status="pending",
            adapter="plaid",
        )
    ]
    t1 = [
        Transaction(
            "p-1",
            d,
            "CardA",
            "Hotel",
            "h",
            Decimal("200.00"),
            "USD",
            status="pending",
            adapter="csv",
        ),
        Transaction(
            "p-1", d, "CardA", "Cafe", "c", Decimal("8.00"), "USD", status="pending", adapter="csv"
        ),
        Transaction(
            "q-1",
            d,
            "CardA",
            "Hotel",
            "h",
            Decimal("200.00"),
            "USD",
            status="posted",
            pending_tx_id="p-1",
            adapter="csv",
        ),
    ]
    m_dup, _ = collapse_cross_source_overlaps([("s0", t0), ("s1", t1)])
    q_row = next(t for t in m_dup if t.tx_id == "q-1")
    h_row = next(t for t in m_dup if t.payee == "Hotel" and t.status == "pending")
    assert q_row.pending_tx_id == h_row.tx_id

    # P3: intra-source duplicate tx_id in src0 must NOT rewire q-1 to the second p-1 row.
    m_intra, _ = collapse_cross_source_overlaps([("s0", t1), ("s1", t0)])
    q_intra = next(t for t in m_intra if t.tx_id == "q-1")
    h_intra = next(t for t in m_intra if t.payee == "Hotel" and t.status == "pending")
    assert q_intra.pending_tx_id == h_intra.tx_id

    # P2: inline verdict from later Beancount source propagates when CSV precedes it.
    v_csv = [Transaction("csv-1", d, "CardA", "ShopX", "x", Decimal("25.00"), "USD", adapter="csv")]
    v_bean = [
        Transaction(
            "b-1",
            d,
            "CardA",
            "ShopX",
            "x",
            Decimal("25.00"),
            "USD",
            adapter="beancount",
            verdict="legit",
        )
    ]
    v_merged, _ = collapse_cross_source_overlaps([("csv", v_csv), ("bean", v_bean)])
    assert v_merged[0].verdict == "legit"

    # P3: whitespace-prefixed & non-HTTP URLs redact credentials in ConfigurationError.
    for bad_url in (
        " https://user:secretpass@example.com/simplefin",
        "ftp://user:secretpass@example.com/export.csv",
    ):
        with pytest.raises(ConfigurationError) as exc_info:
            load_sources([(bad_url, "csv")])
        assert "secretpass" not in str(exc_info.value)
    with pytest.raises(ConfigurationError) as exc_ftp:
        load_sources([("ftp://user:secretpass@example.com/export", "auto")])
    assert "secretpass" not in str(exc_ftp.value)
    assert tmp_path.exists()
