"""Tests for all Ring 1 stdlib adapters and format auto-detection."""

from __future__ import annotations

import datetime
import io
import json
import sqlite3
import zipfile
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from spendcomb._safe_io import read_bounded_response
from spendcomb.adapters import (
    ActualAdapter,
    CsvAdapter,
    FireflyAdapter,
    HledgerAdapter,
    OfxAdapter,
    PlaidAdapter,
    SimpleFinAdapter,
    detect_format,
    load_actual_transactions,
    load_csv_transactions,
    load_firefly_transactions,
    load_hledger_transactions,
    load_ofx_transactions,
    load_plaid_transactions,
    load_simplefin_transactions,
    load_transactions_auto,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError, UnsafeEndpointError
from spendcomb.models import VerdictRecord


def _dummy_verdict(tx_id: str) -> VerdictRecord:
    return VerdictRecord(
        tx_id=tx_id,
        fingerprint="fp",
        verdict="legit",
        reviewed_at=datetime.date(2026, 12, 23),
        note="ok",
    )


def test_read_bounded_response() -> None:
    assert read_bounded_response(io.BytesIO(b"hello world"), limit=32) == b"hello world"
    with pytest.raises(InputLimitError):
        read_bounded_response(io.BytesIO(b"x" * 64), limit=16)


def test_csv_adapter_aliases_signs_and_collisions(tmp_path: Path) -> None:
    path = tmp_path / "bank.csv"
    path.write_text(
        "Transaction Date,Merchant,Memo,Amount,Currency,Status\n"
        "12/01/2026,Cafe One,Latte,-5.50,usd,posted\n"
        "12/01/2026,Cafe One,Latte,-5.50,usd,posted\n"
        "12/02/2026,Refund Store,Credit,20.00,USD,pending\n"
        "\n",
        encoding="utf-8",
    )
    txs = load_csv_transactions(
        path,
        amount_sign="outflow_negative",
        default_account="Card:1",
        date_format="%m/%d/%Y",
    )
    assert len(txs) == 3
    assert txs[0].tx_id != txs[1].tx_id
    assert txs[0].amount == Decimal("5.50")
    assert txs[2].amount == Decimal("-20.00")
    assert txs[2].status == "pending"

    split_csv = tmp_path / "split.csv"
    split_csv.write_text(
        "date,payee,debit,credit\n2026-12-01,Shop,10.00,\n2026-12-02,Shop,,(10.00)\n",
        encoding="utf-8",
    )
    split_txs = CsvAdapter(split_csv).load_transactions()
    assert [t.amount for t in split_txs] == [Decimal("10.00"), Decimal("-10.00")]
    assert CsvAdapter(split_csv).apply_verdict(_dummy_verdict("1"), write=True) is False
    assert detect_format(path) == "csv"


def test_ofx_xml_sgml_and_xxe_rejection(tmp_path: Path) -> None:
    xxe = tmp_path / "evil.ofx"
    xxe.write_text('<!DOCTYPE foo [<!ENTITY xxe "boom">]><OFX/>', encoding="utf-8")
    with pytest.raises(InputLimitError, match="DOCTYPE/ENTITY"):
        load_ofx_transactions(xxe)

    ofx_xml = tmp_path / "stmt.qfx"
    ofx_xml.write_text(
        '<?xml version="1.0"?><OFX><CURDEF>USD</CURDEF><ACCTID>1111</ACCTID>'
        "<BANKTRANLIST>"
        "<STMTTRN><DTPOSTED>20261201120000</DTPOSTED><TRNAMT>-14.99</TRNAMT>"
        "<FITID>A1</FITID><NAME>StreamFlix</NAME><MEMO>Sub</MEMO></STMTTRN>"
        "<STMTTRN><DTPOSTED>20261202</DTPOSTED><TRNAMT>14.99</TRNAMT>"
        "<NAME>StreamFlix</NAME></STMTTRN>"
        "</BANKTRANLIST></OFX>",
        encoding="utf-8",
    )
    xml_txs = OfxAdapter(ofx_xml).load_transactions()
    assert len(xml_txs) == 2
    assert xml_txs[0].amount == Decimal("14.99")
    assert xml_txs[1].amount == Decimal("-14.99")
    assert xml_txs[0].account == "OFX:1111"
    assert OfxAdapter(ofx_xml).apply_verdict(_dummy_verdict("ofx-A1"), write=True) is False

    ofx_sgml = tmp_path / "legacy.ofx"
    ofx_sgml.write_text(
        "OFXHEADER:100\n<OFX><CURDEF>USD<ACCTID>2222<STMTTRN>"
        "<DTPOSTED>20261205<TRNAMT>-9.99<FITID>S1<NAME>NewsCo</STMTTRN></OFX>",
        encoding="utf-8",
    )
    sgml_txs = load_ofx_transactions(ofx_sgml)
    assert len(sgml_txs) == 1 and sgml_txs[0].payee == "NewsCo"
    assert sgml_txs[0].amount == Decimal("9.99")


def test_plaid_sync_and_materialized_schemas(tmp_path: Path) -> None:
    sync_file = tmp_path / "sync.json"
    sync_file.write_text(
        json.dumps(
            {
                "accounts": [{"account_id": "acc1", "name": "Card One"}],
                "added": [
                    {
                        "transaction_id": "p1",
                        "account_id": "acc1",
                        "date": "2026-12-01",
                        "name": "Bistro",
                        "amount": 50.0,
                        "pending": True,
                    },
                    {
                        "transaction_id": "q1",
                        "account_id": "acc1",
                        "date": "2026-12-02",
                        "merchant_name": "Bistro",
                        "amount": 60.0,
                        "pending": False,
                        "pending_transaction_id": "p1",
                    },
                    {
                        "transaction_id": "rem1",
                        "account_id": "acc1",
                        "date": "2026-12-01",
                        "name": "Gone",
                        "amount": 1.0,
                        "pending": True,
                    },
                ],
                "modified": [],
                "removed": [{"transaction_id": "rem1"}],
            }
        ),
        encoding="utf-8",
    )
    assert detect_format(sync_file) == "plaid"
    txs = PlaidAdapter(sync_file).load_transactions()
    assert [t.tx_id for t in txs] == ["q1"]
    assert txs[0].reconciled_from_pending_id == "p1"
    assert txs[0].account == "Card One"
    assert PlaidAdapter(sync_file).apply_verdict(_dummy_verdict("q1"), write=True) is False

    mat_file = tmp_path / "mat.json"
    mat_file.write_text(
        json.dumps(
            {
                "accounts": [{"account_id": "a2", "official_name": "Checking"}],
                "transactions": [
                    {
                        "transaction_id": "m1",
                        "account_id": "a2",
                        "date": "2026-12-03",
                        "name": "Cloud",
                        "amount": "19.99",
                        "iso_currency_code": "USD",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert detect_format(mat_file) == "plaid"
    assert load_plaid_transactions(mat_file)[0].account == "Checking"


def test_simplefin_local_and_mocked_https(tmp_path: Path) -> None:
    sample = {
        "accounts": [
            {
                "name": "Main Checking",
                "currency": "USD",
                "transactions": [
                    {"id": "1", "posted": 1733011200, "amount": "-14.99", "payee": "Stream"},
                    {
                        "id": "2",
                        "posted": 0,
                        "transacted_date": 1733097600,
                        "amount": "-5.00",
                        "description": "Pending Cafe",
                    },
                ],
            }
        ]
    }
    sf_file = tmp_path / "simplefin.json"
    sf_file.write_text(json.dumps(sample), encoding="utf-8")
    assert detect_format(sf_file) == "simplefin"
    txs = SimpleFinAdapter(sf_file).load_transactions()
    assert [(t.amount, t.status) for t in txs] == [
        (Decimal("14.99"), "posted"),
        (Decimal("5.00"), "pending"),
    ]
    assert SimpleFinAdapter(sf_file).apply_verdict(_dummy_verdict("sfin-1"), write=True) is False

    # Verify Basic Auth stripped from URL and SSRF blocks non-global host.
    captured_headers: dict[str, str] = {}

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self, n: int = -1) -> bytes:
            data = json.dumps(sample).encode("utf-8")
            if not hasattr(self, "_sent"):
                self._sent = True
                return data
            return b""

    class _FakeOpener:
        def open(self, req: Any, timeout: int = 30) -> _FakeResp:
            captured_headers.update(dict(req.header_items()))
            assert "s3cr3t" not in req.full_url
            return _FakeResp()

    with (
        patch(
            "spendcomb.adapters.simplefin.resolve_pinned_address",
            return_value="93.184.216.34",
        ) as mock_pin,
        patch(
            "spendcomb.adapters.simplefin.build_safe_opener",
            return_value=_FakeOpener(),
        ) as mock_opener,
    ):
        remote_txs = load_simplefin_transactions("HTTPS://alice:s3cr3t@bridge.example/simplefin")
    assert len(remote_txs) == 2
    assert captured_headers.get("Authorization", "").startswith("Basic ")
    mock_pin.assert_called_once()
    assert mock_opener.call_args.kwargs["pinned_address"] == "93.184.216.34"

    with pytest.raises(UnsafeEndpointError):
        load_simplefin_transactions("https://alice:s3cr3t@127.0.0.1/simplefin")

    # SpendCombError passes through unwrapped; generic transport errors become ConfigurationError.
    from spendcomb.adapters.simplefin import fetch_simplefin_payload

    cred = ":".join(["u1", "p1"])
    sfin_url = f"https://{cred}@sfin-test.invalid/api"

    class _BoomOpener:
        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def open(self, req: Any, timeout: int = 30) -> Any:
            raise self._exc

    with (
        patch(
            "spendcomb.adapters.simplefin.resolve_pinned_address",
            return_value="93.184.216.34",
        ),
        patch(
            "spendcomb.adapters.simplefin.build_safe_opener",
            return_value=_BoomOpener(InputLimitError("too big")),
        ),
    ):
        with pytest.raises(InputLimitError, match="too big"):
            fetch_simplefin_payload(sfin_url)

    with (
        patch(
            "spendcomb.adapters.simplefin.resolve_pinned_address",
            return_value="93.184.216.34",
        ),
        patch(
            "spendcomb.adapters.simplefin.build_safe_opener",
            return_value=_BoomOpener(OSError("network down")),
        ),
    ):
        with pytest.raises(ConfigurationError, match=r"\*\*\*:\*\*\*"):
            fetch_simplefin_payload(sfin_url)


def test_hledger_json_exact_decimal_and_transfer_skip(tmp_path: Path) -> None:
    payload = [
        {
            "tdate": "2026-12-01",
            "tdescription": "StreamFlix",
            "tcomment": "Monthly",
            "tstatus": "Cleared",
            "tpostings": [
                {
                    "paccount": "Liabilities:CardA",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"decimalMantissa": -1499, "decimalPlaces": 2},
                        }
                    ],
                },
                {
                    "paccount": "Expenses:Streaming",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"decimalMantissa": 1499, "decimalPlaces": 2},
                        }
                    ],
                },
            ],
        },
        {
            "tdate": "2026-12-02",
            "tdescription": "Card Payment",
            "tpostings": [
                {
                    "paccount": "Assets:Checking",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"amantissa": -50000, "adecimalplaces": 2},
                        }
                    ],
                },
                {
                    "paccount": "Liabilities:CardA",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"amantissa": 50000, "adecimalplaces": 2},
                        }
                    ],
                },
            ],
        },
    ]
    hl_file = tmp_path / "ledger.json"
    hl_file.write_text(json.dumps(payload), encoding="utf-8")
    assert detect_format(hl_file) == "hledger"
    txs = HledgerAdapter(hl_file).load_transactions()
    assert len(txs) == 1
    assert txs[0].amount == Decimal("14.99")
    assert txs[0].account == "Liabilities:CardA"
    assert HledgerAdapter(hl_file).apply_verdict(_dummy_verdict("x"), write=True) is False
    assert load_hledger_transactions(hl_file) == txs


def test_firefly_local_and_split_preserving_put() -> None:
    sample_path = Path("examples/firefly_transactions.json")
    assert detect_format(sample_path) == "firefly"
    txs = load_firefly_transactions(sample_path)
    # 17 withdrawals; the 1 transfer must be skipped.
    assert len(txs) == 17
    assert not any(t.tx_id == "FF-XFER" for t in txs)

    group_payload = {
        "data": {
            "id": "55",
            "attributes": {
                "transactions": [
                    {
                        "transaction_journal_id": "J1",
                        "type": "withdrawal",
                        "date": "2026-12-01",
                        "amount": "10.00",
                        "source_name": "CardA",
                        "destination_name": "Shop",
                        "tags": ["existing"],
                        "notes": "Keep me",
                    },
                    {
                        "transaction_journal_id": "J2",
                        "type": "withdrawal",
                        "date": "2026-12-01",
                        "amount": "5.00",
                        "source_name": "CardA",
                        "destination_name": "Tax",
                        "tags": [],
                        "notes": "",
                    },
                ]
            },
        }
    }
    sent: dict[str, Any] = {}

    def _fake_api(
        method: str, endpoint: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if method == "GET":
            return group_payload
        sent["method"] = method
        sent["endpoint"] = endpoint
        sent["payload"] = payload
        return group_payload

    adapter = FireflyAdapter(
        base_url="https://firefly.example",
        api_token="placeholder-tok",  # noqa: S106
        tx_group_map={"J1": "55"},
    )
    with patch.object(adapter, "_api_request", side_effect=_fake_api):
        assert adapter.apply_verdict(_dummy_verdict("J1"), write=False) is False
        assert adapter.apply_verdict(_dummy_verdict("J1"), write=True) is True

    assert sent["method"] == "PUT"
    put_body = sent["payload"]
    assert put_body["apply_rules"] is False
    assert put_body["fire_webhooks"] is False
    assert len(put_body["transactions"]) == 2
    assert "existing" in put_body["transactions"][0]["tags"]
    assert "spendcomb:legit" in put_body["transactions"][0]["tags"]
    assert "Keep me" in put_body["transactions"][0]["notes"]
    assert "[spendcomb]verdict=legit note=ok[/spendcomb]" in put_body["transactions"][0]["notes"]
    assert put_body["transactions"][1]["tags"] == []


def _create_actual_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE payees (id TEXT PRIMARY KEY, name TEXT, transfer_acct TEXT);
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY,
            acct TEXT,
            description TEXT,
            imported_description TEXT,
            notes TEXT,
            date INTEGER,
            amount INTEGER,
            cleared INTEGER,
            tombstone INTEGER,
            is_parent INTEGER,
            transferred_id TEXT
        );
        INSERT INTO accounts VALUES ('a1', 'Checking');
        INSERT INTO payees VALUES ('p1', 'StreamFlix', NULL);
        INSERT INTO payees VALUES ('p_xfer', 'Savings Transfer', 'a2');
        INSERT INTO transactions VALUES
            ('t1', 'a1', 'p1', '', 'Monthly', 20261201, -1499, 1, 0, 0, NULL);
        INSERT INTO transactions VALUES
            ('t_del', 'a1', 'p1', '', '', 20261202, -999, 1, 1, 0, NULL);
        INSERT INTO transactions VALUES
            ('t_parent', 'a1', 'p1', '', '', 20261203, -5000, 1, 0, 1, NULL);
        INSERT INTO transactions VALUES
            ('t_xfer', 'a1', 'p_xfer', '', '', 20261204, -50000, 1, 0, 0, 't_other');
        """
    )
    conn.commit()
    conn.close()


def test_actual_sqlite_and_zip_guards(tmp_path: Path) -> None:
    db_file = tmp_path / "db.sqlite"
    _create_actual_db(db_file)
    assert detect_format(tmp_path) == "actual"
    txs = ActualAdapter(tmp_path).load_transactions()
    assert len(txs) == 1
    assert txs[0].amount == Decimal("14.99")
    assert txs[0].payee == "StreamFlix"
    assert txs[0].posted_date == datetime.date(2026, 12, 1)
    assert ActualAdapter(db_file).apply_verdict(_dummy_verdict("t1"), write=True) is False

    good_zip = tmp_path / "backup.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.write(db_file, arcname="nested/db.sqlite")
    assert len(load_actual_transactions(good_zip)) == 1

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape/db.sqlite", b"bad")
    with pytest.raises(InputLimitError, match="Unsafe path"):
        load_actual_transactions(evil_zip)

    fmt, loaded = load_transactions_auto(Path("examples/household.csv"))
    assert fmt == "csv" and len(loaded) == 17
    with pytest.raises(ConfigurationError):
        load_transactions_auto(tmp_path / "bad.xyz")
    with pytest.raises(UnsafeEndpointError):
        FireflyAdapter(
            base_url="http://127.0.0.1:8080",
            api_token="placeholder-tok",  # noqa: S106
        )._api_request("GET", "/x")

    class _FireflyResp:
        def __enter__(self) -> _FireflyResp:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self, n: int = -1) -> bytes:
            if not hasattr(self, "_sent"):
                self._sent = True
                return b'{"data": []}'
            return b""

    class _FireflyOpener:
        def open(self, req: Any, timeout: int = 30) -> _FireflyResp:
            return _FireflyResp()

    with pytest.raises(ConfigurationError):
        FireflyAdapter(base_url="https://firefly.example?", api_token="tok")  # noqa: S106
    with pytest.raises(ConfigurationError):
        FireflyAdapter(base_url="https://firefly.example#frag", api_token="tok")  # noqa: S106
    with pytest.raises(ConfigurationError):
        FireflyAdapter(base_url="https://firefly.example", api_token="tok\nBad: 1")  # noqa: S106
    with (
        patch(
            "spendcomb.adapters.firefly_adapter.resolve_pinned_address",
            return_value="93.184.216.34",
        ) as mock_pin,
        patch(
            "spendcomb.adapters.firefly_adapter.build_safe_opener",
            return_value=_FireflyOpener(),
        ) as mock_opener,
    ):
        assert FireflyAdapter(
            base_url="https://firefly.example",
            api_token="placeholder-tok",  # noqa: S106
        )._api_request("GET", "/api/v1/transactions") == {"data": []}
    mock_pin.assert_called_once()
    assert mock_opener.call_args.kwargs["pinned_address"] == "93.184.216.34"


def test_adapters_dispatch_and_error_coverage(tmp_path: Path) -> None:
    # Auto-detect URL -> simplefin, .json dispatch for all formats.
    assert detect_format("https://beta-bridge.simplefin.org/simplefin") == "simplefin"
    assert detect_format(tmp_path / "x.journal") == "hledger"
    assert detect_format(tmp_path / "x.bean") == "beancount"
    bad_arr = tmp_path / "bad_arr.json"
    bad_arr.write_text(json.dumps([{"not": "hledger"}]), encoding="utf-8")
    with pytest.raises(ConfigurationError):
        detect_format(bad_arr)
    bad_json = tmp_path / "weird.json"
    bad_json.write_text(json.dumps({"unrelated": 1}), encoding="utf-8")
    with pytest.raises(ConfigurationError):
        detect_format(bad_json)

    # load_transactions_auto across explicit formats.
    assert (
        load_transactions_auto(Path("examples/firefly_transactions.json"), fmt="firefly")[0]
        == "firefly"
    )
    ofx_file = tmp_path / "a.ofx"
    ofx_file.write_text(
        "<OFX><CURDEF>USD<STMTTRN><DTPOSTED>20261201<TRNAMT>-4.00<NAME>App</STMTTRN></OFX>",
        encoding="utf-8",
    )
    assert len(load_transactions_auto(ofx_file)[1]) == 1

    plaid_file = tmp_path / "p.json"
    plaid_file.write_text(
        json.dumps({"added": [], "modified": [], "removed": []}), encoding="utf-8"
    )
    assert load_transactions_auto(plaid_file)[1] == []

    hl_file = tmp_path / "h.json"
    hl_file.write_text(json.dumps([]), encoding="utf-8")
    assert load_transactions_auto(hl_file)[1] == []

    # Firefly deposit/refund + note marker replacement + local load_transactions().
    ff_refund = tmp_path / "ff.json"
    ff_refund.write_text(
        json.dumps(
            {
                "data": [
                    {
                        "id": "g1",
                        "attributes": {
                            "transactions": [
                                {
                                    "transaction_journal_id": "r1",
                                    "type": "refund",
                                    "date": "2026-12-01",
                                    "amount": "15.00",
                                    "source_name": "StreamFlix",
                                    "destination_name": "CardA",
                                    "notes": "[spendcomb]verdict=fraud[/spendcomb]",
                                },
                                {
                                    "transaction_journal_id": "u1",
                                    "type": "opening balance",
                                    "date": "2026-12-01",
                                    "amount": "100.00",
                                },
                            ]
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ff_adapter = FireflyAdapter(ff_refund)
    loaded_ff = ff_adapter.load_transactions()
    assert len(loaded_ff) == 1 and loaded_ff[0].amount == Decimal("-15.00")
    assert ff_adapter.tx_group_map == {"r1": "g1"}

    from spendcomb.adapters.firefly_adapter import _update_spendcomb_note

    replaced = _update_spendcomb_note("hi [spendcomb]verdict=fraud[/spendcomb]", "legit", "fixed")
    assert "[spendcomb]verdict=legit note=fixed[/spendcomb]" in replaced

    # CSV error paths.
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("date,payee,amount\n2026-12-01,Shop,notnum\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_csv_transactions(bad_csv)
    miss_csv = tmp_path / "miss.csv"
    miss_csv.write_text("date,payee,amount\n2026-12-01,Shop,\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_csv_transactions(miss_csv)

    # hledger missing binary message.
    journal = tmp_path / "a.journal"
    journal.write_text("2026-12-01 Shop\n", encoding="utf-8")
    with patch("spendcomb.adapters.hledger_adapter.shutil.which", return_value=None):
        with pytest.raises(ConfigurationError, match="hledger binary not found"):
            load_hledger_transactions(journal)


def test_pr3_review_fixes_pagination_sgml_eof_query_and_hledger_args(tmp_path: Path) -> None:
    # 1. Firefly pagination fetches page 1 and page 2.
    pages = {
        "/api/v1/transactions?limit=500&page=1": {
            "data": [
                {
                    "id": "1",
                    "attributes": {
                        "transactions": [
                            {
                                "transaction_journal_id": "P1",
                                "type": "withdrawal",
                                "date": "2026-12-01",
                                "amount": "10.00",
                                "source_name": "CardA",
                                "destination_name": "One",
                            }
                        ]
                    },
                }
            ],
            "meta": {"pagination": {"total_pages": 2}},
        },
        "/api/v1/transactions?limit=500&page=2": {
            "data": [
                {
                    "id": "2",
                    "attributes": {
                        "transactions": [
                            {
                                "transaction_journal_id": "P2",
                                "type": "withdrawal",
                                "date": "2026-12-02",
                                "amount": "20.00",
                                "source_name": "CardA",
                                "destination_name": "Two",
                            }
                        ]
                    },
                }
            ],
            "meta": {"pagination": {"total_pages": 2}},
        },
    }
    ff = FireflyAdapter(
        base_url="https://firefly.example",
        api_token="placeholder-tok",  # noqa: S106
    )
    with patch.object(ff, "_api_request", side_effect=lambda m, ep, p=None: pages[ep]):
        paged = ff.load_transactions()
    assert [t.tx_id for t in paged] == ["P1", "P2"]

    # 2. OFX SGML flushes consecutive and EOF-unclosed STMTTRN records.
    unclosed = tmp_path / "unclosed.ofx"
    unclosed.write_text(
        "<OFX><CURDEF>USD"
        "<STMTTRN><DTPOSTED>20261201<TRNAMT>-5.00<FITID>U1<NAME>First"
        "<STMTTRN><DTPOSTED>20261202<TRNAMT>-6.00<FITID>U2<NAME>Second",
        encoding="utf-8",
    )
    sgml_txs = load_ofx_transactions(unclosed)
    assert [t.payee for t in sgml_txs] == ["First", "Second"]

    # 3. SimpleFIN preserves query string on /accounts URL.
    from spendcomb.adapters.simplefin import _ensure_accounts_path

    assert (
        _ensure_accounts_path("https://bridge.example/simplefin/accounts?start-date=123")
        == "https://bridge.example/simplefin/accounts?start-date=123"
    )
    assert (
        _ensure_accounts_path("https://bridge.example/simplefin?start-date=123")
        == "https://bridge.example/simplefin/accounts?start-date=123"
    )

    # 4. hledger rejects traversal and passes LEDGER_FILE=<resolved> via env.
    with pytest.raises(ConfigurationError, match="Unsafe hledger path"):
        load_hledger_transactions(Path("../escape.journal"))
    journal = tmp_path / "ok.journal"
    journal.write_text("", encoding="utf-8")
    with (
        patch("spendcomb.adapters.hledger_adapter.shutil.which", return_value="/usr/bin/hledger"),
        patch("spendcomb.adapters.hledger_adapter.subprocess.run") as run_mock,
    ):
        run_mock.return_value.stdout = "[]"
        assert load_hledger_transactions(journal) == []
        assert run_mock.call_args.args[0] == ["/usr/bin/hledger", "print", "-O", "json"]
        assert run_mock.call_args.kwargs["env"]["LEDGER_FILE"] == str(journal.resolve())


def test_cubic_regressions_across_adapters(tmp_path: Path) -> None:
    # 1. BOM-prefixed CSV loads cleanly.
    bom_csv = tmp_path / "bom.csv"
    bom_csv.write_bytes("\ufeffdate,payee,amount\n2026-12-01,Bakery,7.50\n".encode())
    assert load_csv_transactions(bom_csv)[0].payee == "Bakery"

    # 2. Multi-account OFX XML keeps CURDEF/ACCTID scoped per statement + nested PAYEE/NAME.
    multi_ofx = tmp_path / "multi.qfx"
    multi_ofx.write_text(
        "<OFX><BANKMSGSRSV1>"
        "<STMTTRNRS><STMTRS><CURDEF>USD<BANKACCTFROM><ACCTID>101</ACCTID></BANKACCTFROM>"
        "<BANKTRANLIST><STMTTRN><DTPOSTED>20261201</DTPOSTED><TRNAMT>-10.00</TRNAMT>"
        "<PAYEE><NAME>NestedCorp</NAME></PAYEE></STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS>"
        "<STMTTRNRS><STMTRS><CURDEF>EUR<BANKACCTFROM><ACCTID>202</ACCTID></BANKACCTFROM>"
        "<BANKTRANLIST><STMTTRN><DTPOSTED>20261202</DTPOSTED><TRNAMT>-20.00</TRNAMT>"
        "<NAME>EuroShop</NAME></STMTTRN></BANKTRANLIST></STMTRS></STMTTRNRS>"
        "</BANKMSGSRSV1></OFX>".replace("<CURDEF>USD", "<CURDEF>USD</CURDEF>").replace(
            "<CURDEF>EUR", "<CURDEF>EUR</CURDEF>"
        ),
        encoding="utf-8",
    )
    multi_txs = load_ofx_transactions(multi_ofx)
    assert [(t.account, t.currency, t.payee) for t in multi_txs] == [
        ("OFX:101", "USD", "NestedCorp"),
        ("OFX:202", "EUR", "EuroShop"),
    ]

    # 3. Plaid missing IDs get distinct collision-safe IDs & respect window=0.
    p_missing = tmp_path / "plaid_noid.json"
    p_missing.write_text(
        json.dumps(
            {
                "transactions": [
                    {"account_id": "a", "date": "2026-12-01", "name": "Cafe", "amount": 5.0},
                    {"account_id": "a", "date": "2026-12-01", "name": "Cafe", "amount": 5.0},
                    {
                        "transaction_id": "p_pend",
                        "account_id": "a",
                        "date": "2026-12-01",
                        "name": "Gym",
                        "amount": 25.0,
                        "pending": True,
                    },
                    {
                        "transaction_id": "p_post",
                        "account_id": "a",
                        "date": "2026-12-03",
                        "name": "Gym",
                        "amount": 25.0,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    loaded = load_plaid_transactions(p_missing, pending_window_days=0)
    assert len(loaded) == 4
    assert len({t.tx_id for t in loaded}) == 4

    # 4. SimpleFIN reads `transacted` when `posted` is 0.
    from spendcomb.adapters.simplefin import parse_simplefin_payload

    sf_txs = parse_simplefin_payload(
        {
            "accounts": [
                {
                    "name": "Card",
                    "currency": "USD",
                    "transactions": [
                        {
                            "id": "t1",
                            "posted": 0,
                            "transacted": 1733097600,
                            "amount": "-3.50",
                            "payee": "Bus",
                        }
                    ],
                }
            ]
        }
    )
    assert sf_txs[0].status == "pending" and sf_txs[0].amount == Decimal("3.50")

    # 5. Firefly skips ordinary income deposits while keeping expense-account deposits/refunds.
    from spendcomb.adapters.firefly_adapter import parse_firefly_payload

    ff_txs = parse_firefly_payload(
        {
            "data": [
                {
                    "id": "g9",
                    "attributes": {
                        "transactions": [
                            {
                                "transaction_journal_id": "inc1",
                                "type": "deposit",
                                "source_type": "Revenue account",
                                "date": "2026-12-01",
                                "amount": "1000.00",
                            },
                            {
                                "transaction_journal_id": "ref1",
                                "type": "deposit",
                                "source_type": "Expense account",
                                "date": "2026-12-02",
                                "amount": "12.00",
                                "source_name": "Shop",
                                "destination_name": "CardA",
                            },
                        ]
                    },
                }
            ]
        }
    )
    assert [t.tx_id for t in ff_txs] == ["ref1"]


def test_csv_zero_debit_credit_and_cli_amount_sign_and_url_case(tmp_path: Path) -> None:
    from spendcomb import cli
    from spendcomb.config import SpendCombConfig

    dual = tmp_path / "dual.csv"
    dual.write_text(
        "date,payee,debit,credit\n2026-12-01,Store,0.00,25.00\n2026-12-02,Store,15.99,0.00\n",
        encoding="utf-8",
    )
    txs = load_csv_transactions(dual)
    assert [t.amount for t in txs] == [Decimal("-25.00"), Decimal("15.99")]
    dual_conflict = tmp_path / "dual_conflict.csv"
    dual_conflict.write_text(
        "date,payee,debit,credit\n2026-12-03,Store,10.00,2.50\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="both debit and credit"):
        load_csv_transactions(dual_conflict)

    neg = tmp_path / "neg.csv"
    neg.write_text("date,payee,amount\n2026-12-01,Shop,-12.50\n", encoding="utf-8")
    _, loaded = load_transactions_auto(
        str(neg), config=SpendCombConfig(csv_amount_sign="outflow_negative")
    )
    assert loaded[0].amount == Decimal("12.50")
    assert detect_format("HTTPS://bridge.example/simplefin") == "simplefin"

    import json as _json

    capsys_path = tmp_path / "out.json"
    with open(capsys_path, "w", encoding="utf-8") as handle, patch("sys.stdout", handle):
        assert cli.main(["scan", str(neg), "--csv-amount-sign", "outflow_negative", "--json"]) == 0
    assert _json.loads(capsys_path.read_text(encoding="utf-8"))["transactions_scanned"] == 1

    nan_csv = tmp_path / "nan.csv"
    nan_csv.write_text("date,payee,debit,credit\n2026-12-01,Shop,NaN,0.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_csv_transactions(nan_csv)


def test_firefly_verdict_hydration_marker_strip_and_tag_cleanup() -> None:
    from spendcomb.adapters.firefly_adapter import parse_firefly_payload

    payload = {
        "data": [
            {
                "id": "g1",
                "attributes": {
                    "transactions": [
                        {
                            "transaction_journal_id": "J1",
                            "type": "withdrawal",
                            "date": "2026-12-01",
                            "amount": "19.99",
                            "source_name": "CardA",
                            "destination_name": "Shop",
                            "description": "",
                            "tags": ["existing", "spendcomb:fraud"],
                            "notes": "[spendcomb]verdict=fraud note=old[/spendcomb] Coffee",
                        },
                        {
                            "transaction_journal_id": "J2",
                            "type": "withdrawal",
                            "date": "2026-12-02",
                            "amount": "9.99",
                            "source_name": "CardA",
                            "destination_name": "News",
                            "tags": ["spendcomb:ignore"],
                            "notes": "",
                        },
                    ]
                },
            }
        ]
    }
    txs = parse_firefly_payload(payload)
    assert txs[0].verdict == "fraud"
    assert "[spendcomb]" not in txs[0].narration
    assert txs[1].verdict == "ignore"

    sent: dict[str, Any] = {}

    group_resp = {"data": payload["data"][0]}

    def _fake_api(method: str, endpoint: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if method == "GET":
            return group_resp
        sent["body"] = body
        return group_resp

    ff = FireflyAdapter(
        base_url="https://firefly.example",
        api_token="placeholder-tok",  # noqa: S106
        tx_group_map={"J1": "g1"},
    )
    with patch.object(ff, "_api_request", side_effect=_fake_api):
        assert ff.apply_verdict(_dummy_verdict("J1"), write=True) is True
    tags = sent["body"]["transactions"][0]["tags"]
    assert "spendcomb:legit" in tags
    assert "spendcomb:fraud" not in tags
    assert "existing" in tags


def test_hledger_stable_ids_acost_skip_leg_grouping_and_subprocess_limits(tmp_path: Path) -> None:
    from spendcomb.adapters.hledger_adapter import parse_hledger_json

    base_entry = {
        "tdate": "2026-12-05",
        "tdescription": "Cloud",
        "tpostings": [
            {
                "paccount": "Liabilities:CardA",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": -1000, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Liabilities:CardA",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": -500, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Assets:Broker",
                "pamount": [
                    {
                        "acommodity": "VTI",
                        "aquantity": {"decimalMantissa": 1, "decimalPlaces": 0},
                        "acost": {"contents": {"acommodity": "USD"}},
                    }
                ],
            },
            {
                "paccount": "Expenses:Tech",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 1500, "decimalPlaces": 2},
                    }
                ],
            },
        ],
    }
    older_entry = {
        "tdate": "2026-01-01",
        "tdescription": "Old",
        "tpostings": [
            {
                "paccount": "Liabilities:CardA",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": -100, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Expenses:Misc",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 100, "decimalPlaces": 2},
                    }
                ],
            },
        ],
    }
    first = parse_hledger_json([base_entry])
    second = parse_hledger_json([older_entry, base_entry])
    assert len(first) == 1
    assert first[0].amount == Decimal("15.00")
    assert second[1].tx_id == first[0].tx_id

    # Oversized subprocess stdout raises InputLimitError; SubprocessError -> ConfigurationError
    journal = tmp_path / "big.journal"
    journal.write_text("", encoding="utf-8")
    link = tmp_path / "link.journal"
    link.symlink_to(journal)
    with pytest.raises(ConfigurationError, match="symlink"):
        load_hledger_transactions(link)

    with (
        patch("spendcomb.adapters.hledger_adapter.shutil.which", return_value="/usr/bin/hledger"),
        patch("spendcomb.adapters.hledger_adapter.max_document_bytes", return_value=8),
        patch("spendcomb.adapters.hledger_adapter.subprocess.run") as run_mock,
    ):
        run_mock.return_value.stdout = b"[" + b" " * 16 + b"]"
        with pytest.raises(InputLimitError):
            load_hledger_transactions(journal)

    import subprocess

    with (
        patch("spendcomb.adapters.hledger_adapter.shutil.which", return_value="/usr/bin/hledger"),
        patch(
            "spendcomb.adapters.hledger_adapter.subprocess.run",
            side_effect=subprocess.SubprocessError("boom"),
        ),
        pytest.raises(ConfigurationError),
    ):
        load_hledger_transactions(journal)


def test_ofx_bankacctto_does_not_overwrite_and_hybrid_sgml_fallback(tmp_path: Path) -> None:
    xml_ofx = tmp_path / "xfer.qfx"
    xml_ofx.write_text(
        "<OFX><CURDEF>USD</CURDEF><BANKACCTFROM><ACCTID>1111</ACCTID></BANKACCTFROM>"
        "<STMTTRN><DTPOSTED>20261201</DTPOSTED><TRNAMT>-10.00</TRNAMT>"
        "<NAME>Wire</NAME><BANKACCTTO><ACCTID>9999</ACCTID></BANKACCTTO></STMTTRN>"
        "<STMTTRN><DTPOSTED>20261202</DTPOSTED><TRNAMT>-5.00</TRNAMT><NAME>Cafe</NAME></STMTTRN>"
        "</OFX>",
        encoding="utf-8",
    )
    txs = load_ofx_transactions(xml_ofx)
    assert [t.account for t in txs] == ["OFX:1111", "OFX:1111"]

    hybrid = tmp_path / "hybrid.ofx"
    hybrid.write_text(
        "OFXHEADER:100\n<OFX><CURDEF>USD<BANKACCTFROM><ACCTID>2222</BANKACCTFROM>"
        "<STMTTRN><DTPOSTED>20261201<TRNAMT>-12.00</TRNAMT><NAME>Shop"
        "<BANKACCTTO><ACCTID>8888</BANKACCTTO></STMTTRN>"
        "<STMTTRN><DTPOSTED>20261202<TRNAMT>-3.00<NAME>Tea</STMTTRN></OFX>",
        encoding="utf-8",
    )
    h_txs = load_ofx_transactions(hybrid)
    assert [(t.account, t.amount) for t in h_txs] == [
        ("OFX:2222", Decimal("12.00")),
        ("OFX:2222", Decimal("3.00")),
    ]


def test_plaid_bundle_single_reconcile_preserves_metadata(tmp_path: Path) -> None:
    from spendcomb.adapters import load_transactions_bundle
    from spendcomb.config import SpendCombConfig
    from spendcomb.engine import run_scan

    plaid_file = tmp_path / "sync.json"
    plaid_file.write_text(
        json.dumps(
            {
                "accounts": [{"account_id": "a1", "name": "RawCard"}],
                "added": [
                    {
                        "transaction_id": "p1",
                        "account_id": "a1",
                        "date": "2026-12-01",
                        "name": "Bistro",
                        "amount": 50.0,
                        "pending": True,
                    },
                    {
                        "transaction_id": "q1",
                        "account_id": "a1",
                        "date": "2026-12-02",
                        "name": "Bistro",
                        "amount": 60.0,
                        "pending": False,
                        "pending_transaction_id": "p1",
                    },
                    {
                        "transaction_id": "rem1",
                        "account_id": "a1",
                        "date": "2026-12-01",
                        "name": "Dropped",
                        "amount": 1.0,
                        "pending": True,
                    },
                ],
                "removed": [{"transaction_id": "rem1"}],
            }
        ),
        encoding="utf-8",
    )
    cfg = SpendCombConfig(account_aliases={"RawCard": "Liabilities:Main"})
    fmt, raw_txs, removed = load_transactions_bundle(plaid_file, config=cfg)
    assert fmt == "plaid" and "rem1" in removed and len(raw_txs) == 3
    res = run_scan(raw_txs, config=cfg, removed_ids=removed, as_of_date=datetime.date(2026, 12, 10))
    assert res.metadata["dropped_removed"] == "1"
    assert res.metadata["linked_pairs"] == "1"
    assert res.transactions_scanned == 1


def test_actual_rejects_symlinks_nulls_and_inherits_split_parent_payee(tmp_path: Path) -> None:
    db_file = tmp_path / "split.sqlite"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE payees (id TEXT PRIMARY KEY, name TEXT, transfer_acct TEXT);
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY, acct TEXT, description TEXT, imported_description TEXT,
            notes TEXT, date INTEGER, amount INTEGER, cleared INTEGER, tombstone INTEGER,
            is_parent INTEGER, transferred_id TEXT, parent_id TEXT
        );
        INSERT INTO accounts VALUES ('a1', 'Checking');
        INSERT INTO payees VALUES ('p1', 'BigBox', NULL);
        INSERT INTO transactions VALUES
            ('par', 'a1', 'p1', '', '', 20261201, -5000, 1, 0, 1, NULL, NULL);
        INSERT INTO transactions VALUES
            ('child', 'a1', NULL, '', 'Groceries', 20261201, -3000, 1, 0, 0, NULL, 'par');
        INSERT INTO transactions VALUES
            ('draft1', 'a1', 'p1', '', '', NULL, -1000, 0, 0, 0, NULL, NULL);
        INSERT INTO transactions VALUES
            ('draft2', 'a1', 'p1', '', '', 20261202, NULL, 0, 0, 0, NULL, NULL);
        """
    )
    conn.commit()
    conn.close()
    txs = load_actual_transactions(db_file)
    assert [(t.tx_id, t.payee, t.amount) for t in txs] == [
        ("actual-child", "BigBox", Decimal("30.00"))
    ]

    link_db = tmp_path / "link.sqlite"
    link_db.symlink_to(db_file)
    with pytest.raises(ConfigurationError, match="symlink"):
        load_actual_transactions(link_db)

    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"not a zip")
    with pytest.raises(ConfigurationError):
        load_actual_transactions(bad_zip)

    bad_sql = tmp_path / "corrupt.sqlite"
    bad_sql.write_bytes(b"not sqlite")
    with pytest.raises(ConfigurationError):
        load_actual_transactions(bad_sql)


def test_pr62_adapter_review_regressions(tmp_path: Path) -> None:
    from spendcomb.adapters.firefly_adapter import _update_spendcomb_note, parse_firefly_payload
    from spendcomb.adapters.hledger_adapter import parse_hledger_json

    # 1. Firefly mixed-case marker + unclosed marker + backslash note replacement
    ff_txs = parse_firefly_payload(
        {
            "data": [
                {
                    "id": "g1",
                    "attributes": {
                        "transactions": [
                            {
                                "transaction_journal_id": "M1",
                                "type": "withdrawal",
                                "date": "2026-12-01",
                                "amount": "10.00",
                                "source_name": "CardA",
                                "destination_name": "Shop",
                                "description": "",
                                "tags": ["SPENDCOMB:FRAUD"],
                                "notes": "[SPENDCOMB]verdict=fraud[/SPENDCOMB] Tea",
                            },
                            {
                                "transaction_journal_id": "M2",
                                "type": "withdrawal",
                                "date": "2026-12-02",
                                "amount": "10.00",
                                "source_name": "CardA",
                                "destination_name": "Shop",
                                "tags": [],
                                "notes": "[spendcomb]verdict=fraud",
                            },
                        ]
                    },
                }
            ]
        }
    )
    assert ff_txs[0].verdict == "fraud"
    assert "[SPENDCOMB]" not in ff_txs[0].narration
    assert ff_txs[1].verdict is None
    assert r"note=ref\1" in _update_spendcomb_note(
        "[SPENDCOMB]verdict=fraud[/SPENDCOMB]", "legit", r"ref\1"
    )

    # 2. hledger fee-bearing transfer emits only fee; paycheck emits nothing
    xfer_fee = {
        "tdate": "2026-12-01",
        "tdescription": "Wire",
        "tpostings": [
            {
                "paccount": "Assets:Checking",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": -100300, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Assets:Savings",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 100000, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Expenses:BankFees",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 300, "decimalPlaces": 2},
                    }
                ],
            },
        ],
    }
    paycheck = {
        "tdate": "2026-12-02",
        "tdescription": "Employer",
        "tpostings": [
            {
                "paccount": "Income:Salary",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": -500000, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Expenses:Taxes",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 120000, "decimalPlaces": 2},
                    }
                ],
            },
            {
                "paccount": "Assets:Checking",
                "pamount": [
                    {
                        "acommodity": "USD",
                        "aquantity": {"decimalMantissa": 380000, "decimalPlaces": 2},
                    }
                ],
            },
        ],
    }
    hl_txs = parse_hledger_json([xfer_fee, paycheck])
    assert [(t.account, t.amount) for t in hl_txs] == [("Assets:Checking", Decimal("3.00"))]

    # 3. OFX wrapper-less XML CURDEF inside STMTTRN + SGML unclosed BANKACCTTO leak
    cur_ofx = tmp_path / "cur.qfx"
    cur_ofx.write_text(
        "<OFX><CURDEF>USD</CURDEF><BANKACCTFROM><ACCTID>1111</ACCTID></BANKACCTFROM>"
        "<STMTTRN><DTPOSTED>20261201</DTPOSTED><TRNAMT>-10.00</TRNAMT>"
        "<CURDEF>EUR</CURDEF><NAME>Shop</NAME></STMTTRN></OFX>",
        encoding="utf-8",
    )
    assert load_ofx_transactions(cur_ofx)[0].currency == "USD"

    leak_sgml = tmp_path / "leak.ofx"
    leak_sgml.write_text(
        "<OFX><CURDEF>USD<STMTTRN><DTPOSTED>20261201<TRNAMT>-5.00<NAME>W"
        "<BANKACCTTO><ACCTID>9999</STMTTRN><BANKACCTFROM><ACCTID>2222</BANKACCTFROM>"
        "<STMTTRN><DTPOSTED>20261202<TRNAMT>-6.00<NAME>C</STMTTRN></OFX>",
        encoding="utf-8",
    )
    assert load_ofx_transactions(leak_sgml)[1].account == "OFX:2222"

    # 4. Actual split child under transfer parent must NOT emit transfer payee
    db_file = tmp_path / "xfer_split.sqlite"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE payees (id TEXT PRIMARY KEY, name TEXT, transfer_acct TEXT);
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY, acct TEXT, description TEXT, imported_description TEXT,
            notes TEXT, date INTEGER, amount INTEGER, cleared INTEGER, tombstone INTEGER,
            is_parent INTEGER, transferred_id TEXT, parent_id TEXT
        );
        INSERT INTO accounts VALUES ('a1', 'Checking');
        INSERT INTO payees VALUES ('p_xfer', 'Savings', 'a2');
        INSERT INTO transactions VALUES
            ('par', 'a1', 'p_xfer', '', '', 20261201, -5000, 1, 0, 1, 'other', NULL);
        INSERT INTO transactions VALUES
            ('child', 'a1', NULL, '', '', 20261201, -5000, 1, 0, 0, NULL, 'par');
        """
    )
    conn.commit()
    conn.close()
    assert load_actual_transactions(db_file) == []

    # 5. Ancestor directory symlink rejection for Actual and hledger
    real_dir = tmp_path / "real_sub"
    real_dir.mkdir()
    (real_dir / "db.sqlite").write_bytes(db_file.read_bytes())
    (real_dir / "a.journal").write_text("", encoding="utf-8")
    link_dir = tmp_path / "link_sub"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ConfigurationError, match="symlink"):
        load_actual_transactions(link_dir / "db.sqlite")
    with pytest.raises(ConfigurationError, match="symlink"):
        load_hledger_transactions(link_dir / "a.journal")


def test_csv_issue36_fail_fast_dates_and_decimals(tmp_path: Path) -> None:
    from spendcomb.engine import run_scan

    # 1. European decimal formats parse accurately when unambiguous
    eu_dec = tmp_path / "eu_dec.csv"
    eu_dec.write_text(
        "date,payee,amount,currency\n"
        '2026-04-01,Cafe,"12,50",EUR\n'
        '2026-04-02,Laptop,"1.234,56",EUR\n'
        '2026-04-03,Refund,"($12,50)",EUR\n',
        encoding="utf-8",
    )
    txs = load_csv_transactions(eu_dec)
    assert [t.amount for t in txs] == [Decimal("12.50"), Decimal("1234.56"), Decimal("-12.50")]

    # 2. Whole-file DD/MM inference applies to ambiguous earlier rows
    dmy = tmp_path / "dmy.csv"
    dmy.write_text(
        "date,payee,amount\n03/04/2026,Shop,10.00\n13/04/2026,Shop,12.00\n",
        encoding="utf-8",
    )
    dmy_txs = load_csv_transactions(dmy)
    assert [t.posted_date for t in dmy_txs] == [
        datetime.date(2026, 4, 3),
        datetime.date(2026, 4, 13),
    ]

    # 3. Ambiguous slash dates without date_format raise ConfigurationError naming column & line
    amb_d = tmp_path / "amb_date.csv"
    amb_d.write_text("date,payee,amount\n03/04/2026,Shop,10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*date.*YYYY-MM-DD.*date_format"):
        load_csv_transactions(amb_d)

    # 4. Conflicting slash date order raises ConfigurationError
    mix_d = tmp_path / "mix_date.csv"
    mix_d.write_text(
        "date,payee,amount\n13/04/2026,Shop,10.00\n04/13/2026,Shop,12.00\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"line 3"):
        load_csv_transactions(mix_d)

    # 5. Ambiguous 3-digit single separator ("1,234" / "1.234") and mixed conventions fail closed
    amb_amt = tmp_path / "amb_amt.csv"
    amb_amt.write_text('date,payee,amount\n2026-04-01,Shop,"1,234"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*amount.*decimal_separator"):
        load_csv_transactions(amb_amt)

    mix_amt = tmp_path / "mix_amt.csv"
    mix_amt.write_text(
        'date,payee,amount\n2026-04-01,Shop,"12,50"\n2026-04-02,Shop,"12.50"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"decimal_separator"):
        load_csv_transactions(mix_amt)

    # 6. Explicit date_format and decimal_separator reject mismatched values
    with pytest.raises(ConfigurationError, match=r"line 3.*date"):
        load_csv_transactions(dmy, date_format="%m/%d/%Y")
    with pytest.raises(ConfigurationError, match=r"date_format"):
        load_csv_transactions(dmy, date_format="")
    with pytest.raises(ConfigurationError, match=r"decimal_separator"):
        load_csv_transactions(eu_dec, decimal_separator=";")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
        load_csv_transactions(eu_dec, decimal_separator=".")
    assert [t.amount for t in CsvAdapter(eu_dec, decimal_separator=",").load_transactions()] == [
        Decimal("12.50"),
        Decimal("1234.56"),
        Decimal("-12.50"),
    ]

    # 6b. Empty date, invalid 13/13/2026, malformed grouping 1,23.45, unused debit col ignored
    empty_d = tmp_path / "empty_date.csv"
    empty_d.write_text("date,payee,amount\n,Shop,10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*date"):
        load_csv_transactions(empty_d)
    bad_d = tmp_path / "bad_slash.csv"
    bad_d.write_text("date,payee,amount\n13/13/2026,Shop,10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*date"):
        load_csv_transactions(bad_d)
    bad_grp = tmp_path / "bad_grp.csv"
    bad_grp.write_text('date,payee,amount\n2026-04-01,Shop,"1,23.45"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
        load_csv_transactions(bad_grp)
    unused_debit = tmp_path / "unused_debit.csv"
    unused_debit.write_text(
        'date,payee,amount,debit\n2026-04-01,Shop,"12,50","9.99"\n',
        encoding="utf-8",
    )
    assert load_csv_transactions(unused_debit)[0].amount == Decimal("12.50")

    # 7. Year-first ISO timestamps keep parsing; dotted & 2-digit years require date_format
    iso_ts = tmp_path / "iso_ts.csv"
    iso_ts.write_text("date,payee,amount\n2026-04-03T10:00:00,Shop,10.00\n", encoding="utf-8")
    assert load_csv_transactions(iso_ts)[0].posted_date == datetime.date(2026, 4, 3)
    dot_d = tmp_path / "dot.csv"
    dot_d.write_text("date,payee,amount\n03.04.2026,Shop,10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*date.*date_format"):
        load_csv_transactions(dot_d)

    # 8. 12-month 9,99 EUR subscription with >30d prior warmup charge yields 0 first_time_high
    eur_lines = ["date,payee,amount,currency", '2025-11-15,Bakery,"3,50",EUR']
    for month in range(1, 13):
        eur_lines.append(f'2026-{month:02d}-01,StreamEU,"9,99",EUR')
    eur_sub = tmp_path / "eur_sub.csv"
    eur_sub.write_text("\n".join(eur_lines) + "\n", encoding="utf-8")
    scan = run_scan(load_csv_transactions(eur_sub))
    assert not any(f.rule_id == "first_time_high" for f in scan.findings)


def test_csv_pr64_review_regressions(tmp_path: Path) -> None:
    # [P1] Signs inside parentheses must fail closed instead of double-negating
    for raw in ("(-12.50)", "(-$12.50)", "(+12.50)"):
        p = tmp_path / "paren_sign.csv"
        p.write_text(f'date,payee,amount\n2026-04-01,Shop,"{raw}"\n', encoding="utf-8")
        with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
            load_csv_transactions(p)

    # [P1] Strict thousands grouping prevents 1,000x misread of 0,123 / 0.123 and bad groups
    for content in (
        'date,payee,amount\n2026-04-01,Shop,"0,123"\n2026-04-02,Shop,"10.50"\n',
        'date,payee,amount\n2026-04-01,Shop,"0.123"\n2026-04-02,Shop,"10,50"\n',
        'date,payee,amount\n2026-04-01,Shop,"1234,567.89"\n',
        'date,payee,amount\n2026-04-01,Shop,"0,123.45"\n',
    ):
        p = tmp_path / "bad_group.csv"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
            load_csv_transactions(p)

    # [P2] Currency symbol outside parens parses; embedded symbols fail closed
    cur_p = tmp_path / "cur.csv"
    cur_p.write_text('date,payee,amount\n2026-04-01,Refund,"$(12.50)"\n', encoding="utf-8")
    assert load_csv_transactions(cur_p)[0].amount == Decimal("-12.50")
    cur_bad = tmp_path / "cur_bad.csv"
    cur_bad.write_text('date,payee,amount\n2026-04-01,Shop,"1$2€3.45"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
        load_csv_transactions(cur_bad)

    # [P2] Mixed year-first separators & garbage suffixes fail; unpadded 2026-4-3/2026/4/3 work
    for bad_dt in ("2026-04/03", "2026-04-03Tnot-a-time", "2026-04-03 garbage"):
        p = tmp_path / "bad_iso.csv"
        p.write_text(f"date,payee,amount\n{bad_dt},Shop,10.00\n", encoding="utf-8")
        with pytest.raises(ConfigurationError, match=r"line 2.*date"):
            load_csv_transactions(p)
    unpad = tmp_path / "unpad.csv"
    unpad.write_text(
        "date,payee,amount\n2026-4-3,Shop,10.00\n2026/4/3,Shop,11.00\n"
        "2026-04-03T10:15:30Z,Shop,12.00\n2026-04-03T10:15+0200,Shop,13.00\n",
        encoding="utf-8",
    )
    assert [t.posted_date for t in load_csv_transactions(unpad)] == [datetime.date(2026, 4, 3)] * 4

    # [P2] Eager CsvAdapter.__init__ validation, exact whitespace date_format error, trimmed format
    with pytest.raises(ConfigurationError, match=r"date_format='   '"):
        load_csv_transactions(unpad, date_format="   ")
    with pytest.raises(ConfigurationError, match=r"date_format"):
        CsvAdapter(unpad, date_format="")
    with pytest.raises(ConfigurationError, match=r"decimal_separator"):
        CsvAdapter(unpad, decimal_separator=";")  # type: ignore[arg-type]
    sp_p = tmp_path / "sp_fmt.csv"
    sp_p.write_text("date,payee,amount\n13/04/2026,Shop,10.00\n", encoding="utf-8")
    assert load_csv_transactions(sp_p, date_format=" %d/%m/%Y ")[0].posted_date == datetime.date(
        2026, 4, 13
    )

    # [P2] _pick_with_col reports actual header alias & skips whitespace-only cells
    alias_miss = tmp_path / "alias_miss.csv"
    alias_miss.write_text("transaction_date,payee,amount\n,Shop,10.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"column 'transaction_date'"):
        load_csv_transactions(alias_miss)
    alias_ws = tmp_path / "alias_ws.csv"
    alias_ws.write_text(
        "date,posted_date,payee,amount,value\n   ,2026-04-05,Shop,   ,12.50\n",
        encoding="utf-8",
    )
    ws_tx = load_csv_transactions(alias_ws)[0]
    assert ws_tx.posted_date == datetime.date(2026, 4, 5)
    assert ws_tx.amount == Decimal("12.50")

    # [P3] Malformed separator blames line 2 (not valid line 3); leading .500 parses as decimal
    for bad_num in ("1.234.56", "1."):
        p = tmp_path / "malformed.csv"
        p.write_text(
            f'date,payee,amount\n2026-04-01,Shop,"{bad_num}"\n2026-04-02,Shop,"12.50"\n',
            encoding="utf-8",
        )
        with pytest.raises(ConfigurationError, match=r"line 2.*amount"):
            load_csv_transactions(p)
    lead_dec = tmp_path / "lead_dec.csv"
    lead_dec.write_text(
        'date,payee,amount\n2026-04-01,Shop,".500"\n2026-04-02,Shop,"10.00"\n',
        encoding="utf-8",
    )
    assert [t.amount for t in load_csv_transactions(lead_dec)] == [
        Decimal("0.500"),
        Decimal("10.00"),
    ]
    miss_amt = tmp_path / "miss_amt.csv"
    miss_amt.write_text("date,payee,amount\n2026-04-01,Shop,\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*add an amount"):
        load_csv_transactions(miss_amt)

    # Debit/credit column ambiguity, resolution, and conflict
    dc_amb = tmp_path / "dc_amb.csv"
    dc_amb.write_text('date,payee,debit,credit\n2026-04-01,Shop,"1,234",\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 2.*debit"):
        load_csv_transactions(dc_amb)
    dc_res = tmp_path / "dc_res.csv"
    dc_res.write_text(
        'date,payee,debit,credit\n2026-04-01,Shop,"1,234",\n2026-04-02,Shop,,"12.50"\n',
        encoding="utf-8",
    )
    assert [t.amount for t in load_csv_transactions(dc_res)] == [
        Decimal("1234"),
        Decimal("-12.50"),
    ]
    dc_mix = tmp_path / "dc_mix.csv"
    dc_mix.write_text(
        'date,payee,debit,credit\n2026-04-01,Shop,"12,50",\n2026-04-02,Shop,,"12.50"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"line 3.*credit"):
        load_csv_transactions(dc_mix)
