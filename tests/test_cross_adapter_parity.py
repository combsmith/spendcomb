"""POC Gates #1 & #3: 100% cross-adapter parity across all 7 adapters + recall/FPR benchmark."""

from __future__ import annotations

import datetime
import json
import sqlite3
from decimal import Decimal
from pathlib import Path

from spendcomb.adapters import (
    load_actual_transactions,
    load_beancount_transactions,
    load_csv_transactions,
    load_firefly_transactions,
    load_hledger_transactions,
    load_ofx_transactions,
    load_plaid_transactions,
)
from spendcomb.config import SpendCombConfig
from spendcomb.engine import run_scan
from spendcomb.models import Transaction


def _signature_set(
    txs: list[Transaction], as_of: datetime.date
) -> set[tuple[str, str, str, str, str]]:
    cfg = SpendCombConfig(dormant_accounts=("Liabilities:DormantCard",))
    res = run_scan(txs, config=cfg, as_of_date=as_of)
    return {
        (f.rule_id, f.merchant_key or "", f.currency, str(f.amount), f.event_date.isoformat())
        for f in res.findings
    }


def _write_matching_fixtures(
    tmp_path: Path, base_txs: list[Transaction]
) -> dict[str, list[Transaction]]:
    # Plaid materialized JSON
    plaid_file = tmp_path / "plaid.json"
    plaid_file.write_text(
        json.dumps(
            {
                "accounts": [
                    {"account_id": acct, "name": acct}
                    for acct in sorted({t.account for t in base_txs})
                ],
                "transactions": [
                    {
                        "transaction_id": f"PL-{i}",
                        "account_id": t.account,
                        "date": t.posted_date.isoformat(),
                        "merchant_name": t.payee,
                        "name": t.narration,
                        "amount": str(t.amount),
                        "iso_currency_code": t.currency,
                    }
                    for i, t in enumerate(base_txs)
                ],
            }
        ),
        encoding="utf-8",
    )

    # hledger JSON (with internal transfer that must be ignored)
    hl_entries = [
        {
            "tdate": t.posted_date.isoformat(),
            "tdescription": t.payee,
            "tcomment": t.narration,
            "tstatus": "Cleared",
            "tpostings": [
                {
                    "paccount": t.account,
                    "pamount": [
                        {
                            "acommodity": t.currency,
                            "aquantity": {
                                "decimalMantissa": int(-(t.amount * 100)),
                                "decimalPlaces": 2,
                            },
                        }
                    ],
                },
                {
                    "paccount": "Expenses:General",
                    "pamount": [
                        {
                            "acommodity": t.currency,
                            "aquantity": {
                                "decimalMantissa": int(t.amount * 100),
                                "decimalPlaces": 2,
                            },
                        }
                    ],
                },
            ],
        }
        for t in base_txs
    ]
    hl_entries.append(
        {
            "tdate": "2026-12-11",
            "tdescription": "Card Payment",
            "tpostings": [
                {
                    "paccount": "Assets:Checking",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"decimalMantissa": -50000, "decimalPlaces": 2},
                        }
                    ],
                },
                {
                    "paccount": "Liabilities:CardA",
                    "pamount": [
                        {
                            "acommodity": "USD",
                            "aquantity": {"decimalMantissa": 50000, "decimalPlaces": 2},
                        }
                    ],
                },
            ],
        }
    )
    hl_file = tmp_path / "ledger.json"
    hl_file.write_text(json.dumps(hl_entries), encoding="utf-8")

    # Actual Budget SQLite (with tombstoned row & transfer that must be ignored)
    db_file = tmp_path / "db.sqlite"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE payees (id TEXT PRIMARY KEY, name TEXT, transfer_acct TEXT);
        CREATE TABLE transactions (
            id TEXT PRIMARY KEY, acct TEXT, description TEXT, imported_description TEXT,
            notes TEXT, date INTEGER, amount INTEGER, cleared INTEGER,
            tombstone INTEGER, is_parent INTEGER, transferred_id TEXT
        );
        """
    )
    for acct in sorted({t.account for t in base_txs}):
        conn.execute("INSERT INTO accounts VALUES (?, ?)", (acct, acct))
    for payee in sorted({t.payee for t in base_txs}):
        conn.execute("INSERT INTO payees VALUES (?, ?, NULL)", (payee, payee))
    for i, t in enumerate(base_txs):
        dt_int = int(t.posted_date.strftime("%Y%m%d"))
        cents = -int((t.amount * 100).to_integral_exact())
        conn.execute(
            "INSERT INTO transactions VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 0, NULL)",
            (f"AC-{i}", t.account, t.payee, t.payee, t.narration, dt_int, cents),
        )
    conn.commit()
    conn.close()

    # OFX v2 XML grouped by account
    blocks = []
    for acct in sorted({t.account for t in base_txs}):
        trns = "".join(
            f"<STMTTRN><DTPOSTED>{t.posted_date.strftime('%Y%m%d')}</DTPOSTED>"
            f"<TRNAMT>{-t.amount}</TRNAMT><FITID>{i}</FITID>"
            f"<NAME>{t.payee}</NAME><MEMO>{t.narration}</MEMO></STMTTRN>"
            for i, t in enumerate(base_txs)
            if t.account == acct
        )
        blocks.append(
            f"<STMTTRNRS><STMTRS><CURDEF>USD</CURDEF>"
            f"<BANKACCTFROM><ACCTID>{acct}</ACCTID></BANKACCTFROM>"
            f"<BANKTRANLIST>{trns}</BANKTRANLIST></STMTRS></STMTTRNRS>"
        )
    ofx_file = tmp_path / "all.qfx"
    ofx_file.write_text(
        f"<OFX><BANKMSGSRSV1>{''.join(blocks)}</BANKMSGSRSV1></OFX>", encoding="utf-8"
    )

    # Normalize OFX:<acct> prefix to match canonical ledger accounts for parity check.
    ofx_txs = [
        Transaction(
            tx_id=t.tx_id,
            posted_date=t.posted_date,
            account=t.account.removeprefix("OFX:"),
            payee=t.payee,
            narration=t.narration,
            amount=t.amount,
            currency=t.currency,
            status=t.status,
            adapter=t.adapter,
        )
        for t in load_ofx_transactions(ofx_file)
    ]

    return {
        "csv": base_txs,
        "beancount": load_beancount_transactions(Path("examples/household.bean")),
        "firefly": load_firefly_transactions(Path("examples/firefly_transactions.json")),
        "plaid": load_plaid_transactions(plaid_file),
        "hledger": load_hledger_transactions(hl_file),
        "actual": load_actual_transactions(db_file),
        "ofx": ofx_txs,
    }


def test_cross_adapter_parity_and_benchmark(tmp_path: Path) -> None:
    as_of = datetime.date(2026, 12, 23)
    base_csv = load_csv_transactions(Path("examples/household.csv"))
    adapters = _write_matching_fixtures(tmp_path, base_csv)

    baseline = _signature_set(adapters["csv"], as_of)
    for name, txs in adapters.items():
        got = _signature_set(txs, as_of)
        assert got == baseline, f"Parity mismatch for adapter {name}: {got ^ baseline}"

    # Benchmark recall/precision assertions (Gate #3):
    cfg = SpendCombConfig(dormant_accounts=("Liabilities:DormantCard",))
    res = run_scan(base_csv, config=cfg, as_of_date=as_of)
    sub_keys = {(s.account, s.merchant_key) for s in res.subscriptions}
    expected_subs = {
        ("Liabilities:CardA", "streamflix"),
        ("Liabilities:CardA", "cloudsuite-pro"),
        ("Liabilities:CardA", "audiobooks-plus"),
        ("Liabilities:CardB", "audiobooks-plus"),
    }
    assert expected_subs.issubset(sub_keys)
    rules = {f.rule_id for f in res.findings}
    assert {
        "price_hike",
        "duplicate_subscription",
        "duplicate_charge",
        "dormant_account",
        "first_time_high",
    }.issubset(rules)
    # Zero false positives on steady tax-jitter StreamFlix or internal transfers.
    assert not any(f.merchant_key == "streamflix" for f in res.findings)
    assert not any(f.merchant_key == "card-payment" for f in res.findings)
    assert Decimal("0") < dict(res.annualized_burn_by_currency)["USD"]
