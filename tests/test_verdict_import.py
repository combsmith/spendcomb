"""Tests for schema v1 verdict patch import (Story #79)."""

from __future__ import annotations

import csv
import datetime
import random
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml

from spendcomb import cli
from spendcomb.config import SpendCombConfig
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import SubscriptionRule
from spendcomb.sandbox import sandbox_dataset
from spendcomb.state import StateStore, tx_fingerprint
from spendcomb.verdict_patch import (
    MAX_PATCH_ROWS,
    match_patch_rows,
    parse_verdict_patch,
    parse_verdict_patch_data,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
HOUSEHOLD_CSV = REPO_ROOT / "examples" / "household.csv"


def _write_csv(path: Path, rows: list[dict[str, str]]) -> Path:
    fields = ["date", "account", "payee", "narration", "amount", "currency", "status", "tx_id"]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _write_patch(path: Path, payload: dict[str, Any] | str) -> Path:
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _row(
    tx_id: str,
    date: str,
    payee: str,
    amount: str,
    *,
    account: str = "Liabilities:CardA",
    currency: str = "USD",
    narration: str = "",
) -> dict[str, str]:
    return {
        "date": date,
        "account": account,
        "payee": payee,
        "narration": narration or payee,
        "amount": amount,
        "currency": currency,
        "status": "posted",
        "tx_id": tx_id,
    }


def _fp(
    date: str,
    mkey: str,
    amount: str,
    *,
    account: str = "Liabilities:CardA",
    currency: str = "USD",
) -> str:
    return tx_fingerprint(
        account, currency, datetime.date.fromisoformat(date), Decimal(amount), mkey
    )


def test_dry_run_creates_no_files_and_summarizes_statuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "txs.csv",
        [
            _row("T1", "2026-10-01", "ShopA", "20.00"),
            _row("T2", "2026-10-02", "GymB", "35.00"),
            _row("T3", "2026-10-03", "ShopC", "12.00"),
        ],
    )
    state_dir = tmp_path / "state_dir"
    state_path = state_dir / "state.yaml"
    patch_path = _write_patch(
        tmp_path / "patch.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": _fp("2026-10-01", "shopa", "20.00"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-10",
                },
                {
                    "tx_id": "T2",
                    "fingerprint": _fp("2026-10-02", "gymb", "35.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-10",
                    "subscription_slug": "gymb",
                },
                {
                    "tx_id": "T3",
                    "fingerprint": _fp("2026-10-03", "shopc", "12.00"),
                    "verdict": "ignore",
                    "reviewed_at": "2026-10-10",
                    "note": "ok",
                },
            ],
            "refunds": [
                {
                    "tx_id": "T2",
                    "fingerprint": _fp("2026-10-02", "gymb", "35.00"),
                    "subscription_slug": "gymb",
                    "expected_refund": "35.00",
                    "refund_due_by": "2026-10-25",
                }
            ],
        },
    )

    rc = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(csv_path),
            "--state",
            str(state_path),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert not state_dir.exists()
    assert "Dry run: 3 verdict(s), 1 refund(s)" in out
    assert "verdict legit: 1 new, 0 changed, 0 unchanged" in out
    assert "verdict cancel: 1 new, 0 changed, 0 unchanged" in out
    assert "verdict ignore: 1 new, 0 changed, 0 unchanged" in out
    assert "refunds: 1 new, 0 changed, 0 unchanged" in out


def test_write_single_save_and_next_scan_effects_plus_statuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "txs.csv",
        [
            _row("D1", "2026-10-05", "CoffeeShop", "6.50"),
            _row("D2", "2026-10-05", "CoffeeShop", "6.50"),
            _row("Z1", "2026-10-15", "OldGym", "40.00"),
            _row("Z2", "2026-11-15", "OldGym", "40.00"),
        ],
    )
    state_path = tmp_path / "state.yaml"
    patch_path = _write_patch(
        tmp_path / "patch.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "D1",
                    "fingerprint": _fp("2026-10-05", "coffeeshop", "6.50"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-20",
                },
                {
                    "tx_id": "D2",
                    "fingerprint": _fp("2026-10-05", "coffeeshop", "6.50"),
                    "verdict": "ignore",
                    "reviewed_at": "2026-10-20",
                },
                {
                    "tx_id": "Z1",
                    "fingerprint": _fp("2026-10-15", "oldgym", "40.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-20",
                    "subscription_slug": "oldgym",
                },
            ],
            "refunds": [
                {
                    "tx_id": "Z1",
                    "fingerprint": _fp("2026-10-15", "oldgym", "40.00"),
                    "subscription_slug": "oldgym",
                    "expected_refund": "15.00",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
    )

    save_calls = 0
    orig_save = StateStore.save

    def _counting_save(self: StateStore, path: Path) -> Path:
        nonlocal save_calls
        save_calls += 1
        return orig_save(self, path)

    monkeypatch.setattr(StateStore, "save", _counting_save)
    rc = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(csv_path),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    assert rc == 0
    assert save_calls == 1

    store = StateStore.load(state_path)
    # Cancel ran before refund: expected_amount kept the 40.00 charge, not 15.00 refund!
    assert store.subscriptions["oldgym"].expected_amount == Decimal("40.00")
    assert store.subscriptions["oldgym"].status == "canceled"
    assert store.subscriptions["oldgym"].expected_refund == Decimal("15.00")
    assert store.subscriptions["oldgym"].refund_due_by == datetime.date(2026, 11, 1)

    # Next scan shows legit/ignore suppressed, zombie_renewal and refund_overdue raised.
    from spendcomb.adapters import load_csv_transactions

    txs = load_csv_transactions(csv_path)
    res = run_scan(txs, state=store, as_of_date=datetime.date(2026, 11, 20))
    rules = {f.rule_id for f in res.findings}
    assert "duplicate_charge" not in rules
    assert "zombie_renewal" in rules
    assert "refund_overdue" in rules

    # Re-run dry-run: unchanged vs changed reporting.
    capsys.readouterr()
    rc2 = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(csv_path),
            "--state",
            str(state_path),
        ]
    )
    out2 = capsys.readouterr().out
    assert rc2 == 0
    assert "unchanged" in out2
    assert "refunds: 0 new, 0 changed, 1 unchanged" in out2

    # Mutate refund and verdict note -> changed
    patch2 = _write_patch(
        tmp_path / "patch2.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "D1",
                    "fingerprint": _fp("2026-10-05", "coffeeshop", "6.50"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-20",
                    "note": "updated",
                },
            ],
            "refunds": [
                {
                    "tx_id": "Z1",
                    "fingerprint": _fp("2026-10-15", "oldgym", "40.00"),
                    "subscription_slug": "oldgym",
                    "expected_refund": "20.00",
                    "refund_due_by": "2026-11-05",
                }
            ],
        },
    )
    rc3 = cli.main(
        ["verdict", "import", str(patch2), "--target", str(csv_path), "--state", str(state_path)]
    )
    out3 = capsys.readouterr().out
    assert rc3 == 0
    assert "verdict legit: 0 new, 1 changed, 0 unchanged" in out3
    assert "refunds: 0 new, 1 changed, 0 unchanged" in out3


def test_cancel_preserves_existing_expected_refund(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path / "txs.csv", [_row("T1", "2026-10-01", "Club", "30.00")])
    state_path = tmp_path / "state.yaml"
    initial = StateStore(
        subscriptions={
            "club": SubscriptionRule(
                slug="club",
                merchant_match="^club$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("30.00"),
                status="active",
                expected_refund=Decimal("12.50"),
                refund_due_by=datetime.date(2026, 11, 1),
            )
        }
    )
    initial.save(state_path)
    patch_path = _write_patch(
        tmp_path / "patch.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": _fp("2026-10-01", "club", "30.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-15",
                    "subscription_slug": "club",
                }
            ],
        },
    )
    rc = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(csv_path),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    assert rc == 0
    saved = StateStore.load(state_path)
    assert saved.subscriptions["club"].status == "canceled"
    assert saved.subscriptions["club"].expected_refund == Decimal("12.50")
    assert saved.subscriptions["club"].refund_due_by == datetime.date(2026, 11, 1)


def test_reused_tx_id_rejected_as_stale_and_ambiguous_disambiguated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Old export had T1 = ShopA 10.00; new export reuses T1 for ShopB 99.00.
    new_csv = _write_csv(tmp_path / "new.csv", [_row("T1", "2026-11-01", "ShopB", "99.00")])
    state_path = tmp_path / "state.yaml"
    state_path.write_text("version: 1\nsubscriptions: []\nverdicts: []\n", encoding="utf-8")
    before = state_path.read_bytes()
    stale_patch = _write_patch(
        tmp_path / "stale.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": _fp("2026-10-01", "shopa", "10.00"),
                    "verdict": "legit",
                }
            ],
        },
    )
    rc = cli.main(
        [
            "verdict",
            "import",
            str(stale_patch),
            "--target",
            str(new_csv),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "Stale" in err
    assert "T1" in err
    assert state_path.read_bytes() == before

    # With --allow-stale, stale row is accepted as written in the patch.
    rc_allow = cli.main(
        [
            "verdict",
            "import",
            str(stale_patch),
            "--target",
            str(new_csv),
            "--state",
            str(state_path),
            "--allow-stale",
            "--write",
        ]
    )
    assert rc_allow == 0
    assert StateStore.load(state_path).verdicts["T1"].fingerprint == _fp(
        "2026-10-01", "shopa", "10.00"
    )

    # Ambiguous shared fingerprint fails when tx_id matches neither, even with --allow-stale.
    dup_csv = _write_csv(
        tmp_path / "dup.csv",
        [
            _row("A1", "2026-10-05", "Coffee", "5.00"),
            _row("A2", "2026-10-05", "Coffee", "5.00"),
        ],
    )
    amb_patch = _write_patch(
        tmp_path / "amb.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "UNKNOWN",
                    "fingerprint": _fp("2026-10-05", "coffee", "5.00"),
                    "verdict": "ignore",
                }
            ],
        },
    )
    before2 = state_path.read_bytes()
    rc_amb = cli.main(
        [
            "verdict",
            "import",
            str(amb_patch),
            "--target",
            str(dup_csv),
            "--state",
            str(state_path),
            "--allow-stale",
            "--write",
        ]
    )
    assert rc_amb == 1
    assert "Ambiguous" in capsys.readouterr().err
    assert state_path.read_bytes() == before2


def test_missing_sources_refused_unless_allow_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    patch_path = _write_patch(
        tmp_path / "p.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {"tx_id": "TX1", "fingerprint": "a" * 24, "verdict": "legit"},
            ],
        },
    )
    state_path = tmp_path / "state.yaml"
    rc = cli.main(["verdict", "import", str(patch_path), "--state", str(state_path)])
    assert rc == 1
    assert "--allow-stale" in capsys.readouterr().err
    assert not state_path.exists()

    rc2 = cli.main(
        ["verdict", "import", str(patch_path), "--state", str(state_path), "--allow-stale"]
    )
    assert rc2 == 0
    assert not state_path.exists()


def test_sandbox_and_household_csv_findings_all_pass_staleness(tmp_path: Path) -> None:
    # 1. sandbox_dataset()
    txs, store, as_of = sandbox_dataset()
    res = run_scan(txs, state=store, as_of_date=as_of)
    vrows = [
        {"tx_id": f.tx_id, "fingerprint": f.fingerprint, "verdict": "legit"}
        for f in res.findings
        if f.tx_id is not None
    ]
    # Deduplicate tx_id (e.g. TX-0070 appears in two findings)
    seen: set[str] = set()
    uniq_vrows = []
    for r in vrows:
        if r["tx_id"] not in seen:
            seen.add(r["tx_id"])
            uniq_vrows.append(r)
    assert len(uniq_vrows) > 0
    patch = parse_verdict_patch_data({"schema_version": 1, "verdicts": uniq_vrows})
    matched = match_patch_rows(
        patch,
        txs,
        subscriptions=tuple(store.subscriptions.values()),
    )
    assert matched.stale == ()
    assert matched.ambiguous == ()

    # 2. examples/household.csv
    from spendcomb.adapters import load_csv_transactions

    h_txs = load_csv_transactions(HOUSEHOLD_CSV)
    h_res = run_scan(h_txs, config=SpendCombConfig())
    h_seen: set[str] = set()
    h_rows = []
    for f in h_res.findings:
        if f.tx_id is not None and f.tx_id not in h_seen:
            h_seen.add(f.tx_id)
            h_rows.append({"tx_id": f.tx_id, "fingerprint": f.fingerprint, "verdict": "legit"})
    assert len(h_rows) > 0
    h_patch_path = _write_patch(
        tmp_path / "household_patch.yaml", {"schema_version": 1, "verdicts": h_rows}
    )
    rc = cli.main(
        [
            "verdict",
            "import",
            str(h_patch_path),
            "--target",
            str(HOUSEHOLD_CSV),
            "--state",
            str(tmp_path / "h_state.yaml"),
        ]
    )
    assert rc == 0


def test_owner_mismatch_rejected_for_cancel_and_refund(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "txs.csv",
        [_row("T1", "2026-10-01", "StreamCo", "15.00", account="Liabilities:CardB")],
    )
    state_path = tmp_path / "state.yaml"
    StateStore(
        subscriptions={
            "streamco": SubscriptionRule(
                slug="streamco",
                merchant_match="^streamco$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("15.00"),
                status="active",
            )
        }
    ).save(state_path)
    before = state_path.read_bytes()
    bad_patch = _write_patch(
        tmp_path / "bad_owner.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": _fp(
                        "2026-10-01", "streamco", "15.00", account="Liabilities:CardB"
                    ),
                    "verdict": "cancel",
                    "subscription_slug": "streamco",
                }
            ],
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": _fp(
                        "2026-10-01", "streamco", "15.00", account="Liabilities:CardB"
                    ),
                    "subscription_slug": "streamco",
                    "expected_refund": "15.00",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
    )
    rc = cli.main(
        [
            "verdict",
            "import",
            str(bad_patch),
            "--target",
            str(csv_path),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "belongs to account" in err
    assert state_path.read_bytes() == before


def test_beancount_dry_run_allowed_write_and_source_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("beancount")
    bean_path = tmp_path / "main.bean"
    subs_path = tmp_path / "subscriptions.bean"
    subs_path.write_text(
        '2026-09-01 custom "spendcomb-subscription" "gym" 30.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  merchant_match: "^gym$"\n'
        '  status: "active"\n',
        encoding="utf-8",
    )
    bean_path.write_text(
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Fitness USD\n"
        'include "subscriptions.bean"\n'
        '2026-10-01 * "Gym" "Monthly"\n'
        "  Expenses:Fitness  30.00 USD\n"
        "  Liabilities:CardA  -30.00 USD\n",
        encoding="utf-8",
    )
    # Copy csv as target + bean as --source -> refused
    csv_path = _write_csv(tmp_path / "extra.csv", [_row("C1", "2026-10-02", "Cafe", "5.00")])
    patch_path = _write_patch(
        tmp_path / "p.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "C1",
                    "fingerprint": _fp("2026-10-02", "cafe", "5.00"),
                    "verdict": "legit",
                }
            ],
        },
    )
    rc_src = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(csv_path),
            "--source",
            str(bean_path),
            "--state",
            str(tmp_path / "s.yaml"),
        ]
    )
    assert rc_src == 1
    assert "--source" in capsys.readouterr().err

    # Beancount --target dry-run works, prints planned ledger edits, and writes nothing.
    bean_patch = _write_patch(
        tmp_path / "bp.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "bc-placeholder",
                    "fingerprint": _fp("2026-10-01", "gym", "30.00"),
                    "verdict": "cancel",
                    "subscription_slug": "gym",
                    "reviewed_at": "2026-10-05",
                }
            ],
        },
    )
    bean_before = bean_path.read_bytes()
    subs_before = subs_path.read_bytes()
    rc_dry = cli.main(
        [
            "verdict",
            "import",
            str(bean_patch),
            "--target",
            str(bean_path),
            "--state",
            str(tmp_path / "s.yaml"),
        ]
    )
    dry_out = capsys.readouterr().out
    assert rc_dry == 0
    assert "ledger:" in dry_out
    assert "would annotate 1 transaction(s)" in dry_out
    assert "would edit 1 subscriptions.bean rule(s)" in dry_out
    assert bean_path.read_bytes() == bean_before
    assert subs_path.read_bytes() == subs_before
    assert not (tmp_path / "s.yaml").exists()

    # Beancount --target --write now commits atomically in 2 loads (no longer refused).
    rc_write = cli.main(
        [
            "verdict",
            "import",
            str(bean_patch),
            "--target",
            str(bean_path),
            "--state",
            str(tmp_path / "s.yaml"),
            "--write",
        ]
    )
    assert rc_write == 0
    assert 'spendcomb_verdict: "cancel"' in bean_path.read_text(encoding="utf-8")
    assert 'status: "canceled"' in subs_path.read_text(encoding="utf-8")
    # Bean-only rule is never copied to state.yaml!
    assert "gym" not in StateStore.load(tmp_path / "s.yaml").subscriptions


def test_beancount_import_two_loads_parity_remap_multiline_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("beancount")
    from spendcomb.adapters import beancount_adapter as ba
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached
    from spendcomb.beancount_mutations import persist_refund_mutation, persist_verdict_mutation
    from spendcomb.engine import run_scan

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    main_bean = ledger_dir / "main.bean"
    subs_bean = ledger_dir / "subscriptions.bean"
    subs_src = (
        '2026-09-01 custom "spendcomb-subscription" "beanclub" 30.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  merchant_match: "^beanclub$"\n'
        '  status: "active"\n'
        "\n"
        '2026-10-03 * "SubsTx" "Inline tx in subscriptions.bean"\n'
        "  Expenses:Misc  9.00 USD\n"
        "  Liabilities:CardA  -9.00 USD\n"
    )
    main_src = (
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        'include "subscriptions.bean"\n'
        '2026-10-01 * "CafeA" "Latte"\n'
        "  Expenses:Misc  5.00 USD\n"
        "  Liabilities:CardA  -5.00 USD\n"
        '2026-10-02 * "BeanClub" "Dues"\n'
        "  Expenses:Misc  30.00 USD\n"
        "  Liabilities:CardA  -30.00 USD\n"
        '2026-10-04 * "StateClub" "Dues"\n'
        "  Expenses:Misc  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n"
        '2026-10-05 * "NewClub" "Dues"\n'
        "  Expenses:Misc  15.00 USD\n"
        "  Liabilities:CardA  -15.00 USD\n"
        '2026-10-06 * "DualClub" "Dues"\n'
        "  Expenses:Misc  25.00 USD\n"
        "  Liabilities:CardA  -25.00 USD\n"
        '2026-10-07 * "MultiLine" "line one\n'
        'line two"\n'
        "  Expenses:Misc  11.00 USD\n"
        "  Liabilities:CardA  -11.00 USD\n"
    )
    subs_bean.write_text(subs_src, encoding="utf-8")
    main_bean.write_text(main_src, encoding="utf-8")
    # Add dualclub to subscriptions.bean too so we test dual-file + state-only + bean-only + new.
    subs_bean.write_text(
        subs_src
        + "\n"
        + '2026-09-01 custom "spendcomb-subscription" "dualclub" 25.00 USD\n'
        + '  account: "Liabilities:CardA"\n'
        + '  cadence: "monthly"\n'
        + '  merchant_match: "^dualclub$"\n'
        + '  status: "active"\n',
        encoding="utf-8",
    )
    state_path = tmp_path / "state.yaml"
    StateStore(
        subscriptions={
            "stateclub": SubscriptionRule(
                slug="stateclub",
                merchant_match="^stateclub$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("20.00"),
                status="active",
            ),
            "dualclub": SubscriptionRule(
                slug="dualclub",
                merchant_match="^dualclub$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("25.00"),
                status="active",
            ),
        }
    ).save(state_path)

    # Load once outside monkeypatch just to capture real pre-edit tx_ids and fingerprints.
    pre_txs = ba.load_beancount_transactions(main_bean)
    by_payee = {t.payee: t for t in pre_txs}
    patch_path = _write_patch(
        tmp_path / "batch.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": by_payee["CafeA"].tx_id,
                    "fingerprint": _fp("2026-10-01", "cafea", "5.00"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-10",
                },
                {
                    "tx_id": by_payee["SubsTx"].tx_id,
                    "fingerprint": _fp("2026-10-03", "substx", "9.00"),
                    "verdict": "fraud",
                    "reviewed_at": "2026-10-10",
                },
                {
                    "tx_id": by_payee["BeanClub"].tx_id,
                    "fingerprint": _fp("2026-10-02", "beanclub", "30.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-10",
                    "subscription_slug": "beanclub",
                },
                {
                    "tx_id": by_payee["StateClub"].tx_id,
                    "fingerprint": _fp("2026-10-04", "stateclub", "20.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-10",
                    "subscription_slug": "stateclub",
                },
                {
                    "tx_id": by_payee["NewClub"].tx_id,
                    "fingerprint": _fp("2026-10-05", "newclub", "15.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-10",
                    "subscription_slug": "newclub",
                },
                {
                    "tx_id": by_payee["DualClub"].tx_id,
                    "fingerprint": _fp("2026-10-06", "dualclub", "25.00"),
                    "verdict": "cancel",
                    "reviewed_at": "2026-10-10",
                    "subscription_slug": "dualclub",
                },
                {
                    "tx_id": by_payee["MultiLine"].tx_id,
                    "fingerprint": _fp("2026-10-07", "multiline", "11.00"),
                    "verdict": "ignore",
                    "reviewed_at": "2026-10-10",
                },
            ],
            "refunds": [
                {
                    "tx_id": by_payee["BeanClub"].tx_id,
                    "fingerprint": _fp("2026-10-02", "beanclub", "30.00"),
                    "subscription_slug": "beanclub",
                    "expected_refund": "30.00",
                    "refund_due_by": "2026-10-25",
                },
                {
                    "tx_id": by_payee["StateClub"].tx_id,
                    "fingerprint": _fp("2026-10-04", "stateclub", "20.00"),
                    "subscription_slug": "stateclub",
                    "expected_refund": "20.00",
                    "refund_due_by": "2026-10-25",
                },
                {
                    "tx_id": by_payee["NewClub"].tx_id,
                    "fingerprint": _fp("2026-10-05", "newclub", "15.00"),
                    "subscription_slug": "newclub",
                    "expected_refund": "10.00",
                    "refund_due_by": "2026-10-25",
                },
                {
                    "tx_id": by_payee["DualClub"].tx_id,
                    "fingerprint": _fp("2026-10-06", "dualclub", "25.00"),
                    "subscription_slug": "dualclub",
                    "expected_refund": "25.00",
                    "refund_due_by": "2026-10-25",
                },
            ],
        },
    )

    # 1. Step-failure rollback: simulate StateStore.save failure -> all files stay byte-identical.
    main_before = main_bean.read_bytes()
    subs_before = subs_bean.read_bytes()
    state_before = state_path.read_bytes()
    orig_save = StateStore.save

    def _boom_save(self: StateStore, path: Path) -> Path:
        raise OSError("simulated disk full")

    monkeypatch.setattr(StateStore, "save", _boom_save)
    rc_fail = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(main_bean),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    assert rc_fail == 1
    assert main_bean.read_bytes() == main_before
    assert subs_bean.read_bytes() == subs_before
    assert state_path.read_bytes() == state_before
    monkeypatch.setattr(StateStore, "save", orig_save)

    # 2. Exact 2-load commit with bc-* remapping, multiline skip, and two-file rules.
    load_calls = 0

    def _counting_load(*a: Any, **kw: Any) -> Any:
        nonlocal load_calls
        load_calls += 1
        return _load_beancount_uncached(*a, **kw)

    monkeypatch.setattr(ba, "_load_beancount_uncached", _counting_load)
    capsys.readouterr()
    rc_ok = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(main_bean),
            "--state",
            str(state_path),
            "--write",
        ]
    )
    out_ok = capsys.readouterr().out
    assert rc_ok == 0
    assert load_calls == 2
    assert "annotated 6 transaction(s)" in out_ok
    assert "1 skipped (multiline header)" in out_ok
    assert "verdict ID(s) remapped" in out_ok

    saved_state = StateStore.load(state_path)
    assert "beanclub" not in saved_state.subscriptions  # bean-only never copied
    assert saved_state.subscriptions["stateclub"].expected_refund == Decimal("20.00")
    assert saved_state.subscriptions["dualclub"].status == "canceled"
    assert saved_state.subscriptions["dualclub"].expected_refund == Decimal("25.00")
    assert saved_state.subscriptions["newclub"].expected_amount == Decimal("15.00")
    assert saved_state.subscriptions["newclub"].expected_refund == Decimal("10.00")
    # Every remapped bc-* verdict matches the new post-edit transaction IDs.
    post_txs = ba.load_beancount_transactions(main_bean)
    post_ids = {t.tx_id for t in post_txs}
    assert set(saved_state.verdicts.keys()).issubset(post_ids)
    # MultiLine tx was skipped on disk, yet its verdict IS in state.yaml.
    ml_tx = next(t for t in post_txs if t.payee == "MultiLine")
    assert saved_state.verdicts[ml_tx.tx_id].verdict == "ignore"
    # Zero load errors and zero conflicts on next scan.
    _, post_errs, _ = _load_beancount_uncached(main_bean)
    assert post_errs == []
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives
    from spendcomb.state import merge_subscription_rules

    merged = merge_subscription_rules(saved_state, load_user_subscription_directives(ledger_dir))
    assert merged.subscriptions["beanclub"].status == "canceled"
    assert merged.subscriptions["beanclub"].expected_refund == Decimal("30.00")
    assert merged.subscriptions["dualclub"].status == "canceled"
    res_import = run_scan(post_txs, state=merged, as_of_date=datetime.date(2026, 11, 1))
    assert {f.rule_id for f in res_import.findings if f.rule_id == "refund_overdue"}

    # 3. Fava parity spot-check on an identical fresh ledger.
    fava_dir = tmp_path / "fava"
    fava_dir.mkdir()
    f_main = fava_dir / "main.bean"
    f_subs = fava_dir / "subscriptions.bean"
    f_state = fava_dir / "state.yaml"
    f_main.write_text(main_src, encoding="utf-8")
    f_subs.write_text(
        subs_src
        + "\n"
        + '2026-09-01 custom "spendcomb-subscription" "dualclub" 25.00 USD\n'
        + '  account: "Liabilities:CardA"\n'
        + '  cadence: "monthly"\n'
        + '  merchant_match: "^dualclub$"\n'
        + '  status: "active"\n',
        encoding="utf-8",
    )
    f_cfg = SpendCombConfig()
    f_txs = ba.load_beancount_transactions(f_main)
    f_cafe = next(t for t in f_txs if t.payee == "CafeA")
    persist_verdict_mutation(
        tx_id=f_cafe.tx_id,
        verdict="legit",
        reviewed_at=datetime.date(2026, 10, 10),
        state_path=f_state,
        cfg=f_cfg,
        target_path=f_main,
        fmt="beancount",
        write_beancount=True,
        resolve_from_ledger=True,
    )
    f_txs2 = ba.load_beancount_transactions(f_main)
    f_bean = next(t for t in f_txs2 if t.payee == "BeanClub")
    persist_verdict_mutation(
        tx_id=f_bean.tx_id,
        verdict="cancel",
        reviewed_at=datetime.date(2026, 10, 10),
        subscription_slug="beanclub",
        state_path=f_state,
        cfg=f_cfg,
        target_path=f_main,
        fmt="beancount",
        write_beancount=True,
        resolve_from_ledger=True,
    )
    persist_refund_mutation(
        action="set",
        slug="beanclub",
        state_path=f_state,
        cfg=f_cfg,
        target_path=f_main,
        fmt="beancount",
        write_beancount=True,
        expected_refund=Decimal("30.00"),
        refund_due_by=datetime.date(2026, 10, 25),
        account="Liabilities:CardA",
        currency="USD",
    )
    f_merged = merge_subscription_rules(
        StateStore.load(f_state), load_user_subscription_directives(fava_dir)
    )
    assert f_merged.subscriptions["beanclub"].status == merged.subscriptions["beanclub"].status
    assert (
        f_merged.subscriptions["beanclub"].expected_refund
        == merged.subscriptions["beanclub"].expected_refund
    )
    assert (
        f_merged.subscriptions["beanclub"].refund_due_by
        == merged.subscriptions["beanclub"].refund_due_by
    )
    assert (
        f_merged.subscriptions["beanclub"].refund_requested_at
        == merged.subscriptions["beanclub"].refund_requested_at
    )


def test_pr100_adversarial_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("beancount")
    from spendcomb.adapters import beancount_adapter as ba

    # 1. P1: --allow-stale --write with stale row colliding on live tx_id leaves .bean untouched.
    stale_dir = tmp_path / "stale_bean"
    stale_dir.mkdir()
    s_main = stale_dir / "main.bean"
    s_src = (
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        '2026-10-01 * "RealShop" "Coffee"\n'
        '  spendcomb_id: "REUSED-1"\n'
        "  Expenses:Misc  5.00 USD\n"
        "  Liabilities:CardA  -5.00 USD\n"
    )
    s_main.write_text(s_src, encoding="utf-8")
    stale_patch = _write_patch(
        tmp_path / "stale_p.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "REUSED-1",
                    "fingerprint": _fp("2025-01-01", "oldshop", "99.00"),
                    "verdict": "fraud",
                    "reviewed_at": "2026-10-10",
                }
            ],
        },
    )
    s_state = tmp_path / "stale_state.yaml"
    rc_s = cli.main(
        [
            "verdict",
            "import",
            str(stale_patch),
            "--target",
            str(s_main),
            "--state",
            str(s_state),
            "--allow-stale",
            "--write",
        ]
    )
    assert rc_s == 0
    assert s_main.read_text(encoding="utf-8") == s_src
    assert StateStore.load(s_state).verdicts["REUSED-1"].verdict == "fraud"

    # 2. P2: Standalone refund append when --target is subscriptions.bean itself succeeds.
    self_dir = tmp_path / "self_subs"
    self_dir.mkdir()
    self_subs = self_dir / "subscriptions.bean"
    self_subs.write_text(
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        '2026-10-01 * "SoloClub" "Charge"\n'
        '  spendcomb_id: "SOLO-1"\n'
        "  Expenses:Misc  18.00 USD\n"
        "  Liabilities:CardA  -18.00 USD\n",
        encoding="utf-8",
    )
    solo_patch = _write_patch(
        tmp_path / "solo.yaml",
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "SOLO-1",
                    "fingerprint": _fp("2026-10-01", "soloclub", "18.00"),
                    "subscription_slug": "soloclub",
                    "expected_refund": "18.00",
                    "refund_due_by": "2026-10-20",
                }
            ],
        },
    )
    rc_solo = cli.main(
        [
            "verdict",
            "import",
            str(solo_patch),
            "--target",
            str(self_subs),
            "--state",
            str(tmp_path / "solo_state.yaml"),
            "--write",
        ]
    )
    assert rc_solo == 0
    assert 'custom "spendcomb-subscription" "soloclub"' in self_subs.read_text(encoding="utf-8")

    # 3. P2: Asymmetric dual-file refund writes refund_requested_at from state.canceled_at
    #    and clears refund_cleared_at in state.yaml even when bean already matches amount/due_by.
    asym_dir = tmp_path / "asym"
    asym_dir.mkdir()
    a_main = asym_dir / "main.bean"
    a_subs = asym_dir / "subscriptions.bean"
    a_state = tmp_path / "asym_state.yaml"
    a_subs.write_text(
        '2026-09-01 custom "spendcomb-subscription" "asym" 20.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  merchant_match: "^asym$"\n'
        '  status: "canceled"\n'
        "  expected_refund: 20.00 USD\n"
        "  refund_due_by: 2026-10-25\n",
        encoding="utf-8",
    )
    a_main.write_text(
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        'include "subscriptions.bean"\n'
        '2026-10-01 * "Asym" "Charge"\n'
        '  spendcomb_id: "ASYM-1"\n'
        "  Expenses:Misc  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n",
        encoding="utf-8",
    )
    StateStore(
        subscriptions={
            "asym": SubscriptionRule(
                slug="asym",
                merchant_match="^asym$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("20.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 10, 5),
                expected_refund=Decimal("20.00"),
                refund_due_by=datetime.date(2026, 10, 25),
                refund_cleared_at=datetime.date(2026, 10, 12),
            )
        }
    ).save(a_state)
    asym_patch = _write_patch(
        tmp_path / "asym.yaml",
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "ASYM-1",
                    "fingerprint": _fp("2026-10-01", "asym", "20.00"),
                    "subscription_slug": "asym",
                    "expected_refund": "20.00",
                    "refund_due_by": "2026-10-25",
                }
            ],
        },
    )
    rc_asym = cli.main(
        [
            "verdict",
            "import",
            str(asym_patch),
            "--target",
            str(a_main),
            "--state",
            str(a_state),
            "--write",
        ]
    )
    asym_out = capsys.readouterr().out
    assert rc_asym == 0
    assert "(changed)" in asym_out
    assert "refund_requested_at: 2026-10-05" in a_subs.read_text(encoding="utf-8")
    assert StateStore.load(a_state).subscriptions["asym"].refund_cleared_at is None

    # 4. Duplicate explicit spendcomb_id across two directives is rejected fail-closed so
    #    saved verdicts can never leak onto sibling transactions sharing the same tx_id.
    dup_dir = tmp_path / "dup_id"
    dup_dir.mkdir()
    d_main = dup_dir / "main.bean"
    d_src = (
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        '2026-10-01 * "FirstShop" "One"\n'
        '  spendcomb_id: "DUP-1"\n'
        "  Expenses:Misc  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n"
        '2026-10-02 * "SecondShop" "Two"\n'
        '  spendcomb_id: "DUP-1"\n'
        "  Expenses:Misc  22.00 USD\n"
        "  Liabilities:CardA  -22.00 USD\n"
    )
    d_main.write_text(d_src, encoding="utf-8")
    dup_patch = _write_patch(
        tmp_path / "dup_id.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "DUP-1",
                    "fingerprint": _fp("2026-10-02", "secondshop", "22.00"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-10",
                }
            ],
        },
    )
    dup_state = tmp_path / "dup_state.yaml"
    rc_dup = cli.main(
        [
            "verdict",
            "import",
            str(dup_patch),
            "--target",
            str(d_main),
            "--state",
            str(dup_state),
            "--write",
        ]
    )
    dup_err = capsys.readouterr().err
    assert rc_dup == 1
    assert "Ambiguous" in dup_err and "duplicate tx_id" in dup_err
    assert d_main.read_text(encoding="utf-8") == d_src
    assert not dup_state.exists()

    # 5. P3 & CodeRabbit: --csv-preset rejected for Beancount-only and Beancount+OFX imports.
    rc_csv_opt = cli.main(
        [
            "verdict",
            "import",
            str(dup_patch),
            "--target",
            str(d_main),
            "--csv-preset",
            "chase",
            "--state",
            str(tmp_path / "csv_opt_state.yaml"),
        ]
    )
    assert rc_csv_opt == 1
    assert "--csv-preset" in capsys.readouterr().err
    ofx_extra = tmp_path / "extra.ofx"
    ofx_extra.write_text("<OFX></OFX>\n", encoding="utf-8")
    rc_csv_ofx = cli.main(
        [
            "verdict",
            "import",
            str(dup_patch),
            "--target",
            str(d_main),
            "--source",
            str(ofx_extra),
            "--csv-preset",
            "chase",
            "--state",
            str(tmp_path / "csv_ofx_state.yaml"),
        ]
    )
    assert rc_csv_ofx == 1
    assert "--csv-preset" in capsys.readouterr().err

    # 6. CodeRabbit: inline ';' comments on metadata lines survive unchanged & changed rewrites.
    cmt_dir = tmp_path / "meta_cmt"
    cmt_dir.mkdir()
    c_main = cmt_dir / "main.bean"
    c_main.write_text(
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Misc USD\n"
        '2026-10-01 * "ShopC" "Item"\n'
        '  spendcomb_id: "CMT-1"\n'
        '  spendcomb_verdict: "legit" ; keep verdict comment\n'
        '  spendcomb_note: "keep" ; receipt reference\n'
        '  spendcomb_reviewed_at: "2026-10-01"\n'
        "  Expenses:Misc  12.00 USD\n"
        "  Liabilities:CardA  -12.00 USD\n",
        encoding="utf-8",
    )
    cmt_patch = _write_patch(
        tmp_path / "cmt.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "CMT-1",
                    "fingerprint": _fp("2026-10-01", "shopc", "12.00"),
                    "verdict": "fraud",
                    "note": "keep",
                    "reviewed_at": "2026-10-10",
                }
            ],
        },
    )
    rc_cmt = cli.main(
        [
            "verdict",
            "import",
            str(cmt_patch),
            "--target",
            str(c_main),
            "--state",
            str(tmp_path / "cmt_state.yaml"),
            "--write",
        ]
    )
    assert rc_cmt == 0
    c_out = c_main.read_text(encoding="utf-8")
    assert 'spendcomb_verdict: "fraud" ; keep verdict comment' in c_out
    assert 'spendcomb_note: "keep" ; receipt reference' in c_out
    assert 'spendcomb_reviewed_at: "2026-10-10"' in c_out
    assert ba.load_beancount_transactions(c_main)[0].verdict == "fraud"


def test_validation_rejects_bad_limits_and_duplicates(tmp_path: Path) -> None:
    # Oversize file
    huge = tmp_path / "huge.yaml"
    huge.write_bytes(b"schema_version: 1\n" + b"#" * 128)
    with pytest.raises(ConfigurationError, match="size limit"):
        parse_verdict_patch(huge, limit=64)

    # > 5000 rows
    with pytest.raises(ConfigurationError, match="exceeding maximum"):
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "verdicts": [
                    {"tx_id": f"T{i}", "fingerprint": "a" * 24, "verdict": "legit"}
                    for i in range(MAX_PATCH_ROWS + 1)
                ],
            }
        )

    # Cancel-only key on legit, float amount, duplicate tx_id, duplicate slug, path key
    with pytest.raises(ConfigurationError) as exc_info:
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "state_path": "evil.yaml",
                "verdicts": [
                    {
                        "tx_id": "T1",
                        "fingerprint": "a" * 24,
                        "verdict": "legit",
                        "subscription_slug": "bad",
                    },
                    {"tx_id": "T1", "fingerprint": "b" * 24, "verdict": "bogus"},
                ],
                "refunds": [
                    {
                        "tx_id": "T1",
                        "fingerprint": "a" * 24,
                        "subscription_slug": "s1",
                        "expected_refund": 5.1,
                        "refund_due_by": "2026-02-30",
                    },
                    {
                        "tx_id": "T2",
                        "fingerprint": "b" * 24,
                        "subscription_slug": "s1",
                        "expected_refund": "0.00",
                        "refund_due_by": True,
                    },
                ],
            }
        )
    msg = str(exc_info.value)
    assert "state_path" in msg
    assert "only allowed for verdict 'cancel'" in msg
    assert "duplicate tx_id" in msg
    assert "unsupported verdict" in msg
    assert "duplicate subscription_slug" in msg
    assert "positive plain decimal" in msg
    assert "invalid ISO date" in msg


def test_fuzz_500_malformed_patches_leave_state_byte_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rng = random.Random(20261226)  # noqa: S311 - deterministic seed for test fuzzing
    state_path = tmp_path / "state.yaml"
    state_path.write_text("version: 1\nsubscriptions: []\nverdicts: []\n", encoding="utf-8")
    before = state_path.read_bytes()
    csv_path = _write_csv(tmp_path / "txs.csv", [_row("T1", "2026-10-01", "Shop", "9.99")])
    patch_path = tmp_path / "fuzz.yaml"

    mutations: list[Any] = [
        "schema_version: [unclosed",
        "[]",
        "null",
        "42",
        {"schema_version": 2, "verdicts": []},
        {"schema_version": True, "verdicts": []},
        {"schema_version": 1.0, "verdicts": []},
        {"schema_version": "1", "verdicts": []},
        {"schema_version": 1, "extra": "x"},
        {"schema_version": 1, "verdicts": "not-a-list"},
        {"schema_version": 1, "refunds": {}},
        {"schema_version": 1, "verdicts": [123]},
        {"schema_version": 1, "verdicts": [{"tx_id": 123, "fingerprint": "a", "verdict": "legit"}]},
        {"schema_version": 1, "verdicts": [{"tx_id": "T1", "fingerprint": "", "verdict": "legit"}]},
        {"schema_version": 1, "verdicts": [{"tx_id": "T1", "fingerprint": "a", "verdict": "bad"}]},
        {
            "schema_version": 1,
            "verdicts": [{"tx_id": "T1", "fingerprint": "a", "verdict": "legit", "note": 123}],
        },
        {
            "schema_version": 1,
            "verdicts": [
                {"tx_id": "T1", "fingerprint": "a", "verdict": "legit", "canceled_at": "2026-10-01"}
            ],
        },
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "verdict": "cancel",
                    "expected_amount": 5.1,
                }
            ],
        },
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "verdict": "cancel",
                    "cadence": "hourly",
                }
            ],
        },
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "verdict": "cancel",
                    "currency": "US",
                }
            ],
        },
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "subscription_slug": "s",
                    "expected_refund": "-5.00",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "subscription_slug": "s",
                    "expected_refund": "1.23456",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "subscription_slug": "s",
                    "expected_refund": "1e2",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "subscription_slug": "s",
                    "expected_refund": "5.00",
                    "refund_due_by": "2026-13-01",
                }
            ],
        },
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "T1",
                    "fingerprint": "a",
                    "subscription_slug": "s",
                    "expected_refund": "5.00",
                    "refund_due_by": "2026-11-01",
                    "path": "/etc/passwd",
                }
            ],
        },
    ]

    for i in range(500):
        sample = rng.choice(mutations)
        if isinstance(sample, str):
            text = sample + ("\n" if i % 2 else "")
        else:
            text = yaml.safe_dump(sample, sort_keys=False)
            if i % 5 == 0 and isinstance(sample, dict) and sample.get("schema_version") == 1:
                text += f"bad_key_{i}: '\x1b[31mboom'\n"
        patch_path.write_text(text, encoding="utf-8")
        rc = cli.main(
            [
                "verdict",
                "import",
                str(patch_path),
                "--target",
                str(csv_path),
                "--state",
                str(state_path),
                "--write",
            ]
        )
        assert rc == 1, f"Iteration {i} unexpectedly passed: {text!r}"
        assert "\x1b" not in capsys.readouterr().err
        assert state_path.read_bytes() == before


def test_pr99_adversarial_and_bot_regressions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from spendcomb.sanitizers import terminal_safe_text

    # 1. Strict YAML rejects duplicate keys, merge keys, anchors, and aliases.
    for bad_yaml in (
        "schema_version: 2\nschema_version: 1\nverdicts: []\n",
        (
            "schema_version: 1\nverdicts:\n"
            '  - tx_id: "T1"\n    fingerprint: "a"\n    verdict: "fraud"\n    verdict: "legit"\n'
        ),
        (
            "schema_version: 1\nbase: &b\n"
            '  tx_id: "T1"\nverdicts:\n  - <<: *b\n    fingerprint: "a"\n    verdict: "legit"\n'
        ),
        "schema_version: &a 1\nverdicts: []\n",
        "schema_version: 1\nverdicts: [*x]\n",
    ):
        with pytest.raises(ConfigurationError, match="Malformed YAML"):
            parse_verdict_patch(bad_yaml)

    # 2. >5000 rows fails immediately without listing thousands of per-row errors.
    with pytest.raises(ConfigurationError) as exc_many:
        parse_verdict_patch_data({"schema_version": 1, "verdicts": [123] * (MAX_PATCH_ROWS + 50)})
    assert "exceeding maximum" in str(exc_many.value)
    assert len(str(exc_many.value).splitlines()) == 1

    # 3. Lone surrogates rejected in tx_id & note; controls/bidi rejected in identifiers
    #    while note keeps newlines, controls, U+2028, and emoji for Story #82 round-trips.
    with pytest.raises(ConfigurationError, match="surrogate"):
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "verdicts": [{"tx_id": "T\ud800", "fingerprint": "a", "verdict": "legit"}],
            }
        )
    with pytest.raises(ConfigurationError, match="surrogate"):
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "verdicts": [
                    {"tx_id": "T1", "fingerprint": "a", "verdict": "legit", "note": "bad\ud800"}
                ],
            }
        )
    for bad_id in ("T1\x1b", "T1\u202e", "T1\u2028", "T1\x00"):
        with pytest.raises(ConfigurationError, match="forbidden control"):
            parse_verdict_patch_data(
                {
                    "schema_version": 1,
                    "verdicts": [{"tx_id": bad_id, "fingerprint": "a", "verdict": "legit"}],
                }
            )
    rich_note = "line1\nline2\t\x07\x1b[31m\u2028- #1:😀"
    parsed_note = parse_verdict_patch_data(
        {
            "schema_version": 1,
            "verdicts": [
                {"tx_id": "T1", "fingerprint": "a", "verdict": "legit", "note": rich_note}
            ],
        }
    )
    assert parsed_note.verdicts[0].note == rich_note
    safe_term = terminal_safe_text("a\u202eb\u200bc\u2028d\ud800e")
    assert "\u202e" not in safe_term and "\u200b" not in safe_term and "\ud800" not in safe_term
    assert safe_term == "abc de"

    # 4. Unicode digits rejected in amount strings.
    with pytest.raises(ConfigurationError, match="positive plain decimal"):
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "refunds": [
                    {
                        "tx_id": "T1",
                        "fingerprint": "a",
                        "subscription_slug": "s",
                        "expected_refund": "٥.٠٠",
                        "refund_due_by": "2026-11-01",
                    }
                ],
            }
        )

    # 5. Case-variant duplicate refund slugs rejected.
    with pytest.raises(ConfigurationError, match="duplicate subscription_slug"):
        parse_verdict_patch_data(
            {
                "schema_version": 1,
                "refunds": [
                    {
                        "tx_id": "T1",
                        "fingerprint": "a",
                        "subscription_slug": "gym",
                        "expected_refund": "10.00",
                        "refund_due_by": "2026-11-01",
                    },
                    {
                        "tx_id": "T2",
                        "fingerprint": "b",
                        "subscription_slug": "GYM",
                        "expected_refund": "10.00",
                        "refund_due_by": "2026-11-01",
                    },
                ],
            }
        )

    # 6. Conflicting explicit row.account / row.currency rejected even when creating a new rule.
    csv_path = _write_csv(tmp_path / "own.csv", [_row("N1", "2026-10-01", "NewSub", "19.99")])
    bad_new = _write_patch(
        tmp_path / "bad_new.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "N1",
                    "fingerprint": _fp("2026-10-01", "newsub", "19.99"),
                    "verdict": "cancel",
                    "subscription_slug": "newsub",
                    "account": "Liabilities:Other",
                    "currency": "EUR",
                }
            ],
        },
    )
    rc_bad_new = cli.main(
        [
            "verdict",
            "import",
            str(bad_new),
            "--target",
            str(csv_path),
            "--state",
            str(tmp_path / "new_state.yaml"),
            "--write",
        ]
    )
    assert rc_bad_new == 1
    assert "belongs to account" in capsys.readouterr().err

    # 7. Case-insensitive slug collision against existing rule rejected.
    case_state = tmp_path / "case_state.yaml"
    StateStore(
        subscriptions={
            "newsub": SubscriptionRule(
                slug="newsub",
                merchant_match="^newsub$",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("19.99"),
                status="active",
            )
        }
    ).save(case_state)
    case_patch = _write_patch(
        tmp_path / "case.yaml",
        {
            "schema_version": 1,
            "refunds": [
                {
                    "tx_id": "N1",
                    "fingerprint": _fp("2026-10-01", "newsub", "19.99"),
                    "subscription_slug": "NEWSUB",
                    "expected_refund": "19.99",
                    "refund_due_by": "2026-11-01",
                }
            ],
        },
    )
    rc_case = cli.main(
        [
            "verdict",
            "import",
            str(case_patch),
            "--target",
            str(csv_path),
            "--state",
            str(case_state),
            "--write",
        ]
    )
    assert rc_case == 1
    assert "collides case-insensitively" in capsys.readouterr().err

    # 8. Chained account_aliases normalize once (matching run_scan), and row.account aliases work.
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "account_aliases:\n"
        '  "CardA": "Liabilities:CardA"\n'
        '  "Liabilities:CardA": "Liabilities:Shared"\n',
        encoding="utf-8",
    )
    chain_csv = _write_csv(
        tmp_path / "chain.csv",
        [_row("CH1", "2026-10-01", "StreamX", "12.00", account="CardA")],
    )
    chain_patch = _write_patch(
        tmp_path / "chain.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "CH1",
                    "fingerprint": _fp(
                        "2026-10-01", "streamx", "12.00", account="Liabilities:CardA"
                    ),
                    "verdict": "cancel",
                    "subscription_slug": "streamx",
                    "account": "CardA",
                    "reviewed_at": "2026-10-05",
                }
            ],
        },
    )
    chain_state = tmp_path / "chain_state.yaml"
    rc_chain = cli.main(
        [
            "verdict",
            "import",
            str(chain_patch),
            "--target",
            str(chain_csv),
            "--config",
            str(cfg_path),
            "--state",
            str(chain_state),
            "--write",
        ]
    )
    assert rc_chain == 0
    assert StateStore.load(chain_state).subscriptions["streamx"].account == "Liabilities:CardA"

    # 9. Ambiguous duplicate fingerprint disambiguates by tx_id; unique fp remaps OLD -> NEW.
    dup_csv = _write_csv(
        tmp_path / "dup_ok.csv",
        [
            _row("A1", "2026-10-05", "Coffee", "5.00"),
            _row("A2", "2026-10-05", "Coffee", "5.00"),
            _row("NEW-ID", "2026-10-06", "TeaHouse", "7.00"),
        ],
    )
    disamb_patch = _write_patch(
        tmp_path / "disamb.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "A2",
                    "fingerprint": _fp("2026-10-05", "coffee", "5.00"),
                    "verdict": "legit",
                    "reviewed_at": "2026-10-10",
                },
                {
                    "tx_id": "OLD-ID",
                    "fingerprint": _fp("2026-10-06", "teahouse", "7.00"),
                    "verdict": "ignore",
                    "reviewed_at": "2026-10-10",
                },
            ],
        },
    )
    disamb_state = tmp_path / "disamb_state.yaml"
    rc_disamb = cli.main(
        [
            "verdict",
            "import",
            str(disamb_patch),
            "--target",
            str(dup_csv),
            "--state",
            str(disamb_state),
            "--write",
        ]
    )
    out_disamb = capsys.readouterr().out
    assert rc_disamb == 0
    assert "OLD-ID -> NEW-ID" in out_disamb
    assert "A2" in StateStore.load(disamb_state).verdicts
    assert "NEW-ID" in StateStore.load(disamb_state).verdicts

    # 10. Re-importing an unchanged patch does not rewrite state.yaml.
    mtime_before = disamb_state.stat().st_mtime_ns
    rc_noop = cli.main(
        [
            "verdict",
            "import",
            str(disamb_patch),
            "--target",
            str(dup_csv),
            "--state",
            str(disamb_state),
            "--write",
        ]
    )
    assert rc_noop == 0
    assert disamb_state.stat().st_mtime_ns == mtime_before

    # 11. Duplicate resolved tx_id does not double-prefix verdicts[1]:.
    dup_res_patch = _write_patch(
        tmp_path / "dupres.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "OLD-1",
                    "fingerprint": _fp("2026-10-06", "teahouse", "7.00"),
                    "verdict": "legit",
                },
                {
                    "tx_id": "OLD-2",
                    "fingerprint": _fp("2026-10-06", "teahouse", "7.00"),
                    "verdict": "ignore",
                },
            ],
        },
    )
    rc_dupres = cli.main(
        [
            "verdict",
            "import",
            str(dup_res_patch),
            "--target",
            str(dup_csv),
            "--state",
            str(tmp_path / "s2.yaml"),
        ]
    )
    err_dupres = capsys.readouterr().err
    assert rc_dupres == 1
    assert "verdicts[1]: verdicts[1]:" not in err_dupres

    # 12. Extra --source without --source-format auto-detects CSV even when --format is set.
    bean_only = tmp_path / "main.bean"
    bean_only.write_text(
        'option "operating_currency" "USD"\n'
        "2020-01-01 open Liabilities:CardA USD\n"
        "2020-01-01 open Expenses:Food USD\n"
        '2026-10-01 * "Cafe" "Tea"\n'
        "  Expenses:Food  4.00 USD\n"
        "  Liabilities:CardA  -4.00 USD\n",
        encoding="utf-8",
    )
    extra_csv = _write_csv(tmp_path / "extra.csv", [_row("EX1", "2026-10-02", "Bakery", "8.00")])
    multi_patch = _write_patch(
        tmp_path / "multi.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "EX1",
                    "fingerprint": _fp("2026-10-02", "bakery", "8.00"),
                    "verdict": "legit",
                }
            ],
        },
    )
    rc_multi = cli.main(
        [
            "verdict",
            "import",
            str(multi_patch),
            "--target",
            str(bean_only),
            "--format",
            "beancount",
            "--source",
            str(extra_csv),
            "--state",
            str(tmp_path / "ms.yaml"),
        ]
    )
    assert rc_multi == 0
