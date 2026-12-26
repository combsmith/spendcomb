"""Tests for schema v1 verdict patch import (Story #79)."""

from __future__ import annotations

import csv
import datetime
import random
import shutil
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

    # Beancount --target --write -> refused
    rc_write = cli.main(
        [
            "verdict",
            "import",
            str(patch_path),
            "--target",
            str(bean_path),
            "--state",
            str(tmp_path / "s.yaml"),
            "--allow-stale",
            "--write",
        ]
    )
    assert rc_write == 1
    assert "not supported" in capsys.readouterr().err

    # Beancount --target dry-run works and checks subscriptions.bean owner without copying
    bean_patch = _write_patch(
        tmp_path / "bp.yaml",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "tx_id": "bc-placeholder",
                    "fingerprint": _fp("2026-10-01", "gym monthly", "30.00"),
                    "verdict": "cancel",
                    "subscription_slug": "gym",
                }
            ],
        },
    )
    rc_dry = cli.main(
        [
            "verdict",
            "import",
            str(bean_patch),
            "--target",
            str(bean_path),
            "--state",
            str(tmp_path / "s.yaml"),
            "--allow-stale",
        ]
    )
    assert rc_dry == 0
    assert not (tmp_path / "s.yaml").exists()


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

    # Ensure household copy test remains valid when copied
    dup_h = tmp_path / "household.csv"
    shutil.copyfile(HOUSEHOLD_CSV, dup_h)
    assert dup_h.exists()
