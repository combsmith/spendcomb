"""Tests for full CLI subcommands, --write gating, sanitizers, and read-only HTML."""

from __future__ import annotations

import datetime
import json
from decimal import Decimal
from pathlib import Path

import pytest

from spendcomb import cli
from spendcomb.models import Finding, ScanResult, SubscriptionSeries
from spendcomb.ui.html_report import DISCLAIMER, render_html_report, write_html_report


def test_html_report_escapes_script_breakout_and_has_no_innerhtml(tmp_path: Path) -> None:
    result = ScanResult(
        as_of_date=datetime.date(2026, 12, 23),
        transactions_scanned=1,
        subscriptions=(
            SubscriptionSeries(
                merchant_key="evil-sub",
                account="Card<script>",
                currency="USD",
                cadence="monthly",
                median_amount=Decimal("10.00"),
                latest_amount=Decimal("10.00"),
                trailing_12m_total=Decimal("10.00"),
                annualized_run_rate=Decimal("120.00"),
                last_date=datetime.date(2026, 12, 1),
                charge_count=3,
            ),
        ),
        findings=(
            Finding(
                rule_id="mad_outlier",
                severity="high",
                title="</script><script>alert(1)</script>",
                detail="Bad & <img src=x onerror=alert(1)>\u2028\u2029",
                account="CardA",
                currency="USD",
                amount=Decimal("99.99"),
                event_date=datetime.date(2026, 12, 1),
                tx_id="TX-1",
                merchant_key="evil-sub",
            ),
        ),
        annualized_burn_by_currency=(("USD", Decimal("120.00")),),
    )
    custom_state = tmp_path / "my review.yaml"
    html = render_html_report(result, state_path=custom_state)
    assert "innerHTML" not in html
    assert "outerHTML" not in html
    assert "insertAdjacentHTML" not in html
    assert "Content-Security-Policy" in html
    assert "</script><script>alert(1)</script>" not in html
    assert "\\u003c/script\\u003e" in html
    assert "shQuote" in html
    assert json.dumps(str(custom_state)) in html
    assert DISCLAIMER in html

    out_path = tmp_path / "report.html"
    written = write_html_report(result, out_path, state_path=custom_state)
    assert written.is_file() and written.read_text(encoding="utf-8") == html


def test_cli_scan_json_markdown_html_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = tmp_path / "out.html"
    rc = cli.main(
        [
            "scan",
            "--sandbox",
            "--json",
            "--html",
            str(report_path),
            "--fail-on-high",
        ]
    )
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["disclaimer"] == DISCLAIMER
    assert len(payload["findings"]) >= 5
    assert report_path.is_file()

    assert cli.main(["subscriptions", "--sandbox", "--markdown"]) == 0
    md_out = capsys.readouterr().out
    assert "| Merchant |" in md_out and DISCLAIMER in md_out

    assert cli.main(["anomalies", "--sandbox", "--severity", "high", "--json"]) == 0
    anom_payload = json.loads(capsys.readouterr().out)
    assert all(f["severity"] == "high" for f in anom_payload["findings"])

    assert cli.main(["verify-refunds", "--sandbox", "--markdown"]) == 0
    ref_out = capsys.readouterr().out
    assert "refund_overdue" in ref_out

    assert cli.main(["scan", "examples/household.csv"]) == 0
    txt_out = capsys.readouterr().out
    assert "SpendComb scan as of" in txt_out and DISCLAIMER in txt_out


def test_cli_write_gating_verdict_and_refund(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_file = tmp_path / "state.yaml"
    assert cli.main(["verdict", "set", "TX-1", "legit", "--state", str(state_file)]) == 1
    assert "without --write" in capsys.readouterr().err
    assert not state_file.exists()

    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-1",
                "legit",
                "--merchant-key",
                "cafe",
                "--note",
                "approved",
                "--reviewed-at",
                "2026-12-23",
                "--state",
                str(state_file),
                "--write",
            ]
        )
        == 0
    )
    assert state_file.is_file()

    before_refund = state_file.read_bytes()
    assert (
        cli.main(
            [
                "refund",
                "set",
                "old-app",
                "--expected-amount",
                "29.99",
                "--due-by",
                "2026-12-30",
                "--state",
                str(state_file),
            ]
        )
        == 1
    )
    assert state_file.read_bytes() == before_refund
    assert (
        cli.main(
            [
                "refund",
                "set",
                "old-app",
                "--expected-amount",
                "29.99",
                "--due-by",
                "2026-12-30",
                "--merchant-match",
                "old.*app",
                "--state",
                str(state_file),
                "--write",
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "refund",
                "clear",
                "old-app",
                "--cleared-at",
                "2026-12-29",
                "--state",
                str(state_file),
                "--write",
            ]
        )
        == 0
    )
    assert cli.main(["scan"]) == 1
    assert "Provide a target" in capsys.readouterr().err


def test_cli_rejects_path_traversal(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", "../etc/passwd.csv"]) == 1
    assert "traversal" in capsys.readouterr().err.lower()


def test_cli_lookback_days_and_active_only(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        [
            "scan",
            "--sandbox",
            "--as-of",
            "2026-12-23",
            "--lookback-days",
            "15",
            "--active-only",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    cutoff = datetime.date(2026, 12, 8)
    assert all(datetime.date.fromisoformat(f["event_date"]) >= cutoff for f in payload["findings"])
    assert all(
        (datetime.date(2026, 12, 23) - datetime.date.fromisoformat(s["last_date"])).days <= 740
        for s in payload["subscriptions"]
    )


def test_html_report_shquote_escapes_single_quotes_control_chars_and_includes_fingerprint(
    tmp_path: Path,
) -> None:
    result = ScanResult(
        as_of_date=datetime.date(2026, 12, 23),
        transactions_scanned=1,
        findings=(
            Finding(
                rule_id="mad_outlier",
                severity="high",
                title="Odd charge",
                detail="Detail",
                account="CardA",
                currency="USD",
                amount=Decimal("42.00"),
                event_date=datetime.date(2026, 12, 1),
                tx_id="tx'$(id)'\n1",
                merchant_key="shop",
                fingerprint="deadbeef0123456789abcdef",
            ),
        ),
    )
    html = render_html_report(result, state_path=tmp_path / "st'ate.yaml")
    # In JS source inside HTML, two backslashes survive into JS string "'\\''" -> literal '\''
    assert r"""replace(/'/g, "'\\''")""" in html
    assert (
        r"""replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ")"""
        in html
    )
    assert '" --state=" + shQuote(data.state_path)' in html
    assert '" --fingerprint=" + shQuote(f.fingerprint)' in html


def test_cli_as_of_determinism_without_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old_csv = tmp_path / "old.csv"
    old_csv.write_text(
        "date,payee,amount\n2024-05-01,Cloud,10.00\n2024-06-01,Cloud,10.00\n",
        encoding="utf-8",
    )
    assert cli.main(["scan", str(old_csv), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["as_of_date"] == "2024-06-01"


def test_cli_refuses_symlinks_before_resolve(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real_csv = tmp_path / "real.csv"
    real_csv.write_text("date,payee,amount\n2026-01-01,Shop,5.00\n", encoding="utf-8")
    link_csv = tmp_path / "link.csv"
    link_csv.symlink_to(real_csv)
    assert cli.main(["scan", str(link_csv)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    assert cli.main(["scan", "--sandbox", "--html", str(link_dir / "out.html")]) == 1
    assert "symlink" in capsys.readouterr().err.lower()

    link_state = tmp_path / "link_state.yaml"
    link_state.symlink_to(tmp_path / "target.yaml")
    assert cli.main(["verdict", "set", "TX-1", "legit", "--state", str(link_state), "--write"]) == 1
    assert "symlink" in capsys.readouterr().err.lower()

    link_cfg = tmp_path / "link_cfg.yaml"
    link_cfg.symlink_to(tmp_path / "real_cfg.yaml")
    assert cli.main(["scan", "--sandbox", "--config", str(link_cfg)]) == 1
    assert "symlink" in capsys.readouterr().err.lower()

    # Symlinked grandparent directory on absolute path must also be refused.
    gp_nested = real_dir / "nested"
    gp_nested.mkdir()
    gp_csv = gp_nested / "a.csv"
    gp_csv.write_text("date,payee,amount\n2026-01-01,Shop,5.00\n", encoding="utf-8")
    assert cli.main(["scan", str(link_dir / "nested" / "a.csv")]) == 1
    assert "symlink" in capsys.readouterr().err.lower()


def test_cli_verdict_cancel_creates_rule_and_orders_bean_before_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from spendcomb.state import StateStore

    state_file = tmp_path / "state.yaml"
    # 1. Missing expected_amount and no target must fail loudly instead of silently skipping.
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-C0",
                "cancel",
                "--subscription-slug",
                "new-sub",
                "--state",
                str(state_file),
                "--write",
            ]
        )
        == 1
    )
    assert "expected-amount" in capsys.readouterr().err.lower()
    assert not state_file.exists()

    # 1b. --merchant-key alone tags verdict without requiring/creating a SubscriptionRule.
    state_mk = tmp_path / "mk.yaml"
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-MK",
                "cancel",
                "--merchant-key",
                "streamco",
                "--state",
                str(state_mk),
                "--write",
            ]
        )
        == 0
    )
    mk_store = StateStore.load(state_mk)
    assert mk_store.verdicts["TX-MK"].merchant_key == "streamco"
    assert mk_store.subscriptions == {}

    # 2. Explicit --expected-amount and --canceled-at creates the canceled rule.
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-C1",
                "cancel",
                "--subscription-slug",
                "new-sub",
                "--canceled-at",
                "2026-11-15",
                "--expected-amount",
                "14.99",
                "--state",
                str(state_file),
                "--write",
            ]
        )
        == 0
    )
    store = StateStore.load(state_file)
    rule = store.subscriptions["new-sub"]
    assert rule.status == "canceled"
    assert rule.canceled_at == datetime.date(2026, 11, 15)
    assert rule.expected_amount == Decimal("14.99")

    # 3. Deriving amount/account/currency/merchant from --target CSV.
    csv_src = tmp_path / "subs.csv"
    csv_src.write_text("date,payee,amount\n2026-11-01,NewsApp,19.99\n", encoding="utf-8")
    from spendcomb.adapters import load_transactions_auto

    _, txs = load_transactions_auto(csv_src)
    state_csv = tmp_path / "state_csv.yaml"
    assert (
        cli.main(
            [
                "verdict",
                "set",
                txs[0].tx_id,
                "cancel",
                "--subscription-slug",
                "newsapp",
                "--target",
                str(csv_src),
                "--state",
                str(state_csv),
                "--write",
            ]
        )
        == 0
    )
    csv_rule = StateStore.load(state_csv).subscriptions["newsapp"]
    assert csv_rule.expected_amount == Decimal("19.99")
    assert csv_rule.merchant_match == "newsapp"
    assert csv_rule.status == "canceled"

    # 4. Failing Beancount writeback must NOT leave state.yaml mutated/created.
    from unittest.mock import patch

    bean_file = tmp_path / "broken.bean"
    bean_file.write_text("2026-11-01 open Assets:Cash USD\n", encoding="utf-8")
    state_atomic = tmp_path / "atomic.yaml"
    with patch(
        "spendcomb.adapters.beancount_adapter.BeancountAdapter.prepare_verdict_edit",
        side_effect=RuntimeError("bean write failed"),
    ):
        with pytest.raises(RuntimeError, match="bean write failed"):
            cli.main(
                [
                    "verdict",
                    "set",
                    "TX-1",
                    "legit",
                    "--target",
                    str(bean_file),
                    "--state",
                    str(state_atomic),
                    "--write",
                ]
            )
    assert not state_atomic.exists()


def test_cli_filtered_html_and_clean_error_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import re

    out_html = tmp_path / "high_only.html"
    assert (
        cli.main(
            [
                "anomalies",
                "--sandbox",
                "--severity",
                "high",
                "--html",
                str(out_html),
            ]
        )
        == 0
    )
    text = out_html.read_text(encoding="utf-8")
    m = re.search(r'<script type="application/json" id="spendcomb-data">(.*?)</script>', text)
    assert m is not None
    embedded = json.loads(m.group(1))
    assert embedded["findings"]
    assert all(f["severity"] == "high" for f in embedded["findings"])

    assert cli.main(["scan", "--sandbox", "--as-of", "not-a-date"]) == 1
    assert "Error:" in capsys.readouterr().err

    assert (
        cli.main(
            [
                "refund",
                "set",
                "sub",
                "--expected-amount",
                "nope",
                "--due-by",
                "2026-12-30",
                "--state",
                str(tmp_path / "s.yaml"),
                "--write",
            ]
        )
        == 1
    )
    assert "Error:" in capsys.readouterr().err

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    assert cli.main(["scan", str(bad_json), "--format", "firefly"]) == 1
    assert "Error:" in capsys.readouterr().err

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("price_hike_min_amount: [unclosed\n", encoding="utf-8")
    assert cli.main(["scan", "--sandbox", "--config", str(bad_yaml)]) == 1
    assert "Error:" in capsys.readouterr().err

    assert cli.main(["scan", "--sandbox", "--config", str(tmp_path / "missing.yaml")]) == 1
    assert "Error:" in capsys.readouterr().err

    assert cli.main(["scan", "--sandbox", "--lookback-days", "0"]) == 1
    assert "Error:" in capsys.readouterr().err


def test_sanitize_cli_path_expands_darwin_system_symlink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate macOS top-level alias pointing to /private/<name> without touching /tmp literal.
    import os

    alias = Path(os.sep) / "aliasdir"
    orig_realpath = os.path.realpath
    orig_islink = os.path.islink

    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(
        os.path,
        "islink",
        lambda p: True if Path(p) == alias else orig_islink(p),
    )
    monkeypatch.setattr(
        os.path,
        "realpath",
        lambda p: f"{os.sep}private{os.sep}aliasdir" if Path(p) == alias else orig_realpath(p),
    )
    resolved = cli._sanitize_cli_path(alias / "input.csv")
    assert resolved == Path(os.sep) / "private" / "aliasdir" / "input.csv"


def test_cli_verdict_cancel_validates_merchant_key_and_escapes_derived(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from spendcomb.state import StateStore

    # Invalid regex in --merchant-key must fail cleanly with exit 1.
    state_bad = tmp_path / "bad_re.yaml"
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-RE",
                "cancel",
                "--subscription-slug",
                "bad-re",
                "--expected-amount",
                "10.00",
                "--merchant-key",
                "[unclosed",
                "--state",
                str(state_bad),
                "--write",
            ]
        )
        == 1
    )
    assert "regex" in capsys.readouterr().err.lower()
    assert not state_bad.exists()

    # Derived slug containing regex metacharacters must be escaped via re.escape.
    state_esc = tmp_path / "esc.yaml"
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-ESC",
                "cancel",
                "--subscription-slug",
                "app[plus]+",
                "--expected-amount",
                "12.00",
                "--state",
                str(state_esc),
                "--write",
            ]
        )
        == 0
    )
    rule = StateStore.load(state_esc).subscriptions["app[plus]+"]
    assert rule.merchant_match == r"app\[plus\]\+"


def test_cli_verdict_does_not_mutate_beancount_if_state_dir_unwritable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    if os.geteuid() == 0:
        pytest.skip("root bypasses 0o555 directory permissions")
    from spendcomb.adapters import BeancountAdapter

    bean = tmp_path / "ledger.bean"
    bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:Card USD\n"
        "2026-01-01 open Expenses:Shop USD\n"
        '2026-11-01 * "Shop" "Purchase"\n'
        "  Expenses:Shop  25.00 USD\n"
        "  Liabilities:Card  -25.00 USD\n",
        encoding="utf-8",
    )
    orig_bean = bean.read_text(encoding="utf-8")
    tx_id = BeancountAdapter(bean).load_transactions()[0].tx_id

    ro_dir = tmp_path / "ro_state"
    ro_dir.mkdir(mode=0o555)
    try:
        rc = cli.main(
            [
                "verdict",
                "set",
                tx_id,
                "fraud",
                "--target",
                str(bean),
                "--state",
                str(ro_dir / "state.yaml"),
                "--write",
            ]
        )
        assert rc == 1
        assert "Error:" in capsys.readouterr().err
        assert bean.read_text(encoding="utf-8") == orig_bean
    finally:
        ro_dir.chmod(0o700)


def test_html_report_rejects_control_chars_in_state_path() -> None:
    from spendcomb.exceptions import ConfigurationError

    result = ScanResult(as_of_date=datetime.date(2026, 12, 23), transactions_scanned=0)
    with pytest.raises(ConfigurationError, match="control"):
        render_html_report(result, state_path=Path("review\nstate.yaml"))


def test_legacy_state_empty_currency_raises_configuration_error(tmp_path: Path) -> None:
    from spendcomb.exceptions import ConfigurationError
    from spendcomb.state import StateStore

    legacy = tmp_path / "legacy.yaml"
    legacy.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: broken-sub\n"
        "    merchant_match: broken\n"
        "    account: Liabilities:Card\n"
        '    currency: ""\n'
        "    cadence: monthly\n"
        '    expected_amount: "9.99"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="broken-sub"):
        StateStore.load(legacy)


def test_cli_refund_set_passes_requested_at(tmp_path: Path) -> None:
    from spendcomb.state import StateStore

    sf = tmp_path / "refund_req.yaml"
    rc = cli.main(
        [
            "refund",
            "set",
            "old-app",
            "--expected-amount",
            "25.00",
            "--due-by",
            "2026-12-30",
            "--requested-at",
            "2026-12-05",
            "--state",
            str(sf),
            "--write",
        ]
    )
    assert rc == 0
    assert StateStore.load(sf).subscriptions["old-app"].refund_requested_at == datetime.date(
        2026, 12, 5
    )


def test_cli_verdict_set_honors_config_flag_transactions(tmp_path: Path) -> None:
    from spendcomb.adapters import BeancountAdapter

    for flag_val in (False, True):
        sub = tmp_path / f"cli_flag_{flag_val}"
        sub.mkdir()
        bean = sub / "main.bean"
        cfg = sub / "spendcomb.yaml"
        state = sub / "state.yaml"
        cfg.write_text(f"flag_transactions: {'true' if flag_val else 'false'}\n", encoding="utf-8")
        bean.write_text(
            'option "operating_currency" "USD"\n'
            "2026-01-01 open Liabilities:Card USD\n"
            "2026-01-01 open Expenses:Shop USD\n"
            '2026-11-01 * "Shop" "Charge"\n'
            '  spendcomb_id: "CLI-F1"\n'
            "  Expenses:Shop  20.00 USD\n"
            "  Liabilities:Card  -20.00 USD\n",
            encoding="utf-8",
        )
        rc = cli.main(
            [
                "verdict",
                "set",
                "CLI-F1",
                "fraud",
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--target",
                str(bean),
                "--write",
            ]
        )
        assert rc == 0
        txt = bean.read_text(encoding="utf-8")
        assert 'spendcomb_status: "reviewed"' in txt
        assert 'spendcomb_tagged: "anomaly"' in txt
        if flag_val:
            assert '2026-11-01 ! "Shop" "Charge" #anomaly' in txt
            assert 'spendcomb_flagged: "true"' in txt
            assert BeancountAdapter(bean, flag_transactions=True).load_transactions()[0].status == (
                "posted"
            )
        else:
            assert '2026-11-01 * "Shop" "Charge" #anomaly' in txt
            assert "spendcomb_flagged" not in txt


def test_cli_merges_subscriptions_bean_hand_edit_and_conflict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    from spendcomb.adapters import BeancountAdapter
    from spendcomb.models import SubscriptionSeries

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean.write_text(
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-10 * "StreamCo" "Monthly"\n'
        '  spendcomb_id: "STR-1"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n",
        encoding="utf-8",
    )
    subs.write_text(
        '2026-11-01 custom "spendcomb-subscription" "streamco" 14.990 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "canceled"\n'
        "  canceled_at: 2026-11-15\n",
        encoding="utf-8",
    )
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: streamco\n"
        "    merchant_match: streamco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    expected_refund: '5.00'\n"
        "    refund_due_by: '2026-12-01'\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    subs_bytes = subs.read_bytes()
    state_bytes = state.read_bytes()
    subs_mtime = os.stat(subs).st_mtime_ns
    state_mtime = os.stat(state).st_mtime_ns

    # Hand-edit regression: regenerate spendcomb-detected.bean, scan twice -> zombie + overdue.
    BeancountAdapter(bean).write_subscriptions_bean(
        [
            SubscriptionSeries(
                merchant_key="streamco",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                median_amount=Decimal("14.99"),
                latest_amount=Decimal("14.99"),
                trailing_12m_total=Decimal("179.88"),
                annualized_run_rate=Decimal("179.88"),
                last_date=datetime.date(2026, 12, 10),
                charge_count=12,
            )
        ]
    )
    for _ in range(2):
        assert (
            cli.main(
                [
                    "scan",
                    str(bean),
                    "--state",
                    str(state),
                    "--as-of",
                    "2026-12-15",
                    "--json",
                ]
            )
            == 0
        )
        out = json.loads(capsys.readouterr().out)
        rules = {f["rule_id"] for f in out["findings"]}
        assert "zombie_renewal" in rules
        assert "refund_overdue" in rules

    # Scanning writes nothing (bytes & mtime unchanged).
    assert subs.read_bytes() == subs_bytes
    assert state.read_bytes() == state_bytes
    assert os.stat(subs).st_mtime_ns == subs_mtime
    assert os.stat(state).st_mtime_ns == state_mtime

    # Mutate canceled_at by hand between scans (AC #7) + verify subcommands (AC #1).
    subs.write_text(
        subs.read_text(encoding="utf-8").replace("2026-11-15", "2026-12-01"),
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "anomalies",
                str(bean),
                "--state",
                str(state),
                "--as-of",
                "2026-12-15",
                "--json",
            ]
        )
        == 0
    )
    anom_out = json.loads(capsys.readouterr().out)
    assert any(
        f["rule_id"] == "zombie_renewal" and "2026-12-01" in f["detail"]
        for f in anom_out["findings"]
    )
    assert (
        cli.main(
            ["verify-refunds", str(bean), "--state", str(state), "--as-of", "2026-12-15", "--json"]
        )
        == 0
    )
    assert any(
        f["rule_id"] == "refund_overdue" for f in json.loads(capsys.readouterr().out)["findings"]
    )
    assert (
        cli.main(
            ["subscriptions", str(bean), "--state", str(state), "--as-of", "2026-12-15", "--json"]
        )
        == 0
    )
    capsys.readouterr()

    # AC #5: verdict in state.yaml still suppresses matching charge after merging.
    from spendcomb.state import tx_fingerprint

    str_fp = tx_fingerprint(
        "Liabilities:CardA", "USD", datetime.date(2026, 12, 10), Decimal("14.99"), "streamco"
    )
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: streamco\n"
        "    merchant_match: streamco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    expected_refund: '5.00'\n"
        "    refund_due_by: '2026-12-01'\n"
        "verdicts:\n"
        "  - tx_id: STR-1\n"
        f"    fingerprint: {str_fp}\n"
        "    verdict: legit\n"
        "    reviewed_at: '2026-12-11'\n"
        "    merchant_key: streamco\n"
        "    note: ''\n",
        encoding="utf-8",
    )
    assert (
        cli.main(["scan", str(bean), "--state", str(state), "--as-of", "2026-12-15", "--json"]) == 0
    )
    supp = json.loads(capsys.readouterr().out)
    assert not any(f["rule_id"] == "zombie_renewal" for f in supp["findings"])

    # Conflict exits 1 naming slug, field, state.yaml, and subscriptions.bean:1.
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: streamco\n"
        "    merchant_match: streamco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    expected_refund: '5.00'\n"
        "    refund_due_by: '2026-12-01'\n"
        "    status: active\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    rc = cli.main(["scan", str(bean), "--state", str(state), "--as-of", "2026-12-15", "--json"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "streamco" in err and "status" in err
    assert "state.yaml" in err and "subscriptions.bean:1" in err


def test_cli_writeback_routes_cancel_and_refund_to_subscriptions_bean_with_rollback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from unittest.mock import patch

    from spendcomb.exceptions import LedgerRollbackError
    from spendcomb.state import StateStore

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean_src = (
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-11-10 * "StreamCo" "Monthly"\n'
        '  spendcomb_id: "STR-C"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n"
        '2026-12-10 * "StreamCo" "Renewal"\n'
        '  spendcomb_id: "STR-Z"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n"
    )
    subs_src = (
        '2026-10-01 custom "spendcomb-subscription" "streamco" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        "  expected_refund: 14.99 USD  ; preserve exact\n"
        "  refund_due_by: 2026-12-01\n"
    )
    bean.write_text(bean_src, encoding="utf-8")
    subs.write_text(subs_src, encoding="utf-8")

    # Without --write, nothing changes.
    assert (
        cli.main(
            [
                "refund",
                "set",
                "new-sub",
                "--expected-amount",
                "9.99",
                "--due-by",
                "2026-12-20",
                "--target",
                str(bean),
                "--state",
                str(state),
            ]
        )
        == 1
    )
    assert subs.read_text(encoding="utf-8") == subs_src
    assert not state.exists()

    # Rollback across main.bean, subscriptions.bean, and state.yaml restores all bytes.
    with patch(
        "spendcomb.adapters.beancount_adapter.BeancountAdapter._commit_bean_edits",
        side_effect=LedgerRollbackError("boom"),
    ):
        rc_rb = cli.main(
            [
                "verdict",
                "set",
                "STR-C",
                "cancel",
                "--subscription-slug",
                "streamco",
                "--reviewed-at",
                "2026-11-15",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
    assert rc_rb == 1
    assert bean.read_text(encoding="utf-8") == bean_src
    assert subs.read_text(encoding="utf-8") == subs_src
    assert not state.exists()

    # Cancel verdict updates main.bean + subscriptions.bean, leaves refund lines byte-identical,
    # and never copies bean-only streamco into state.yaml.
    capsys.readouterr()
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "STR-C",
                "cancel",
                "--subscription-slug",
                "streamco",
                "--reviewed-at",
                "2026-11-15",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    subs_txt = subs.read_text(encoding="utf-8")
    assert 'status: "canceled"' in subs_txt
    assert "canceled_at: 2026-11-15" in subs_txt
    assert "  expected_refund: 14.99 USD  ; preserve exact\n" in subs_txt
    assert "  refund_due_by: 2026-12-01\n" in subs_txt
    assert StateStore.load(state).subscriptions == {}

    # Scan reports both zombie_renewal and refund_overdue (AC #9).
    capsys.readouterr()
    assert (
        cli.main(["scan", str(bean), "--state", str(state), "--as-of", "2026-12-15", "--json"]) == 0
    )
    rules = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert {"zombie_renewal", "refund_overdue"} <= rules

    # Dual-defined slug updates both files with 0 conflict on next scan.
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: streamco\n"
        "    merchant_match: streamco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    status: canceled\n"
        "    canceled_at: '2026-11-15'\n"
        "    expected_refund: '14.99'\n"
        "    refund_due_by: '2026-12-01'\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "refund",
                "set",
                "streamco",
                "--expected-amount",
                "10.00",
                "--due-by",
                "2026-12-22",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "refund",
                "clear",
                "streamco",
                "--cleared-at",
                "2026-12-23",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    assert "refund_cleared_at: 2026-12-23" in subs.read_text(encoding="utf-8")
    assert StateStore.load(state).subscriptions["streamco"].refund_cleared_at == datetime.date(
        2026, 12, 23
    )
    assert (
        cli.main(["scan", str(bean), "--state", str(state), "--as-of", "2026-12-24", "--json"]) == 0
    )

    # New slug appends to subscriptions.bean when it exists (not state.yaml).
    assert (
        cli.main(
            [
                "refund",
                "set",
                "appended-sub",
                "--expected-amount",
                "8.00",
                "--due-by",
                "2026-12-28",
                "--account",
                "Liabilities:CardA",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    assert 'custom "spendcomb-subscription" "appended-sub"' in subs.read_text(encoding="utf-8")
    assert "appended-sub" not in StateStore.load(state).subscriptions

    # Dual-defined rollback restores pre-existing state.yaml bytes on refund set failure.
    prior_state_bytes = state.read_bytes()
    prior_subs_bytes = subs.read_bytes()
    with patch(
        "spendcomb.adapters.beancount_adapter.BeancountAdapter._commit_bean_edits",
        side_effect=LedgerRollbackError("refund boom"),
    ):
        rc_ref_rb = cli.main(
            [
                "refund",
                "set",
                "streamco",
                "--expected-amount",
                "5.55",
                "--due-by",
                "2026-12-30",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
    assert rc_ref_rb == 1
    assert state.read_bytes() == prior_state_bytes
    assert subs.read_bytes() == prior_subs_bytes

    # Same-file composition: transaction living inside subscriptions.bean cancels cleanly in 1 edit.
    sf_dir = tmp_path / "same_file"
    sf_dir.mkdir()
    sf_main = sf_dir / "main.bean"
    sf_subs = sf_dir / "subscriptions.bean"
    sf_state = sf_dir / "state.yaml"
    sf_main.write_text(
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n",
        encoding="utf-8",
    )
    sf_subs.write_text(
        '2026-10-01 custom "spendcomb-subscription" "inline-co" 12.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        "  expected_refund: 6.00 USD\n"
        "  refund_due_by: 2026-12-01\n"
        '2026-11-10 * "InlineCo" "Charge"\n'
        '  spendcomb_id: "INL-1"\n'
        "  Expenses:Media  12.00 USD\n"
        "  Liabilities:CardA  -12.00 USD\n",
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "INL-1",
                "cancel",
                "--subscription-slug",
                "inline-co",
                "--reviewed-at",
                "2026-11-12",
                "--target",
                str(sf_main),
                "--state",
                str(sf_state),
                "--write",
            ]
        )
        == 0
    )
    sf_txt = sf_subs.read_text(encoding="utf-8")
    assert 'status: "canceled"' in sf_txt
    assert "canceled_at: 2026-11-12" in sf_txt
    assert 'spendcomb_verdict: "cancel"' in sf_txt
    assert "expected_refund: 6.00 USD\n" in sf_txt

    # Regression (PRRT_kwDOWfeIgs7JBKzl): dual-defined asymmetric refund_requested_at resolves once.
    asym_dir = tmp_path / "asym"
    asym_dir.mkdir()
    asym_main = asym_dir / "main.bean"
    asym_subs = asym_dir / "subscriptions.bean"
    asym_state = asym_dir / "state.yaml"
    asym_main.write_text(
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-02 * "AsymCo" "Charge"\n'
        '  spendcomb_id: "ASYM-1"\n'
        "  Expenses:Media  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n",
        encoding="utf-8",
    )
    asym_subs.write_text(
        '2026-10-01 custom "spendcomb-subscription" "asymco" 10.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "canceled"\n'
        "  canceled_at: 2026-11-01\n",
        encoding="utf-8",
    )
    asym_state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: asymco\n"
        "    merchant_match: asymco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '10.00'\n"
        "    status: canceled\n"
        "    canceled_at: '2026-11-01'\n"
        "    refund_requested_at: '2026-11-05'\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "refund",
                "set",
                "asymco",
                "--expected-amount",
                "10.00",
                "--due-by",
                "2026-12-20",
                "--target",
                str(asym_main),
                "--state",
                str(asym_state),
                "--write",
            ]
        )
        == 0
    )
    assert "refund_requested_at: 2026-11-05" in asym_subs.read_text(encoding="utf-8")
    assert StateStore.load(asym_state).subscriptions["asymco"].refund_requested_at == datetime.date(
        2026, 11, 5
    )
    assert (
        cli.main(
            ["scan", str(asym_main), "--state", str(asym_state), "--as-of", "2026-12-15", "--json"]
        )
        == 0
    )

    # CLI cancel without --subscription-slug auto-matches subscriptions.bean rule.
    auto_dir = tmp_path / "auto_cancel"
    auto_dir.mkdir()
    auto_main = auto_dir / "main.bean"
    auto_subs = auto_dir / "subscriptions.bean"
    auto_state = auto_dir / "state.yaml"
    auto_main.write_text(
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-11-10 * "AutoSub" "Monthly"\n'
        '  spendcomb_id: "AUTO-1"\n'
        "  Expenses:Media  9.00 USD\n"
        "  Liabilities:CardA  -9.00 USD\n",
        encoding="utf-8",
    )
    auto_subs.write_text(
        '2026-10-01 custom "spendcomb-subscription" "autosub" 9.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n',
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "AUTO-1",
                "cancel",
                "--reviewed-at",
                "2026-11-14",
                "--target",
                str(auto_main),
                "--state",
                str(auto_state),
                "--write",
            ]
        )
        == 0
    )
    auto_subs_txt = auto_subs.read_text(encoding="utf-8")
    assert 'status: "canceled"' in auto_subs_txt
    assert "canceled_at: 2026-11-14" in auto_subs_txt

    # Reject empty --merchant-match, escape metacharacter slug, reject non-Beancount --target.
    assert (
        cli.main(
            [
                "refund",
                "set",
                "bad-match",
                "--expected-amount",
                "5.00",
                "--due-by",
                "2026-12-20",
                "--merchant-match",
                "",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 1
    )
    assert (
        cli.main(
            [
                "refund",
                "set",
                "c++",
                "--expected-amount",
                "5.00",
                "--due-by",
                "2026-12-20",
                "--account",
                "Liabilities:CardA",
                "--target",
                str(bean),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 0
    )
    assert r'merchant_match: "c\\+\\+"' in subs.read_text(encoding="utf-8") or (
        r'merchant_match: "c\+\+"' in subs.read_text(encoding="utf-8")
    )
    csv_target = tmp_path / "ledger.csv"
    csv_target.write_text("date,amount\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "refund",
                "set",
                "csv-bad",
                "--expected-amount",
                "5.00",
                "--due-by",
                "2026-12-20",
                "--target",
                str(csv_target),
                "--state",
                str(state),
                "--write",
            ]
        )
        == 1
    )


def test_cli_scan_annotate_ledger_dry_run_write_remap_and_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    from unittest.mock import patch

    from spendcomb.adapters import beancount_adapter
    from spendcomb.state import StateStore

    # Subcommands other than scan must NOT accept --annotate-ledger.
    parser = cli.build_parser()
    for subcmd in ("subscriptions", "anomalies", "verify-refunds"):
        with pytest.raises(SystemExit):
            parser.parse_args([subcmd, "--annotate-ledger"])

    # Reject --sandbox, non-Beancount target, and --write without --annotate-ledger (AC #4).
    assert cli.main(["scan", "--sandbox", "--annotate-ledger"]) == 1
    capsys.readouterr()
    csv_file = tmp_path / "data.csv"
    csv_file.write_text("Date,Description,Amount\n2026-12-01,Shop,10.00\n", encoding="utf-8")
    assert cli.main(["scan", str(csv_file), "--annotate-ledger"]) == 1
    capsys.readouterr()
    assert cli.main(["scan", "--sandbox", "--write"]) == 1
    capsys.readouterr()

    # Ledger without spendcomb_id so bc-<hash> IDs shift when metadata lines are inserted above.
    bean = tmp_path / "main.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    bean_src = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2026-12-01 * "DupShop" "First"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n"
        '2026-12-01 * "DupShop" "Second"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n"
        '2026-12-05 * "LaterTwin" "One"\n'
        "  Expenses:General  42.00 USD\n"
        "  Liabilities:CardA  -42.00 USD\n"
        '2026-12-05 * "LaterTwin" "Two"\n'
        "  Expenses:General  42.00 USD\n"
        "  Liabilities:CardA  -42.00 USD\n"
    )
    bean.write_text(bean_src, encoding="utf-8")
    cfg.write_text("flag_transactions: false\n", encoding="utf-8")

    # Initial scan to grab un-ID'd bc-<hash> for LaterTwin duplicate finding (no --fingerprint).
    assert cli.main(["scan", str(bean), "--as-of", "2026-12-10", "--json"]) == 0
    initial_out = json.loads(capsys.readouterr().out)
    later_finding = next(f for f in initial_out["findings"] if f["merchant_key"] == "latertwin")
    old_later_id = later_finding["tx_id"]
    assert old_later_id.startswith("bc-")
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "--write",
                "--state",
                str(state),
                "--reviewed-at",
                "2026-12-06",
                old_later_id,
                "legit",
            ]
        )
        == 0
    )
    capsys.readouterr()

    real_load = beancount_adapter._load_beancount_uncached
    load_count = 0

    def _spy(path: Path, **kwargs: object) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal load_count
        load_count += 1
        return real_load(path, **kwargs)  # type: ignore[arg-type]

    # Dry-run: 1 load, zero byte/mtime change, valid JSON on stdout, summary on stderr.
    prior_bytes = bean.read_bytes()
    prior_mtime = os.stat(bean).st_mtime_ns
    prior_state_bytes = state.read_bytes()
    with patch.object(beancount_adapter, "_load_beancount_uncached", _spy):
        rc_dry = cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--json",
            ]
        )
    assert rc_dry == 0
    assert load_count == 1
    dry_cap = capsys.readouterr()
    dry_json = json.loads(dry_cap.out)
    assert len(dry_json["findings"]) == 1
    assert "Dry run: would annotate 1 transaction(s)" in dry_cap.err
    assert bean.read_bytes() == prior_bytes
    assert os.stat(bean).st_mtime_ns == prior_mtime
    assert state.read_bytes() == prior_state_bytes
    assert not (tmp_path / ".spendcomb.lock").exists()

    # Rollback when state.yaml save fails after bean commit (PRRT_kwDOWfeIgs7JBepE / P1).
    with patch.object(StateStore, "save", side_effect=OSError("state disk full")):
        rc_state_fail = cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
    assert rc_state_fail == 1
    assert bean.read_bytes() == prior_bytes
    assert state.read_bytes() == prior_state_bytes
    capsys.readouterr()

    # Write: 2 loads, --fail-on-high exits 2, valid JSON, verdict ID remapped (AC #1/#3/#5/#6/#8).
    load_count = 0
    with patch.object(beancount_adapter, "_load_beancount_uncached", _spy):
        rc_wr = cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--fail-on-high",
                "--json",
            ]
        )
    assert rc_wr == 2
    assert load_count == 2
    wr_cap = capsys.readouterr()
    wr_json = json.loads(wr_cap.out)
    assert len(wr_json["findings"]) == 1
    assert "Annotated 1 transaction(s)" in wr_cap.err
    assert "remapped" in wr_cap.err
    annotated_txt = bean.read_text(encoding="utf-8")
    assert 'spendcomb_status: "flagged"' in annotated_txt
    assert 'anomaly_rule: "duplicate_charge"' in annotated_txt
    assert "#anomaly" not in annotated_txt

    remapped_store = StateStore.load(state)
    assert old_later_id not in remapped_store.verdicts
    assert len(remapped_store.verdicts) == 1

    # Second run is byte-identical, 1 load, and still suppresses LaterTwin (AC #6/#7).
    after_first_bytes = bean.read_bytes()
    load_count = 0
    with patch.object(beancount_adapter, "_load_beancount_uncached", _spy):
        rc_2 = cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--json",
            ]
        )
    assert rc_2 == 0
    assert load_count == 1
    wr2_cap = capsys.readouterr()
    wr2_json = json.loads(wr2_cap.out)
    assert len(wr2_json["findings"]) == 1
    assert bean.read_bytes() == after_first_bytes
    assert "1 already up to date" in wr2_cap.err

    # Rollback exits 1 and leaves files unchanged (AC #8).
    cfg.write_text("flag_transactions: true\n", encoding="utf-8")

    def _fail_second(
        path: Path, **kwargs: object
    ) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal load_count
        load_count += 1
        entries, errs, opts = real_load(path, **kwargs)  # type: ignore[arg-type]
        if load_count > 1:
            return (list(entries), [*errs, "boom"], dict(opts))
        return (list(entries), list(errs), dict(opts))

    load_count = 0
    with patch.object(beancount_adapter, "_load_beancount_uncached", _fail_second):
        rc_rb = cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
    assert rc_rb == 1
    assert bean.read_bytes() == after_first_bytes

    # Opt-in flag_transactions: true succeeds and second run is byte-identical (AC #7).
    assert (
        cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
        == 0
    )
    flagged_bytes = bean.read_bytes()
    assert b"#anomaly" in flagged_bytes
    assert (
        cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
        == 0
    )
    assert bean.read_bytes() == flagged_bytes
    capsys.readouterr()

    # Returned ScanResult findings carry remapped post-commit bc-<hash> IDs (PRRT_kwDOWfeIgs7JBepJ),
    # even without --state, and URL / --csv-preset / --format beancount on CSV fail closed.
    no_state_bean = tmp_path / "nostate.bean"
    no_state_bean.write_text(bean_src, encoding="utf-8")
    assert (
        cli.main(
            [
                "scan",
                str(no_state_bean),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--json",
            ]
        )
        == 0
    )
    ns_json = json.loads(capsys.readouterr().out)
    fresh_ids = {
        t.tx_id for t in beancount_adapter.BeancountAdapter(no_state_bean).load_transactions()
    }
    assert all(f["tx_id"] in fresh_ids for f in ns_json["findings"])
    # Second flag_transactions: true run with --json returns identical findings and 1 load.
    assert (
        cli.main(
            [
                "scan",
                str(bean),
                "--config",
                str(cfg),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--json",
            ]
        )
        == 0
    )
    expected_json = json.loads(capsys.readouterr().out)
    load_count = 0
    with patch.object(beancount_adapter, "_load_beancount_uncached", _spy):
        assert (
            cli.main(
                [
                    "scan",
                    str(bean),
                    "--config",
                    str(cfg),
                    "--state",
                    str(state),
                    "--as-of",
                    "2026-12-10",
                    "--annotate-ledger",
                    "--write",
                    "--json",
                ]
            )
            == 0
        )
    assert load_count == 1
    assert json.loads(capsys.readouterr().out)["findings"] == expected_json["findings"]
    assert cli.main(["scan", "https://example.invalid/sfin", "--annotate-ledger"]) == 1
    assert cli.main(["scan", str(bean), "--csv-preset", "chase", "--annotate-ledger"]) == 1
    assert cli.main(["scan", str(csv_file), "--format", "beancount", "--annotate-ledger"]) == 1
    assert cli.main(["scan", str(bean), "--write"]) == 1
    capsys.readouterr()

    # --lookback-days & --active-only restrict annotated findings, and summary formats skip reasons.
    lb_bean = tmp_path / "lb.bean"
    lb_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2025-01-01 * "OldDup" "One"\n'
        "  Expenses:General  30.00 USD\n"
        "  Liabilities:CardA  -30.00 USD\n"
        '2025-01-01 * "OldDup" "Two"\n'
        "  Expenses:General  30.00 USD\n"
        "  Liabilities:CardA  -30.00 USD\n"
        '2026-12-05 * "RecentDup" "One"\n'
        "  Expenses:General  31.00 USD\n"
        "  Liabilities:CardA  -31.00 USD\n"
        '2026-12-05 * "RecentDup" "Two"\n'
        "  Expenses:General  31.00 USD\n"
        "  Liabilities:CardA  -31.00 USD\n",
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "scan",
                str(lb_bean),
                "--lookback-days",
                "30",
                "--active-only",
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
        == 0
    )
    lb_txt = lb_bean.read_text(encoding="utf-8")
    assert lb_txt.count('spendcomb_status: "flagged"') == 2
    assert '2025-01-01 * "OldDup" "Two"\n  Expenses:General' in lb_txt
    assert 'anomaly_rule: "duplicate_charge"' in lb_txt
    assert "Annotated 2 transaction(s)" in capsys.readouterr().err
    from spendcomb.adapters.beancount_adapter import BatchAnnotateResult

    summary = cli._format_annotate_summary(
        BatchAnnotateResult(
            annotated=1,
            already_up_to_date=2,
            skipped_no_tx=1,
            skipped_already_reviewed=1,
            skipped_multiline_header=1,
            skipped_outside_root=1,
            files_written=(lb_bean,),
        ),
        write=True,
        remapped=1,
    )
    assert "no tx" in summary and "already reviewed" in summary
    assert "multiline header" in summary and "outside root" in summary

    # Regression (PRRT_kwDOWfeIgs7JBg4j): un-ID'd same-day Shop8 pair stays idempotent on run #2.
    shop8 = tmp_path / "shop8.bean"
    shop8.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2026-12-01 * "Shop8" "a"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n"
        '2026-12-01 * "Shop8" "b"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n",
        encoding="utf-8",
    )
    assert (
        cli.main(["scan", str(shop8), "--as-of", "2026-12-10", "--annotate-ledger", "--write"]) == 0
    )
    s8_first = shop8.read_text(encoding="utf-8")
    assert s8_first.count('spendcomb_status: "flagged"') == 1
    assert (
        cli.main(["scan", str(shop8), "--as-of", "2026-12-10", "--annotate-ledger", "--write"]) == 0
    )
    assert shop8.read_text(encoding="utf-8") == s8_first
    assert shop8.read_text(encoding="utf-8").count('spendcomb_status: "flagged"') == 1

    # Regression (PRRT_kwDOWfeIgs7JBoED): remapping an ID-only verdict must NOT promote it
    # to a content fingerprint that suppresses unreviewed sibling same-day charges.
    tri_bean = tmp_path / "tri.bean"
    tri_state = tmp_path / "tri_state.yaml"
    tri_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2026-12-01 * "TriShop" "One"\n'
        "  Expenses:General  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n"
        '2026-12-01 * "TriShop" "Two"\n'
        "  Expenses:General  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n"
        '2026-12-01 * "TriShop" "Three"\n'
        "  Expenses:General  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n",
        encoding="utf-8",
    )
    tri_txs = beancount_adapter.BeancountAdapter(tri_bean).load_transactions()
    third_id = sorted(tri_txs, key=lambda t: int(dict(t.external_refs)["source_line"]))[2].tx_id
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "--write",
                "--state",
                str(tri_state),
                "--reviewed-at",
                "2026-12-02",
                third_id,
                "legit",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "scan",
                str(tri_bean),
                "--state",
                str(tri_state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "scan",
                str(tri_bean),
                "--state",
                str(tri_state),
                "--as-of",
                "2026-12-10",
                "--json",
            ]
        )
        == 0
    )
    tri_after = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "duplicate_charge" for f in tri_after["findings"])

    # Regression (PRRT_kwDOWfeIgs7JBoEH): first-time-high same-day tie order stays stable
    # across line shifts induced by annotating an earlier transaction.
    fth_bean = tmp_path / "fth.bean"
    fth_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2026-01-05 * "Warmup" "Seed"\n'
        "  Expenses:General  5.00 USD\n"
        "  Liabilities:CardA  -5.00 USD\n"
        '2026-12-01 * "DupShop" "One"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n"
        '2026-12-01 * "DupShop" "Two"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n"
        '2026-12-05 * "Shop1" "Big"\n'
        "  Expenses:General  350.00 USD\n"
        "  Liabilities:CardA  -350.00 USD\n"
        '2026-12-05 * "Shop1" "Small"\n'
        "  Expenses:General  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n",
        encoding="utf-8",
    )
    assert (
        cli.main(
            [
                "scan",
                str(fth_bean),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--json",
            ]
        )
        == 0
    )
    fth_out1 = json.loads(capsys.readouterr().out)
    fth_bytes1 = fth_bean.read_bytes()
    assert (
        cli.main(
            [
                "scan",
                str(fth_bean),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
                "--json",
            ]
        )
        == 0
    )
    fth_out2 = json.loads(capsys.readouterr().out)
    assert fth_bean.read_bytes() == fth_bytes1
    assert fth_out2["findings"] == fth_out1["findings"]


def test_cli_annotate_remap_with_included_file_and_explicit_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Per-file ordinal pairing across an include keeps verdicts on the same transaction."""
    from spendcomb.adapters import beancount_adapter
    from spendcomb.state import StateStore

    main = tmp_path / "main.bean"
    inc = tmp_path / "extra.bean"
    state = tmp_path / "state.yaml"
    main.write_text(
        'option "operating_currency" "USD"\n'
        'include "extra.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:General USD\n"
        '2026-12-01 * "IncShop" "Explicit"\n'
        '  spendcomb_id: "EXPL-1"\n'
        "  Expenses:General  35.00 USD\n"
        "  Liabilities:CardA  -35.00 USD\n",
        encoding="utf-8",
    )
    inc.write_text(
        '2026-12-02 * "IncDup" "One"\n'
        "  Expenses:General  44.00 USD\n"
        "  Liabilities:CardA  -44.00 USD\n"
        '2026-12-02 * "IncDup" "Two"\n'
        "  Expenses:General  44.00 USD\n"
        "  Liabilities:CardA  -44.00 USD\n",
        encoding="utf-8",
    )
    txs = beancount_adapter.BeancountAdapter(main).load_transactions()
    explicit = next(t for t in txs if t.tx_id == "EXPL-1")
    second_inc = max(
        (t for t in txs if t.tx_id != "EXPL-1"),
        key=lambda t: int(dict(t.external_refs)["source_line"]),
    )
    for tid in (explicit.tx_id, second_inc.tx_id):
        assert (
            cli.main(
                [
                    "verdict",
                    "set",
                    "--write",
                    "--state",
                    str(state),
                    "--reviewed-at",
                    "2026-12-03",
                    tid,
                    "legit",
                ]
            )
            == 0
        )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "scan",
                str(main),
                "--state",
                str(state),
                "--as-of",
                "2026-12-10",
                "--annotate-ledger",
                "--write",
            ]
        )
        == 0
    )
    capsys.readouterr()
    verdicts = StateStore.load(state).verdicts
    assert "EXPL-1" in verdicts
    post_ids = {t.tx_id for t in beancount_adapter.BeancountAdapter(main).load_transactions()}
    assert set(verdicts) <= post_ids


def _extract_embedded_json(html: str) -> dict[str, object]:
    import re

    m = re.search(r'<script type="application/json" id="spendcomb-data">(.*?)</script>', html)
    assert m is not None
    return json.loads(m.group(1))  # type: ignore[no-any-return]


def _format_cmd_from_finding(data: dict[str, object], f: dict[str, object], action: str) -> str:
    """Mirror html_report.py command builders to execute them through cli.main()."""
    import shlex

    def _q(val: object) -> str:
        return shlex.quote(str(val))

    state_path = data.get("state_path")
    target_path = data.get("target_path")
    state_arg = f" --state={_q(state_path)}" if state_path else ""
    if action == "refund":
        slug = f.get("subscription_slug") or f.get("merchant_key") or f.get("rule_id")
        cmd = (
            "spendcomb refund set --write"
            + state_arg
            + f" --expected-amount={_q('<AMOUNT>')}"
            + f" --due-by={_q('<YYYY-MM-DD>')}"
            + f" --account={_q(f['account'])}"
            + f" --currency={_q(f['currency'])}"
            + f" --cadence={_q(f.get('cadence') or 'monthly')}"
        )
        if f.get("merchant_pattern"):
            cmd += f" --merchant-match={_q(f['merchant_pattern'])}"
        if target_path:
            cmd += f" --target={_q(target_path)}"
        return f"{cmd} -- {_q(slug)}"

    fp_arg = f" --fingerprint={_q(f['fingerprint'])}" if f.get("fingerprint") else ""
    extra = ""
    if action == "cancel":
        slug = f.get("subscription_slug") or f.get("merchant_key") or f.get("rule_id")
        extra += f" --subscription-slug={_q(slug)}"
        extra += f" --expected-amount={_q(f['amount'])}"
        extra += f" --account={_q(f['account'])}"
        extra += f" --currency={_q(f['currency'])}"
        extra += f" --cadence={_q(f.get('cadence') or 'monthly')}"
        if f.get("merchant_pattern"):
            extra += f" --merchant-key={_q(f['merchant_pattern'])}"
        if target_path:
            extra += f" --target={_q(target_path)}"
    return f"spendcomb verdict set --write{state_arg}{fp_arg}{extra} -- {_q(f['tx_id'])} {action}"


def test_story78_triage_slug_resolution_and_html_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import shlex

    from spendcomb.engine import run_scan
    from spendcomb.exceptions import ConfigurationError
    from spendcomb.models import SubscriptionRule, Transaction
    from spendcomb.state import StateStore

    # 1. HTML contains all 5 actions, exact CSP, zero innerHTML, control-char check on target_path
    s_res = ScanResult(
        as_of_date=datetime.date(2026, 12, 23),
        transactions_scanned=0,
    )
    sample_html = render_html_report(s_res, state_path=tmp_path / "state.yaml")
    for label in ('"Legit"', '"Cancel"', '"Fraud"', '"Ignore"', '"Refund Set"'):
        assert label in sample_html
    assert (
        "content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\""
        in (sample_html)
    )
    assert "innerHTML" not in sample_html
    with pytest.raises(ConfigurationError, match="control"):
        render_html_report(s_res, target_path=Path("bad\nledger.bean"))

    # 2. Untracked CSV cancel creates canceled rule -> later charge raises zombie_renewal
    csv_1 = tmp_path / "hist.csv"
    csv_1.write_text(
        "date,payee,amount\n"
        "2026-08-01,StreamPlus,10.00\n"
        "2026-09-01,StreamPlus,10.00\n"
        "2026-10-01,StreamPlus,10.00\n"
        "2026-11-01,StreamPlus,18.00\n",
        encoding="utf-8",
    )
    state_csv = tmp_path / "state_csv.yaml"
    html_csv = tmp_path / "report.html"
    assert cli.main(["scan", str(csv_1), "--state", str(state_csv), "--html", str(html_csv)]) == 0
    capsys.readouterr()
    data = _extract_embedded_json(html_csv.read_text(encoding="utf-8"))
    assert "target_path" not in data
    hike = next(f for f in data["findings"] if f["rule_id"] == "price_hike")  # type: ignore[attr-defined]
    cancel_cmd = _format_cmd_from_finding(data, hike, "cancel")
    assert cli.main(shlex.split(cancel_cmd)[1:]) == 0
    capsys.readouterr()
    stream_slug = str(hike["subscription_slug"])
    assert stream_slug.startswith("streamplus-")
    assert hike["merchant_pattern"] == "^streamplus$"
    assert StateStore.load(state_csv).subscriptions[stream_slug].status == "canceled"

    # Unedited refund set placeholders exit 1 cleanly and leave state.yaml unchanged
    before_bytes = state_csv.read_bytes()
    refund_cmd = _format_cmd_from_finding(data, hike, "refund")
    assert "<AMOUNT>" in refund_cmd and "<YYYY-MM-DD>" in refund_cmd
    assert cli.main(shlex.split(refund_cmd)[1:]) == 1
    capsys.readouterr()
    assert state_csv.read_bytes() == before_bytes

    # Next charge after canceled_at (today) raises zombie_renewal
    later_date = (datetime.date.today() + datetime.timedelta(days=10)).isoformat()
    csv_2 = tmp_path / "hist2.csv"
    csv_2.write_text(
        csv_1.read_text(encoding="utf-8") + f"{later_date},StreamPlus,18.00\n",
        encoding="utf-8",
    )
    assert cli.main(["scan", str(csv_2), "--state", str(state_csv), "--json"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "zombie_renewal" for f in out2["findings"])

    # 3. Tracked rule preserves expected_refund/refund_due_by; second card gets distinct slug
    txs_two = [
        Transaction(
            tx_id="a1",
            posted_date=datetime.date(2026, 8, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="a2",
            posted_date=datetime.date(2026, 9, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="a3",
            posted_date=datetime.date(2026, 10, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("15.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="b1",
            posted_date=datetime.date(2026, 8, 1),
            account="Liabilities:CardB",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="b2",
            posted_date=datetime.date(2026, 9, 1),
            account="Liabilities:CardB",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="b3",
            posted_date=datetime.date(2026, 10, 1),
            account="Liabilities:CardB",
            payee="CloudNet",
            narration="m",
            amount=Decimal("15.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="c1",
            posted_date=datetime.date(2026, 8, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="EUR",
        ),
        Transaction(
            tx_id="c2",
            posted_date=datetime.date(2026, 9, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("10.00"),
            currency="EUR",
        ),
        Transaction(
            tx_id="c3",
            posted_date=datetime.date(2026, 10, 1),
            account="Liabilities:CardA",
            payee="CloudNet",
            narration="m",
            amount=Decimal("15.00"),
            currency="EUR",
        ),
    ]
    st_two = tmp_path / "two.yaml"
    StateStore(
        subscriptions={
            "cloudnet": SubscriptionRule(
                slug="cloudnet",
                merchant_match="cloudnet",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("10.00"),
                status="active",
                expected_refund=Decimal("5.00"),
                refund_due_by=datetime.date(2026, 11, 15),
            )
        }
    ).save(st_two)
    res_two = run_scan(
        txs_two, state=StateStore.load(st_two), as_of_date=datetime.date(2026, 10, 5)
    )
    hikes_two = [f for f in res_two.findings if f.rule_id == "price_hike"]
    assert len(hikes_two) == 3
    slugs_by_pair = {(f.account, f.currency): f.subscription_slug for f in hikes_two}
    assert slugs_by_pair[("Liabilities:CardA", "USD")] == "cloudnet"
    assert len(set(slugs_by_pair.values())) == 3

    two_html = render_html_report(res_two, state_path=st_two)
    two_data = _extract_embedded_json(two_html)
    card_b_f = next(
        f
        for f in two_data["findings"]  # type: ignore[attr-defined]
        if f["account"] == "Liabilities:CardB" and f["rule_id"] == "price_hike"
    )
    assert cli.main(shlex.split(_format_cmd_from_finding(two_data, card_b_f, "cancel"))[1:]) == 0
    capsys.readouterr()
    after_b = StateStore.load(st_two)
    assert after_b.subscriptions["cloudnet"].status == "active"
    assert after_b.subscriptions["cloudnet"].expected_refund == Decimal("5.00")
    assert after_b.subscriptions["cloudnet"].refund_due_by == datetime.date(2026, 11, 15)
    assert after_b.subscriptions[card_b_f["subscription_slug"]].status == "canceled"

    # Tracked CardA cancel preserves expected_refund and refund_due_by
    card_a_f = next(
        f
        for f in two_data["findings"]  # type: ignore[attr-defined]
        if f["account"] == "Liabilities:CardA"
        and f["currency"] == "USD"
        and f["rule_id"] == "price_hike"
    )
    assert cli.main(shlex.split(_format_cmd_from_finding(two_data, card_a_f, "cancel"))[1:]) == 0
    capsys.readouterr()
    after_a = StateStore.load(st_two)
    assert after_a.subscriptions["cloudnet"].status == "canceled"
    assert after_a.subscriptions["cloudnet"].expected_refund == Decimal("5.00")
    assert after_a.subscriptions["cloudnet"].refund_due_by == datetime.date(2026, 11, 15)

    # 4. Single vs multi Beancount target_path (HTML only; omitted from --json)
    d1 = tmp_path / "b1"
    d2 = tmp_path / "b2"
    d1.mkdir()
    d2.mkdir()
    bean1 = d1 / "main.bean"
    bean2 = d2 / "main.bean"
    tpl = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-10-01 * "Shop" "One"\n'
        "  Expenses:Media  15.00 USD\n"
        "  Liabilities:CardA  -15.00 USD\n"
    )
    bean1.write_text(tpl, encoding="utf-8")
    bean2.write_text(tpl, encoding="utf-8")
    h1 = tmp_path / "b1.html"
    h2 = tmp_path / "b2.html"
    assert cli.main(["scan", str(bean1), "--html", str(h1), "--json"]) == 0
    j1 = json.loads(capsys.readouterr().out)
    assert "target_path" not in j1
    assert _extract_embedded_json(h1.read_text(encoding="utf-8"))["target_path"] == str(bean1)

    assert cli.main(["scan", str(bean1), "--source", str(bean2), "--html", str(h2)]) == 0
    capsys.readouterr()
    multi_data = _extract_embedded_json(h2.read_text(encoding="utf-8"))
    assert "target_path" not in multi_data
    assert multi_data.get("beancount_target_ambiguous") is True

    # 5. Untracked same-merchant across 2 accounts with no rules suffixes both; regex chars escaped
    res_no_rules = run_scan(txs_two, as_of_date=datetime.date(2026, 10, 5))
    nr_slugs = [f.subscription_slug for f in res_no_rules.findings if f.rule_id == "price_hike"]
    assert len(set(nr_slugs)) == 3
    assert all(s and s.startswith("cloudnet-") for s in nr_slugs)

    from spendcomb.triage import resolve_subscription_slug

    slug_re, pat_re, _ = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="app[plus]+",
        rules=[],
    )
    assert slug_re.startswith("app-plus-")
    assert pat_re == r"^app\[plus\]\+$"


def test_pr98_adversarial_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import shlex

    from spendcomb.models import SubscriptionRule
    from spendcomb.state import StateStore
    from spendcomb.triage import attach_triage_metadata, resolve_subscription_slug

    # P1 #1: tracked rule with slug != merchant_label returns merchant_pattern=None so refund set
    # never overwrites rule.merchant_match ("cloud|aws")
    rule_aws = SubscriptionRule(
        slug="my-cloud",
        merchant_match="cloud|aws",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("20.00"),
    )
    slug_m, pat_m, matched_m = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="aws-billing",
        rules=[rule_aws],
    )
    assert slug_m == "my-cloud"
    assert pat_m is None
    assert matched_m == rule_aws

    st_aws = tmp_path / "aws.yaml"
    StateStore(subscriptions={"my-cloud": rule_aws}).save(st_aws)
    f_aws = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="Spike",
        detail="d",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("60.00"),
        event_date=datetime.date(2026, 10, 5),
        tx_id="tx-aws-1",
        merchant_key="aws-billing",
        subscription_slug=slug_m,
        merchant_pattern=pat_m,
        cadence="monthly",
    )
    aws_data = _extract_embedded_json(
        render_html_report(
            ScanResult(
                as_of_date=datetime.date(2026, 10, 6),
                transactions_scanned=1,
                findings=(f_aws,),
            ),
            state_path=st_aws,
        )
    )
    ref_cmd = _format_cmd_from_finding(aws_data, aws_data["findings"][0], "refund")  # type: ignore[index]
    ref_cmd = ref_cmd.replace("<AMOUNT>", "15.00").replace("<YYYY-MM-DD>", "2026-11-01")
    assert "--merchant-match" not in ref_cmd
    assert cli.main(shlex.split(ref_cmd)[1:]) == 0
    capsys.readouterr()
    assert StateStore.load(st_aws).subscriptions["my-cloud"].merchant_match == "cloud|aws"

    # P1 #2(a): suffixed candidate colliding with existing rule gets counter suffix
    from spendcomb.triage import _account_currency_suffix

    colliding_slug = f"cloudnet-{_account_currency_suffix('Liabilities:CardA', 'USD')}"
    rule_coll = SubscriptionRule(
        slug=colliding_slug,
        merchant_match="other-vendor",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("9.99"),
    )
    slug_a, _, _ = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="cloudnet",
        rules=[rule_coll],
    )
    assert slug_a != colliding_slug
    assert slug_a.startswith(colliding_slug + "-")

    # P1 #2(b): same-account/currency rule slug collision & P3 #10 case-insensitive collision
    rule_acme = SubscriptionRule(
        slug="Acme-Corp",
        merchant_match="acme-old",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
    )
    slug_acme, pat_acme, matched_acme = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="acme/corp",
        rules=[rule_acme],
    )
    assert matched_acme is None
    assert slug_acme.lower() != "acme-corp"
    assert pat_acme == "^acme/corp$"

    # P1 #2(c): distinct merchants on same (account, currency) collapsing to same base / 'sub'
    f_p1 = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="t1",
        detail="d",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("10.00"),
        event_date=datetime.date(2026, 10, 5),
        tx_id="p1",
        merchant_key="+++",
    )
    f_p2 = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="t2",
        detail="d",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("10.00"),
        event_date=datetime.date(2026, 10, 5),
        tx_id="p2",
        merchant_key="***",
    )
    enriched_p = attach_triage_metadata(
        [f_p1, f_p2], rules=[], series_list=[], tx_by_id={}, merchant_aliases={}
    )
    assert enriched_p[0].subscription_slug != enriched_p[1].subscription_slug

    # P2 #3 (updated for CodeRabbit PRRT_kwDOWfeIgs7JL6Py):
    # rule-owned label matches exact slug; tx-derived label requires merchant_match regex
    r_prefix = SubscriptionRule(
        slug="app",
        merchant_match="^app$",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("5.00"),
    )
    r_exact = SubscriptionRule(
        slug="app-pro",
        merchant_match="^aws$",
        account="Liabilities:CardA",
        currency="USD",
        cadence="annual",
        expected_amount=Decimal("50.00"),
    )
    slug_owned, pat_owned, matched_owned = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="app-pro",
        rules=[r_prefix, r_exact],
        is_rule_owned=True,
    )
    assert slug_owned == "app-pro" and pat_owned is None and matched_owned == r_exact

    slug_tx, pat_tx, matched_tx = resolve_subscription_slug(
        account="Liabilities:CardA",
        currency="USD",
        merchant_label="app-pro",
        rules=[r_prefix, r_exact],
        is_rule_owned=False,
    )
    assert matched_tx is None
    assert slug_tx.startswith("app-pro-")
    assert pat_tx == r"^app\-pro$"

    # Ownership validation rejects cross-account/cross-currency cancel & refund set mutations
    st_own = tmp_path / "own.yaml"
    StateStore(subscriptions={"app": r_prefix}).save(st_own)
    assert (
        cli.main(
            [
                "verdict",
                "set",
                "TX-OWN-1",
                "cancel",
                "--subscription-slug=app",
                "--expected-amount=5.00",
                "--account=Liabilities:CardB",
                "--currency=USD",
                "--state",
                str(st_own),
                "--write",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "refund",
                "set",
                "app",
                "--expected-amount=5.00",
                "--due-by=2026-12-30",
                "--account=Liabilities:CardB",
                "--currency=USD",
                "--state",
                str(st_own),
                "--write",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert StateStore.load(st_own).subscriptions["app"].status == "active"

    # Exponent decimal regex accepts 1E+3 without Number() float conversion
    assert "([eE][+-]?\\d+)?$" in render_html_report(
        ScanResult(as_of_date=datetime.date(2026, 10, 6), transactions_scanned=0)
    )

    # P2 #4 & #5: non-.bean --format beancount, mixed CSV+Beancount, same-root two .bean files
    bean_dir = tmp_path / "bdir"
    bean_dir.mkdir()
    b_main = bean_dir / "main.bean"
    b_alt = bean_dir / "alt.bean"
    b_txt = bean_dir / "ledger.txt"
    b_tpl = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-10-01 * "Shop" "One"\n'
        "  Expenses:Media  15.00 USD\n"
        "  Liabilities:CardA  -15.00 USD\n"
    )
    b_main.write_text(b_tpl, encoding="utf-8")
    b_alt.write_text(b_tpl, encoding="utf-8")
    b_txt.write_text(b_tpl, encoding="utf-8")
    c_mix = tmp_path / "mix.csv"
    c_mix.write_text("date,payee,amount\n2026-10-01,Cafe,5.00\n", encoding="utf-8")

    for argv, out_name in (
        (["scan", str(b_txt), "--format", "beancount"], "txt.html"),
        (["scan", str(c_mix), "--source", str(b_main)], "mix.html"),
        (["scan", str(b_main), "--source", str(b_alt)], "same_dir.html"),
    ):
        hp = tmp_path / out_name
        assert cli.main([*argv, "--html", str(hp)]) == 0
        capsys.readouterr()
        payload = _extract_embedded_json(hp.read_text(encoding="utf-8"))
        assert "target_path" not in payload
        assert payload.get("beancount_target_ambiguous") is True

    # P2 #7: --annotate-ledger --write --html validates control chars BEFORE mutating .bean
    bad_state = tmp_path / "bad\nstate.yaml"
    orig_b = b_main.read_bytes()
    assert (
        cli.main(
            [
                "scan",
                str(b_main),
                "--state",
                str(bad_state),
                "--annotate-ledger",
                "--write",
                "--html",
                str(tmp_path / "never.html"),
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert b_main.read_bytes() == orig_b
    assert not (tmp_path / "never.html").exists()

    # P2 #8 & P3 #9, #12: JS guards present & script-breakout escaped in new fields
    rendered = render_html_report(
        ScanResult(
            as_of_date=datetime.date(2026, 10, 6),
            transactions_scanned=1,
            findings=(
                Finding(
                    rule_id="mad_outlier",
                    severity="high",
                    title="t",
                    detail="d",
                    account="Liabilities:CardA",
                    currency="USD",
                    amount=Decimal("0.00"),
                    event_date=datetime.date(2026, 10, 5),
                    tx_id="x1",
                    subscription_slug="</script><img onerror=alert(1)>",
                ),
            ),
        ),
        target_path=Path("</script>.bean"),
    )
    assert "rowHasControlChars" in rendered
    assert "renderActionCell" in rendered
    assert 'Actions (" + actionCount + ")' in rendered
    assert "</script><img onerror=alert(1)>" not in rendered


def test_verdict_import_source_without_source_format_autodetects(tmp_path: Path) -> None:
    import argparse

    src = tmp_path / "extra.csv"
    src.write_text("date,amount\n", encoding="utf-8")
    tgt = tmp_path / "t.csv"
    tgt.write_text("date,amount\n", encoding="utf-8")
    ns = argparse.Namespace(target=str(tgt), sources=[str(src)], source_formats=[], fmt="csv")
    specs, _ = cli._resolve_import_sources(ns)
    assert [fmt for _, fmt in specs] == ["csv", "auto"]


def test_compute_scan_fingerprint_is_stable_across_as_of_date() -> None:
    from spendcomb.ui.html_report import compute_scan_fingerprint

    f1 = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="t1",
        detail="d1",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("50.00"),
        event_date=datetime.date(2026, 12, 1),
        tx_id="TX-A",
        fingerprint="a" * 24,
    )
    f2 = Finding(
        rule_id="duplicate_charge",
        severity="medium",
        title="t2",
        detail="d2",
        account="Liabilities:CardB",
        currency="USD",
        amount=Decimal("10.00"),
        event_date=datetime.date(2026, 12, 2),
        tx_id="TX-B",
        fingerprint="b" * 24,
    )
    r1 = ScanResult(
        as_of_date=datetime.date(2026, 12, 10),
        transactions_scanned=2,
        findings=(f1, f2),
    )
    r2 = ScanResult(
        as_of_date=datetime.date(2026, 12, 25),
        transactions_scanned=2,
        findings=(f2, f1),
    )
    fp1 = compute_scan_fingerprint(r1)
    assert len(fp1) == 64
    assert fp1 == compute_scan_fingerprint(r2)

    html = render_html_report(r1, state_path=Path("state.yaml"))
    assert f'"scan_fingerprint":"{fp1}"' in html
    assert "patch-export-textarea" in html
    assert "select-patch-btn" in html
    assert "verdict-import-cmd" in html
    assert (
        "content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\""
        in html
    )
    assert "innerHTML" not in html
    assert "outerHTML" not in html
    assert "insertAdjacentHTML" not in html
    assert "parseFloat" not in html
    assert "parseInt" not in html
    assert "Number(" not in html
    assert "Number.parseFloat" not in html
    assert "Number.parseInt" not in html
    assert "spendcomb:v1:" in html
    assert "download-patch-btn" in html
    assert "discard-all-btn" in html
    assert "batch-cli-textarea" in html
    assert "sessionStorage" not in html
    assert "indexedDB" not in html
