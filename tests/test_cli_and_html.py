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
