"""3-engine Playwright smoke tests for the standalone HTML report (Story #81)."""

from __future__ import annotations

import datetime
import shlex
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright")

from spendcomb.cli import build_parser  # noqa: E402
from spendcomb.models import Finding, ScanResult, SubscriptionSeries  # noqa: E402
from spendcomb.ui.html_report import DISCLAIMER, write_html_report  # noqa: E402


def _make_result(
    findings: tuple[Finding, ...], subs: tuple[SubscriptionSeries, ...] = ()
) -> ScanResult:
    return ScanResult(
        as_of_date=datetime.date(2026, 12, 23),
        transactions_scanned=12,
        subscriptions=subs,
        findings=findings,
        annualized_burn_by_currency=(("USD", Decimal("180.00")),),
        trailing_12m_by_currency=(("USD", Decimal("180.00")),),
    )


def test_html_report_loads_cleanly_and_filters_in_all_engines(
    tmp_path: Path, open_report: Callable[[Path], Any]
) -> None:
    findings = (
        Finding(
            rule_id="duplicate_charge",
            severity="high",
            title="Duplicate charge",
            detail="Charged twice",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("12.50"),
            event_date=datetime.date(2026, 12, 10),
            tx_id="TX-100",
            fingerprint="a" * 24,
            merchant_key="coffee",
            subscription_slug="coffee-111111",
            merchant_pattern="^coffee$",
            cadence="monthly",
        ),
        Finding(
            rule_id="mad_outlier",
            severity="low",
            title="Outlier",
            detail="Higher than normal",
            account="Liabilities:CardB",
            currency="USD",
            amount=Decimal("99.00"),
            event_date=datetime.date(2026, 12, 11),
            tx_id="TX-101",
            fingerprint="b" * 24,
            merchant_key="market",
        ),
    )
    report = tmp_path / "report.html"
    write_html_report(_make_result(findings), report, state_path=tmp_path / "state.yaml")
    session = open_report(report)
    session.assert_clean()
    page = session.page
    assert page.locator(".kpi").count() == 4
    assert page.locator("#findings-body tr").count() == 2
    page.select_option("#severity-filter", "high")
    assert page.locator("#findings-body tr").count() == 1
    high_text = page.locator("#findings-body").text_content() or ""
    assert "duplicate_charge" in high_text
    assert "Liabilities:CardA" in high_text
    assert "Liabilities:CardB" not in high_text
    assert "No findings match" not in high_text
    page.select_option("#severity-filter", "")
    page.fill("#search-input", "market")
    assert page.locator("#findings-body tr").count() == 1
    search_text = page.locator("#findings-body").text_content() or ""
    assert "mad_outlier" in search_text
    assert "Liabilities:CardB" in search_text
    assert "Liabilities:CardA" not in search_text
    assert "No findings match" not in search_text
    page.fill("#search-input", "zzzz-no-match")
    assert page.locator("#findings-body tr").count() == 1
    assert "No findings match the current filter." in (
        page.locator("#findings-body").text_content() or ""
    )
    page.fill("#search-input", "")
    assert page.locator("#findings-body tr").count() == 2
    assert DISCLAIMER in (page.locator("#disclaimer-footer").text_content() or "")
    session.assert_clean()


def test_html_report_hostile_markup_is_inert_in_all_engines(
    tmp_path: Path, open_report: Callable[[Path], Any]
) -> None:
    xss_script = "</script><script>window.__xss = 1</script>"
    xss_img = '<img src="https://example.invalid/x.png" onerror="window.__xss = 2">'
    finding = Finding(
        rule_id="mad_outlier",
        severity="high",
        title=xss_script,
        detail=f"{xss_script} {xss_img}",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("42.00"),
        event_date=datetime.date(2026, 12, 15),
        tx_id="TX-XSS",
        fingerprint="c" * 24,
        merchant_key=xss_img,
        subscription_slug=None,
    )
    sub = SubscriptionSeries(
        merchant_key=xss_script,
        account=f"Liabilities:{xss_img}",
        currency="USD",
        cadence="monthly",
        latest_amount=Decimal("15.00"),
        median_amount=Decimal("15.00"),
        annualized_run_rate=Decimal("180.00"),
        trailing_12m_total=Decimal("180.00"),
        charge_count=12,
        dates=(datetime.date(2026, 1, 1), datetime.date(2026, 12, 1)),
        last_date=datetime.date(2026, 12, 1),
        tx_ids=("TX-S1",),
    )
    report = tmp_path / "hostile.html"
    write_html_report(_make_result((finding,), (sub,)), report, state_path=tmp_path / "state.yaml")
    session = open_report(report)
    page = session.page
    assert page.evaluate("Boolean(window.__xss)") is False
    assert page.locator("img").count() == 0
    assert xss_script in (page.locator("#findings-body").text_content() or "")
    assert xss_img in (page.locator("#findings-body").text_content() or "")
    assert xss_script in (page.locator("#subs-body").text_content() or "")
    assert xss_img in (page.locator("#subs-body").text_content() or "")
    page.locator("details.cmd-details summary").first.click()
    cmd_texts = page.locator("details.cmd-details .cmd-item code").all_text_contents()
    assert len(cmd_texts) == 5
    assert any(xss_img in cmd for cmd in cmd_texts)
    assert page.locator("img").count() == 0
    assert page.evaluate("Boolean(window.__xss)") is False
    session.assert_clean()


def test_html_report_commands_round_trip_through_shlex_and_cli_parser(
    tmp_path: Path, open_report: Callable[[Path], Any]
) -> None:
    tx_id = "-tx 'q' \"dq\" `cmd` \\ $(id) ; & | (1)"
    account = "-Liabilities:Card 'q' \"dq\" `cmd` \\ $(id) ; & | (A)"
    sub_slug = "-acme 'q' \"dq\" `cmd` \\ $(id) ; & | (1)"
    merchant_pattern = "^-acme 'q' \"dq\" `cmd` \\ $(id) ; & | (1)$"
    merchant_key_fallback = "-fallback 'q' \"dq\" `cmd` \\ $(id) ; & | (2)"
    state_path = tmp_path / "dir 'q' $HOME ; & (1)" / "state.yaml"
    target_path = tmp_path / "ledger 'q' $HOME ; & (1).bean"
    findings = (
        Finding(
            rule_id="duplicate_charge",
            severity="high",
            title="Dup",
            detail="Double charge",
            account=account,
            currency="USD",
            amount=Decimal("19.99"),
            event_date=datetime.date(2026, 12, 12),
            tx_id=tx_id,
            fingerprint="d" * 24,
            merchant_key="acme",
            subscription_slug=sub_slug,
            merchant_pattern=merchant_pattern,
            cadence="monthly",
        ),
        Finding(
            rule_id="mad_outlier",
            severity="medium",
            title="Fallback",
            detail="Fallback merchant key slug",
            account=account,
            currency="USD",
            amount=Decimal("29.99"),
            event_date=datetime.date(2026, 12, 13),
            tx_id="-tx-fallback-2",
            fingerprint="e" * 24,
            merchant_key=merchant_key_fallback,
            subscription_slug=None,
            merchant_pattern=None,
            cadence="monthly",
        ),
    )
    report = tmp_path / "cmds.html"
    write_html_report(
        _make_result(findings),
        report,
        state_path=state_path,
        target_path=target_path,
    )
    session = open_report(report)
    page = session.page
    details = page.locator("details.cmd-details")
    assert details.count() == 2
    details.nth(0).locator("summary").click()
    details.nth(1).locator("summary").click()

    parser = build_parser()
    for idx, (exp_tx, exp_fp, exp_slug, exp_pat) in enumerate(
        (
            (tx_id, "d" * 24, sub_slug, merchant_pattern),
            ("-tx-fallback-2", "e" * 24, merchant_key_fallback, None),
        )
    ):
        codes = details.nth(idx).locator(".cmd-item code").all_text_contents()
        assert len(codes) == 5
        parsed_verdicts: list[str] = []
        for cmd_text in codes:
            tokens = shlex.split(cmd_text)
            assert tokens[0] == "spendcomb"
            ns = parser.parse_args(tokens[1:])
            assert ns.write is True
            assert ns.state == state_path
            if ns.command == "verdict":
                assert ns.verdict_cmd == "set"
                assert ns.tx_id == exp_tx
                assert ns.fingerprint == exp_fp
                parsed_verdicts.append(ns.verdict)
                if ns.verdict == "cancel":
                    assert ns.subscription_slug == exp_slug
                    assert ns.account == account
                    assert ns.currency == "USD"
                    assert ns.cadence == "monthly"
                    assert ns.merchant_key == exp_pat
                    assert ns.target == target_path
            else:
                assert ns.command == "refund"
                assert ns.refund_cmd == "set"
                assert ns.slug == exp_slug
                assert ns.expected_amount == "<AMOUNT>"
                assert ns.due_by == "<YYYY-MM-DD>"
                assert ns.account == account
                assert ns.currency == "USD"
                assert ns.cadence == "monthly"
                assert ns.merchant_match == exp_pat
                assert ns.target == target_path
        assert parsed_verdicts == ["legit", "cancel", "fraud", "ignore"]
    session.assert_clean()


def test_csp_violation_capture_positive_control(
    tmp_path: Path, open_report: Callable[[Path], Any]
) -> None:
    fixture = tmp_path / "csp_probe.html"
    fixture.write_text(
        """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
  content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>CSP Probe</title>
</head>
<body>
<img src="https://example.invalid/blocked.png" alt="blocked">
<footer id="disclaimer-footer">probe</footer>
</body>
</html>
""",
        encoding="utf-8",
    )
    session = open_report(fixture)
    page = session.page
    page.wait_for_function("() => window.__cspViolations.length > 0", timeout=5000)
    violations = session.csp_violations()
    assert len(violations) >= 1
    assert any(
        "img" in v.get("effectiveDirective", "") or "default" in v.get("violatedDirective", "")
        for v in violations
    )
    # Tampering with window.__cspViolations must not erase recorded violations.
    after_tamper = page.evaluate(
        "() => { try { window.__cspViolations = []; } catch (e) {} "
        "return window.__cspViolations.length; }"
    )
    assert after_tamper >= 1
