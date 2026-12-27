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
    page.select_option("#severity-filter", "")
    page.fill("#search-input", "market")
    assert page.locator("#findings-body tr").count() == 1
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
    )
    sub = SubscriptionSeries(
        merchant_key=xss_script,
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        latest_amount=Decimal("15.00"),
        median_amount=Decimal("15.00"),
        annualized_run_rate=Decimal("180.00"),
        trailing_12m_total=Decimal("180.00"),
        charge_count=12,
        first_date=datetime.date(2026, 1, 1),
        last_date=datetime.date(2026, 12, 1),
        tx_ids=("TX-S1",),
    )
    report = tmp_path / "hostile.html"
    write_html_report(_make_result((finding,), (sub,)), report, state_path=tmp_path / "state.yaml")
    session = open_report(report)
    page = session.page
    assert page.evaluate("Boolean(window.__xss)") is False
    assert page.locator("#findings-body img").count() == 0
    assert xss_script in (page.locator("#findings-body").text_content() or "")
    assert xss_img in (page.locator("#findings-body").text_content() or "")
    session.assert_clean()


def test_html_report_commands_round_trip_through_shlex_and_cli_parser(
    tmp_path: Path, open_report: Callable[[Path], Any]
) -> None:
    tx_id = "TX-'quote' $HOME ; & | (1)"
    state_path = tmp_path / "dir 'q' $HOME ; & (1)" / "state.yaml"
    target_path = tmp_path / "ledger 'q' $HOME ; & (1).bean"
    finding = Finding(
        rule_id="duplicate_charge",
        severity="high",
        title="Dup",
        detail="Double charge",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("19.99"),
        event_date=datetime.date(2026, 12, 12),
        tx_id=tx_id,
        fingerprint="d" * 24,
        merchant_key="acme",
        subscription_slug="acme-222222",
        merchant_pattern="^acme$",
        cadence="monthly",
    )
    report = tmp_path / "cmds.html"
    write_html_report(
        _make_result((finding,)),
        report,
        state_path=state_path,
        target_path=target_path,
    )
    session = open_report(report)
    page = session.page
    page.locator("details.cmd-details summary").first.click()
    codes = page.locator("details.cmd-details .cmd-item code").all_text_contents()
    assert len(codes) == 5

    parser = build_parser()
    parsed_verdicts: list[str] = []
    for cmd_text in codes:
        tokens = shlex.split(cmd_text)
        assert tokens[0] == "spendcomb"
        ns = parser.parse_args(tokens[1:])
        assert ns.write is True
        assert ns.state == state_path
        if ns.command == "verdict":
            assert ns.verdict_cmd == "set"
            assert ns.tx_id == tx_id
            assert ns.fingerprint == "d" * 24
            parsed_verdicts.append(ns.verdict)
            if ns.verdict == "cancel":
                assert ns.subscription_slug == "acme-222222"
                assert ns.expected_amount == "19.99"
                assert ns.account == "Liabilities:CardA"
                assert ns.currency == "USD"
                assert ns.cadence == "monthly"
                assert ns.merchant_key == "^acme$"
                assert ns.target == target_path
        else:
            assert ns.command == "refund"
            assert ns.refund_cmd == "set"
            assert ns.slug == "acme-222222"
            assert ns.expected_amount == "<AMOUNT>"
            assert ns.due_by == "<YYYY-MM-DD>"
            assert ns.account == "Liabilities:CardA"
            assert ns.currency == "USD"
            assert ns.cadence == "monthly"
            assert ns.merchant_match == "^acme$"
            assert ns.target == target_path
    assert parsed_verdicts == ["legit", "cancel", "fraud", "ignore"]
    session.assert_clean()
