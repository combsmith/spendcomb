"""3-engine Playwright tests for HTML staging and YAML patch export (Story #82)."""

from __future__ import annotations

import datetime
import shlex
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright")

from spendcomb import cli  # noqa: E402
from spendcomb.adapters.csv_adapter import load_csv_transactions  # noqa: E402
from spendcomb.config import SpendCombConfig  # noqa: E402
from spendcomb.engine import run_scan  # noqa: E402
from spendcomb.models import Finding, ScanResult  # noqa: E402
from spendcomb.normalize import merchant_pattern_matches  # noqa: E402
from spendcomb.state import StateStore  # noqa: E402
from spendcomb.ui.html_report import (  # noqa: E402
    DISCLAIMER,
    compute_scan_fingerprint,
    write_html_report,
)
from spendcomb.verdict_patch import parse_verdict_patch  # noqa: E402


def _write_synthetic_csv(csv_path: Path) -> None:
    rows = [
        "date,account,payee,narration,amount,currency,status,tx_id",
        # StreamOne monthly series with a price hike + mad_outlier on TX-004
        "2026-05-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-000A",
        "2026-06-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-000B",
        "2026-07-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-000C",
        "2026-08-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-001",
        "2026-09-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-002",
        "2026-10-05,Liabilities:CardA,StreamOne,Monthly plan,14.99,USD,posted,TX-003",
        "2026-11-05,Liabilities:CardA,StreamOne,Monthly plan,29.99,USD,posted,TX-004",
        # Duplicate charge pair on CardB
        "2026-11-10,Liabilities:CardB,CloudTwo,Hosting fee,19.99,USD,posted,TX-005",
        "2026-11-11,Liabilities:CardB,CloudTwo,Hosting fee,19.99,USD,posted,TX-006",
        # Extra high first-time charges on CardA/CardB for fraud and ignore verdicts
        "2026-11-12,Liabilities:CardA,BigShopThree,Electronics,450.00,USD,posted,TX-007",
        "2026-11-13,Liabilities:CardB,BigShopFour,Hardware,380.00,USD,posted,TX-008",
        "2026-11-14,Liabilities:CardA,BigShopFive,Supply order,310.00,USD,posted,TX-009",
    ]
    csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def _select_verdict(row: Any, label: str) -> None:
    row.locator("button.stage-btn", has_text=label).click()


def test_html_staging_cross_row_sync_filter_persistence_and_yaml_import(
    tmp_path: Path, open_report: Callable[..., Any]
) -> None:
    csv_path = tmp_path / "synthetic-ledger.csv"
    state_path = tmp_path / "private dir 'q'" / "state.yaml"
    _write_synthetic_csv(csv_path)

    txs = load_csv_transactions(csv_path)
    result = run_scan(txs, config=SpendCombConfig(), as_of_date=datetime.date(2026, 11, 20))
    tx4_findings = [f for f in result.findings if f.tx_id == "TX-004"]
    assert len(tx4_findings) >= 2
    by_tx = {f.tx_id: f for f in result.findings if f.tx_id}
    for req_tx in ("TX-004", "TX-006", "TX-007", "TX-008", "TX-009"):
        assert req_tx in by_tx

    report = tmp_path / "triage.html"
    write_html_report(result, report, state_path=state_path)
    session = open_report(report)
    page = session.page
    session.assert_clean()

    # Toggle on and back off clears the verdict.
    row7 = page.locator('#findings-body tr[data-tx-id="TX-007"]').first
    _select_verdict(row7, "Legit")
    assert row7.locator('button.stage-btn[data-verdict="legit"]').get_attribute("aria-pressed") == (
        "true"
    )
    _select_verdict(row7, "Legit")
    assert row7.locator('button.stage-btn[data-verdict="legit"]').get_attribute("aria-pressed") == (
        "false"
    )

    # Cross-row sync on TX-004 across multiple findings.
    tx4_rows = page.locator('#findings-body tr[data-tx-id="TX-004"]')
    assert tx4_rows.count() >= 2
    _select_verdict(tx4_rows.nth(0), "Cancel")
    for idx in range(tx4_rows.count()):
        assert (
            tx4_rows.nth(idx)
            .locator('button.stage-btn[data-verdict="cancel"]')
            .get_attribute("aria-pressed")
            == "true"
        )
    fill_note = "- lead: #tag 'q' \"dq\"\nline2 end \u2028\u2029 😀"
    tx4_rows.nth(0).locator(".stage-note").fill(fill_note)
    assert tx4_rows.nth(1).locator(".stage-note").input_value() == fill_note
    # Playwright fill() strips C0 control chars in Firefox; set via DOM property + input event.
    tricky_note = "- lead: #tag 'q' \"dq\"\nline2 \x07\x08\x0b\x0c\x1b\x7f\x85 end \u2028\u2029 😀"
    tx4_rows.nth(0).locator(".stage-note").evaluate(
        "(el, v) => { el.value = v; el.dispatchEvent(new Event('input')); }",
        tricky_note,
    )
    assert tx4_rows.nth(1).locator(".stage-note").input_value() == tricky_note

    # Valid refund (4 decimals) on TX-004.
    tx4_rows.nth(0).locator(".stage-refund-amt").fill("14.9925")
    tx4_rows.nth(0).locator(".stage-refund-due").fill("2026-12-31")
    assert tx4_rows.nth(1).locator(".stage-refund-amt").input_value() == "14.9925"
    assert tx4_rows.nth(1).locator(".stage-refund-due").input_value() == "2026-12-31"

    # Stage remaining verdicts + verify boundary/leap-year refund validation.
    _select_verdict(page.locator('#findings-body tr[data-tx-id="TX-006"]').first, "Legit")
    _select_verdict(page.locator('#findings-body tr[data-tx-id="TX-007"]').first, "Fraud")
    _select_verdict(page.locator('#findings-body tr[data-tx-id="TX-008"]').first, "Ignore")

    row9 = page.locator('#findings-body tr[data-tx-id="TX-009"]').first
    for bad_amt, bad_due in (
        ("12.34567", "2026-12-15"),
        ("0", "2026-12-15"),
        ("0.0000", "2026-12-15"),
        ("-5.00", "2026-12-15"),
        ("1e2", "2026-12-15"),
        ("10.", "2026-12-15"),
        (".5", "2026-12-15"),
        ("+5.00", "2026-12-15"),
        ("15.00", ""),
        ("", "2026-12-15"),
        ("15.00", "2026-02-29"),
        ("15.00", "2026-02-30"),
        ("15.00", "0000-01-01"),
    ):
        row9.locator(".stage-refund-amt").fill(bad_amt)
        row9.locator(".stage-refund-due").fill(bad_due)
        assert row9.locator(".stage-warn").is_visible(), (
            f"expected warn for {bad_amt!r}/{bad_due!r}"
        )
        assert page.locator("#drawer-warning").is_visible()
        assert "TX-009" not in page.locator("#patch-export-textarea").input_value()

    # Whitespace-only clears warning and omits refund.
    row9.locator(".stage-refund-amt").fill("   ")
    row9.locator(".stage-refund-due").fill("   ")
    assert row9.locator(".stage-warn").is_hidden()

    # Leap-day 2024-02-29 is valid.
    row9.locator(".stage-refund-amt").fill("22.50")
    row9.locator(".stage-refund-due").fill("2024-02-29")
    assert row9.locator(".stage-warn").is_hidden()
    assert page.locator("#drawer-warning").is_hidden()

    # Staged state for hidden rows stays in YAML & summary while filtered.
    page.select_option("#severity-filter", "high")
    page.fill("#search-input", "TX-004")
    assert page.locator('#findings-body tr[data-tx-id="TX-004"]').count() == 1
    filtered_yaml = page.locator("#patch-export-textarea").input_value()
    for hidden_tx in ("TX-006", "TX-007", "TX-008", "TX-009"):
        assert hidden_tx in filtered_yaml
    assert "4 verdict(s), 2 refund(s) ready" in (
        page.locator("#stage-summary").text_content() or ""
    )

    page.fill("#search-input", "")
    page.select_option("#severity-filter", "")
    tx4_after = page.locator('#findings-body tr[data-tx-id="TX-004"]')
    assert tx4_after.count() == 2
    for idx in range(2):
        assert (
            tx4_after.nth(idx)
            .locator('button.stage-btn[data-verdict="cancel"]')
            .get_attribute("aria-pressed")
            == "true"
        )
        assert tx4_after.nth(idx).locator(".stage-note").input_value() == tricky_note
        assert tx4_after.nth(idx).locator(".stage-refund-amt").input_value() == "14.9925"
        assert tx4_after.nth(idx).locator(".stage-refund-due").input_value() == "2026-12-31"

    # Select-all selects the full textarea value.
    page.locator("#select-patch-btn").click()
    yaml_text = page.locator("#patch-export-textarea").input_value()
    sel_len = page.evaluate(
        "() => { const t = document.getElementById('patch-export-textarea'); "
        "return t.selectionEnd - t.selectionStart; }"
    )
    assert sel_len == len(yaml_text)

    # Patch carries scan_fingerprint, astral escape, and zero file paths.
    assert compute_scan_fingerprint(result) in yaml_text
    assert str(state_path) not in yaml_text
    assert str(csv_path) not in yaml_text
    assert str(tmp_path) not in yaml_text
    assert "state_path" not in yaml_text
    assert "target_path" not in yaml_text
    assert "\\U0001f600" in yaml_text

    # Drawer shows valid shell-quoted verdict import command matching build_parser().
    cmd_text = page.locator("#verdict-import-cmd").text_content() or ""
    tokens = shlex.split(cmd_text)
    parser = cli.build_parser()
    ns = parser.parse_args(tokens[1:])
    assert tokens[0] == "spendcomb"
    assert ns.command == "verdict" and ns.verdict_cmd == "import"
    assert ns.write is True
    assert ns.state == state_path
    assert ns.target == "<SOURCE>"
    assert ns.patch == Path("verdicts-patch.yaml")

    assert DISCLAIMER in (page.locator("#disclaimer-footer").text_content() or "")
    session.assert_clean()

    # Round-trip exported YAML directly through spendcomb verdict import --write.
    patch_file = tmp_path / "verdicts-patch.yaml"
    patch_file.write_text(yaml_text, encoding="utf-8")
    rc = cli.main(
        [
            "verdict",
            "import",
            "--write",
            "--state",
            str(state_path),
            "--target",
            str(csv_path),
            str(patch_file),
        ]
    )
    assert rc == 0

    store = StateStore.load(state_path)
    assert store.verdicts["TX-004"].verdict == "cancel"
    assert store.verdicts["TX-004"].note == tricky_note
    assert store.verdicts["TX-004"].merchant_key == "streamone"
    assert store.verdicts["TX-006"].verdict == "legit"
    assert store.verdicts["TX-007"].verdict == "fraud"
    assert store.verdicts["TX-008"].verdict == "ignore"
    assert "TX-009" not in store.verdicts

    slug4 = by_tx["TX-004"].subscription_slug or by_tx["TX-004"].merchant_key or "price_hike"
    rule = store.subscriptions[slug4]
    assert rule.status == "canceled"
    assert rule.expected_refund == Decimal("14.9925")
    assert rule.refund_due_by == datetime.date(2026, 12, 31)
    assert rule.merchant_match == "^streamone$"
    assert merchant_pattern_matches(rule.merchant_match, "streamone") is True

    slug9 = by_tx["TX-009"].subscription_slug or by_tx["TX-009"].merchant_key or "first_time_high"
    rule9 = store.subscriptions[slug9]
    assert rule9.status == "cancel_pending"
    assert rule9.expected_refund == Decimal("22.50")
    assert rule9.refund_due_by == datetime.date(2024, 2, 29)
    assert rule9.merchant_match == "^bigshopfive$"
    assert merchant_pattern_matches(rule9.merchant_match, "bigshopfive") is True

    # Single Beancount target report embeds --target safely into #verdict-import-cmd.
    bean_target = tmp_path / "ledger 'q'.bean"
    bean_report = tmp_path / "beancount_triage.html"
    write_html_report(
        result,
        bean_report,
        state_path=state_path,
        target_path=bean_target,
        beancount_target_ambiguous=False,
    )
    bean_session = open_report(bean_report)
    bean_cmd = bean_session.page.locator("#verdict-import-cmd").text_content() or ""
    bean_ns = parser.parse_args(shlex.split(bean_cmd)[1:])
    assert bean_ns.write is True
    assert bean_ns.state == state_path
    assert bean_ns.target == str(bean_target)
    bean_session.assert_clean()


def test_html_staging_duplicate_refund_slug_conflict_and_ambiguous_target_note(
    tmp_path: Path, open_report: Callable[..., Any]
) -> None:
    findings = (
        Finding(
            rule_id="mad_outlier",
            severity="high",
            title="A",
            detail="First row for shared slug",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("20.00"),
            event_date=datetime.date(2026, 11, 10),
            tx_id="TX-DUP-1",
            fingerprint="1" * 24,
            merchant_key="sharedco",
            subscription_slug="sharedco-carda",
        ),
        Finding(
            rule_id="mad_outlier",
            severity="high",
            title="B",
            detail="Second row for shared slug",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("20.00"),
            event_date=datetime.date(2026, 11, 11),
            tx_id="TX-DUP-2",
            fingerprint="2" * 24,
            merchant_key="sharedco",
            subscription_slug="SharedCo-CardA",
        ),
    )
    res = ScanResult(
        as_of_date=datetime.date(2026, 11, 20),
        transactions_scanned=2,
        findings=findings,
    )
    report = tmp_path / "conflict.html"
    write_html_report(
        res,
        report,
        state_path=tmp_path / "state.yaml",
        beancount_target_ambiguous=True,
    )
    session = open_report(report)
    page = session.page
    row1 = page.locator('#findings-body tr[data-tx-id="TX-DUP-1"]').first
    row2 = page.locator('#findings-body tr[data-tx-id="TX-DUP-2"]').first
    row1.locator(".stage-refund-amt").fill("10.00")
    row1.locator(".stage-refund-due").fill("2026-12-20")
    row2.locator(".stage-refund-amt").fill("12.00")
    row2.locator(".stage-refund-due").fill("2026-12-21")

    assert row1.locator(".stage-warn").is_hidden()
    assert row2.locator(".stage-warn").is_visible()
    assert "TX-DUP-1" in (row2.locator(".stage-warn").text_content() or "")
    assert page.locator("#drawer-warning").is_visible()
    yaml_text = page.locator("#patch-export-textarea").input_value()
    assert "TX-DUP-1" in yaml_text
    assert "TX-DUP-2" not in yaml_text

    # Clearing TX-DUP-1 recovers TX-DUP-2 cleanly.
    row1.locator(".stage-refund-amt").fill("")
    row1.locator(".stage-refund-due").fill("")
    assert row2.locator(".stage-warn").is_hidden()
    assert page.locator("#drawer-warning").is_hidden()
    assert "TX-DUP-2" in page.locator("#patch-export-textarea").input_value()

    assert "Ambiguous or non-.bean target" in (
        page.locator("#verdict-import-note").text_content() or ""
    )
    assert "--csv-amount-sign" in (page.locator("#verdict-import-note").text_content() or "")
    session.assert_clean()


def test_html_staging_multi_rule_tx_and_hostile_tx_id(
    tmp_path: Path, open_report: Callable[..., Any]
) -> None:
    hostile_tx = 'tx"quote\\] </script>'
    findings = (
        Finding(
            rule_id="dormant_account",
            severity="medium",
            title="Dormant",
            detail="Account inactive",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("250.00"),
            event_date=datetime.date(2026, 11, 15),
            tx_id="TX-MULTI",
            fingerprint="a" * 24,
            merchant_key=None,
            cadence="monthly",
        ),
        Finding(
            rule_id="first_time_high",
            severity="high",
            title="First time",
            detail="High charge",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("250.00"),
            event_date=datetime.date(2026, 11, 15),
            tx_id="TX-MULTI",
            fingerprint="b" * 24,
            merchant_key="bigshop",
            subscription_slug="bigshop-carda",
            merchant_pattern="^bigshop$",
            cadence="annual",
        ),
        Finding(
            rule_id="mad_outlier",
            severity="high",
            title="Hostile tx id",
            detail="Special chars",
            account="Expenses:𠮷野",
            currency="USD",
            amount=Decimal("42.00"),
            event_date=datetime.date(2026, 11, 16),
            tx_id=hostile_tx,
            fingerprint="c" * 24,
            merchant_key="merchantx",
            subscription_slug="merchantx-cardb",
            merchant_pattern="^merchantx$",
            cadence="monthly",
        ),
    )
    res = ScanResult(
        as_of_date=datetime.date(2026, 11, 20),
        transactions_scanned=2,
        findings=findings,
    )
    report = tmp_path / "multi_hostile.html"
    write_html_report(res, report, state_path=tmp_path / "state.yaml")
    session = open_report(report)
    page = session.page

    multi_rows = page.locator('#findings-body tr[data-tx-id="TX-MULTI"]')
    assert multi_rows.count() == 2
    _select_verdict(multi_rows.nth(0), "Cancel")
    assert (
        multi_rows.nth(1)
        .locator('button.stage-btn[data-verdict="cancel"]')
        .get_attribute("aria-pressed")
        == "true"
    )

    hostile_row = page.locator("#findings-body tr").filter(has_text="Special chars").first
    _select_verdict(hostile_row, "Fraud")
    # Set NUL via DOM property (Playwright fill() truncates at U+0000 in Firefox).
    staged_note: str = hostile_row.locator(".stage-note").evaluate(
        "el => { el.value = 'nul\\u0000end'; el.dispatchEvent(new Event('input')); "
        "return el.value; }"
    )
    if session.engine_name != "firefox":
        assert staged_note == "nul\x00end"
    yaml_text = page.locator("#patch-export-textarea").input_value()
    parsed = parse_verdict_patch(yaml_text)
    by_id = {v.tx_id: v for v in parsed.verdicts}
    # Prefers non-synthetic rule fingerprint, canonical merchant_key, and non-default cadence.
    assert by_id["TX-MULTI"].fingerprint == "b" * 24
    assert by_id["TX-MULTI"].merchant_key == "bigshop"
    assert by_id["TX-MULTI"].cadence == "annual"
    assert by_id[hostile_tx].verdict == "fraud"
    assert (by_id[hostile_tx].note or "") == staged_note

    # Verify the 4 MiB import-size warning triggers without dropping decisions, then clears.
    hostile_row.locator(".stage-note").evaluate(
        "el => { el.value = '\\u0007'.repeat(750000); el.dispatchEvent(new Event('input')); }"
    )
    assert page.locator("#drawer-warning").is_visible()
    assert "4 MiB" in (page.locator("#drawer-warning").text_content() or "")
    assert "exceeds import limits" in (page.locator("#stage-summary").text_content() or "")
    hostile_row.locator(".stage-note").evaluate(
        "el => { el.value = 'nul\\u0000end'; el.dispatchEvent(new Event('input')); }"
    )
    assert page.locator("#drawer-warning").is_hidden()
    session.assert_clean()
