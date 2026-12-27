"""3-engine tests for persistence, Blob download, batch CLI, and 40-finding triage (#83)."""

from __future__ import annotations

import datetime
import json
import shlex
import time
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
from spendcomb.state import StateStore  # noqa: E402
from spendcomb.ui.html_report import compute_scan_fingerprint, write_html_report  # noqa: E402


def _sample_result() -> ScanResult:
    return ScanResult(
        as_of_date=datetime.date(2026, 12, 1),
        transactions_scanned=3,
        findings=(
            Finding(
                rule_id="price_hike",
                severity="high",
                title="Price hike",
                detail="Hike detail",
                account="Liabilities:CardA",
                currency="USD",
                amount=Decimal("29.99"),
                event_date=datetime.date(2026, 11, 20),
                tx_id="TX-P1",
                fingerprint="1" * 24,
                merchant_key="streamone",
                subscription_slug="streamone-carda",
                merchant_pattern="^streamone$",
                cadence="monthly",
            ),
            Finding(
                rule_id="first_time_high",
                severity="medium",
                title="First time",
                detail="First time detail",
                account="Liabilities:CardB",
                currency="USD",
                amount=Decimal("320.00"),
                event_date=datetime.date(2026, 11, 21),
                tx_id="TX-P2",
                fingerprint="2" * 24,
                merchant_key="shoptwo",
                subscription_slug="shoptwo-cardb",
                merchant_pattern="^shoptwo$",
                cadence="monthly",
            ),
        ),
    )


def test_local_storage_persistence_validation_and_discard(
    tmp_path: Path,
    browser_pair: tuple[str, Any],
    open_report: Callable[..., Any],
) -> None:
    _engine, browser = browser_pair
    res = _sample_result()
    scan_fp = compute_scan_fingerprint(res)
    storage_key = f"spendcomb:v1:{scan_fp}"
    report = tmp_path / "persist.html"
    write_html_report(res, report, state_path=tmp_path / "state.yaml")

    ctx = browser.new_context()
    try:
        session = open_report(report, context=ctx)
        page = session.page
        row1 = page.locator('#findings-body tr[data-tx-id="TX-P1"]').first
        row1.locator('button.stage-btn[data-verdict="cancel"]').click()
        row1.locator(".stage-note").fill("Keep note")
        row1.locator(".stage-refund-amt").fill("14.99")
        row1.locator(".stage-refund-due").fill("2026-12-31")
        session.assert_clean()

        can_store = page.evaluate(
            "(k) => { try { return Boolean(window.localStorage && window.localStorage.getItem(k));"
            " } catch (e) { return false; } }",
            storage_key,
        )
        if not can_store:
            assert page.locator("#storage-warning").is_visible()
            return

        # Stored JSON must never carry file paths, merchant names, or account names.
        raw_saved = page.evaluate("(k) => window.localStorage.getItem(k)", storage_key)
        assert str(tmp_path) not in raw_saved
        assert "Liabilities:CardA" not in raw_saved
        assert "streamone" not in raw_saved

        # Reopening restores staged decision identically.
        reopened = open_report(report, context=ctx)
        rpage = reopened.page
        rrow1 = rpage.locator('#findings-body tr[data-tx-id="TX-P1"]').first
        assert (
            rrow1.locator('button.stage-btn[data-verdict="cancel"]').get_attribute("aria-pressed")
            == "true"
        )
        assert rrow1.locator(".stage-note").input_value() == "Keep note"
        assert rrow1.locator(".stage-refund-amt").input_value() == "14.99"
        assert rrow1.locator(".stage-refund-due").input_value() == "2026-12-31"
        reopened.assert_clean()

        # Discard all clears UI, YAML, and localStorage.
        rpage.locator("#discard-all-btn").click()
        assert rpage.evaluate("(k) => window.localStorage.getItem(k)", storage_key) is None
        assert "TX-P1" not in rpage.locator("#patch-export-textarea").input_value()

        # Strict restore drops unknown tx_id, wrong fingerprint, bad verdict/date/amount/note.
        corrupt = {
            "version": 1,
            "entries": {
                "TX-UNKNOWN": {
                    "fingerprint": "9" * 24,
                    "verdict": "legit",
                    "reviewedAt": "2026-12-01",
                    "note": "",
                    "refundAmount": "",
                    "refundDueBy": "",
                },
                "TX-P1": {
                    "fingerprint": "0" * 24,
                    "verdict": "legit",
                    "reviewedAt": "2026-12-01",
                    "note": "",
                    "refundAmount": "",
                    "refundDueBy": "",
                },
                "TX-P2": {
                    "fingerprint": "2" * 24,
                    "verdict": "ignore",
                    "reviewedAt": "2026-12-01",
                    "note": "ok",
                    "refundAmount": "",
                    "refundDueBy": "",
                },
            },
        }
        rpage.evaluate(
            "([k, v]) => window.localStorage.setItem(k, v)",
            [storage_key, json.dumps(corrupt)],
        )
        rpage.reload(wait_until="load")
        yaml_after = rpage.locator("#patch-export-textarea").input_value()
        assert "TX-UNKNOWN" not in yaml_after
        assert "TX-P1" not in yaml_after
        assert "TX-P2" in yaml_after

        for bad_entry in (
            {
                "fingerprint": "1" * 24,
                "verdict": "bogus",
                "reviewedAt": "2026-12-01",
                "note": "",
                "refundAmount": "",
                "refundDueBy": "",
            },
            {
                "fingerprint": "1" * 24,
                "verdict": "legit",
                "reviewedAt": "2026-02-30",
                "note": "",
                "refundAmount": "",
                "refundDueBy": "",
            },
            {
                "fingerprint": "1" * 24,
                "verdict": "legit",
                "reviewedAt": "2026-12-01",
                "note": 123,
                "refundAmount": "",
                "refundDueBy": "",
            },
            {
                "fingerprint": "1" * 24,
                "verdict": "legit",
                "reviewedAt": "2026-12-01",
                "note": "",
                "refundAmount": "0",
                "refundDueBy": "2026-12-31",
            },
            {
                "fingerprint": "1" * 24,
                "verdict": "legit",
                "reviewedAt": "2026-12-01",
                "note": "",
                "refundAmount": "10.00",
                "refundDueBy": "bad-date",
            },
        ):
            payload = {"version": 1, "entries": {"TX-P1": bad_entry}}
            rpage.evaluate(
                "([k, v]) => window.localStorage.setItem(k, v)",
                [storage_key, json.dumps(payload)],
            )
            rpage.reload(wait_until="load")
            assert "TX-P1" not in rpage.locator("#patch-export-textarea").input_value()
        reopened.assert_clean(expected_navigations=None)
    finally:
        ctx.close()


def test_local_storage_blocked_and_quota_full_warn_without_errors(
    tmp_path: Path,
    browser_pair: tuple[str, Any],
    open_report: Callable[..., Any],
) -> None:
    _engine, browser = browser_pair
    report = tmp_path / "blocked.html"
    write_html_report(_sample_result(), report, state_path=tmp_path / "state.yaml")

    for init_script in (
        "Object.defineProperty(window, 'localStorage', {"
        "  get() { throw new DOMException('blocked', 'SecurityError'); }"
        "});",
        "Object.defineProperty(window, 'localStorage', {"
        "  value: {"
        "    getItem() { return null; },"
        "    removeItem() {},"
        "    setItem() { throw new DOMException('full', 'QuotaExceededError'); }"
        "  }"
        "});",
    ):
        ctx = browser.new_context()
        try:
            ctx.add_init_script(init_script)
            session = open_report(report, context=ctx)
            page = session.page
            page.locator(
                '#findings-body tr[data-tx-id="TX-P1"] button[data-verdict="fraud"]'
            ).click()
            assert page.locator("#storage-warning").is_visible()
            assert "TX-P1" in page.locator("#patch-export-textarea").input_value()
            session.assert_clean()
        finally:
            ctx.close()


def test_blob_download_and_batch_cli_block_round_trip(
    tmp_path: Path,
    open_report: Callable[..., Any],
) -> None:
    state_path = tmp_path / "state 'dir'.yaml"
    report = tmp_path / "dl.html"
    write_html_report(_sample_result(), report, state_path=state_path)
    session = open_report(report, allow_blob_downloads=True)
    page = session.page

    row1 = page.locator('#findings-body tr[data-tx-id="TX-P1"]').first
    row1.locator('button.stage-btn[data-verdict="cancel"]').click()
    row1.locator(".stage-note").fill("line1 'q' \"dq\"\nline2 ; & | $(id)")
    row1.locator(".stage-refund-amt").fill("14.99")
    row1.locator(".stage-refund-due").fill("2026-12-31")
    row2 = page.locator('#findings-body tr[data-tx-id="TX-P2"]').first
    row2.locator('button.stage-btn[data-verdict="legit"]').click()

    assert "2 changed since last export" in (page.locator("#export-status").text_content() or "")
    page.locator("#select-patch-btn").click()
    assert "0 changed since last export" in (page.locator("#export-status").text_content() or "")

    # Batch CLI block parses cleanly and emits cancel BEFORE refund set.
    batch_text = page.locator("#batch-cli-textarea").input_value()
    assert "not applied as a single unit" in (page.locator("#batch-cli-note").text_content() or "")
    lines = [ln for ln in batch_text.splitlines() if ln.strip()]
    assert len(lines) == 3
    parser = cli.build_parser()
    parsed = [parser.parse_args(shlex.split(ln)[1:]) for ln in lines]
    assert parsed[0].command == "verdict" and parsed[0].verdict == "cancel"
    assert parsed[0].tx_id == "TX-P1"
    assert parsed[0].note == "line1 'q' \"dq\" line2 ; & | $(id)"
    assert parsed[1].command == "refund" and parsed[1].refund_cmd == "set"
    assert parsed[1].expected_amount == "14.99"
    assert parsed[1].due_by == "2026-12-31"
    assert parsed[2].command == "verdict" and parsed[2].verdict == "legit"
    assert parsed[2].tx_id == "TX-P2"

    # Trigger download; tolerate Firefox CSP bug 1862553 blocking blob downloads.
    row2.locator(".stage-note").fill("dirty")
    assert "1 changed since last export" in (page.locator("#export-status").text_content() or "")
    expected_yaml = page.locator("#patch-export-textarea").input_value()
    assert page.locator("#download-hint").is_visible()
    try:
        with page.expect_download(timeout=3000) as dl_info:
            page.locator("#download-patch-btn").click()
        dl = dl_info.value
        assert dl.suggested_filename == "verdicts-patch.yaml"
        dl_path = tmp_path / "downloaded.yaml"
        dl.save_as(str(dl_path))
        assert dl_path.read_text(encoding="utf-8") == expected_yaml
    except Exception:
        # Engine blocked blob download under default-src 'none'; textarea must remain intact.
        assert page.locator("#patch-export-textarea").input_value() == expected_yaml
    assert "0 changed since last export" in (page.locator("#export-status").text_content() or "")
    assert session.page_errors == []
    assert session.popup_pages == []


def test_40_finding_synthetic_round_trip_in_all_engines(
    tmp_path: Path,
    open_report: Callable[..., Any],
) -> None:
    csv_lines = ["date,account,payee,narration,amount,currency,status,tx_id"]
    # 3 monthly subscriptions with price hikes (cancel + refund)
    for sub_idx in range(1, 4):
        payee = f"SubCancel{sub_idx:02d}"
        for m in range(5, 11):
            csv_lines.append(
                f"2026-{m:02d}-05,Liabilities:CardA,{payee},Monthly plan,14.99,USD,posted,"
                f"SC-{sub_idx}-{m}"
            )
        csv_lines.append(
            f"2026-11-05,Liabilities:CardA,{payee},Monthly plan,29.99,USD,posted,SC-{sub_idx}-HIKE"
        )
    # 37 distinct high first-time charges (35 legit + 2 standalone refund)
    for i in range(1, 38):
        csv_lines.append(
            f"2026-11-10,Liabilities:CardB,Vendor{i:02d},Purchase,350.00,USD,posted,FH-{i:02d}"
        )
    csv_path = tmp_path / "forty.csv"
    csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    state_path = tmp_path / "state.yaml"

    t0 = time.monotonic()
    txs = load_csv_transactions(csv_path)
    result = run_scan(txs, config=SpendCombConfig(), as_of_date=datetime.date(2026, 11, 20))
    distinct_txs = sorted({f.tx_id for f in result.findings if f.tx_id})
    assert len(distinct_txs) >= 40
    cancel_txs = [t for t in distinct_txs if t.startswith("SC-")][:3]
    refund_only_txs = [t for t in distinct_txs if t.startswith("FH-")][:2]
    legit_txs = [t for t in distinct_txs if t not in cancel_txs and t not in refund_only_txs]
    assert len(cancel_txs) == 3
    assert len(refund_only_txs) == 2

    report = tmp_path / "forty.html"
    write_html_report(result, report, state_path=state_path)
    session = open_report(report)
    page = session.page

    for tid in cancel_txs:
        row = page.locator(f'#findings-body tr[data-tx-id="{tid}"]').first
        row.locator('button.stage-btn[data-verdict="cancel"]').click()
        row.locator(".stage-refund-amt").fill("14.99")
        row.locator(".stage-refund-due").fill("2026-12-01")
    for tid in refund_only_txs:
        row = page.locator(f'#findings-body tr[data-tx-id="{tid}"]').first
        row.locator(".stage-refund-amt").fill("50.00")
        row.locator(".stage-refund-due").fill("2026-12-01")
    for tid in legit_txs:
        row = page.locator(f'#findings-body tr[data-tx-id="{tid}"]').first
        row.locator('button.stage-btn[data-verdict="legit"]').click()

    yaml_text = page.locator("#patch-export-textarea").input_value()
    session.assert_clean()

    patch_path = tmp_path / "forty-patch.yaml"
    patch_path.write_text(yaml_text, encoding="utf-8")
    rc = cli.main(
        [
            "verdict",
            "import",
            "--write",
            "--state",
            str(state_path),
            "--target",
            str(csv_path),
            str(patch_path),
        ]
    )
    assert rc == 0
    assert (time.monotonic() - t0) < 300.0

    # Follow-up scan: legit suppressed, later canceled charges raise zombie_renewal & refund_overdue
    followup_lines = list(csv_lines)
    for sub_idx in range(1, 4):
        payee = f"SubCancel{sub_idx:02d}"
        followup_lines.append(
            f"2026-12-10,Liabilities:CardA,{payee},Monthly plan,29.99,USD,posted,"
            f"SC-{sub_idx}-ZOMBIE"
        )
    followup_csv = tmp_path / "forty_followup.csv"
    followup_csv.write_text("\n".join(followup_lines) + "\n", encoding="utf-8")
    store = StateStore.load(state_path)
    res2 = run_scan(
        load_csv_transactions(followup_csv),
        config=SpendCombConfig(),
        state=store,
        as_of_date=datetime.date(2026, 12, 15),
    )
    legit_remaining = [f for f in res2.findings if f.tx_id in legit_txs]
    assert legit_remaining == []
    rules = {f.rule_id for f in res2.findings}
    assert "zombie_renewal" in rules
    assert "refund_overdue" in rules
    overdue = [f for f in res2.findings if f.rule_id == "refund_overdue"]
    assert len(overdue) >= 5
