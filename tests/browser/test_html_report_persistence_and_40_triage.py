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

from playwright.sync_api import TimeoutError as PlaywrightTimeoutError  # noqa: E402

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
        can_store = page.evaluate(
            "() => { try {"
            "  const k = '__spendcomb_probe__';"
            "  window.localStorage.setItem(k, '1');"
            "  const ok = window.localStorage.getItem(k) === '1';"
            "  window.localStorage.removeItem(k);"
            "  return ok;"
            "} catch (e) { return false; } }"
        )
        row1 = page.locator('#findings-body tr[data-tx-id="TX-P1"]').first
        row1.locator('button.stage-btn[data-verdict="cancel"]').click()
        row1.locator(".stage-note").fill("Keep note")
        row1.locator(".stage-refund-amt").fill("14.99")
        row1.locator(".stage-refund-due").fill("2026-12-31")
        session.assert_clean()

        if not can_store:
            assert page.locator("#storage-warning").is_visible()
            return

        # Must persist unconditionally when engine supports file:// localStorage.
        raw_saved = page.evaluate("(k) => window.localStorage.getItem(k)", storage_key)
        assert isinstance(raw_saved, str) and len(raw_saved) > 0
        assert str(tmp_path) not in raw_saved
        assert "Liabilities:CardA" not in raw_saved
        assert "streamone" not in raw_saved

        # Reopening restores staged decision AND marks restored entry unexported.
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
        assert "1 changed since last export" in (
            rpage.locator("#export-status").text_content() or ""
        )
        reopened.assert_clean(expected_navigations=1)

        # Discard all clears UI, YAML, and localStorage.
        rpage.locator("#discard-all-btn").click()
        assert rpage.evaluate("(k) => window.localStorage.getItem(k)", storage_key) is None
        assert "TX-P1" not in rpage.locator("#patch-export-textarea").input_value()

        # Malformed JSON & wrong version are ignored safely without errors.
        nav_count = 1
        for raw_bad in ("{not-json", json.dumps({"version": 2, "entries": {}})):
            rpage.evaluate(
                "([k, v]) => window.localStorage.setItem(k, v)",
                [storage_key, raw_bad],
            )
            rpage.reload(wait_until="load")
            nav_count += 1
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
        nav_count += 1
        yaml_after = rpage.locator("#patch-export-textarea").input_value()
        assert "TX-UNKNOWN" not in yaml_after
        assert "TX-P1" not in yaml_after
        assert "TX-P2" in yaml_after
        assert "2 saved staged decision(s)" in (
            rpage.locator("#storage-warning").text_content() or ""
        )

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
                "reviewedAt": " 2026-12-01 ",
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
                "refundAmount": 10,
                "refundDueBy": "2026-12-31",
            },
        ):
            payload = {"version": 1, "entries": {"TX-P1": bad_entry}}
            rpage.evaluate(
                "([k, v]) => window.localStorage.setItem(k, v)",
                [storage_key, json.dumps(payload)],
            )
            rpage.reload(wait_until="load")
            nav_count += 1
            assert "TX-P1" not in rpage.locator("#patch-export-textarea").input_value()
            assert "1 saved staged decision(s)" in (
                rpage.locator("#storage-warning").text_content() or ""
            )
        reopened.assert_clean(expected_navigations=nav_count)
    finally:
        ctx.close()


@pytest.mark.parametrize(
    ("refund_amount", "refund_due_by"),
    [
        ("14.99", ""),
        ("14.99", "2026-12-3"),
        ("14.", ""),
        ("0", "2026-12-31"),
        ("", "2026-12"),
    ],
)
def test_reload_keeps_decision_with_half_entered_refund(
    tmp_path: Path,
    browser_pair: tuple[str, Any],
    open_report: Callable[..., Any],
    refund_amount: str,
    refund_due_by: str,
) -> None:
    """A refund still being typed must not discard the verdict and note on reload (#110)."""
    _engine, browser = browser_pair
    report = tmp_path / "half.html"
    write_html_report(_sample_result(), report, state_path=tmp_path / "state.yaml")
    ctx = browser.new_context()
    try:
        session = open_report(report, context=ctx)
        page = session.page
        row = page.locator('#findings-body tr[data-tx-id="TX-P1"]').first
        row.locator('button.stage-btn[data-verdict="cancel"]').click()
        row.locator(".stage-note").fill("cancel by phone")
        row.locator(".stage-refund-amt").fill(refund_amount)
        row.locator(".stage-refund-due").fill(refund_due_by)
        # A due date on its own must survive too, with no verdict or note beside it.
        row2 = page.locator('#findings-body tr[data-tx-id="TX-P2"]').first
        row2.locator(".stage-refund-due").fill("2026-1")
        if page.locator("#storage-warning").is_visible():
            pytest.skip("engine does not support file:// localStorage")

        page.reload(wait_until="load")

        cancel_btn = row.locator('button.stage-btn[data-verdict="cancel"]')
        assert cancel_btn.get_attribute("aria-pressed") == "true"
        assert row.locator(".stage-note").input_value() == "cancel by phone"
        assert row.locator(".stage-refund-amt").input_value() == refund_amount
        assert row.locator(".stage-refund-due").input_value() == refund_due_by
        assert "Incomplete refund" in (row.locator(".stage-warn").text_content() or "")
        assert row2.locator(".stage-refund-due").input_value() == "2026-1"
        assert not page.locator("#storage-warning").is_visible()

        # The verdict exports; the incomplete refund stays out of the YAML and the CLI block.
        patch = page.locator("#patch-export-textarea").input_value()
        assert "cancel by phone" in patch
        assert "expected_refund" not in patch
        assert "refund set" not in page.locator("#batch-cli-textarea").input_value()
        session.assert_clean(expected_navigations=2)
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
        "Object.defineProperty(window, 'localStorage', { value: undefined });",
        "Object.defineProperty(window, 'localStorage', {"
        "  value: {"
        "    getItem() { throw new DOMException('denied', 'SecurityError'); },"
        "    removeItem() {},"
        "    setItem() { throw new DOMException('full', 'QuotaExceededError'); }"
        "  }"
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
    parsed = []
    for ln in lines:
        toks = shlex.split(ln)
        assert toks[0] == "spendcomb"
        parsed.append(parser.parse_args(toks[1:]))
    assert parsed[0].command == "verdict" and parsed[0].verdict == "cancel"
    assert parsed[0].tx_id == "TX-P1"
    assert parsed[0].state == state_path
    assert parsed[0].reviewed_at is not None
    assert parsed[0].subscription_slug == "streamone-carda"
    assert parsed[0].expected_amount == "29.99"
    assert parsed[0].account == "Liabilities:CardA"
    assert parsed[0].currency == "USD"
    assert parsed[0].cadence == "monthly"
    assert parsed[0].merchant_key == "^streamone$"
    assert parsed[0].note == "line1 'q' \"dq\" line2 ; & | $(id)"
    assert parsed[1].command == "verdict" and parsed[1].verdict == "legit"
    assert parsed[1].tx_id == "TX-P2"
    assert parsed[2].command == "refund" and parsed[2].refund_cmd == "set"
    assert parsed[2].expected_amount == "14.99"
    assert parsed[2].due_by == "2026-12-31"
    assert parsed[2].merchant_match == "^streamone$"

    # Trigger download; catch ONLY PlaywrightTimeoutError for Firefox CSP bug 1862553.
    row2.locator(".stage-note").fill("dirty")
    assert "1 changed since last export" in (page.locator("#export-status").text_content() or "")
    expected_yaml = page.locator("#patch-export-textarea").input_value()
    assert page.locator("#download-hint").is_visible()
    dl = None
    try:
        with page.expect_download(timeout=3000) as dl_info:
            page.locator("#download-patch-btn").click()
        dl = dl_info.value
    except PlaywrightTimeoutError:
        dl = None
    if dl is not None:
        assert dl.suggested_filename == "verdicts-patch.yaml"
        dl_path = tmp_path / "downloaded.yaml"
        dl.save_as(str(dl_path))
        assert dl_path.read_text(encoding="utf-8") == expected_yaml
    else:
        assert page.locator("#patch-export-textarea").input_value() == expected_yaml
    assert "0 changed since last export" in (page.locator("#export-status").text_content() or "")
    expected_uri = report.resolve().as_uri()
    bad_reqs = [u for u in session.requests if u != expected_uri and not u.startswith("blob:")]
    assert bad_reqs == []
    assert session.page_errors == []
    assert session.popup_pages == []
    assert len(session.navigations) == 1


def test_batch_cli_cross_row_order_and_ambiguous_target_and_proto_tx_id(
    tmp_path: Path,
    open_report: Callable[..., Any],
) -> None:
    res = ScanResult(
        as_of_date=datetime.date(2026, 12, 1),
        transactions_scanned=3,
        findings=(
            Finding(
                rule_id="mad_outlier",
                severity="high",
                title="Refund first",
                detail="Refund row A",
                account="Liabilities:CardA",
                currency="USD",
                amount=Decimal("20.00"),
                event_date=datetime.date(2026, 11, 20),
                tx_id="A-REFUND",
                fingerprint="a" * 24,
                merchant_key="sharedco",
                subscription_slug="sharedco-carda",
            ),
            Finding(
                rule_id="mad_outlier",
                severity="high",
                title="Cancel second",
                detail="Cancel row Z",
                account="Liabilities:CardA",
                currency="USD",
                amount=Decimal("20.00"),
                event_date=datetime.date(2026, 11, 21),
                tx_id="Z-CANCEL",
                fingerprint="b" * 24,
                merchant_key="sharedco",
                subscription_slug="sharedco-carda",
            ),
            Finding(
                rule_id="mad_outlier",
                severity="medium",
                title="Proto",
                detail="Proto id",
                account="Liabilities:CardA",
                currency="USD",
                amount=Decimal("10.00"),
                event_date=datetime.date(2026, 11, 22),
                tx_id="__proto__",
                fingerprint="c" * 24,
                merchant_key="proto",
            ),
        ),
    )
    report = tmp_path / "cross.html"
    write_html_report(res, report, state_path=tmp_path / "state.yaml")
    session = open_report(report)
    page = session.page
    row_a = page.locator('#findings-body tr[data-tx-id="A-REFUND"]').first
    row_z = page.locator('#findings-body tr[data-tx-id="Z-CANCEL"]').first
    row_p = page.locator('#findings-body tr[data-tx-id="__proto__"]').first
    row_a.locator(".stage-refund-amt").fill("10.00")
    row_a.locator(".stage-refund-due").fill("2026-12-20")
    row_z.locator('button.stage-btn[data-verdict="cancel"]').click()
    row_p.locator('button.stage-btn[data-verdict="legit"]').click()

    batch_lines = [
        ln for ln in page.locator("#batch-cli-textarea").input_value().splitlines() if ln.strip()
    ]
    assert "Z-CANCEL" in batch_lines[0] and "cancel" in batch_lines[0]
    assert "__proto__" in batch_lines[1]
    assert "refund set" in batch_lines[2] and "sharedco-carda" in batch_lines[2]
    assert "__proto__" in page.locator("#patch-export-textarea").input_value()
    session.assert_clean()

    # Ambiguous / non-.bean target must emit comments, never --target-less cancel/refund commands.
    amb_report = tmp_path / "amb.html"
    write_html_report(
        res, amb_report, state_path=tmp_path / "state.yaml", beancount_target_ambiguous=True
    )
    amb_session = open_report(amb_report)
    apage = amb_session.page
    arow_a = apage.locator('#findings-body tr[data-tx-id="A-REFUND"]').first
    arow_z = apage.locator('#findings-body tr[data-tx-id="Z-CANCEL"]').first
    arow_a.locator(".stage-refund-amt").fill("10.00")
    arow_a.locator(".stage-refund-due").fill("2026-12-20")
    arow_z.locator('button.stage-btn[data-verdict="cancel"]').click()
    amb_lines = apage.locator("#batch-cli-textarea").input_value().splitlines()
    assert any(ln.startswith("# Skipped cancel") for ln in amb_lines)
    assert any(ln.startswith("# Skipped refund set") for ln in amb_lines)
    assert not any("refund set --write" in ln for ln in amb_lines)
    amb_session.assert_clean()


def test_40_finding_synthetic_round_trip_in_all_engines(
    tmp_path: Path,
    open_report: Callable[..., Any],
) -> None:
    csv_lines = ["date,account,payee,narration,amount,currency,status,tx_id"]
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

    # Date follow-up charges after today so browser-stamped canceled_at precedes them.
    zombie_dt = datetime.date.today() + datetime.timedelta(days=5)
    followup_as_of = zombie_dt + datetime.timedelta(days=2)
    followup_lines = list(csv_lines)
    for sub_idx in range(1, 4):
        payee = f"SubCancel{sub_idx:02d}"
        followup_lines.append(
            f"{zombie_dt.isoformat()},Liabilities:CardA,{payee},Monthly plan,29.99,USD,posted,"
            f"SC-{sub_idx}-ZOMBIE"
        )
    followup_csv = tmp_path / "forty_followup.csv"
    followup_csv.write_text("\n".join(followup_lines) + "\n", encoding="utf-8")
    store = StateStore.load(state_path)
    res2 = run_scan(
        load_csv_transactions(followup_csv),
        config=SpendCombConfig(),
        state=store,
        as_of_date=followup_as_of,
    )
    legit_remaining = [f for f in res2.findings if f.tx_id in legit_txs]
    assert legit_remaining == []
    zombies = [f for f in res2.findings if f.rule_id == "zombie_renewal"]
    assert len(zombies) == 3
    overdue = [f for f in res2.findings if f.rule_id == "refund_overdue"]
    assert len(overdue) >= 5
