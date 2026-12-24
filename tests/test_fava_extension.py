"""Integration tests for the native Fava SpendCombExtension (GET/POST/CSRF/XSS/read-only)."""

from __future__ import annotations

import datetime
import re
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fava.application import create_app

from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.fava.extension import (
    _parse_decimal,
    _parse_extension_options,
    _resolve_confined_option,
)
from spendcomb.state import StateStore, tx_fingerprint

_LEDGER_TEMPLATE = """option "title" "SpendComb Test"
option "operating_currency" "USD"

2026-01-01 custom "fava-extension" "spendcomb.fava" "{ext_cfg}"

2026-01-01 open Liabilities:Card USD
2026-01-01 open Expenses:Software USD
2026-01-01 open Expenses:Shopping USD

2026-09-01 * "StreamCo" "Monthly plan"
  Expenses:Software      15.99 USD
  Liabilities:Card      -15.99 USD

2026-10-01 * "StreamCo" "Monthly plan"
  Expenses:Software      15.99 USD
  Liabilities:Card      -15.99 USD

2026-11-01 * "StreamCo" "Monthly plan"
  Expenses:Software      18.99 USD
  Liabilities:Card      -18.99 USD

2026-11-05 * "AlertCo" "XSS test charge"
  spendcomb_id: "tx-xss-1"
  Expenses:Shopping     499.00 USD
  Liabilities:Card     -499.00 USD

2026-11-06 * "<script>alert(1)</script>" "Raw HTML tag test"
  spendcomb_id: "tx-<script>alert(1)</script>"
  Expenses:Shopping     350.00 USD
  Liabilities:Card     -350.00 USD
"""


def _build_app(tmp_path: Path, ext_cfg: str = "{'state_path': 'state.yaml'}") -> tuple[Any, str]:
    bean = tmp_path / "main.bean"
    bean.write_text(_LEDGER_TEMPLATE.format(ext_cfg=ext_cfg), encoding="utf-8")
    app = create_app([bean], load=True)
    app.config["TESTING"] = True
    client = app.test_client()
    root_resp = client.get("/", follow_redirects=False)
    assert root_resp.status_code in (302, 200)
    if root_resp.status_code == 302:
        slug = root_resp.headers["Location"].strip("/").split("/")[0]
    else:
        slug = "spendcomb-test"
    return app, slug


def _extract_csrf(html: str) -> str:
    match = re.search(r'data-csrf="([^"]+)"', html)
    assert match is not None, "Expected data-csrf token in rendered report"
    return match.group(1)


def test_fava_extension_html_json_and_xss_escaping(tmp_path: Path) -> None:
    app, slug = _build_app(tmp_path)
    client = app.test_client()

    html_resp = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-11-10")
    assert html_resp.status_code == 200
    body = html_resp.get_data(as_text=True)
    assert "SpendComb Watchdog" in body
    assert "Software Utility Only" in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert 'data-verdict="ignore"' in body
    assert 'id="spendcomb-refund-form"' in body
    assert _extract_csrf(body)

    js_resp = client.get(f"/{slug}/extension_js_module/SpendCombExtension.js")
    assert js_resp.status_code == 200
    assert "onExtensionPageLoad" in js_resp.get_data(as_text=True)

    json_resp = client.get(
        f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10&lookback_days=30&active_only=1"
    )
    assert json_resp.status_code == 200
    data = json_resp.get_json()
    assert data["transactions_scanned"] == 5
    assert "csrf_token" not in data
    assert any(f["tx_id"] == "tx-xss-1" for f in data["findings"])

    bad_as_of = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=not-a-date")
    assert bad_as_of.status_code == 400
    bad_html_as_of = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=not-a-date")
    assert bad_html_as_of.status_code == 200


def test_fava_extension_post_security_rejections(tmp_path: Path) -> None:
    app, slug = _build_app(tmp_path)
    client = app.test_client()
    page = client.get(f"/{slug}/extension/SpendCombExtension/")
    csrf = _extract_csrf(page.get_data(as_text=True))
    url = f"/{slug}/extension/SpendCombExtension/verdict"

    # 1. Wrong Content-Type -> 415
    resp_ct = client.post(url, data="tx_id=tx-xss-1&verdict=legit")
    assert resp_ct.status_code == 415

    # 2. Cross-site Sec-Fetch-Site -> 403
    resp_sfs = client.post(
        url,
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": csrf, "Sec-Fetch-Site": "cross-site"},
    )
    assert resp_sfs.status_code == 403

    # 3. Mismatched Origin -> 403
    resp_origin = client.post(
        url,
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": csrf, "Origin": "https://evil.example"},
    )
    assert resp_origin.status_code == 403

    # 4. Mismatched Referer -> 403
    resp_ref = client.post(
        url,
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": csrf, "Referer": "https://evil.example/page"},
    )
    assert resp_ref.status_code == 403

    # 5. Missing / wrong / non-ASCII CSRF token -> 403
    resp_csrf = client.post(
        url,
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": "wrong-token"},
    )
    assert resp_csrf.status_code == 403

    resp_non_ascii = client.post(
        url,
        json={"tx_id": "tx-xss-1", "verdict": "legit", "csrf_token": "tok-é"},
    )
    assert resp_non_ascii.status_code == 403

    # 6. Non-object JSON body -> 400
    resp_list = client.post(url, json=["bad"], headers={"X-SpendComb-CSRF": csrf})
    assert resp_list.status_code == 400

    # 7. Read-only extension config -> 403
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    ro_app, ro_slug = _build_app(ro_dir, ext_cfg="{'state_path': 'state.yaml', 'read_only': True}")
    ro_client = ro_app.test_client()
    ro_csrf = _extract_csrf(
        ro_client.get(f"/{ro_slug}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    resp_ro = ro_client.post(
        f"/{ro_slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": ro_csrf},
    )
    assert resp_ro.status_code == 403


def test_fava_extension_env_read_only_and_active_only_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, slug = _build_app(tmp_path, ext_cfg="{'state_path': 'state.yaml', 'active_only': True}")
    client = app.test_client()
    # Explicit ?active_only=0 must override extension active_only=True
    scan_all = client.get(
        f"/{slug}/extension/SpendCombExtension/scan?as_of=2028-01-01&active_only=0"
    )
    assert scan_all.status_code == 200
    assert len(scan_all.get_json()["subscriptions"]) == 1
    scan_active = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2028-01-01")
    assert scan_active.status_code == 200
    assert scan_active.get_json()["subscriptions"] == []

    monkeypatch.setenv("SPENDCOMB_READ_ONLY", "1")
    csrf = _extract_csrf(
        client.get(f"/{slug}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    resp = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": csrf},
    )
    assert resp.status_code == 403


def test_fava_cancel_verdict_resolves_tracked_subscription(tmp_path: Path) -> None:
    app, slug = _build_app(tmp_path)
    client = app.test_client()
    csrf = _extract_csrf(
        client.get(f"/{slug}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    headers = {"X-SpendComb-CSRF": csrf}
    scan_data = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10").get_json()
    hike = next(f for f in scan_data["findings"] if f["rule_id"] == "price_hike")
    # Create tracked subscription with expected refund first
    client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "streamco",
            "merchant_match": "streamco",
            "account": "Liabilities:Card",
            "currency": "USD",
            "expected_amount": "18.99",
            "due_by": "2026-12-01",
            "cadence": "monthly",
        },
        headers=headers,
    )
    # Cancel without explicit subscription_slug resolves streamco server-side
    resp = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": hike["tx_id"], "verdict": "cancel", "reviewed_at": "2026-11-10"},
        headers=headers,
    )
    assert resp.status_code == 200
    store = StateStore.load(tmp_path / "state.yaml")
    sub = store.subscriptions["streamco"]
    assert sub.status == "canceled"
    assert sub.expected_refund == Decimal("18.99")


def test_fava_extension_shares_csrf_token_across_workers(tmp_path: Path) -> None:
    app1, slug1 = _build_app(tmp_path)
    app2 = create_app([tmp_path / "main.bean"], load=True)
    app2.config["TESTING"] = True
    csrf1 = _extract_csrf(
        app1.test_client().get(f"/{slug1}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    csrf2 = _extract_csrf(
        app2.test_client().get(f"/{slug1}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    assert csrf1 == csrf2
    resp = app2.test_client().post(
        f"/{slug1}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "ignore", "reviewed_at": "2026-11-10"},
        headers={"X-SpendComb-CSRF": csrf1},
    )
    assert resp.status_code == 200


def test_fava_extension_verdict_and_refund_roundtrip(tmp_path: Path) -> None:
    app, slug = _build_app(tmp_path)
    client = app.test_client()
    csrf = _extract_csrf(
        client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-11-10").get_data(as_text=True)
    )
    headers = {"X-SpendComb-CSRF": csrf, "Origin": "http://localhost"}

    # Invalid verdict payload -> 400
    bad_v = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "bogus"},
        headers=headers,
    )
    assert bad_v.status_code == 400

    # Valid fraud verdict writes state.yaml + annotates Beancount + reloads Fava
    ok_v = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={
            "tx_id": "tx-xss-1",
            "verdict": "fraud",
            "reviewed_at": "2026-11-10",
            "note": "Test flag",
        },
        headers=headers,
    )
    assert ok_v.status_code == 200
    assert ok_v.get_json() == {
        "ok": True,
        "tx_id": "tx-xss-1",
        "verdict": "fraud",
        "beancount_updated": True,
        "beancount_status": "updated",
    }
    bean_text = (tmp_path / "main.bean").read_text(encoding="utf-8")
    assert "#anomaly" in bean_text
    assert 'spendcomb_verdict: "fraud"' in bean_text
    store = StateStore.load(tmp_path / "state.yaml")
    rec = store.verdicts["tx-xss-1"]
    assert rec.verdict == "fraud"
    assert rec.merchant_key == "alertco"
    assert rec.fingerprint == tx_fingerprint(
        "Liabilities:Card",
        "USD",
        datetime.date(2026, 11, 5),
        Decimal("499.00"),
        "alertco",
    )

    # Refund set + invalid + clear
    bad_r = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={"action": "unknown", "slug": "streamco"},
        headers=headers,
    )
    assert bad_r.status_code == 400

    set_r = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "streamco",
            "account": "Liabilities:Card",
            "currency": "USD",
            "expected_amount": "18.99",
            "due_by": "2026-12-01",
            "cadence": "monthly",
        },
        headers=headers,
    )
    assert set_r.status_code == 200
    assert set_r.get_json() == {"ok": True, "action": "set", "slug": "streamco"}
    missing_acct = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "noacct",
            "expected_amount": "9.99",
            "due_by": "2026-12-01",
        },
        headers=headers,
    )
    assert missing_acct.status_code == 400
    missing_cur = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "nocur",
            "account": "Liabilities:Card",
            "expected_amount": "9.99",
            "due_by": "2026-12-01",
        },
        headers=headers,
    )
    assert missing_cur.status_code == 400
    regex_slug = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "stream[bad(regex",
            "account": "Liabilities:Card",
            "currency": "USD",
            "expected_amount": "5.00",
            "due_by": "2026-10-01",
        },
        headers=headers,
    )
    assert regex_slug.status_code == 200
    assert (
        client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10").status_code == 200
    )
    bad_regex = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "badre",
            "merchant_match": "[unclosed",
            "account": "Liabilities:Card",
            "currency": "USD",
            "expected_amount": "5.00",
            "due_by": "2026-10-01",
        },
        headers=headers,
    )
    assert bad_regex.status_code == 400
    html_after = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-11-10").get_data(
        as_text=True
    )
    assert "Expected Refunds" in html_after
    assert "streamco" in html_after

    clear_r = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={"action": "clear", "slug": "streamco", "cleared_at": "2026-11-15"},
        headers=headers,
    )
    assert clear_r.status_code == 200
    store2 = StateStore.load(tmp_path / "state.yaml")
    assert store2.subscriptions["streamco"].refund_cleared_at is not None


def test_fava_extension_helpers_reject_bad_inputs(tmp_path: Path) -> None:
    assert _parse_extension_options(None) == {}
    with pytest.raises(ConfigurationError):
        _parse_extension_options(["not-a-dict"])
    with pytest.raises(UnsafeEndpointError):
        _resolve_confined_option(tmp_path, "../escape.yaml", "state.yaml")
    with pytest.raises(UnsafeEndpointError):
        _resolve_confined_option(tmp_path, "bad\x00.yaml", "state.yaml")
    with pytest.raises(ConfigurationError):
        _parse_decimal("-5", "expected_amount")
    with pytest.raises(ConfigurationError):
        _parse_decimal(True, "expected_amount")
    with pytest.raises(ConfigurationError):
        _parse_decimal("NaN", "expected_amount")
    with pytest.raises(ConfigurationError):
        _parse_decimal("abc", "expected_amount")
