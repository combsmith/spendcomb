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

    # 7. Read-only extension config -> 403 and no live CSRF token or dotfiles created
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    ro_app, ro_slug = _build_app(ro_dir, ext_cfg="{'state_path': 'state.yaml', 'read_only': True}")
    ro_client = ro_app.test_client()
    ro_html = ro_client.get(f"/{ro_slug}/extension/SpendCombExtension/").get_data(as_text=True)
    ro_match = re.search(r'data-csrf="([^"]*)"', ro_html)
    assert ro_match is not None and ro_match.group(1) == ""
    assert not (ro_dir / ".state.yaml.csrf").exists()
    assert not (ro_dir / ".state.yaml.lock").exists()
    resp_ro = ro_client.post(
        f"/{ro_slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": "ignored"},
    )
    assert resp_ro.status_code == 403

    # 8. Flask READ_ONLY on an unwritable 0o500 directory creates no dotfiles
    mount_dir = tmp_path / "ro_mount"
    mount_dir.mkdir()
    mount_bean = mount_dir / "main.bean"
    mount_bean.write_text(
        _LEDGER_TEMPLATE.format(ext_cfg="{'state_path': 'state.yaml'}"), encoding="utf-8"
    )
    mount_dir.chmod(0o500)
    try:
        mount_app = create_app([mount_bean], load=True)
        mount_app.config["TESTING"] = True
        mount_app.config["READ_ONLY"] = True
        mount_client = mount_app.test_client()
        mount_root = mount_client.get("/", follow_redirects=False)
        mount_slug = (
            mount_root.headers["Location"].strip("/").split("/")[0]
            if mount_root.status_code == 302
            else "spendcomb-test"
        )
        mount_html = mount_client.get(f"/{mount_slug}/extension/SpendCombExtension/").get_data(
            as_text=True
        )
        assert 'data-csrf=""' in mount_html
        assert not (mount_dir / ".state.yaml.csrf").exists()
        assert not (mount_dir / ".state.yaml.lock").exists()
    finally:
        mount_dir.chmod(0o700)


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
    html = client.get(f"/{slug}/extension/SpendCombExtension/").get_data(as_text=True)
    assert 'data-csrf=""' in html
    resp = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "tx-xss-1", "verdict": "legit"},
        headers={"X-SpendComb-CSRF": "ignored"},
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


def test_fava_issue54_hardening_regressions(tmp_path: Path) -> None:
    from spendcomb.models import SubscriptionRule

    ledger_text = """option "title" "SpendComb Issue54"
option "operating_currency" "USD"

2026-01-01 custom "fava-extension" "spendcomb.fava" "{'state_path': 'state.yaml'}"

2026-01-01 open Liabilities:Card USD
2026-01-01 open Liabilities:Dormant USD
2026-01-01 open Expenses:Shopping USD
2026-01-01 open Expenses:Software USD

2026-06-01 * "DupShop" "Identical charge A"
  Expenses:Shopping      42.00 USD
  Liabilities:Card      -42.00 USD

2026-06-01 * "DupShop" "Identical charge B"
  Expenses:Shopping      42.00 USD
  Liabilities:Card      -42.00 USD

2026-01-10 * "QuietVendor" "Old charge"
  Expenses:Shopping      10.00 USD
  Liabilities:Dormant   -10.00 USD

2026-10-15 * "WakeVendor" "After dormancy"
  Expenses:Shopping      25.00 USD
  Liabilities:Dormant   -25.00 USD

2026-11-01 * "StreamCo" "Post-cancel charge"
  Expenses:Software      18.99 USD
  Liabilities:Card      -18.99 USD
"""
    bean = tmp_path / "main.bean"
    bean.write_text(ledger_text, encoding="utf-8")
    app = create_app([bean], load=True)
    app.config["TESTING"] = True
    client = app.test_client()
    root_resp = client.get("/", follow_redirects=False)
    slug = (
        root_resp.headers["Location"].strip("/").split("/")[0]
        if root_resp.status_code == 302
        else "spendcomb-issue54"
    )

    # 1. GET /scan omits full host state_path and exposes state_name
    scan_json = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10").get_json()
    assert "state_path" not in scan_json
    assert scan_json["state_name"] == "state.yaml"

    csrf = _extract_csrf(
        client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-11-10").get_data(as_text=True)
    )
    headers = {"X-SpendComb-CSRF": csrf}

    # 2. Whitespace-only due_by is rejected with 400
    bad_due = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "streamco",
            "account": "Liabilities:Card",
            "currency": "USD",
            "expected_amount": "18.99",
            "due_by": "   ",
        },
        headers=headers,
    )
    assert bad_due.status_code == 400

    # 3. Unknown tx_id -> 404 and does not create state.yaml
    missing = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "nonexistent-id", "verdict": "legit"},
        headers=headers,
    )
    assert missing.status_code == 404
    assert not (tmp_path / "state.yaml").exists()

    # 4. Ambiguous stale tx_id + duplicate fingerprint -> 409 and no state.yaml write
    dup_fp = tx_fingerprint(
        "Liabilities:Card", "USD", datetime.date(2026, 6, 1), Decimal("42.00"), "dupshop"
    )
    amb = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "stale-dup-id", "fingerprint": dup_fp, "verdict": "legit"},
        headers=headers,
    )
    assert amb.status_code == 409
    assert not (tmp_path / "state.yaml").exists()

    # 5. Stale tx_id recovers for dormant_account (merchant_key=None) and zombie_renewal slug alias
    seed = StateStore(
        subscriptions={
            "old-stream-alias": SubscriptionRule(
                slug="old-stream-alias",
                merchant_match="streamco",
                account="Liabilities:Card",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("18.99"),
                status="canceled",
                canceled_at=datetime.date(2026, 10, 1),
            )
        }
    )
    seed.save(tmp_path / "state.yaml")
    scan2 = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10").get_json()
    dormant_f = next(f for f in scan2["findings"] if f["rule_id"] == "dormant_account")
    zombie_f = next(f for f in scan2["findings"] if f["rule_id"] == "zombie_renewal")

    r_dorm = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={
            "tx_id": "stale-dormant-id",
            "fingerprint": dormant_f["fingerprint"],
            "verdict": "legit",
            "reviewed_at": "2026-11-10",
        },
        headers=headers,
    )
    assert r_dorm.status_code == 200
    assert r_dorm.get_json()["tx_id"] == dormant_f["tx_id"]

    r_zomb = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={
            "tx_id": "stale-zombie-id",
            "fingerprint": zombie_f["fingerprint"],
            "verdict": "ignore",
            "reviewed_at": "2026-11-10",
        },
        headers=headers,
    )
    assert r_zomb.status_code == 200
    # Prior dormant verdict inserted metadata above StreamCo, shifting its line-hashed tx_id.
    shifted_zomb_id = r_zomb.get_json()["tx_id"]
    assert shifted_zomb_id != zombie_f["tx_id"]

    store_after = StateStore.load(tmp_path / "state.yaml")
    assert store_after.verdicts[shifted_zomb_id].fingerprint == tx_fingerprint(
        "Liabilities:Card", "USD", datetime.date(2026, 11, 1), Decimal("18.99"), "streamco"
    )
    scan3 = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-11-10").get_json()
    assert not any(f["rule_id"] in ("dormant_account", "zombie_renewal") for f in scan3["findings"])

    # 6. JS client guards non-JSON responses and disables controls across root until reload
    js_src = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "spendcomb"
        / "fava"
        / "SpendCombExtension.js"
    ).read_text(encoding="utf-8")
    assert "try {" in js_src and "resp.json()" in js_src
    assert "let reloading = false;" in js_src
    assert "if (!reloading)" in js_src
    assert "button[data-refund-clear]" in js_src

    # 7. Non-string / null tx_id -> 400 (not 404)
    null_tx = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": None, "verdict": "legit"},
        headers=headers,
    )
    assert null_tx.status_code == 400

    # 8. Cancel verdict with caller-supplied rule slug merchant_key still matches canonical sub
    cancel_dir = tmp_path / "cancel_alias"
    cancel_dir.mkdir()
    c_bean = cancel_dir / "main.bean"
    c_bean.write_text(
        """option "title" "Cancel Alias"
option "operating_currency" "USD"
2026-01-01 custom "fava-extension" "spendcomb.fava" "{'state_path': 'state.yaml'}"
2026-01-01 open Liabilities:Card USD
2026-01-01 open Expenses:Software USD
2026-11-01 * "StreamCo" "Renewal"
  spendcomb_id: "tx-stream-1"
  Expenses:Software  18.99 USD
  Liabilities:Card  -18.99 USD
""",
        encoding="utf-8",
    )
    StateStore(
        subscriptions={
            "stream-alias": SubscriptionRule(
                slug="stream-alias",
                merchant_match="streamco",
                account="Liabilities:Card",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("18.99"),
                status="cancel_pending",
            )
        }
    ).save(cancel_dir / "state.yaml")
    c_app = create_app([c_bean], load=True)
    c_app.config["TESTING"] = True
    c_client = c_app.test_client()
    c_root = c_client.get("/", follow_redirects=False)
    c_slug = (
        c_root.headers["Location"].strip("/").split("/")[0]
        if c_root.status_code == 302
        else "cancel-alias"
    )
    c_csrf = _extract_csrf(
        c_client.get(f"/{c_slug}/extension/SpendCombExtension/").get_data(as_text=True)
    )
    r_cancel = c_client.post(
        f"/{c_slug}/extension/SpendCombExtension/verdict",
        json={
            "tx_id": "tx-stream-1",
            "verdict": "cancel",
            "merchant_key": "stream-alias",
            "reviewed_at": "2026-11-10",
        },
        headers={"X-SpendComb-CSRF": c_csrf},
    )
    assert r_cancel.status_code == 200
    c_store = StateStore.load(cancel_dir / "state.yaml")
    assert c_store.subscriptions["stream-alias"].status == "canceled"
    assert c_store.verdicts["tx-stream-1"].merchant_key == "streamco"


def test_fava_verdict_flag_transactions_default_and_true(tmp_path: Path) -> None:
    from spendcomb.adapters import BeancountAdapter

    for flag_val in (False, True):
        sub = tmp_path / f"flag_{flag_val}"
        sub.mkdir()
        bean = sub / "main.bean"
        cfg = sub / "spendcomb.yaml"
        cfg.write_text(f"flag_transactions: {'true' if flag_val else 'false'}\n", encoding="utf-8")
        bean.write_text(
            'option "title" "Flag Test"\n'
            'option "operating_currency" "USD"\n'
            '2026-01-01 custom "fava-extension" "spendcomb.fava" '
            "\"{'state_path': 'state.yaml', 'config_path': 'spendcomb.yaml', "
            "'write_beancount': True}\"\n"
            "2026-01-01 open Liabilities:Card USD\n"
            "2026-01-01 open Expenses:Shopping USD\n"
            '2026-11-05 * "AlertCo" "Charge"\n'
            '  spendcomb_id: "tx-flag-1"\n'
            "  Expenses:Shopping   50.00 USD\n"
            "  Liabilities:Card   -50.00 USD\n",
            encoding="utf-8",
        )
        app = create_app([bean], load=True)
        app.config["TESTING"] = True
        client = app.test_client()
        root = client.get("/", follow_redirects=False)
        slug = (
            root.headers["Location"].strip("/").split("/")[0]
            if root.status_code == 302
            else "flag-test"
        )
        csrf = _extract_csrf(
            client.get(f"/{slug}/extension/SpendCombExtension/").get_data(as_text=True)
        )
        resp = client.post(
            f"/{slug}/extension/SpendCombExtension/verdict",
            json={"tx_id": "tx-flag-1", "verdict": "fraud", "reviewed_at": "2026-11-10"},
            headers={"X-SpendComb-CSRF": csrf},
        )
        assert resp.status_code == 200
        text = bean.read_text(encoding="utf-8")
        assert 'spendcomb_status: "reviewed"' in text
        assert 'spendcomb_tagged: "anomaly"' in text
        if flag_val:
            assert '2026-11-05 ! "AlertCo" "Charge" #anomaly' in text
            assert 'spendcomb_flagged: "true"' in text
            assert BeancountAdapter(bean, flag_transactions=True).load_transactions()[0].status == (
                "posted"
            )
        else:
            assert '2026-11-05 * "AlertCo" "Charge" #anomaly' in text
            assert "spendcomb_flagged" not in text


def test_fava_merges_subscriptions_bean_and_surfaces_conflict(tmp_path: Path) -> None:
    from fava.application import create_app

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean.write_text(
        'option "title" "merge-test"\n'
        'option "operating_currency" "USD"\n'
        '2026-01-01 custom "fava-extension" "spendcomb.fava" '
        "\"{'state_path': 'state.yaml', 'read_only': True}\"\n"
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-10 * "StreamCo" "Monthly"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n",
        encoding="utf-8",
    )
    subs.write_text(
        '2026-11-01 custom "spendcomb-subscription" "streamco" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "canceled"\n'
        "  canceled_at: 2026-11-15\n",
        encoding="utf-8",
    )
    app = create_app([bean], load=True)
    app.config["TESTING"] = True
    client = app.test_client()
    root = client.get("/", follow_redirects=False)
    slug = (
        root.headers["Location"].strip("/").split("/")[0]
        if root.status_code == 302
        else "merge-test"
    )
    scan_ok = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-12-15")
    assert scan_ok.status_code == 200
    assert any(f["rule_id"] == "zombie_renewal" for f in scan_ok.get_json()["findings"])
    assert not state.exists()

    # Conflicting state.yaml surfaces safely in both dashboard HTML and scan JSON endpoint.
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: streamco\n"
        "    merchant_match: streamco\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    status: active\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    html = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-12-15").get_data(
        as_text=True
    )
    import re as _re

    alert_match = _re.search(r'role="alert">(.*?)</div>', html, _re.DOTALL)
    assert alert_match is not None
    alert_text = alert_match.group(1)
    assert "streamco" in alert_text and "status" in alert_text
    assert "state.yaml" in alert_text and "subscriptions.bean:1" in alert_text
    assert str(tmp_path) not in alert_text
    scan_err = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-12-15")
    assert scan_err.status_code == 400
    err_msg = scan_err.get_json()["error"]
    assert "streamco" in err_msg and "subscriptions.bean:1" in err_msg
    assert str(tmp_path) not in err_msg

    # XSS check: HTML special characters in slug are auto-escaped by Jinja2.
    subs.write_text(
        '2026-11-01 custom "spendcomb-subscription" "<img src=x onerror=alert(1)>" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "canceled"\n',
        encoding="utf-8",
    )
    state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: '<img src=x onerror=alert(1)>'\n"
        "    merchant_match: xss\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '14.99'\n"
        "    status: active\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    xss_html = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-12-15").get_data(
        as_text=True
    )
    assert "<img src=x onerror=alert(1)>" not in xss_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in xss_html
    assert "spendcomb-alert" in xss_html

    # Codex PRRT_kwDOWfeIgs7JA8di + Story #45: Clear button is withheld when write_beancount=False
    # and enabled (and clears subscriptions.bean) when write_beancount=True.
    wr_dir = tmp_path / "wr_bean_ref"
    wr_dir.mkdir()
    wr_bean = wr_dir / "main.bean"
    wr_subs = wr_dir / "subscriptions.bean"
    wr_state = wr_dir / "state.yaml"
    wr_bean.write_text(
        'option "title" "wr-ref"\n'
        'option "operating_currency" "USD"\n'
        '2026-01-01 custom "fava-extension" "spendcomb.fava" '
        "\"{'state_path': 'state.yaml', 'read_only': False, 'write_beancount': False}\"\n"
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-10 * "BeanRef" "Monthly"\n'
        '  spendcomb_id: "BR-1"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n",
        encoding="utf-8",
    )
    wr_subs_orig = (
        '2026-11-01 custom "spendcomb-subscription" "bean-only-ref" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        "  expected_refund: 14.99 USD\n"
        "  refund_due_by: 2026-12-01\n"
        '2026-11-01 custom "spendcomb-subscription" "dual-ref" 10.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        "  expected_refund: 10.00 USD\n"
        "  refund_due_by: 2026-12-02\n"
    )
    wr_state.write_text(
        "version: 1\n"
        "subscriptions:\n"
        "  - slug: dual-ref\n"
        "    merchant_match: dual-ref\n"
        "    account: Liabilities:CardA\n"
        "    currency: USD\n"
        "    cadence: monthly\n"
        "    expected_amount: '10.00'\n"
        "    status: active\n"
        "    expected_refund: '10.00'\n"
        "    refund_due_by: '2026-12-02'\n"
        "verdicts: []\n",
        encoding="utf-8",
    )
    wr_subs.write_text(wr_subs_orig, encoding="utf-8")
    wr_app = create_app([wr_bean], load=True)
    wr_app.config["TESTING"] = True
    wr_client = wr_app.test_client()
    wr_root = wr_client.get("/", follow_redirects=False)
    wr_slug = (
        wr_root.headers["Location"].strip("/").split("/")[0]
        if wr_root.status_code == 302
        else "wr-ref"
    )
    wr_html = wr_client.get(f"/{wr_slug}/extension/SpendCombExtension/?as_of=2026-12-15").get_data(
        as_text=True
    )
    assert "bean-only-ref" in wr_html
    assert 'data-refund-clear="bean-only-ref"' not in wr_html
    assert 'data-refund-clear="dual-ref"' not in wr_html
    wr_csrf = _extract_csrf(wr_html)
    # write_beancount=False refuses clear and cancel on subscriptions.bean rule (AC #8).
    refused_clr = wr_client.post(
        f"/{wr_slug}/extension/SpendCombExtension/refund",
        json={"action": "clear", "slug": "bean-only-ref", "cleared_at": "2026-12-12"},
        headers={"X-SpendComb-CSRF": wr_csrf},
    )
    assert refused_clr.status_code == 400
    assert "write_beancount" in refused_clr.get_json()["error"]
    refused_cancel = wr_client.post(
        f"/{wr_slug}/extension/SpendCombExtension/verdict",
        json={
            "tx_id": "BR-1",
            "verdict": "cancel",
            "subscription_slug": "bean-only-ref",
            "reviewed_at": "2026-12-05",
        },
        headers={"X-SpendComb-CSRF": wr_csrf},
    )
    assert refused_cancel.status_code == 400
    assert "write_beancount" in refused_cancel.get_json()["error"]
    assert wr_subs.read_text(encoding="utf-8") == wr_subs_orig
    assert "refund_cleared_at" not in wr_state.read_text(encoding="utf-8")


def test_fava_writes_cancel_and_refund_to_subscriptions_bean(tmp_path: Path) -> None:
    from fava.application import create_app

    from spendcomb.state import StateStore

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean.write_text(
        'option "title" "wb-45"\n'
        'option "operating_currency" "USD"\n'
        '2026-01-01 custom "fava-extension" "spendcomb.fava" '
        "\"{'state_path': 'state.yaml', 'read_only': False, 'write_beancount': True}\"\n"
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-10 * "StreamCo" "Monthly"\n'
        '  spendcomb_id: "SC-1"\n'
        "  Expenses:Media  14.99 USD\n"
        "  Liabilities:CardA  -14.99 USD\n",
        encoding="utf-8",
    )
    subs.write_text(
        '2026-11-01 custom "spendcomb-subscription" "streamco" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        "  expected_refund: 14.99 USD\n"
        "  refund_due_by: 2026-12-01\n",
        encoding="utf-8",
    )
    app = create_app([bean], load=True)
    app.config["TESTING"] = True
    client = app.test_client()
    root = client.get("/", follow_redirects=False)
    slug = root.headers["Location"].strip("/").split("/")[0] if root.status_code == 302 else "wb-45"
    html = client.get(f"/{slug}/extension/SpendCombExtension/?as_of=2026-12-15").get_data(
        as_text=True
    )
    assert 'data-refund-clear="streamco"' in html
    csrf = _extract_csrf(html)

    # Cancel matches merged rule (omitting subscription_slug!), keeps refund lines untouched,
    # and does NOT copy streamco into state.yaml.
    c_resp = client.post(
        f"/{slug}/extension/SpendCombExtension/verdict",
        json={"tx_id": "SC-1", "verdict": "cancel", "reviewed_at": "2026-11-20"},
        headers={"X-SpendComb-CSRF": csrf},
    )
    assert c_resp.status_code == 200
    subs_after_cancel = subs.read_text(encoding="utf-8")
    assert 'status: "canceled"' in subs_after_cancel
    assert "canceled_at: 2026-11-20" in subs_after_cancel
    assert "expected_refund: 14.99 USD\n" in subs_after_cancel
    assert "refund_due_by: 2026-12-01\n" in subs_after_cancel
    assert StateStore.load(state).subscriptions == {}

    # Next scan reports refund_overdue (AC #9) and no conflict.
    s_resp = client.get(f"/{slug}/extension/SpendCombExtension/scan?as_of=2026-12-15")
    assert s_resp.status_code == 200
    assert any(f["rule_id"] == "refund_overdue" for f in s_resp.get_json()["findings"])

    # Clear button endpoint updates subscriptions.bean directly.
    clr_resp = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={"action": "clear", "slug": "streamco", "cleared_at": "2026-12-12"},
        headers={"X-SpendComb-CSRF": csrf},
    )
    assert clr_resp.status_code == 200
    assert "refund_cleared_at: 2026-12-12" in subs.read_text(encoding="utf-8")

    # New refund rule appends to subscriptions.bean when it exists (not state.yaml).
    new_resp = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "brand-new",
            "account": "Liabilities:CardA",
            "currency": "USD",
            "expected_amount": "9.99",
            "due_by": "2026-12-25",
            "requested_at": "2026-12-05",
        },
        headers={"X-SpendComb-CSRF": csrf},
    )
    assert new_resp.status_code == 200
    assert 'custom "spendcomb-subscription" "brand-new"' in subs.read_text(encoding="utf-8")
    assert "brand-new" not in StateStore.load(state).subscriptions

    # Regression (PRRT_kwDOWfeIgs7JBKFm / PRRT_kwDOWfeIgs7JBKzn): updating an existing slug
    # omits account and currency and succeeds.
    upd_resp = client.post(
        f"/{slug}/extension/SpendCombExtension/refund",
        json={
            "action": "set",
            "slug": "streamco",
            "expected_amount": "7.50",
            "due_by": "2026-12-29",
        },
        headers={"X-SpendComb-CSRF": csrf},
    )
    assert upd_resp.status_code == 200
    assert "expected_refund: 7.50 USD" in subs.read_text(encoding="utf-8")
    assert "refund_due_by: 2026-12-29" in subs.read_text(encoding="utf-8")
