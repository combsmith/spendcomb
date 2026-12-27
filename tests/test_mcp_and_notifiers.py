"""Tests for Ring 3 notifiers (Webhook, Home Assistant) and optional MCP server."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import json
import urllib.error
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from spendcomb import mcp_server
from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.models import Finding
from spendcomb.notifiers import HomeAssistantNotifier, WebhookNotifier
from spendcomb.notifiers.webhook import sign_payload
from spendcomb.state import StateStore


class _FakeResponse:
    def __init__(self, status: int = 200, body: bytes = b"{}") -> None:
        self.status = status
        self._buf = BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, status: int = 200, raise_http: bool = False) -> None:
        self.status = status
        self.raise_http = raise_http
        self.requests: list[Any] = []

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResponse:
        self.requests.append(req)
        if self.raise_http:
            raise urllib.error.HTTPError(req.full_url, 503, "unavailable", {}, BytesIO(b""))  # type: ignore[arg-type]
        return _FakeResponse(status=self.status)


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            rule_id="ml_ecod_outlier",
            severity="low",
            title="Low outlier",
            detail="Low detail",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("25.00"),
            event_date=datetime.date(2026, 11, 1),
            tx_id="tx-low",
            merchant_key="shop",
        ),
        Finding(
            rule_id="price_hike",
            severity="medium",
            title="Price hike",
            detail="Medium detail",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("18.99"),
            event_date=datetime.date(2026, 11, 2),
            tx_id="tx-med",
            merchant_key="streamco",
        ),
        Finding(
            rule_id="zombie_renewal",
            severity="high",
            title="Zombie charge\x1b[31m!",
            detail="High detail",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("19.99"),
            event_date=datetime.date(2026, 11, 3),
            tx_id="tx-high",
            merchant_key="oldsub",
        ),
    ]


def test_webhook_notifier_hmac_filter_dedup_and_ssrf() -> None:
    with pytest.raises(UnsafeEndpointError):
        WebhookNotifier("http://127.0.0.1:8080/hook", allow_local_targets=False)

    opener = _FakeOpener(status=200)
    test_key = "test-hmac-" + "key-material"
    notifier = WebhookNotifier(
        "http://127.0.0.1:8080/hook",
        secret=test_key,
        allow_local_targets=True,
        min_severity="medium",
    )
    findings = _sample_findings()
    with (
        patch(
            "spendcomb.notifiers.webhook.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        sent = notifier.notify(findings)
        assert sent == 2
        assert len(opener.requests) == 1
        req = opener.requests[0]
        raw_body = req.data
        expected_sig = (
            "sha256=" + hmac.new(test_key.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        )
        assert req.get_header("X-spendcomb-signature") == expected_sig
        assert sign_payload(raw_body, test_key) == expected_sig
        decoded = json.loads(raw_body.decode("utf-8"))
        assert decoded["count"] == 2
        assert "Software Utility Only" in decoded["disclaimer"]
        import re

        for item in decoded["findings"]:
            assert re.fullmatch(r"[0-9a-f]{24}", item["fingerprint"])

        # Duplicate batch sends zero HTTP requests
        assert notifier.notify(findings) == 0
        assert len(opener.requests) == 1

    # Non-2xx failure must NOT mark fingerprints as seen
    seen: set[str] = set()
    fail_notifier = WebhookNotifier(
        "http://127.0.0.1:8080/hook",
        allow_local_targets=True,
        min_severity="high",
        seen_fingerprints=seen,
    )
    with (
        patch(
            "spendcomb.notifiers.webhook.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.webhook.build_safe_opener",
            return_value=_FakeOpener(raise_http=True),
        ),
    ):
        assert fail_notifier.notify(findings) == 0
    assert seen == set()


def test_home_assistant_notifier_guards_and_send() -> None:
    with pytest.raises(UnsafeEndpointError):
        HomeAssistantNotifier("http://127.0.0.1:8123", "tok")
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123", "tok", service="bad/service")
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123", "tok", service="mobile_app\n")
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123", "tok\nInjected: 1")
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123?foo=1", "tok", allow_local_targets=True)
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123#frag", "tok", allow_local_targets=True)
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123?", "tok", allow_local_targets=True)
    with pytest.raises(ConfigurationError):
        HomeAssistantNotifier("http://127.0.0.1:8123#", "tok", allow_local_targets=True)

    opener = _FakeOpener(status=200)
    notifier = HomeAssistantNotifier(
        "http://127.0.0.1:8123",
        "ha-token",
        service="mobile_app_phone",
        allow_local_targets=True,
        min_severity="high",
    )
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ) as mock_pin,
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=opener,
        ) as mock_opener,
    ):
        assert notifier.notify(_sample_findings()) == 1
        mock_pin.assert_called_once()
        assert mock_opener.call_args.kwargs["pinned_address"] == "127.0.0.1"
        req = opener.requests[0]
        assert req.full_url == "http://127.0.0.1:8123/api/services/notify/mobile_app_phone"
        assert req.get_header("Authorization") == "Bearer ha-token"
        payload = json.loads(req.data.decode("utf-8"))
        assert "\x1b" not in payload["message"]
        assert "Software Utility Only" in payload["message"]
        assert notifier.notify(_sample_findings()) == 0

    # persistent_notification delivers all 6 findings in chunks of 5 (no silent truncation)
    pn = HomeAssistantNotifier(
        "http://127.0.0.1:8123", "ha-token", allow_local_targets=True, min_severity="high"
    )
    six_high = [
        Finding(
            rule_id="zombie_renewal",
            severity="high",
            title=f"Alert {i}",
            detail="Detail",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("10.00"),
            event_date=datetime.date(2026, 11, i + 1),
            tx_id=f"tx-h-{i}",
            merchant_key=f"m{i}",
        )
        for i in range(6)
    ]
    pn_opener = _FakeOpener(status=200)
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=pn_opener),
    ):
        assert pn.notify(six_high) == 6
        assert len(pn_opener.requests) == 2
        assert (
            pn_opener.requests[0].full_url
            == "http://127.0.0.1:8123/api/services/persistent_notification/create"
        )
        body0 = json.loads(pn_opener.requests[0].data.decode("utf-8"))
        body1 = json.loads(pn_opener.requests[1].data.decode("utf-8"))
        assert body0["notification_id"].startswith("spendcomb_alerts_")
        assert body1["notification_id"].startswith("spendcomb_alerts_")
        assert body0["notification_id"] != body1["notification_id"]
        assert "Alert 4" in body0["message"]
        assert "Alert 5" in body1["message"]

    # Network URLError returns 0 without marking seen
    err_opener = _FakeOpener(raise_http=True)
    seen_ha: set[str] = set()
    pn_fail = HomeAssistantNotifier(
        "http://127.0.0.1:8123",
        "ha-token",
        allow_local_targets=True,
        min_severity="high",
        seen_fingerprints=seen_ha,
    )
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=err_opener),
    ):
        assert pn_fail.notify(six_high) == 0
    assert seen_ha == set()


def test_mcp_server_tools_and_write_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_file = tmp_path / "state.yaml"
    assert mcp_server.main(["--sandbox", "--check-only"]) == 0
    assert mcp_server.main(["--target", "../escape"]) == 1
    with pytest.raises(ConfigurationError):
        mcp_server.create_mcp_server(sandbox=True, fmt="bogus")

    ro_server = mcp_server.create_mcp_server(sandbox=True, state_path=state_file, allow_write=False)

    async def _exercise_ro() -> None:
        tools = await ro_server.list_tools()
        names = {t.name for t in tools}
        assert {
            "scan_summary",
            "list_subscriptions",
            "list_anomalies",
            "verify_refunds",
            "record_verdict",
        } <= names

        summary = await ro_server.call_tool("scan_summary", {})
        assert "Software Utility Only" in str(summary)
        bad_summary = await ro_server.call_tool("scan_summary", {"as_of": "not-a-date"})
        assert "Invalid scan request" in str(bad_summary)
        subs = await ro_server.call_tool("list_subscriptions", {})
        assert "subscriptions" in str(subs)
        bad_subs = await ro_server.call_tool("list_subscriptions", {"as_of": "not-a-date"})
        assert "Invalid scan request" in str(bad_subs)
        anoms = await ro_server.call_tool("list_anomalies", {"severity": "high"})
        assert "findings" in str(anoms)
        bad_sev = await ro_server.call_tool("list_anomalies", {"severity": "bogus"})
        assert "Invalid severity" in str(bad_sev)
        bad_anoms = await ro_server.call_tool("list_anomalies", {"as_of": "not-a-date"})
        assert "Invalid scan request" in str(bad_anoms)
        refunds = await ro_server.call_tool("verify_refunds", {})
        assert "overdue_refunds" in str(refunds)
        bad_refunds = await ro_server.call_tool("verify_refunds", {"as_of": "not-a-date"})
        assert "Invalid scan request" in str(bad_refunds)
        denied = await ro_server.call_tool("record_verdict", {"tx_id": "sbx-1", "verdict": "legit"})
        assert "read-only" in str(denied)

    asyncio.run(_exercise_ro())

    no_state_server = mcp_server.create_mcp_server(sandbox=True, state_path=None, allow_write=True)

    async def _exercise_no_state() -> None:
        bad_v = await no_state_server.call_tool("record_verdict", {"tx_id": "x", "verdict": "nope"})
        assert "Invalid tx_id or verdict" in str(bad_v)
        no_st = await no_state_server.call_tool(
            "record_verdict", {"tx_id": "sbx-1", "verdict": "legit"}
        )
        assert "No --state path" in str(no_st)

    asyncio.run(_exercise_no_state())

    from spendcomb.normalize import normalize_merchant
    from spendcomb.sandbox import sandbox_dataset
    from spendcomb.state import tx_fingerprint

    sbx_txs, _, _ = sandbox_dataset()
    first_tx = sbx_txs[0]
    first_fp = tx_fingerprint(
        first_tx.account,
        first_tx.currency,
        first_tx.posted_date,
        first_tx.amount,
        normalize_merchant(first_tx.payee, first_tx.narration, {}),
    )
    rw_server = mcp_server.create_mcp_server(sandbox=True, state_path=state_file, allow_write=True)

    async def _exercise_rw() -> None:
        # Unknown tx_id with no fingerprint must fail cleanly instead of saving garbage
        missing = await rw_server.call_tool(
            "record_verdict", {"tx_id": "does-not-exist", "verdict": "legit"}
        )
        assert "Transaction not found" in str(missing)

        # Stale tx_id recovered via canonical fingerprint
        res = await rw_server.call_tool(
            "record_verdict",
            {
                "tx_id": "stale-line-id",
                "fingerprint": first_fp,
                "verdict": "legit",
                "reviewed_at": "2026-11-10",
            },
        )
        assert "true" in str(res).lower()

        monkeypatch.setenv("SPENDCOMB_READ_ONLY", "1")
        blocked = await rw_server.call_tool(
            "record_verdict", {"tx_id": first_tx.tx_id, "verdict": "fraud"}
        )
        assert "read-only" in str(blocked)

    asyncio.run(_exercise_rw())
    store = StateStore.load(state_file)
    assert store.verdicts[first_tx.tx_id].verdict == "legit"
    assert "does-not-exist" not in store.verdicts


def test_mcp_server_beancount_target_writeback(tmp_path: Path) -> None:
    src_bean = Path(__file__).resolve().parent.parent / "examples" / "household.bean"
    bean = tmp_path / "household.bean"
    bean.write_text(src_bean.read_text(encoding="utf-8"), encoding="utf-8")
    state_file = tmp_path / "bc-state.yaml"
    server = mcp_server.create_mcp_server(
        target_path=bean,
        state_path=state_file,
        allow_write=True,
    )

    async def _run() -> None:
        summary = await server.call_tool(
            "scan_summary", {"as_of": "2026-12-01", "lookback_days": 90, "active_only": True}
        )
        assert "true" in str(summary).lower()
        anoms = await server.call_tool("list_anomalies", {"severity": "low", "as_of": "2026-12-01"})
        text = str(anoms)
        assert "findings" in text
        # Extract first tx_id directly via Beancount adapter for deterministic annotation
        from spendcomb.adapters import BeancountAdapter

        txs = BeancountAdapter(bean).load_transactions()
        target_tx = txs[0]
        res = await server.call_tool(
            "record_verdict",
            {
                "tx_id": target_tx.tx_id,
                "verdict": "fraud",
                "reviewed_at": "2026-12-01",
                "note": "MCP flag test",
            },
        )
        assert "true" in str(res).lower()

    asyncio.run(_run())
    assert "#anomaly" in bean.read_text(encoding="utf-8")
    assert StateStore.load(state_file).verdicts


def test_notifiers_issue54_regressions() -> None:
    import http.client

    # 1. Invalid / non-finite / bool / non-numeric timeouts raise ConfigurationError on both
    for bad_timeout in (0, -1, float("nan"), float("inf"), float("-inf"), True, False, "abc", None):
        with pytest.raises(ConfigurationError):
            WebhookNotifier(
                "http://127.0.0.1:8080/hook",
                allow_local_targets=True,
                timeout=bad_timeout,  # type: ignore[arg-type]
            )
        with pytest.raises(ConfigurationError):
            HomeAssistantNotifier(
                "http://127.0.0.1:8123",
                "tok",
                allow_local_targets=True,
                timeout=bad_timeout,  # type: ignore[arg-type]
            )

    # 2. Multi-rule findings on the same tx_id are both delivered (no dedup collision)
    same_tx = [
        Finding(
            rule_id="mad_outlier",
            severity="high",
            title="MAD outlier",
            detail="d1",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("200.00"),
            event_date=datetime.date(2026, 11, 5),
            tx_id="tx-same",
            merchant_key="shop",
        ),
        Finding(
            rule_id="first_time_high",
            severity="medium",
            title="First-time high",
            detail="d2",
            account="Liabilities:Card",
            currency="USD",
            amount=Decimal("200.00"),
            event_date=datetime.date(2026, 11, 5),
            tx_id="tx-same",
            merchant_key="shop",
        ),
    ]
    opener = _FakeOpener(status=200)
    wh = WebhookNotifier("http://127.0.0.1:8080/hook", allow_local_targets=True)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        assert wh.notify([]) == 0
        assert wh.notify(same_tx) == 2
        assert wh.notify(same_tx) == 0

    # 3. RemoteDisconnected / OSError before status returns 0 without marking seen
    class _PreStatusFailOpener:
        def open(self, req: Any, timeout: float = 10.0) -> Any:
            raise http.client.RemoteDisconnected("closed early")

    seen_fail: set[str] = set()
    wh_fail = WebhookNotifier(
        "http://127.0.0.1:8080/hook", allow_local_targets=True, seen_fingerprints=seen_fail
    )
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="127.0.0.1"),
        patch(
            "spendcomb.notifiers.webhook.build_safe_opener",
            return_value=_PreStatusFailOpener(),
        ),
    ):
        assert wh_fail.notify(same_tx) == 0
    assert seen_fail == set()

    # 4. Post-2xx drain OSError/TimeoutError still records seen and returns count
    class _PostStatusFailResp(_FakeResponse):
        def read(self, size: int = -1) -> bytes:
            raise TimeoutError("slow drain")

    class _PostStatusOpener:
        def open(self, req: Any, timeout: float = 10.0) -> _PostStatusFailResp:
            return _PostStatusFailResp(status=200)

    seen_ok: set[str] = set()
    ha_ok = HomeAssistantNotifier(
        "http://127.0.0.1:8123",
        "tok",
        allow_local_targets=True,
        min_severity="medium",
        seen_fingerprints=seen_ok,
    )
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_PostStatusOpener(),
        ),
    ):
        assert ha_ok.notify(same_tx) == 2
        assert ha_ok.notify(same_tx) == 0
    assert len(seen_ok) == 2

    # 5. Post-2xx InputLimitError on oversized body still records seen
    big_resp = _FakeResponse(status=200, body=b"x" * 70000)

    class _BigBodyOpener:
        def open(self, req: Any, timeout: float = 10.0) -> _FakeResponse:
            return big_resp

    seen_big: set[str] = set()
    wh_big = WebhookNotifier(
        "http://127.0.0.1:8080/hook", allow_local_targets=True, seen_fingerprints=seen_big
    )
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=_BigBodyOpener()),
    ):
        assert wh_big.notify(same_tx) == 2
    assert len(seen_big) == 2


def test_mcp_issue54_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from spendcomb.state import tx_fingerprint

    # 1. SPENDCOMB_SANDBOX=1 enables sandbox mode without --sandbox
    monkeypatch.setenv("SPENDCOMB_SANDBOX", "1")
    sbx_srv = mcp_server.create_mcp_server()

    async def _check_sbx() -> None:
        out = await sbx_srv.call_tool("scan_summary", {})
        payload = json.loads(out.content[0].text)
        assert payload["ok"] is True
        assert payload["transactions_scanned"] > 0

    asyncio.run(_check_sbx())
    monkeypatch.delenv("SPENDCOMB_SANDBOX", raising=False)

    # 1b. _persist_verdict ignores removed_ids and keeps canonical merchant_key
    plaid_file = tmp_path / "plaid.json"
    plaid_file.write_text(
        json.dumps(
            {
                "added": [
                    {
                        "transaction_id": "pl-rem",
                        "date": "2026-11-01",
                        "account_id": "acc1",
                        "name": "StreamCo",
                        "amount": 18.99,
                        "iso_currency_code": "USD",
                        "pending": False,
                    },
                    {
                        "transaction_id": "pl-live",
                        "date": "2026-11-01",
                        "account_id": "acc1",
                        "name": "StreamCo",
                        "amount": 18.99,
                        "iso_currency_code": "USD",
                        "pending": False,
                    },
                ],
                "removed": [{"transaction_id": "pl-rem"}],
            }
        ),
        encoding="utf-8",
    )
    from spendcomb.models import SubscriptionRule

    plaid_state = tmp_path / "plaid-state.yaml"
    StateStore(
        subscriptions={
            "stream-alias": SubscriptionRule(
                slug="stream-alias",
                merchant_match="streamco",
                account="acc1",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("18.99"),
                status="cancel_pending",
            )
        }
    ).save(plaid_state)
    plaid_srv = mcp_server.create_mcp_server(
        target_path=plaid_file, fmt="plaid", state_path=plaid_state, allow_write=True
    )
    plaid_fp = tx_fingerprint(
        "acc1", "USD", datetime.date(2026, 11, 1), Decimal("18.99"), "streamco"
    )

    async def _run_plaid() -> None:
        res = await plaid_srv.call_tool(
            "record_verdict",
            {
                "tx_id": "stale-pl-id",
                "fingerprint": plaid_fp,
                "verdict": "cancel",
                "merchant_key": "stream-alias",
                "reviewed_at": "2026-11-10",
            },
        )
        data = json.loads(res.content[0].text)
        assert data["ok"] is True
        assert data["tx_id"] == "pl-live"

    asyncio.run(_run_plaid())
    p_store = StateStore.load(plaid_state)
    assert p_store.subscriptions["stream-alias"].status == "canceled"
    assert p_store.verdicts["pl-live"].merchant_key == "streamco"

    # 2. Ambiguous duplicate fingerprint fails closed without mutating state.yaml
    bean = tmp_path / "ledger.txt"
    bean.write_text(
        """option "operating_currency" "USD"
2026-01-01 open Liabilities:Card USD
2026-01-01 open Liabilities:Dormant USD
2026-01-01 open Expenses:Shopping USD

2026-06-01 * "DupShop" "Charge A"
  Expenses:Shopping   42.00 USD
  Liabilities:Card   -42.00 USD

2026-06-01 * "DupShop" "Charge B"
  Expenses:Shopping   42.00 USD
  Liabilities:Card   -42.00 USD

2026-01-10 * "QuietVendor" "Old"
  Expenses:Shopping   10.00 USD
  Liabilities:Dormant -10.00 USD

2026-10-15 * "WakeVendor" "After dormancy"
  Expenses:Shopping   25.00 USD
  Liabilities:Dormant -25.00 USD
""",
        encoding="utf-8",
    )
    state_file = tmp_path / "mcp-state.yaml"
    dup_fp = tx_fingerprint(
        "Liabilities:Card", "USD", datetime.date(2026, 6, 1), Decimal("42.00"), "dupshop"
    )
    srv = mcp_server.create_mcp_server(
        target_path=bean,
        fmt="beancount",
        state_path=state_file,
        allow_write=True,
    )

    async def _run_mcp() -> None:
        amb = await srv.call_tool(
            "record_verdict",
            {"tx_id": "stale-dup", "fingerprint": dup_fp, "verdict": "legit"},
        )
        assert "Ambiguous transaction fingerprint" in str(amb)
        assert not state_file.exists()

        # 3. dormant_account stale tx_id recovers via finding fingerprint + .txt writeback
        anoms = await srv.call_tool("list_anomalies", {"severity": "high", "as_of": "2026-11-10"})
        assert "dormant_account" in str(anoms)
        dorm_fp = tx_fingerprint(
            "Liabilities:Dormant",
            "USD",
            datetime.date(2026, 10, 15),
            Decimal("25.00"),
            "dormant_account",
        )
        ok = await srv.call_tool(
            "record_verdict",
            {
                "tx_id": "stale-dorm",
                "fingerprint": dorm_fp,
                "verdict": "fraud",
                "reviewed_at": "2026-11-10",
            },
        )
        assert (
            '"beancount_updated": true' in str(ok).lower()
            or "'beancount_updated': true" in str(ok).lower()
        )

    asyncio.run(_run_mcp())
    assert "#anomaly" in bean.read_text(encoding="utf-8")


def test_mcp_merges_subscriptions_bean_and_surfaces_conflict(tmp_path: Path) -> None:
    from spendcomb.mcp_server import create_mcp_server

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean.write_text(
        'option "operating_currency" "USD"\n'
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
    srv = create_mcp_server(target_path=bean, fmt="beancount", state_path=state, allow_write=True)

    async def _run() -> None:
        anoms = await srv.call_tool("list_anomalies", {"severity": "low", "as_of": "2026-12-15"})
        assert "zombie_renewal" in str(anoms)
        subs_out = await srv.call_tool("list_subscriptions", {"as_of": "2026-12-15"})
        assert "ok" in str(subs_out).lower()
        ref_out = await srv.call_tool("verify_refunds", {"as_of": "2026-12-15"})
        assert "overdue_refunds" in str(ref_out)
        assert not state.exists()

        # PR #71 P1 fix: record_verdict must NOT copy subscriptions.bean rules into state.yaml.
        from spendcomb.adapters import BeancountAdapter
        from spendcomb.state import StateStore

        tx_id = BeancountAdapter(bean).load_transactions()[0].tx_id
        res = await srv.call_tool(
            "record_verdict",
            {"tx_id": tx_id, "verdict": "legit", "reviewed_at": "2026-12-15"},
        )
        assert "ok" in str(res).lower()
        assert StateStore.load(state).subscriptions == {}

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
        conf = await srv.call_tool("scan_summary", {"as_of": "2026-12-15"})
        txt = str(conf)
        assert "streamco" in txt and "subscriptions.bean:1" in txt and "state.yaml" in txt
        assert str(tmp_path) not in txt

    asyncio.run(_run())


def test_mcp_cancel_verdict_updates_subscriptions_bean_without_copying_rule(tmp_path: Path) -> None:
    from spendcomb.mcp_server import create_mcp_server
    from spendcomb.state import StateStore

    bean = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    state = tmp_path / "state.yaml"
    bean.write_text(
        'option "operating_currency" "USD"\n'
        'include "subscriptions.bean"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        '2026-12-10 * "StreamCo" "Monthly"\n'
        '  spendcomb_id: "MCP-C1"\n'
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
    srv = create_mcp_server(target_path=bean, fmt="beancount", state_path=state, allow_write=True)

    async def _run() -> None:
        res = await srv.call_tool(
            "record_verdict",
            {"tx_id": "MCP-C1", "verdict": "cancel", "reviewed_at": "2026-11-20"},
        )
        assert "true" in str(res).lower()
        subs_txt = subs.read_text(encoding="utf-8")
        assert 'status: "canceled"' in subs_txt
        assert "canceled_at: 2026-11-20" in subs_txt
        assert "expected_refund: 14.99 USD\n" in subs_txt
        assert "refund_due_by: 2026-12-01\n" in subs_txt
        assert StateStore.load(state).subscriptions == {}

        # Next scan reports refund_overdue (AC #9) and no conflict.
        refs = await srv.call_tool("verify_refunds", {"as_of": "2026-12-15"})
        assert "refund_overdue" in str(refs)

    asyncio.run(_run())
