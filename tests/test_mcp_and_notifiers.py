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

    # persistent_notification + >5 truncation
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
        assert (
            pn_opener.requests[0].full_url
            == "http://127.0.0.1:8123/api/services/persistent_notification/create"
        )
        body = json.loads(pn_opener.requests[0].data.decode("utf-8"))
        assert body["notification_id"] == "spendcomb_alerts"
        assert "1 more findings" in body["message"]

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
