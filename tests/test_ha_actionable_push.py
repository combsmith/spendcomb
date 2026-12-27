"""Tests for Story #87: actionable Legit / Fraud / Cancel sub Home Assistant push alerts."""

from __future__ import annotations

import datetime
import json
import stat
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from spendcomb.action_tokens import ACTION_ID_RE, PendingActionRecord, verify_action_id
from spendcomb.cli import main
from spendcomb.config import load_config, validate_review_url
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Finding
from spendcomb.notifiers.home_assistant import (
    CANCELABLE_ACTION_RULES,
    HomeAssistantNotifier,
    compute_notification_tag,
)
from spendcomb.notify_state import NotifyStateStore

_TEST_HMAC_KEY = "synthetic-push-action-hmac-value-for-tests-0123"
_FIXED_UTC = datetime.datetime(2026, 12, 10, 15, 30, 0, tzinfo=datetime.UTC)


class _FakeResp:
    def __init__(self, status: int = 200, body: bytes = b"{}") -> None:
        self.status = status
        self._buf = BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _CapturingOpener:
    def __init__(self, fail_indices: set[int] | None = None) -> None:
        self.fail_indices = fail_indices or set()
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
        idx = len(self.calls)
        self.calls.append((req.full_url, json.loads(req.data.decode("utf-8"))))
        status = 503 if idx in self.fail_indices else 200
        return _FakeResp(status=status)


def _mk_finding(
    rule_id: str,
    *,
    severity: str = "high",
    tx_id: str | None = "tx-synth-01",
    account: str = "Liabilities:CardA",
    merchant: str = "streamco-secret-label",
    idx: int = 1,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        title=f"{merchant} alert {idx}",
        detail=f"Detail for {merchant}",
        account=account,
        currency="USD",
        amount=Decimal("24.99"),
        event_date=datetime.date(2026, 12, 5),
        tx_id=tx_id,
        merchant_key=merchant,
        alert_key=f"{rule_id}:{idx:024x}",
    )


def test_golden_payloads_buttons_tag_and_review_url() -> None:
    assert CANCELABLE_ACTION_RULES == frozenset({"price_hike", "price_creep", "trial_to_paid"})
    pending_out: list[PendingActionRecord] = []
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://homeassistant.example",
            "ha-bearer-synth",
            service="mobile_app_card_a_phone",
            min_severity="medium",
            notifier_name="ha_home",
            action_secret=_TEST_HMAC_KEY,
            inbox_entity="todo.spendcomb_inbox",
            review_url="https://fava.example/ledger",
            pending_actions_out=pending_out,
            utc_now_fn=lambda: _FIXED_UTC,
        )

    findings = [
        _mk_finding("mad_outlier", severity="high", tx_id="tx-mad", idx=1),
        _mk_finding("price_hike", severity="medium", tx_id="tx-hike", idx=2),
        _mk_finding("price_creep", severity="medium", tx_id="tx-creep", idx=3),
        _mk_finding("trial_to_paid", severity="medium", tx_id="tx-trial", idx=4),
        _mk_finding("zombie_renewal", severity="high", tx_id="tx-zombie", idx=5),
        _mk_finding("refund_overdue", severity="high", tx_id=None, idx=6),
        _mk_finding("duplicate_subscription", severity="medium", tx_id=None, idx=7),
        _mk_finding("dormant_account", severity="medium", tx_id="tx-dorm", idx=8),
    ]
    opener = _CapturingOpener()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
    ):
        delivered, ok = notifier.deliver(findings)

    assert ok is True
    assert len(delivered) == 8
    # 5 single actionable alerts + 1 digest containing the remaining 3 alerts
    assert len(opener.calls) == 6
    assert len(pending_out) == 5

    actionable_bodies = [body for _, body in opener.calls[:5]]
    digest_body = opener.calls[5][1]
    assert "data" not in digest_body
    assert "refund_overdue" in digest_body["message"]
    assert "duplicate_subscription" in digest_body["message"]
    assert "dormant_account" in digest_body["message"]

    # Check golden button shapes and exact authenticationRequired / destructive flags.
    expected_titles = {
        0: ["Legit", "Fraud"],
        1: ["Legit", "Fraud", "Cancel sub"],
        2: ["Legit", "Fraud", "Cancel sub"],
        3: ["Legit", "Fraud", "Cancel sub"],
        4: ["Legit", "Fraud"],  # zombie_renewal MUST NOT offer Cancel sub
    }
    seen_tags: set[str] = set()
    for i, body in enumerate(actionable_bodies):
        data = body["data"]
        actions = data["actions"]
        assert 1 <= len(actions) <= 3
        assert [a["title"] for a in actions] == expected_titles[i]
        assert data["url"] == "https://fava.example/ledger"
        assert data["clickAction"] == "https://fava.example/ledger"
        assert "action_data" not in data
        assert "Software Utility Only" in body["message"]
        tag = data["tag"]
        assert tag.startswith("sc_")
        assert tag not in seen_tags
        seen_tags.add(tag)

        for btn in actions:
            assert ACTION_ID_RE.fullmatch(btn["action"]) is not None
            assert btn["action"].rsplit("_", 1)[1].lower() not in tag.lower()
            assert (
                verify_action_id(
                    btn["action"],
                    secret=_TEST_HMAC_KEY,
                    pending_actions=pending_out,
                    now=_FIXED_UTC + datetime.timedelta(minutes=5),
                    notifier="ha_home",
                ).status
                == "valid"
            )
            if btn["title"] == "Legit":
                assert "authenticationRequired" not in btn
                assert "destructive" not in btn
            elif btn["title"] == "Fraud":
                assert btn["authenticationRequired"] is True
                assert btn["destructive"] is True
            elif btn["title"] == "Cancel sub":
                assert btn["authenticationRequired"] is True
                assert "destructive" not in btn

    # Resend produces identical deterministic tag (replaces old notification cleanly).
    tag_again = compute_notification_tag(
        _TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:" + f"{2:024x}",
    )
    assert actionable_bodies[1]["data"]["tag"] == tag_again
    assert tag_again != compute_notification_tag(
        "different-synth-hmac-key",
        notifier="ha_home",
        alert_key="price_hike:" + f"{2:024x}",
    )
    assert tag_again != compute_notification_tag(
        _TEST_HMAC_KEY,
        notifier="ha_other",
        alert_key="price_hike:" + f"{2:024x}",
    )
    assert tag_again != compute_notification_tag(
        _TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:" + f"{9:024x}",
    )
    with pytest.raises(ValueError):
        compute_notification_tag("   ", notifier="ha_home", alert_key="price_hike:abc")
    with pytest.raises(ValueError):
        compute_notification_tag(_TEST_HMAC_KEY, notifier="bad\n", alert_key="price_hike:abc")


def test_zero_pii_in_data_across_all_rule_types() -> None:
    all_rules = [
        ("mad_outlier", "high", "tx-r-01"),
        ("price_hike", "medium", "tx-r-02"),
        ("price_creep", "medium", "tx-r-03"),
        ("trial_to_paid", "medium", "tx-r-04"),
        ("zombie_renewal", "high", "tx-r-05"),
        ("duplicate_charge", "high", "tx-r-06"),
        ("first_time_high", "high", "tx-r-07"),
        ("dormant_account", "high", "tx-r-08"),
        ("refund_overdue", "high", None),
        ("duplicate_subscription", "medium", None),
        ("ambiguous_pending_match", "medium", None),
    ]
    account_name = "Liabilities:SensitiveCard99"
    merchant_name = "PrivateMerchantXYZ"
    ledger_path = "/srv/private-household/main.bean"
    findings = [
        _mk_finding(
            rule_id,
            severity=sev,
            tx_id=f"{tx_id}-UNIQUE" if tx_id else None,
            account=account_name,
            merchant=merchant_name,
            idx=i + 1,
        )
        for i, (rule_id, sev, tx_id) in enumerate(all_rules)
    ]
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://homeassistant.example",
            "ha-tok",
            service="mobile_app_card_a_phone",
            min_severity="medium",
            notifier_name="ha_home",
            action_secret=_TEST_HMAC_KEY,
            inbox_entity="todo.spendcomb_inbox",
            review_url="/spendcomb",
        )
    opener = _CapturingOpener()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
    ):
        _, ok = notifier.deliver(findings)
    assert ok is True
    for _, body in opener.calls:
        if "data" not in body:
            continue
        raw_data = json.dumps(body["data"])
        for forbidden in (account_name, merchant_name, "UNIQUE", ledger_path):
            assert forbidden not in raw_data
        for rule_id, _, _ in all_rules:
            assert rule_id not in raw_data


def test_non_mobile_services_and_unconfigured_actions_stay_digest_only() -> None:
    findings = [_mk_finding("price_hike", severity="high", tx_id="tx-1", idx=1)]
    for target_svc, with_actions in (
        ("persistent_notification", True),
        ("family_broadcast", True),
        ("mobile_app_card_a_phone", False),
    ):
        pending_out: list[PendingActionRecord] = []
        with patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ):
            notifier = HomeAssistantNotifier(
                "https://homeassistant.example",
                "ha-tok",
                service=target_svc,
                min_severity="medium",
                action_secret=_TEST_HMAC_KEY if with_actions else None,
                inbox_entity="todo.spendcomb_inbox" if with_actions else None,
                pending_actions_out=pending_out,
            )
        opener = _CapturingOpener()
        with (
            patch(
                "spendcomb.notifiers.home_assistant.resolve_pinned_address",
                return_value="192.0.2.1",
            ),
            patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
        ):
            delivered, ok = notifier.deliver(findings)
        assert ok is True
        assert len(delivered) == 1
        assert len(opener.calls) == 1
        assert "data" not in opener.calls[0][1]
        assert pending_out == []


def test_cli_atomic_post_2xx_persistence_dry_run_and_review_url_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csv_path = tmp_path / "cards.csv"
    csv_path.write_text(
        "date,account,payee,narration,amount,currency,status,tx_id\n"
        "2026-08-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,S1\n"
        "2026-09-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,S2\n"
        "2026-10-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,S3\n"
        "2026-11-01,Liabilities:CardA,StreamA,Sub,15.00,USD,posted,S4\n"
        "2026-11-02,Liabilities:CardA,DupShop,Charge 1,40.00,USD,posted,D1\n"
        "2026-11-02,Liabilities:CardA,DupShop,Charge 2,40.00,USD,posted,D2\n",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "spendcomb.yaml"
    cfg_path.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_P87_URL\n"
        "    token_env: TEST_P87_TOK\n"
        "    action_secret_env: TEST_P87_ACT\n"
        "    inbox_entity: todo.spendcomb_inbox\n"
        "    review_url_env: TEST_P87_REV\n"
        "    service: mobile_app_card_a_phone\n"
        "    min_severity: medium\n",
        encoding="utf-8",
    )
    notify_state = tmp_path / "notify-state.yaml"
    monkeypatch.delenv("TEST_P87_URL", raising=False)
    monkeypatch.delenv("TEST_P87_TOK", raising=False)
    monkeypatch.delenv("TEST_P87_ACT", raising=False)
    monkeypatch.delenv("TEST_P87_REV", raising=False)

    # Dry-run shows button preview without reading action_secret_env or review_url_env.
    with patch("spendcomb.notifiers.home_assistant.resolve_pinned_address") as dns_mock:
        rc_dry = main(
            [
                "scan",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--as-of",
                "2026-11-10",
                "--notify",
                "ha_home",
                "--dry-run-notify",
            ]
        )
    assert rc_dry == 0
    dns_mock.assert_not_called()
    assert not notify_state.exists()
    dry_err = capsys.readouterr().err
    assert "actions=[Legit,Fraud]" in dry_err
    assert "actions=[Legit,Fraud,Cancel sub]" in dry_err
    assert "SPENDCOMB_" not in dry_err

    # Partial failure: 2nd actionable send fails (503); only 1st key + pending record saved.
    monkeypatch.setenv("TEST_P87_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_P87_TOK", "tok-synth")
    monkeypatch.setenv("TEST_P87_ACT", _TEST_HMAC_KEY)
    monkeypatch.setenv("TEST_P87_REV", "/fava-review")
    opener = _CapturingOpener(fail_indices={1})
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
    ):
        rc1 = main(
            [
                "scan",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--notify-state",
                str(notify_state),
                "--as-of",
                "2026-11-10",
                "--notify",
                "ha_home",
            ]
        )
    assert rc1 == 1
    assert stat.S_IMODE(notify_state.stat().st_mode) == 0o600
    st1 = NotifyStateStore.load(notify_state)
    assert len(st1.seen_keys("ha_home")) == 1
    assert len(st1.pending_actions) == 1
    assert _TEST_HMAC_KEY not in notify_state.read_text(encoding="utf-8")

    # Retry delivers only the failed 2nd alert with a fresh pending record.
    opener2 = _CapturingOpener()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener2),
    ):
        rc2 = main(
            [
                "scan",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--notify-state",
                str(notify_state),
                "--as-of",
                "2026-11-10",
                "--notify",
                "ha_home",
            ]
        )
    assert rc2 == 0
    assert len(opener2.calls) == 1
    st2 = NotifyStateStore.load(notify_state)
    assert len(st2.seen_keys("ha_home")) == 2
    assert len(st2.pending_actions) == 2

    # review_url validation & literal rejection without echoing secret URLs.
    assert validate_review_url("/fava") == "/fava"
    assert validate_review_url("http://192.0.2.1:8123/x") == "http://192.0.2.1:8123/x"
    assert validate_review_url("https://[::1]:8123/x") == "https://[::1]:8123/x"
    assert validate_review_url("https://fava.example/x") == "https://fava.example/x"
    assert validate_review_url("https://fava.example./x") == "https://fava.example./x"
    assert (
        validate_review_url("http://homeassistant.local./lovelace")
        == "http://homeassistant.local./lovelace"
    )
    assert (
        validate_review_url("http://homeassistant.local:8123/lovelace")
        == "http://homeassistant.local:8123/lovelace"
    )
    for bad_url in (
        "",
        "   ",
        "https://user:pass-hidden@example.com",
        "https://tok-hidden@example.com",
        "//evil.example/path",
        r"/\evil.example",
        r"/\\evil.example",
        r"https://fava.example\evil.example",
        "https://fava.example:notaport/x",
        "https://fava.example:99999/x",
        "https://[bad-ipv6-hidden",
        "https://fava.example\u202e/x",
        "/fava\u200b/x",
        "javascript:alert(1)",
        "data:text/html,<script>",
        "ftp://fava.example/x",
        "https://fava.example/\nbad",
        "https://fava.example/with space",
        "https://%00.example/review",
        "https://bad|host/review",
        "https://bad%2Fhost.example/x",
        "https://[fe80::1%eth0]:8123/x",
        "https://[fe80::1%25]:8123/x",
        "https://[fe80::1%<script>]:8123/x",
        "https://example..com/x",
        "https://a.-b.com/x",
        "https://a.b-.com/x",
        "https://a._.com/x",
        "https://" + ("a" * 64) + ".example/x",
    ):
        with pytest.raises(ConfigurationError) as exc_info:
            validate_review_url(bad_url)
        assert "pass-hidden" not in str(exc_info.value)
        assert "tok-hidden" not in str(exc_info.value)
        assert "bad-ipv6-hidden" not in str(exc_info.value)

    monkeypatch.setenv("TEST_P87_REV", "https://user:pw-leak@example.com")
    rc_bad_url = main(
        [
            "scan",
            str(csv_path),
            "--config",
            str(cfg_path),
            "--notify-state",
            str(notify_state),
            "--as-of",
            "2026-11-10",
            "--notify",
            "ha_home",
        ]
    )
    assert rc_bad_url == 1
    assert "pw-leak" not in capsys.readouterr().err

    lit_cfg = tmp_path / "literal_review_url.yaml"
    lit_cfg.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_P87_URL\n"
        "    token_env: TEST_P87_TOK\n"
        "    review_url: https://secret-review.example/tok\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as lit_exc:
        load_config(lit_cfg)
    assert "review_url_env" in str(lit_exc.value)
    assert "secret-review.example" not in str(lit_exc.value)

    # Direct constructor guards.
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        for kwargs in (
            {"action_secret": _TEST_HMAC_KEY},
            {"inbox_entity": "todo.inbox"},
            {"action_secret": "bad\x1bkey", "inbox_entity": "todo.inbox"},
            {"action_secret": _TEST_HMAC_KEY, "inbox_entity": "sensor.bad"},
            {
                "action_secret": _TEST_HMAC_KEY,
                "inbox_entity": "todo.inbox",
                "notifier_name": "bad name\n",
            },
        ):
            with pytest.raises(ConfigurationError):
                HomeAssistantNotifier(
                    "https://homeassistant.example",
                    "ha-tok",
                    **kwargs,  # type: ignore[arg-type]
                )


def test_legacy_missing_alert_key_dirty_tx_id_transport_errors_and_quiet_non_ha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from spendcomb.exceptions import UnsafeEndpointError

    pending_out: list[PendingActionRecord] = []
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://homeassistant.example",
            "ha-tok",
            service="mobile_app_card_a_phone",
            min_severity="high",
            notifier_name="ha_home",
            action_secret=_TEST_HMAC_KEY,
            inbox_entity="todo.spendcomb_inbox",
            pending_actions_out=pending_out,
            utc_now_fn=lambda: _FIXED_UTC,
        )

    # Legacy alert_key=None and whitespace-only tx_id stay digest-only (never leak tx_id into
    # pending_actions). High price_hike (>=25%) still gets 3 buttons; zombie_renewal gets 2.
    legacy = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="Legacy",
        detail="d",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("10.00"),
        event_date=datetime.date(2026, 12, 1),
        tx_id="tx-legacy-secret",
        merchant_key="m1",
        alert_key=None,
    )
    blank_tx = _mk_finding("mad_outlier", severity="high", tx_id="   ", idx=2)
    valid_hike = _mk_finding("price_hike", severity="high", tx_id="tx-hike", idx=3)
    bad_alert_key = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="Bad key",
        detail="d",
        account="Liabilities:CardA",
        currency="USD\x1b[2J",
        amount=Decimal("10.00"),
        event_date=datetime.date(2026, 12, 2),
        tx_id="tx-bad-key",
        merchant_key="m2",
        alert_key="mad_outlier:bad\x1bkey",
    )
    opener = _CapturingOpener()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
    ):
        delivered, ok = notifier.deliver([valid_hike, bad_alert_key, legacy, blank_tx])
    assert ok is False
    # valid_hike succeeded (200, 3 buttons); bad_alert_key failed cleanly without losing prior 2xx;
    # legacy + blank_tx went in digest without data and left zero pending_actions entries.
    assert valid_hike.alert_key in delivered
    assert bad_alert_key.alert_key not in delivered
    assert len(pending_out) == 1
    assert pending_out[0].alert_key == valid_hike.alert_key
    digest_body = opener.calls[-1][1]
    assert "data" not in digest_body

    # Non-2xx (302, 401, 500) and UnsafeEndpointError/OSError never append pending_actions.
    for fail_side_effect in (
        lambda *_a, **_k: 302,
        lambda *_a, **_k: 401,
        lambda *_a, **_k: 500,
    ):
        p_fail: list[PendingActionRecord] = []
        with patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ):
            n_fail = HomeAssistantNotifier(
                "https://homeassistant.example",
                "ha-tok",
                service="mobile_app_card_a_phone",
                min_severity="high",
                notifier_name="ha_home",
                action_secret=_TEST_HMAC_KEY,
                inbox_entity="todo.spendcomb_inbox",
                pending_actions_out=p_fail,
            )
        with (
            patch(
                "spendcomb.notifiers.home_assistant.resolve_pinned_address",
                return_value="192.0.2.1",
            ),
            patch(
                "spendcomb.notifiers.home_assistant.build_safe_opener",
                return_value=_CapturingOpener(),
            ),
            patch(
                "spendcomb.notifiers.home_assistant.send_pinned_request",
                side_effect=fail_side_effect,
            ),
        ):
            d_f, ok_f = n_fail.deliver([_mk_finding("mad_outlier", severity="high", idx=99)])
        assert ok_f is False and d_f == [] and p_fail == []

    p_dns: list[PendingActionRecord] = []
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        n_dns = HomeAssistantNotifier(
            "https://homeassistant.example",
            "ha-tok",
            service="mobile_app_card_a_phone",
            min_severity="high",
            notifier_name="ha_home",
            action_secret=_TEST_HMAC_KEY,
            inbox_entity="todo.spendcomb_inbox",
            pending_actions_out=p_dns,
        )
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        side_effect=UnsafeEndpointError("blocked"),
    ):
        d_d, ok_d = n_dns.deliver([_mk_finding("mad_outlier", severity="high", idx=98)])
    assert ok_d is False and d_d == [] and p_dns == []

    # Quiet run on unrelated webhook notifier does not create an empty webhook bucket.
    cfg_path = tmp_path / "spendcomb.yaml"
    cfg_path.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  hook_quiet:\n"
        "    kind: webhook\n"
        "    url_env: TEST_Q_URL\n"
        "    min_severity: high\n",
        encoding="utf-8",
    )
    notify_state = tmp_path / "notify-state.yaml"
    stale = PendingActionRecord(
        alert_key="price_hike:111111111111111111111111",
        notifier="ha_home",
        issued_at=_FIXED_UTC - datetime.timedelta(days=120),
        expires_at=_FIXED_UTC - datetime.timedelta(days=106),
    )
    NotifyStateStore(pending_actions=[stale]).save(notify_state)
    quiet_csv = tmp_path / "quiet.csv"
    quiet_csv.write_text(
        "date,account,payee,narration,amount,currency,status,tx_id\n"
        "2026-11-01,Liabilities:CardA,Coffee,Drink,4.00,USD,posted,C1\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_Q_URL", "https://hooks.example.com/q")
    rc = main(
        [
            "scan",
            str(quiet_csv),
            "--config",
            str(cfg_path),
            "--notify-state",
            str(notify_state),
            "--notify",
            "hook_quiet",
        ]
    )
    assert rc == 0
    assert "hook_quiet" not in NotifyStateStore.load(notify_state).notifiers

    # --dry-run-notify ignores invalid sentinel review_url_env and action_secret_env values.
    ha_cfg = tmp_path / "ha_dry.yaml"
    ha_cfg.write_text(
        "notifiers:\n"
        "  ha_dry:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_DRY_URL\n"
        "    token_env: TEST_DRY_TOK\n"
        "    action_secret_env: TEST_DRY_ACT\n"
        "    inbox_entity: todo.spendcomb_inbox\n"
        "    review_url_env: TEST_DRY_REV\n"
        "    service: mobile_app_card_a_phone\n"
        "    min_severity: high\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_DRY_ACT", "bad\x1bsentinel")
    monkeypatch.setenv("TEST_DRY_REV", "javascript:alert(1)")
    assert (
        main(
            [
                "scan",
                "--sandbox",
                "--config",
                str(ha_cfg),
                "--notify",
                "ha_dry",
                "--dry-run-notify",
            ]
        )
        == 0
    )


def test_notify_returns_count_of_successful_sends_after_partial_failure() -> None:
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://homeassistant.example",
            "ha-tok",
            service="mobile_app_card_a_phone",
            min_severity="high",
            notifier_name="ha_home",
            action_secret=_TEST_HMAC_KEY,
            inbox_entity="todo.spendcomb_inbox",
            pending_actions_out=[],
        )
    opener = _CapturingOpener(fail_indices={1})
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=opener),
    ):
        count = notifier.notify(
            [
                _mk_finding("mad_outlier", severity="high", idx=1),
                _mk_finding("mad_outlier", severity="high", idx=2),
            ]
        )
    assert count == 1
