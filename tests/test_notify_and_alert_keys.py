"""Tests for story #34: stable alert_key, env-only notifiers, --notify, and notify-state.yaml."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import stat
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from spendcomb.cli import main
from spendcomb.config import load_config
from spendcomb.detectors.creep import detect_price_creep
from spendcomb.detectors.lifecycle import detect_refund_overdue
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.models import (
    Finding,
    SubscriptionRule,
    SubscriptionSeries,
    Transaction,
    VerdictRecord,
    canonical_decimal_str,
)
from spendcomb.notifiers import HomeAssistantNotifier
from spendcomb.notifiers.webhook import filter_new_findings
from spendcomb.notify_state import NotifyStateStore
from spendcomb.state import StateStore, tx_fingerprint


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


class _RecordingOpener:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.requests: list[Any] = []

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
        self.requests.append(req)
        return _FakeResp(status=self.status)


def _write_sim_bean(path: Path, *, extra_top_entry: bool = False) -> None:
    extra = (
        '2026-09-25 * "CoffeeShop" "Shifted line numbers"\n'
        "  Expenses:Food  4.50 USD\n"
        "  Liabilities:CardA  -4.50 USD\n\n"
        if extra_top_entry
        else ""
    )
    path.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n"
        "2026-01-01 open Expenses:Food USD\n\n" + extra + '2026-10-05 * "DupStore" "Charge 1"\n'
        "  Expenses:Food  40.00 USD\n"
        "  Liabilities:CardA  -40.00 USD\n\n"
        '2026-10-05 * "DupStore" "Charge 2"\n'
        "  Expenses:Food  40.00 USD\n"
        "  Liabilities:CardA  -40.00 USD\n",
        encoding="utf-8",
    )


def _write_sim_state(path: Path) -> None:
    StateStore(
        subscriptions={
            "streamco": SubscriptionRule(
                slug="streamco",
                merchant_match="streamco",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("18.99"),
                status="canceled",
                canceled_at=datetime.date(2026, 9, 15),
                expected_refund=Decimal("18.99"),
                refund_due_by=datetime.date(2026, 10, 1),
            )
        }
    ).save(path)


def _write_notifier_config(path: Path, *, include_ha: bool = True) -> None:
    ha_block = (
        "  ha_home:\n"
        '    kind: "home_assistant"\n'
        '    url_env: "TEST_SC_HA_URL"\n'
        '    token_env: "TEST_SC_HA_TOKEN"\n'
        '    service: "persistent_notification"\n'
        '    min_severity: "high"\n'
        if include_ha
        else ""
    )
    path.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  hook_main:\n"
        '    kind: "webhook"\n'
        '    url_env: "TEST_SC_WEBHOOK_URL"\n'
        '    secret_env: "TEST_SC_WEBHOOK_SECRET"\n'
        '    min_severity: "medium"\n' + ha_block,
        encoding="utf-8",
    )


def test_thirty_day_simulation_sends_each_problem_once_across_line_shift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    notify_state = tmp_path / "notify-state.yaml"
    _write_sim_bean(bean, extra_top_entry=False)
    _write_sim_state(state)
    _write_notifier_config(cfg, include_ha=False)

    bean_bytes_before = bean.read_bytes()
    state_bytes_before = state.read_bytes()

    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/spendcomb")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "synthetic-hmac-secret-value")

    opener = _RecordingOpener(status=200)
    sent_keys: list[str] = []
    start = datetime.date(2026, 10, 6)

    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        for offset in range(30):
            if offset == 15:
                _write_sim_bean(bean, extra_top_entry=True)
                bean_bytes_before = bean.read_bytes()
            day = start + datetime.timedelta(days=offset)
            rc = main(
                [
                    "scan",
                    str(bean),
                    "--state",
                    str(state),
                    "--config",
                    str(cfg),
                    "--as-of",
                    day.isoformat(),
                    "--notify",
                    "hook_main",
                    "--json",
                ]
            )
            assert rc == 0
            out = capsys.readouterr().out
            parsed = json.loads(out)
            assert parsed["as_of_date"] == day.isoformat()

    assert len(opener.requests) == 1
    payload = json.loads(opener.requests[0].data.decode("utf-8"))
    for item in payload["findings"]:
        sent_keys.append(item["alert_key"])
        assert item["fingerprint"]
    assert {k.split(":", 1)[0] for k in sent_keys} == {"refund_overdue", "duplicate_charge"}
    assert len(sent_keys) == 2

    sig = opener.requests[0].get_header("X-spendcomb-signature")
    expected_sig = (
        "sha256="
        + hmac.new(
            b"synthetic-hmac-secret-value",
            opener.requests[0].data,
            hashlib.sha256,
        ).hexdigest()
    )
    assert sig == expected_sig

    assert bean.read_bytes() == bean_bytes_before
    assert state.read_bytes() == state_bytes_before
    assert notify_state.exists()
    mode = stat.S_IMODE(notify_state.stat().st_mode)
    assert mode == 0o600


def test_canonical_decimal_and_alert_key_invariants() -> None:
    assert canonical_decimal_str(Decimal("9.9")) == "9.9"
    assert canonical_decimal_str(Decimal("9.90")) == "9.9"
    assert canonical_decimal_str(Decimal("100.000")) == "100"
    assert canonical_decimal_str(Decimal("-0.00")) == "0"
    assert canonical_decimal_str(Decimal("0.0")) == "0"

    rule_a = SubscriptionRule(
        slug="streamco",
        merchant_match="streamco",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
        status="canceled",
        expected_refund=Decimal("9.9"),
        refund_due_by=datetime.date(2026, 10, 1),
    )
    rule_b = SubscriptionRule(
        slug="streamco",
        merchant_match="streamco",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("10.00"),
        status="canceled",
        expected_refund=Decimal("9.90"),
        refund_due_by=datetime.date(2026, 10, 1),
    )
    f_a = detect_refund_overdue([], [rule_a], as_of_date=datetime.date(2026, 10, 5))[0]
    f_b = detect_refund_overdue([], [rule_b], as_of_date=datetime.date(2026, 11, 20))[0]
    assert f_a.alert_key == f_b.alert_key

    # price_hike stays stable at the same heightened amount and changes on a further hike
    def _series(latest: Decimal, last_date: datetime.date) -> SubscriptionSeries:
        return SubscriptionSeries(
            merchant_key="streamco",
            account="Liabilities:CardA",
            currency="USD",
            cadence="monthly",
            median_amount=Decimal("10.00"),
            latest_amount=latest,
            trailing_12m_total=Decimal("60.00"),
            annualized_run_rate=Decimal("120.00"),
            last_date=last_date,
            charge_count=3,
            amounts=(Decimal("10.00"), Decimal("10.00"), latest),
            dates=(
                datetime.date(2026, 8, 1),
                datetime.date(2026, 9, 1),
                last_date,
            ),
            tx_ids=("t1", "t2", "t3"),
        )

    h1 = detect_price_creep(
        [_series(Decimal("15.0"), datetime.date(2026, 10, 1))],
        [],
        as_of_date=datetime.date(2026, 10, 1),
    )[0]
    h2 = detect_price_creep(
        [_series(Decimal("15.00"), datetime.date(2026, 11, 1))],
        [],
        as_of_date=datetime.date(2026, 11, 1),
    )[0]
    h3 = detect_price_creep(
        [_series(Decimal("20.00"), datetime.date(2026, 12, 1))],
        [],
        as_of_date=datetime.date(2026, 12, 1),
    )[0]
    assert h1.alert_key == h2.alert_key
    assert h3.alert_key != h1.alert_key

    # Pre-suppression counter: suppressing first duplicate charge keeps second charge's alert_key
    txs = [
        Transaction(
            tx_id="d1",
            posted_date=datetime.date(2026, 10, 5),
            account="Liabilities:CardA",
            payee="DupShop",
            narration="a",
            amount=Decimal("40.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="d2",
            posted_date=datetime.date(2026, 10, 5),
            account="Liabilities:CardA",
            payee="DupShop",
            narration="b",
            amount=Decimal("40.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="d3",
            posted_date=datetime.date(2026, 10, 5),
            account="Liabilities:CardA",
            payee="DupShop",
            narration="c",
            amount=Decimal("40.00"),
            currency="USD",
        ),
    ]
    res_all = run_scan(txs, as_of_date=datetime.date(2026, 10, 6))
    dup_all = [f for f in res_all.findings if f.rule_id == "duplicate_charge"]
    assert len(dup_all) == 2
    assert dup_all[0].alert_key != dup_all[1].alert_key

    store_sup = StateStore(
        verdicts={
            "d2": VerdictRecord(
                tx_id="d2",
                fingerprint=tx_fingerprint(
                    "unknown", "USD", datetime.date(2026, 10, 6), Decimal("0"), "d2"
                ),
                verdict="legit",
                reviewed_at=datetime.date(2026, 10, 6),
            )
        }
    )
    res_sup = run_scan(txs, state=store_sup, as_of_date=datetime.date(2026, 10, 6))
    dup_sup = [f for f in res_sup.findings if f.rule_id == "duplicate_charge"]
    assert len(dup_sup) == 1
    assert dup_sup[0].alert_key == dup_all[1].alert_key


@pytest.mark.parametrize(
    ("bad_key", "secret_val"),
    [
        ("url", "https://super-secret-hook.example.com/tok"),
        ("base_url", "https://super-secret-ha.example.com"),
        ("token", "tok_super_secret_12345"),
        ("secret", "hmac_super_secret_67890"),
    ],
)
def test_config_rejects_literal_secrets_without_echoing_values(
    tmp_path: Path,
    bad_key: str,
    secret_val: str,
) -> None:
    cfg = tmp_path / "bad.yaml"
    cfg.write_text(
        "notifiers:\n"
        "  test_n:\n"
        '    kind: "webhook"\n'
        '    url_env: "SC_URL"\n'
        f'    {bad_key}: "{secret_val}"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_info:
        load_config(cfg)
    msg = str(exc_info.value)
    assert bad_key in msg
    assert secret_val not in msg


def test_config_rejects_bad_names_and_does_not_read_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = tmp_path / "good.yaml"
    _write_notifier_config(cfg)
    monkeypatch.delenv("TEST_SC_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("TEST_SC_HA_TOKEN", raising=False)
    loaded = load_config(cfg)
    assert set(loaded.notifiers) == {"hook_main", "ha_home"}

    bad_all = tmp_path / "bad_all.yaml"
    bad_all.write_text(
        "notifiers:\n  all:\n    kind: webhook\n    url_env: SC_URL\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_config(bad_all)

    bad_env = tmp_path / "bad_env.yaml"
    bad_env.write_text(
        "notifiers:\n  n1:\n    kind: webhook\n    url_env: 'https://hooks.example.com/secret'\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_info:
        load_config(bad_env)
    assert "hooks.example.com" not in str(exc_info.value)


def test_partial_delivery_failure_retries_only_failed_notifier_and_redacts_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    notify_state = tmp_path / "notify-state.yaml"
    _write_sim_bean(bean)
    _write_sim_state(state)
    _write_notifier_config(cfg, include_ha=True)

    wh_url = "https://hooks.example.com/secret-path-xyz"
    wh_val = "wh-hmac-" + "val-999"
    ha_url = "http://127.0.0.1:8123"
    ha_val = "ha-bearer-" + "val-888"
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", wh_url)
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", wh_val)
    monkeypatch.setenv("TEST_SC_HA_URL", ha_url)
    monkeypatch.setenv("TEST_SC_HA_TOKEN", ha_val)

    wh_opener = _RecordingOpener(status=200)
    ha_fail_opener = _RecordingOpener(status=503)

    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=wh_opener),
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=ha_fail_opener,
        ),
    ):
        rc = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--notify",
                "all",
            ]
        )
    assert rc == 1
    stderr = capsys.readouterr().err
    assert "ha_home" in stderr
    assert wh_url not in stderr
    assert wh_val not in stderr
    assert ha_url not in stderr
    assert ha_val not in stderr

    store = NotifyStateStore.load(notify_state)
    assert len(store.seen_keys("hook_main")) == 2
    assert store.seen_keys("ha_home") == set()
    assert stat.S_IMODE(notify_state.stat().st_mode) == 0o600

    # Retry: hook_main must make 0 DNS/HTTP calls; only ha_home retries
    ha_ok_opener = _RecordingOpener(status=200)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address") as wh_dns,
        patch("spendcomb.notifiers.webhook.build_safe_opener") as wh_build,
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=ha_ok_opener,
        ),
    ):
        rc2 = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-07",
                "--notify",
                "all",
                "--fail-on-high",
            ]
        )
    assert rc2 == 2
    wh_dns.assert_not_called()
    wh_build.assert_not_called()
    assert len(ha_ok_opener.requests) == 1

    # Third run: 0 DNS/HTTP calls anywhere, --fail-on-high still exits 2
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address") as wh_dns2,
        patch("spendcomb.notifiers.home_assistant.resolve_pinned_address") as ha_dns2,
    ):
        rc3 = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-08",
                "--notify",
                "all",
                "--fail-on-high",
            ]
        )
    assert rc3 == 2
    wh_dns2.assert_not_called()
    ha_dns2.assert_not_called()


def test_dry_run_and_validation_and_malformed_notify_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    notify_state = tmp_path / "notify-state.yaml"
    _write_sim_bean(bean)
    _write_sim_state(state)
    _write_notifier_config(cfg)

    monkeypatch.delenv("TEST_SC_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("TEST_SC_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("TEST_SC_HA_URL", raising=False)
    monkeypatch.delenv("TEST_SC_HA_TOKEN", raising=False)

    # Dry-run without --notify fails
    assert main(["scan", "--sandbox", "--dry-run-notify"]) == 1
    # Unknown notifier or unconfigured notifiers fails before sending
    assert main(["scan", "--sandbox", "--notify", "missing"]) == 1
    assert main(["scan", "--sandbox", "--config", str(cfg), "--notify", "nope"]) == 1
    # Unset env var exits 1 when not dry-run
    assert main(["scan", "--sandbox", "--config", str(cfg), "--notify", "hook_main"]) == 1

    # Dry-run succeeds with unset env vars, zero DNS/HTTP, zero writes, valid JSON stdout
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address") as wh_dns,
        patch("spendcomb.notifiers.home_assistant.resolve_pinned_address") as ha_dns,
    ):
        rc = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--notify",
                "all",
                "--dry-run-notify",
                "--json",
            ]
        )
    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["findings"]
    assert "Dry run [hook_main]" in captured.err
    assert "Dry run [ha_home]" in captured.err
    assert not notify_state.exists()
    wh_dns.assert_not_called()
    ha_dns.assert_not_called()

    # Without --notify, malformed notify-state.yaml is NOT read or written
    notify_state.write_text(":::invalid-yaml{{{", encoding="utf-8")
    assert main(["scan", str(bean), "--state", str(state), "--as-of", "2026-10-06"]) == 0

    # With --notify, malformed notify-state.yaml exits 1 before anything is sent
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "s3cr3t")
    with patch("spendcomb.notifiers.webhook.build_safe_opener") as build_mock:
        rc_bad = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--notify",
                "hook_main",
            ]
        )
    assert rc_bad == 1
    build_mock.assert_not_called()

    # Broken symlink notify-state.yaml also fails closed
    dangling = tmp_path / "dangling-notify.yaml"
    dangling.symlink_to(tmp_path / "nonexistent-target.yaml")
    with pytest.raises(ConfigurationError):
        NotifyStateStore.load(dangling)


def test_ttl_pruning_keeps_full_scan_active_keys_on_verify_refunds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    notify_state = tmp_path / "notify-state.yaml"
    _write_sim_bean(bean)
    _write_sim_state(state)
    _write_notifier_config(cfg, include_ha=False)

    # Pre-seed notify-state with (1) the duplicate_charge key last seen 120 days ago,
    # and (2) an old resolved key last seen 120 days ago.
    res = run_scan(
        [
            Transaction(
                tx_id="t1",
                posted_date=datetime.date(2026, 10, 5),
                account="Liabilities:CardA",
                payee="DupStore",
                narration="1",
                amount=Decimal("40.00"),
                currency="USD",
            ),
            Transaction(
                tx_id="t2",
                posted_date=datetime.date(2026, 10, 5),
                account="Liabilities:CardA",
                payee="DupStore",
                narration="2",
                amount=Decimal("40.00"),
                currency="USD",
            ),
        ],
        state=StateStore.load(state),
        as_of_date=datetime.date(2027, 2, 1),
    )
    dup_key = next(f.alert_key for f in res.findings if f.rule_id == "duplicate_charge")
    assert dup_key is not None
    stale_key = "zombie_renewal:000000000000000000000000"
    NotifyStateStore(
        version=1,
        notifiers={
            "hook_main": {
                dup_key: datetime.date(2026, 10, 1),
                stale_key: datetime.date(2026, 10, 1),
            }
        },
    ).save(notify_state)

    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "s3cr3t")
    opener = _RecordingOpener(status=200)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        rc = main(
            [
                "verify-refunds",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2027-02-01",
                "--notify",
                "hook_main",
            ]
        )
    assert rc == 0
    assert len(opener.requests) == 1
    sent_payload = json.loads(opener.requests[0].data.decode("utf-8"))
    assert [f["rule_id"] for f in sent_payload["findings"]] == ["refund_overdue"]

    updated = NotifyStateStore.load(notify_state)
    keys = updated.seen_keys("hook_main")
    assert dup_key in keys
    assert stale_key not in keys
    assert updated.notifiers["hook_main"][dup_key] == datetime.date(2027, 2, 1)


def test_home_assistant_notifier_requires_pinned_connection_and_ssrf_blocks() -> None:
    with pytest.raises(UnsafeEndpointError):
        HomeAssistantNotifier("http://127.0.0.1:8123", "tok", allow_local_targets=False)

    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://ha.example.com",
            "ha-tok",
            allow_local_targets=False,
            min_severity="medium",
        )
    finding = Finding(
        rule_id="refund_overdue",
        severity="high",
        title="Refund overdue",
        detail="Overdue",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("18.99"),
        event_date=datetime.date(2026, 10, 6),
        alert_key="refund_overdue:abcdef0123456789abcdef01",
    )
    opener = _RecordingOpener(status=200)
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ) as mock_pin,
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=opener,
        ) as mock_build,
    ):
        keys, ok = notifier.deliver([finding])
    assert ok is True
    assert keys == ["refund_overdue:abcdef0123456789abcdef01"]
    mock_pin.assert_called_once()
    assert mock_build.call_args.kwargs.get("pinned_address") == "192.0.2.1"

    # Legacy findings without alert_key retain rule|fp|tx_id dedup compatibility
    legacy = Finding(
        rule_id="price_hike",
        severity="medium",
        title="Hike",
        detail="d",
        account="Liabilities:CardA",
        currency="USD",
        amount=Decimal("12.00"),
        event_date=datetime.date(2026, 10, 6),
        tx_id="tx-legacy",
        merchant_key="m1",
    )
    dedup_key, _ = filter_new_findings([legacy], min_severity="medium", seen_fingerprints=set())[0]
    assert dedup_key.startswith("price_hike|") and dedup_key.endswith("|tx-legacy")


def test_notify_state_validation_and_other_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from spendcomb.detectors.lifecycle import detect_duplicate_subscriptions

    # Malformed notify-state variants fail closed
    for name, content in (
        ("empty.yaml", ""),
        ("list.yaml", "- a\n- b\n"),
        ("bad_ver.yaml", "version: 2\nnotifiers: {}\n"),
        ("bool_ver.yaml", "version: true\nnotifiers: {}\n"),
        ("bad_notifiers.yaml", "version: 1\nnotifiers: []\n"),
        ("bad_bucket.yaml", "version: 1\nnotifiers:\n  hook: []\n"),
        ("bad_name.yaml", "version: 1\nnotifiers:\n  '': {}\n"),
        ("bad_key.yaml", "version: 1\nnotifiers:\n  hook:\n    '': '2026-10-01'\n"),
        ("bad_date.yaml", "version: 1\nnotifiers:\n  hook:\n    k1: 'not-a-date'\n"),
        ("bool_date.yaml", "version: 1\nnotifiers:\n  hook:\n    k1: true\n"),
        ("int_date.yaml", "version: 1\nnotifiers:\n  hook:\n    k1: 12345\n"),
        ("dt_date.yaml", "version: 1\nnotifiers:\n  hook:\n    k1: 2026-10-01T12:00:00Z\n"),
    ):
        bad_path = tmp_path / name
        bad_path.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigurationError):
            NotifyStateStore.load(bad_path)

    # price_creep and duplicate_subscription assign stable alert_keys independent of event_date
    creep_s = SubscriptionSeries(
        merchant_key="cloudbox",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.80"),
        trailing_12m_total=Decimal("60.00"),
        annualized_run_rate=Decimal("129.60"),
        last_date=datetime.date(2026, 10, 1),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.40"), Decimal("10.80")),
        dates=(
            datetime.date(2026, 8, 1),
            datetime.date(2026, 9, 1),
            datetime.date(2026, 10, 1),
        ),
        tx_ids=("c1", "c2", "c3"),
    )
    cf = detect_price_creep([creep_s], [], as_of_date=datetime.date(2026, 10, 5))
    assert len(cf) == 1 and cf[0].rule_id == "price_creep"
    assert cf[0].alert_key is not None and cf[0].alert_key.startswith("price_creep:")

    dup_b = SubscriptionSeries(
        merchant_key="cloudbox",
        account="Liabilities:CardB",
        currency="USD",
        cadence="monthly",
        median_amount=Decimal("10.00"),
        latest_amount=Decimal("10.00"),
        trailing_12m_total=Decimal("30.00"),
        annualized_run_rate=Decimal("120.00"),
        last_date=datetime.date(2026, 10, 2),
        charge_count=3,
        amounts=(Decimal("10.00"), Decimal("10.00"), Decimal("10.00")),
        dates=(
            datetime.date(2026, 8, 2),
            datetime.date(2026, 9, 2),
            datetime.date(2026, 10, 2),
        ),
        tx_ids=("b1", "b2", "b3"),
    )
    ds = detect_duplicate_subscriptions([creep_s, dup_b], [])
    assert len(ds) == 1 and ds[0].alert_key is not None
    assert ds[0].alert_key.startswith("duplicate_subscription:")

    # --notify-state override + anomalies --severity high + subscriptions --notify
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    custom_ns = tmp_path / "custom-notify.yaml"
    _write_sim_bean(bean)
    _write_sim_state(state)
    cfg.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  hook:\n"
        '    kind: "webhook"\n'
        '    url_env: "TEST_SC_WEBHOOK_URL"\n'
        '    min_severity: "low"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    opener = _RecordingOpener(status=200)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        assert (
            main(
                [
                    "anomalies",
                    str(bean),
                    "--state",
                    str(state),
                    "--config",
                    str(cfg),
                    "--as-of",
                    "2026-10-06",
                    "--severity",
                    "high",
                    "--notify",
                    "hook",
                    "--notify-state",
                    str(custom_ns),
                ]
            )
            == 0
        )
        assert (
            main(
                [
                    "subscriptions",
                    str(bean),
                    "--state",
                    str(state),
                    "--config",
                    str(cfg),
                    "--as-of",
                    "2026-10-06",
                    "--notify",
                    "hook",
                    "--notify-state",
                    str(custom_ns),
                ]
            )
            == 0
        )
    assert custom_ns.exists()
    # Second call reuses custom_ns and sends 0 duplicate alerts
    assert len(opener.requests) == 1
    first_sent = json.loads(opener.requests[0].data.decode("utf-8"))
    assert all(item["severity"] == "high" for item in first_sent["findings"])

    # Separate notify-state confirms subscriptions --notify sends its selected findings
    subs_ns = tmp_path / "subs-notify.yaml"
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=opener),
    ):
        assert (
            main(
                [
                    "subscriptions",
                    str(bean),
                    "--state",
                    str(state),
                    "--config",
                    str(cfg),
                    "--as-of",
                    "2026-10-06",
                    "--notify",
                    "hook",
                    "--notify-state",
                    str(subs_ns),
                ]
            )
            == 0
        )
    assert len(opener.requests) == 2
    assert subs_ns.exists()


def test_pr76_adversarial_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import decimal
    import os

    from spendcomb.detectors.lifecycle import detect_duplicate_subscriptions
    from spendcomb.notifiers.webhook import validate_notifier_timeout

    # P1 #1: state.yaml collision (same path, hardlink) and missing/extra keys rejected intact
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    _write_sim_bean(bean)
    _write_sim_state(state)
    _write_notifier_config(cfg, include_ha=False)
    orig_state = state.read_bytes()

    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "syn-" + "val-1")
    assert (
        main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--notify-state",
                str(state),
                "--config",
                str(cfg),
                "--notify",
                "hook_main",
            ]
        )
        == 1
    )
    assert state.read_bytes() == orig_state

    hardlink_ns = tmp_path / "hl-notify.yaml"
    os.link(state, hardlink_ns)
    assert (
        main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--notify-state",
                str(hardlink_ns),
                "--config",
                str(cfg),
                "--notify",
                "hook_main",
            ]
        )
        == 1
    )
    assert state.read_bytes() == orig_state

    # Passing state.yaml directly as --notify-state (without --state) fails closed
    assert (
        main(
            [
                "scan",
                "--sandbox",
                "--notify-state",
                str(state),
                "--config",
                str(cfg),
                "--notify",
                "hook_main",
            ]
        )
        == 1
    )
    assert state.read_bytes() == orig_state
    with pytest.raises(ConfigurationError):
        NotifyStateStore.load(state)

    # P3 #7: missing notifiers, extra key (without echoing key name), float 1.0, directory
    for fname, body in (
        ("no_notif.yaml", "version: 1\n"),
        ("extra.yaml", "version: 1\nnotifiers: {}\nsecret_key_probe: 1\n"),
        ("float_ver.yaml", "version: 1.0\nnotifiers: {}\n"),
    ):
        bad = tmp_path / fname
        bad.write_text(body, encoding="utf-8")
        with pytest.raises(ConfigurationError) as exc_info:
            NotifyStateStore.load(bad)
        assert "secret_key_probe" not in str(exc_info.value)
    sub_dir = tmp_path / "a_dir"
    sub_dir.mkdir()
    with pytest.raises(ConfigurationError):
        NotifyStateStore.load(sub_dir)

    # P2 #2 & #4: quiet-scan TTL refresh/pruning + exact day 90 vs 91 + backdated --as-of
    ns_path = tmp_path / "notify-state.yaml"
    res = run_scan(
        [
            Transaction(
                tx_id="q1",
                posted_date=datetime.date(2026, 10, 5),
                account="Liabilities:CardA",
                payee="DupStore",
                narration="1",
                amount=Decimal("40.00"),
                currency="USD",
            ),
            Transaction(
                tx_id="q2",
                posted_date=datetime.date(2026, 10, 5),
                account="Liabilities:CardA",
                payee="DupStore",
                narration="2",
                amount=Decimal("40.00"),
                currency="USD",
            ),
        ],
        state=StateStore.load(state),
        as_of_date=datetime.date(2026, 10, 6),
    )
    active_keys = {f.alert_key for f in res.findings if f.alert_key}
    assert len(active_keys) == 2
    key_d90 = "zombie_renewal:111111111111111111111111"
    key_d91 = "zombie_renewal:222222222222222222222222"
    base_day = datetime.date(2026, 10, 6)
    seed_entries = {k: base_day for k in active_keys}
    seed_entries[key_d90] = base_day
    seed_entries[key_d91] = base_day - datetime.timedelta(days=1)
    NotifyStateStore(version=1, notifiers={"hook_main": seed_entries}).save(ns_path)

    day_90_later = base_day + datetime.timedelta(days=90)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address") as dns_mock,
        patch("spendcomb.notifiers.webhook.build_safe_opener") as open_mock,
    ):
        rc_q = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                day_90_later.isoformat(),
                "--notify",
                "hook_main",
            ]
        )
    assert rc_q == 0
    dns_mock.assert_not_called()
    open_mock.assert_not_called()
    after_q = NotifyStateStore.load(ns_path)
    bucket_q = after_q.notifiers["hook_main"]
    assert key_d90 in bucket_q
    assert key_d91 not in bucket_q
    for ak in active_keys:
        assert bucket_q[ak] == day_90_later

    # Backdated --as-of never rolls last_seen backwards
    after_q.record_delivered_and_prune(
        "hook_main",
        list(active_keys),
        active_keys=active_keys,
        as_of_date=datetime.date(2026, 1, 1),
    )
    for ak in active_keys:
        assert after_q.notifiers["hook_main"][ak] == day_90_later

    # P2 #3: canonical_decimal_str immune to ambient precision & extreme exponents
    with decimal.localcontext() as ctx:
        ctx.prec = 2
        assert canonical_decimal_str(Decimal("19.99")) == "19.99"
        assert canonical_decimal_str(Decimal("20.40")) == "20.4"
    d_a = Decimal("123456789012345678901234567890.01")
    d_b = Decimal("123456789012345678901234567891.00")
    assert canonical_decimal_str(d_a) != canonical_decimal_str(d_b)
    huge_a = canonical_decimal_str(Decimal("1E50000"))
    huge_b = canonical_decimal_str(Decimal("10E49999"))
    assert huge_a == huge_b == "1e+50000"
    assert len(huge_a) < 32
    with pytest.raises(ValueError):
        canonical_decimal_str(Decimal("sNaN"))

    # P2 #5 & P3 #8: broken YAML, unknown secret-like key, anchor merge, huge timeout
    broken_cfg = tmp_path / "broken.yaml"
    broken_cfg.write_text("notifiers:\n  h:\n    secret: 'unclosed-MY_FAKE_TOK_999\n", "utf-8")
    with pytest.raises(ConfigurationError) as exc_y:
        load_config(broken_cfg)
    assert "MY_FAKE_TOK_999" not in str(exc_y.value)
    assert main(["scan", "--sandbox", "--config", str(broken_cfg), "--notify", "h"]) == 1
    assert "MY_FAKE_TOK_999" not in capsys.readouterr().err

    key_leak_cfg = tmp_path / "key_leak.yaml"
    key_leak_cfg.write_text(
        "notifiers:\n  h:\n    kind: webhook\n    url_env: SC_URL\n"
        "    'https://hooks.example.com/sec-123': true\n",
        "utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_k:
        load_config(key_leak_cfg)
    assert "sec-123" not in str(exc_k.value)

    anchor_cfg = tmp_path / "anchor.yaml"
    anchor_cfg.write_text(
        "base: &b\n  token: 'anchor-tok-777'\nnotifiers:\n  h:\n    kind: webhook\n"
        "    url_env: SC_URL\n    <<: *b\n",
        "utf-8",
    )
    with pytest.raises(ConfigurationError) as exc_a:
        load_config(anchor_cfg)
    assert "token" in str(exc_a.value)
    assert "anchor-tok-777" not in str(exc_a.value)

    huge_timeout_cfg = tmp_path / "huge_t.yaml"
    huge_timeout_cfg.write_text(
        f"notifiers:\n  h:\n    kind: webhook\n    url_env: SC_URL\n    timeout: {10**400}\n",
        "utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_config(huge_timeout_cfg)
    with pytest.raises(ConfigurationError):
        validate_notifier_timeout(10**400)
    with pytest.raises(ConfigurationError):
        validate_notifier_timeout(301.0)

    # P2 #6: duplicate_subscription distinguishes distinct cliques, stays stable while active
    def _mk_s(acct: str, d0: datetime.date, d1: datetime.date) -> SubscriptionSeries:
        return SubscriptionSeries(
            merchant_key="mediax",
            account=acct,
            currency="USD",
            cadence="monthly",
            median_amount=Decimal("10.00"),
            latest_amount=Decimal("10.00"),
            trailing_12m_total=Decimal("20.00"),
            annualized_run_rate=Decimal("120.00"),
            last_date=d1,
            charge_count=2,
            amounts=(Decimal("10.00"), Decimal("10.00")),
            dates=(d0, d1),
            tx_ids=(f"{acct}-1", f"{acct}-2"),
        )

    # Rolling export window stability: Jan-Mar and Feb-Apr keep identical duplicate_subscription key
    c_jan_mar = [
        _mk_s("Liabilities:CardA", datetime.date(2026, 1, 1), datetime.date(2026, 3, 1)),
        _mk_s("Liabilities:CardB", datetime.date(2026, 1, 2), datetime.date(2026, 3, 2)),
    ]
    c_feb_apr = [
        _mk_s("Liabilities:CardA", datetime.date(2026, 2, 1), datetime.date(2026, 4, 1)),
        _mk_s("Liabilities:CardB", datetime.date(2026, 2, 2), datetime.date(2026, 4, 2)),
    ]
    ds_a = detect_duplicate_subscriptions(c_jan_mar, [])[0]
    ds_b = detect_duplicate_subscriptions(c_feb_apr, [])[0]
    assert ds_a.alert_key == ds_b.alert_key

    # CLI combinations: --dry-run-notify --fail-on-high, zero env reads, missing dir not created
    missing_dir_ns = tmp_path / "does_not_exist" / "notify-state.yaml"
    monkeypatch.delenv("TEST_SC_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("TEST_SC_WEBHOOK_SECRET", raising=False)
    with patch("os.environ.get", wraps=os.environ.get) as env_spy:
        rc_dry = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--notify",
                "hook_main",
                "--notify-state",
                str(missing_dir_ns),
                "--dry-run-notify",
                "--fail-on-high",
            ]
        )
    assert rc_dry == 2
    assert not missing_dir_ns.parent.exists()
    queried = {call.args[0] for call in env_spy.call_args_list if call.args}
    assert "TEST_SC_WEBHOOK_URL" not in queried
    assert "TEST_SC_WEBHOOK_SECRET" not in queried

    # --annotate-ledger --write --notify aborts before mutating .bean on unset env
    bean_bytes_orig = bean.read_bytes()
    assert (
        main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--annotate-ledger",
                "--write",
                "--notify",
                "hook_main",
            ]
        )
        == 1
    )
    assert bean.read_bytes() == bean_bytes_orig

    # Valid --annotate-ledger --write --notify updates both .bean and notify-state.yaml
    ann_ns = tmp_path / "ann-notify.yaml"
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "syn-" + "val-2")
    ann_opener = _RecordingOpener(status=200)
    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=ann_opener),
    ):
        rc_ann = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--annotate-ledger",
                "--write",
                "--notify",
                "hook_main",
                "--notify-state",
                str(ann_ns),
            ]
        )
    assert rc_ann == 0
    assert 'spendcomb_status: "flagged"' in bean.read_text(encoding="utf-8")
    assert ann_ns.exists()
    assert len(ann_opener.requests) == 1


def test_pr76_coderabbit_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from spendcomb.cli import _write_dry_run_preview
    from spendcomb.config import SpendCombConfig

    # 1. --dry-run-notify rejects --write and --html before mutating anything
    bean = tmp_path / "ledger.bean"
    state = tmp_path / "state.yaml"
    cfg = tmp_path / "spendcomb.yaml"
    html_out = tmp_path / "report.html"
    _write_sim_bean(bean)
    _write_sim_state(state)
    _write_notifier_config(cfg, include_ha=True)
    orig_bean = bean.read_bytes()
    assert (
        main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--annotate-ledger",
                "--write",
                "--notify",
                "hook_main",
                "--dry-run-notify",
            ]
        )
        == 1
    )
    assert bean.read_bytes() == orig_bean
    assert (
        main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--html",
                str(html_out),
                "--notify",
                "hook_main",
                "--dry-run-notify",
            ]
        )
        == 1
    )
    assert not html_out.exists()

    # 2. Invalid credential syntax / newline token fails during preparation before any send or write
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/hook")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "syn-" + "sec")
    monkeypatch.setenv("TEST_SC_HA_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_SC_HA_TOKEN", "bad\nInjected: 1")
    with patch("spendcomb.notifiers.webhook.build_safe_opener") as wh_open:
        assert (
            main(
                [
                    "scan",
                    str(bean),
                    "--state",
                    str(state),
                    "--config",
                    str(cfg),
                    "--annotate-ledger",
                    "--write",
                    "--notify",
                    "all",
                ]
            )
            == 1
        )
    wh_open.assert_not_called()
    assert bean.read_bytes() == orig_bean

    monkeypatch.setenv("TEST_SC_HA_URL", "http://127.0.0.1:8123?q=1")
    monkeypatch.setenv("TEST_SC_HA_TOKEN", "valid-" + "tok")
    assert main(["scan", "--sandbox", "--config", str(cfg), "--notify", "ha_home"]) == 1

    # 3. _write_dry_run_preview sanitizes terminal escape sequences in currency
    f_esc = Finding(
        rule_id="mad_outlier",
        severity="high",
        title="t",
        detail="d",
        account="Liabilities:CardA",
        currency="USD\x1b[2J",
        amount=Decimal("40.00"),
        event_date=datetime.date(2026, 10, 5),
        alert_key="mad_outlier:000000000000000000000001",
    )
    _write_dry_run_preview("hook_main", [(f_esc.alert_key or "", f_esc)])
    err = capsys.readouterr().err
    assert "\x1b" not in err

    # 4. dormant_account alert_key includes normalized merchant subject (no alpha/zulu collision)
    dorm_cfg = SpendCombConfig(dormant_accounts=("Liabilities:Dormant",), dormant_days=90)
    zulu_only = [
        Transaction(
            tx_id="t-old",
            posted_date=datetime.date(2026, 1, 1),
            account="Liabilities:Dormant",
            payee="OldCo",
            narration="seed",
            amount=Decimal("10.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="t-zulu",
            posted_date=datetime.date(2026, 10, 5),
            account="Liabilities:Dormant",
            payee="ZuluStore",
            narration="charge",
            amount=Decimal("40.00"),
            currency="USD",
        ),
    ]
    alpha_and_zulu = [
        zulu_only[0],
        Transaction(
            tx_id="t-alpha",
            posted_date=datetime.date(2026, 10, 5),
            account="Liabilities:Dormant",
            payee="AlphaStore",
            narration="charge",
            amount=Decimal("40.00"),
            currency="USD",
        ),
        zulu_only[1],
    ]
    k_zulu_1 = [
        f.alert_key
        for f in run_scan(
            zulu_only, config=dorm_cfg, as_of_date=datetime.date(2026, 10, 6)
        ).findings
        if f.rule_id == "dormant_account" and f.event_date == datetime.date(2026, 10, 5)
    ]
    k_both = {
        f.alert_key
        for f in run_scan(
            alpha_and_zulu, config=dorm_cfg, as_of_date=datetime.date(2026, 10, 6)
        ).findings
        if f.rule_id == "dormant_account" and f.event_date == datetime.date(2026, 10, 5)
    }
    assert len(k_zulu_1) == 1
    assert len(k_both) == 2
    assert k_zulu_1[0] in k_both

    # 5. Post-delivery state save failure on notifier 1 does not skip notifier 2
    monkeypatch.setenv("TEST_SC_HA_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_SC_HA_TOKEN", "valid-" + "tok")
    wh_ok = _RecordingOpener(status=200)
    ha_ok = _RecordingOpener(status=200)
    orig_save = NotifyStateStore.save
    calls = {"n": 0}

    def _fail_first_save(self: NotifyStateStore, path: Path) -> Path:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("disk full")
        return orig_save(self, path)

    with (
        patch("spendcomb.notifiers.webhook.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.notifiers.webhook.build_safe_opener", return_value=wh_ok),
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=ha_ok),
        patch.object(NotifyStateStore, "save", _fail_first_save),
    ):
        rc_s = main(
            [
                "scan",
                str(bean),
                "--state",
                str(state),
                "--config",
                str(cfg),
                "--as-of",
                "2026-10-06",
                "--notify",
                "all",
            ]
        )
    assert rc_s == 1
    assert len(ha_ok.requests) == 1
    assert len(wh_ok.requests) == 1
    err_s = capsys.readouterr().err
    assert "Failed to record notify state" in err_s

    # 6. HA chunked delivery: chunk 1 succeeds (5 keys), chunk 2 fails (1 key) -> partial persist
    six = [
        Finding(
            rule_id="zombie_renewal",
            severity="high",
            title=f"Alert {i}",
            detail="d",
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal("10.00"),
            event_date=datetime.date(2026, 11, i + 1),
            alert_key=f"zombie_renewal:{i:024x}",
        )
        for i in range(6)
    ]

    class _ChunkOpener:
        def __init__(self) -> None:
            self.n = 0

        def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
            self.n += 1
            return _FakeResp(status=200 if self.n == 1 else 503)

    ha_n = HomeAssistantNotifier(
        "http://127.0.0.1:8123",
        "tok",
        allow_local_targets=True,
        min_severity="high",
    )
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_ChunkOpener(),
        ),
    ):
        delivered, ok = ha_n.deliver(six)
    assert ok is False
    assert len(delivered) == 5
    assert "zombie_renewal:" + f"{5:024x}" not in delivered


def test_html_path_must_not_collide_with_notify_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "spendcomb.yaml"
    _write_notifier_config(cfg)
    monkeypatch.setenv("TEST_SC_WEBHOOK_URL", "https://hooks.example.com/x")
    monkeypatch.setenv("TEST_SC_WEBHOOK_SECRET", "s3cret")
    shared = tmp_path / "notify-state.yaml"
    code = main(
        [
            "scan",
            "--sandbox",
            "--config",
            str(cfg),
            "--notify",
            "hook_main",
            "--notify-state",
            str(shared),
            "--html",
            str(shared),
        ]
    )
    assert code == 1
    assert not shared.exists()


def test_notify_state_save_refuses_over_document_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from spendcomb.exceptions import InputLimitError

    path = tmp_path / "notify-state.yaml"
    store = NotifyStateStore()
    store.notifiers["a"] = {"k1": datetime.date(2026, 1, 1)}
    store.save(path)
    before = path.read_text()
    monkeypatch.setenv("SPENDCOMB_MAX_DOCUMENT_BYTES", "10")
    with pytest.raises(InputLimitError):
        store.save(path)
    assert path.read_text() == before


def test_ha_account_routing_config_validation_and_ordering(tmp_path: Path) -> None:
    good = tmp_path / "good.yaml"
    good.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    default_service: mobile_app_shared_tablet\n"
        "    account_routing:\n"
        "      'Liabilities:CardA*': mobile_app_card_a_phone\n"
        "      'Liabilities:CardB': mobile_app_card_b_phone\n"
        "      'Liabilities:Card*': mobile_app_fallback_cards\n",
        encoding="utf-8",
    )
    cfg = load_config(good)
    ha = cfg.notifiers["ha_home"]
    assert ha.service == "mobile_app_shared_tablet"
    assert ha.account_routing == (
        ("Liabilities:CardA*", "mobile_app_card_a_phone"),
        ("Liabilities:CardB", "mobile_app_card_b_phone"),
        ("Liabilities:Card*", "mobile_app_fallback_cards"),
    )

    both = tmp_path / "both.yaml"
    both.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    service: mobile_app_a\n"
        "    default_service: mobile_app_b\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="default_service"):
        load_config(both)

    notify_prefix = tmp_path / "prefix.yaml"
    notify_prefix.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    account_routing:\n"
        "      'Liabilities:CardA': notify.mobile_app_card_a_phone\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"ha_home.*account_routing.*notify\."):
        load_config(notify_prefix)

    def_prefix = tmp_path / "def_prefix.yaml"
    def_prefix.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    default_service: notify.mobile_app_shared\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match=r"ha_home.*default_service.*notify\."):
        load_config(def_prefix)

    svc_plus_null_def = tmp_path / "svc_null_def.yaml"
    svc_plus_null_def.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    service: mobile_app_a\n"
        "    default_service: null\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="default_service"):
        load_config(svc_plus_null_def)

    unsafe_key = tmp_path / "unsafe_key.yaml"
    unsafe_key.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HA_URL\n"
        "    token_env: TEST_HA_TOKEN\n"
        "    account_routing:\n"
        '      "secret-tok-xyz\\u001b[2J": "BAD-SVC"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as unsafe_exc:
        load_config(unsafe_key)
    unsafe_msg = str(unsafe_exc.value)
    assert "account_routing[entry #1]" in unsafe_msg
    assert "secret-tok-xyz" not in unsafe_msg
    assert "\x1b" not in unsafe_msg
    assert "BAD-SVC" not in unsafe_msg

    for label, yaml_body in (
        ("bad_def", "    default_service: 'BAD-NAME'\n"),
        ("bad_type", "    account_routing: ['not-a-map']\n"),
        ("null_routing", "    account_routing: null\n"),
        ("empty_pat", "    account_routing:\n      '': mobile_app_a\n"),
        ("ws_pat", "    account_routing:\n      '   ': mobile_app_a\n"),
        ("non_str_key", "    account_routing:\n      123: mobile_app_a\n"),
        ("non_str_svc", "    account_routing:\n      'Liabilities:*': 123\n"),
    ):
        p = tmp_path / f"{label}.yaml"
        p.write_text(
            "notifiers:\n"
            "  ha_home:\n"
            "    kind: home_assistant\n"
            "    url_env: TEST_HA_URL\n"
            "    token_env: TEST_HA_TOKEN\n" + yaml_body,
            encoding="utf-8",
        )
        with pytest.raises(ConfigurationError, match="ha_home"):
            load_config(p)

    # Direct constructor validates bad service/routing shapes with ConfigurationError (no echo).
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        with pytest.raises(ConfigurationError) as bad_svc_exc:
            HomeAssistantNotifier("https://ha.example.com", "tok", service="BAD SECRET")
        assert "BAD SECRET" not in str(bad_svc_exc.value)
        for bad_routes in (
            "Liabilities:CardA",
            {"Liabilities:CardA": "mobile_app_a"},
            [123],
            ["ab"],
            [("Liabilities:CardA",)],
            [("Liabilities:CardA", "mobile_app_a", "extra")],
            [("   ", "mobile_app_a")],
            [("Liabilities:CardA", "BAD-TARGET")],
        ):
            with pytest.raises(ConfigurationError):
                HomeAssistantNotifier(
                    "https://ha.example.com",
                    "tok",
                    account_routing=bad_routes,  # type: ignore[arg-type]
                )


def test_ha_account_routing_end_to_end_partial_retry_and_dry_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from spendcomb.notifiers.home_assistant import resolve_ha_service

    # Overlapping case-sensitive globs; shared rules always route to default_service.
    routing = (
        ("Liabilities:CardA*", "mobile_app_card_a_phone"),
        ("Liabilities:Card*", "mobile_app_fallback_cards"),
        ("Liabilities:CardB", "mobile_app_card_b_phone"),
    )

    def _f(rule_id: str, account: str, idx: int) -> Finding:
        return Finding(
            rule_id=rule_id,
            severity="high",
            title=f"Title {idx}",
            detail="Detail",
            account=account,
            currency="USD",
            amount=Decimal("25.00"),
            event_date=datetime.date(2026, 11, idx + 1),
            tx_id=f"tx-r-{idx}",
            merchant_key=f"m{idx}",
            alert_key=f"{rule_id}:{idx:024x}",
        )

    assert (
        resolve_ha_service(
            _f("price_hike", "Liabilities:CardA", 1),
            account_routing=routing,
            default_service="mobile_app_shared",
        )
        == "mobile_app_card_a_phone"
    )
    assert (
        resolve_ha_service(
            _f("price_hike", "Liabilities:CardB", 5),
            account_routing=routing,
            default_service="mobile_app_shared",
        )
        == "mobile_app_fallback_cards"
    )
    assert (
        resolve_ha_service(
            _f("price_hike", "liabilities:carda", 2),
            account_routing=routing,
            default_service="mobile_app_shared",
        )
        == "mobile_app_shared"
    )
    assert (
        resolve_ha_service(
            _f("refund_overdue", "Liabilities:CardA", 3),
            account_routing=routing,
            default_service="mobile_app_shared",
        )
        == "mobile_app_shared"
    )
    assert (
        resolve_ha_service(
            _f("duplicate_subscription", "Liabilities:CardB", 4),
            account_routing=routing,
            default_service="mobile_app_shared",
        )
        == "mobile_app_shared"
    )

    # Full CLI test with account alias, two mapped cards, one unmapped, and one refund_overdue.
    csv_path = tmp_path / "cards.csv"
    csv_path.write_text(
        "date,account,payee,narration,amount,currency,status,tx_id\n"
        "2026-09-01,Assets:Checking,WarmupShop,Seed,10.00,USD,posted,R-W0\n"
        "2026-11-01,Card Ending 1111,ShopA,Big A,400.00,USD,posted,R-A1\n"
        "2026-11-02,Liabilities:CardB,ShopB,Big B,410.00,USD,posted,R-B1\n"
        "2026-11-03,Liabilities:OtherCard,ShopC,Big C,420.00,USD,posted,R-C1\n",
        encoding="utf-8",
    )
    state_path = tmp_path / "state.yaml"
    StateStore(
        subscriptions={
            "oldsub": SubscriptionRule(
                slug="oldsub",
                merchant_match="oldsub",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("15.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 10, 1),
                expected_refund=Decimal("15.00"),
                refund_due_by=datetime.date(2026, 10, 20),
            )
        }
    ).save(state_path)
    cfg_path = tmp_path / "spendcomb.yaml"
    cfg_path.write_text(
        "allow_local_targets: true\n"
        "account_aliases:\n"
        "  'Card Ending 1111': 'Liabilities:CardA'\n"
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_SC_HA_URL\n"
        "    token_env: TEST_SC_HA_TOKEN\n"
        "    min_severity: medium\n"
        "    default_service: mobile_app_shared\n"
        "    account_routing:\n"
        "      'Liabilities:CardA*': mobile_app_card_a_phone\n"
        "      'Liabilities:CardB': mobile_app_card_b_phone\n",
        encoding="utf-8",
    )
    notify_state = tmp_path / "notify-state.yaml"

    # Dry-run shows target service per alert with zero env/DNS/HTTP/writes.
    monkeypatch.delenv("TEST_SC_HA_URL", raising=False)
    monkeypatch.delenv("TEST_SC_HA_TOKEN", raising=False)
    with (
        patch("spendcomb.notifiers.home_assistant.resolve_pinned_address") as dns_mock,
        patch("spendcomb.notifiers.home_assistant.build_safe_opener") as op_mock,
    ):
        rc_dry = main(
            [
                "scan",
                str(csv_path),
                "--state",
                str(state_path),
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
    op_mock.assert_not_called()
    assert not notify_state.exists()
    dry_err = capsys.readouterr().err
    dry_lines = [line for line in dry_err.splitlines() if line.startswith("  - ")]
    assert len(dry_lines) == 4
    service_by_rule_or_amt = {}
    for line in dry_lines:
        assert "service=" in line
        if "400.00" in line:
            service_by_rule_or_amt["shopa"] = line
        elif "410.00" in line:
            service_by_rule_or_amt["shopb"] = line
        elif "420.00" in line:
            service_by_rule_or_amt["shopc"] = line
        elif "refund_overdue" in line:
            service_by_rule_or_amt["oldsub"] = line
    assert "service=mobile_app_card_a_phone" in service_by_rule_or_amt["shopa"]
    assert "service=mobile_app_card_b_phone" in service_by_rule_or_amt["shopb"]
    assert "service=mobile_app_shared" in service_by_rule_or_amt["shopc"]
    assert "service=mobile_app_shared" in service_by_rule_or_amt["oldsub"]

    # Partial failure: CardB fails (503); CardA and shared succeed and persist.
    monkeypatch.setenv("TEST_SC_HA_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_SC_HA_TOKEN", "ha-tok-synth")
    sent_by_svc: dict[str, list[str]] = {}

    class _PerServiceOpener:
        def __init__(self, *, fail_b: bool) -> None:
            self.fail_b = fail_b

        def open(self, req: Any, timeout: float = 10.0) -> Any:
            svc = req.full_url.rsplit("/", 1)[-1]
            body = json.loads(req.data.decode("utf-8"))
            sent_by_svc.setdefault(svc, []).append(body["message"])
            status = 503 if (self.fail_b and svc == "mobile_app_card_b_phone") else 200
            if status >= 400:
                import urllib.error

                raise urllib.error.HTTPError(req.full_url, status, "err", {}, BytesIO(b""))  # type: ignore[arg-type]

            class _Resp:
                def __init__(self) -> None:
                    self.status = status
                    self._done = False

                def getcode(self) -> int:
                    return self.status

                def read(self, _n: int = -1) -> bytes:
                    if self._done:
                        return b""
                    self._done = True
                    return b"{}"

                def close(self) -> None:
                    return None

                def __enter__(self) -> Any:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            return _Resp()

    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_PerServiceOpener(fail_b=True),
        ),
    ):
        rc1 = main(
            [
                "scan",
                str(csv_path),
                "--state",
                str(state_path),
                "--config",
                str(cfg_path),
                "--as-of",
                "2026-11-10",
                "--notify",
                "ha_home",
            ]
        )
    assert rc1 == 1
    assert set(sent_by_svc) == {
        "mobile_app_card_a_phone",
        "mobile_app_card_b_phone",
        "mobile_app_shared",
    }
    assert "shopa" in sent_by_svc["mobile_app_card_a_phone"][0]
    assert "shopb" not in sent_by_svc["mobile_app_card_a_phone"][0]
    assert "oldsub" not in sent_by_svc["mobile_app_card_a_phone"][0]
    assert "shopb" in sent_by_svc["mobile_app_card_b_phone"][0]
    assert "shopc" in sent_by_svc["mobile_app_shared"][0]
    assert "oldsub" in sent_by_svc["mobile_app_shared"][0]
    assert "shopa" not in sent_by_svc["mobile_app_shared"][0]
    assert len(NotifyStateStore.load(notify_state).seen_keys("ha_home")) == 3

    # Retry sends ONLY CardB.
    sent_by_svc.clear()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="127.0.0.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_PerServiceOpener(fail_b=False),
        ),
    ):
        rc2 = main(
            [
                "scan",
                str(csv_path),
                "--state",
                str(state_path),
                "--config",
                str(cfg_path),
                "--as-of",
                "2026-11-10",
                "--notify",
                "ha_home",
            ]
        )
    assert rc2 == 0
    assert list(sent_by_svc) == ["mobile_app_card_b_phone"]
    assert len(NotifyStateStore.load(notify_state).seen_keys("ha_home")) == 4


def test_ha_routing_mixed_notification_id_multichunk_and_midloop_dns_error() -> None:
    """Verify persistent_notification id, per-service chunking, and mid-loop DNS failure."""
    with patch(
        "spendcomb.notifiers.home_assistant.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        notifier = HomeAssistantNotifier(
            "https://ha.example.com",
            "ha-tok",
            service="persistent_notification",
            account_routing=(
                ("Liabilities:CardA*", "mobile_app_card_a_phone"),
                ("Liabilities:CardB", "mobile_app_card_b_phone"),
            ),
            min_severity="medium",
        )

    def _f(account: str, idx: int) -> Finding:
        return Finding(
            rule_id="price_hike",
            severity="high",
            title=f"Alert {idx}",
            detail="Detail",
            account=account,
            currency="USD",
            amount=Decimal("20.00"),
            event_date=datetime.date(2026, 11, 1),
            tx_id=f"tx-m-{idx}",
            merchant_key=f"mk{idx}",
            alert_key=f"price_hike:{idx:024x}",
        )

    # Mixed persistent_notification + mobile_app_*: notification_id only on persistent_notification.
    payloads: list[tuple[str, dict[str, Any]]] = []

    class _CaptureOpener:
        def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
            payloads.append((req.full_url, json.loads(req.data.decode("utf-8"))))
            return _FakeResp(status=200)

    mixed = [_f("Liabilities:Other", 1), _f("Liabilities:CardA", 2)]
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_CaptureOpener(),
        ),
    ):
        delivered, ok = notifier.deliver(mixed)
    assert ok is True
    assert len(delivered) == 2
    by_url = {url: body for url, body in payloads}
    pn_url = "https://ha.example.com/api/services/persistent_notification/create"
    ma_url = "https://ha.example.com/api/services/notify/mobile_app_card_a_phone"
    assert str(by_url[pn_url].get("notification_id", "")).startswith("spendcomb_alerts_")
    assert "notification_id" not in by_url[ma_url]

    # Multi-chunk: 6 CardA alerts (2nd fails) + 1 CardB alert (succeeds); check total_count.
    chunk_log: list[tuple[str, str]] = []
    call_idx = {"card_a": 0}

    class _ChunkOpener:
        def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
            body = json.loads(req.data.decode("utf-8"))
            svc = req.full_url.rsplit("/", 1)[-1]
            chunk_log.append((svc, body["title"]))
            if svc == "mobile_app_card_a_phone":
                call_idx["card_a"] += 1
                if call_idx["card_a"] == 2:
                    return _FakeResp(status=503)
            return _FakeResp(status=200)

    multi = [_f("Liabilities:CardA", i) for i in range(10, 16)] + [_f("Liabilities:CardB", 20)]
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_ChunkOpener(),
        ),
    ):
        delivered2, ok2 = notifier.deliver(multi)
    assert ok2 is False
    assert len(delivered2) == 6
    assert f"price_hike:{15:024x}" not in delivered2
    assert f"price_hike:{20:024x}" in delivered2
    assert ("mobile_app_card_a_phone", "SpendComb: 6 new medium+ alert(s)") in chunk_log
    assert ("mobile_app_card_b_phone", "SpendComb: 1 new medium+ alert(s)") in chunk_log

    # Mid-loop UnsafeEndpointError preserves earlier 2xx keys.
    dns_calls = {"n": 0}

    def _flaky_dns(_url: str, *, allow_local_targets: bool = False) -> str:
        dns_calls["n"] += 1
        if dns_calls["n"] == 2:
            raise UnsafeEndpointError("blocked mid-loop")
        return "192.0.2.1"

    dns_batch = [_f("Liabilities:CardA", 30), _f("Liabilities:CardB", 31)]
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            side_effect=_flaky_dns,
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_RecordingOpener(status=200),
        ),
    ):
        delivered3, ok3 = notifier.deliver(dns_batch)
    assert ok3 is False
    assert delivered3 == [f"price_hike:{30:024x}"]

    # Malformed redirect Location raises ValueError in urllib; catch it and preserve earlier 2xx.
    redir_calls = {"n": 0}

    def _malformed_redirect(*_args: object, **_kwargs: object) -> int | None:
        redir_calls["n"] += 1
        if redir_calls["n"] == 2:
            raise ValueError("Invalid IPv6 URL")
        return 200

    redir_batch = [_f("Liabilities:CardA", 40), _f("Liabilities:CardB", 41)]
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.1",
        ),
        patch(
            "spendcomb.notifiers.home_assistant.build_safe_opener",
            return_value=_RecordingOpener(status=200),
        ),
        patch(
            "spendcomb.notifiers.home_assistant.send_pinned_request",
            side_effect=_malformed_redirect,
        ),
    ):
        delivered4, ok4 = notifier.deliver(redir_batch)
    assert ok4 is False
    assert delivered4 == [f"price_hike:{40:024x}"]
