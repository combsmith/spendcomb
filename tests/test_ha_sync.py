"""Tests for Story #88: outbound Home Assistant Local To-do client and `spendcomb ha-sync`."""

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

from spendcomb.action_tokens import issue_action_ids
from spendcomb.cli import main
from spendcomb.config import load_config
from spendcomb.detectors.lifecycle import detect_refund_overdue, detect_zombie_renewals
from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.ha_sync import (
    HA_TODO_RESPONSE_MAX_BYTES,
    HomeAssistantTodoClient,
    select_inbox_notifier,
)
from spendcomb.models import SubscriptionRule
from spendcomb.notify_state import NotifyStateStore
from spendcomb.state import StateStore

_TEST_HMAC_KEY = "synthetic-ha-sync-hmac-value-for-tests-only-123"
_FIXED_UTC = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.UTC)
_ISSUED_UTC = datetime.datetime(2026, 12, 9, 12, 0, 0, tzinfo=datetime.UTC)


class _FakeResp:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self.status = status
        self._buf = BytesIO(body)

    def getcode(self) -> int:
        return self.status

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _FakeTodoOpener:
    def __init__(
        self,
        items: list[dict[str, Any]],
        *,
        fail_remove_uids: set[str] | None = None,
        get_status: int = 200,
        raw_get_body: bytes | None = None,
        inbox_entity: str = "todo.spendcomb_inbox",
    ) -> None:
        self.items = list(items)
        self.fail_remove_uids = fail_remove_uids or set()
        self.get_status = get_status
        self.raw_get_body = raw_get_body
        self.inbox_entity = inbox_entity
        self.requests: list[tuple[str, dict[str, Any], str | None]] = []

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
        payload = json.loads(req.data.decode("utf-8"))
        auth = req.get_header("Authorization")
        self.requests.append((req.full_url, payload, auth))
        if req.full_url.endswith("/api/services/todo/get_items?return_response"):
            if self.raw_get_body is not None:
                return _FakeResp(self.raw_get_body, status=self.get_status)
            body = json.dumps(
                {
                    "changed_states": [],
                    "service_response": {self.inbox_entity: {"items": list(self.items)}},
                }
            ).encode("utf-8")
            return _FakeResp(body, status=self.get_status)
        if req.full_url.endswith("/api/services/todo/remove_item"):
            uid = payload["item"]
            if uid in self.fail_remove_uids:
                return _FakeResp(b"{}", status=503)
            self.items = [it for it in self.items if it["uid"] != uid]
            return _FakeResp(b"{}", status=200)
        return _FakeResp(b"{}", status=404)


def _write_ha_cfg(path: Path, *, extra_notifier: bool = False) -> None:
    extra = (
        "  ha_backup:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HS_URL\n"
        "    token_env: TEST_HS_TOK\n"
        "    action_secret_env: TEST_HS_ACT\n"
        "    inbox_entity: todo.backup_inbox\n"
        if extra_notifier
        else ""
    )
    path.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_HS_URL\n"
        "    token_env: TEST_HS_TOK\n"
        "    action_secret_env: TEST_HS_ACT\n"
        "    inbox_entity: todo.spendcomb_inbox\n"
        "    service: mobile_app_card_a_phone\n"
        "    min_severity: medium\n" + extra,
        encoding="utf-8",
    )


def test_todo_client_ssrf_bounds_and_malformed_responses() -> None:
    with pytest.raises(UnsafeEndpointError):
        HomeAssistantTodoClient("http://127.0.0.1:8123", "ha-tok", allow_local_targets=False)
    with pytest.raises(ConfigurationError):
        HomeAssistantTodoClient("http://127.0.0.1:8123?q=1", "ha-tok", allow_local_targets=True)
    with pytest.raises(ConfigurationError):
        HomeAssistantTodoClient("http://127.0.0.1:8123", "bad\ntok", allow_local_targets=True)

    with patch(
        "spendcomb.ha_sync.resolve_pinned_address",
        return_value="192.0.2.1",
    ):
        client = HomeAssistantTodoClient("https://homeassistant.example", "tok-secret-999")

    # Happy path verifies ?return_response and status: ["needs_action"]
    opener = _FakeTodoOpener(
        [{"uid": "u1", "summary": "SPENDCOMB_LEGIT_" + "A" * 26, "status": "needs_action"}]
    )
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="192.0.2.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=opener),
    ):
        items = client.get_items("todo.spendcomb_inbox")
        client.remove_item("todo.spendcomb_inbox", "u1")
    assert len(items) == 1 and items[0].uid == "u1"
    assert opener.requests[0][0].endswith("/api/services/todo/get_items?return_response")
    assert opener.requests[0][1] == {
        "entity_id": "todo.spendcomb_inbox",
        "status": ["needs_action"],
    }
    assert opener.requests[0][2] == "Bearer tok-secret-999"
    assert opener.requests[1][1] == {"entity_id": "todo.spendcomb_inbox", "item": "u1"}
    assert opener.items == []

    # Oversized (>1 MiB), non-2xx, and malformed JSON/shape fail closed without leaking secrets.
    bad_bodies: list[tuple[int, bytes]] = [
        (500, b"{}"),
        (200, b"not-json"),
        (200, b"[]"),
        (200, b"{}"),
        (200, b'{"service_response":{}}'),
        (200, b'{"service_response":{"todo.spendcomb_inbox":{"items":"bad"}}}'),
        (200, b'{"service_response":{"todo.spendcomb_inbox":{"items":["bad"]}}}'),
        (
            200,
            b'{"service_response":{"todo.spendcomb_inbox":{"items":[{"uid":"","summary":"x"}]}}}',
        ),
        (200, b'{"service_response":{"todo.spendcomb_inbox":{"items":[{"uid":"u","summary":1}]}}}'),
        (200, b"x" * (HA_TODO_RESPONSE_MAX_BYTES + 10)),
    ]
    for status, raw_body in bad_bodies:
        bad_opener = _FakeTodoOpener([], get_status=status, raw_get_body=raw_body)
        with (
            patch("spendcomb.ha_sync.resolve_pinned_address", return_value="192.0.2.1"),
            patch("spendcomb.ha_sync.build_safe_opener", return_value=bad_opener),
            pytest.raises(ConfigurationError) as exc_info,
        ):
            client.get_items("todo.spendcomb_inbox")
        assert "tok-secret-999" not in str(exc_info.value)
        assert "homeassistant.example" not in str(exc_info.value)

    with pytest.raises(ConfigurationError):
        client.remove_item("todo.spendcomb_inbox", "bad\nuid")
    with pytest.raises(ConfigurationError):
        client.get_items("sensor.wrong_domain")


def test_select_inbox_notifier_rules(tmp_path: Path) -> None:
    empty_cfg = tmp_path / "empty.yaml"
    empty_cfg.write_text("notifiers: {}\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="No Home Assistant notifier"):
        select_inbox_notifier(load_config(empty_cfg), None)

    multi_cfg = tmp_path / "multi.yaml"
    _write_ha_cfg(multi_cfg, extra_notifier=True)
    loaded = load_config(multi_cfg)
    with pytest.raises(ConfigurationError, match="--notifier"):
        select_inbox_notifier(loaded, None)
    assert select_inbox_notifier(loaded, "ha_backup")[0] == "ha_backup"
    with pytest.raises(ConfigurationError):
        select_inbox_notifier(loaded, "missing")


def test_ha_sync_dry_run_write_refund_zombie_multicard_and_crash_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from spendcomb.adapters import load_sources
    from spendcomb.engine import run_scan

    csv_path = tmp_path / "cards.csv"
    csv_path.write_text(
        "date,account,payee,narration,amount,currency,status,tx_id\n"
        # CardA StreamA price_hike (tracked active with expected_refund + refund_due_by)
        "2026-08-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,SA1\n"
        "2026-09-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,SA2\n"
        "2026-10-01,Liabilities:CardA,StreamA,Sub,10.00,USD,posted,SA3\n"
        "2026-11-01,Liabilities:CardA,StreamA,Sub,18.00,USD,posted,SA4\n"
        # CardB StreamA price_hike (same merchant on second card, untracked)
        "2026-08-01,Liabilities:CardB,StreamA,Sub,10.00,USD,posted,SB1\n"
        "2026-09-01,Liabilities:CardB,StreamA,Sub,10.00,USD,posted,SB2\n"
        "2026-10-01,Liabilities:CardB,StreamA,Sub,10.00,USD,posted,SB3\n"
        "2026-11-01,Liabilities:CardB,StreamA,Sub,20.00,USD,posted,SB4\n"
        # Already-canceled OldSub zombie_renewal (canceled_at MUST stay 2026-10-01)
        "2026-11-05,Liabilities:CardA,OldSub,Charge,15.00,USD,posted,Z1\n"
        # Duplicate charge (fraud)
        "2026-11-06,Liabilities:CardA,DupCo,C1,40.00,USD,posted,D1\n"
        "2026-11-06,Liabilities:CardA,DupCo,C2,40.00,USD,posted,D2\n",
        encoding="utf-8",
    )
    state_path = tmp_path / "state.yaml"
    StateStore(
        subscriptions={
            "streama": SubscriptionRule(
                slug="streama",
                merchant_match="streama",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("10.00"),
                status="active",
                expected_refund=Decimal("8.00"),
                refund_due_by=datetime.date(2026, 11, 15),
            ),
            "oldsub": SubscriptionRule(
                slug="oldsub",
                merchant_match="oldsub",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("15.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 10, 1),
            ),
        }
    ).save(state_path)
    cfg_path = tmp_path / "spendcomb.yaml"
    _write_ha_cfg(cfg_path)
    notify_state = tmp_path / "notify-state.yaml"
    cfg = load_config(cfg_path)
    txs, removed_ids, _ = load_sources([(csv_path, "csv")], config=cfg)
    scan_res = run_scan(
        txs,
        config=cfg,
        state=StateStore.load(state_path),
        as_of_date=datetime.date(2026, 12, 10),
        removed_ids=removed_ids,
    )

    f_card_a = next(
        f
        for f in scan_res.findings
        if f.rule_id == "price_hike" and f.account == "Liabilities:CardA"
    )
    f_card_b = next(
        f
        for f in scan_res.findings
        if f.rule_id == "price_hike" and f.account == "Liabilities:CardB"
    )
    f_zombie = next(f for f in scan_res.findings if f.rule_id == "zombie_renewal")
    f_dup = next(f for f in scan_res.findings if f.rule_id == "duplicate_charge")
    assert f_card_a.alert_key and f_card_b.alert_key and f_zombie.alert_key and f_dup.alert_key

    ids_a, rec_a = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_card_a.alert_key,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED_UTC,
    )
    ids_b, rec_b = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_card_b.alert_key,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED_UTC,
    )
    ids_z, rec_z = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_zombie.alert_key,
        verdicts=("legit", "fraud"),
        issued_at=_ISSUED_UTC,
    )
    ids_d, rec_d = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_dup.alert_key,
        verdicts=("legit", "fraud"),
        issued_at=_ISSUED_UTC,
    )
    expired_ids, rec_exp = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="mad_outlier:000000000000000000000099",
        verdicts=("legit",),
        issued_at=_FIXED_UTC - datetime.timedelta(days=20),
    )
    missing_ids, rec_missing = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="mad_outlier:000000000000000000000088",
        verdicts=("legit",),
        issued_at=_ISSUED_UTC,
    )
    NotifyStateStore(pending_actions=[rec_a, rec_b, rec_z, rec_d, rec_exp, rec_missing]).save(
        notify_state
    )

    inbox_items = [
        {"uid": "u-unrelated", "summary": "Buy milk", "status": "needs_action"},
        {"uid": "u-unknown", "summary": "SPENDCOMB_FRAUD_" + "A" * 26, "status": "needs_action"},
        {"uid": "u-expired", "summary": expired_ids["legit"], "status": "needs_action"},
        {"uid": "u-missing", "summary": missing_ids["legit"], "status": "needs_action"},
        {"uid": "u-cancel-a", "summary": ids_a["cancel"], "status": "needs_action"},
        # Sibling tap on CardA in same run must classify as already_used and get removed.
        {"uid": "u-legit-a-sib", "summary": ids_a["legit"], "status": "needs_action"},
        {"uid": "u-cancel-b", "summary": ids_b["cancel"], "status": "needs_action"},
        {"uid": "u-legit-z", "summary": ids_z["legit"], "status": "needs_action"},
        {"uid": "u-fraud-d", "summary": ids_d["fraud"], "status": "needs_action"},
    ]
    monkeypatch.setenv("TEST_HS_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_HS_TOK", "tok-synth-xyz")
    monkeypatch.setenv("TEST_HS_ACT", _TEST_HMAC_KEY)

    # 1. Dry-run changes nothing, removes nothing, and never prints secrets/URLs/tokens.
    state_before = state_path.read_bytes()
    notify_before = notify_state.read_bytes()
    dry_opener = _FakeTodoOpener(inbox_items)
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=dry_opener),
        patch("spendcomb.ha_sync.datetime") as dt_mock,
    ):
        dt_mock.UTC = datetime.UTC
        dt_mock.datetime.now.return_value = _FIXED_UTC
        rc_dry = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state),
            ]
        )
    assert rc_dry == 0
    captured_dry = capsys.readouterr()
    assert state_path.read_bytes() == state_before
    assert notify_state.read_bytes() == notify_before
    assert len(dry_opener.requests) == 1  # get_items only
    for leak in ("Buy milk", "tok-synth-xyz", _TEST_HMAC_KEY, "127.0.0.1", ids_a["cancel"]):
        assert leak not in captured_dry.out
        assert leak not in captured_dry.err
    assert "expired=1" in captured_dry.err
    assert "unknown=1" in captured_dry.err

    # 2. First --write run simulates remove_item failure on u-cancel-a (crash after save/burn).
    live_opener = _FakeTodoOpener(inbox_items, fail_remove_uids={"u-cancel-a"})
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=live_opener),
        patch("spendcomb.ha_sync.datetime") as dt_mock,
    ):
        dt_mock.UTC = datetime.UTC
        dt_mock.datetime.now.return_value = _FIXED_UTC
        rc1 = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state),
                "--write",
            ]
        )
    assert rc1 == 1
    err1 = capsys.readouterr().err
    assert "recorded=4" in err1
    assert "already_used=1" in err1
    assert "expired=1" in err1
    assert "unknown=1" in err1
    assert "deferred=1" in err1
    assert "failed=1" in err1
    assert stat.S_IMODE(notify_state.stat().st_mode) == 0o600

    # Remaining items: unrelated, unknown, missing (deferred), and u-cancel-a (failed remove).
    assert {it["uid"] for it in live_opener.items} == {
        "u-unrelated",
        "u-unknown",
        "u-missing",
        "u-cancel-a",
    }

    st_after = StateStore.load(state_path)
    # CardA rule preserved expected_refund/refund_due_by and refund_overdue still fires.
    sub_a = st_after.subscriptions["streama"]
    assert sub_a.status == "canceled"
    assert sub_a.expected_refund == Decimal("8.00")
    assert sub_a.refund_due_by == datetime.date(2026, 11, 15)
    assert detect_refund_overdue([], [sub_a], as_of_date=datetime.date(2026, 12, 10))
    # CardB created a distinct rule slug (never overwrote CardA).
    card_b_rules = [r for r in st_after.subscriptions.values() if r.account == "Liabilities:CardB"]
    assert len(card_b_rules) == 1
    assert card_b_rules[0].slug != "streama"
    assert card_b_rules[0].status == "canceled"
    # OldSub kept its original canceled_at, so zombie_renewal still fires on later charges.
    assert st_after.subscriptions["oldsub"].canceled_at == datetime.date(2026, 10, 1)
    assert detect_zombie_renewals(
        [t for t in txs if t.tx_id == "Z1"],
        [st_after.subscriptions["oldsub"]],
    )
    # Every saved verdict carries note='via ha-push'.
    assert all(v.note == "via ha-push" for v in st_after.verdicts.values())
    assert {v.verdict for v in st_after.verdicts.values()} == {"cancel", "legit", "fraud"}

    # 3. Retry run sees u-cancel-a as already_used, removes it cleanly, and exits 0.
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=live_opener),
        patch("spendcomb.ha_sync.datetime") as dt_mock,
    ):
        dt_mock.UTC = datetime.UTC
        dt_mock.datetime.now.return_value = _FIXED_UTC
        live_opener.fail_remove_uids.clear()
        rc2 = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state),
                "--write",
            ]
        )
    assert rc2 == 0
    err2 = capsys.readouterr().err
    assert "recorded=0" in err2
    assert "already_used=1" in err2
    assert {it["uid"] for it in live_opener.items} == {"u-unrelated", "u-unknown", "u-missing"}


def test_ha_sync_beancount_preserves_canceled_at_and_handles_multisource(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("beancount")
    from spendcomb.adapters import load_sources
    from spendcomb.engine import run_scan

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    main_bean = ledger_dir / "main.bean"
    main_bean.write_text(
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Media USD\n\n"
        '2026-08-01 * "StreamCo" "Sub"\n'
        "  Expenses:Media  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n\n"
        '2026-09-01 * "StreamCo" "Sub"\n'
        "  Expenses:Media  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n\n"
        '2026-10-01 * "StreamCo" "Sub"\n'
        "  Expenses:Media  10.00 USD\n"
        "  Liabilities:CardA  -10.00 USD\n\n"
        '2026-11-01 * "StreamCo" "Sub"\n'
        "  Expenses:Media  20.00 USD\n"
        "  Liabilities:CardA  -20.00 USD\n",
        encoding="utf-8",
    )
    subs_bean = ledger_dir / "subscriptions.bean"
    subs_bean.write_text(
        '2026-01-01 custom "spendcomb-subscription" "streamco" 10.00 USD\n'
        '  merchant_match: "streamco"\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "canceled"\n'
        '  canceled_at: "2026-10-15"\n'
        '  expected_refund: "10.00"\n'
        '  refund_due_by: "2026-11-20"\n',
        encoding="utf-8",
    )
    state_path = tmp_path / "state.yaml"
    cfg_path = tmp_path / "spendcomb.yaml"
    _write_ha_cfg(cfg_path)
    notify_state = tmp_path / "notify-state.yaml"
    cfg = load_config(cfg_path)

    txs, removed_ids, _ = load_sources([(main_bean, "beancount")], config=cfg)
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives
    from spendcomb.state import merge_subscription_rules

    merged = merge_subscription_rules(
        StateStore(),
        load_user_subscription_directives(ledger_dir),
        state_label="state.yaml",
    )
    res = run_scan(
        txs,
        config=cfg,
        state=merged,
        as_of_date=datetime.date(2026, 12, 10),
        removed_ids=removed_ids,
    )
    f_hike = next(f for f in res.findings if f.rule_id == "zombie_renewal")
    assert f_hike.alert_key is not None
    # Issue a cancel action against the already-canceled subscriptions.bean rule.
    ids, rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_hike.alert_key,
        verdicts=("cancel",),
        issued_at=_ISSUED_UTC,
    )
    NotifyStateStore(pending_actions=[rec]).save(notify_state)
    opener = _FakeTodoOpener(
        [{"uid": "u-bean-cancel", "summary": ids["cancel"], "status": "needs_action"}]
    )
    monkeypatch.setenv("TEST_HS_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_HS_TOK", "tok-bean")
    monkeypatch.setenv("TEST_HS_ACT", _TEST_HMAC_KEY)
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=opener),
        patch("spendcomb.ha_sync.datetime") as dt_mock,
    ):
        dt_mock.UTC = datetime.UTC
        dt_mock.datetime.now.return_value = _FIXED_UTC
        rc = main(
            [
                "ha-sync",
                str(main_bean),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state),
                "--write",
            ]
        )
    assert rc == 0
    assert opener.items == []
    subs_text = subs_bean.read_text(encoding="utf-8")
    # Original canceled_at and refund fields remain completely intact.
    assert 'canceled_at: "2026-10-15"' in subs_text
    assert 'expected_refund: "10.00"' in subs_text
    assert 'refund_due_by: "2026-11-20"' in subs_text
    assert 'spendcomb_verdict: "cancel"' in main_bean.read_text(encoding="utf-8")
    assert 'spendcomb_note: "via ha-push"' in main_bean.read_text(encoding="utf-8")

    # Multi-source: charge arrives via --source CSV feed while its rule lives in subscriptions.bean.
    feed_csv = tmp_path / "feed.csv"
    feed_csv.write_text(
        "date,account,payee,narration,amount,currency,status,tx_id\n"
        "2026-08-02,Liabilities:CardA,FeedSub,Monthly,12.00,USD,posted,F1\n"
        "2026-09-02,Liabilities:CardA,FeedSub,Monthly,12.00,USD,posted,F2\n"
        "2026-10-02,Liabilities:CardA,FeedSub,Monthly,12.00,USD,posted,F3\n"
        "2026-11-02,Liabilities:CardA,FeedSub,Monthly,22.00,USD,posted,F4\n",
        encoding="utf-8",
    )
    with subs_bean.open("a", encoding="utf-8") as fh:
        fh.write(
            '\n2026-01-01 custom "spendcomb-subscription" "feedsub" 12.00 USD\n'
            '  merchant_match: "feedsub"\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  status: "active"\n'
            '  expected_refund: "6.00"\n'
            '  refund_due_by: "2026-12-01"\n'
        )
    txs_ms, rem_ms, _ = load_sources([(main_bean, "beancount"), (feed_csv, "csv")], config=cfg)
    merged_ms = merge_subscription_rules(
        StateStore.load(state_path),
        load_user_subscription_directives(ledger_dir),
        state_label="state.yaml",
    )
    res_ms = run_scan(
        txs_ms,
        config=cfg,
        state=merged_ms,
        as_of_date=datetime.date(2026, 12, 10),
        removed_ids=rem_ms,
    )
    f_feed = next(
        f for f in res_ms.findings if f.rule_id == "price_hike" and f.merchant_key == "feedsub"
    )
    assert f_feed.alert_key is not None
    ids_ms, rec_ms = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=f_feed.alert_key,
        verdicts=("cancel",),
        issued_at=_ISSUED_UTC,
    )
    ns_ms = NotifyStateStore.load(notify_state)
    ns_ms.add_pending_actions([rec_ms], now=_FIXED_UTC)
    ns_ms.save(notify_state)
    opener_ms = _FakeTodoOpener(
        [{"uid": "u-ms-cancel", "summary": ids_ms["cancel"], "status": "needs_action"}]
    )
    with (
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="127.0.0.1"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=opener_ms),
        patch("spendcomb.ha_sync.datetime") as dt_mock,
    ):
        dt_mock.UTC = datetime.UTC
        dt_mock.datetime.now.return_value = _FIXED_UTC
        rc_ms = main(
            [
                "ha-sync",
                str(main_bean),
                "--source",
                str(feed_csv),
                "--source-format",
                "csv",
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state),
                "--write",
            ]
        )
    assert rc_ms == 0
    assert opener_ms.items == []
    subs_after_ms = subs_bean.read_text(encoding="utf-8")
    assert 'custom "spendcomb-subscription" "feedsub"' in subs_after_ms
    assert 'status: "canceled"' in subs_after_ms.split('"feedsub"', 1)[1]
    assert 'expected_refund: "6.00"' in subs_after_ms.split('"feedsub"', 1)[1]
    assert 'refund_due_by: "2026-12-01"' in subs_after_ms.split('"feedsub"', 1)[1]
