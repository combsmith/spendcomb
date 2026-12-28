"""Offline blueprint and end-to-end tests for Story #89 (Home Assistant verdict inbox)."""

from __future__ import annotations

import datetime
import json
import re
import stat
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

from spendcomb.action_tokens import ACTION_ID_RE, issue_action_ids
from spendcomb.cli import main
from spendcomb.models import SubscriptionRule
from spendcomb.notify_state import NotifyStateStore
from spendcomb.state import StateStore

_BLUEPRINT_PATH = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "home-assistant"
    / "spendcomb_verdict_inbox.yaml"
)
_TEST_HMAC_KEY = "synthetic-e2e-ha-hmac-value-for-tests-only-456"
_FIXED_NOW = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.UTC)


class _InputTag:
    def __init__(self, name: str) -> None:
        self.name = name


class _BlueprintSafeLoader(yaml.SafeLoader):
    pass


def _construct_input(loader: _BlueprintSafeLoader, node: yaml.Node) -> _InputTag:
    return _InputTag(loader.construct_scalar(node))  # type: ignore[arg-type]


_BlueprintSafeLoader.add_constructor("!input", _construct_input)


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


class _FakeHomeAssistantOpener:
    """In-memory Home Assistant REST fake recording notify pushes and Local To-do calls."""

    def __init__(self, inbox_entity: str = "todo.spendcomb_inbox") -> None:
        self.inbox_entity = inbox_entity
        self.pushes: list[tuple[str, dict[str, Any]]] = []
        self.todo_items: list[dict[str, str]] = []
        self.removed_uids: list[str] = []
        self._next_uid = 1

    def add_tap(self, action_id: str) -> str:
        uid = f"uid-{self._next_uid}"
        self._next_uid += 1
        self.todo_items.append({"uid": uid, "summary": action_id, "status": "needs_action"})
        return uid

    def open(self, req: Any, timeout: float = 10.0) -> _FakeResp:
        _ = timeout
        payload = json.loads(req.data.decode("utf-8"))
        url = req.full_url
        if "/api/services/notify/" in url:
            service = url.rsplit("/", 1)[-1]
            self.pushes.append((service, payload))
            return _FakeResp(b"[]", status=200)
        if url.endswith("/api/services/persistent_notification/create"):
            self.pushes.append(("persistent_notification", payload))
            return _FakeResp(b"[]", status=200)
        if url.endswith("/api/services/todo/get_items?return_response"):
            body = json.dumps(
                {
                    "changed_states": [],
                    "service_response": {self.inbox_entity: {"items": list(self.todo_items)}},
                }
            ).encode("utf-8")
            return _FakeResp(body, status=200)
        if url.endswith("/api/services/todo/remove_item"):
            uid = str(payload["item"])
            self.removed_uids.append(uid)
            self.todo_items = [it for it in self.todo_items if it["uid"] != uid]
            return _FakeResp(b"[]", status=200)
        return _FakeResp(b"{}", status=404)


def _regex_match(value: Any, pattern: str) -> bool:
    # Mirrors Home Assistant's `regex_match` template filter (re.match).
    return re.match(pattern, str(value)) is not None


def _eval_blueprint_condition(template: str, event_data: Any) -> bool:
    """Render the blueprint's own condition template against a synthetic trigger."""
    jinja2_sandbox = pytest.importorskip("jinja2.sandbox")
    env = jinja2_sandbox.SandboxedEnvironment()
    env.filters["regex_match"] = _regex_match
    rendered = env.from_string(template).render(trigger={"event": {"data": event_data}})
    return rendered.strip() == "True"


def _blueprint_condition_template() -> str:
    data = yaml.load(_BLUEPRINT_PATH.read_text(encoding="utf-8"), Loader=_BlueprintSafeLoader)  # noqa: S506
    return str(data["conditions"][0]["value_template"])


def _tap(fake_ha: _FakeHomeAssistantOpener, action_id: str) -> str:
    """Simulate a phone tap: only events the blueprint condition accepts reach the inbox."""
    event = {"action": action_id}
    assert _eval_blueprint_condition(_blueprint_condition_template(), event) is True
    return fake_ha.add_tap(action_id)


def _collect_keys_and_non_doc_strings(node: Any, path: str = "") -> tuple[list[str], list[str]]:
    keys: list[str] = []
    values: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_s = str(k)
            keys.append(key_s)
            child_path = f"{path}.{key_s}" if path else key_s
            ck, cv = _collect_keys_and_non_doc_strings(v, child_path)
            keys.extend(ck)
            values.extend(cv)
    elif isinstance(node, list):
        for item in node:
            ck, cv = _collect_keys_and_non_doc_strings(item, path)
            keys.extend(ck)
            values.extend(cv)
    elif isinstance(node, str) and not path.endswith(".description"):
        values.append(node)
    return keys, values


def test_blueprint_syntax_and_action_filter_matches_action_tokens() -> None:
    raw = _BLUEPRINT_PATH.read_text(encoding="utf-8")
    raw_lower = raw.lower()
    assert "http://" not in raw_lower
    assert "https://" not in raw_lower
    assert "bearer" not in raw_lower

    data = yaml.load(raw, Loader=_BlueprintSafeLoader)  # noqa: S506
    keys, non_doc_values = _collect_keys_and_non_doc_strings(data)
    forbidden_terms = (
        "secret",
        "token",
        "authorization",
        "password",
        "api_key",
        "webhook",
        "rest_command",
        "shell_command",
    )
    keys_lower = {k.lower() for k in keys}
    values_lower = "\n".join(non_doc_values).lower()
    for term in forbidden_terms:
        assert term not in keys_lower, f"Unexpected key {term!r} in blueprint"
        assert term not in values_lower, f"Unexpected value containing {term!r} in blueprint"

    assert data["blueprint"]["domain"] == "automation"
    assert data["blueprint"]["homeassistant"] == {"min_version": "2024.10.0"}
    selector = data["blueprint"]["input"]["inbox_entity"]["selector"]
    assert selector == {"entity": {"filter": [{"domain": "todo", "integration": "local_todo"}]}}
    assert data["mode"] == "queued"
    assert isinstance(data["max"], int) and data["max"] >= 10

    triggers = data["triggers"]
    assert len(triggers) == 1
    assert triggers[0]["trigger"] == "event"
    assert triggers[0]["event_type"] == "mobile_app_notification_action"

    template = data["conditions"][0]["value_template"]
    assert "trigger.event.data is mapping" in template
    assert "trigger.event.data.get('action') is string" in template
    assert r"'\n' not in trigger.event.data['action']" in template
    assert r"'\r' not in trigger.event.data['action']" in template
    match = re.search(r"regex_match\('([^']+)'\)", template)
    assert match is not None
    bp_pattern = match.group(1)
    assert bp_pattern.endswith("$")
    assert ACTION_ID_RE.pattern.endswith(r"\Z")
    expected_unwrapped = ACTION_ID_RE.pattern[:-2].replace("([A-Z2-7]{26})", "[A-Z2-7]{26}")
    assert bp_pattern[:-1] == expected_unwrapped

    actions = data["actions"]
    assert len(actions) == 1
    assert actions[0]["action"] == "todo.add_item"
    assert isinstance(actions[0]["target"]["entity_id"], _InputTag)
    assert actions[0]["target"]["entity_id"].name == "inbox_entity"
    assert actions[0]["data"]["item"] == "{{ trigger.event.data['action'] }}"

    ids, _ = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:abc123",
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_FIXED_NOW,
        event_date=datetime.date(2026, 12, 1),
    )
    for action_id in ids.values():
        assert ACTION_ID_RE.fullmatch(action_id)
        # Android shape
        android = {"action": action_id, "tag": "spendcomb_tag", "message": "alert"}
        # iOS shape
        ios = {"action": action_id, "action_data": {"ignored": True}, "sourceDeviceID": "ios-a"}
        assert _eval_blueprint_condition(template, android) is True
        assert _eval_blueprint_condition(template, ios) is True

    sample_valid = ids["legit"]
    rejected_events: list[Any] = [
        None,
        "not-a-mapping",
        {},
        {"action": None},
        {"action": True},
        {"action": 123},
        {"action": [sample_valid]},
        {"action": f"{sample_valid}\n"},
        {"action": f"{sample_valid}\r"},
        {"action": f"{sample_valid[:16]}\n{sample_valid[16:]}"},
        {"action": f"{sample_valid[:16]}\r\n{sample_valid[16:]}"},
        {"action": f"{sample_valid[:-1]}\x00"},
        {"action": f"{sample_valid[:-1]}\uff21"},
        {"action": f"{sample_valid[:-1]}\u0662"},
        {"action": f" {sample_valid}"},
        {"action": sample_valid.lower()},
        {"action": sample_valid[:-1]},
        {"action": f"{sample_valid}A"},
        {"action": "SPENDCOMB_IGNORE_" + "A" * 26},
        {"action": "SPENDCOMB_LEGIT_" + "0" * 26},
        {"action": "UNLOCK_FRONT_DOOR"},
    ]
    for event_data in rejected_events:
        assert _eval_blueprint_condition(template, event_data) is False
        if isinstance(event_data, dict) and isinstance(event_data.get("action"), str):
            assert ACTION_ID_RE.fullmatch(event_data["action"]) is None


def test_home_assistant_end_to_end_two_cards_push_tap_sync_and_idempotency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: Any,
) -> None:
    csv_path = tmp_path / "household.csv"
    csv_path.write_text(
        "date,account,payee,narration,amount,currency,tx_id\n"
        # CardA: StreamAlpha price hike (10 -> 15) + OldGym zombie renewal (high, no Cancel sub)
        "2026-09-01,Liabilities:CardA,StreamAlpha,Monthly,10.00,USD,a-s1\n"
        "2026-10-01,Liabilities:CardA,StreamAlpha,Monthly,10.00,USD,a-s2\n"
        "2026-11-01,Liabilities:CardA,StreamAlpha,Monthly,10.00,USD,a-s3\n"
        "2026-12-01,Liabilities:CardA,StreamAlpha,Monthly,15.00,USD,a-s4\n"
        "2026-12-03,Liabilities:CardA,OldGym,Renewal,25.00,USD,a-z1\n"
        # CardB: MediaGamma price hike (12 -> 18) with tracked refund expectation
        "2026-09-05,Liabilities:CardB,MediaGamma,Monthly,12.00,USD,b-m1\n"
        "2026-10-05,Liabilities:CardB,MediaGamma,Monthly,12.00,USD,b-m2\n"
        "2026-11-05,Liabilities:CardB,MediaGamma,Monthly,12.00,USD,b-m3\n"
        "2026-12-05,Liabilities:CardB,MediaGamma,Monthly,18.00,USD,b-m4\n"
        # Benign anchor row so ha-sync (no --as-of) matches effective_date 2026-12-10
        "2026-12-10,Liabilities:CardA,CornerBakery,Coffee,4.50,USD,a-c1\n",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "spendcomb.yaml"
    cfg_path.write_text(
        "notifiers:\n"
        "  home_assistant:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_E2E_HA_URL\n"
        "    token_env: TEST_E2E_HA_TOKEN\n"
        "    action_secret_env: TEST_E2E_HA_SECRET\n"
        "    inbox_entity: todo.spendcomb_inbox\n"
        "    review_url_env: TEST_E2E_HA_REVIEW_URL\n"
        "    default_service: persistent_notification\n"
        "    account_routing:\n"
        '      "Liabilities:CardA*": mobile_app_card_a_phone\n'
        '      "Liabilities:CardB*": mobile_app_card_b_phone\n'
        "    min_severity: medium\n",
        encoding="utf-8",
    )
    state_path = tmp_path / "state.yaml"
    notify_state_path = tmp_path / "notify-state.yaml"
    StateStore(
        subscriptions={
            "mediagamma-sub": SubscriptionRule(
                slug="mediagamma-sub",
                merchant_match="mediagamma",
                account="Liabilities:CardB",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("12.00"),
                status="active",
                expected_refund=Decimal("6.00"),
                refund_due_by=datetime.date(2026, 12, 30),
            ),
            "oldgym-sub": SubscriptionRule(
                slug="oldgym-sub",
                merchant_match="oldgym",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("25.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 11, 1),
            ),
            "overdue-sub": SubscriptionRule(
                slug="overdue-sub",
                merchant_match="oldservice",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("9.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 11, 1),
                expected_refund=Decimal("9.00"),
                refund_due_by=datetime.date(2026, 12, 1),
            ),
        }
    ).save(state_path)

    monkeypatch.setenv("TEST_E2E_HA_URL", "https://homeassistant.example")
    monkeypatch.setenv("TEST_E2E_HA_TOKEN", "synthetic-ha-token")
    monkeypatch.setenv("TEST_E2E_HA_SECRET", _TEST_HMAC_KEY)
    monkeypatch.setenv("TEST_E2E_HA_REVIEW_URL", "https://homeassistant.example/finance")

    fake_ha = _FakeHomeAssistantOpener()
    with (
        patch(
            "spendcomb.notifiers.home_assistant.resolve_pinned_address",
            return_value="192.0.2.10",
        ),
        patch("spendcomb.notifiers.home_assistant.build_safe_opener", return_value=fake_ha),
        patch("spendcomb.ha_sync.resolve_pinned_address", return_value="192.0.2.10"),
        patch("spendcomb.ha_sync.build_safe_opener", return_value=fake_ha),
        patch("spendcomb.notifiers.home_assistant.datetime") as mock_dt,
        patch("spendcomb.ha_sync.datetime") as mock_sync_dt,
        patch("spendcomb.cli.datetime") as mock_cli_dt,
    ):
        mock_dt.datetime.now.return_value = _FIXED_NOW
        mock_dt.UTC = datetime.UTC
        mock_sync_dt.datetime.now.return_value = _FIXED_NOW
        mock_sync_dt.UTC = datetime.UTC
        mock_sync_dt.date = datetime.date
        mock_sync_dt.timedelta = datetime.timedelta
        mock_cli_dt.datetime.now.return_value = _FIXED_NOW
        mock_cli_dt.UTC = datetime.UTC
        mock_cli_dt.date = datetime.date
        rc_scan = main(
            [
                "scan",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state_path),
                "--as-of",
                "2026-12-10",
                "--notify",
                "home_assistant",
            ]
        )
        assert rc_scan == 0

        # Verify routing isolation and zero PII in `data`.
        card_a_pushes = [p for svc, p in fake_ha.pushes if svc == "mobile_app_card_a_phone"]
        card_b_pushes = [p for svc, p in fake_ha.pushes if svc == "mobile_app_card_b_phone"]
        default_pushes = [p for svc, p in fake_ha.pushes if svc == "persistent_notification"]
        assert len(card_a_pushes) == 2
        assert len(card_b_pushes) == 1
        assert len(default_pushes) == 1
        assert all(
            "cardb" not in p["message"].lower() and "mediagamma" not in p["message"].lower()
            for p in card_a_pushes
        )
        assert all(
            "carda" not in p["message"].lower()
            and "streamalpha" not in p["message"].lower()
            and "oldgym" not in p["message"].lower()
            for p in card_b_pushes
        )
        assert "overdue-sub" in default_pushes[0]["message"]
        assert "data" not in default_pushes[0]

        forbidden_data_tokens = (
            "streamalpha",
            "oldgym",
            "mediagamma",
            "Liabilities:CardA",
            "Liabilities:CardB",
            "a-s4",
            "a-z1",
            "b-m4",
            str(state_path),
            str(notify_state_path),
            str(cfg_path),
            str(csv_path),
            _TEST_HMAC_KEY,
        )
        for push in [*card_a_pushes, *card_b_pushes]:
            data = push["data"]
            serialized_data = json.dumps(data)
            for token in forbidden_data_tokens:
                assert token.lower() not in serialized_data.lower()
            assert re.fullmatch(r"sc_[a-z2-7]{20}", data["tag"])
            assert data["url"] == "https://homeassistant.example/finance"
            assert data["clickAction"] == "https://homeassistant.example/finance"

        # Simulate phone button taps into the Local To-do inbox.
        a_hike = next(p for p in card_a_pushes if "price_hike" in p["title"])
        a_zombie = next(p for p in card_a_pushes if "zombie_renewal" in p["title"])
        b_hike = card_b_pushes[0]
        assert [btn["title"] for btn in a_hike["data"]["actions"]] == [
            "Legit",
            "Fraud",
            "Cancel sub",
        ]
        assert [btn["title"] for btn in b_hike["data"]["actions"]] == [
            "Legit",
            "Fraud",
            "Cancel sub",
        ]
        assert [btn["title"] for btn in a_zombie["data"]["actions"]] == ["Legit", "Fraud"]
        for push in (a_hike, a_zombie, b_hike):
            by_title = {btn["title"]: btn for btn in push["data"]["actions"]}
            assert by_title["Fraud"]["authenticationRequired"] is True
            assert by_title["Fraud"]["destructive"] is True
            if "Cancel sub" in by_title:
                assert by_title["Cancel sub"]["authenticationRequired"] is True
        legit_action = next(
            btn["action"] for btn in a_hike["data"]["actions"] if btn["title"] == "Legit"
        )
        sibling_fraud_action = next(
            btn["action"] for btn in a_hike["data"]["actions"] if btn["title"] == "Fraud"
        )
        fraud_action = next(
            btn["action"] for btn in a_zombie["data"]["actions"] if btn["title"] == "Fraud"
        )
        cancel_action = next(
            btn["action"] for btn in b_hike["data"]["actions"] if btn["title"] == "Cancel sub"
        )
        sibling_legit_action = next(
            btn["action"] for btn in b_hike["data"]["actions"] if btn["title"] == "Legit"
        )
        _tap(fake_ha, legit_action)
        _tap(fake_ha, fraud_action)
        _tap(fake_ha, cancel_action)

        # Verify event_date persistence, token/PII-free notify-state.yaml, and mode 0600.
        raw_ns = notify_state_path.read_text(encoding="utf-8")
        for leaked in (
            legit_action,
            sibling_fraud_action,
            fraud_action,
            cancel_action,
            sibling_legit_action,
            *forbidden_data_tokens,
        ):
            assert leaked.lower() not in raw_ns.lower()
        assert stat.S_IMODE(notify_state_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
        loaded_ns = NotifyStateStore.load(notify_state_path)
        assert len(loaded_ns.pending_actions) == 3
        assert all(rec.event_date is not None for rec in loaded_ns.pending_actions)

        # Dry-run ha-sync (no --write) leaves state.yaml, notify-state.yaml, and inbox untouched.
        state_before_dry = state_path.read_bytes()
        ns_before_dry = notify_state_path.read_bytes()
        capsys.readouterr()
        rc_dry = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state_path),
            ]
        )
        assert rc_dry == 0
        assert "recorded=3" in capsys.readouterr().err
        assert state_path.read_bytes() == state_before_dry
        assert notify_state_path.read_bytes() == ns_before_dry
        assert len(fake_ha.todo_items) == 3

        # Run ha-sync --write.
        rc_sync = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state_path),
                "--write",
            ]
        )
        assert rc_sync == 0
        assert fake_ha.todo_items == []
        assert len(fake_ha.removed_uids) == 3

        updated_state = StateStore.load(state_path)
        assert updated_state.verdicts["a-s4"].verdict == "legit"
        assert updated_state.verdicts["a-z1"].verdict == "fraud"
        assert updated_state.verdicts["b-m4"].verdict == "cancel"
        sub_b = updated_state.subscriptions["mediagamma-sub"]
        assert sub_b.status == "canceled"
        assert sub_b.expected_refund == Decimal("6.00")
        assert sub_b.refund_due_by == datetime.date(2026, 12, 30)

        # Re-scan --notify produces zero duplicate pushes; re-syncing replayed tokens records 0.
        push_count_before = len(fake_ha.pushes)
        rc_rescan = main(
            [
                "scan",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state_path),
                "--as-of",
                "2026-12-10",
                "--notify",
                "home_assistant",
            ]
        )
        assert rc_rescan == 0
        assert len(fake_ha.pushes) == push_count_before

        # Replay both sibling buttons to confirm single-use sibling-button burn E2E.
        _tap(fake_ha, sibling_fraud_action)
        _tap(fake_ha, sibling_legit_action)
        capsys.readouterr()
        rc_resync = main(
            [
                "ha-sync",
                str(csv_path),
                "--config",
                str(cfg_path),
                "--state",
                str(state_path),
                "--notify-state",
                str(notify_state_path),
                "--write",
            ]
        )
        assert rc_resync == 0
        stderr_resync = capsys.readouterr().err
        assert "recorded=0" in stderr_resync
        assert "expired=0" in stderr_resync
        assert "already_used=2" in stderr_resync
        assert "unknown=0" in stderr_resync
        assert "deferred=0" in stderr_resync
        assert "failed=0" in stderr_resync
        assert fake_ha.todo_items == []
