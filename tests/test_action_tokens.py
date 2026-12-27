"""Tests for Story #86: signed, expiring, single-use Home Assistant action tokens."""

from __future__ import annotations

import datetime
import stat
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spendcomb.action_tokens import (
    ACTION_ID_RE,
    TOKEN_LEN,
    ActionVerdict,
    PendingActionRecord,
    compute_action_token,
    format_utc_z,
    issue_action_ids,
    looks_like_spendcomb_action,
    mark_action_used,
    normalize_utc,
    parse_utc_z,
    prune_pending_actions,
    verify_action_id,
)
from spendcomb.cli import _persist_notify_state_safe, main
from spendcomb.exceptions import ConfigurationError
from spendcomb.notify_state import NotifyStateStore

_TEST_HMAC_KEY = "synthetic-hmac-action-value-for-tests-only"
_OTHER_HMAC_KEY = "different-synthetic-hmac-value"
_ALERT_KEY = "price_hike:0123456789abcdef01234567"
_ISSUED = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.UTC)


def test_action_id_format_and_verification_states() -> None:
    ids, rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED,
    )
    assert set(ids) == {"legit", "fraud", "cancel"}
    for verdict, aid in ids.items():
        m = ACTION_ID_RE.fullmatch(aid)
        assert m is not None
        assert m.group(1) == verdict.upper()
        assert len(m.group(2)) == TOKEN_LEN
        assert looks_like_spendcomb_action(aid) is True

    assert looks_like_spendcomb_action("Buy milk") is False
    assert looks_like_spendcomb_action("SPENDCOMB_invalid") is True

    # Valid before 14-day boundary
    ok_res = verify_action_id(
        ids["fraud"],
        secret=_TEST_HMAC_KEY,
        pending_actions=[rec],
        now=_ISSUED + datetime.timedelta(days=13, hours=23, minutes=59),
        notifier="ha_home",
    )
    assert ok_res.status == "valid"
    assert ok_res.verdict == "fraud"
    assert ok_res.alert_key == _ALERT_KEY
    assert ok_res.notifier == "ha_home"

    # Expired at exact 14-day boundary (real UTC, independent of any scan --as-of date)
    exp_res = verify_action_id(
        ids["fraud"],
        secret=_TEST_HMAC_KEY,
        pending_actions=[rec],
        now=_ISSUED + datetime.timedelta(days=14),
        notifier="ha_home",
    )
    assert exp_res.status == "expired"
    assert exp_res.alert_key == _ALERT_KEY

    # Unknown if wrong secret, wrong notifier, swapped verdict word, or modified char
    assert (
        verify_action_id(
            ids["legit"],
            secret=_OTHER_HMAC_KEY,
            pending_actions=[rec],
            now=_ISSUED + datetime.timedelta(hours=1),
        ).status
        == "unknown"
    )
    assert (
        verify_action_id(
            ids["legit"],
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec],
            now=_ISSUED + datetime.timedelta(hours=1),
            notifier="other_ha",
        ).status
        == "unknown"
    )
    swapped = ids["legit"].replace("SPENDCOMB_LEGIT_", "SPENDCOMB_FRAUD_", 1)
    assert (
        verify_action_id(
            swapped,
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec],
            now=_ISSUED + datetime.timedelta(hours=1),
        ).status
        == "unknown"
    )
    last_char = "A" if ids["cancel"][-1] != "A" else "B"
    tampered = ids["cancel"][:-1] + last_char
    assert (
        verify_action_id(
            tampered,
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec],
            now=_ISSUED + datetime.timedelta(hours=1),
        ).status
        == "unknown"
    )
    assert (
        verify_action_id(
            "SPENDCOMB_legit_notvalid",
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec],
            now=_ISSUED,
        ).status
        == "unknown"
    )
    assert (
        verify_action_id(
            ids["legit"],
            secret="",
            pending_actions=[rec],
            now=_ISSUED,
        ).status
        == "unknown"
    )


def test_using_one_button_burns_all_sibling_buttons_and_prior_resends() -> None:
    ids1, rec1 = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED,
    )
    ids2, rec2 = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED + datetime.timedelta(hours=2),
    )
    other_ids, other_rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="mad_outlier:aaaaaaaaaaaaaaaaaaaaaaaa",
        verdicts=("legit", "fraud"),
        issued_at=_ISSUED,
    )
    used_at = _ISSUED + datetime.timedelta(hours=3)
    updated, burned = mark_action_used(
        [rec1, rec2, other_rec],
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        used_at=used_at,
    )
    assert burned == 2

    # All buttons from both resends of _ALERT_KEY are already_used; unrelated alert remains valid.
    for aid in (*ids1.values(), *ids2.values()):
        res = verify_action_id(
            aid,
            secret=_TEST_HMAC_KEY,
            pending_actions=updated,
            now=used_at + datetime.timedelta(days=30),
        )
        assert res.status == "already_used"
    assert (
        verify_action_id(
            other_ids["legit"],
            secret=_TEST_HMAC_KEY,
            pending_actions=updated,
            now=used_at + datetime.timedelta(hours=1),
        ).status
        == "valid"
    )


def test_retention_pruning_keeps_used_and_expired_for_90_days() -> None:
    _, active = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:111111111111111111111111",
        verdicts=("legit",),
        issued_at=_ISSUED,
    )
    _, expired_rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:222222222222222222222222",
        verdicts=("legit",),
        issued_at=_ISSUED - datetime.timedelta(days=105),
    )
    _, used_rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:333333333333333333333333",
        verdicts=("legit",),
        issued_at=_ISSUED - datetime.timedelta(days=100),
    )
    used_list, _ = mark_action_used(
        [used_rec],
        notifier="ha_home",
        alert_key=used_rec.alert_key,
        used_at=_ISSUED - datetime.timedelta(days=90),
    )
    # expired_rec expired at _ISSUED - 91d (> 90d ago -> pruned)
    # used_list[0] was used at _ISSUED - 90d (== 90d ago -> kept)
    kept = prune_pending_actions([active, expired_rec, used_list[0]], now=_ISSUED)
    assert [r.alert_key for r in kept] == [active.alert_key, used_rec.alert_key]

    # Exact 90d expired (un-used) boundary: kept at 90d, pruned at 90d + 1s.
    _, exp_90 = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:444444444444444444444444",
        verdicts=("legit",),
        issued_at=_ISSUED - datetime.timedelta(days=104),
    )
    assert [r.alert_key for r in prune_pending_actions([exp_90], now=_ISSUED)] == [exp_90.alert_key]
    assert prune_pending_actions([exp_90], now=_ISSUED + datetime.timedelta(seconds=1)) == []

    # Invalid ttl_days rejected in prune_pending_actions.
    for bad_ttl in (-1, True, False, 1.5):
        with pytest.raises(ValueError, match="ttl_days"):
            prune_pending_actions([active], now=_ISSUED, ttl_days=bad_ttl)  # type: ignore[arg-type]

    # One second later used_list[0] is pruned too.
    kept_after = prune_pending_actions(
        [active, expired_rec, used_list[0]],
        now=_ISSUED + datetime.timedelta(seconds=1),
    )
    assert [r.alert_key for r in kept_after] == [active.alert_key]


def test_timestamp_and_input_validation_errors() -> None:
    naive = datetime.datetime(2026, 12, 1, 12, 0, 0)
    with pytest.raises(ValueError, match="timezone-aware"):
        normalize_utc(naive)
    with pytest.raises(ValueError):
        parse_utc_z("2026-12-01 12:00:00Z")
    with pytest.raises(ValueError):
        parse_utc_z("2026-12-01T12:00:00+00:00")
    with pytest.raises(ValueError):
        parse_utc_z("\u0662\u0660\u0662\u0666-12-01T00:00:00Z")
    with pytest.raises(ValueError):
        parse_utc_z("2026-12-01T12:00:00Z\n")
    assert ACTION_ID_RE.match("SPENDCOMB_LEGIT_" + ("A" * TOKEN_LEN) + "\n") is None

    # Clock rollback (now < issued_at) fails closed as unknown; DST ZoneInfo converts to UTC.
    from zoneinfo import ZoneInfo

    dst_dt = datetime.datetime(2026, 7, 1, 12, 0, 0, tzinfo=ZoneInfo("America/New_York"))
    assert format_utc_z(dst_dt) == "2026-07-01T16:00:00Z"
    ids_rb, rec_rb = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit",),
        issued_at=_ISSUED,
    )
    assert (
        verify_action_id(
            ids_rb["legit"],
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec_rb],
            now=_ISSUED - datetime.timedelta(seconds=1),
        ).status
        == "unknown"
    )
    # Conflicting duplicate records prefer expired over valid (fail-closed).
    longer_rec = PendingActionRecord(
        alert_key=rec_rb.alert_key,
        notifier=rec_rb.notifier,
        issued_at=rec_rb.issued_at,
        expires_at=rec_rb.issued_at + datetime.timedelta(days=30),
    )
    assert (
        verify_action_id(
            ids_rb["legit"],
            secret=_TEST_HMAC_KEY,
            pending_actions=[longer_rec, rec_rb],
            now=rec_rb.expires_at,
        ).status
        == "expired"
    )

    aware_offset = datetime.datetime(
        2026, 12, 1, 7, 0, 0, 999999, tzinfo=datetime.timezone(datetime.timedelta(hours=-5))
    )
    assert format_utc_z(aware_offset) == "2026-12-01T12:00:00Z"

    for bad_exp in (_ISSUED, _ISSUED - datetime.timedelta(seconds=1)):
        with pytest.raises(ValueError):
            PendingActionRecord(
                alert_key="k",
                notifier="n",
                issued_at=_ISSUED,
                expires_at=bad_exp,
            )
    with pytest.raises(ValueError):
        PendingActionRecord(
            alert_key="k",
            notifier="n",
            issued_at=_ISSUED,
            expires_at=_ISSUED + datetime.timedelta(days=1),
            used_at=_ISSUED - datetime.timedelta(seconds=1),
        )
    for bad_id in (" ", " leading", "bad\nkey", "bad\x1bkey", "bad\x7fkey"):
        with pytest.raises(ValueError):
            PendingActionRecord(
                alert_key=bad_id,
                notifier="n",
                issued_at=_ISSUED,
                expires_at=_ISSUED + datetime.timedelta(days=1),
            )
    with pytest.raises(ValueError):
        PendingActionRecord(
            alert_key="k",
            notifier="ha\x00home",
            issued_at=_ISSUED,
            expires_at=_ISSUED + datetime.timedelta(days=1),
        )
    with pytest.raises(ValueError):
        issue_action_ids(
            secret=_TEST_HMAC_KEY, notifier="n", alert_key="k", verdicts=(), issued_at=_ISSUED
        )
    with pytest.raises(ValueError):
        issue_action_ids(
            secret=_TEST_HMAC_KEY,
            notifier="n",
            alert_key="k",
            verdicts=("legit",),
            issued_at=_ISSUED,
            ttl_days=0,
        )
    for bad_sec in ("", "   ", "sec\nret", "sec\x1bret"):
        with pytest.raises(ValueError):
            compute_action_token(
                bad_sec, notifier="n", alert_key="k", verdict="legit", issued_at=_ISSUED
            )
    with pytest.raises(ValueError):
        compute_action_token(
            _TEST_HMAC_KEY, notifier="", alert_key="k", verdict="legit", issued_at=_ISSUED
        )
    with pytest.raises(ValueError):
        compute_action_token(
            _TEST_HMAC_KEY, notifier="n", alert_key="", verdict="legit", issued_at=_ISSUED
        )
    for bad_verdict in ("ignore", "LEGIT", "leg\u0131t", 123):
        with pytest.raises(ValueError):
            compute_action_token(
                _TEST_HMAC_KEY,
                notifier="n",
                alert_key="k",
                verdict=bad_verdict,  # type: ignore[arg-type]
                issued_at=_ISSUED,
            )


@settings(max_examples=300, deadline=None)
@given(
    verdict=st.sampled_from(["legit", "fraud", "cancel"]),
    other_verdict=st.sampled_from(["legit", "fraud", "cancel"]),
    pos=st.integers(min_value=0, max_value=TOKEN_LEN - 1),
    repl=st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
    alt_secret=st.text(min_size=1, max_size=40).filter(lambda s: s != _TEST_HMAC_KEY),
    alt_notifier=st.text(min_size=1, max_size=24).filter(lambda s: s.strip() and s != "ha_home"),
)
def test_property_no_forged_or_mutated_action_id_verifies(
    verdict: ActionVerdict,
    other_verdict: ActionVerdict,
    pos: int,
    repl: str,
    alt_secret: str,
    alt_notifier: str,
) -> None:
    ids, rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED,
    )
    valid_id = ids[verdict]
    prefix, token = valid_id.rsplit("_", 1)
    now = _ISSUED + datetime.timedelta(minutes=5)

    if token[pos] != repl:
        mutated = f"{prefix}_{token[:pos]}{repl}{token[pos + 1 :]}"
        assert (
            verify_action_id(mutated, secret=_TEST_HMAC_KEY, pending_actions=[rec], now=now).status
            == "unknown"
        )
    if other_verdict != verdict:
        swapped = f"SPENDCOMB_{other_verdict.upper()}_{token}"
        assert (
            verify_action_id(swapped, secret=_TEST_HMAC_KEY, pending_actions=[rec], now=now).status
            == "unknown"
        )
    assert (
        verify_action_id(valid_id, secret=alt_secret, pending_actions=[rec], now=now).status
        == "unknown"
    )
    assert (
        verify_action_id(
            valid_id,
            secret=_TEST_HMAC_KEY,
            pending_actions=[rec],
            now=now,
            notifier=alt_notifier,
        ).status
        == "unknown"
    )


def test_notify_state_pending_actions_compat_persistence_and_zero_secrets(tmp_path: Path) -> None:
    path = tmp_path / "notify-state.yaml"

    # Legacy v1 file without pending_actions still loads cleanly and omits the key on save.
    path.write_text(
        "version: 1\nnotifiers:\n  ha_home:\n    price_hike:abc: '2026-12-01'\n",
        encoding="utf-8",
    )
    legacy = NotifyStateStore.load(path)
    assert legacy.pending_actions == []
    assert legacy.seen_keys("ha_home") == {"price_hike:abc"}
    legacy.save(path)
    assert "pending_actions" not in path.read_text(encoding="utf-8")

    # Save pending actions and delivered keys separately without losing either.
    ids, rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        verdicts=("legit", "fraud", "cancel"),
        issued_at=_ISSUED,
    )
    assert _persist_notify_state_safe(
        "ha_home",
        (),
        active_keys=set(),
        as_of_date=datetime.date(2026, 12, 1),
        notify_state_path=path,
        quiet_only=True,
        pending_actions=[rec],
        utc_now=_ISSUED + datetime.timedelta(minutes=1),
    )
    assert _persist_notify_state_safe(
        "ha_home",
        [_ALERT_KEY],
        active_keys={_ALERT_KEY},
        as_of_date=datetime.date(2026, 12, 2),
        notify_state_path=path,
    )
    reloaded = NotifyStateStore.load(path)
    assert _ALERT_KEY in reloaded.seen_keys("ha_home")
    assert "price_hike:abc" in reloaded.seen_keys("ha_home")
    assert len(reloaded.pending_actions) == 1
    assert reloaded.pending_actions[0] == rec
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    # Zero secret, zero usable token, zero account/merchant/path strings in notify-state.yaml.
    raw_text = path.read_text(encoding="utf-8")
    assert _TEST_HMAC_KEY not in raw_text
    for aid in ids.values():
        assert aid not in raw_text
        assert aid.rsplit("_", 1)[1] not in raw_text
    for forbidden in ("Liabilities:CardA", "StreamCo", str(tmp_path)):
        assert forbidden not in raw_text

    # Re-verifying after reload and marking used round-trips cleanly.
    burned = reloaded.mark_pending_action_used(
        notifier="ha_home",
        alert_key=_ALERT_KEY,
        used_at=_ISSUED + datetime.timedelta(hours=1),
    )
    assert burned == 1
    reloaded.save(path, now=_ISSUED + datetime.timedelta(hours=1))
    reloaded2 = NotifyStateStore.load(path)
    assert (
        verify_action_id(
            ids["legit"],
            secret=_TEST_HMAC_KEY,
            pending_actions=reloaded2.pending_actions,
            now=_ISSUED + datetime.timedelta(hours=2),
        ).status
        == "already_used"
    )

    # Malformed pending_actions variants fail closed (including used_at: null / bare used_at:).
    for idx, body in enumerate(
        (
            "pending_actions: {}\n",
            "pending_actions: null\n",
            "pending_actions:\n  - not-a-map\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n"
            "    token: leaked\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n"
            "    used_at: null\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n"
            "    used_at:\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n"
            "    used_at: '2026-11-30T23:59:59Z'\n",
            "pending_actions:\n  - alert_key: ''\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: 2026-12-01T00:00:00Z\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-01T00:00:00'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '2026-12-15T00:00:00Z'\n"
            "    expires_at: '2026-12-01T00:00:00Z'\n",
            "pending_actions:\n  - alert_key: k\n    notifier: n\n"
            "    issued_at: '\u0662\u0660\u0662\u0666-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n",
            'pending_actions:\n  - alert_key: "bad\\u001bkey"\n    notifier: n\n'
            "    issued_at: '2026-12-01T00:00:00Z'\n"
            "    expires_at: '2026-12-15T00:00:00Z'\n",
        )
    ):
        bad = tmp_path / f"bad_pending_{idx}.yaml"
        bad.write_text(f"version: 1\nnotifiers: {{}}\n{body}", encoding="utf-8")
        with pytest.raises(ConfigurationError):
            NotifyStateStore.load(bad)

    # quiet_only=True with utc_now still prunes stale pending_actions and persists the prune.
    stale_path = tmp_path / "quiet-prune.yaml"
    _, stale_rec = issue_action_ids(
        secret=_TEST_HMAC_KEY,
        notifier="ha_home",
        alert_key="price_hike:999999999999999999999999",
        verdicts=("legit",),
        issued_at=_ISSUED - datetime.timedelta(days=120),
    )
    store_with_stale = NotifyStateStore(pending_actions=[stale_rec])
    store_with_stale.save(stale_path)
    assert _persist_notify_state_safe(
        "ha_other",
        (),
        active_keys=set(),
        as_of_date=datetime.date(2026, 12, 1),
        notify_state_path=stale_path,
        quiet_only=True,
        utc_now=_ISSUED,
    )
    assert NotifyStateStore.load(stale_path).pending_actions == []

    # add_pending_actions does not mutate in memory when validation fails.
    atomic_store = NotifyStateStore(pending_actions=[rec])
    with pytest.raises(ValueError, match="ttl_days"):
        atomic_store.add_pending_actions([stale_rec], now=_ISSUED, ttl_days=-5)
    assert atomic_store.pending_actions == [rec]


def test_config_and_lazy_env_for_action_secret_and_inbox_entity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from spendcomb.config import load_config

    cfg_path = tmp_path / "spendcomb.yaml"
    cfg_path.write_text(
        "allow_local_targets: true\n"
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_ACT_URL\n"
        "    token_env: TEST_ACT_TOK\n"
        "    action_secret_env: TEST_ACT_SECRET\n"
        "    inbox_entity: todo.spendcomb_inbox\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("TEST_ACT_URL", raising=False)
    monkeypatch.delenv("TEST_ACT_TOK", raising=False)
    monkeypatch.delenv("TEST_ACT_SECRET", raising=False)

    # load_config() does not read env vars.
    loaded = load_config(cfg_path)
    ha = loaded.notifiers["ha_home"]
    expected_env = "TEST_ACT_SECRET"
    assert ha.action_secret_env == expected_env
    assert ha.inbox_entity == "todo.spendcomb_inbox"

    # --dry-run-notify does not read action_secret_env.
    with patch("spendcomb.notifiers.home_assistant.resolve_pinned_address") as mock_dns:
        rc_dry = main(
            [
                "scan",
                "--sandbox",
                "--config",
                str(cfg_path),
                "--notify",
                "ha_home",
                "--dry-run-notify",
            ]
        )
    assert rc_dry == 0
    mock_dns.assert_not_called()
    capsys.readouterr()

    # Unset action_secret_env fails with exit 1 and names the variable.
    monkeypatch.setenv("TEST_ACT_URL", "http://127.0.0.1:8123")
    monkeypatch.setenv("TEST_ACT_TOK", "tok-synth")
    rc_missing = main(["scan", "--sandbox", "--config", str(cfg_path), "--notify", "ha_home"])
    assert rc_missing == 1
    assert "TEST_ACT_SECRET" in capsys.readouterr().err

    # Control chars in action_secret_env fail closed without echoing the secret.
    for bad_sec in (
        "bad-secret-value\nnewline",
        "bad-secret-value\x1b[2J",
        "bad-secret-value\x7f",
        "bad-secret-value\t",
    ):
        monkeypatch.setenv("TEST_ACT_SECRET", bad_sec)
        rc_ctrl = main(["scan", "--sandbox", "--config", str(cfg_path), "--notify", "ha_home"])
        assert rc_ctrl == 1
        ctrl_err = capsys.readouterr().err
        assert "action secret" in ctrl_err
        assert "bad-secret-value" not in ctrl_err

    # Paired validation & literal rejection without echoing secret.
    for label, extra in (
        ("only_secret", "    action_secret_env: TEST_ACT_SECRET\n"),
        ("only_inbox", "    inbox_entity: todo.spendcomb_inbox\n"),
        ("null_pair", "    action_secret_env: null\n    inbox_entity: todo.spendcomb_inbox\n"),
        ("bad_domain", "    action_secret_env: TEST_ACT_SECRET\n    inbox_entity: sensor.inbox\n"),
        ("bad_upper", "    action_secret_env: TEST_ACT_SECRET\n    inbox_entity: todo.BAD\n"),
    ):
        p = tmp_path / f"{label}.yaml"
        p.write_text(
            "notifiers:\n"
            "  ha_home:\n"
            "    kind: home_assistant\n"
            "    url_env: TEST_ACT_URL\n"
            "    token_env: TEST_ACT_TOK\n" + extra,
            encoding="utf-8",
        )
        with pytest.raises(ConfigurationError) as exc_info:
            load_config(p)
        assert "sensor.inbox" not in str(exc_info.value)
        assert "todo.BAD" not in str(exc_info.value)

    literal = tmp_path / "literal_action_secret.yaml"
    literal.write_text(
        "notifiers:\n"
        "  ha_home:\n"
        "    kind: home_assistant\n"
        "    url_env: TEST_ACT_URL\n"
        "    token_env: TEST_ACT_TOK\n"
        "    action_secret: super-secret-literal-999\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as lit_exc:
        load_config(literal)
    assert "action_secret_env" in str(lit_exc.value)
    assert "super-secret-literal-999" not in str(lit_exc.value)

    wh_literal = tmp_path / "webhook_literal_action_secret.yaml"
    wh_literal.write_text(
        "notifiers:\n"
        "  wh:\n"
        "    kind: webhook\n"
        "    url_env: TEST_ACT_URL\n"
        "    action_secret: wh-secret-literal-888\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError) as wh_exc:
        load_config(wh_literal)
    assert "wh-secret-literal-888" not in str(wh_exc.value)
