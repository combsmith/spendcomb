"""Outbound Home Assistant Local To-do client and `ha-sync` verdict processor (ADR 0009)."""

from __future__ import annotations

import datetime
import http.client
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    resolve_pinned_address,
)
from spendcomb.action_tokens import looks_like_spendcomb_action, verify_action_id
from spendcomb.beancount_mutations import (
    ensure_canceled_subscription_rule,
    persist_verdict_mutation,
    state_file_lock,
)
from spendcomb.config import HA_TODO_ENTITY_RE, NotifierConfig, SpendCombConfig
from spendcomb.exceptions import (
    AmbiguousTransactionError,
    ConfigurationError,
    InputLimitError,
    SpendCombError,
    TransactionNotFoundError,
    UnsafeEndpointError,
)
from spendcomb.models import CadenceType, Finding, SubscriptionRule, Transaction
from spendcomb.notifiers.webhook import validate_notifier_timeout
from spendcomb.notify_state import NotifyStateStore
from spendcomb.state import StateStore, resolve_target_transaction
from spendcomb.triage import resolve_subscription_slug

HA_TODO_RESPONSE_MAX_BYTES = 1024 * 1024
_RULE_OWNED_RULES = frozenset({"zombie_renewal", "refund_overdue"})
_TRANSPORT_ERRORS = (
    UnsafeEndpointError,
    InputLimitError,
    http.client.HTTPException,
    OSError,
    ValueError,
    urllib.error.URLError,
)


@dataclass(frozen=True)
class TodoItem:
    """One open item returned by Home Assistant `todo.get_items`."""

    uid: str
    summary: str
    status: str = "needs_action"


@dataclass(frozen=True)
class HaSyncReport:
    """Summary counts for one `spendcomb ha-sync` invocation."""

    recorded: int = 0
    expired: int = 0
    already_used: int = 0
    unknown: int = 0
    deferred: int = 0
    failed: int = 0
    ignored: int = 0
    dry_run: bool = True


@dataclass(frozen=True)
class SyncScanSnapshot:
    """Current scan inputs needed to resolve action IDs without stale line numbers."""

    transactions: Sequence[Transaction]
    findings: Sequence[Finding]
    rules: Sequence[SubscriptionRule]


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


def _validate_todo_entity(entity: str) -> None:
    if not isinstance(entity, str) or not HA_TODO_ENTITY_RE.fullmatch(entity):
        raise ConfigurationError(r"Home Assistant inbox_entity must match ^todo\.[a-z0-9_]{1,64}$")


def select_inbox_notifier(
    cfg: SpendCombConfig,
    requested: str | None,
) -> tuple[str, NotifierConfig]:
    """Select the Home Assistant notifier configured with action_secret_env and inbox_entity."""
    candidates = {
        name: ncfg
        for name, ncfg in cfg.notifiers.items()
        if ncfg.kind == "home_assistant" and ncfg.action_secret_env and ncfg.inbox_entity
    }
    if not candidates:
        raise ConfigurationError(
            "No Home Assistant notifier has both action_secret_env and inbox_entity configured"
        )
    if requested is not None:
        key = requested.strip()
        if key not in candidates:
            raise ConfigurationError(
                f"Notifier {key!r} is not configured with action_secret_env and inbox_entity"
            )
        return key, candidates[key]
    if len(candidates) == 1:
        name = next(iter(candidates))
        return name, candidates[name]
    names = ", ".join(sorted(candidates))
    raise ConfigurationError(
        f"Multiple Home Assistant inbox notifiers configured ({names}); pass --notifier <name>"
    )


def _parse_todo_items_payload(raw_bytes: bytes, inbox_entity: str) -> list[TodoItem]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError("Home Assistant todo.get_items returned malformed JSON") from exc
    if not isinstance(parsed, dict):
        raise ConfigurationError("Home Assistant todo.get_items response must be an object")
    svc_resp = parsed.get("service_response")
    if not isinstance(svc_resp, dict):
        raise ConfigurationError(
            "Home Assistant todo.get_items response is missing 'service_response'"
        )
    entity_data = svc_resp.get(inbox_entity)
    if not isinstance(entity_data, dict):
        raise ConfigurationError(
            "Home Assistant todo.get_items response is missing the configured inbox entity"
        )
    raw_items = entity_data.get("items")
    if not isinstance(raw_items, list):
        raise ConfigurationError("Home Assistant todo.get_items 'items' must be a list")
    out: list[TodoItem] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            raise ConfigurationError("Home Assistant todo.get_items entry must be an object")
        uid = entry.get("uid")
        summary = entry.get("summary")
        status = entry.get("status", "needs_action")
        if not isinstance(uid, str) or not uid.strip() or _has_control_chars(uid):
            raise ConfigurationError("Home Assistant todo.get_items entry has invalid 'uid'")
        if not isinstance(summary, str):
            raise ConfigurationError("Home Assistant todo.get_items entry has invalid 'summary'")
        if not isinstance(status, str):
            raise ConfigurationError("Home Assistant todo.get_items entry has invalid 'status'")
        out.append(TodoItem(uid=uid, summary=summary, status=status))
    return out


class HomeAssistantTodoClient:
    """Minimal outbound-only DNS-pinned client for Home Assistant Local To-do services."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        allow_local_targets: bool = False,
        timeout: float = 10.0,
    ) -> None:
        cleaned_base = base_url.strip().rstrip("/")
        if "?" in cleaned_base or "#" in cleaned_base:
            raise ConfigurationError("Home Assistant base_url must not contain query or fragment")
        if not token or not token.strip() or _has_control_chars(token):
            raise ConfigurationError(
                "Home Assistant token must be non-empty without control characters"
            )
        resolve_pinned_address(cleaned_base, allow_local_targets=allow_local_targets)
        self.base_url = cleaned_base
        self._token = token
        self.allow_local_targets = allow_local_targets
        self.timeout = validate_notifier_timeout(timeout)

    def _post_json_bounded(self, endpoint: str, payload: dict[str, Any]) -> bytes:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            pinned = resolve_pinned_address(endpoint, allow_local_targets=self.allow_local_targets)
            req = urllib.request.Request(  # noqa: S310
                endpoint,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._token}",
                    "User-Agent": "SpendComb-HASync/1.0",
                },
                method="POST",
            )
            opener = build_safe_opener(
                allow_local_targets=self.allow_local_targets,
                pinned_address=pinned,
            )
            with opener.open(req, timeout=self.timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                if not (200 <= status < 300):
                    raise ConfigurationError(f"Home Assistant API returned HTTP {status}")
                return read_bounded_response(resp, limit=HA_TODO_RESPONSE_MAX_BYTES)
        except ConfigurationError:
            raise
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            raise ConfigurationError(f"Home Assistant API returned HTTP {status}") from None
        except _TRANSPORT_ERRORS as exc:
            raise ConfigurationError(
                f"Home Assistant API request failed ({type(exc).__name__})"
            ) from None

    def get_items(self, inbox_entity: str) -> list[TodoItem]:
        """Fetch open (`needs_action`) items from the configured Local To-do inbox."""
        _validate_todo_entity(inbox_entity)
        endpoint = f"{self.base_url}/api/services/todo/get_items?return_response"
        raw = self._post_json_bounded(
            endpoint,
            {"entity_id": inbox_entity, "status": ["needs_action"]},
        )
        return _parse_todo_items_payload(raw, inbox_entity)

    def remove_item(self, inbox_entity: str, uid: str) -> None:
        """Remove one processed item from the Local To-do inbox by uid."""
        _validate_todo_entity(inbox_entity)
        if not isinstance(uid, str) or not uid.strip() or _has_control_chars(uid):
            raise ConfigurationError("Home Assistant todo.remove_item requires a valid item uid")
        endpoint = f"{self.base_url}/api/services/todo/remove_item"
        self._post_json_bounded(
            endpoint,
            {"entity_id": inbox_entity, "item": uid},
        )


def _resolve_action_target(
    alert_key: str,
    snapshot: SyncScanSnapshot,
    cfg: SpendCombConfig,
    event_date: datetime.date | None = None,
) -> tuple[Finding, str, str, Transaction, str, str, SubscriptionRule | None] | None:
    """Resolve an alert_key to its unique finding, canonical tx, and subscription rule.

    When ``event_date`` (the date shown in the push) is given, the current finding must be for
    that same event; a later same-keyed renewal is deferred, never mis-attributed.
    """
    matches = [f for f in snapshot.findings if f.alert_key == alert_key]
    if len(matches) != 1:
        return None
    finding = matches[0]
    # Legacy records without an event date cannot prove which occurrence was pushed: defer.
    if event_date is None or finding.event_date != event_date:
        return None
    if not finding.tx_id or not finding.tx_id.strip():
        return None
    try:
        canonical_fp, canonical_mkey, tx = resolve_target_transaction(
            snapshot.transactions,
            tx_id=finding.tx_id,
            supplied_fp=finding.fingerprint or "",
            # Snapshot accounts are already alias-reconciled; reapplying chained aliases
            # would yield a fingerprint the engine never computed.
            account_aliases=None,
            merchant_aliases=cfg.merchant_aliases,
            subscriptions=snapshot.rules,
        )
    except (AmbiguousTransactionError, TransactionNotFoundError):
        return None
    # Snapshot transactions are already alias-reconciled; normalizing again breaks chained aliases.
    canonical_acct = tx.account
    slug, _, matched_rule = resolve_subscription_slug(
        account=canonical_acct,
        currency=tx.currency,
        # Rule-owned findings carry their owning slug in merchant_key; match as the scan did.
        merchant_label=(finding.merchant_key or canonical_mkey),
        rules=snapshot.rules,
        is_rule_owned=(finding.rule_id in _RULE_OWNED_RULES),
    )
    if matched_rule is None and finding.subscription_slug:
        # Keep the scan's collision-safe slug (aliases that slugify identically).
        slug = finding.subscription_slug
    return finding, canonical_fp, canonical_mkey, tx, canonical_acct, slug, matched_rule


def _process_single_valid_action(
    *,
    notifier_name: str,
    alert_key: str,
    verdict: str,
    event_date: datetime.date | None = None,
    snapshot: SyncScanSnapshot,
    notify_store: NotifyStateStore,
    notify_state_path: Path,
    state_path: Path,
    cfg: SpendCombConfig,
    bean_target: Path | None,
    sync_date: datetime.date,
    now_utc: datetime.datetime,
) -> tuple[bool, bool]:
    """Persist one verified action inside notify-state lock; return (recorded, bean_updated)."""
    resolved = _resolve_action_target(alert_key, snapshot, cfg, event_date)
    if resolved is None:
        return False, False
    finding, canonical_fp, canonical_mkey, tx, canonical_acct, slug, matched_rule = resolved
    eff_canceled_at: datetime.date | None = None
    ensure_cb: Callable[[StateStore, str, datetime.date], None] | None = None
    if verdict == "cancel":
        if (
            matched_rule is not None
            and matched_rule.status == "canceled"
            and matched_rule.canceled_at is not None
        ):
            eff_canceled_at = matched_rule.canceled_at
        else:
            eff_canceled_at = sync_date
        cadence: CadenceType = finding.cadence or "monthly"
        tx_amount = abs(tx.amount) if abs(tx.amount) > Decimal(0) else None
        tx_currency = tx.currency

        def _ensure_new(target_store: StateStore, target_slug: str, c_at: datetime.date) -> None:
            ensure_canceled_subscription_rule(
                target_store,
                slug=target_slug,
                canceled_at=c_at,
                expected_amount=tx_amount,
                account=canonical_acct,
                currency=tx_currency,
                merchant_match=f"^{re.escape(canonical_mkey)}$",
                cadence=cadence,
                owner_account=canonical_acct,
                owner_currency=tx_currency,
            )

        ensure_cb = _ensure_new if matched_rule is None else None

    # Stage notify-state before mutating state.yaml/ledger so serialization, size-limit,
    # and permission failures abort cleanly and the post-commit window narrows to one rename.
    notify_store.mark_pending_action_used(
        notifier=notifier_name,
        alert_key=alert_key,
        used_at=now_utc,
    )
    notify_store.prune_pending(now=now_utc)
    with notify_store.staged_save(notify_state_path) as commit_notify:
        res = persist_verdict_mutation(
            tx_id=tx.tx_id,
            verdict=verdict,  # type: ignore[arg-type]
            reviewed_at=sync_date,
            canceled_at=eff_canceled_at,
            fingerprint=canonical_fp,
            merchant_key=canonical_mkey,
            subscription_slug=slug if verdict == "cancel" else None,
            note="via ha-push",
            state_path=state_path,
            cfg=cfg,
            target_path=bean_target,
            fmt="beancount" if bean_target is not None else "auto",
            write_beancount=bean_target is not None,
            resolve_from_ledger=False,
            ensure_new_rule=ensure_cb,
            preserve_existing_canceled_at=True,
        )
        commit_notify()
    return True, (res.beancount_updated or res.subs_bean_updated)


def sync_home_assistant_inbox(
    *,
    notifier_name: str,
    inbox_entity: str,
    action_secret: str,
    client: HomeAssistantTodoClient,
    load_snapshot: Callable[[], SyncScanSnapshot],
    state_path: Path,
    notify_state_path: Path,
    cfg: SpendCombConfig,
    bean_target: Path | None,
    write: bool = False,
    now_utc: datetime.datetime | None = None,
    sync_date: datetime.date | None = None,
    emit_stdout: Callable[[str], object] | None = None,
    emit_stderr: Callable[[str], object] | None = None,
) -> HaSyncReport:
    """Pull open SpendComb actions from Local To-do, verify, persist, and clean up inbox items."""
    eff_now = datetime.datetime.now(datetime.UTC) if now_utc is None else now_utc
    eff_date = sync_date or eff_now.date()
    write_out = emit_stdout or (lambda _msg: None)
    write_err = emit_stderr or (lambda _msg: None)

    # Fetch inbox strictly outside all file locks.
    raw_items = client.get_items(inbox_entity)
    candidates: list[TodoItem] = []
    ignored = 0
    for item in raw_items:
        if item.status != "needs_action" or not looks_like_spendcomb_action(item.summary):
            ignored += 1
            continue
        candidates.append(item)

    if not candidates:
        return HaSyncReport(ignored=ignored, dry_run=not write)

    snapshot = load_snapshot()
    recorded = expired = already_used = unknown = deferred = failed = 0
    to_remove: list[str] = []

    if not write:
        notify_store = NotifyStateStore.load(notify_state_path)
        dry_burned: set[tuple[str, str]] = set()
        for item in candidates:
            ver = verify_action_id(
                item.summary,
                secret=action_secret,
                pending_actions=notify_store.pending_actions,
                now=eff_now,
                notifier=notifier_name,
            )
            if ver.status == "unknown":
                unknown += 1
            elif ver.status == "expired":
                expired += 1
            elif ver.status == "already_used":
                already_used += 1
            else:
                assert ver.alert_key is not None and ver.verdict is not None
                burn_key = (notifier_name, ver.alert_key)
                if burn_key in dry_burned:
                    already_used += 1
                elif (
                    _resolve_action_target(
                        ver.alert_key,
                        snapshot,
                        cfg,
                        ver.record.event_date if ver.record else None,
                    )
                    is None
                ):
                    deferred += 1
                else:
                    dry_burned.add(burn_key)
                    recorded += 1
                    write_out(f"Dry run: would record {ver.verdict} for {ver.alert_key}.\n")
        return HaSyncReport(
            recorded=recorded,
            expired=expired,
            already_used=already_used,
            unknown=unknown,
            deferred=deferred,
            failed=failed,
            ignored=ignored,
            dry_run=True,
        )

    for item in candidates:
        ledger_updated = False
        try:
            # Strict lock order: notify-state lock BEFORE state.yaml and Beancount locks.
            with state_file_lock(notify_state_path):
                notify_store = NotifyStateStore.load(notify_state_path)
                ver = verify_action_id(
                    item.summary,
                    secret=action_secret,
                    pending_actions=notify_store.pending_actions,
                    now=eff_now,
                    notifier=notifier_name,
                )
                if ver.status == "unknown":
                    unknown += 1
                    continue
                if ver.status == "expired":
                    expired += 1
                    to_remove.append(item.uid)
                    continue
                if ver.status == "already_used":
                    already_used += 1
                    to_remove.append(item.uid)
                    continue
                assert ver.alert_key is not None and ver.verdict is not None
                did_record, ledger_updated = _process_single_valid_action(
                    notifier_name=notifier_name,
                    alert_key=ver.alert_key,
                    verdict=ver.verdict,
                    event_date=ver.record.event_date if ver.record else None,
                    snapshot=snapshot,
                    notify_store=notify_store,
                    notify_state_path=notify_state_path,
                    state_path=state_path,
                    cfg=cfg,
                    bean_target=bean_target,
                    sync_date=eff_date,
                    now_utc=eff_now,
                )
                if not did_record:
                    deferred += 1
                    continue
                recorded += 1
                to_remove.append(item.uid)
                write_out(f"Recorded {ver.verdict} for {ver.alert_key}.\n")
        except (SpendCombError, http.client.HTTPException, OSError, ValueError) as exc:
            failed += 1
            write_err(f"ha-sync item processing failed ({type(exc).__name__}).\n")
            continue
        if ledger_updated:
            # Refresh line-number tx_ids and rules after ledger edits; stop if refresh fails
            # so later items are never matched against stale line-number IDs.
            try:
                snapshot = load_snapshot()
            except (SpendCombError, http.client.HTTPException, OSError, ValueError) as exc:
                failed += 1
                write_err(f"ha-sync snapshot refresh failed ({type(exc).__name__}); stopping.\n")
                break

    # Remove processed items outside all file locks (deduplicated by uid).
    for uid in dict.fromkeys(to_remove):
        try:
            client.remove_item(inbox_entity, uid)
        except (SpendCombError, http.client.HTTPException, OSError, ValueError) as exc:
            failed += 1
            write_err(f"ha-sync inbox removal failed ({type(exc).__name__}).\n")

    return HaSyncReport(
        recorded=recorded,
        expired=expired,
        already_used=already_used,
        unknown=unknown,
        deferred=deferred,
        failed=failed,
        ignored=ignored,
        dry_run=False,
    )
