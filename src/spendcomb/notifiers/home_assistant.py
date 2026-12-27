"""Home Assistant push / persistent_notification notifier (Bearer auth, SSRF-safe)."""

from __future__ import annotations

import base64
import datetime
import fnmatch
import hashlib
import hmac
import json
import logging
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from spendcomb._safe_io import (
    build_safe_opener,
    resolve_pinned_address,
)
from spendcomb.action_tokens import (
    ActionVerdict,
    PendingActionRecord,
    _has_control_chars,
    _validate_clean_identifier,
    issue_action_ids,
)
from spendcomb.config import HA_SERVICE_NAME_RE, HA_TODO_ENTITY_RE, validate_review_url
from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.models import Finding, SeverityType
from spendcomb.notifiers.webhook import (
    filter_new_findings,
    send_pinned_request,
    validate_notifier_timeout,
)
from spendcomb.sanitizers import terminal_safe_text
from spendcomb.ui.html_report import DISCLAIMER

_SHARED_ALERT_RULES = frozenset({"refund_overdue", "duplicate_subscription"})
# Never include zombie_renewal: re-canceling would move canceled_at forward and suppress FR-7.
CANCELABLE_ACTION_RULES = frozenset({"price_hike", "price_creep", "trial_to_paid"})
ACTION_LABELS: dict[ActionVerdict, str] = {
    "legit": "Legit",
    "fraud": "Fraud",
    "cancel": "Cancel sub",
}
_LOGGER = logging.getLogger(__name__)


def _validate_ha_service(service: Any, *, context: str = "service") -> None:
    if not isinstance(service, str) or not HA_SERVICE_NAME_RE.fullmatch(service):
        hint = (
            " (omit the 'notify.' prefix)"
            if isinstance(service, str) and service.startswith("notify.")
            else ""
        )
        raise ConfigurationError(
            f"Invalid Home Assistant {context}; expected ^[a-z0-9_]{{1,64}}${hint}"
        )


def _normalize_routing_entries(account_routing: Any) -> tuple[tuple[str, str], ...]:
    if isinstance(account_routing, (str, bytes, Mapping)):
        raise ConfigurationError(
            "Home Assistant account_routing must be a sequence of (pattern, service) pairs"
        )
    try:
        items = list(account_routing)
    except TypeError as exc:
        raise ConfigurationError(
            "Home Assistant account_routing must be a sequence of (pattern, service) pairs"
        ) from exc
    out: list[tuple[str, str]] = []
    for idx, item in enumerate(items, start=1):
        if isinstance(item, (str, bytes, Mapping)):
            raise ConfigurationError(
                f"Home Assistant account_routing entry #{idx} must be a (pattern, service) pair"
            )
        try:
            pair = tuple(item)
        except TypeError as exc:
            raise ConfigurationError(
                f"Home Assistant account_routing entry #{idx} must be a (pattern, service) pair"
            ) from exc
        if len(pair) != 2:
            raise ConfigurationError(
                f"Home Assistant account_routing entry #{idx} must have exactly 2 elements"
            )
        pattern, target = pair
        if not isinstance(pattern, str) or not pattern.strip():
            raise ConfigurationError(
                f"Home Assistant account_routing entry #{idx} pattern must be a non-empty string"
            )
        _validate_ha_service(target, context=f"account_routing[entry #{idx}]")
        out.append((pattern, target))
    return tuple(out)


def _validate_ha_inputs(
    service: str,
    token: str,
    account_routing: Any = (),
) -> tuple[tuple[str, str], ...]:
    _validate_ha_service(service)
    routing_tuple = _normalize_routing_entries(account_routing)
    if not token or "\r" in token or "\n" in token:
        raise ConfigurationError("Home Assistant token must be non-empty without newlines")
    return routing_tuple


def resolve_ha_service(
    finding: Finding,
    *,
    account_routing: Sequence[tuple[str, str]] = (),
    default_service: str = "persistent_notification",
) -> str:
    """Pick the target Home Assistant service for a finding using case-sensitive globs."""
    if finding.rule_id in _SHARED_ALERT_RULES:
        return default_service
    for pattern, target_service in account_routing:
        if fnmatch.fnmatchcase(finding.account, pattern):
            return target_service
    return default_service


def button_verdicts_for_finding(
    finding: Finding,
    *,
    target_service: str,
    actions_enabled: bool,
) -> list[ActionVerdict]:
    """Return actionable button verdicts (max 3) for a finding on a mobile_app_* target."""
    if (
        not actions_enabled
        or not target_service.startswith("mobile_app_")
        or not finding.tx_id
        or not finding.tx_id.strip()
        or not finding.alert_key
        or not finding.alert_key.strip()
    ):
        return []
    if finding.rule_id in CANCELABLE_ACTION_RULES:
        return ["legit", "fraud", "cancel"]
    if finding.severity == "high":
        return ["legit", "fraud"]
    return []


def compute_notification_tag(secret: str, *, notifier: str, alert_key: str) -> str:
    """Compute an opaque, domain-separated HMAC notification tag (never reveals alert_key)."""
    if not isinstance(secret, str) or not secret.strip() or _has_control_chars(secret):
        raise ValueError("Notification tag secret must be non-empty without control chars")
    _validate_clean_identifier(notifier, "Notifier name")
    _validate_clean_identifier(alert_key, "alert_key")
    payload = json.dumps(
        [1, "tag", notifier, alert_key],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return "sc_" + base64.b32encode(digest).decode("ascii").rstrip("=")[:20].lower()


def _validate_action_setup(
    action_secret: str | None,
    inbox_entity: str | None,
    notifier_name: str,
) -> bool:
    if (action_secret is None) != (inbox_entity is None):
        raise ConfigurationError(
            "Home Assistant action_secret and inbox_entity must be configured together"
        )
    if action_secret is None or inbox_entity is None:
        return False
    if (
        not isinstance(action_secret, str)
        or not action_secret.strip()
        or any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in action_secret)
    ):
        raise ConfigurationError(
            "Home Assistant action_secret must be non-empty without control characters"
        )
    if not isinstance(inbox_entity, str) or not HA_TODO_ENTITY_RE.fullmatch(inbox_entity):
        raise ConfigurationError(r"Home Assistant inbox_entity must match ^todo\.[a-z0-9_]{1,64}$")
    if (
        not isinstance(notifier_name, str)
        or not notifier_name
        or notifier_name != notifier_name.strip()
        or any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in notifier_name)
    ):
        raise ConfigurationError("Home Assistant notifier_name must be a clean non-empty string")
    return True


def _build_action_buttons(
    action_ids: Mapping[ActionVerdict, str],
    verdicts: Sequence[ActionVerdict],
) -> list[dict[str, Any]]:
    buttons: list[dict[str, Any]] = []
    for verdict in verdicts:
        btn: dict[str, Any] = {
            "action": action_ids[verdict],
            "title": ACTION_LABELS[verdict],
        }
        # authenticationRequired: iOS + Android 12+. destructive: iOS only (ignored on Android).
        if verdict == "fraud":
            btn["authenticationRequired"] = True
            btn["destructive"] = True
        elif verdict == "cancel":
            btn["authenticationRequired"] = True
        buttons.append(btn)
    return buttons


class HomeAssistantNotifier:
    """Deliver consolidated or actionable sanitized alerts via the Home Assistant REST API."""

    name = "home_assistant"

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        service: str = "persistent_notification",
        account_routing: Sequence[tuple[str, str]] = (),
        allow_local_targets: bool = False,
        min_severity: SeverityType = "high",
        seen_fingerprints: set[str] | None = None,
        timeout: float = 10.0,
        notifier_name: str = "home_assistant",
        action_secret: str | None = None,
        inbox_entity: str | None = None,
        review_url: str | None = None,
        pending_actions_out: list[PendingActionRecord] | None = None,
        utc_now_fn: Callable[[], datetime.datetime] | None = None,
    ) -> None:
        routing_tuple = _validate_ha_inputs(service, token, account_routing)
        actions_enabled = _validate_action_setup(action_secret, inbox_entity, notifier_name)
        cleaned_review_url = (
            validate_review_url(review_url, context="Home Assistant review_url")
            if review_url is not None
            else None
        )
        cleaned_base = base_url.strip().rstrip("/")
        if "?" in cleaned_base or "#" in cleaned_base:
            raise ConfigurationError("Home Assistant base_url must not contain query or fragment")
        resolve_pinned_address(cleaned_base, allow_local_targets=allow_local_targets)
        self.base_url = cleaned_base
        self.token = token
        self.service = service
        self.account_routing = routing_tuple
        self.allow_local_targets = allow_local_targets
        self.min_severity = min_severity
        self._seen: set[str] = set() if seen_fingerprints is None else seen_fingerprints
        self.timeout = validate_notifier_timeout(timeout)
        self.notifier_name = notifier_name
        self._action_secret = action_secret
        self.inbox_entity = inbox_entity
        self._actions_enabled = actions_enabled
        self.review_url = cleaned_review_url
        self._pending_actions_out = pending_actions_out
        self._utc_now_fn = utc_now_fn

    def _service_url(self, target_service: str) -> str:
        if target_service == "persistent_notification":
            return f"{self.base_url}/api/services/persistent_notification/create"
        return f"{self.base_url}/api/services/notify/{target_service}"

    def _post_service_payload(self, target_service: str, payload: Mapping[str, Any]) -> bool:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        endpoint = self._service_url(target_service)
        try:
            pinned = resolve_pinned_address(endpoint, allow_local_targets=self.allow_local_targets)
            req = urllib.request.Request(  # noqa: S310
                endpoint,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.token}",
                    "User-Agent": "SpendComb-Notifier/1.0",
                },
                method="POST",
            )
            opener = build_safe_opener(
                allow_local_targets=self.allow_local_targets,
                pinned_address=pinned,
            )
            status = send_pinned_request(opener, req, timeout=self.timeout)
        except (UnsafeEndpointError, OSError, ValueError) as exc:
            _LOGGER.warning(
                "Home Assistant delivery failed for service=%s (%s)",
                terminal_safe_text(target_service),
                type(exc).__name__,
            )
            return False
        return status is not None and 200 <= status < 300

    def _send_actionable(
        self,
        target_service: str,
        dedup_key: str,
        finding: Finding,
        verdicts: Sequence[ActionVerdict],
    ) -> PendingActionRecord | None:
        assert self._action_secret is not None
        try:
            issued_at = (
                self._utc_now_fn()
                if self._utc_now_fn is not None
                else datetime.datetime.now(datetime.UTC)
            )
            action_ids, record = issue_action_ids(
                secret=self._action_secret,
                notifier=self.notifier_name,
                alert_key=dedup_key,
                verdicts=verdicts,
                issued_at=issued_at,
                event_date=finding.event_date,
            )
            tag = compute_notification_tag(
                self._action_secret,
                notifier=self.notifier_name,
                alert_key=dedup_key,
            )
        except ValueError as exc:
            _LOGGER.warning(
                "Home Assistant action token build failed for service=%s (%s)",
                terminal_safe_text(target_service),
                type(exc).__name__,
            )
            return None
        data: dict[str, Any] = {
            "tag": tag,
            "actions": _build_action_buttons(action_ids, verdicts),
        }
        if self.review_url is not None:
            data["url"] = self.review_url
            data["clickAction"] = self.review_url
        payload: dict[str, Any] = {
            "title": (
                f"SpendComb [{finding.severity.upper()}]: {terminal_safe_text(finding.rule_id)}"
            ),
            "message": (
                f"{finding.amount} {terminal_safe_text(finding.currency)} on "
                f"{finding.event_date.isoformat()}: "
                f"{terminal_safe_text(finding.title)}\n{DISCLAIMER}"
            ),
            "data": data,
        }
        if not self._post_service_payload(target_service, payload):
            return None
        return record

    def _send_chunk(
        self,
        target_service: str,
        chunk: Sequence[tuple[str, Finding]],
        *,
        total_count: int,
    ) -> bool:
        lines = [
            f"- [{f.severity.upper()}] {terminal_safe_text(f.rule_id)} "
            f"({f.amount} {terminal_safe_text(f.currency)} on {f.event_date.isoformat()}): "
            f"{terminal_safe_text(f.title)}"
            for _, f in chunk
        ]
        lines.append(DISCLAIMER)
        payload: dict[str, Any] = {
            "title": f"SpendComb: {total_count} new {self.min_severity}+ alert(s)",
            "message": "\n".join(lines),
        }
        if target_service == "persistent_notification":
            chunk_digest = hashlib.sha256(
                "\n".join(sorted(k for k, _ in chunk)).encode("utf-8")
            ).hexdigest()[:12]
            payload["notification_id"] = f"spendcomb_alerts_{chunk_digest}"
        return self._post_service_payload(target_service, payload)

    def deliver(self, findings: Sequence[Finding]) -> tuple[list[str], bool]:
        """Group unsent findings by target service, send actionable/digest alerts, keep 2xx."""
        batch = filter_new_findings(
            findings,
            min_severity=self.min_severity,
            seen_fingerprints=self._seen,
        )
        if not batch:
            return [], True
        grouped: dict[str, list[tuple[str, Finding]]] = {}
        for dedup_key, finding in batch:
            target = resolve_ha_service(
                finding,
                account_routing=self.account_routing,
                default_service=self.service,
            )
            grouped.setdefault(target, []).append((dedup_key, finding))
        chunk_size = 5
        delivered_keys: list[str] = []
        all_ok = True
        for target_service, service_batch in grouped.items():
            actionable: list[tuple[str, Finding, list[ActionVerdict]]] = []
            digest_items: list[tuple[str, Finding]] = []
            for dedup_key, finding in service_batch:
                verdicts = button_verdicts_for_finding(
                    finding,
                    target_service=target_service,
                    actions_enabled=self._actions_enabled,
                )
                if verdicts:
                    actionable.append((dedup_key, finding, verdicts))
                else:
                    digest_items.append((dedup_key, finding))
            for dedup_key, finding, verdicts in actionable:
                rec = self._send_actionable(target_service, dedup_key, finding, verdicts)
                if rec is None:
                    all_ok = False
                    continue
                self._seen.add(dedup_key)
                delivered_keys.append(dedup_key)
                if self._pending_actions_out is not None:
                    self._pending_actions_out.append(rec)
            for start in range(0, len(digest_items), chunk_size):
                chunk = digest_items[start : start + chunk_size]
                if not self._send_chunk(target_service, chunk, total_count=len(digest_items)):
                    all_ok = False
                    continue
                chunk_keys = [dedup_key for dedup_key, _ in chunk]
                self._seen.update(chunk_keys)
                delivered_keys.extend(chunk_keys)
        return delivered_keys, all_ok

    def notify(self, findings: Sequence[Finding]) -> int:
        """Send actionable and/or digest alerts for unsent findings >= min_severity."""
        delivered_keys, _ = self.deliver(findings)
        return len(delivered_keys)
