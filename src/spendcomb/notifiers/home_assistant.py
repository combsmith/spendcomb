"""Home Assistant push / persistent_notification notifier (Bearer auth, SSRF-safe)."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any

from spendcomb._safe_io import (
    build_safe_opener,
    resolve_pinned_address,
)
from spendcomb.config import HA_SERVICE_NAME_RE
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


class HomeAssistantNotifier:
    """Deliver consolidated sanitized finding alerts via the Home Assistant REST API."""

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
    ) -> None:
        routing_tuple = _validate_ha_inputs(service, token, account_routing)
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

    def _service_url(self, target_service: str) -> str:
        if target_service == "persistent_notification":
            return f"{self.base_url}/api/services/persistent_notification/create"
        return f"{self.base_url}/api/services/notify/{target_service}"

    def _send_chunk(
        self,
        target_service: str,
        chunk: Sequence[tuple[str, Finding]],
        *,
        total_count: int,
    ) -> bool:
        lines = [
            f"- [{f.severity.upper()}] {terminal_safe_text(f.rule_id)} "
            f"({f.amount} {f.currency} on {f.event_date.isoformat()}): "
            f"{terminal_safe_text(f.title)}"
            for _, f in chunk
        ]
        lines.append(DISCLAIMER)
        payload = {
            "title": f"SpendComb: {total_count} new {self.min_severity}+ alert(s)",
            "message": "\n".join(lines),
        }
        if target_service == "persistent_notification":
            chunk_digest = hashlib.sha256(
                "\n".join(sorted(k for k, _ in chunk)).encode("utf-8")
            ).hexdigest()[:12]
            payload["notification_id"] = f"spendcomb_alerts_{chunk_digest}"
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

    def deliver(self, findings: Sequence[Finding]) -> tuple[list[str], bool]:
        """Group unsent findings by target service, send in chunks of 5, record only 2xx chunks."""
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
            for start in range(0, len(service_batch), chunk_size):
                chunk = service_batch[start : start + chunk_size]
                if not self._send_chunk(target_service, chunk, total_count=len(service_batch)):
                    all_ok = False
                    continue
                chunk_keys = [dedup_key for dedup_key, _ in chunk]
                self._seen.update(chunk_keys)
                delivered_keys.extend(chunk_keys)
        return delivered_keys, all_ok

    def notify(self, findings: Sequence[Finding]) -> int:
        """Send one consolidated alert for unsent findings >= min_severity."""
        delivered_keys, ok = self.deliver(findings)
        return len(delivered_keys) if ok else 0
