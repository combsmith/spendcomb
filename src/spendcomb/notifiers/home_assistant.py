"""Home Assistant push / persistent_notification notifier (Bearer auth, SSRF-safe)."""

from __future__ import annotations

import fnmatch
import json
import re
import urllib.request
from collections.abc import Sequence

from spendcomb._safe_io import (
    build_safe_opener,
    resolve_pinned_address,
)
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Finding, SeverityType
from spendcomb.notifiers.webhook import (
    filter_new_findings,
    send_pinned_request,
    validate_notifier_timeout,
)
from spendcomb.sanitizers import terminal_safe_text
from spendcomb.ui.html_report import DISCLAIMER

HA_SERVICE_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SHARED_ALERT_RULES = frozenset({"refund_overdue", "duplicate_subscription"})


def _validate_ha_service(service: str, *, context: str = "service") -> None:
    if not isinstance(service, str) or not HA_SERVICE_NAME_RE.fullmatch(service):
        hint = (
            " (omit the 'notify.' prefix)"
            if isinstance(service, str) and service.startswith("notify.")
            else ""
        )
        raise ConfigurationError(
            f"Invalid Home Assistant {context}: {service!r}; expected ^[a-z0-9_]{{1,64}}${hint}"
        )


def _validate_ha_inputs(
    service: str,
    token: str,
    account_routing: Sequence[tuple[str, str]] = (),
) -> None:
    _validate_ha_service(service)
    for pattern, target in account_routing:
        if not isinstance(pattern, str) or not pattern.strip():
            raise ConfigurationError("Home Assistant account_routing patterns must be non-empty")
        _validate_ha_service(target, context=f"account_routing[{pattern!r}]")
    if not token or "\r" in token or "\n" in token:
        raise ConfigurationError("Home Assistant token must be non-empty without newlines")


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
        routing_tuple = tuple(account_routing)
        _validate_ha_inputs(service, token, routing_tuple)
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
            payload["notification_id"] = "spendcomb_alerts"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        endpoint = self._service_url(target_service)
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
