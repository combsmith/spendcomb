"""Home Assistant push / persistent_notification notifier (Bearer auth, SSRF-safe)."""

from __future__ import annotations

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

_SERVICE_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")


def _validate_ha_inputs(service: str, token: str) -> None:
    if not _SERVICE_NAME_RE.fullmatch(service):
        raise ConfigurationError(f"Invalid Home Assistant service name: {service!r}")
    if not token or "\r" in token or "\n" in token:
        raise ConfigurationError("Home Assistant token must be non-empty without newlines")


class HomeAssistantNotifier:
    """Deliver consolidated sanitized finding alerts via the Home Assistant REST API."""

    name = "home_assistant"

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        service: str = "persistent_notification",
        allow_local_targets: bool = False,
        min_severity: SeverityType = "high",
        seen_fingerprints: set[str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        _validate_ha_inputs(service, token)
        cleaned_base = base_url.strip().rstrip("/")
        if "?" in cleaned_base or "#" in cleaned_base:
            raise ConfigurationError("Home Assistant base_url must not contain query or fragment")
        resolve_pinned_address(cleaned_base, allow_local_targets=allow_local_targets)
        self.base_url = cleaned_base
        self.token = token
        self.service = service
        self.allow_local_targets = allow_local_targets
        self.min_severity = min_severity
        self._seen: set[str] = set() if seen_fingerprints is None else seen_fingerprints
        self.timeout = validate_notifier_timeout(timeout)

    def _service_url(self) -> str:
        if self.service == "persistent_notification":
            return f"{self.base_url}/api/services/persistent_notification/create"
        return f"{self.base_url}/api/services/notify/{self.service}"

    def _send_chunk(self, chunk: Sequence[tuple[str, Finding]], *, total_count: int) -> bool:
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
        if self.service == "persistent_notification":
            payload["notification_id"] = "spendcomb_alerts"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        endpoint = self._service_url()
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
        """Send unsent findings >= min_severity in chunks of 5; record only 2xx chunks."""
        batch = filter_new_findings(
            findings,
            min_severity=self.min_severity,
            seen_fingerprints=self._seen,
        )
        if not batch:
            return [], True
        chunk_size = 5
        delivered_keys: list[str] = []
        all_ok = True
        for start in range(0, len(batch), chunk_size):
            chunk = batch[start : start + chunk_size]
            if not self._send_chunk(chunk, total_count=len(batch)):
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
