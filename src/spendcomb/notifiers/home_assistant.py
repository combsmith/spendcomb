"""Home Assistant push / persistent_notification notifier (Bearer auth, SSRF-safe)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence

from spendcomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    resolve_pinned_address,
    validate_endpoint_url,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import Finding, SeverityType
from spendcomb.notifiers.webhook import filter_new_findings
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
        parsed_base = urllib.parse.urlsplit(cleaned_base)
        if parsed_base.query or parsed_base.fragment:
            raise ConfigurationError("Home Assistant base_url must not contain query or fragment")
        self.base_url = validate_endpoint_url(cleaned_base, allow_local_targets=allow_local_targets)
        resolve_pinned_address(self.base_url, allow_local_targets=allow_local_targets)
        self.token = token
        self.service = service
        self.allow_local_targets = allow_local_targets
        self.min_severity = min_severity
        self._seen: set[str] = set() if seen_fingerprints is None else seen_fingerprints
        self.timeout = timeout

    def _service_url(self) -> str:
        if self.service == "persistent_notification":
            return f"{self.base_url}/api/services/persistent_notification/create"
        return f"{self.base_url}/api/services/notify/{self.service}"

    def notify(self, findings: Sequence[Finding]) -> int:
        """Send one consolidated alert for unsent findings >= min_severity."""
        batch = filter_new_findings(
            findings,
            min_severity=self.min_severity,
            seen_fingerprints=self._seen,
        )
        if not batch:
            return 0
        lines = [
            f"- [{f.severity.upper()}] {terminal_safe_text(f.rule_id)} "
            f"({f.amount} {f.currency} on {f.event_date.isoformat()}): "
            f"{terminal_safe_text(f.title)}"
            for _, f in batch[:5]
        ]
        if len(batch) > 5:
            lines.append(f"... and {len(batch) - 5} more findings.")
        lines.append(DISCLAIMER)
        payload = {
            "title": f"SpendComb: {len(batch)} new {self.min_severity}+ alert(s)",
            "message": "\n".join(lines),
        }
        if self.service == "persistent_notification":
            payload["notification_id"] = "spendcomb_alerts"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        endpoint = validate_endpoint_url(
            self._service_url(), allow_local_targets=self.allow_local_targets
        )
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
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                # Drain best-effort; an oversized body must not discard a
                # delivery that already succeeded (it would be resent).
                try:
                    read_bounded_response(resp, limit=65536)
                except InputLimitError:
                    pass
        except (urllib.error.URLError, TimeoutError):
            return 0
        if 200 <= status < 300:
            for fp, _ in batch:
                self._seen.add(fp)
            return len(batch)
        return 0
