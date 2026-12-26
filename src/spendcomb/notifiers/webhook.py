"""HMAC-signed generic JSON webhook notifier with SSRF guards and fingerprint dedup."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

from spendcomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    resolve_pinned_address,
)
from spendcomb.exceptions import ConfigurationError, InputLimitError
from spendcomb.models import Finding, SeverityType
from spendcomb.state import tx_fingerprint
from spendcomb.ui.html_report import DISCLAIMER

_SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}
_TRANSPORT_ERRORS = (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError)


MAX_NOTIFIER_TIMEOUT_S = 300.0


def validate_notifier_timeout(timeout: float) -> float:
    """Validate that a notifier request timeout is a finite number in (0, 300]."""
    if isinstance(timeout, bool):
        raise ConfigurationError(
            f"Notifier timeout must be a finite number in (0, {MAX_NOTIFIER_TIMEOUT_S}]"
        )
    try:
        val = float(timeout)
    except (OverflowError, TypeError, ValueError) as exc:
        raise ConfigurationError(
            f"Notifier timeout must be a finite number in (0, {MAX_NOTIFIER_TIMEOUT_S}]"
        ) from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_NOTIFIER_TIMEOUT_S:
        raise ConfigurationError(
            f"Notifier timeout must be a finite number in (0, {MAX_NOTIFIER_TIMEOUT_S}]"
        )
    return val


def send_pinned_request(opener: Any, req: urllib.request.Request, *, timeout: float) -> int | None:
    """Send a pinned HTTP request and return status; swallow post-status drain errors."""
    status: int | None = None
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            # Drain best-effort; oversized bodies or post-status disconnects must not
            # discard a delivery that already succeeded (it would be resent).
            try:
                read_bounded_response(resp, limit=65536)
            except (InputLimitError, *_TRANSPORT_ERRORS):
                pass
    except _TRANSPORT_ERRORS:
        if status is None:
            return None
    return status


def finding_fingerprint(finding: Finding) -> str:
    """Return canonical fingerprint for a finding, computing fallback if absent."""
    if finding.fingerprint:
        return finding.fingerprint
    return tx_fingerprint(
        finding.account,
        finding.currency,
        finding.event_date,
        finding.amount,
        finding.merchant_key or finding.rule_id,
    )


def finding_dedup_key(finding: Finding) -> str:
    """Return stable alert_key when present, else legacy rule|fp|tx_id fallback."""
    if finding.alert_key:
        return finding.alert_key
    fp = finding_fingerprint(finding)
    return f"{finding.rule_id}|{fp}|{finding.tx_id or ''}"


def filter_new_findings(
    findings: Sequence[Finding],
    *,
    min_severity: SeverityType,
    seen_fingerprints: set[str],
) -> list[tuple[str, Finding]]:
    """Filter findings by minimum severity and deduplicate against seen alert keys."""
    floor = _SEVERITY_RANK[min_severity]
    batch: list[tuple[str, Finding]] = []
    batch_keys: set[str] = set()
    for finding in findings:
        if _SEVERITY_RANK.get(finding.severity, 0) < floor:
            continue
        dedup_key = finding_dedup_key(finding)
        if dedup_key in seen_fingerprints or dedup_key in batch_keys:
            continue
        batch_keys.add(dedup_key)
        batch.append((dedup_key, finding))
    return batch


def _serialize_finding(finding: Finding, fp: str) -> dict[str, str | None]:
    return {
        "fingerprint": fp,
        "alert_key": finding.alert_key,
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "title": finding.title,
        "detail": finding.detail,
        "account": finding.account,
        "currency": finding.currency,
        "amount": str(finding.amount),
        "event_date": finding.event_date.isoformat(),
        "tx_id": finding.tx_id,
        "merchant_key": finding.merchant_key,
    }


def sign_payload(body: bytes, secret: str) -> str:
    """Compute X-SpendComb-Signature header value using HMAC-SHA256."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class WebhookNotifier:
    """Deliver SpendComb findings to an HTTPS (or local HTTP) JSON webhook endpoint."""

    name = "webhook"

    def __init__(
        self,
        url: str,
        *,
        secret: str | None = None,
        allow_local_targets: bool = False,
        min_severity: SeverityType = "medium",
        seen_fingerprints: set[str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        resolve_pinned_address(url, allow_local_targets=allow_local_targets)
        self.url = url
        self.secret = secret
        self.allow_local_targets = allow_local_targets
        self.min_severity = min_severity
        self._seen: set[str] = set() if seen_fingerprints is None else seen_fingerprints
        self.timeout = validate_notifier_timeout(timeout)

    def deliver(self, findings: Sequence[Finding]) -> tuple[list[str], bool]:
        """POST unsent findings >= min_severity; return (delivered_keys, succeeded)."""
        batch = filter_new_findings(
            findings,
            min_severity=self.min_severity,
            seen_fingerprints=self._seen,
        )
        if not batch:
            return [], True
        payload = {
            "disclaimer": DISCLAIMER,
            "count": len(batch),
            "findings": [_serialize_finding(f, finding_fingerprint(f)) for _, f in batch],
        }
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "SpendComb-Notifier/1.0"}
        if self.secret:
            headers["X-SpendComb-Signature"] = sign_payload(body, self.secret)
        pinned = resolve_pinned_address(self.url, allow_local_targets=self.allow_local_targets)
        req = urllib.request.Request(  # noqa: S310
            self.url, data=body, headers=headers, method="POST"
        )
        opener = build_safe_opener(
            allow_local_targets=self.allow_local_targets, pinned_address=pinned
        )
        status = send_pinned_request(opener, req, timeout=self.timeout)
        if status is not None and 200 <= status < 300:
            delivered_keys = [dedup_key for dedup_key, _ in batch]
            self._seen.update(delivered_keys)
            return delivered_keys, True
        return [], False

    def notify(self, findings: Sequence[Finding]) -> int:
        """POST unsent findings >= min_severity; record dedup keys only after 2xx."""
        delivered_keys, ok = self.deliver(findings)
        return len(delivered_keys) if ok else 0
