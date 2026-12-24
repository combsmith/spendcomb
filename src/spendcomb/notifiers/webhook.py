"""HMAC-signed generic JSON webhook notifier with SSRF guards and fingerprint dedup."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from collections.abc import Sequence

from spendcomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    resolve_pinned_address,
    validate_endpoint_url,
)
from spendcomb.exceptions import InputLimitError
from spendcomb.models import Finding, SeverityType
from spendcomb.state import tx_fingerprint
from spendcomb.ui.html_report import DISCLAIMER

_SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}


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


def filter_new_findings(
    findings: Sequence[Finding],
    *,
    min_severity: SeverityType,
    seen_fingerprints: set[str],
) -> list[tuple[str, Finding]]:
    """Filter findings by minimum severity and deduplicate against seen fingerprints."""
    floor = _SEVERITY_RANK[min_severity]
    batch: list[tuple[str, Finding]] = []
    batch_keys: set[str] = set()
    for finding in findings:
        if _SEVERITY_RANK.get(finding.severity, 0) < floor:
            continue
        fp = finding_fingerprint(finding)
        dedup_key = f"{fp}|{finding.tx_id}" if finding.tx_id else fp
        if dedup_key in seen_fingerprints or dedup_key in batch_keys:
            continue
        batch_keys.add(dedup_key)
        batch.append((dedup_key, finding))
    return batch


def _serialize_finding(finding: Finding, fp: str) -> dict[str, str | None]:
    return {
        "fingerprint": fp,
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
        self.url = validate_endpoint_url(url, allow_local_targets=allow_local_targets)
        resolve_pinned_address(self.url, allow_local_targets=allow_local_targets)
        self.secret = secret
        self.allow_local_targets = allow_local_targets
        self.min_severity = min_severity
        self._seen: set[str] = set() if seen_fingerprints is None else seen_fingerprints
        self.timeout = timeout

    def notify(self, findings: Sequence[Finding]) -> int:
        """POST unsent findings >= min_severity; record fingerprints only after 2xx."""
        batch = filter_new_findings(
            findings,
            min_severity=self.min_severity,
            seen_fingerprints=self._seen,
        )
        if not batch:
            return 0
        payload = {
            "disclaimer": DISCLAIMER,
            "count": len(batch),
            "findings": [_serialize_finding(f, fp) for fp, f in batch],
        }
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "SpendComb-Notifier/1.0"}
        if self.secret:
            headers["X-SpendComb-Signature"] = sign_payload(body, self.secret)
        validate_endpoint_url(self.url, allow_local_targets=self.allow_local_targets)
        pinned = resolve_pinned_address(self.url, allow_local_targets=self.allow_local_targets)
        req = urllib.request.Request(  # noqa: S310
            self.url, data=body, headers=headers, method="POST"
        )
        opener = build_safe_opener(
            allow_local_targets=self.allow_local_targets, pinned_address=pinned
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
