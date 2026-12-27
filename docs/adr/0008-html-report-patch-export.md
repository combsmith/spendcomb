# ADR 0008: Standalone HTML Report Verdict Staging and YAML Patch Export

## Status
Accepted

## Context
Users who scan non-Fava sources (CSV, OFX, Plaid, SimpleFIN, hledger, Firefly III, Actual Budget) or review standalone `--html` reports offline previously had to run one shell command per finding (`spendcomb verdict set` / `spendcomb refund set`). Running dozens of separate commands is slow, error-prone, and non-atomic.

## Decision
Add in-memory verdict and refund staging plus a `<textarea readonly>` schema v1 YAML patch exporter directly inside the standalone `--html` report (`src/spendcomb/ui/html_report.py`):
- Keep the Content-Security-Policy locked verbatim to `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`, with zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`, zero external URLs, and zero network requests.
- Keep **no direct write path** from the browser: the user reviews and copies the YAML patch and applies it explicitly using the command shown in the export drawer (`spendcomb verdict import --write --state <state.yaml> --target <source> -- <patch.yaml>`, re-applying any scan options such as `--csv-amount-sign`, `--csv-preset`, `--csv-rules`, `--source`, or `--config`).
- Key staged decisions by `tx_id` in a single in-memory `Map` so multi-finding transactions stay synchronized and survive search/severity filtering.
- Compute `scan_fingerprint` in Python as a SHA-256 hex digest over sorted `(tx_id, fingerprint)` pairs (excluding `as_of_date`) for informational tracking; never embed file paths inside the patch.
- Escape every exported YAML string via a strict Unicode double-quoted scalar emitter (`\uXXXX` outside printable ASCII `0x20–0x7E`, `\UXXXXXXXX` for supplementary plane characters) so PyYAML decodes line breaks, control characters, `U+2028`, and emoji without broken UTF-16 surrogates.
- Validate refund amounts purely as plain decimal strings (`/^(?=.*[1-9])\d+(\.\d{1,4})?$/`) with calendar-checked `YYYY-MM-DD` due dates — zero JavaScript floating-point money math.

## Alternatives Rejected
- **Embedded localhost HTTP server:** Violates the zero-listener offline architecture and expands attack surface (CSRF, CORS, port binding).
- **Custom URI scheme (`spendcomb://`):** Platform-fragile and vulnerable to shell/argument injection.
- **Loosening CSP:** Unnecessary for copy-paste export and weakens XSS containment.

## Consequences
- Non-Fava and offline users can triage an entire report and commit all verdicts and expected refunds in one `spendcomb verdict import --write --state <state.yaml> --target <source> -- <patch.yaml>` command. A failed ledger edit, reload validation, or `state.yaml` save restores every edited Beancount file; if the rollback itself fails (`LedgerRollbackError`, "Rollback incomplete"), the command reports it and the ledger and `state.yaml` may disagree until the operator reconciles them.
- The HTML report remains strictly read-only with respect to disk and network; it produces a reviewable patch artifact instead of mutating state directly.
