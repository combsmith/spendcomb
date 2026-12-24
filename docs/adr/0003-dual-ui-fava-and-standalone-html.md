# ADR-0003: Dual Review UI (Native Fava Extension & Read-Only HTML Report)

- **Status:** Accepted (`2026-12-23`)

## Context

Plain-text accounting users triage inside Fava, whereas `CSV`/`OFX`/`hledger`/`Actual` users have no web server. Allowing a browser-generated `state.yaml` download to overwrite disk state risks wiping prior `expected_refund` and baseline verdicts.

## Decision

- Standalone `--html` output is **strictly read-only**: data is embedded inside non-executable `<script type="application/json">` (escaping `<`, `>`, `&`, `\u2028`, `\u2029`), rendered exclusively with DOM `textContent` (zero `innerHTML`), and presents copyable `--write` CLI commands for triage.
- Native Fava triage (`spendcomb.fava`) enforces read-only protection via extension config `{"read_only": true}`, `SPENDCOMB_READ_ONLY=1`, and `!os.access(root_bean, os.W_OK)` (without relying on a non-existent Fava `--read-only` CLI flag), and guards POST endpoints with `Content-Type: application/json`, `X-SpendComb-CSRF: 1`, `Sec-Fetch-Site: same-origin`, and `Origin` host matching.

## Consequences

Zero XSS surface in portable reports and strong CSRF/read-only guarantees inside Fava without breaking `bean-check`.
