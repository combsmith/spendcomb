# ADR 0003: Dual UI — Standalone Read-Only HTML and Native Fava Extension

## Status
Accepted

## Context
Non-Fava users (`CSV`, `OFX`, `Plaid`, `SimpleFIN`, `hledger`, `Firefly III`, `Actual Budget`) need an accessible visual audit dashboard without running a web server, while Beancount users want native in-app triage inside Fava.

## Decision
Provide a strictly read-only, zero-`innerHTML`, CSP-locked single-file HTML report (`spendcomb scan --html report.html`) embedding escaped JSON inside `<script type="application/json">` and printing shell-quoted `--write` CLI commands for mutations. Reserve interactive CSRF-protected triage for the optional `[fava]` extension.

## Consequences
- Safe to open directly from disk or share offline with zero external CDN requests or network listeners.
- Script-breakout payloads (`</script>`) and crafted `tx_id` shell characters are neutralized by design.
