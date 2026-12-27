# ADR 0003: Dual UI — Standalone HTML (No Direct Write Path) and Native Fava Extension

## Status
Accepted

## Context
Non-Fava users (`CSV`, `OFX`, `Plaid`, `SimpleFIN`, `hledger`, `Firefly III`, `Actual Budget`) need an accessible visual audit dashboard without running a web server, while Beancount users want native in-app triage inside Fava.

## Decision
Provide a zero-`innerHTML`, CSP-locked single-file HTML report (`spendcomb scan --html report.html`) with no direct write path, embedding escaped JSON inside `<script type="application/json">`. Users can copy shell-quoted per-row `--write` CLI commands or stage decisions in memory to export a reviewable schema v1 YAML patch (see [ADR 0008](0008-html-report-patch-export.md)) applied via `spendcomb verdict import --write`. Reserve live, CSRF-protected interactive writeback for the optional `[fava]` extension.

## Consequences
- Safe to open directly from disk or share offline with zero external CDN requests or network listeners.
- Script-breakout payloads (`</script>`) and crafted `tx_id` shell characters are neutralized by design.
