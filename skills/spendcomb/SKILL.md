---
name: spendcomb
description: Offline-first subscription-creep, price-hike, zombie-renewal, and anomaly watchdog across Beancount, Fava, hledger, Firefly III, Actual Budget, Plaid, SimpleFIN, CSV, and OFX. Deterministic Python math; read-only by default (CLI --write, MCP --allow-write, Fava CSRF/read-only controls). Never cancels or pays.
---

# SpendComb

Use SpendComb to audit recurring subscriptions, detect price hikes and duplicate charges, monitor overdue refunds after cancellation, and triage anomalies deterministically across personal-finance ledgers and exports.

> **Software Utility Only — Not Financial, Tax, Accounting, or Legal Advice.** SpendComb never submits cancellations, disputes, emails, or payments on your behalf.

## Core Rules

1. **Deterministic math only.** Never calculate run-rates, medians, percentages, or anomaly thresholds mentally. Always read figures directly from `spendcomb` CLI JSON, the Fava extension, or `spendcomb-mcp` tool responses.
2. **Read-only by default.** Never pass `--write` or `--allow-write` unless the user explicitly asks to persist a verdict, refund expectation, Beancount annotation, or Home Assistant inbox sync (which also clears processed Local To-do items).
3. **Never leak secrets or raw ledgers.** Keep `state.yaml`, config files, ledger paths, tokens, and API credentials outside Git and public outputs.
4. **Preserve refund tracking on cancellation.** When recording a `cancel` verdict for a tracked subscription, pass `--subscription-slug` when known (or let Fava/MCP resolve it) so `expected_refund` and `refund_due_by` remain intact for overdue-refund checks. On Beancount scans, SpendComb merges user-owned `subscriptions.bean` rules with `state.yaml` read-only in memory and fails fast on conflicting fields naming both locations.

## CLI Workflows

```bash
# Try the built-in synthetic demo dataset (no local files needed)
spendcomb scan --sandbox
spendcomb scan --sandbox --json

# Scan any supported ledger or export read-only
spendcomb scan path/to/ledger.bean --lookback-days 90 --active-only --json
spendcomb scan path/to/export.csv --html report.html
spendcomb scan path/to/export.csv --csv-preset auto --html report.html
spendcomb scan path/to/export.csv --csv-rules path/to/bank.csv.rules --json
spendcomb scan path/to/firefly.json --format firefly --markdown
spendcomb anomalies path/to/ledger.bean --severity high
spendcomb subscriptions path/to/ledger.bean --active-only
spendcomb verify-refunds path/to/ledger.bean --state state.yaml

# Scan multiple sources together (configure account_aliases to unify account names; CSV default is CSV:Default)
spendcomb scan path/to/main.bean statements/*.csv --source path/to/plaid-sync.json --source-format plaid --config spendcomb.yaml --json

# Optional multivariate ML outlier pass (requires spendcomb[ml])
spendcomb scan path/to/ledger.bean --enable-ml --json

# Alert delivery via env-only notifiers (writes only notify-state.yaml, never state.yaml or ledgers)
spendcomb scan path/to/ledger.bean --config spendcomb.yaml --notify all --dry-run-notify
spendcomb scan path/to/ledger.bean --config spendcomb.yaml --state state.yaml --notify all
```

Supported `--format` values: `auto`, `csv`, `ofx`, `plaid`, `simplefin`, `hledger`, `firefly`, `actual`, `beancount`.

## Writeback Commands (Explicit User Approval Only)

```bash
# Record a triage verdict (writes spendcomb_status: "reviewed", #anomaly on fraud, clears stale owned #anomaly; respects --config flag_transactions)
spendcomb verdict set --write --config spendcomb.yaml --state state.yaml --target path/to/main.bean --note "Unrecognized charge" -- "<tx_id>" fraud

# Batch-import a schema v1 YAML verdict patch (dry-run without --write; atomic 2-load commit on Beancount --target)
spendcomb verdict import patch.yaml --target path/to/export.csv --state state.yaml
spendcomb verdict import patch.yaml --target path/to/main.bean --state state.yaml --write

# Track or clear an expected refund (pass --target path/to/main.bean to update subscriptions.bean directly)
spendcomb refund set --write --state state.yaml --target path/to/main.bean streamco --expected-amount 18.99 --due-by 2026-12-01 --account Liabilities:Card --currency USD --cadence monthly
spendcomb refund clear --write --state state.yaml --target path/to/main.bean streamco --cleared-at 2026-11-20

# Batch-annotate Beancount findings (dry-run without --write; recommend --lookback-days 90 --active-only)
spendcomb scan path/to/main.bean --lookback-days 90 --active-only --annotate-ledger --write --state state.yaml

# Pull signed Home Assistant Local To-do button taps outbound (dry-run without --write; see docs/home-assistant/README.md)
spendcomb ha-sync path/to/main.bean --config spendcomb.yaml --state state.yaml
spendcomb ha-sync path/to/main.bean --config spendcomb.yaml --state state.yaml --write
```

## Optional Fava & MCP Surfaces

- **Fava extension (`spendcomb[fava]`):** Add `2026-01-01 custom "fava-extension" "spendcomb.fava" "{'state_path': 'spendcomb-state.yaml'}"` to your main Beancount file. Set `SPENDCOMB_READ_ONLY=1` to disable all POST mutations.
- **MCP server (`spendcomb[mcp]`):** Launch `spendcomb-mcp --target path/to/main.bean --state state.yaml` (install `spendcomb[mcp,beancount]` for `.bean` targets; read-only by default). Available tools: `scan_summary`, `list_subscriptions`, `list_anomalies`, `verify_refunds`, and `record_verdict` (requires `--allow-write` and unset `SPENDCOMB_READ_ONLY`).

## Triage Workflow

1. Run `scan --json` (or `scan_summary` + `list_anomalies`) with `--active-only` and an explicit `--lookback-days` window when reviewing a large multi-year ledger.
2. Group findings using each finding's `severity` field (`high` vs `medium` vs `low`), keeping low-severity ML outliers (`ml_ecod_outlier`) separated from deterministic alerts.
3. Present exact currency, amount, account, date, and rule ID directly from SpendComb output, and ask the user which verdicts (`legit`, `cancel`, `fraud`, `ignore`) to record.
4. Apply only approved `--write` commands and confirm whether Beancount was updated or stored in `state.yaml` only.
