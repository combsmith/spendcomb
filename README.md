# SpendComb

Offline-first, ledger-agnostic subscription-creep, price-hike, zombie-renewal,
and anomaly watchdog for Beancount/Fava, hledger, Ledger-CLI, Firefly III,
Actual Budget, Plaid, SimpleFIN, and bank CSV/OFX exports.

- **Website:** <https://spendcomb.combsmith.com>
- **PyPI:** [`spendcomb`](https://pypi.org/project/spendcomb/) (`0.1.0`)
- **Status:** Rings 0–4 implemented (core engine, 8 adapters, CLI, HTML report, Fava extension, webhooks/Home Assistant notifiers, optional scikit-learn/scipy ECOD ML detector, MCP server, portable skill).

> **Important Notice — Software Utility Only:** SpendComb is a deterministic
> local transaction-scanning and reporting tool. It does **not** provide tax,
> accounting, legal, assurance, or financial-advisory services, and it never
> submits cancellations, disputes, emails, or payments on your behalf.

## Architecture

SpendComb is structured as five concentric rings where every outer layer is optional:

| Ring | Activation | Hard Dependencies | Responsibility |
| --- | --- | --- | --- |
| **Ring 0 — Core Engine** | `pip install spendcomb` | Python `>=3.11` + `PyYAML` | Frozen `Decimal` models, 3-stage reconciliation, cadence miner, price-hike/creep, zombie/refund lifecycle, zero-MAD-safe log-Z-score, `0–7d` duplicate rules, portable `state.yaml` |
| **Ring 1 — Adapters** | `spendcomb scan <source>` | Built-in stdlib (`csv`, `ofx`, `plaid`, `simplefin`, `hledger`, `firefly`, `actual`) + optional `[beancount]` | Cross-ledger normalization and safe atomic writeback (lossless line-anchored Beancount writer with uncached rollback; non-destructive Firefly III group `GET -> PUT`) |
| **Ring 2 — Dual UIs** | `--html` or `[fava]` | Standalone HTML (zero CDN) or `FavaExtensionBase` | Read-only interactive HTML report with copyable CLI actions + native Fava sidebar triage tab (`SpendCombExtension.js` SPA module, CSRF + Origin + flock guards) |
| **Ring 3 — CLI, Notifiers & MCP** | `spendcomb`, `spendcomb-mcp` | Stdlib (`urllib`) or optional `[mcp]` / `[ml]` | Read-only-by-default CLI (`--write` required for mutations), HMAC webhooks, Home Assistant push, optional scikit-learn/scipy ECOD detector, optional MCP server |
| **Ring 4 — Portable Skill** | `skills/spendcomb/SKILL.md` | `agentskills.io` compatible harness | Agent-neutral instructions keeping math deterministic in Python |

## Installation

```bash
pip install spendcomb
spendcomb --version
```

Optional extras:

- `spendcomb[actual]` (built-in stdlib SQLite/ZIP reader)
- `spendcomb[beancount]` (lossless atomic Beancount adapter + rollback)
- `spendcomb[fava]` (native Fava extension dashboard & SPA triage controls)
- `spendcomb[mcp]` (optional Model Context Protocol stdio server)
- `spendcomb[ml]` (optional vectorized `scikit-learn`/`scipy` ECOD multivariate outlier detector)
- `spendcomb[all]` (installs all optional extras)

## Usage

### CLI & HTML Report

```bash
# Run on built-in synthetic demo data
spendcomb scan --sandbox
spendcomb scan --sandbox --html /tmp/spendcomb.html --json

# Scan a ledger or export (read-only by default; .bean requires spendcomb[beancount], --enable-ml requires spendcomb[ml])
spendcomb scan examples/household.csv --active-only --lookback-days 90
spendcomb scan path/to/export.csv --csv-preset auto --html /tmp/spendcomb.html
spendcomb scan examples/household.bean --enable-ml --json
spendcomb anomalies examples/firefly_transactions.json --format firefly --severity high
spendcomb verify-refunds path/to/main.bean --state state.yaml

# Record triage verdicts and refund expectations (requires --write)
spendcomb verdict set --write --config spendcomb.yaml --state state.yaml --target path/to/main.bean -- "<tx_id>" fraud
spendcomb verdict import patch.yaml --target path/to/export.csv --state state.yaml
spendcomb verdict import patch.yaml --target path/to/export.csv --state state.yaml --write
spendcomb refund set --write --state state.yaml --target path/to/main.bean streamco --expected-amount 18.99 --due-by 2026-12-01 --account Liabilities:Card --currency USD
spendcomb refund clear --write --state state.yaml --target path/to/main.bean streamco --cleared-at 2026-11-20

# Batch-annotate Beancount findings in 2 uncached loads (recommend --lookback-days 90 --active-only)
spendcomb scan path/to/main.bean --lookback-days 90 --active-only --annotate-ledger
spendcomb scan path/to/main.bean --lookback-days 90 --active-only --annotate-ledger --write

# Scan multiple sources together (merges overlaps before single-pass reconciliation)
spendcomb scan path/to/main.bean statements/*.csv --source path/to/plaid-sync.json --source-format plaid --config spendcomb.yaml
```

For multi-source scans (`scan`, `subscriptions`, `anomalies`, `verify-refunds`), pass multiple positional targets and/or repeatable `--source <path|url>` (URLs are accepted only for SimpleFIN and connect to the DNS-pinned address; credentials are redacted in logs and reports). `--format` applies to all sources, while repeatable `--source-format` overrides each `--source` in order (unequal counts exit `1`). Configure `account_aliases` in `spendcomb.yaml` so every source maps the same card/bank account to one canonical name (note that CSV rows without an account column default to `CSV:Default`). Cross-source overlap matching requires identical `status`, canonical account, currency, `posted_date` (exact date match — charges posting a day apart do not collapse), amount, and normalized merchant key; intra-source duplicates are preserved, Plaid `removed` IDs pass through untouched for reconciliation, inline `verdict` values propagate on collapse, and a one-line overlap count is printed to `stderr` leaving `--json` stdout unchanged. List your primary `.bean` ledger first to preserve `bc-*` IDs for state-file verdicts (multi-root Beancount scans expect one ledger root for `subscriptions.bean` conflict attribution).

Each finding row with a `tx_id` in `--html` reports includes inline staging controls (`Legit`, `Cancel`, `Fraud`, `Ignore`, multi-line note, refund amount and `YYYY-MM-DD` due date) feeding a **Patch Export Drawer** (`<textarea readonly>` schema v1 YAML patch with zero file paths, select-all button, optional `Blob` download for `verdicts-patch.yaml`, best-effort `localStorage` persistence under `spendcomb:v1:<scan_fingerprint>`, changed-since-export counter, `Discard all`, batch shell command fallback block, and a ready-to-run `spendcomb verdict import` command — see [ADR 0008](docs/adr/0008-html-report-patch-export.md)), alongside a compact **Actions (5)** drawer containing copyable shell-quoted CLI commands for `legit`, `cancel` (with collision-free `--subscription-slug`, `--expected-amount`, `--account`, `--currency`, `--cadence`, optional `--merchant-key`, and `--target` for single-Beancount scans), `fraud`, `ignore`, and `refund set` (with `<AMOUNT>` and `<YYYY-MM-DD>` placeholders that fail closed if run unedited). When multiple Beancount ledgers are scanned together, `cancel` and `refund set` are replaced by a note asking you to specify `--target` manually.

`spendcomb verdict import <patch.yaml>` validates and applies a schema v1 YAML patch (`schema_version: 1`, optional `scan_fingerprint`, `verdicts`, and `refunds`; max 5,000 rows and 4 MiB; zero file-path keys; quoted strings for text and positive plain decimal amounts up to 4 decimals). Each row is verified by **fingerprint first** against `--target` and repeatable non-Beancount `--source` inputs (reusing a `tx_id` across exports is caught as stale; `--allow-stale` accepts stale rows from patch fields while still rejecting ambiguous fingerprint ties and missing source inputs unless `--allow-stale` is set). Without `--write`, it prints a per-verdict and per-refund `new`/`changed`/`unchanged` summary (plus planned Beancount edits) and creates or modifies no files. With `--write`, non-Beancount targets apply cancels before refunds (preserving existing refund fields) in one locked save of `state.yaml`; Beancount `--target` performs 2 ledger loads with full byte-for-byte rollback when any ledger file changes, or 1 load when no ledger changes (then saves `state.yaml` only), committing transaction annotations, `subscriptions.bean` edits/appends, `bc-*` verdict ID remapping, and `state.yaml` atomically, leaving bean-only rules out of `state.yaml`.

`scan --annotate-ledger` is a read-only dry-run (1 uncached load) without `--write` and commits atomically across all touched `.bean` files (2 uncached loads) with `--write` when any ledger file changes (a state-only or no-op import performs just the initial load and saves `state.yaml`), printing the summary to `stderr` so `--json` stdout stays valid JSON. For each finding's transaction, SpendComb writes `spendcomb_status: "flagged"`, `anomaly_rule`, `anomaly_detail`, and optional finite `anomaly_score` while keeping `*` and tags untouched by default (`flag_transactions: false`). With `flag_transactions: true` in `spendcomb.yaml`, `#anomaly` and `!` are also added alongside `spendcomb_tagged: "anomaly"` and `spendcomb_flagged: "true"` provenance keys. Saved `bc-<hash>` verdict IDs in `--state` are remapped automatically when inserted metadata lines shift line numbers. Recommend `--lookback-days 90 --active-only` on multi-year ledgers to keep the batch concise.

Built-in `--csv-preset` values: `chase`, `amex`, `capital-one`, `ing-de`, `sparkasse-camt`, or `auto` (plus custom entries under `csv_profiles:` in `spendcomb.yaml`). Alternatively, `--csv-rules <path>` reads a safe 6-directive subset of an hledger `.csv.rules` file (`skip`, `fields`, `date-format`, `decimal-mark`, `separator`, `currency` as a 3-letter ISO code); any unsupported line (`include`, `source`, `if`, field assignments, indented blocks, numbered posting fields like `amount2`/`currency1`) fails closed listing every offending line, and no external files or commands are ever touched. If `>= 5` CSV rows and `> 80%` parse as credits, SpendComb prints a single sign-inversion warning to stderr without changing amounts or exit codes. Notes: `card_suffix` maps to `"Card Ending <suffix>"` (use `account_aliases` to distinguish matching suffixes across issuers), `amount_sign` applies only to single-column `amount` exports (not `debit`/`credit` presets), and `thousands_separator: " "`/`"\u00a0"` tolerates both ASCII space and NBSP grouping.

### Fava Extension

Install `spendcomb[fava]` and add to your main Beancount file:

```beancount
2026-01-01 custom "fava-extension" "spendcomb.fava" "{'state_path': 'spendcomb-state.yaml'}"
```

Set `SPENDCOMB_READ_ONLY=1` (or `'read_only': True`) to disable all POST mutations. By default, Beancount writeback keeps `flag_transactions: false` (all verdicts record `spendcomb_status: "reviewed"` and `spendcomb_*` metadata; `fraud` verdicts add `#anomaly` with `spendcomb_tagged: "anomaly"` without flipping `*` to `!`). Re-triaging `fraud` to `legit`, `ignore`, or `cancel` removes only SpendComb-owned `#anomaly` tags, leaving user-authored `#anomaly` tags untouched (note: legacy v0.1.0 entries carrying `spendcomb_verdict: "fraud"` without `spendcomb_status` are treated as SpendComb-owned for migration). When `flag_transactions: true` flips `*` to `!` on `fraud`, SpendComb records `spendcomb_flagged: "true"` and keeps loading the entry as `posted` so duplicate-charge detection is unaffected (user-written `!` entries remain `pending`). Pass `--config spendcomb.yaml` to `spendcomb verdict set` so the CLI respects `flag_transactions`. See [ADR 0005](docs/adr/0005-beancount-flagging-and-review-status.md).

### Two-File Beancount Subscriptions

SpendComb separates generated recurring-charge output from user-curated subscription rules ([ADR 0006](docs/adr/0006-beancount-two-file-subscriptions.md)). Include both files from your main ledger:

```beancount
include "spendcomb-detected.bean" ; regenerated and overwritten by SpendComb
include "subscriptions.bean"      ; user-owned, never overwritten by SpendComb
```

Example entry in `subscriptions.bean`:

```beancount
2026-11-30 custom "spendcomb-subscription" "streamco" 14.99 USD
  account: "Liabilities:CardA"
  cadence: "monthly"
  merchant_match: "streamco"
  status: "canceled"
  canceled_at: 2026-11-30
  expected_refund: 5.00 USD
  refund_due_by: 2026-12-15
```

`spendcomb.adapters.beancount_subscriptions` also reads SpendComb-shaped `custom "subscription"` directives as read-only (`read_only=True`) and skips unrelated schemas. Generated entries in `spendcomb-detected.bean` are never loaded as user rules. On Beancount scans (`cli`, Fava, and MCP), rules from `subscriptions.bean` are merged with `state.yaml` in memory without copying them into `state.yaml`; fields present in only one file are combined (`expected_refund` and `refund_due_by` must stay together in whichever file sets `expected_refund`), numerically equal decimals (e.g. `14.99` vs `14.990`) agree, and conflicting values fail fast with a `SubscriptionConflictError` naming the slug, field, `state.yaml`, and `subscriptions.bean:<line>`. When recording a `cancel` verdict or `refund set`/`clear` against a Beancount target (CLI `--target`, Fava, or MCP), mutations route directly to `subscriptions.bean` when the rule is defined there (preserving refund lines byte-for-byte on `cancel`, updating both files when defined in both, and appending new refund rules when `subscriptions.bean` exists); transaction and subscription edits commit atomically under one `_ledger_lock` with full rollback across `.bean` files and `state.yaml`.

### Notifiers (Webhook & Home Assistant)

- `spendcomb.notifiers.WebhookNotifier`: JSON webhook (signed with HMAC-SHA256 `X-SpendComb-Signature` when `secret` is configured) with DNS-pinned SSRF blocking (TLS 1.2+), severity floor, `alert_key` + `fingerprint` fields in each serialized finding, and deduplication recorded only after HTTP 2xx.
- `spendcomb.notifiers.HomeAssistantNotifier`: REST API push / `persistent_notification` notifier with Bearer authentication, strict `^[a-z0-9_]{1,64}$` service-name validation (omit the `notify.` prefix), ordered case-sensitive `account_routing` globs matched after `account_aliases` (routing `refund_overdue` and `duplicate_subscription` to `default_service`), per-service chunked delivery with partial-failure retry, DNS-pinned SSRF blocking (TLS 1.2+), and local target support (`allow_local_targets: true`).

Configure `notifiers:` in `spendcomb.yaml` using **environment variable names only** (`url_env`, `token_env`, `secret_env`; literal `url`, `base_url`, `token`, or `secret` keys fail closed without echoing values). Environment variables are read only when `--notify` sends (never during `load_config()` or `--dry-run-notify`):

```yaml
notifiers:
  webhook:
    kind: "webhook"
    url_env: "SPENDCOMB_WEBHOOK_URL"
    secret_env: "SPENDCOMB_WEBHOOK_SECRET"
    min_severity: "medium"
  home_assistant:
    kind: "home_assistant"
    url_env: "SPENDCOMB_HA_URL"
    token_env: "SPENDCOMB_HA_TOKEN"
    default_service: "persistent_notification" # mutually exclusive with service
    account_routing:
      "Liabilities:CardA*": "mobile_app_card_a_phone"
    min_severity: "high"
```

**Routing is not access control:** `account_routing` globs select a recipient from the scanned account label; they do not authenticate who owns that label. Use them only with trusted ledger/CSV sources, and before changing or removing a route, pause scheduled sends and resolve failed deliveries (delivery state is keyed by notifier name and alert key, so an unsent alert follows the new route and a recorded one is not replayed).

Preview alerts without reading env vars, doing DNS/HTTP, or writing files, then run from cron (`--notify` writes only the separate mode-`0600` `notify-state.yaml`, never `state.yaml` or ledger files; add `notify-state.yaml` to `.gitignore` — already ignored in this repo):

```bash
# Dry-run preview (prints to stderr; leaves --json stdout valid)
spendcomb scan path/to/main.bean --config spendcomb.yaml --notify all --dry-run-notify

# Daily cron job (single physical crontab line; state.yaml and ledger files remain byte-for-byte unchanged)
0 7 * * * SPENDCOMB_WEBHOOK_URL=... SPENDCOMB_WEBHOOK_SECRET=... SPENDCOMB_HA_URL=... SPENDCOMB_HA_TOKEN=... spendcomb scan /path/to/main.bean --config /path/to/spendcomb.yaml --state /path/to/state.yaml --notify all
```

`--notify <name|all>` works on `scan`, `subscriptions`, `anomalies`, and `verify-refunds` (default state path: `notify-state.yaml` beside `--state`, or `./notify-state.yaml`; override with `--notify-state`, which cannot collide with `--state`). Delivery is **at-least-once**: a crash between HTTP 2xx and saving `notify-state.yaml` (or a pending charge later posting with a new date or amount) may re-send an alert, so webhook receivers can deduplicate on `alert_key`. Delivered keys refresh monotonically (`max` of stored and scan `as_of_date`) on both 2xx deliveries and quiet scans when keys already exist, and expire once inactive for more than 90 days (day 90 kept, day 91 pruned; avoid `--lookback-days` shorter than your active alert window when running `--notify`). Note that `allow_local_targets: true` applies globally to all HTTP/HTTPS targets in that config (including HTTPS webhooks and remote sources), so use it only on trusted networks. Config/env errors, malformed `notify-state.yaml`, and failed deliveries exit `1` without printing URLs, tokens, or secrets; `--fail-on-high` exit `2` is preserved when delivery succeeds or sends zero new alerts. See [ADR 0007](docs/adr/0007-notify-state.md).

Pull signed Home Assistant mobile button taps outbound from a Local To-do inbox (dry-run by default; zero listening ports; see [Home Assistant setup guide](docs/home-assistant/README.md), [blueprint](docs/home-assistant/spendcomb_verdict_inbox.yaml), and [ADR 0009](docs/adr/0009-home-assistant-verdict-inbox.md)):

```bash
spendcomb ha-sync /path/to/main.bean --config /path/to/spendcomb.yaml --state /path/to/state.yaml
spendcomb ha-sync /path/to/main.bean --config /path/to/spendcomb.yaml --state /path/to/state.yaml --write
```

### MCP Server

```bash
spendcomb-mcp --sandbox --check-only
spendcomb-mcp --target path/to/main.bean --state state.yaml
```

Tools exposed: `scan_summary`, `list_subscriptions`, `list_anomalies`, `verify_refunds`, and `record_verdict` (read-only unless started with `--allow-write` and unset `SPENDCOMB_READ_ONLY`). Compatible with both `mcp` 2.x (`MCPServer`) and 1.x (`FastMCP`).

### Portable Agent Skill

Copy [`skills/spendcomb/SKILL.md`](skills/spendcomb/SKILL.md) into any `agentskills.io`-compatible agent harness.

## Planning Artifacts

Incubation history and decision artifacts graduated from
[`combsmith/incubator#230`](https://github.com/combsmith/incubator/pull/230)
live in [`_bmad-output/planning-artifacts/`](_bmad-output/planning-artifacts/README.md).
POC validation evidence lives in [`_bmad-output/evidence/`](_bmad-output/evidence/README.md).

## Contributing & Security

See [`AGENTS.md`](AGENTS.md) for local development commands and org standards,
[`CONTRIBUTING.md`](CONTRIBUTING.md) for contributor setup and Zero-PII checks,
and the org-wide [Security Policy](https://github.com/combsmith/.github/blob/main/SECURITY.md).

---

## 💼 Commercial Support & Enterprise Services

This project is open source and free for the community. For enterprise deployments, proprietary integration, and priority service, commercial support and custom engineering are provided through [CombSmith LLC](https://combsmith.com):

- **Standard SLA & Priority Support:** $199/month per organization
  - Guaranteed 24-hour issue triage
  - Dedicated private communications channel
  - Upstream bug-fix and security patch prioritization
- **Custom MCP Development & Architecture Advisory:** $250/hour
  - Custom tool, prompt, and resource connector implementation
  - Security audit and containerized deployment assistance
  - Tailored agentic workflow integration

For commercial invoicing, custom service agreements, or enterprise purchase orders, contact **support@combsmith.com** or visit [combsmith.com](https://combsmith.com).
