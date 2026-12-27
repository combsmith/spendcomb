---
artifact: prd
status: final
---

# PRD — SpendComb: The Open-Source Spend & Ledger Watchdog

- **Slug:** `spendcomb`
- **Source Discussion:** https://github.com/combsmith/incubator/discussions/229
- **Seeded from:** `brief.md`
- **Target Product Repo (upon POC graduation):** `combsmith/spendcomb` (`https://spendcomb.combsmith.com` — canonical URL per 2026-12-23 CombSmith subdomain policy)
- **Last updated:** 2026-12-12

## Vision

Open-source personal finance tools are split into two disconnected halves: **ledgers & budgeters** (`Beancount`/`Fava`, `hledger`, `Ledger-CLI`, `Actual Budget`, `Firefly III`, bank CSVs) hold complete transaction history without automated vigilance, while **subscription trackers** (`Wallos`, `Subtrackr`, `Renewlet`) require tedious manual entry and never inspect actual bank charges. Closed SaaS aggregators (`Rocket Money`, `Copilot`, `Monarch`) bridge that gap only by demanding cloud bank logins and \$60–\$144/year subscriptions [ASSUMPTION — typical consumer SaaS pricing].

**SpendComb** unifies automated financial vigilance **without locking users into any single ledger, bank aggregator, smart-home stack, or AI harness**: a minimal-dependency Python core (stdlib + `PyYAML`) inspects normalized transactions from *any* source (`CSV`/`OFX`, `SimpleFIN`, `Plaid`, `Beancount`, `hledger`, `Firefly III`, `Actual Budget`) to catch silent price creep, trial conversions, post-cancellation zombie renewals, duplicate charges, overlapping household subscriptions across cards, and dormant-card or outlier fraud — while delivering native 1-click triage in **Fava**, a standalone interactive `--html` report for non-Fava self-hosters, actionable push alerts (`webhook`, `ntfy`, `Home Assistant`), and a portable AI agent skill.

## Target User & JTBD

### Personas (referenced from `brief.md`)
- **P1 — Raw Bank Export / Spreadsheet Self-Hoster:** Periodic bank/card `CSV`/`OFX`/`QFX` downloads or `SimpleFIN`; wants `spendcomb scan statements/*.csv --html report.html` in 60 seconds with no Beancount or database setup.
- **P2 — Plain-Text Accounting User (`Beancount`/`hledger`/`Ledger-CLI`):** Git-backed `.bean`/`.journal` files + `Fava`; wants native Fava sidebar triage (`Legit`, `Cancel`, `Fraud`, `Ignore`) and safe atomic writebacks to `.bean` and `subscriptions.bean` without breaking `bean-check`.
- **P3 — Self-Hosted Finance App User (`Firefly III` / `Actual Budget`):** Dockerized self-hosted budgeting/accounting; wants scheduled REST/SQLite scans pushing `ntfy`/webhooks on silent price hikes or outliers, plus optional Firefly tag writeback.
- **P4 — Smart-Home & Agentic Household:** Uses Plaid pending feeds + Home Assistant actionable mobile push buttons (`Legit`/`Fraud` routed per cardholder) and an `agentskills.io` assistant for conversational audits and draft-only cancellation emails.
- **P5 — OSS Contributor:** Adds third-party `LedgerAdapter`, `Detector`, or `Notifier` plugins via Python `Protocol` entry points and a zero-PII multi-format synthetic test ledger.

### Core JTBD
> When **recurring charges silently increase, duplicate subscriptions accumulate across cards, or an unexpected transaction hits any checking, credit, or debit account**, I want **an offline, ledger-agnostic watchdog** that **reads whatever format my transactions already live in, surfaces exact dollar deltas and plain-English anomaly explanations, and remembers my `Legit`/`Cancel`/`Fraud` verdicts locally**, so I can **stop cash leaks and spot fraud fast without surrendering bank credentials to a SaaS subscription**.

## Architecture & Data Contract (Decoupled Concentric Rings)

1. **Ring 0 — Minimal-Dependency Core Engine (`Python >= 3.11` + `PyYAML`):** Operates strictly over a canonical 8-field `Transaction` model (`tx_id, posted_date, account, payee, narration, amount: Decimal, currency, status: posted|pending`) + `SubscriptionRule` + portable `state.yaml` verdict store. Optional `[ml]` extra unlocks `PyOD` (`ECOD` / `IsolationForest`), degrading cleanly to zero-dep `MAD` statistics when absent.
2. **Ring 1 — Pluggable `LedgerAdapter`s:** Built-in zero-dep adapters (`csv`, `ofx`, `simplefin`, `plaid`, `hledger`, `firefly`) plus optional extras (`[beancount]`, `[actual]`). Note: Beancount integration **explicitly avoids `plugin "..."`** inside `.bean` files so `bean-check` and external syncs never fail on loader hooks.
3. **Ring 2 — Dual Review UIs:** Native `FavaExtensionBase` tab (`custom "fava-extension" "spendcomb.fava"`) with live POST triage endpoints, **plus** zero-server standalone `--html` interactive report for `CSV`/`Firefly`/`Actual`/`hledger` users.
4. **Ring 3 — CLI, CI & Notifiers:** Read-only default CLI (`table`, `--json`, `--markdown`, CI exit codes) + pluggable `Notifier` backends (`webhook`/`ntfy`/Slack/Discord + Home Assistant actionable mobile push).
5. **Ring 4 — Portable Agent Skill:** `agentskills.io` `SKILL.md` delegating deterministic math to `--json` CLI commands.

## Functional Requirements

| ID | Capability | Requirement (Testable) | Ring | Priority |
| :--- | :--- | :--- | :--- | :--- |
| **FR-1** | Normalized Ledger Ingestion | Parse transactions into canonical `Transaction` records from one or more inputs simultaneously (e.g., posted ledger + pending auth feed), deduplicating matching account/date/amount/ID records cleanly. Sources that report authoritative removals (e.g., Plaid `/transactions/sync` `removed` entries) have those removals applied **first**, so a removed pending record is dropped even when its posted replacement carries no `pending_transaction_id` or a changed amount. Pending-to-posted pairs are then reconciled **before** normalization using the source's explicit link (e.g., Plaid `pending_transaction_id`, since the posted record gets a new ID and its date/amount may change); the pending record is superseded by its posted counterpart and counted once, never both. Reconciled pending-to-posted pairs must be tagged or linked so that FR-9(b) duplicate-charge detection excludes them even when they have different amounts. Where no explicit link exists, account + amount + date-window matching only nominates a candidate pair: supersede the pending record only when the match is unambiguous (exactly one candidate on each side) and corroborated by a stronger signal (e.g., matching normalized payee); otherwise retain both records for detector processing and surface the ambiguity for user confirmation. | Rings 0–1 | `must` |
| **FR-2** | Zero-Dep Input Adapters | Ship built-in stdlib adapters for bank/card `CSV` (configurable presets), `OFX`/`QFX`, `Plaid` `/transactions/sync` JSON (`posted` + `pending`), `SimpleFIN` JSON, `hledger`/`Ledger-CLI`, and `Firefly III` REST API. | Ring 1 | `must` |
| **FR-3** | Beancount Adapter & Atomic Writer | Ship `[beancount]` extra reading `.bean` trees via `beancount.loader` and performing snapshot + post-write `beancount.loader.load_file()` rollback validation on metadata/tag/subscription writes (`#subscription`, `#anomaly`, `guardian_verdict:`, `subscriptions.bean`), preserving comments and UTF-8. | Ring 1 | `must` |
| **FR-4** | Actual Budget Adapter | Ingest transactions and account names from Actual Budget local SQLite cache or exported JSON/CSV with verdicts persisted in `state.yaml`. | Ring 1 | `should` |
| **FR-5** | Subscription Cadence Miner | Normalize merchant strings via configurable regex aliases and detect recurring series across weekly (`7d +/- 2d`), biweekly (`14d +/- 2d`), monthly (`28-31d +/- 4d`), quarterly (`~90d +/- 7d`), semiannual (`~182d +/- 10d`), and annual (`~365d +/- 14d`) cycles, computing trailing spend and annualized burn with `Decimal`. | Ring 0 | `must` |
| **FR-6** | Price-Hike & Creep Detector | Flag recurring series whose latest debit exceeds its trailing median or pinned `expected_amount` by both absolute (`>= $1.00` default) and percentage (`>= 5%` default) thresholds, or exhibits repeated small increases within 12 months. | Ring 0 | `must` |
| **FR-7** | Zombie-Renewal & Overdue-Refund Tracker | Match incoming debits against tracked subscriptions: fire high-severity `zombie_renewal` for any debit post-dating `canceled_at` on a `canceled` item. Fire `refund_overdue` for any item with `expected_refund > 0` past `refund_due_by` with no matching credit. Critically, `refund_overdue` fires **independent of cancellation status** (`cancel_pending` or `canceled`) — a user recording a `cancel` verdict (FR-11) must never stop overdue-refund detection. Only when a matching refund credit arrives or the user explicitly clears the refund via verdict should `refund_overdue` retire. Users must be able to record a promised refund (`expected_refund` amount and `refund_due_by` date) on any tracked subscription or charge through the same mechanisms FR-11 defines for verdicts: the `subscriptions.bean` entry or `state.yaml` sidecar, a `--write`-gated CLI command (e.g., `spendcomb refund set`), and the Fava triage UI where available (the zero-server `--html` report has no direct write path and may export a reviewable patch for `spendcomb verdict import`); values are validated on load (`Decimal` amount `> 0`, ISO-8601 date). | Ring 0 | `must` |
| **FR-8** | Trial Conversion & Multi-Card Overlap | Flag low-dollar (`<= $5.00`) authorization/intro fee followed by full-rate billing (`trial_to_paid`), and flag normalized merchants billed simultaneously across distinct cards/accounts (`duplicate_subscription`). | Ring 0 | `should` |
| **FR-9** | Zero-ML Deterministic Anomaly Rules | Provide stdlib rules in every install: **(a)** per-merchant/category robust `MAD` log-amount Z-score (`\|x - median\| / (max(1.4826 * MAD, ε)) >= threshold`, where the scale floor `ε` (a small absolute or relative minimum spread) keeps zero-MAD merchants with stable amounts from dividing by zero; when `MAD = 0` the denominator is `ε`, so flag only if `\|x - median\| >= threshold * ε`, keeping both cases under one formula); **(b)** duplicate charge (same account, normalized merchant, `amount`, and `currency`) within `0-7` days, where a `0`-day interval covers same-day posted duplicates with distinct IDs such as double importer postings (excluding pairs whose spacing matches an established FR-5 recurring cadence for that series, so normal weekly charges do not fire while same-day and off-cadence duplicates still do, and excluding reconciled pending-to-posted pairs linked in FR-1, so a Plaid removal + replacement scenario never triggers a false alert); **(c)** first-time merchant above threshold; **(d)** debit on an account configured dormant or inactive `> N` days. | Ring 0 | `must` |
| **FR-10** | Optional `[ml]` Multivariate Scorer | When optional `pyod` extra is installed, score engineered features (log-amount ratio, inter-arrival delta, merchant rarity, day-of-week, account frequency) via unsupervised `ECOD` / `IsolationForest`; fall back silently to `FR-9` when absent. | Ring 0 | `should` |
| **FR-11** | Verdict Persistence & Baseline Learning | Persist human verdicts (`legit`, `cancel`, `fraud`, `ignore`) in native backend where supported (`.bean` metadata + `subscriptions.bean`, `Firefly III` tags/notes) or `state.yaml` sidecar; suppress repeat alerts and fold `legit` events into baselines. The same backends and write paths must also let users set or edit `expected_refund` / `refund_due_by` (see FR-7). Users without a native backend or Fava (e.g., CSV-only) must have an explicit, documented non-Fava way to record each verdict into `state.yaml` (mechanism left open at PRD level: e.g., a CLI verdict command gated by `--write`, or hand-editing the documented `state.yaml` schema with validation on load). A `cancel` verdict must record the confirmed cancellation date (`canceled_at`, defaulting to the verdict date if omitted) and set the subscription `status: canceled`, so that FR-7 fires `zombie_renewal` on any later debit. **Critically: the cancel verdict must permanently preserve any `expected_refund` / `refund_due_by` fields unchanged, so they are tracked independently of `status` and FR-7 `refund_overdue` continues to fire after cancellation** — a user will never lose visibility into expected refunds by canceling a subscription. | Rings 0–1 | `must` |
| **FR-12** | Standalone Interactive HTML Report | Render a zero-server, self-contained HTML report (`spendcomb scan --html report.html`) listing recurring burn, price hikes, overdue refunds, and flagged anomalies for non-Fava users. | Ring 2 | `must` |
| **FR-13** | Native Fava Sidebar Extension | Provide a `FavaExtensionBase` tab honoring Fava filters plus CSRF-safe `@extension_endpoint` POST handlers (`Legit`, `Cancel`, `Fraud`, `Ignore`) invoking `FR-3` atomic writeback live. | Ring 2 | `must` |
| **FR-14** | Read-Only Default CLI & CI Outputs | Default `scan`, `subscriptions`, `anomalies`, and `verify-refunds` strictly to read-only (`--write` required for mutations); support table, `--json`, `--markdown`, and CI exit codes (`0` clean, `2` high-severity alerts, `1` error). | Ring 3 | `must` |
| **FR-15** | Pluggable `Notifier` & HA Push | Include `stdout`/`markdown`, generic JSON `webhook` (`ntfy`, Discord, Slack, Apprise), and Home Assistant mobile push (`notify.mobile_app_*`) supporting per-account routing and outbound-only `local_todo` verdict syncing via signed, expiring, single-use action tokens (amended per `ADR 0009`; zero listening ports). | Ring 3 | `should` |
| **FR-16** | Contributor `Protocol` Extension Seams | Expose public Python `Protocol`s + `entry_points` hooks for third-party `LedgerAdapter`, `Detector`, and `Notifier` packages. | Ring 1 / 3 | `should` |
| **FR-17** | Portable `agentskills.io` Skill | Ship `skills/spendcomb/SKILL.md` instructing AI assistants to read `--json` outputs for exact `Decimal` math while keeping cancellation/dispute emails draft-only. | Ring 4 | `should` |

## Non-Functional Requirements

- **Minimal-Dependency Core:** Core install requires only `Python >= 3.11` and `PyYAML`; `[beancount]`, `[fava]`, `[actual]`, and `[ml]` remain strictly optional extras.
- **Financial Precision & Determinism:** All money math uses `decimal.Decimal`; identical inputs yield deterministic results.
- **Privacy & Zero Telemetry:** Rings 0–2 make zero outbound network requests unless a user explicitly enables a remote adapter (`Firefly III` / `SimpleFIN`) or `Notifier`.
- **Performance:** Scans `50,000` normalized transactions in `< 2.0s` (core statistical mode) and `< 5.0s` (`[ml]` mode).
- **Security:** Fava write endpoints respect `--read-only` and CSRF origin checks; Home Assistant verdict syncing pulls outbound from a `local_todo` inbox using HMAC-SHA256 signed, expiring, single-use action tokens (amended per `ADR 0009`; zero listening ports).
- **MIT License:** Clean-room MIT source with optional runtime `[beancount]` (`GPL-2.0-only`) extra (matching `fava` and `fava-dashboards`).

## Success Metrics

| Metric | Baseline | Target for Graduation (`combsmith/spendcomb`) |
|---|---|---|
| Cross-adapter equivalence (`CSV`, `Beancount`, `Firefly III` synthetic fixtures) | Not built | `100%` identical findings across all adapters on 18-month synthetic fixture (`pytest`) |
| Seeded leak & anomaly recall (price hike, trial conversion, zombie renewal, overdue refund, duplicate charge, dormant-card spike) | Manual audit | `100%` recall and `< 3%` monthly false-positive rate after 1 baseline triage pass on seeded fixtures; **plus** a real household multi-year backtest (private ledger) with `>= 90%` recall on manually labeled historical leaks/anomalies and `< 3%` monthly false-positive rate after 1 baseline triage pass |
| Beancount atomic mutation safety | N/A | `0` syntax errors, dropped comments, or broken balances across `1,000+` property-based writes |
| Zero-ecosystem portability | N/A | `pip install . && spendcomb scan examples/household.csv --html report.html` passes in clean `python:3.12-slim` container with zero optional extras |
| Graduated CI quality bar | N/A | `>= 85%` coverage, `ruff` + `mypy --strict` clean, `gitleaks` clean, SonarCloud Gate `A`, working PyPI Trusted Publishing |

## Scope & Non-Goals

**In Scope (`v0.1` – `v1.0`):** Cross-ledger stdlib engine + optional `[ml]`; `CSV`/`OFX`, `SimpleFIN`, `Plaid`, `hledger`, `Firefly III`, `[beancount]`, `Actual` ingestion; dual UI (`Fava` extension + standalone `--html`); pluggable notifiers (`webhook`/`ntfy`/HA); synthetic multi-format fixtures; portable `agentskills.io` `SKILL.md`.

**Explicit Non-Goals:** Storing bank passwords or scraping behind MFA/CAPTCHAs; auto-canceling subscriptions or auto-sending dispute emails; rebuilding full envelope budgeting (`Actual`) or net-worth UIs (`Empower`); real-time inline card authorization declining.

## Open Questions

- **Resolved ([ADR 0005](../../docs/adr/0005-beancount-flagging-and-review-status.md)):** Default `.bean` writeback keeps `flag_transactions: false` (`apply_verdict()` writes `spendcomb_status: "reviewed"`; `"flagged"` is reserved for the follow-up batch anomaly writer; adding `#anomaly` only for `fraud`, flipping `*` -> `!` only on `fraud` with opt-in `flag_transactions: true`, and using `spendcomb_tagged`/`spendcomb_flagged` provenance keys to preserve user tags and `posted` status).
- Whether to publish a thin `fava-spendcomb` PyPI dependency wrapper alongside primary `spendcomb`.
- Whether `Actual Budget` stays read-only (`state.yaml` sidecar) in v1.0 or pairs with a tiny JS `@actual-app/api` tag helper.

## Assumptions

1. Normalizing to an 8-field `Transaction` contract preserves the load-bearing signals needed for subscription & fraud detection across disparate ledgers.
2. Shipping stdlib `MAD` statistics + deterministic rules without mandatory `numpy`/`scipy` wheels dramatically lowers adoption friction for self-hosters.
3. Non-Beancount users accept a clean `state.yaml` sidecar for persisting `Legit`/`Cancel`/`Fraud` verdicts where native ledger tags aren't supported.
4. `spendcomb.com` registration via private `brand-ops` completes before public `combsmith/incubator` publication.
