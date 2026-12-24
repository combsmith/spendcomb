---
artifact: brainstorm
status: final
---

# Brainstorm — SpendComb: Ledger-Agnostic Subscription & Anomaly Watchdog

- **Slug:** `spendcomb`
- **Source Discussion:** https://github.com/combsmith/incubator/discussions/229
- **Last updated:** 2026-12-12

## Problem space

Self-hosters and plain-text accountants own their transaction history across tools like `Beancount`, `Fava`, `hledger`, `Ledger-CLI`, `Firefly III`, `Actual Budget`, or raw bank `CSV`/`OFX` exports, yet still suffer silent cash leaks:

1. **Silent subscription price hikes & creep** go unnoticed across months of statement imports.
2. **Free-trial conversions & duplicate multi-card subscriptions** accumulate quietly across checking accounts and family credit cards.
3. **Post-cancellation "zombie" renewals & missing promised refunds** happen between statement reconciliations with no automated trap checking incoming debits against cancellation state.
4. **Duplicate importer rows, dormant-card charges, and out-of-pattern spend spikes** sit unflagged unless the user manually inspects every line or surrenders banking credentials to closed SaaS apps (`Rocket Money`, `Copilot`, `Monarch`) for \$60–\$144/year.

## Ideas explored

| Idea | Promise | Why kept / dropped |
|---|---|---|
| **Beancount `plugin "..."` hook** | Runs automatically inside `bean-check` | **Dropped:** `plugin` hooks run inside `beancount.loader.load_file()`, can only emit `ValidationError`s (breaking CI and ledger sync commits), and force ML/stats dependencies onto every loader environment. |
| **Beancount + Fava-only extension (`fava-guardian` / `BeanComb`)** | Deep Git/metadata integration + Fava 1-click UI buttons | **Evolved into adapter/extra:** Great for Beancount/Fava users, but locks out `Firefly III`, `Actual Budget`, `hledger`, `SimpleFIN`, and raw bank `CSV` users who make up the bulk of `r/selfhosted`. |
| **Pure ML anomaly service (`PyOD` / `scikit-learn` mandatory)** | Multivariate scoring across features | **Made optional extra (`[ml]`):** Requiring compiled scientific wheels creates friction for quick installs; pure stdlib robust `MAD` log-Z-score + deterministic rules cover ~80%+ of household leaks with zero heavy dependencies. |
| **Closed aggregator / bank-scraper replacement** | Direct bank login + auto-cancel bots | **Dropped (Non-goal):** High security liability, MFA/CAPTCHA fragility, and unnecessary overlap with `Plaid`, `SimpleFIN`, `beangulp`, and host ledgers. |
| **SpendComb — Zero-Dep Core + Pluggable Adapters & Dual UIs** | Zero-dependency stdlib core over normalized 8-field transactions, optional `[beancount]`/`.bean` atomic writeback, `Firefly`/`CSV`/`OFX`/`hledger`/`SimpleFIN`/`Plaid` adapters, Fava extension + standalone `--html` dashboard, webhooks/HA alerts, and portable `agentskills.io` skill | **Selected:** Works in 60 seconds on a single CSV or `.bean` file while scaling cleanly to full self-hosted & smart-home automation. |

## Selected direction

Build **SpendComb** (`pip install spendcomb`, domain `https://spendcomb.com`) as a **5-ring, ledger-agnostic financial watchdog**:

- **Ring 0 (Zero-Dep Core):** `Python >= 3.11` stdlib + `PyYAML` normalized transaction engine (`Decimal` precision), recurring cadence miner, price-hike/creep/zombie/overdue-refund/trial/overlap detectors, stdlib `MAD` outlier + duplicate + first-time merchant + dormant-account rules, optional `[ml]` (`PyOD`), and portable `state.yaml` sidecar.
- **Ring 1 (`LedgerAdapter`s):** Built-in `CSV`/`OFX`/`QFX`, `Plaid` JSON (`posted` + `pending`), `SimpleFIN` JSON, `hledger`/`Ledger-CLI`, and `Firefly III` REST API adapters, plus optional `[beancount]` (`.bean` reader + atomic `bean-check`-guarded writeback + `subscriptions.bean`) and `Actual Budget` bridge.
- **Ring 2 (Dual UIs):** Native Fava extension (`custom "fava-extension" "spendcomb.fava"`) with 1-click `Legit`/`Cancel`/`Fraud`/`Ignore` triage **plus** a zero-server standalone interactive `--html` report for non-Fava users.
- **Ring 3 (CLI & Notifiers):** Read-only default CLI (`--json`, `--markdown`, CI exit codes) and pluggable `Notifier` targets (`webhook`, `ntfy`, Slack, Discord, Home Assistant actionable mobile push).
- **Ring 4 (Portable Agent Skill):** `agentskills.io` `SKILL.md` delegating deterministic math to `spendcomb --json` and reserving LLMs for merchant grouping and draft-only cancellation/dispute emails.

## Open questions

1. Should default Beancount anomaly tagging write metadata + `#anomaly` only (`flag_transactions: false`), leaving `*` -> `!` transaction flag rewriting opt-in?
2. Reserve `fava-spendcomb` on PyPI alongside `spendcomb` as a thin discovery shim (`spendcomb[fava]`) for `awesome-beancount` users?
3. Keep `Actual Budget` read-only via SQLite/export + `state.yaml` in v1.0, or add a small Node companion script for `@actual-app/api` tag writes?
