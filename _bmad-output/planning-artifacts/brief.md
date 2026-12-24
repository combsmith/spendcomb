---
artifact: brief
status: final
---

# Decision Brief — SpendComb

- **Slug:** `spendcomb`
- **Source Discussion:** https://github.com/combsmith/incubator/discussions/229
- **Author / owner:** don-petry
- **Status:** `ready-for-decision`
- **Last updated:** 2026-12-12

## 1. Problem

People managing money locally via plain-text accounting (`Beancount`/`Fava`, `hledger`, `Ledger-CLI`), self-hosted apps (`Firefly III`, `Actual Budget`), or bank `CSV`/`OFX` exports have full transaction custody — yet zero automated vigilance over what enters their books. As a result, households routinely miss silent subscription price hikes, forgotten trial conversions, post-cancellation "zombie" renewals, duplicate multi-card family plans, duplicate importer postings, and dormant-card or out-of-pattern fraud unless they pay \$60–\$144/year to cloud SaaS apps (`Rocket Money`, `Copilot`, `Monarch`) and surrender bank credentials. Manual OSS trackers (`Wallos`, ~9k★) require hand-entering every subscription and never inspect actual bank charges.

## 2. Target user & JTBD

- **Who:** Primary segments: **(1)** self-hosters and `Beancount`/`Fava` / `Firefly III` / `Actual Budget` / `hledger` users looking for automated continuous transaction auditing; **(2)** anyone with bank/card `CSV`, `OFX`, `SimpleFIN`, or `Plaid` exports wanting a zero-setup CLI + standalone interactive HTML audit dashboard.
- **Job to be done:** When _recurring charges creep upward, duplicate plans accumulate across cards, or an unexpected transaction hits any account_, I want _an offline, ledger-agnostic watchdog that mines my actual transactions, highlights silent price deltas and anomalies in plain English, and remembers my `Legit`/`Cancel`/`Fraud` verdicts locally_, so I can _eliminate cash leaks and spot fraud fast without surrendering bank credentials or switching accounting tools_.

## 3. Market & competitive context

Summary from [`market-research.md`](./market-research.md):

- **Closed SaaS monitors** connect to bank feeds for automated alerts but require cloud credential custody and recurring subscription fees.
- **Manual OSS subscription trackers** (`Wallos` `8,979`★, `Subtrackr` `497`★, `Renewlet` `331`★) prove massive appetite for stopping subscription waste, yet leave a structural blind spot: they cannot discover untracked charges, silent hikes, zombie post-cancel debits, or outlier fraud from actual ledgers.
- **Open-source ledgers** (`Beancount`/`Fava`, `hledger`, `Firefly III`, `Actual Budget`) have no turnkey cross-ledger anomaly/subscription daemon combining deterministic `Decimal` cadence mining, `MAD` statistical + optional `PyOD` scoring, and 1-click feedback persistence.

## 4. Opportunity → solution

Mapped onto [`ost.md`](./ost.md):

- **Desired outcome (metric):** High recall (`100%`) across real historical cash-leak and anomaly classes (multi-card subscription overlap, unused card fees, duplicate pending+posted rows, price hikes, zombie renewals) with `< 3%` monthly false-positive rate and zero-setup execution on both `examples/household.csv` and `examples/household.bean`.
- **Opportunity addressed:** Automated transaction vigilance locked inside closed cloud SaaS vs disconnected manual trackers.
- **Proposed solution:** **SpendComb** — a 5-ring ledger-agnostic watchdog (`pip install spendcomb`): stdlib-only `Python >= 3.11` core (sole required runtime dependency: `PyYAML`; `MAD` log-Z-score + cadence/creep/zombie/trial/overlap/duplicate/dormant rules + optional `[ml]` `PyOD`), pluggable `LedgerAdapter`s (`CSV`/`OFX`, `Plaid`, `SimpleFIN`, `hledger`, `Firefly III`, `[beancount]` atomic `.bean` writer, `Actual`), dual UIs (`Fava` extension + standalone `--html` dashboard), pluggable notifiers (`webhook`/`ntfy`/Home Assistant actionable push), and a portable `agentskills.io` `SKILL.md`.

## 5. Value & feasibility (rough)

- **Impact: High.** Solves a documented recurring household pain (e.g., recovering hundreds per year in forgotten renewals, overlapping family accounts, and billing discrepancies [ASSUMPTION — generalized from household finance practice]) while filling a genuine whitespace across `Beancount`, `Firefly III`, `Actual Budget`, and `CSV` communities.
- **Effort: Small–Medium (`2–3` weeks to hardened multi-adapter POC).** Stdlib core, `Decimal` cadence miner, atomic `.bean` rollback pattern, and synthetic test fixture require no cloud backend or paid APIs.
- **ICE Score (showing numbers):**
  - **Impact = `4/5`** (directly cuts recurring waste & catches fraud across multiple finance ecosystems).
  - **Confidence = `4/5`** (demand validated by 9k★ `Wallos` + PTA ecosystem; core math verified conceptually with zero proprietary data barriers).
  - **Ease = `4/5`** (`Python 3.11+` stdlib core, no required server infra or C-wheel dependencies).
  - **ICE = `(4 × 4 × 4) / 125 = 64 / 125` (`0.51` normalized).**

## 6. Riskiest assumptions & cheapest test

| # | Assumption | If wrong… | Cheapest test | Result |
|---|---|---|---|---|
| 1 | Stdlib merchant normalization + cadence rules + robust `MAD` log-Z-score catch real price hikes, duplicates, zombies, and fraud with `< 3%` false positives after 1 baseline review | Users mute alerts due to noisy false alarms | Run synthetic 18-month ledger (`examples/household.csv` + `.bean`) + real household multi-year backtest and measure recall/FPR | Open — Stage 1 POC |
| 2 | Core scanner + `--html` dashboard work identically across plain `CSV`, `Beancount`, `hledger`, and `Firefly III` via a thin 8-field `Transaction` schema | Adapter quirks force fragile ledger-specific hacks | Build normalized `Transaction` contract + equivalence test across 3+ formats in `pytest` | Open — Stage 1 POC |
| 3 | Atomic snapshot + post-write `beancount.loader.load_file()` rollback edits `.bean` tags/metadata cleanly without breaking user comments or CI `bean-check` | Beancount users refuse automated writebacks | Property-based round-trip suite across `1,000+` real-style `.bean` formatting variations | Open — Stage 1 POC |

## 7. Recommendation (go / no-go)

**Go — approve POC (`pocs/spendcomb/`) and graduate to `combsmith/spendcomb` upon passing POC gates.**

**What a POC must prove to graduate to `combsmith/spendcomb`:**
1. Minimal-dependency (`PyYAML` only, per PRD) `pip install . && spendcomb scan examples/household.csv --html report.html` passes inside a clean `python:3.12-slim` container with no optional extras installed, and `pip freeze` shows no runtime packages beyond `PyYAML`.
2. Cross-adapter parity passes across `CSV`, `Beancount`/`Fava`, and `Firefly III` JSON fixtures with `0` `bean-check` errors across property-based write tests.
3. Backtest achieves `100%` recall across all seeded leak/anomaly classes and `< 3%` monthly false-positive rate after initial baseline triage; **and** a real household multi-year backtest (private, user-owned ledger) reports `>= 90%` recall on manually labeled historical leaks/anomalies with `< 3%` monthly false-positive rate after 1 baseline triage pass.
4. Ownership of `spendcomb.com` and PyPI `spendcomb` is verified via private `don-petry/brand-ops` before any public incubator PR pushes.

## 8. Open questions

- Default anomaly behavior for Beancount writeback (`#anomaly` + metadata only vs opt-in `*` -> `!` flag change).
- Whether to publish `fava-spendcomb` alongside `spendcomb` on PyPI as a thin discovery shim.
- Read-only SQLite/export + `state.yaml` vs Node helper script for native `Actual Budget` tag writeback in v1.0 vs v1.1.
