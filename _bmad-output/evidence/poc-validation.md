# SpendComb POC Graduation Evidence (`v0.1.0` Readiness)

All results below are derived exclusively from synthetic fixtures and anonymized aggregate integer counts. No personal identifiers, merchant names, account names, transaction dates, dollar amounts, or private paths are included.

## Gate #1 — Cross-Adapter Parity (`PASS`)

- **Test suite:** `tests/test_cross_adapter_parity.py`
- **Adapters compared:** `csv`, `beancount`, `firefly`, `plaid`, `hledger`, `actual`, `ofx`
- **Result:** 100% identical `(rule_id, merchant_key, currency, amount, event_date)` finding sets across all 7 adapters on the shared synthetic fixture (`examples/household.csv`, `examples/household.bean`, `examples/firefly_transactions.json`, and generated Plaid/hledger/Actual/OFX equivalents).

## Gate #2 — Lossless, Rollback-Safe Beancount Writer (`PASS`)

- **Test suites:** `tests/test_beancount_adapter.py`, `tests/test_beancount_atomic_property.py`
- **Property coverage:** `1,000` Hypothesis examples spanning varied Unicode payees, narrations, existing tags, links, inline `;` comments, amounts, flags, and verdicts.
- **Result:**
  - `0` Beancount parse/validation errors after write (`beancount.loader._load` uncached reload).
  - `100%` byte-idempotent on repeated `apply_verdict(..., write=True)` calls.
  - Verbatim preservation of postings, balance assertions, inline trailing `;` comments, and default `*` flag (`flag_transactions: false`).
  - Verified instant byte-for-byte rollback (`LedgerRollbackError`) when post-write errors increase.
  - Verified multiline header safe fallback and path-confinement rejection (`UnsafeEndpointError`).

## Gate #3 — Synthetic Recall & False-Positive Benchmark (`PASS`)

- **Test suites:** `tests/test_detectors_and_engine.py`, `tests/test_cross_adapter_parity.py`
- **Targets:** `>= 95%` active subscription recall, `<= 5%` anomaly false-positive rate.
- **Result:**
  - `100%` recall on planted monthly, weekly, and overlapping subscriptions across cards.
  - `100%` detection of planted price hikes, multi-step creep, zombie renewals, overdue refunds, trial conversions, 0–7d duplicates, MAD outliers, first-time high charges, and dormant-account activity.
  - `0%` false-positive rate on steady tax-jitter monthly charges, weekly recurring services, linked pending-to-posted tip shifts, and internal balance-sheet transfers.

## Gate #4 — Anonymized Multi-Year Double-Entry Replay (`PASS`)

Executed read-only in an isolated container against a multi-year personal Beancount ledger (~5.7 years of history). Only aggregate counts and timings were recorded.

| Metric | Before Precision Refinements | After Precision Refinements |
| --- | ---: | ---: |
| Total directives parsed | `22,382` | `22,382` |
| Beancount load errors | `0` | `0` |
| Load time (uncached) | `2.18s` | `2.25s` |
| Normalized payment-leg txs | `16,808` | `11,976` |
| Distinct currencies in scan | `10` | `1` |
| Scan time (full history) | `4.42s` | `1.04s` |
| Subscriptions (full history) | `169` | `158` |
| Findings (full history, unreviewed) | `2,249` | `2,214` |
| Active subscriptions (`--active-only`) | — | `69` |
| Findings (`--lookback-days 90 --active-only`) | — | `147` (`0.95s`) |
| Findings (`--lookback-days 30 --active-only`) | — | `44` (`1.14s`) |

### Findings Breakdown After Refinements

- **90-day active window (`147` total):** `duplicate_charge: 65`, `mad_outlier: 38`, `price_hike: 21`, `first_time_high: 16`, `dormant_account: 3`, `trial_to_paid: 3`, `duplicate_subscription: 1`.
- **30-day active window (`44` total):** `duplicate_charge: 17`, `price_hike: 10`, `mad_outlier: 8`, `first_time_high: 7`, `dormant_account: 1`, `duplicate_subscription: 1`.

### Refinements Driven by Gate #4

1. Excluded investment cost-basis postings (`posting.cost is not None`) from cash/card spend scanning, eliminating brokerage ticker false positives (`10` → `1` operating currency).
2. Restricted Beancount and hledger category legs to `Expenses:*` and refund/rebate/reimbursement/credit `Income:*` accounts, excluding `4,577` pure income/salary/dividend directives.
3. Collapsed split payment postings sharing `(account, currency)` within a single Beancount directive, eliminating `19` intra-directive self-duplicate pairs.
4. Added optional `--lookback-days` and `--active-only` filters (keeping full history intact for cadence mining, warmup, dormancy, and MAD baselines) for actionable day-to-day triage (`2,214` → `147` at 90d / `44` at 30d).

## Compliance Notice

Software Utility Only — Not Financial, Tax, Accounting, or Legal Advice.
