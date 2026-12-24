---
artifact: ost
status: final
---

# Opportunity–Solution Tree — SpendComb

- **Slug:** `spendcomb`
- **Last updated:** 2026-12-12

```mermaid
flowchart TD
    O["Outcome: Zero silent subscription leaks and fast anomaly/fraud detection across any personal ledger without SaaS credential custody"]

    O --> OPP1["Opportunity 1: Self-hosters hold transaction history across CSV/Beancount/Firefly/Actual but lack automated vigilance"]
    O --> OPP2["Opportunity 2: Manual trackers like Wallos miss price creep, forgotten trials, and post-cancel zombie renewals"]
    O --> OPP3["Opportunity 3: Alerts without a 1-click feedback loop become noise users ignore"]

    OPP1 --> S1["Solution: Zero-dep stdlib core over normalized 8-field transactions + pluggable LedgerAdapters (CSV, OFX, Beancount, hledger, Firefly, SimpleFIN, Plaid)"]
    OPP2 --> S2["Solution: Deterministic cadence miner + price-hike/trial/overlap/zombie rules + MAD log-Z-score + optional PyOD scorer"]
    OPP3 --> S3["Solution: Dual UI (Fava 1-click tab + standalone --html dashboard) + actionable webhook/Home Assistant triage persisting verdicts back to Git or state.yaml"]

    S1 --> A1["Assumption Test: Cross-adapter equivalence suite produces identical findings across CSV, Beancount, and Firefly synthetic fixtures in clean Docker"]
    S2 --> A2["Assumption Test: Synthetic 18-month ledger hits 100% seeded-leak recall, and a real household multi-year backtest hits >= 90% recall on manually labeled leaks/anomalies, each with < 3% monthly false positives after baseline pass"]
    S3 --> A3["Assumption Test: 1,000+ property-based .bean mutation writes produce 0 bean-check errors or comment corruption"]
```

## Notes
- **Outcome** targets measurable household protection without forcing users to migrate off their existing ledger or pay a SaaS aggregator.
- **Assumption Tests** directly drive the `pocs/spendcomb/` graduation gate criteria in `brief.md` and `prd.md`.
