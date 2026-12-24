# ADR-0001: Concentric Zero-Dependency Core & Multi-Currency Precision

- **Status:** Accepted (`2026-12-23`)

## Context

Users manage transactions across incompatible tools (`CSV`/`OFX`, `SimpleFIN`, `Plaid`, `Beancount`/`Fava`, `hledger`, `Firefly III`, `Actual Budget`). Requiring binary ML wheels, Beancount, or Node.js blocks adoption and breaks minimal containers.

## Decision

- Ring 0 (`pip install spendcomb`) depends solely on Python `>= 3.11` stdlib and `PyYAML`.
- Optional extras: `[actual]` (`[]`), `[beancount]`, `[fava]`, `[mcp]`, `[ml]` (`pyod`), `[all]`.
- All monetary values use `decimal.Decimal`; every grouping, dedup, cadence, creep, `MAD`, and KPI burn key includes `currency`.
- Reconciliation applies authoritative removals first, explicit `pending_transaction_id` links across tip/FX shifts second, and unambiguous `1:1` fuzzy pending-to-posted matching third. Duplicate charges use a `0–7d` window excluding linked pending pairs and established weekly cadences.
- `cancel` verdicts permanently preserve `expected_refund` and `refund_due_by` so `refund_overdue` fires independently of `status`.

## Consequences

Clean `python:3.12-slim` execution requires zero extra packages (`minimal-deps-gate` asserts only `PyYAML` and `spendcomb` are installed at runtime). Statistical detection degrades cleanly when `[ml]` is omitted.
