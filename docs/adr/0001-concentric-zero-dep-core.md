# ADR 0001: Concentric Zero-Dependency Core

## Status
Accepted

## Context
SpendComb targets users across plain-text accounting (`Beancount`, `hledger`), self-hosted budgeting (`Firefly III`, `Actual Budget`), bank feeds (`Plaid`, `SimpleFIN`), and static exports (`CSV`, `OFX`). Forcing heavy dependencies (`beancount`, `fava`, `mcp`, `scikit-learn`) onto every user harms portability, container size, and supply-chain exposure.

## Decision
Isolate Ring 0 (strict `Decimal` models, security primitives, normalization, reconciliation, `state.yaml` persistence, and deterministic detectors) behind a single unconditional runtime dependency: `pyyaml>=6.0`. All other ecosystems live behind lazy-imported optional extras (`[actual]`, `[beancount]`, `[fava]`, `[mcp]`, `[ml]`).

## Consequences
- `minimal-deps-gate` verifies full CSV/Firefly/sandbox scanning and HTML report generation in a slim container with only `PyYAML` installed.
- Optional extras stay decoupled from core security and detection logic.
