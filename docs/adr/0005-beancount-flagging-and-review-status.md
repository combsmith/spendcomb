# ADR 0005: Beancount Flagging Default, Review Status, and Header Provenance

## Status
Accepted (refines Decision #1 of [ADR 0002](0002-beancount-lossless-atomic-writer.md))

## Context
In v0.1.0, flipping a transaction flag from `*` to `!` caused `_entry_to_transactions()` to treat it as `pending`, allowing pending-to-posted reconciliation to collapse duplicate same-day charges. In addition, re-triaging a `fraud` verdict to `legit`, `ignore`, or `cancel` left stale `#anomaly` tags behind, and the ledger lacked a reliable way to distinguish tags or flags written by SpendComb from those written by the user.

## Decision
1. **Default `flag_transactions: false`:** Only `fraud` verdicts add `#anomaly`. Only `fraud` verdicts with `flag_transactions: true` explicitly configured flip `*` to `!` (replacing the ambiguous phrasing in ADR 0002 Decision #1 regarding non-`fraud` verdicts).
2. **`spendcomb_status` lifecycle metadata:** `apply_verdict()` always writes `spendcomb_status: "reviewed"` alongside `spendcomb_verdict`, `spendcomb_reviewed_at`, and optional `spendcomb_note`. The batch anomaly writer introduced in a follow-up story writes `spendcomb_status: "flagged"`.
3. **Header provenance keys:**
   - `spendcomb_tagged: "anomaly"` is written only when SpendComb itself inserts `#anomaly` onto the header line (or retains ownership of an existing SpendComb-added `#anomaly`). Non-`fraud` verdicts remove `#anomaly` and `spendcomb_tagged` only when SpendComb owns the tag (or for legacy v0.1.0 entries carrying `spendcomb_verdict: "fraud"` with no `spendcomb_status`). User-written `#anomaly` tags stay untouched.
   - `spendcomb_flagged: "true"` is written only when SpendComb itself flips `*` to `!` (or retains ownership of a SpendComb-flipped `!`). `_entry_to_transactions()` loads entries marked `spendcomb_flagged: "true"` as `status="posted"` so duplicate-charge detection is never suppressed, while user-flagged `!` entries continue loading as `status="pending"`.
4. **CLI config parity:** `spendcomb verdict set` accepts `--config` and passes `flag_transactions` to `BeancountAdapter`.

## Consequences
- Duplicate-charge detection stays accurate even when users opt into `flag_transactions: true`.
- Re-triaging `fraud` to `legit`/`ignore`/`cancel` clears stale SpendComb `#anomaly` tags while leaving user-authored `#anomaly` tags and `!` flags intact.
- Legacy v0.1.0 `spendcomb_verdict: "fraud"` entries without `spendcomb_status` migrate cleanly on re-triage (note: if a legacy entry had `flag_transactions: false` originally and the user later manually added `!`, re-triaging with `flag_transactions: true` may treat `!` as owned once).
