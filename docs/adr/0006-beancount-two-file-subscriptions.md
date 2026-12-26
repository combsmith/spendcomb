# ADR 0006: Two-File Beancount Subscription Ownership Split

## Status
Accepted (complements [ADR 0002](0002-beancount-lossless-atomic-writer.md) and [ADR 0005](0005-beancount-flagging-and-review-status.md))

## Context
SpendComb previously wrote detected recurring series to `subscriptions.bean`. Mixing generated output with user-curated subscription metadata (cancellation dates, expected refunds, due dates, regex matchers) risked overwriting human edits stored in Git.

## Decision
1. **Generated file (`spendcomb-detected.bean`):** `BeancountAdapter.write_subscriptions_bean()` defaults to `spendcomb-detected.bean`, writes a clear generated-and-overwritten warning on line 1, formats decimal amounts with `format(value, "f")`, and refuses to write to `subscriptions.bean` (`ConfigurationError`).
2. **User-owned file (`subscriptions.bean`):** `spendcomb.adapters.beancount_subscriptions.parse_subscriptions_bean()` reads `<ledger_root>/subscriptions.bean` via `PinnedDir` and `beancount.parser.parser.parse_file(io.BytesIO(...))` (avoiding full-ledger reloads and never following `include` lines). Missing files yield no rules; syntax errors, invalid amounts/dates/enums/regexes, missing `refund_due_by` on `expected_refund`, currency mismatches, and duplicate slugs fail closed with `ConfigurationError` naming `file:line`.
3. **Field presence & read-only foreign directives:** `ParsedSubscriptionDirective` separates omitted fields from explicit values via `present_fields` and `explicit_status` so an omitted `status` is never confused with `status: "active"`. `custom "subscription"` directives matching SpendComb's `(str, Amount)` + `account`/`cadence` shape are loaded as `read_only=True` (unrelated schemas are skipped); SpendComb only writes `custom "spendcomb-subscription"`.
4. **Isolation:** `parse_subscriptions_bean()` and `load_user_subscription_directives()` refuse `spendcomb-detected.bean` (and symlinks or hard links to it) so generated series are never treated as user rules, even when `main.bean` includes both files.

## Consequences
- Users version-control cancellation dates and expected refunds in `subscriptions.bean` without regeneration overwriting them.
- `Decimal` trailing zeros round-trip identically without scientific notation.
- `beancount` stays lazily imported inside optional extra `spendcomb[beancount]`.
