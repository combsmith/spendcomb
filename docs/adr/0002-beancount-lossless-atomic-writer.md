# ADR-0002: Lossless Line-Anchored Beancount Writer & Uncached Rollback

- **Status:** Accepted (`2026-12-23`)

## Context

Rewriting `.bean` files via `beancount.parser.printer.print_entries()` strips `;` comments and destroys formatting. Worse, `beancount.loader.load_file()` uses an on-disk pickle cache keyed on 1-second `mtime`, which can mask sub-second corruptions immediately after a write.

## Decision

- Never register a Beancount `plugin "..."` directive; Fava integration uses `custom "fava-extension" "spendcomb.fava"`.
- Extract canonical debits/refunds from payment-instrument postings (`Assets:*`/`Liabilities:*`), collapsing split `Expenses:*` legs and ignoring internal transfers.
- Hold `<ledger_root>/.spendcomb.lock` (`fcntl.flock`), confine writes strictly inside `ledger_root` with `PinnedDir`, verify header SHA-256, insert tags before any unquoted `;` comment via a quote-aware lexer (falling back to `state.yaml` on multiline headers), and update metadata keys in place.
- Validate pre- and post-write ledgers with Beancount caching disabled (`_uncached_load_file`), restoring snapshots byte-for-byte on any error increase.

## Consequences

User comments and indentation stay untouched, concurrent Fava/cron writes serialize safely, and sub-millisecond corruption tests trigger rollback 100% of the time.
