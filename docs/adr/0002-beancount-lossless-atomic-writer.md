# ADR 0002: Lossless, Atomic Beancount Writer with Uncached Reload Verification

## Status
Accepted (Decision #1 refined by [ADR 0005](0005-beancount-flagging-and-review-status.md))

## Context
Beancount users maintain hand-edited, comment-rich, git-tracked ledgers spanning multiple included files. In-place writes risk corrupting comments, multiline headers, or balance assertions, and `beancount.loader.load_file` caches parsed results using a 1-second `mtime` pickle cache that can mask immediate post-write syntax errors.

## Decision
1. Default `flag_transactions: false`, adding `#anomaly` tags and `spendcomb_*` metadata without flipping `*` to `!` unless opted in.
2. Confine every write inside `ledger_root`, serialize writes via `fcntl.flock` on `<ledger_root>/.spendcomb.lock` opened through `PinnedDir`, and write atomically via `PinnedDir.write_atomic` (`fsync` + `os.replace`).
3. Use a quote-aware single-line header lexer inserting tags before unquoted `;` comments, refusing multiline headers cleanly (relying on `state.yaml` instead).
4. Bypass Beancount's cache via `beancount.loader._load([(resolved, True)], None, None, None)` before and after writes; restore exact original bytes and raise `LedgerRollbackError` if error count increases.

## Consequences
- Byte-idempotent writes verified by 1,000 Hypothesis property examples.
- Zero risk of silently persisting a malformed `.bean` edit.
