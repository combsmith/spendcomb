# ADR 0007: Separate `notify-state.yaml` for Alert Deduplication

## Status
Accepted

## Context
SpendComb tracks human triage verdicts and subscription refund expectations in `state.yaml`, which is mutated only with `--write` (`FR-14`). Automated cron alerting via `--notify` needs to remember which alerts have already been delivered so daily scans do not spam users on long-running issues (such as overdue refunds or recurring duplicate charges), without modifying `state.yaml` or ledger files.

In addition, Beancount and hledger generated `tx_id` values include line numbers or entry positions, and multi-source merges may keep a different source's row across runs. Dedup keys built from `tx_id` or unnormalized `Decimal` strings (`9.9` vs `9.90`) would re-send identical alerts.

## Decision
1. **Separate `notify-state.yaml` store:** Alert delivery bookkeeping lives in its own `notify-state.yaml` (`src/spendcomb/notify_state.py`), strictly separated from `state.yaml` triage state and ignored via L2 `.gitignore`. It is neither read nor written unless `--notify` is passed (and never written on `--dry-run-notify`).
2. **`--notify` may write `notify-state.yaml` without `--write`:** Alert deduplication state is purely operational bookkeeping for the selected notifier(s); `--notify` leaves `state.yaml` and every ledger file byte-for-byte unchanged, and writes `notify-state.yaml` atomically via `PinnedDir` with mode `0600` only after HTTP `2xx` delivery.
3. **Stable `Finding.alert_key`:** Every finding receives a hashed `rule_id:<sha256[:24]>` key independent of `tx_id`, line numbers, source labels, and `--as-of`, with canonical `Decimal` formatting and a pre-suppression occurrence counter scoped to the normalized merchant subject (derived from the source transaction when `merchant_key` is absent, such as `dormant_account`). `duplicate_subscription` keys on `(currency, merchant_key, sorted accounts)` so alerts remain stable across rolling exports and backfilled history (re-alerting once a resolved overlap expires past the 90-day TTL). `tx_fingerprint()` remains unchanged for saved verdict compatibility. Storing hashed keys also keeps raw merchant names out of `notify-state.yaml`.
4. **Env-only secrets (`A1`):** `notifiers:` in `spendcomb.yaml` accepts only `url_env`, `token_env`, and `secret_env`; literal `url`, `base_url`, `token`, or `secret` keys fail closed at load time without echoing values. Environment variables are resolved lazily when `--notify` sends (never during `load_config()` or `--dry-run-notify`).
5. **At-least-once delivery & TTL pruning:** A crash between HTTP `2xx` and saving `notify-state.yaml` (or a pending charge posting later with a new date or amount) may re-send an alert; webhook payloads include `alert_key` so receivers can deduplicate. On both 2xx deliveries and quiet scans with existing stored keys (never on `--dry-run-notify` or when the bucket is empty), `last_seen` moves forward monotonically (`max`) for active keys from `ScanResult.findings` and inactive keys prune once `(as_of_date - last_seen).days > 90` (so day 90 is kept and day 91 is pruned). Note that passing `--lookback-days` scopes `ScanResult.findings` and therefore `active_keys`; cron runs using `--notify` should avoid truncating history past the 90-day TTL.
6. **Exit codes:** Config errors, malformed/unreadable `notify-state.yaml`, unset env vars, and delivery failures exit `1` (matching `FR-14` error semantics) without printing URLs, tokens, or secrets. `--fail-on-high` exit `2` is preserved whenever notification succeeds or sends zero new alerts.

## Consequences
- Scheduled cron scans (`spendcomb scan ... --notify all`) alert once per distinct issue while keeping ledgers and `state.yaml` strictly read-only.
- Failed deliveries for one notifier never prevent recording successful deliveries for other notifiers; the next run retries only what failed.
- Long-running problems are never re-sent when the 90-day TTL passes because active keys from the full scan refresh their `last_seen` date.
