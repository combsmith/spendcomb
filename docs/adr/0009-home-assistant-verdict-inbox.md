# ADR 0009: Home Assistant Verdict Inbox (Outbound `local_todo` Pull & Signed Action Tokens)

## Status
Accepted

## Context
Story `#86` (Epic `#84`, Discussion `#18`, Locked Decision `A3`) adds actionable mobile push notifications (`Legit`, `Fraud`, `Cancel sub`) for Home Assistant users. The original PRD (`FR-15` and Security NFR) described a "local webhook" bound to `127.0.0.1` receiving button callbacks from Home Assistant.

Running a listening HTTP callback server inside SpendComb creates unnecessary operational and security surface: SpendComb is a batch/cron CLI tool, not a long-lived daemon; reverse-proxying or exposing a host port from Home Assistant into a cron container breaks homelab network segmentation; and an inbound listener requires continuous uptime to avoid dropped button taps while the process is down.

> **ADR numbering note:** The original Epic `#84` story text referenced `ADR 0008`. Story `#82` merged first as [`0008-html-report-patch-export.md`](0008-html-report-patch-export.md), so this decision is recorded as **ADR 0009**.

## Decision
1. **Outbound pull from Home Assistant Local To-do instead of an inbound listener:**
   - SpendComb opens **zero listening ports** and runs no daemon.
   - A Home Assistant automation blueprint (`mobile_app_notification_action`, `mode: queued`) appends tapped `SPENDCOMB_*` action IDs to a dedicated **Local To-do** list (`todo.*`). Cloud-backed to-do integrations are discouraged because they would relay action IDs off-host.
   - A scheduled `spendcomb ha-sync --write` command (added in follow-up Story `#88`) pulls open items outbound over DNS-pinned HTTPS (`POST /api/services/todo/get_items?return_response`, `allow_local_targets=False` default), applies verdicts, and removes processed items by `uid`.
   - This amends PRD `FR-15` and the Security NFR wording ("local webhook") to outbound-only `local_todo` polling.

2. **Signed, expiring, single-use action tokens even on a private list:**
   - Anyone with access to the to-do list (another HA user, misconfigured integration, or backup restore) must not be able to forge or escalate a verdict by adding text such as `"SPENDCOMB_FRAUD_..."`.
   - Every button (emitted in follow-up Story `#87`) carries `SPENDCOMB_<LEGIT|FRAUD|CANCEL>_<token>`, where `<token>` is the first 26 characters (exact 130 bits, `26 * 5`) of unpadded RFC 4648 base32 over `HMAC-SHA256(action_secret, compact_json([1, notifier, alert_key, VERDICT, issued_at_utc_z]))`. Use at least 32 random bytes for `action_secret`.
   - Compact JSON avoids string-concatenation ambiguity across delimiters.
   - Verification uses constant-time `hmac.compare_digest` and distinguishes `valid`, `expired`, `already_used`, and `unknown`.
   - Tokens expire **14 days** after real UTC `issued_at` (never `--as-of`, so replaying an old scan date cannot revive an expired token).
   - Consuming any button for `(notifier, alert_key)` marks **all** pending records for that alert used so sibling buttons cannot be replayed.

3. **Storage in `notify-state.yaml` with zero tokens or secrets stored:**
   - Pending action metadata lives in a new optional `pending_actions` list inside the existing mode-`0600` `notify-state.yaml` (version `1`), strictly separated from `state.yaml` triage state per [ADR 0007](0007-notify-state.md).
   - Each record stores only `alert_key`, `notifier`, `issued_at`, `expires_at`, and optional `used_at` — **never** the signing secret, raw action ID/token, account name, merchant name, transaction ID, or ledger path.
   - Verification recomputes candidate tokens in memory from `action_secret` and compares with `hmac.compare_digest`, so a leaked `notify-state.yaml` is useless without the secret.
   - `alert_key` is stored instead of `tx_id` because Beancount `tx_id` values embed line numbers that shift on unrelated ledger edits; `ha-sync` re-scans to locate the current transaction.
   - Used and expired records are retained for **90 days** (`DEFAULT_NOTIFY_TTL_DAYS`) so late taps are recognized as `already_used` or `expired`, then pruned.
   - Both `action_secret_env` and `inbox_entity` (`^todo\.[a-z0-9_]{1,64}$`) must be configured together (env-var-only per `A1`; literal `action_secret` fails closed without echoing its value), and `action_secret_env` is read lazily only when sending or syncing — never by `load_config()` or `--dry-run-notify`.
   - Existing `notify-state.yaml` files without `pending_actions` continue to load unchanged; callers such as `_persist_notify_state_safe()` reload under `state_file_lock()` before saving so delivered keys and pending actions never overwrite each other.

## Consequences
- Zero open ports, zero daemon processes, and zero dependency additions (Ring 0 stdlib + `PyYAML` only).
- Taps are applied on the next `ha-sync --write` cycle rather than instantaneously, and rotating `action_secret` immediately invalidates previously sent buttons.
- Compromising the to-do list without `action_secret` cannot forge verdicts; compromising `notify-state.yaml` without `action_secret` reveals no usable tokens, accounts, merchants, or ledger paths.
