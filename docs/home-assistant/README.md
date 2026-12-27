# Home Assistant Actionable Push & Verdict Inbox Setup

This guide configures SpendComb's outbound Home Assistant actionable notifications (`Legit`, `Fraud`, and `Cancel sub` buttons) and the `spendcomb ha-sync` pull loop with **zero listening ports** and **zero PII inside button payloads** (see [ADR 0009](../adr/0009-home-assistant-verdict-inbox.md)).

> **Software Utility Only — Not Financial, Tax, Accounting, or Legal Advice.** Tapping **Cancel sub** updates SpendComb tracking only; it never contacts the merchant or cancels a billing agreement.

## 1. Create a Local To-do Inbox

1. In Home Assistant, go to **Settings → Devices & Services → Add Integration → Local To-do**.
2. Create a list named **SpendComb Inbox** (entity ID `todo.spendcomb_inbox`).
3. **Use Local To-do only.** Do not use cloud-synced to-do integrations (such as Google Tasks, Todoist, or Microsoft To Do), because they transmit action IDs to third-party servers and may alter item lifecycle or ordering.

## 2. Import the Blueprint

1. Copy [`spendcomb_verdict_inbox.yaml`](spendcomb_verdict_inbox.yaml) into your Home Assistant `config/blueprints/automation/spendcomb/` directory and reload automations or restart Home Assistant (the **Import Blueprint** dialog only accepts a URL, not pasted YAML). Requires Home Assistant **2024.10+** (plural `triggers:`/`conditions:`/`actions:` syntax; `local_todo` requires **2023.11+**).
2. Create an automation from **SpendComb Verdict Inbox** and select `todo.spendcomb_inbox` as the **SpendComb Inbox To-do List**.
3. The blueprint runs with `mode: queued` (`max: 25`) to queue rapid taps up to 25 pending automation runs; additional taps received while the queue is full are dropped by Home Assistant (not queued). It accepts only `SPENDCOMB_(LEGIT|FRAUD|CANCEL)_[A-Z2-7]{26}` action IDs without newlines, and contains no secrets, URLs, or outbound calls.

Note: Automated tests validate the blueprint YAML and filter regex offline, but cannot verify Home Assistant UI import on real devices. Confirm one test tap on each phone (Android and/or iOS) before relying on unattended syncs.

## 3. Create a Dedicated Non-Admin User and Token

1. Go to **Settings → People → Users → Add User**.
2. Create a dedicated user (for example `spendcomb-sync`) with **Administrator** disabled.
3. Sign in **as that dedicated user** and create a **Long-Lived Access Token** under **Profile → Security → Long-Lived Access Tokens**. Note that Home Assistant does not provide per-service RBAC for non-admin Long-Lived Access Tokens, so store it only in your runtime environment as `SPENDCOMB_HA_TOKEN`; never commit it to Git or paste it into `spendcomb.yaml`.

## 4. Generate the Action Signing Secret

Generate at least 32 random bytes for `SPENDCOMB_HA_ACTION_SECRET` (kept outside Git and separate from `SPENDCOMB_HA_TOKEN`):

```bash
openssl rand -hex 32
```

or with Python:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 5. Configure Routing and Env-Only Keys

Configure `notifiers:` in `spendcomb.yaml` using **environment variable names only** (literal URLs, tokens, and secrets are rejected):

```yaml
# Set true only when Home Assistant is reached over a trusted LAN/private address (see Section 7).
allow_local_targets: false

account_aliases:
  "Card Ending 1111": "Liabilities:CardA"
  "Card Ending 2222": "Liabilities:CardB"

notifiers:
  home_assistant:
    kind: "home_assistant"
    url_env: "SPENDCOMB_HA_URL"
    token_env: "SPENDCOMB_HA_TOKEN"
    action_secret_env: "SPENDCOMB_HA_ACTION_SECRET"
    inbox_entity: "todo.spendcomb_inbox"
    # Optional click-through URL (http/https or /relative path; no user:pass@ credentials).
    review_url_env: "SPENDCOMB_HA_REVIEW_URL"
    # Use either default_service or service (never both); omit the "notify." prefix.
    default_service: "persistent_notification"
    # Ordered case-sensitive globs matched after account_aliases.
    # refund_overdue and duplicate_subscription always route to default_service.
    account_routing:
      "Liabilities:CardA*": "mobile_app_card_a_phone"
      "Liabilities:CardB*": "mobile_app_card_b_phone"
    min_severity: "medium"
    timeout: 10
```

Set the corresponding environment variables in a mode-`0600` environment file created with `umask 077` so secrets are never world-readable or exposed in process argument lists (`ps` or `/proc/<pid>/cmdline`). Use plain single-quoted `VAR='...'` assignments (no `export ` prefix, and no double quotes that expand `$`, `` ` ``, or `\` when sourced) so the same format works for both cron and systemd `EnvironmentFile=`:

```bash
umask 077
cat <<'EOF' > /path/to/spendcomb-ha.env
SPENDCOMB_HA_URL='https://homeassistant.example'
SPENDCOMB_HA_TOKEN='<long-lived-access-token>'
SPENDCOMB_HA_ACTION_SECRET='<32+-random-bytes>'
SPENDCOMB_HA_REVIEW_URL='https://homeassistant.example/lovelace/finance'
EOF
```

**Routing is not access control:** `account_routing` chooses a recipient from the normalized account label; use it only with trusted ledger or CSV sources.

## 6. Schedule Cron Jobs

Load `/path/to/spendcomb-ha.env` (mode `0600`) with `set -a && . '/path/to/spendcomb-ha.env' && set +a` in cron, or pass `EnvironmentFile=/path/to/spendcomb-ha.env` in a systemd service unit. Keep each crontab entry on one physical line, quote paths, and store `state.yaml` and `notify-state.yaml` (mode `0600`) in a persistent directory outside Git:

```cron
# Morning scan and actionable push (writes only notify-state.yaml)
0 7 * * * set -a && . '/path/to/spendcomb-ha.env' && set +a && '/path/to/spendcomb' scan '/path/to/main.bean' --config '/path/to/spendcomb.yaml' --state '/path/to/state.yaml' --notify home_assistant

# Periodic outbound verdict pickup (run dry-run without --write first to verify)
*/15 * * * * set -a && . '/path/to/spendcomb-ha.env' && set +a && '/path/to/spendcomb' ha-sync '/path/to/main.bean' --config '/path/to/spendcomb.yaml' --state '/path/to/state.yaml' --write
```

Run both commands in preview mode first (`--dry-run-notify` on `scan`, and omitting `--write` on `ha-sync`).

## 7. Remote Hosts, Docker, and `allow_local_targets`

By default (`allow_local_targets: false`), SpendComb blocks private/loopback IPs and cleartext `http://` URLs.

- If Home Assistant is reachable via public HTTPS (for example `https://homeassistant.example`), leave `allow_local_targets: false`.
- If SpendComb runs in Docker or on another machine on a trusted LAN and connects to a local or private-address Home Assistant instance (such as `http://<private-lan-ip>:8123` or a Docker bridge name), set `allow_local_targets: true` and make sure the container network allows egress to that address and port. Plaintext `http://` with `allow_local_targets: true` permits only loopback, RFC 1918, CGNAT, and IPv6 ULA ranges (documentation placeholders such as `192.0.2.x` are rejected over cleartext `http://`).
- **Global scope warning:** `allow_local_targets: true` applies to **every** remote source (such as SimpleFIN) and **every** notifier (including HTTPS webhooks) configured in that `spendcomb.yaml` file. Enable it only on trusted networks, or run a separate config file for local-only Home Assistant traffic.

## 8. Operational Limits

- **Next-sync latency:** Taps are not applied instantly; they take effect on the next `spendcomb ha-sync --write` run.
- **Lost taps when offline:** If the Home Assistant Companion app is not running or cannot reach Home Assistant when a button is tapped, the event can be dropped.
- **Queue overflow:** If Home Assistant's automation queue already has 25 running or pending runs, additional matching taps are dropped by Home Assistant and do not reach the inbox.
- **Backlog management:** If `todo.spendcomb_inbox` accumulates more items than fit in a 1 MiB `todo.get_items` response, `ha-sync` rejects the entire response without processing or removing any items. Reduce the inbox in Home Assistant directly (a preview `ha-sync` cannot help, because the oversized response is rejected before any item is read) before resuming unattended syncs. While a backlog drains, action tokens continue expiring; verify that all pending verdicts are applied before they expire (14 days after issuance).
- **14-day expiry:** Action tokens expire 14 days (UTC) after issuance and cannot be reused once consumed.
- **Secret rotation:** Changing `SPENDCOMB_HA_ACTION_SECRET` immediately invalidates every previously sent button that has not yet been synced; those taps classify as `unknown` and are left in `todo.spendcomb_inbox` by `ha-sync --write` until manually deleted.
- **Button eligibility & inbox cap:** Action buttons are sent only to `mobile_app_*` targets (`Cancel sub` only on `price_hike`, `price_creep`, and `trial_to_paid`, never `zombie_renewal`; other `high`-severity alerts get `Legit` and `Fraud`).
- **Tracking only:** Tapping **Cancel sub** marks the subscription canceled in SpendComb (preserving existing `expected_refund` and `refund_due_by` values); it never contacts the merchant or cancels billing.
