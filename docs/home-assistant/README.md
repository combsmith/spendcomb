# Home Assistant Actionable Push & Verdict Inbox Setup

This guide configures SpendComb's outbound Home Assistant actionable notifications (`Legit`, `Fraud`, and `Cancel sub` buttons) and the `spendcomb ha-sync` pull loop with **zero listening ports** and **zero PII inside button payloads** (see [ADR 0009](../adr/0009-home-assistant-verdict-inbox.md)).

> **Software Utility Only — Not Financial, Tax, Accounting, or Legal Advice.** Tapping **Cancel sub** updates SpendComb tracking only; it never contacts the merchant or cancels a billing agreement.

## 1. Create a Local To-do Inbox

1. In Home Assistant, go to **Settings → Devices & Services → Add Integration → Local To-do**.
2. Create a list named **SpendComb Inbox** (entity ID `todo.spendcomb_inbox`).
3. **Use Local To-do only.** Do not use cloud-synced to-do integrations (such as Google Tasks, Todoist, or Microsoft To Do), because they transmit action IDs to third-party servers and may alter item lifecycle or ordering.

## 2. Import the Blueprint

1. Copy [`spendcomb_verdict_inbox.yaml`](spendcomb_verdict_inbox.yaml) into your Home Assistant `config/blueprints/automation/spendcomb/` directory (or import its contents via **Settings → Automations & Scenes → Blueprints**).
2. Create an automation from **SpendComb Verdict Inbox** and select `todo.spendcomb_inbox` as the **SpendComb Inbox To-do List**.
3. The blueprint runs with `mode: queued` (`max: 25`) so rapid taps are all queued, accepts only `SPENDCOMB_(LEGIT|FRAUD|CANCEL)_[A-Z2-7]{26}` action IDs without newlines, and contains no secrets, URLs, or outbound calls.

Note: Automated tests validate the blueprint YAML and filter regex offline, but cannot verify Home Assistant UI import on real devices. Confirm one test tap on each phone (Android and/or iOS) before relying on unattended syncs.

## 3. Create a Dedicated Non-Admin User and Token

1. Go to **Settings → People → Users → Add User**.
2. Create a dedicated user (for example `spendcomb-sync`) with **Administrator** disabled.
3. Sign in as that user once (or open its profile) and create a **Long-Lived Access Token**. Store it only in your runtime environment as `SPENDCOMB_HA_TOKEN`; never commit it to Git or paste it into `spendcomb.yaml`.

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

Set the corresponding environment variables in your cron or systemd unit:

```bash
export SPENDCOMB_HA_URL="https://homeassistant.example"
export SPENDCOMB_HA_TOKEN="<long-lived-access-token>"
export SPENDCOMB_HA_ACTION_SECRET="<32+-random-bytes>"
export SPENDCOMB_HA_REVIEW_URL="https://homeassistant.example/lovelace/finance"
```

**Routing is not access control:** `account_routing` chooses a recipient from the normalized account label; use it only with trusted ledger or CSV sources.

## 6. Schedule Cron Jobs

Store `SPENDCOMB_HA_URL`, `SPENDCOMB_HA_TOKEN`, `SPENDCOMB_HA_ACTION_SECRET`, and `SPENDCOMB_HA_REVIEW_URL` in a mode-`0600` environment file (for example `/path/to/spendcomb-ha.env` using `export VAR=...` lines for shell `source`) rather than inline on the command line so secrets are not exposed in process argument lists (`ps` or `/proc/<pid>/cmdline`). With systemd timers, point `EnvironmentFile=` at a separate file with plain `VAR=value` lines (no `export` prefix; systemd does not accept it), for example `EnvironmentFile=/path/to/spendcomb-ha.systemd.env`. Keep each crontab entry on one physical line, and store `state.yaml` and `notify-state.yaml` (mode `0600`) in a persistent directory outside Git:

```cron
# Morning scan and actionable push (writes only notify-state.yaml)
0 7 * * * . /path/to/spendcomb-ha.env && /path/to/spendcomb scan /path/to/main.bean --config /path/to/spendcomb.yaml --state /path/to/state.yaml --notify home_assistant

# Periodic outbound verdict pickup (run dry-run without --write first to verify)
*/15 * * * * . /path/to/spendcomb-ha.env && /path/to/spendcomb ha-sync /path/to/main.bean --config /path/to/spendcomb.yaml --state /path/to/state.yaml --write
```

Run both commands in preview mode first (`--dry-run-notify` on `scan`, and omitting `--write` on `ha-sync`).

## 7. Remote Hosts, Docker, and `allow_local_targets`

By default (`allow_local_targets: false`), SpendComb blocks private/loopback IPs and cleartext `http://` URLs.

- If Home Assistant is reachable via public HTTPS (for example `https://homeassistant.example`), leave `allow_local_targets: false`.
- If SpendComb runs in Docker or on another machine on a trusted LAN and connects to a private-address or local `http://` Home Assistant instance (such as `http://192.0.2.10:8123` or a Docker bridge name), set `allow_local_targets: true` and make sure the container network allows egress to that address and port.
- **Global scope warning:** `allow_local_targets: true` applies to **every** remote source (such as SimpleFIN) and **every** notifier (including HTTPS webhooks) configured in that `spendcomb.yaml` file. Enable it only on trusted networks, or run a separate config file for local-only Home Assistant traffic.

## 8. Operational Limits

- **Next-sync latency:** Taps are not applied instantly; they take effect on the next `spendcomb ha-sync --write` run.
- **Lost taps when offline:** If the Home Assistant Companion app is not running or cannot reach Home Assistant when a button is tapped, the event can be dropped.
- **14-day expiry:** Action tokens expire 14 days (UTC) after issuance and cannot be reused once consumed.
- **Secret rotation:** Changing `SPENDCOMB_HA_ACTION_SECRET` immediately invalidates every previously sent button that has not yet been synced.
- **Tracking only:** Tapping **Cancel sub** marks the subscription canceled in SpendComb (preserving existing `expected_refund` and `refund_due_by` values); it never contacts the merchant or cancels billing.
