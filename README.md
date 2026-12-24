# SpendComb

Offline-first, ledger-agnostic subscription-creep, price-hike, zombie-renewal,
and anomaly watchdog for Beancount/Fava, hledger, Ledger-CLI, Firefly III,
Actual Budget, Plaid, SimpleFIN, and bank CSV/OFX exports.

- **Website:** <https://spendcomb.combsmith.com>
- **PyPI:** [`spendcomb`](https://pypi.org/project/spendcomb/) *(placeholder `0.0.1` while POC graduation gates complete)*
- **Status:** Bootstrapped from `combsmith/repo-template` (Phase 0 complete; Ring 0 engine lands next).

> **Important Notice — Software Utility Only:** SpendComb is a deterministic
> local transaction-scanning and reporting tool. It does **not** provide tax,
> accounting, legal, assurance, or financial-advisory services, and it never
> submits cancellations, disputes, emails, or payments on your behalf.

## Architecture

SpendComb is structured as five concentric rings where every outer layer is optional:

| Ring | Activation | Hard Dependencies | Responsibility |
| --- | --- | --- | --- |
| **Ring 0 — Core Engine** | `pip install spendcomb` | Python `>=3.11` + `PyYAML` | Frozen `Decimal` models, 3-stage reconciliation, cadence miner, price-hike/creep, zombie/refund lifecycle, zero-MAD-safe log-Z-score, `0–7d` duplicate rules, portable `state.yaml` |
| **Ring 1 — Adapters** | `spendcomb scan <source>` | Built-in stdlib (`csv`, `ofx`, `plaid`, `simplefin`, `hledger`, `firefly`, `actual`) + optional `[beancount]` | Cross-ledger normalization and safe atomic writeback (lossless line-anchored Beancount writer with uncached rollback; non-destructive Firefly III group `GET -> PUT`) |
| **Ring 2 — Dual UIs** | `--html` or `[fava]` | Standalone HTML (zero CDN) or `FavaExtensionBase` | Read-only interactive HTML report with copyable CLI actions + native Fava sidebar triage tab |
| **Ring 3 — CLI, Notifiers & MCP** | `spendcomb`, `spendcomb-mcp` | Stdlib (`urllib`) or optional `[mcp]` | Read-only-by-default CLI (`--write` required for mutations), generic webhooks, Home Assistant cardholder push, optional MCP server |
| **Ring 4 — Portable Skill** | `skills/spendcomb/SKILL.md` | `agentskills.io` compatible harness | Agent-neutral instructions keeping math deterministic in Python |

## Quickstart (Planned for `v0.1.0`)

```bash
pip install spendcomb
spendcomb --version
```

Optional extras: `spendcomb[actual]`, `spendcomb[beancount]`, `spendcomb[fava]`,
`spendcomb[mcp]`, `spendcomb[ml]`, `spendcomb[all]`.

## Planning Artifacts

Incubation history and decision artifacts graduated from
[`combsmith/incubator#230`](https://github.com/combsmith/incubator/pull/230)
live in [`_bmad-output/planning-artifacts/`](_bmad-output/planning-artifacts/README.md).
POC validation evidence lives in [`_bmad-output/evidence/`](_bmad-output/evidence/README.md).

## Contributing & Security

See [`AGENTS.md`](AGENTS.md) for local development commands and org standards,
and the org-wide [Contributing Guide](https://github.com/combsmith/.github/blob/main/CONTRIBUTING.md)
and [Security Policy](https://github.com/combsmith/.github/blob/main/SECURITY.md).

---

## 💼 Commercial Support & Enterprise Services

This project is open source and free for the community. For enterprise deployments, proprietary integration, and priority service, commercial support and custom engineering are provided through [CombSmith LLC](https://combsmith.com):

- **Standard SLA & Priority Support:** $199/month per organization
  - Guaranteed 24-hour issue triage
  - Dedicated private communications channel
  - Upstream bug-fix and security patch prioritization
- **Custom MCP Development & Architecture Advisory:** $250/hour
  - Custom tool, prompt, and resource connector implementation
  - Security audit and containerized deployment assistance
  - Tailored agentic workflow integration

For commercial invoicing, custom service agreements, or enterprise purchase orders, contact **support@combsmith.com** or visit [combsmith.com](https://combsmith.com).
