# Planning artifacts

Incubation package SpendComb graduated with, seeded from
[`combsmith/incubator` `ideas/spendcomb/`](https://github.com/combsmith/incubator/tree/902ffebfa3fd0ad76ee5f56921743970ea39c222/ideas/spendcomb)
at the merge commit of [`combsmith/incubator#230`](https://github.com/combsmith/incubator/pull/230)
(`902ffebfa3fd0ad76ee5f56921743970ea39c222`). Source Discussion:
[`combsmith/incubator#229`](https://github.com/combsmith/incubator/discussions/229).

| File | Purpose |
| --- | --- |
| `brainstorm.md` | Explored directions, rejected names/approaches, selected ledger-agnostic architecture |
| `market-research.md` | Competitive landscape (`Wallos`, `Subtrackr`, `Renewlet`, SaaS aggregators, OSS ledgers) |
| `brief.md` | Decision brief: problem, JTBD, ICE score `64/125`, riskiest assumptions, POC gates |
| `ost.md` | Mermaid opportunity-solution tree |
| `prd.md` | Review-hardened PRD (`FR-1`..`FR-17`, NFRs, success metrics) |

## Local Amendments After Import

1. **Canonical homepage URL (`2026-12-23`):** CombSmith standardized all product sites on single-level `*.combsmith.com` subdomains (`https://spendcomb.combsmith.com`). `prd.md` records that amendment; `spendcomb.com` remains held until natural expiry with `auto_renew: false`.
2. **Direct graduation with gated `v0.1.0`:** Rather than maintaining a separate throwaway `pocs/spendcomb/` fork, POC graduation gates run directly against `combsmith/spendcomb` before bumping PyPI from placeholder `0.0.1` to `0.1.0`.
3. **Architecture & security hardenings (v2):** Two-job `#1392` `sonarcloud.yml`, `requirements/<profile>/requirements.txt` layout, `PinnedDir` atomic I/O, bounded readers, uncached Beancount validation, `refund set|clear --write`, and strict `currency` keying (documented in `docs/adr/`).
4. **Standalone HTML patch export (`2026-12-27`):** Amended `FR-7` wording in `prd.md` from "is read-only and has no write path" to "has no direct write path and may export a reviewable patch for `spendcomb verdict import`" to reflect Epic `#77` / Story `#82` (`docs/adr/0008-html-report-patch-export.md`). The HTML report still writes nothing directly and keeps `default-src 'none'`.
5. **Home Assistant outbound `local_todo` verdict inbox (`2026-12-27`):** Amended `FR-15` and the Security NFR wording in `prd.md` from "local webhook verdict callbacks" / "`127.0.0.1` listener" to outbound-only polling of a Home Assistant Local To-do list (`spendcomb ha-sync --write` arriving in Story `#88`) with HMAC-SHA256 signed, 14-day expiring, single-use action tokens (`docs/adr/0009-home-assistant-verdict-inbox.md`, Decision `A3`, Epic `#84` / Story `#86`). SpendComb opens zero listening ports.
