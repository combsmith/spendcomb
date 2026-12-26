"""Strictly read-only single-file HTML report (zero innerHTML, zero network calls)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from spendcomb._safe_io import PinnedDir
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import ScanResult

DISCLAIMER = "Software Utility Only — Not Financial, Tax, Accounting, or Legal Advice"
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")

_HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
  content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>SpendComb Report</title>
<style>
  :root {
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --high: #f87171;
    --medium: #fbbf24;
    --low: #38bdf8;
    --accent: #22d3ee;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; line-height: 1.45;
  }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between;
    align-items: baseline; gap: 12px; margin-bottom: 20px;
  }
  h1 { margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }
  h2 { margin: 24px 0 10px; font-size: 1.15rem; color: var(--accent); }
  .muted { color: var(--muted); font-size: 0.9rem; }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 12px; margin-bottom: 20px;
  }
  .kpi {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px;
  }
  .kpi-label {
    color: var(--muted); font-size: 0.8rem; text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .kpi-val { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
  input, select {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 10px; font-size: 0.9rem;
  }
  .table-wrap {
    overflow-x: auto; background: var(--card);
    border: 1px solid var(--border); border-radius: 10px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td {
    text-align: left; padding: 10px 12px;
    border-bottom: 1px solid var(--border); vertical-align: top;
  }
  th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }
  tr:last-child td { border-bottom: none; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 0.75rem; font-weight: 700; text-transform: uppercase;
  }
  .sev-high { background: rgba(248, 113, 113, 0.18); color: var(--high); }
  .sev-medium { background: rgba(251, 191, 36, 0.18); color: var(--medium); }
  .sev-low { background: rgba(56, 189, 248, 0.18); color: var(--low); }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.8rem; color: #cbd5e1; }
  .cmd-details summary { cursor: pointer; color: var(--accent); font-size: 0.82rem; }
  .cmd-list { display: flex; flex-direction: column; gap: 6px; margin-top: 6px; }
  .cmd-item { display: flex; flex-direction: column; gap: 2px; }
  .cmd-label { color: var(--muted); font-size: 0.72rem; text-transform: uppercase; }
  .cmd-item code { word-break: break-all; }
  footer {
    margin-top: 28px; padding-top: 14px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 0.82rem;
  }
</style>
</head>
<body>
<header>
  <div>
    <h1>SpendComb Audit Report</h1>
    <div class="muted" id="meta-line"></div>
  </div>
  <div class="muted">Read-only snapshot — copy CLI commands to record verdicts</div>
</header>
<section class="kpis" id="kpi-grid"></section>
<h2>Anomalies &amp; Lifecycle Alerts</h2>
<div class="controls">
  <input type="search" id="search-input" placeholder="Filter by merchant, rule, account...">
  <select id="severity-filter">
    <option value="">All severities</option>
    <option value="high">High</option>
    <option value="medium">Medium</option>
    <option value="low">Low</option>
  </select>
</div>
<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Rule</th><th>Date</th><th>Account</th>
        <th>Amount</th><th>Detail</th><th>CLI Verdict</th>
      </tr>
    </thead>
    <tbody id="findings-body"></tbody>
  </table>
</div>
<h2>Recurring Subscriptions</h2>
<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>Merchant</th><th>Account</th><th>Cadence</th><th>Latest</th>
        <th>Annualized</th><th>Charges</th><th>Last Date</th>
      </tr>
    </thead>
    <tbody id="subs-body"></tbody>
  </table>
</div>
<footer id="disclaimer-footer">__DISCLAIMER__</footer>
<script type="application/json" id="spendcomb-data">__DATA_JSON__</script>
<script>
(function () {
  "use strict";
  const raw = document.getElementById("spendcomb-data").textContent || "{}";
  const data = JSON.parse(raw);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  document.getElementById("meta-line").textContent =
    "As of " + data.as_of_date + " · " + data.transactions_scanned + " transactions scanned";
  document.getElementById("disclaimer-footer").textContent = data.disclaimer || "";

  const kpiGrid = document.getElementById("kpi-grid");
  const burnText = (data.annualized_burn_by_currency || [])
    .map(function (pair) { return pair[1] + " " + pair[0]; })
    .join(" · ") || "0.00";
  const highCount = (data.findings || []).filter(
    function (f) { return f.severity === "high"; }
  ).length;
  const kpis = [
    ["Subscriptions", String((data.subscriptions || []).length)],
    ["Annualized Run-Rate", burnText],
    ["Findings", String((data.findings || []).length)],
    ["High Severity", String(highCount)]
  ];
  kpis.forEach(function (pair) {
    const card = el("div", "kpi");
    card.appendChild(el("div", "kpi-label", pair[0]));
    card.appendChild(el("div", "kpi-val", pair[1]));
    kpiGrid.appendChild(card);
  });

  const controlCharRe = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
  const unsafeStatePath = Boolean(data.state_path && controlCharRe.test(String(data.state_path)));
  const unsafeTargetPath = Boolean(
    data.target_path && controlCharRe.test(String(data.target_path))
  );

  function shQuote(val) {
    return (
      "'" +
      String(val)
        .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ")
        .replace(/'/g, "'\\''") +
      "'"
    );
  }

  function buildVerdictCmd(f, verdict) {
    const stateArg = data.state_path ? " --state=" + shQuote(data.state_path) : "";
    const fpArg = f.fingerprint ? " --fingerprint=" + shQuote(f.fingerprint) : "";
    let extra = "";
    if (verdict === "cancel") {
      const slug = f.subscription_slug || f.merchant_key || f.rule_id;
      extra += " --subscription-slug=" + shQuote(slug);
      extra += " --expected-amount=" + shQuote(f.amount);
      extra += " --account=" + shQuote(f.account);
      extra += " --currency=" + shQuote(f.currency);
      extra += " --cadence=" + shQuote(f.cadence || "monthly");
      if (f.merchant_pattern) {
        extra += " --merchant-key=" + shQuote(f.merchant_pattern);
      }
      if (data.target_path) {
        extra += " --target=" + shQuote(data.target_path);
      }
    }
    return (
      "spendcomb verdict set --write" +
      stateArg +
      fpArg +
      extra +
      " -- " +
      shQuote(f.tx_id) +
      " " +
      verdict
    );
  }

  function buildRefundCmd(f) {
    const stateArg = data.state_path ? " --state=" + shQuote(data.state_path) : "";
    const slug = f.subscription_slug || f.merchant_key || f.rule_id;
    let cmd =
      "spendcomb refund set --write" +
      stateArg +
      " --expected-amount=" + shQuote("<AMOUNT>") +
      " --due-by=" + shQuote("<YYYY-MM-DD>") +
      " --account=" + shQuote(f.account) +
      " --currency=" + shQuote(f.currency) +
      " --cadence=" + shQuote(f.cadence || "monthly");
    if (f.merchant_pattern) {
      cmd += " --merchant-match=" + shQuote(f.merchant_pattern);
    }
    if (data.target_path) {
      cmd += " --target=" + shQuote(data.target_path);
    }
    return cmd + " -- " + shQuote(slug);
  }

  function appendCommandItem(container, label, cmdText) {
    const item = el("div", "cmd-item");
    item.appendChild(el("span", "cmd-label", label));
    item.appendChild(el("code", "", cmdText));
    container.appendChild(item);
  }

  const positiveDecRe = /^(?=.*[1-9])\d+(\.\d+)?([eE][+-]?\d+)?$/;

  function rowHasControlChars(f) {
    const vals = [
      f.tx_id, f.account, f.currency, f.amount,
      f.subscription_slug || "", f.merchant_pattern || "",
      f.cadence || "", f.fingerprint || ""
    ];
    return vals.some(function (v) { return v && controlCharRe.test(String(v)); });
  }

  function renderActionCell(tdCmd, f) {
    if (!f.tx_id) {
      tdCmd.appendChild(el("span", "muted", "—"));
      return;
    }
    if (unsafeStatePath) {
      tdCmd.appendChild(el("span", "muted", "— (state path contains control characters)"));
      return;
    }
    if (unsafeTargetPath) {
      tdCmd.appendChild(el("span", "muted", "— (target path contains control characters)"));
      return;
    }
    if (rowHasControlChars(f)) {
      tdCmd.appendChild(el("span", "muted", "— (row value contains control characters)"));
      return;
    }
    const ambiguous = Boolean(data.beancount_target_ambiguous);
    const hasPositiveAmount = positiveDecRe.test(String(f.amount || ""));
    const actionCount = ambiguous ? 3 : (hasPositiveAmount ? 5 : 4);
    const details = el("details", "cmd-details");
    details.appendChild(el("summary", "", "Actions (" + actionCount + ")"));
    const list = el("div", "cmd-list");
    appendCommandItem(list, "Legit", buildVerdictCmd(f, "legit"));
    if (ambiguous) {
      list.appendChild(
        el(
          "span",
          "muted",
          "Cancel / Refund: ambiguous or non-.bean target — pass --target by hand."
        )
      );
    } else if (hasPositiveAmount) {
      appendCommandItem(list, "Cancel", buildVerdictCmd(f, "cancel"));
    } else {
      list.appendChild(el("span", "muted", "Cancel: requires positive charge amount."));
    }
    appendCommandItem(list, "Fraud", buildVerdictCmd(f, "fraud"));
    appendCommandItem(list, "Ignore", buildVerdictCmd(f, "ignore"));
    if (!ambiguous) {
      appendCommandItem(list, "Refund Set", buildRefundCmd(f));
    }
    details.appendChild(list);
    tdCmd.appendChild(details);
  }

  function renderFindings() {
    const tbody = document.getElementById("findings-body");
    tbody.replaceChildren();
    const q = (document.getElementById("search-input").value || "").toLowerCase();
    const sev = document.getElementById("severity-filter").value;
    const rows = (data.findings || []).filter(function (f) {
      if (sev && f.severity !== sev) return false;
      if (!q) return true;
      const hay = [
        f.rule_id, f.title, f.detail, f.account, f.merchant_key || ""
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    if (rows.length === 0) {
      const tr = el("tr");
      const td = el("td", "muted", "No findings match the current filter.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    rows.forEach(function (f) {
      const tr = el("tr");
      const tdSev = el("td");
      tdSev.appendChild(el("span", "badge sev-" + f.severity, f.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el("td", "", f.rule_id));
      tr.appendChild(el("td", "", f.event_date));
      tr.appendChild(el("td", "", f.account));
      tr.appendChild(el("td", "", f.amount + " " + f.currency));
      tr.appendChild(el("td", "", f.detail));
      const tdCmd = el("td");
      renderActionCell(tdCmd, f);
      tr.appendChild(tdCmd);
      tbody.appendChild(tr);
    });
  }

  function renderSubs() {
    const tbody = document.getElementById("subs-body");
    tbody.replaceChildren();
    (data.subscriptions || []).forEach(function (s) {
      const tr = el("tr");
      tr.appendChild(el("td", "", s.merchant_key));
      tr.appendChild(el("td", "", s.account));
      tr.appendChild(el("td", "", s.cadence));
      tr.appendChild(el("td", "", s.latest_amount + " " + s.currency));
      tr.appendChild(el("td", "", s.annualized_run_rate + " " + s.currency));
      tr.appendChild(el("td", "", String(s.charge_count)));
      tr.appendChild(el("td", "", s.last_date));
      tbody.appendChild(tr);
    });
  }

  document.getElementById("search-input").addEventListener("input", renderFindings);
  document.getElementById("severity-filter").addEventListener("change", renderFindings);
  renderFindings();
  renderSubs();
}());
</script>
</body>
</html>
"""


def _safe_json_for_script(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def scan_result_to_dict(
    result: ScanResult,
    *,
    state_path: Path | None = None,
) -> dict[str, Any]:
    """Convert a ScanResult dataclass into a JSON-serializable Decimal-string dict."""
    return {
        "disclaimer": DISCLAIMER,
        "state_path": str(state_path) if state_path is not None else None,
        "as_of_date": result.as_of_date.isoformat(),
        "transactions_scanned": result.transactions_scanned,
        "annualized_burn_by_currency": [
            [cur, str(total)] for cur, total in result.annualized_burn_by_currency
        ],
        "trailing_12m_by_currency": [
            [cur, str(total)] for cur, total in result.trailing_12m_by_currency
        ],
        "subscriptions": [
            {
                "merchant_key": s.merchant_key,
                "account": s.account,
                "currency": s.currency,
                "cadence": s.cadence,
                "median_amount": str(s.median_amount),
                "latest_amount": str(s.latest_amount),
                "trailing_12m_total": str(s.trailing_12m_total),
                "annualized_run_rate": str(s.annualized_run_rate),
                "last_date": s.last_date.isoformat(),
                "charge_count": s.charge_count,
            }
            for s in result.subscriptions
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "account": f.account,
                "currency": f.currency,
                "amount": str(f.amount),
                "event_date": f.event_date.isoformat(),
                "tx_id": f.tx_id,
                "merchant_key": f.merchant_key,
                "fingerprint": f.fingerprint,
                "subscription_slug": f.subscription_slug,
                "merchant_pattern": f.merchant_pattern,
                "cadence": f.cadence,
                "score": str(f.score) if f.score is not None else None,
                "delta_amount": str(f.delta_amount) if f.delta_amount is not None else None,
                "delta_pct": str(f.delta_pct) if f.delta_pct is not None else None,
            }
            for f in result.findings
        ],
    }


def validate_html_command_paths(
    *, state_path: Path | None = None, target_path: Path | None = None
) -> None:
    """Reject control characters in paths interpolated into HTML shell commands."""
    if state_path is not None and _CONTROL_CHAR_RE.search(str(state_path)):
        raise ConfigurationError(
            "state_path contains control characters and cannot be safely rendered in shell commands"
        )
    if target_path is not None and _CONTROL_CHAR_RE.search(str(target_path)):
        raise ConfigurationError(
            "target_path contains control characters; cannot render safely in shell commands"
        )


def render_html_report(
    result: ScanResult,
    *,
    state_path: Path | None = None,
    target_path: Path | None = None,
    beancount_target_ambiguous: bool = False,
) -> str:
    """Render a standalone read-only HTML report string for result."""
    validate_html_command_paths(state_path=state_path, target_path=target_path)
    payload = scan_result_to_dict(result, state_path=state_path)
    if target_path is not None and not beancount_target_ambiguous:
        payload["target_path"] = str(target_path)
    if beancount_target_ambiguous:
        payload["beancount_target_ambiguous"] = True
    embedded = _safe_json_for_script(payload)
    return _HTML_TEMPLATE.replace("__DISCLAIMER__", DISCLAIMER).replace("__DATA_JSON__", embedded)


def write_html_report(
    result: ScanResult,
    output_path: Path,
    *,
    state_path: Path | None = None,
    target_path: Path | None = None,
    beancount_target_ambiguous: bool = False,
) -> Path:
    """Write a standalone read-only HTML report atomically via PinnedDir."""
    html = render_html_report(
        result,
        state_path=state_path,
        target_path=target_path,
        beancount_target_ambiguous=beancount_target_ambiguous,
    )
    with PinnedDir(output_path.parent, create=True) as pdir:
        return pdir.write_atomic(output_path.name, lambda h: h.write(html), mode=0o600)
