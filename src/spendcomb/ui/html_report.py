"""Standalone HTML report with no direct write path (zero innerHTML, zero network calls)."""

from __future__ import annotations

import hashlib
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
  .stage-cell { display: flex; flex-direction: column; gap: 6px; min-width: 220px; }
  .stage-btns { display: flex; flex-wrap: wrap; gap: 4px; }
  .stage-btn {
    background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 5px; padding: 3px 7px; font-size: 0.75rem; cursor: pointer;
  }
  .stage-btn.active {
    background: var(--accent); color: #0f172a; border-color: var(--accent); font-weight: 700;
  }
  .stage-btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .stage-note {
    width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 5px; padding: 4px 6px; font-size: 0.78rem; resize: vertical;
  }
  .stage-refund { display: flex; gap: 4px; flex-wrap: wrap; }
  .stage-refund input { width: 106px; padding: 3px 6px; font-size: 0.76rem; }
  .stage-warn { color: var(--medium); font-size: 0.74rem; }
  .drawer {
    margin-top: 16px; background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px;
  }
  .drawer-head {
    display: flex; flex-wrap: wrap; justify-content: space-between;
    align-items: center; gap: 8px;
  }
  .drawer-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .drawer-btn {
    background: var(--accent); color: #0f172a; border: none; border-radius: 6px;
    padding: 6px 12px; font-size: 0.82rem; font-weight: 700; cursor: pointer;
  }
  .drawer-btn.secondary {
    background: var(--bg); color: var(--text); border: 1px solid var(--border);
  }
  .storage-note { color: var(--medium); font-size: 0.78rem; }
  .patch-textarea {
    width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 10px; font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 0.8rem; resize: vertical;
  }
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
  <div class="muted">
    No direct write path — stage decisions to export a YAML patch or copy CLI commands
  </div>
</header>
<section class="kpis" id="kpi-grid"></section>
<h2>Anomalies &amp; Lifecycle Alerts</h2>
<div class="controls">
  <input type="search" id="search-input" placeholder="Filter by tx_id, merchant, rule, account...">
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
        <th>Amount</th><th>Detail</th><th>Stage Patch</th><th>CLI Verdict</th>
      </tr>
    </thead>
    <tbody id="findings-body"></tbody>
  </table>
</div>
<section class="drawer" id="export-drawer">
  <div class="drawer-head">
    <div>
      <strong>Patch Export Drawer</strong>
      <span class="muted" id="stage-summary"> — 0 staged</span>
    </div>
    <div class="drawer-actions">
      <button type="button" class="drawer-btn" id="select-patch-btn">Select all YAML</button>
      <button type="button" class="drawer-btn secondary" id="download-patch-btn">
        Download verdicts-patch.yaml
      </button>
      <button type="button" class="drawer-btn secondary" id="discard-all-btn">Discard all</button>
    </div>
  </div>
  <div class="muted" id="download-hint">
    If no file downloads (some browsers block blob downloads under strict offline policy),
    copy the YAML from the textarea below.
  </div>
  <div class="muted" id="export-status">
    0 changed since last export — export often to avoid losing work.
  </div>
  <div class="storage-note" id="storage-warning" hidden></div>
  <div class="stage-warn" id="drawer-warning" hidden></div>
  <textarea id="patch-export-textarea" class="patch-textarea" readonly rows="10"
    aria-label="Exported YAML verdict patch"></textarea>
  <div>
    <span class="cmd-label">Apply Patch Command</span>
    <div><code id="verdict-import-cmd"></code></div>
    <div class="muted" id="verdict-import-note"></div>
  </div>
  <div>
    <span class="cmd-label">Batch CLI Commands</span>
    <div class="muted" id="batch-cli-note">
      Fallback only: these shell commands run one by one and are not applied as a single unit.
    </div>
    <textarea id="batch-cli-textarea" class="patch-textarea" readonly rows="5"
      aria-label="Batch CLI commands"></textarea>
  </div>
</section>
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
  const identForbiddenRe =
    /[\u0000-\u001f\u007f-\u009f\ud800-\udfff\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\u061c]/u;
  const positiveDecRe = /^(?=.*[1-9])\d+(\.\d+)?([eE][+-]?\d+)?$/;
  const refundAmountRe = /^(?=.*[1-9])\d+(\.\d{1,4})?$/;
  const isoDateRe = /^(\d{4})-(\d{2})-(\d{2})$/;
  const unsafeStatePath = Boolean(data.state_path && controlCharRe.test(String(data.state_path)));
  const unsafeTargetPath = Boolean(
    data.target_path && controlCharRe.test(String(data.target_path))
  );

  const syntheticRules = new Set(["dormant_account", "zombie_renewal", "refund_overdue"]);
  const validVerdicts = new Set(["legit", "cancel", "fraud", "ignore"]);
  const storageKey = data.scan_fingerprint ? "spendcomb:v1:" + String(data.scan_fingerprint) : "";
  const changedSinceExport = new Set();
  const stagedByTxId = new Map();
  const txMetaById = new Map();
  (data.findings || []).forEach(function (f) {
    if (!f.tx_id || !f.fingerprint) return;
    const isSynthetic = syntheticRules.has(f.rule_id);
    const amtStr = String(f.amount || "");
    const evDate = String(f.event_date || "");
    const prev = txMetaById.get(f.tx_id);
    if (!prev) {
      txMetaById.set(f.tx_id, {
        tx_id: f.tx_id,
        fingerprint: f.fingerprint,
        hasCanonicalFp: !isSynthetic,
        txConflict: false,
        subscription_slug: f.subscription_slug || "",
        merchant_key: f.merchant_key || "",
        merchant_pattern: f.merchant_pattern || "",
        rule_id: f.rule_id || "",
        account: f.account || "",
        currency: f.currency || "",
        amount: amtStr,
        event_date: evDate,
        cadence: f.cadence || ""
      });
    } else {
      if (
        (prev.account && f.account && prev.account !== f.account) ||
        (prev.currency && f.currency && prev.currency !== f.currency) ||
        (prev.amount && amtStr && prev.amount !== amtStr) ||
        (prev.event_date && evDate && prev.event_date !== evDate)
      ) {
        prev.txConflict = true;
      }
      if (!prev.hasCanonicalFp && !isSynthetic) {
        prev.fingerprint = f.fingerprint;
        prev.hasCanonicalFp = true;
        if (f.cadence) prev.cadence = f.cadence;
      }
      if (!prev.subscription_slug && f.subscription_slug) {
        prev.subscription_slug = f.subscription_slug;
      }
      if (!prev.merchant_pattern && f.merchant_pattern) {
        prev.merchant_pattern = f.merchant_pattern;
        if (f.merchant_key) prev.merchant_key = f.merchant_key;
      } else if (!prev.merchant_key && f.merchant_key) {
        prev.merchant_key = f.merchant_key;
      }
      if (!prev.cadence && f.cadence) {
        prev.cadence = f.cadence;
      }
      if (!prev.account && f.account) prev.account = f.account;
      if (!prev.currency && f.currency) prev.currency = f.currency;
      if (!refundAmountRe.test(prev.amount) && refundAmountRe.test(amtStr)) {
        prev.amount = amtStr;
      }
    }
  });

  function digitsToInt(s) {
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      n = n * 10 + (s.charCodeAt(i) - 48);
    }
    return n;
  }

  function isLeapYear(y) {
    return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  }

  function isValidIsoDate(val) {
    const m = isoDateRe.exec(String(val || "").trim());
    if (!m) return false;
    const y = digitsToInt(m[1]);
    const mo = digitsToInt(m[2]);
    const d = digitsToInt(m[3]);
    if (y < 1 || mo < 1 || mo > 12 || d < 1) return false;
    const maxDays = [31, isLeapYear(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return d <= maxDays[mo - 1];
  }

  function localTodayIso() {
    const now = new Date();
    const y = String(now.getFullYear()).padStart(4, "0");
    const m = String(now.getMonth() + 1).padStart(2, "0");
    const d = String(now.getDate()).padStart(2, "0");
    return y + "-" + m + "-" + d;
  }

  function yamlQuote(val) {
    const s = String(val);
    let out = '"';
    for (const ch of s) {
      const cp = ch.codePointAt(0);
      if (cp === 0x22) out += '\\"';
      else if (cp === 0x5c) out += "\\\\";
      else if (cp === 0x09) out += "\\t";
      else if (cp === 0x0a) out += "\\n";
      else if (cp === 0x0d) out += "\\r";
      else if (cp >= 0x20 && cp <= 0x7e) out += ch;
      else if (cp >= 0xd800 && cp <= 0xdfff) out += "\\ufffd";
      else if (cp <= 0xffff) out += "\\u" + cp.toString(16).padStart(4, "0");
      else out += "\\U" + cp.toString(16).padStart(8, "0");
    }
    return out + '"';
  }

  function patchSlug(meta) {
    return meta.subscription_slug || meta.merchant_key || meta.rule_id;
  }

  function rowHasUnsafeIdentForPatch(meta) {
    const slug = patchSlug(meta);
    const reqVals = [meta.tx_id, meta.fingerprint, slug];
    if (reqVals.some(function (v) { return !v || !String(v).trim(); })) {
      return true;
    }
    const allVals = reqVals.concat([
      meta.account || "",
      meta.currency || "",
      meta.merchant_key || "",
      meta.merchant_pattern || "",
      meta.cadence || ""
    ]);
    return allVals.some(function (v) {
      if (!v) return false;
      const s = String(v);
      return !s.trim() || identForbiddenRe.test(s);
    });
  }

  function getOrCreateEntry(txId) {
    let entry = stagedByTxId.get(txId);
    if (!entry) {
      entry = { verdict: null, reviewedAt: null, note: "", refundAmount: "", refundDueBy: "" };
      stagedByTxId.set(txId, entry);
    }
    return entry;
  }

  function cleanupEntryIfEmpty(txId) {
    const entry = stagedByTxId.get(txId);
    if (!entry) return;
    if (
      !entry.verdict &&
      entry.note === "" &&
      entry.refundAmount.trim() === "" &&
      entry.refundDueBy.trim() === ""
    ) {
      stagedByTxId.delete(txId);
    }
  }

  function evaluateRefunds() {
    const statusByTx = new Map();
    const completeRefunds = [];
    const slugOwner = new Map();
    const cancelOwner = new Map();
    const sortedIds = Array.from(stagedByTxId.keys()).sort();
    sortedIds.forEach(function (txId) {
      const entry = stagedByTxId.get(txId);
      const meta = txMetaById.get(txId);
      if (!entry || !meta || entry.verdict !== "cancel") return;
      const slugKey = patchSlug(meta).toLowerCase();
      if (!cancelOwner.has(slugKey)) {
        cancelOwner.set(slugKey, {
          txId: txId,
          account: meta.account || "",
          currency: meta.currency || ""
        });
      }
    });
    sortedIds.forEach(function (txId) {
      const entry = stagedByTxId.get(txId);
      const meta = txMetaById.get(txId);
      if (!entry || !meta) return;
      const amt = entry.refundAmount.trim();
      const due = entry.refundDueBy.trim();
      if (amt === "" && due === "") {
        statusByTx.set(txId, { state: "none", message: "" });
        return;
      }
      if (!refundAmountRe.test(amt)) {
        statusByTx.set(txId, {
          state: "incomplete",
          message: "Incomplete refund: amount must be positive plain decimal (max 4 decimals)."
        });
        return;
      }
      if (!isValidIsoDate(due)) {
        statusByTx.set(txId, {
          state: "incomplete",
          message: "Incomplete refund: due date must be YYYY-MM-DD."
        });
        return;
      }
      const slug = patchSlug(meta);
      const slugKey = slug.toLowerCase();
      const cOwner = cancelOwner.get(slugKey);
      if (
        cOwner &&
        cOwner.txId !== txId &&
        (cOwner.account !== (meta.account || "") || cOwner.currency !== (meta.currency || ""))
      ) {
        statusByTx.set(txId, {
          state: "incomplete",
          message: "Incomplete refund: slug conflicts with cancel on " + cOwner.txId + "."
        });
        return;
      }
      if (slugOwner.has(slugKey)) {
        statusByTx.set(txId, {
          state: "incomplete",
          message: "Incomplete refund: slug already staged on " + slugOwner.get(slugKey) + "."
        });
        return;
      }
      slugOwner.set(slugKey, txId);
      statusByTx.set(txId, { state: "complete", message: "" });
      completeRefunds.push({ txId: txId, meta: meta, slug: slug, amount: amt, dueBy: due });
    });
    return { statusByTx: statusByTx, completeRefunds: completeRefunds };
  }

  function appendRuleFields(lines, meta) {
    if (meta.account && meta.account.trim()) {
      lines.push("    account: " + yamlQuote(meta.account));
    }
    if (meta.currency && meta.currency.trim()) {
      lines.push("    currency: " + yamlQuote(meta.currency));
    }
    lines.push("    cadence: " + yamlQuote(meta.cadence || "monthly"));
    if (meta.merchant_pattern && meta.merchant_key && meta.merchant_key.trim()) {
      lines.push("    merchant_key: " + yamlQuote(meta.merchant_key));
    }
  }

  function buildPatchYaml(refundEval) {
    const lines = ["schema_version: 1"];
    if (data.scan_fingerprint) {
      lines.push("scan_fingerprint: " + yamlQuote(data.scan_fingerprint));
    }
    const verdictRows = [];
    Array.from(stagedByTxId.keys()).sort().forEach(function (txId) {
      const entry = stagedByTxId.get(txId);
      const meta = txMetaById.get(txId);
      if (!entry || !meta || !entry.verdict) return;
      verdictRows.push("  - tx_id: " + yamlQuote(meta.tx_id));
      verdictRows.push("    fingerprint: " + yamlQuote(meta.fingerprint));
      verdictRows.push("    verdict: " + yamlQuote(entry.verdict));
      if (entry.reviewedAt) {
        verdictRows.push("    reviewed_at: " + yamlQuote(entry.reviewedAt));
      }
      if (entry.note !== "") {
        verdictRows.push("    note: " + yamlQuote(entry.note));
      }
      if (entry.verdict === "cancel") {
        verdictRows.push("    subscription_slug: " + yamlQuote(patchSlug(meta)));
        if (refundAmountRe.test(meta.amount)) {
          verdictRows.push("    expected_amount: " + yamlQuote(meta.amount));
        }
        appendRuleFields(verdictRows, meta);
      }
    });
    if (verdictRows.length > 0) {
      lines.push("verdicts:");
      lines.push.apply(lines, verdictRows);
    } else {
      lines.push("verdicts: []");
    }
    if (refundEval.completeRefunds.length > 0) {
      lines.push("refunds:");
      refundEval.completeRefunds.forEach(function (r) {
        lines.push("  - tx_id: " + yamlQuote(r.meta.tx_id));
        lines.push("    fingerprint: " + yamlQuote(r.meta.fingerprint));
        lines.push("    subscription_slug: " + yamlQuote(r.slug));
        lines.push("    expected_refund: " + yamlQuote(r.amount));
        lines.push("    refund_due_by: " + yamlQuote(r.dueBy));
        appendRuleFields(lines, r.meta);
      });
    } else {
      lines.push("refunds: []");
    }
    return lines.join("\n") + "\n";
  }

  function buildVerdictImportCmd() {
    if (unsafeStatePath) {
      return { cmd: "— (state path contains control characters)", note: "" };
    }
    if (unsafeTargetPath) {
      return { cmd: "— (target path contains control characters)", note: "" };
    }
    const stateArg = data.state_path ? " --state=" + shQuote(data.state_path) : "";
    const targetArg = data.target_path
      ? " --target=" + shQuote(data.target_path)
      : " --target=" + shQuote("<SOURCE>");
    const cmd =
      "spendcomb verdict import --write" +
      stateArg +
      targetArg +
      " -- 'verdicts-patch.yaml'";
    const optsNote =
      "Re-apply any scan options used when creating this report " +
      "(for example --csv-amount-sign, --csv-preset, --csv-rules, --source, or --config).";
    let note = optsNote;
    if (data.beancount_target_ambiguous) {
      note =
        "Ambiguous or non-.bean target; replace <SOURCE> with your primary .bean file. " +
        optsNote;
    } else if (!data.target_path) {
      note = "Replace <SOURCE> with the scanned source file (or add --allow-stale). " + optsNote;
    }
    return { cmd: cmd, note: note };
  }

  function syncRowIndicators(refundEval) {
    const rows = document.querySelectorAll("#findings-body tr[data-tx-id]");
    rows.forEach(function (tr) {
      const txId = tr.getAttribute("data-tx-id");
      const entry = stagedByTxId.get(txId);
      const activeVerdict = entry ? entry.verdict : null;
      tr.querySelectorAll("button.stage-btn").forEach(function (btn) {
        const selected = btn.getAttribute("data-verdict") === activeVerdict;
        btn.classList.toggle("active", selected);
        btn.setAttribute("aria-pressed", selected ? "true" : "false");
      });
      const warnEl = tr.querySelector(".stage-warn");
      if (warnEl) {
        const st = refundEval.statusByTx.get(txId);
        if (st && st.state === "incomplete") {
          warnEl.textContent = st.message;
          warnEl.hidden = false;
        } else {
          warnEl.textContent = "";
          warnEl.hidden = true;
        }
      }
    });
  }

  function syncSiblingInputs(txId, field, value, sourceEl) {
    const selector =
      field === "note"
        ? ".stage-note"
        : field === "refundAmount"
          ? ".stage-refund-amt"
          : ".stage-refund-due";
    document.querySelectorAll("#findings-body tr[data-tx-id]").forEach(function (tr) {
      if (tr.getAttribute("data-tx-id") !== txId) return;
      const inputEl = tr.querySelector(selector);
      if (inputEl && inputEl !== sourceEl && inputEl.value !== value) {
        inputEl.value = value;
      }
    });
  }

  const maxPatchRows = 5000;
  const maxPatchBytes = 4 * 1024 * 1024;
  const storageUnavailableMsg =
    "Browser storage is unavailable or full — staged decisions will be lost when this page " +
    "closes. Export often.";

  function getLocalStore() {
    try {
      const store = window.localStorage;
      if (!store) return null;
      return store;
    } catch (_err) {
      return null;
    }
  }

  function setStorageWarning(msg) {
    const elWarn = document.getElementById("storage-warning");
    if (!elWarn) return;
    elWarn.textContent = msg || "";
    elWarn.hidden = !msg;
  }

  function normalizeRestoredVerdict(rawItem, meta) {
    let verdict = rawItem.verdict;
    if (verdict !== null) {
      if (typeof verdict !== "string" || !validVerdicts.has(verdict)) return undefined;
      if (verdict === "cancel" && !refundAmountRe.test(meta.amount)) return undefined;
    }
    if (verdict === null) return { verdict: null, reviewedAt: null };
    if (rawItem.reviewedAt === null) return { verdict: verdict, reviewedAt: null };
    if (typeof rawItem.reviewedAt !== "string") return undefined;
    const rev = rawItem.reviewedAt.trim();
    if (rev !== rawItem.reviewedAt || !isValidIsoDate(rev)) return undefined;
    return { verdict: verdict, reviewedAt: rev };
  }

  function normalizeRestoredRefund(rawItem) {
    if (typeof rawItem.refundAmount !== "string" || typeof rawItem.refundDueBy !== "string") {
      return undefined;
    }
    // Keep a half-typed refund as saved: evaluateRefunds() flags it on the row and keeps it out
    // of the YAML patch and CLI commands until both fields are valid.
    return {
      refundAmount: rawItem.refundAmount.trim(),
      refundDueBy: rawItem.refundDueBy.trim()
    };
  }

  function validateRestoredEntry(txId, rawItem) {
    const meta = txMetaById.get(txId);
    if (!meta || meta.txConflict || rowHasUnsafeIdentForPatch(meta)) return null;
    if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) return null;
    if (rawItem.fingerprint !== meta.fingerprint || typeof rawItem.note !== "string") return null;
    const vPart = normalizeRestoredVerdict(rawItem, meta);
    const rPart = normalizeRestoredRefund(rawItem);
    if (!vPart || !rPart) return null;
    if (
      vPart.verdict === null &&
      rawItem.note === "" &&
      rPart.refundAmount === "" &&
      rPart.refundDueBy === ""
    ) {
      return null;
    }
    return {
      verdict: vPart.verdict,
      reviewedAt: vPart.reviewedAt,
      note: rawItem.note,
      refundAmount: rPart.refundAmount,
      refundDueBy: rPart.refundDueBy
    };
  }

  function loadStagedFromStorage() {
    if (!storageKey) {
      setStorageWarning(storageUnavailableMsg);
      return;
    }
    const store = getLocalStore();
    if (!store) {
      setStorageWarning(storageUnavailableMsg);
      return;
    }
    let rawSaved = null;
    try {
      rawSaved = store.getItem(storageKey);
    } catch (_err) {
      setStorageWarning(storageUnavailableMsg);
      return;
    }
    if (!rawSaved) return;
    let parsed = null;
    try {
      parsed = JSON.parse(rawSaved);
    } catch (_err) {
      return;
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      parsed.version !== 1 ||
      !parsed.entries ||
      typeof parsed.entries !== "object" ||
      Array.isArray(parsed.entries)
    ) {
      return;
    }
    let droppedCount = 0;
    Object.keys(parsed.entries).forEach(function (txId) {
      const clean = validateRestoredEntry(txId, parsed.entries[txId]);
      if (clean) {
        stagedByTxId.set(txId, clean);
        changedSinceExport.add(txId);
      } else {
        droppedCount += 1;
      }
    });
    if (droppedCount > 0) {
      setStorageWarning(
        droppedCount +
          " saved staged decision(s) could not be restored (invalid or not matching this " +
          "report). Review your staged rows before exporting."
      );
    }
  }

  function saveStagedToStorage() {
    if (!storageKey) return;
    const store = getLocalStore();
    if (!store) {
      setStorageWarning(storageUnavailableMsg);
      return;
    }
    try {
      if (stagedByTxId.size === 0) {
        store.removeItem(storageKey);
        return;
      }
      const entries = Object.create(null);
      stagedByTxId.forEach(function (entry, txId) {
        const meta = txMetaById.get(txId);
        if (!meta) return;
        entries[txId] = {
          fingerprint: meta.fingerprint,
          verdict: entry.verdict,
          reviewedAt: entry.reviewedAt,
          note: entry.note,
          refundAmount: entry.refundAmount,
          refundDueBy: entry.refundDueBy
        };
      });
      store.setItem(storageKey, JSON.stringify({ version: 1, entries: entries }));
    } catch (_err) {
      setStorageWarning(storageUnavailableMsg);
    }
  }

  function updateExportStatus() {
    const statusEl = document.getElementById("export-status");
    if (!statusEl) return;
    statusEl.textContent =
      changedSinceExport.size +
      " changed since last export — export often to avoid losing work.";
  }

  function markChanged(txId) {
    changedSinceExport.add(txId);
    saveStagedToStorage();
    updateExportDrawer();
  }

  function markExported() {
    changedSinceExport.clear();
    updateExportStatus();
  }

  function buildBatchCliCommands(refundEval) {
    if (unsafeStatePath) {
      return "# Cannot render CLI commands: state path contains control characters";
    }
    if (unsafeTargetPath) {
      return "# Cannot render CLI commands: target path contains control characters";
    }
    const ambiguous = Boolean(data.beancount_target_ambiguous);
    const sortedIds = Array.from(stagedByTxId.keys()).sort();
    const cmds = [];
    // Pass 1: emit all verdict commands (including cancel) before any refund set command.
    sortedIds.forEach(function (txId) {
      const entry = stagedByTxId.get(txId);
      const meta = txMetaById.get(txId);
      if (!entry || !meta || !entry.verdict) return;
      if (entry.verdict === "cancel" && ambiguous) {
        cmds.push(
          "# Skipped cancel for " +
            shQuote(meta.tx_id) +
            ": ambiguous or non-.bean target — pass --target by hand."
        );
        return;
      }
      cmds.push(
        buildVerdictCmd(meta, entry.verdict, {
          note: entry.note,
          reviewedAt: entry.reviewedAt
        })
      );
    });
    // Pass 2: emit complete refund set commands after all cancels.
    sortedIds.forEach(function (txId) {
      const entry = stagedByTxId.get(txId);
      const meta = txMetaById.get(txId);
      if (!entry || !meta) return;
      const st = refundEval.statusByTx.get(txId);
      if (!st || st.state !== "complete") return;
      if (ambiguous) {
        cmds.push(
          "# Skipped refund set for " +
            shQuote(meta.tx_id) +
            ": ambiguous or non-.bean target — pass --target by hand."
        );
        return;
      }
      cmds.push(
        buildRefundCmd(meta, {
          refundAmount: entry.refundAmount.trim(),
          refundDueBy: entry.refundDueBy.trim()
        })
      );
    });
    return cmds.join("\n");
  }

  function updateExportDrawer() {
    const refundEval = evaluateRefunds();
    let verdictCount = 0;
    let incompleteCount = 0;
    stagedByTxId.forEach(function (entry) {
      if (entry.verdict) verdictCount += 1;
    });
    refundEval.statusByTx.forEach(function (st) {
      if (st.state === "incomplete") incompleteCount += 1;
    });
    const ta = document.getElementById("patch-export-textarea");
    const yamlText = buildPatchYaml(refundEval);
    ta.value = yamlText;
    const totalRows = verdictCount + refundEval.completeRefunds.length;
    const yamlBytes =
      typeof TextEncoder === "function"
        ? new TextEncoder().encode(yamlText).length
        : yamlText.length;
    const exceedsLimits = totalRows > maxPatchRows || yamlBytes > maxPatchBytes;
    const summaryEl = document.getElementById("stage-summary");
    summaryEl.textContent =
      " — " +
      verdictCount +
      " verdict(s), " +
      refundEval.completeRefunds.length +
      " refund(s)" +
      (exceedsLimits ? " (exceeds import limits)" : " ready");
    const warnings = [];
    if (incompleteCount > 0) {
      warnings.push(
        incompleteCount + " incomplete or conflicting refund(s) omitted from YAML export."
      );
    }
    if (totalRows > maxPatchRows) {
      warnings.push(
        "Patch has " +
          totalRows +
          " rows, exceeding the 5000-row verdict import limit; " +
          "split into smaller batches before importing."
      );
    }
    if (yamlBytes > maxPatchBytes) {
      warnings.push(
        "Patch size (" +
          yamlBytes +
          " bytes) exceeds the 4 MiB verdict import limit; " +
          "shorten notes or split into smaller batches."
      );
    }
    const warnEl = document.getElementById("drawer-warning");
    if (warnings.length > 0) {
      warnEl.textContent = warnings.join(" ");
      warnEl.hidden = false;
    } else {
      warnEl.textContent = "";
      warnEl.hidden = true;
    }
    const imp = buildVerdictImportCmd();
    document.getElementById("verdict-import-cmd").textContent = imp.cmd;
    document.getElementById("verdict-import-note").textContent = imp.note;
    document.getElementById("batch-cli-textarea").value = buildBatchCliCommands(refundEval);
    updateExportStatus();
    syncRowIndicators(refundEval);
  }

  function bindStageInput(node, txId, field, entry) {
    node.value = entry ? entry[field] : "";
    node.addEventListener("input", function () {
      const cur = getOrCreateEntry(txId);
      cur[field] = node.value;
      cleanupEntryIfEmpty(txId);
      syncSiblingInputs(txId, field, node.value, node);
      markChanged(txId);
    });
  }

  function renderStageCell(tdStage, f) {
    if (!f.tx_id || !f.fingerprint) {
      tdStage.appendChild(el("span", "muted", "—"));
      return;
    }
    const meta = txMetaById.get(f.tx_id);
    if (!meta || meta.txConflict) {
      tdStage.appendChild(el("span", "muted", "— (conflicting transaction fields on row id)"));
      return;
    }
    if (rowHasUnsafeIdentForPatch(meta)) {
      tdStage.appendChild(el("span", "muted", "— (unsupported characters in row id)"));
      return;
    }
    const entry = stagedByTxId.get(f.tx_id);
    const wrap = el("div", "stage-cell");
    const btns = el("div", "stage-btns");
    const canCancel = refundAmountRe.test(meta.amount);
    [
      ["legit", "Legit"],
      ["cancel", "Cancel"],
      ["fraud", "Fraud"],
      ["ignore", "Ignore"]
    ].forEach(function (pair) {
      const btn = el("button", "stage-btn", pair[1]);
      btn.type = "button";
      btn.setAttribute("data-verdict", pair[0]);
      btn.setAttribute("aria-pressed", entry && entry.verdict === pair[0] ? "true" : "false");
      if (entry && entry.verdict === pair[0]) btn.classList.add("active");
      if (pair[0] === "cancel" && !canCancel) {
        btn.disabled = true;
        btn.title = "Cancel requires a positive plain decimal amount (up to 4 decimals).";
      }
      btn.addEventListener("click", function () {
        const cur = getOrCreateEntry(f.tx_id);
        if (cur.verdict === pair[0]) {
          cur.verdict = null;
          cur.reviewedAt = null;
        } else {
          cur.verdict = pair[0];
          cur.reviewedAt = localTodayIso();
        }
        cleanupEntryIfEmpty(f.tx_id);
        markChanged(f.tx_id);
      });
      btns.appendChild(btn);
    });
    wrap.appendChild(btns);

    const noteEl = el("textarea", "stage-note");
    noteEl.rows = 1;
    noteEl.placeholder = "Note (optional)";
    noteEl.setAttribute("aria-label", "Note for " + f.tx_id);
    bindStageInput(noteEl, f.tx_id, "note", entry);
    wrap.appendChild(noteEl);

    const refundRow = el("div", "stage-refund");
    const amtEl = el("input", "stage-refund-amt");
    amtEl.type = "text";
    amtEl.inputMode = "decimal";
    amtEl.placeholder = "Refund amt";
    amtEl.setAttribute("aria-label", "Expected refund amount for " + f.tx_id);
    bindStageInput(amtEl, f.tx_id, "refundAmount", entry);
    const dueEl = el("input", "stage-refund-due");
    dueEl.type = "text";
    dueEl.placeholder = "YYYY-MM-DD";
    dueEl.setAttribute("aria-label", "Refund due date for " + f.tx_id);
    bindStageInput(dueEl, f.tx_id, "refundDueBy", entry);
    refundRow.appendChild(amtEl);
    refundRow.appendChild(dueEl);
    wrap.appendChild(refundRow);

    const rowWarn = el("div", "stage-warn");
    rowWarn.hidden = true;
    wrap.appendChild(rowWarn);
    tdStage.appendChild(wrap);
  }

  function shQuote(val) {
    return (
      "'" +
      String(val)
        .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ")
        .replace(/'/g, "'\\''") +
      "'"
    );
  }

  function buildVerdictCmd(f, verdict, opts) {
    const stateArg = data.state_path ? " --state=" + shQuote(data.state_path) : "";
    const fpArg = f.fingerprint ? " --fingerprint=" + shQuote(f.fingerprint) : "";
    let extra = "";
    if (opts && opts.reviewedAt) {
      extra += " --reviewed-at=" + shQuote(opts.reviewedAt);
    }
    if (opts && opts.note) {
      extra += " --note=" + shQuote(opts.note);
    }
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

  function buildRefundCmd(f, opts) {
    const stateArg = data.state_path ? " --state=" + shQuote(data.state_path) : "";
    const slug = f.subscription_slug || f.merchant_key || f.rule_id;
    const expAmt = opts && opts.refundAmount ? opts.refundAmount : "<AMOUNT>";
    const dueBy = opts && opts.refundDueBy ? opts.refundDueBy : "<YYYY-MM-DD>";
    let cmd =
      "spendcomb refund set --write" +
      stateArg +
      " --expected-amount=" + shQuote(expAmt) +
      " --due-by=" + shQuote(dueBy) +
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
        f.rule_id, f.title, f.detail, f.account, f.merchant_key || "", f.tx_id || ""
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    if (rows.length === 0) {
      const tr = el("tr");
      const td = el("td", "muted", "No findings match the current filter.");
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    rows.forEach(function (f) {
      const tr = el("tr");
      if (f.tx_id) tr.setAttribute("data-tx-id", f.tx_id);
      const tdSev = el("td");
      tdSev.appendChild(el("span", "badge sev-" + f.severity, f.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el("td", "", f.rule_id));
      tr.appendChild(el("td", "", f.event_date));
      tr.appendChild(el("td", "", f.account));
      tr.appendChild(el("td", "", f.amount + " " + f.currency));
      tr.appendChild(el("td", "", f.detail));
      const tdStage = el("td");
      renderStageCell(tdStage, f);
      tr.appendChild(tdStage);
      const tdCmd = el("td");
      renderActionCell(tdCmd, f);
      tr.appendChild(tdCmd);
      tbody.appendChild(tr);
    });
    syncRowIndicators(evaluateRefunds());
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

  document.getElementById("select-patch-btn").addEventListener("click", function () {
    const ta = document.getElementById("patch-export-textarea");
    ta.focus();
    ta.select();
    if (typeof ta.setSelectionRange === "function") {
      ta.setSelectionRange(0, ta.value.length);
    }
    markExported();
  });
  document.getElementById("download-patch-btn").addEventListener("click", function () {
    let url = null;
    let link = null;
    try {
      const yamlText = document.getElementById("patch-export-textarea").value;
      if (
        typeof Blob !== "function" ||
        typeof URL === "undefined" ||
        typeof URL.createObjectURL !== "function"
      ) {
        return;
      }
      const blob = new Blob([yamlText], { type: "application/x-yaml;charset=utf-8" });
      url = URL.createObjectURL(blob);
      link = el("a");
      link.href = url;
      link.download = "verdicts-patch.yaml";
      link.hidden = true;
      document.body.appendChild(link);
      link.click();
      markExported();
    } catch (_err) {
      return;
    } finally {
      if (link && link.parentNode) {
        link.parentNode.removeChild(link);
      }
      if (url && typeof URL.revokeObjectURL === "function") {
        const revokeTarget = url;
        setTimeout(function () {
          try {
            URL.revokeObjectURL(revokeTarget);
          } catch (_err) {
            return;
          }
        }, 250);
      }
    }
  });
  document.getElementById("discard-all-btn").addEventListener("click", function () {
    stagedByTxId.clear();
    changedSinceExport.clear();
    saveStagedToStorage();
    renderFindings();
    updateExportDrawer();
  });
  document.getElementById("search-input").addEventListener("input", renderFindings);
  document.getElementById("severity-filter").addEventListener("change", renderFindings);
  loadStagedFromStorage();
  renderFindings();
  renderSubs();
  updateExportDrawer();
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


def compute_scan_fingerprint(result: ScanResult) -> str:
    """Return a stable SHA-256 hex digest over sorted finding (tx_id, fingerprint) pairs."""
    pairs = sorted([f.tx_id or "", f.fingerprint or ""] for f in result.findings)
    encoded = json.dumps(pairs, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
        "scan_fingerprint": compute_scan_fingerprint(result),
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
    """Render a standalone HTML report string (no direct write path) for result."""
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
    """Write a standalone HTML report (no direct write path) atomically via PinnedDir."""
    html = render_html_report(
        result,
        state_path=state_path,
        target_path=target_path,
        beancount_target_ambiguous=beancount_target_ambiguous,
    )
    with PinnedDir(output_path.parent, create=True) as pdir:
        return pdir.write_atomic(output_path.name, lambda h: h.write(html), mode=0o600)
