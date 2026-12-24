"""Command-line interface for SpendComb (read-only by default, --write gated)."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import cast

from spendcomb import __version__
from spendcomb.adapters import (
    BeancountAdapter,
    load_simplefin_transactions,
    load_transactions_auto,
)
from spendcomb.config import SpendCombConfig, load_config
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError, SpendCombError
from spendcomb.models import CadenceType, Finding, ScanResult, SubscriptionRule, VerdictType
from spendcomb.sandbox import sandbox_dataset
from spendcomb.sanitizers import markdown_safe_text, terminal_safe_text, validate_iso_date
from spendcomb.state import StateStore, tx_fingerprint
from spendcomb.ui.html_report import DISCLAIMER, scan_result_to_dict, write_html_report

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", help="Input ledger/export path or URL.")
    parser.add_argument("--sandbox", action="store_true", help="Run on synthetic demo dataset.")
    parser.add_argument(
        "--format",
        dest="fmt",
        default="auto",
        choices=(
            "auto",
            "csv",
            "ofx",
            "plaid",
            "simplefin",
            "hledger",
            "firefly",
            "actual",
            "beancount",
        ),
        help="Input adapter format (default: auto).",
    )
    parser.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    parser.add_argument("--state", type=Path, default=None, help="Optional state.yaml path.")
    parser.add_argument("--as-of", dest="as_of", default=None, help="Override date YYYY-MM-DD.")
    parser.add_argument(
        "--lookback-days",
        type=int,
        default=None,
        help="Only emit findings within this many days of --as-of (keeps full history baselines).",
    )
    parser.add_argument(
        "--active-only",
        action="store_true",
        help="Only report active recurring subscriptions within ~2x cadence recency.",
    )
    parser.add_argument(
        "--enable-ml",
        action="store_true",
        help="Enable optional scikit-learn/scipy ECOD outlier detector (spendcomb[ml]).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument("--markdown", action="store_true", help="Emit sanitized Markdown output.")
    parser.add_argument("--html", type=Path, default=None, help="Write read-only HTML report.")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit 2 when any unreviewed high-severity finding is present.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level SpendComb argument parser."""
    parser = argparse.ArgumentParser(
        prog="spendcomb",
        description=(
            "Offline-first, ledger-agnostic subscription-creep, price-hike, "
            f"zombie-renewal, and anomaly watchdog. {DISCLAIMER}."
        ),
    )
    parser.add_argument("--version", action="version", version=f"spendcomb {__version__}")
    sub = parser.add_subparsers(dest="command")

    _add_scan_options(sub.add_parser("scan", help="Run full subscription and anomaly scan."))
    _add_scan_options(sub.add_parser("subscriptions", help="List detected recurring charges."))
    anom = sub.add_parser("anomalies", help="List anomaly and lifecycle findings.")
    _add_scan_options(anom)
    anom.add_argument("--severity", choices=("low", "medium", "high"), default="low")
    _add_scan_options(sub.add_parser("verify-refunds", help="Report overdue refund expectations."))

    verdict_p = sub.add_parser("verdict", help="Manage transaction triage verdicts.")
    verdict_sub = verdict_p.add_subparsers(dest="verdict_cmd", required=True)
    vset = verdict_sub.add_parser("set", help="Record a verdict for a transaction.")
    vset.add_argument("tx_id")
    vset.add_argument("verdict", choices=("legit", "cancel", "fraud", "ignore"))
    vset.add_argument("--fingerprint", default="")
    vset.add_argument("--merchant-key", default=None)
    vset.add_argument("--subscription-slug", default=None)
    vset.add_argument("--note", default="")
    vset.add_argument("--reviewed-at", default=None)
    vset.add_argument("--state", type=Path, default=Path("state.yaml"))
    vset.add_argument("--target", type=Path, default=None, help="Optional Beancount main file.")
    vset.add_argument("--write", action="store_true", help="Required to mutate state.yaml.")

    refund_p = sub.add_parser("refund", help="Manage expected refund tracking.")
    refund_sub = refund_p.add_subparsers(dest="refund_cmd", required=True)
    rset = refund_sub.add_parser("set", help="Set expected refund on a subscription.")
    rset.add_argument("slug")
    rset.add_argument("--expected-amount", required=True)
    rset.add_argument("--due-by", required=True)
    rset.add_argument("--merchant-match", default=None)
    rset.add_argument("--account", default="Liabilities:Default")
    rset.add_argument("--currency", default="USD")
    rset.add_argument(
        "--cadence",
        default="monthly",
        choices=("weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"),
    )
    rset.add_argument("--state", type=Path, default=Path("state.yaml"))
    rset.add_argument("--write", action="store_true", help="Required to mutate state.yaml.")

    rclear = refund_sub.add_parser("clear", help="Mark an expected refund as cleared.")
    rclear.add_argument("slug")
    rclear.add_argument("--cleared-at", default=None)
    rclear.add_argument("--state", type=Path, default=Path("state.yaml"))
    rclear.add_argument("--write", action="store_true", help="Required to mutate state.yaml.")
    return parser


def _sanitize_cli_path(raw: str | Path) -> Path:
    text = str(raw)
    if not text or "\x00" in text:
        raise ConfigurationError(f"Invalid path: {raw!r}")
    candidate = Path(text)
    if ".." in candidate.parts:
        raise ConfigurationError(f"Path traversal ('..') is forbidden: {raw!r}")
    resolved = candidate.resolve()
    if not candidate.is_absolute() and not resolved.is_relative_to(Path.cwd().resolve()):
        raise ConfigurationError(f"Relative path escapes working directory: {raw!r}")
    return resolved


def _parse_iso_or_today(raw: str | None) -> datetime.date:
    if raw is None:
        return datetime.date.today()
    return datetime.date.fromisoformat(validate_iso_date(raw))


def _resolve_scan_config(args: argparse.Namespace) -> tuple[SpendCombConfig, Path | None]:
    cfg_path = _sanitize_cli_path(args.config) if args.config is not None else None
    state_path = _sanitize_cli_path(args.state) if args.state is not None else None
    cfg = load_config(cfg_path)
    if args.lookback_days is not None or args.active_only or args.enable_ml:
        cfg = replace(
            cfg,
            lookback_days=(
                args.lookback_days if args.lookback_days is not None else cfg.lookback_days
            ),
            active_only=True if args.active_only else cfg.active_only,
            enable_ml=True if args.enable_ml else cfg.enable_ml,
        )
    return cfg, state_path


def _load_scan_result(args: argparse.Namespace) -> ScanResult:
    cfg, state_path = _resolve_scan_config(args)
    if args.sandbox:
        txs, store, default_as_of = sandbox_dataset()
        if state_path is not None:
            store = StateStore.load(state_path)
        as_of = _parse_iso_or_today(args.as_of) if args.as_of else default_as_of
        return run_scan(txs, config=cfg, state=store, as_of_date=as_of)
    if not args.target:
        raise SpendCombError("Provide a target path/URL or pass --sandbox")
    raw_target = str(args.target)
    if raw_target.startswith(("https://", "http://")):
        if args.fmt not in ("auto", "simplefin"):
            raise ConfigurationError("URL targets are only supported for --format simplefin")
        txs = load_simplefin_transactions(raw_target, allow_local_targets=cfg.allow_local_targets)
    else:
        _, txs = load_transactions_auto(_sanitize_cli_path(raw_target), fmt=args.fmt, config=cfg)
    store = StateStore.load(state_path) if state_path is not None else StateStore()
    return run_scan(txs, config=cfg, state=store, as_of_date=_parse_iso_or_today(args.as_of))


def _format_findings_text(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings.\n"
    lines = ["SEVERITY | RULE | DATE | ACCOUNT | AMOUNT | DETAIL"]
    for f in findings:
        lines.append(
            " | ".join(
                [
                    f.severity.upper(),
                    terminal_safe_text(f.rule_id),
                    f.event_date.isoformat(),
                    terminal_safe_text(f.account),
                    f"{f.amount} {f.currency}",
                    terminal_safe_text(f.detail),
                ]
            )
        )
    return "\n".join(lines) + "\n"


def _format_findings_markdown(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings.\n"
    lines = [
        "| Severity | Rule | Date | Account | Amount | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in findings:
        lines.append(
            "| "
            + " | ".join(
                [
                    markdown_safe_text(f.severity),
                    markdown_safe_text(f.rule_id),
                    f.event_date.isoformat(),
                    markdown_safe_text(f.account),
                    markdown_safe_text(f"{f.amount} {f.currency}"),
                    markdown_safe_text(f.detail),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def _format_subs_output(result: ScanResult, *, as_markdown: bool) -> str:
    if not result.subscriptions:
        return "No recurring subscriptions detected.\n"
    if as_markdown:
        lines = [
            "| Merchant | Account | Cadence | Latest | Annualized | Last Date |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for s in result.subscriptions:
            lines.append(
                "| "
                + " | ".join(
                    [
                        markdown_safe_text(s.merchant_key),
                        markdown_safe_text(s.account),
                        markdown_safe_text(s.cadence),
                        markdown_safe_text(f"{s.latest_amount} {s.currency}"),
                        markdown_safe_text(f"{s.annualized_run_rate} {s.currency}"),
                        s.last_date.isoformat(),
                    ]
                )
                + " |"
            )
        return "\n".join(lines) + "\n"
    lines = ["MERCHANT | ACCOUNT | CADENCE | LATEST | ANNUALIZED | LAST DATE"]
    for s in result.subscriptions:
        lines.append(
            " | ".join(
                [
                    terminal_safe_text(s.merchant_key),
                    terminal_safe_text(s.account),
                    s.cadence,
                    f"{s.latest_amount} {s.currency}",
                    f"{s.annualized_run_rate} {s.currency}",
                    s.last_date.isoformat(),
                ]
            )
        )
    return "\n".join(lines) + "\n"


def _filter_findings(args: argparse.Namespace, result: ScanResult) -> list[Finding]:
    if args.command == "anomalies":
        floor = _SEVERITY_RANK[args.severity]
        return [f for f in result.findings if _SEVERITY_RANK[f.severity] >= floor]
    if args.command == "verify-refunds":
        return [f for f in result.findings if f.rule_id == "refund_overdue"]
    return list(result.findings)


def _write_text_output(
    args: argparse.Namespace,
    result: ScanResult,
    findings: list[Finding],
) -> None:
    if args.command == "subscriptions":
        sys.stdout.write(_format_subs_output(result, as_markdown=args.markdown))
    elif args.markdown:
        sys.stdout.write(_format_findings_markdown(findings))
    else:
        if args.command == "scan":
            burn = (
                ", ".join(f"{amt} {cur}" for cur, amt in result.annualized_burn_by_currency)
                or "0.00"
            )
            sys.stdout.write(
                f"SpendComb scan as of {result.as_of_date}: {result.transactions_scanned} "
                f"txs, {len(result.subscriptions)} subscriptions ({burn}/yr), "
                f"{len(findings)} findings.\n"
            )
        sys.stdout.write(_format_findings_text(findings))
    sys.stdout.write(f"\n{DISCLAIMER}\n")


def _emit_scan_command(args: argparse.Namespace, result: ScanResult) -> int:
    state_path = _sanitize_cli_path(args.state) if args.state is not None else None
    if args.html is not None:
        write_html_report(result, _sanitize_cli_path(args.html), state_path=state_path)
    findings = _filter_findings(args, result)
    if args.as_json:
        payload = scan_result_to_dict(result)
        if args.command in ("anomalies", "verify-refunds"):
            allowed = {(f.rule_id, f.tx_id, f.event_date.isoformat(), f.account) for f in findings}
            payload["findings"] = [
                row
                for row in payload["findings"]
                if (row["rule_id"], row["tx_id"], row["event_date"], row["account"]) in allowed
            ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        _write_text_output(args, result, findings)
    if args.fail_on_high and any(f.severity == "high" for f in findings):
        return 2
    return 0


def _handle_verdict(args: argparse.Namespace) -> int:
    if not args.write:
        sys.stderr.write(
            f"Refusing to mutate state without --write "
            f"(would set {args.tx_id} -> {args.verdict}).\n"
        )
        return 1
    state_path = _sanitize_cli_path(args.state)
    store = StateStore.load(state_path)
    reviewed_at = _parse_iso_or_today(args.reviewed_at)
    fp = args.fingerprint or tx_fingerprint("unknown", "USD", reviewed_at, Decimal("0"), args.tx_id)
    rec = store.record_verdict(
        tx_id=args.tx_id,
        fingerprint=fp,
        verdict=cast(VerdictType, args.verdict),
        reviewed_at=reviewed_at,
        merchant_key=args.merchant_key,
        subscription_slug=args.subscription_slug,
        note=args.note,
    )
    store.save(state_path)
    bean_note = ""
    if args.target is not None:
        safe_target = _sanitize_cli_path(args.target)
        if safe_target.suffix.lower() in (".bean", ".beancount"):
            annotated = BeancountAdapter(safe_target).apply_verdict(rec, write=True)
            bean_note = (
                " (beancount updated)"
                if annotated
                else " (beancount unchanged; stored in state.yaml only)"
            )
    sys.stdout.write(
        f"Recorded verdict {args.verdict} for {args.tx_id} in {args.state}{bean_note}.\n"
    )
    return 0


def _handle_refund(args: argparse.Namespace) -> int:
    if not args.write:
        sys.stderr.write(
            f"Refusing to mutate state without --write (refund {args.refund_cmd} {args.slug}).\n"
        )
        return 1
    state_path = _sanitize_cli_path(args.state)
    store = StateStore.load(state_path)
    if args.refund_cmd == "set":
        expected = Decimal(str(args.expected_amount))
        due_by = datetime.date.fromisoformat(validate_iso_date(args.due_by))
        if args.slug not in store.subscriptions:
            store.subscriptions[args.slug] = SubscriptionRule(
                slug=args.slug,
                merchant_match=args.merchant_match or args.slug,
                account=args.account,
                currency=args.currency.upper(),
                cadence=cast(CadenceType, args.cadence),
                expected_amount=expected,
                status="cancel_pending",
            )
        updated = store.set_refund(args.slug, expected_refund=expected, refund_due_by=due_by)
        if args.merchant_match:
            store.subscriptions[args.slug] = replace(updated, merchant_match=args.merchant_match)
        store.save(state_path)
        sys.stdout.write(f"Set expected refund {expected} due {due_by} for {args.slug}.\n")
        return 0

    cleared_at = _parse_iso_or_today(args.cleared_at)
    store.clear_refund(args.slug, cleared_at=cleared_at)
    store.save(state_path)
    sys.stdout.write(f"Cleared expected refund for {args.slug} as of {cleared_at}.\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the SpendComb CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        sys.stdout.write(
            f"SpendComb {__version__} — run `spendcomb scan --sandbox` to try the demo.\n"
            f"{DISCLAIMER}.\n"
        )
        return 0
    try:
        if args.command == "verdict":
            return _handle_verdict(args)
        if args.command == "refund":
            return _handle_refund(args)
        result = _load_scan_result(args)
        return _emit_scan_command(args, result)
    except SpendCombError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
