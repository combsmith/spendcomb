"""Command-line interface for SpendComb (read-only by default, --write gated)."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import urllib.parse
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import TYPE_CHECKING, cast

import yaml

from spendcomb import __version__
from spendcomb._safe_io import reject_symlink_ancestors
from spendcomb.action_tokens import ActionVerdict, PendingActionRecord
from spendcomb.adapters import (
    detect_format,
    load_sources,
    load_transactions_auto,
)
from spendcomb.beancount_mutations import (
    PatchImportResult,
    apply_beancount_verdict_patch,
    build_bc_id_remap,
    ensure_canceled_subscription_rule,
    is_beancount_target,
    persist_refund_mutation,
    persist_verdict_mutation,
    plan_and_apply_verdict_patch,
    remap_saved_verdicts,
    state_file_lock,
    validate_rule_owner,
)
from spendcomb.config import NotifierConfig, SpendCombConfig, load_config, validate_review_url
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError, SpendCombError
from spendcomb.models import (
    CadenceType,
    Finding,
    ScanResult,
    SubscriptionRule,
    Transaction,
    VerdictType,
)
from spendcomb.normalize import normalize_account, normalize_merchant, reconcile_transactions
from spendcomb.notifiers import HomeAssistantNotifier, WebhookNotifier
from spendcomb.notifiers.webhook import filter_new_findings
from spendcomb.notify_state import NotifyStateStore
from spendcomb.sandbox import sandbox_dataset
from spendcomb.sanitizers import markdown_safe_text, terminal_safe_text, validate_iso_date
from spendcomb.state import (
    StateStore,
    merge_subscription_rules,
    relative_state_label,
    tx_fingerprint,
)
from spendcomb.ui.html_report import (
    DISCLAIMER,
    scan_result_to_dict,
    validate_html_command_paths,
    write_html_report,
)
from spendcomb.verdict_patch import MatchedPatch, match_patch_rows, parse_verdict_patch

if TYPE_CHECKING:
    from spendcomb.adapters.beancount_adapter import BatchAnnotateResult

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
_VALID_FORMATS = (
    "auto",
    "csv",
    "ofx",
    "plaid",
    "simplefin",
    "hledger",
    "firefly",
    "actual",
    "beancount",
)


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "targets",
        nargs="*",
        help="Input ledger/export path(s) or SimpleFIN URL(s).",
    )
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        dest="sources",
        help="Additional input ledger/export path or SimpleFIN URL (repeatable).",
    )
    parser.add_argument(
        "--source-format",
        action="append",
        default=[],
        dest="source_formats",
        help="Format override paired with --source by order (repeatable).",
    )
    parser.add_argument("--sandbox", action="store_true", help="Run on synthetic demo dataset.")
    parser.add_argument(
        "--format",
        dest="fmt",
        default="auto",
        choices=_VALID_FORMATS,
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
    parser.add_argument(
        "--csv-amount-sign",
        choices=("outflow_positive", "outflow_negative"),
        default=None,
        help="Override CSV Amount column sign convention.",
    )
    parser.add_argument(
        "--csv-preset",
        default=None,
        help="Built-in CSV bank preset, configured csv_profiles name, or 'auto'.",
    )
    parser.add_argument(
        "--csv-rules",
        type=Path,
        default=None,
        help="Path to an hledger .csv.rules file (safe 6-directive subset; CSV only).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument("--markdown", action="store_true", help="Emit sanitized Markdown output.")
    parser.add_argument(
        "--html",
        type=Path,
        default=None,
        help="Write standalone HTML report (no direct write path).",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit 2 when any unreviewed high-severity finding is present.",
    )
    parser.add_argument(
        "--notify",
        default=None,
        help="Send new alerts via configured notifier name or 'all' (updates notify-state.yaml).",
    )
    parser.add_argument(
        "--notify-state",
        type=Path,
        default=None,
        help="Path to notify-state.yaml (defaults beside --state or ./notify-state.yaml).",
    )
    parser.add_argument(
        "--dry-run-notify",
        action="store_true",
        help="Preview alerts on stderr without env lookups, DNS, HTTP, or writes.",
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

    scan_p = sub.add_parser("scan", help="Run full subscription and anomaly scan.")
    _add_scan_options(scan_p)
    scan_p.add_argument(
        "--annotate-ledger",
        action="store_true",
        help="Annotate Beancount transactions for scan findings (dry-run without --write).",
    )
    scan_p.add_argument(
        "--write",
        action="store_true",
        help="Apply --annotate-ledger edits atomically to Beancount files.",
    )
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
    vset.add_argument("--canceled-at", default=None)
    vset.add_argument("--expected-amount", default=None)
    vset.add_argument("--account", default=None)
    vset.add_argument("--currency", default=None)
    vset.add_argument(
        "--cadence",
        default="monthly",
        choices=("weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"),
    )
    vset.add_argument("--note", default="")
    vset.add_argument("--reviewed-at", default=None)
    vset.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    vset.add_argument(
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
        help="Input adapter format for --target (default: auto).",
    )
    vset.add_argument(
        "--csv-preset",
        default=None,
        help="CSV bank preset, configured csv_profiles name, or 'auto' for --target.",
    )
    vset.add_argument(
        "--csv-rules",
        type=Path,
        default=None,
        help="Path to an hledger .csv.rules file (safe 6-directive subset) for --target.",
    )
    vset.add_argument("--state", type=Path, default=Path("state.yaml"))
    vset.add_argument("--target", type=Path, default=None, help="Optional Beancount main file.")
    vset.add_argument("--write", action="store_true", help="Required to mutate state.yaml.")

    vimp = verdict_sub.add_parser(
        "import", help="Import a schema v1 YAML patch of verdicts and refunds."
    )
    vimp.add_argument("patch", type=Path, help="Path to YAML verdict patch file.")
    vimp.add_argument("--state", type=Path, default=Path("state.yaml"))
    vimp.add_argument(
        "--target",
        default=None,
        help="Primary ledger/export path or SimpleFIN URL to verify fingerprints.",
    )
    vimp.add_argument(
        "--source",
        action="append",
        default=[],
        dest="sources",
        help="Additional non-Beancount input source path or SimpleFIN URL (repeatable).",
    )
    vimp.add_argument(
        "--source-format",
        action="append",
        default=[],
        dest="source_formats",
        help="Format override paired with --source by order (repeatable).",
    )
    vimp.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    vimp.add_argument(
        "--format",
        dest="fmt",
        default="auto",
        choices=_VALID_FORMATS,
        help="Input adapter format for --target (default: auto).",
    )
    vimp.add_argument(
        "--csv-preset",
        default=None,
        help="Built-in CSV bank preset, configured csv_profiles name, or 'auto'.",
    )
    vimp.add_argument(
        "--csv-rules",
        type=Path,
        default=None,
        help="Path to an hledger .csv.rules file (safe 6-directive subset; CSV only).",
    )
    vimp.add_argument(
        "--csv-amount-sign",
        choices=("outflow_positive", "outflow_negative"),
        default=None,
        help="Override CSV Amount column sign convention.",
    )
    vimp.add_argument(
        "--allow-stale",
        action="store_true",
        help="Accept stale patch rows when fingerprints do not match loaded transactions.",
    )
    vimp.add_argument("--write", action="store_true", help="Apply patch atomically to state.yaml.")

    refund_p = sub.add_parser("refund", help="Manage expected refund tracking.")
    refund_sub = refund_p.add_subparsers(dest="refund_cmd", required=True)
    rset = refund_sub.add_parser("set", help="Set expected refund on a subscription.")
    rset.add_argument("slug")
    rset.add_argument("--expected-amount", required=True)
    rset.add_argument("--due-by", required=True)
    rset.add_argument("--requested-at", default=None)
    rset.add_argument("--merchant-match", default=None)
    rset.add_argument("--account", default=None)
    rset.add_argument("--currency", default=None)
    rset.add_argument(
        "--cadence",
        default="monthly",
        choices=("weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"),
    )
    rset.add_argument("--state", type=Path, default=Path("state.yaml"))
    rset.add_argument("--target", type=Path, default=None, help="Optional Beancount main file.")
    rset.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    rset.add_argument("--write", action="store_true", help="Required to mutate state.")

    rclear = refund_sub.add_parser("clear", help="Mark an expected refund as cleared.")
    rclear.add_argument("slug")
    rclear.add_argument("--cleared-at", default=None)
    rclear.add_argument("--state", type=Path, default=Path("state.yaml"))
    rclear.add_argument("--target", type=Path, default=None, help="Optional Beancount main file.")
    rclear.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    rclear.add_argument("--write", action="store_true", help="Required to mutate state.")

    hsync = sub.add_parser(
        "ha-sync",
        help="Pull signed verdict button taps from a Home Assistant Local To-do inbox.",
    )
    hsync.add_argument(
        "targets",
        nargs="*",
        help="Input ledger/export path(s) or SimpleFIN URL(s).",
    )
    hsync.add_argument("--source", action="append", default=[], dest="sources")
    hsync.add_argument("--source-format", action="append", default=[], dest="source_formats")
    hsync.add_argument("--sandbox", action="store_true", help="Run on synthetic demo dataset.")
    hsync.add_argument("--format", dest="fmt", default="auto", choices=_VALID_FORMATS)
    hsync.add_argument("--config", type=Path, default=None, help="Optional YAML config file.")
    hsync.add_argument("--state", type=Path, default=Path("state.yaml"))
    hsync.add_argument("--notify-state", type=Path, default=None)
    hsync.add_argument("--notifier", default=None, help="Home Assistant notifier name.")
    hsync.add_argument("--enable-ml", action="store_true")
    hsync.add_argument(
        "--csv-amount-sign",
        choices=("outflow_positive", "outflow_negative"),
        default=None,
    )
    hsync.add_argument("--csv-preset", default=None)
    hsync.add_argument("--csv-rules", type=Path, default=None)
    hsync.add_argument("--write", action="store_true", help="Apply verdicts and clean up inbox.")
    return parser


def _sanitize_cli_path(raw: str | Path) -> Path:
    return reject_symlink_ancestors(raw)


def _parse_optional_iso(raw: str | None) -> datetime.date | None:
    if raw is None:
        return None
    return datetime.date.fromisoformat(validate_iso_date(raw))


def _parse_iso_or_today(raw: str | None) -> datetime.date:
    return _parse_optional_iso(raw) or datetime.date.today()


def _resolve_scan_config(args: argparse.Namespace) -> tuple[SpendCombConfig, Path | None]:
    cfg_path = _sanitize_cli_path(args.config) if args.config is not None else None
    state_path = _sanitize_cli_path(args.state) if args.state is not None else None
    cfg = load_config(cfg_path)
    lookback_days = getattr(args, "lookback_days", None)
    active_only = bool(getattr(args, "active_only", False))
    if lookback_days is not None and lookback_days < 1:
        raise ConfigurationError(f"--lookback-days must be >= 1, got {lookback_days}")
    csv_rules_path = _sanitize_cli_path(args.csv_rules) if args.csv_rules is not None else None
    eff_preset = args.csv_preset if args.csv_preset is not None else cfg.csv_preset
    eff_rules = csv_rules_path if csv_rules_path is not None else cfg.csv_rules
    if eff_preset is not None and eff_rules is not None:
        raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
    if (
        lookback_days is not None
        or active_only
        or args.enable_ml
        or args.csv_amount_sign is not None
        or args.csv_preset is not None
        or csv_rules_path is not None
    ):
        cfg = replace(
            cfg,
            lookback_days=lookback_days if lookback_days is not None else cfg.lookback_days,
            active_only=True if active_only else cfg.active_only,
            enable_ml=True if args.enable_ml else cfg.enable_ml,
            csv_amount_sign=args.csv_amount_sign or cfg.csv_amount_sign,
            csv_amount_sign_overridden=(
                True if args.csv_amount_sign is not None else cfg.csv_amount_sign_overridden
            ),
            csv_preset=eff_preset,
            csv_rules=eff_rules,
        )
    return cfg, state_path


def _merge_beancount_store(
    store: StateStore,
    sanitized_target: Path,
    state_path: Path | None,
) -> StateStore:
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

    ledger_root = sanitized_target.resolve().parent
    bean_directives = load_user_subscription_directives(ledger_root)
    return merge_subscription_rules(
        store,
        bean_directives,
        state_label=relative_state_label(state_path, ledger_root),
    )


def _remap_scan_result(result: ScanResult, remap: Mapping[str, str]) -> ScanResult:
    if not remap:
        return result
    new_findings = tuple(
        replace(f, tx_id=remap[f.tx_id]) if (f.tx_id and f.tx_id in remap) else f
        for f in result.findings
    )
    new_subs = tuple(
        replace(s, tx_ids=tuple(remap[tid] if tid in remap else tid for tid in s.tx_ids))
        for s in result.subscriptions
    )
    return replace(result, findings=new_findings, subscriptions=new_subs)


def _validate_annotate_target(args: argparse.Namespace, cfg: SpendCombConfig) -> Path:
    if args.sandbox:
        raise ConfigurationError("--annotate-ledger cannot be used with --sandbox")
    if cfg.csv_preset is not None or cfg.csv_rules is not None:
        raise ConfigurationError("--csv-preset/--csv-rules cannot be used with --annotate-ledger")
    pos_targets = list(getattr(args, "targets", ()))
    extra_sources = list(getattr(args, "sources", ()))
    extra_formats = list(getattr(args, "source_formats", ()))
    if extra_sources or extra_formats or len(pos_targets) != 1:
        raise ConfigurationError(
            "--annotate-ledger accepts exactly one Beancount target (no --source)"
        )
    raw_target = str(pos_targets[0])
    if raw_target.lower().startswith(("https://", "http://")):
        raise ConfigurationError("--annotate-ledger requires a Beancount ledger file")
    sanitized_target = _sanitize_cli_path(raw_target)
    if not is_beancount_target(sanitized_target, args.fmt):
        raise ConfigurationError(
            f"--annotate-ledger requires a Beancount ledger file, got {sanitized_target.name}"
        )
    return sanitized_target.resolve()


def _format_annotate_summary(batch_res: BatchAnnotateResult, *, write: bool, remapped: int) -> str:
    parts: list[str] = []
    if write:
        parts.append(
            f"Annotated {batch_res.annotated} transaction(s) in "
            f"{len(batch_res.files_written)} file(s)"
        )
    else:
        parts.append(f"Dry run: would annotate {batch_res.annotated} transaction(s)")
    if batch_res.already_up_to_date:
        parts.append(f"{batch_res.already_up_to_date} already up to date")
    for count, label in (
        (batch_res.skipped_no_tx, "no tx"),
        (batch_res.skipped_already_reviewed, "already reviewed"),
        (batch_res.skipped_multiline_header, "multiline header"),
        (batch_res.skipped_outside_root, "outside root"),
    ):
        if count:
            parts.append(f"{count} skipped ({label})")
    if remapped:
        parts.append(f"{remapped} verdict ID(s) remapped")
    suffix = "." if write else " (pass --write to apply)."
    return ", ".join(parts) + suffix + "\n"


def _run_scan_and_annotate(args: argparse.Namespace) -> tuple[ScanResult, Path]:
    from spendcomb.adapters.beancount_adapter import (
        BeancountAdapter,
        _entry_to_transactions,
        _import_beancount,
        _ledger_lock,
        _load_beancount_uncached,
    )
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

    cfg, state_path = _resolve_scan_config(args)
    resolved_target = _validate_annotate_target(args, cfg)
    if args.html is not None:
        html_target = resolved_target if is_beancount_target(resolved_target, "auto") else None
        validate_html_command_paths(state_path=state_path, target_path=html_target)
    ledger_root = resolved_target.parent
    adapter = BeancountAdapter(
        resolved_target,
        ledger_root=ledger_root,
        flag_transactions=cfg.flag_transactions,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    remapped = 0
    with ExitStack() as stack:
        if args.write:
            if state_path is not None:
                stack.enter_context(state_file_lock(state_path))
            stack.enter_context(_ledger_lock(adapter.ledger_root))
        _, bc_data = _import_beancount()
        pre_entries, pre_errors, pre_options = _load_beancount_uncached(adapter.main_bean)
        if not pre_entries and pre_errors:
            raise ConfigurationError(
                f"Beancount file {resolved_target.name} contains parser errors and no entries"
            )
        pre_txs: list[Transaction] = []
        for entry in pre_entries:
            pre_txs.extend(
                _entry_to_transactions(entry, ledger_root=adapter.ledger_root, bc_data=bc_data)
            )
        raw_store = StateStore.load(state_path) if state_path is not None else StateStore()
        bean_directives = load_user_subscription_directives(adapter.ledger_root)
        scan_store = merge_subscription_rules(
            raw_store,
            bean_directives,
            state_label=relative_state_label(state_path, adapter.ledger_root),
        )
        result = run_scan(
            pre_txs,
            config=cfg,
            state=scan_store,
            as_of_date=_parse_optional_iso(args.as_of),
        )

        def _after_bean_commit(post_entries: list[object]) -> None:
            nonlocal remapped, result
            post_txs: list[Transaction] = []
            for entry in post_entries:
                post_txs.extend(
                    _entry_to_transactions(entry, ledger_root=adapter.ledger_root, bc_data=bc_data)
                )
            remap = build_bc_id_remap(pre_txs, post_txs)
            # Prepare the remapped result first so state is saved last: any failure
            # during preparation triggers ledger rollback before state is mutated.
            new_result = _remap_scan_result(result, remap)
            if state_path is not None and raw_store.verdicts:
                count = remap_saved_verdicts(raw_store, remap)
                if count > 0:
                    raw_store.save(state_path)
                    remapped = count
            result = new_result

        batch_res, _ = adapter._annotate_findings_batch_locked(
            result.findings,
            write=args.write,
            pre_loaded=(pre_entries, pre_errors, pre_options),
            post_commit=_after_bean_commit if args.write else None,
        )
    sys.stderr.write(_format_annotate_summary(batch_res, write=args.write, remapped=remapped))
    return result, resolved_target


def _collect_cli_sources(args: argparse.Namespace) -> list[tuple[Path | str, str]]:
    pos_targets = [str(t) for t in getattr(args, "targets", ())]
    extra_sources = [str(s) for s in getattr(args, "sources", ())]
    extra_formats = [str(f).lower() for f in getattr(args, "source_formats", ())]
    if extra_formats and len(extra_formats) != len(extra_sources):
        raise ConfigurationError(
            f"--source-format count ({len(extra_formats)}) must match --source count "
            f"({len(extra_sources)})"
        )
    for fmt_name in extra_formats:
        if fmt_name not in _VALID_FORMATS:
            raise ConfigurationError(f"Unsupported --source-format: {fmt_name!r}")

    specs: list[tuple[Path | str, str]] = []
    for raw in pos_targets:
        stripped = raw.strip()
        item: Path | str = stripped if "://" in stripped else _sanitize_cli_path(raw)
        specs.append((item, args.fmt))
    for idx, raw in enumerate(extra_sources):
        stripped = raw.strip()
        item = stripped if "://" in stripped else _sanitize_cli_path(raw)
        fmt_val = extra_formats[idx] if extra_formats else args.fmt
        specs.append((item, fmt_val))
    return specs


def _unique_beancount_targets(source_specs: Sequence[tuple[Path | str, str]]) -> list[Path]:
    bean_roots: set[Path] = set()
    bean_targets: list[Path] = []
    for item, raw_fmt in source_specs:
        if isinstance(item, Path) and is_beancount_target(item, raw_fmt):
            root = item.resolve().parent
            if root not in bean_roots:
                bean_roots.add(root)
                bean_targets.append(item)
    return bean_targets


def _load_sandbox_result(
    args: argparse.Namespace,
    cfg: SpendCombConfig,
    state_path: Path | None,
) -> ScanResult:
    if getattr(args, "targets", ()) or getattr(args, "sources", ()):
        raise ConfigurationError("--sandbox cannot be combined with targets or --source")
    if getattr(args, "source_formats", ()):
        raise ConfigurationError("--source-format cannot be used with --sandbox")
    if cfg.csv_preset is not None:
        raise ConfigurationError("--csv-preset cannot be used with --sandbox")
    if cfg.csv_rules is not None:
        raise ConfigurationError("--csv-rules cannot be used with --sandbox")
    txs, store, default_as_of = sandbox_dataset()
    if state_path is not None:
        store = StateStore.load(state_path)
    as_of = _parse_iso_or_today(args.as_of) if args.as_of else default_as_of
    return run_scan(txs, config=cfg, state=store, as_of_date=as_of)


def _resolve_html_beancount_target(
    source_specs: Sequence[tuple[Path | str, str]],
) -> tuple[Path | None, bool]:
    bean_files = [
        item
        for item, raw_fmt in source_specs
        if isinstance(item, Path) and is_beancount_target(item, raw_fmt)
    ]
    if not bean_files:
        return None, False
    unique_resolved = {p.resolve() for p in bean_files}
    if len(unique_resolved) > 1 or len(bean_files) != len(source_specs):
        return None, True
    target = bean_files[0]
    if not is_beancount_target(target, "auto"):
        return None, True
    return target, False


def _load_scan_result_with_targets(
    args: argparse.Namespace,
) -> tuple[ScanResult, Path | None, bool]:
    cfg, state_path = _resolve_scan_config(args)
    if args.sandbox:
        return _load_sandbox_result(args, cfg, state_path), None, False
    source_specs = _collect_cli_sources(args)
    if not source_specs:
        raise SpendCombError("Provide a target path/URL, --source, or pass --sandbox")
    csv_warnings: list[str] = []
    txs, removed_ids, overlap_report = load_sources(
        source_specs, config=cfg, csv_warnings_out=csv_warnings
    )
    for warning in dict.fromkeys(csv_warnings):
        sys.stderr.write(warning + "\n")
    if len(source_specs) > 1:
        sys.stderr.write(
            f"Collapsed {overlap_report.collapsed_count} overlapping row(s) "
            f"across {len(source_specs)} sources.\n"
        )
    store = StateStore.load(state_path) if state_path is not None else StateStore()
    for bean_target in _unique_beancount_targets(source_specs):
        store = _merge_beancount_store(store, bean_target, state_path)
    html_target, target_ambiguous = _resolve_html_beancount_target(source_specs)
    return (
        run_scan(
            txs,
            config=cfg,
            state=store,
            as_of_date=_parse_optional_iso(args.as_of),
            removed_ids=removed_ids,
        ),
        html_target,
        target_ambiguous,
    )


def _load_scan_result(args: argparse.Namespace) -> ScanResult:
    result, _, _ = _load_scan_result_with_targets(args)
    return result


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


def _resolve_notify_state_path(args: argparse.Namespace, state_path: Path | None) -> Path:
    if args.notify_state is not None:
        notify_state_path = _sanitize_cli_path(args.notify_state)
    elif state_path is not None:
        notify_state_path = _sanitize_cli_path(state_path.parent / "notify-state.yaml")
    else:
        notify_state_path = _sanitize_cli_path(Path("notify-state.yaml"))
    if state_path is not None:
        same_path = notify_state_path.resolve(strict=False) == state_path.resolve(strict=False)
        same_inode = (
            notify_state_path.exists()
            and state_path.exists()
            and os.path.samefile(notify_state_path, state_path)
        )
        if same_path or same_inode:
            raise ConfigurationError("--notify-state must not point to the same file as --state")
    return notify_state_path


def _select_notifiers(
    args: argparse.Namespace, cfg: SpendCombConfig
) -> list[tuple[str, NotifierConfig]]:
    raw_name = args.notify
    if raw_name is None:
        return []
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ConfigurationError("--notify must be a notifier name or 'all'")
    name = raw_name.strip()
    if not cfg.notifiers:
        raise ConfigurationError("No notifiers configured in spendcomb.yaml")
    if name == "all":
        return sorted(cfg.notifiers.items())
    if name not in cfg.notifiers:
        raise ConfigurationError(f"Unknown notifier {name!r}")
    return [(name, cfg.notifiers[name])]


def _require_env_value(name: str, env_name: str) -> str:
    val = os.environ.get(env_name)
    if not val or not val.strip():
        raise ConfigurationError(
            f"Notifier {name!r} requires environment variable {env_name} to be set"
        )
    return val


def _validate_notifier_url_syntax(name: str, ncfg: NotifierConfig, url: str) -> None:
    if any(ch in url for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in url):
        raise ConfigurationError(
            f"Notifier {name!r} URL contains invalid whitespace or control chars"
        )
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigurationError(f"Notifier {name!r} URL must be a valid http(s) URL")
    if ncfg.kind == "home_assistant" and ("?" in url or "#" in url):
        raise ConfigurationError(
            f"Notifier {name!r} Home Assistant URL must not contain query or fragment"
        )


def _resolve_notifier_env(
    selected: Sequence[tuple[str, NotifierConfig]],
    *,
    require_review_url: bool = True,
) -> dict[str, dict[str, str | None]]:
    resolved: dict[str, dict[str, str | None]] = {}
    for name, ncfg in selected:
        url = _require_env_value(name, ncfg.url_env).strip()
        _validate_notifier_url_syntax(name, ncfg, url)
        token = _require_env_value(name, ncfg.token_env) if ncfg.token_env is not None else None
        if token is not None and ("\r" in token or "\n" in token):
            raise ConfigurationError(
                f"Notifier {name!r} Home Assistant token must not contain newlines"
            )
        secret = _require_env_value(name, ncfg.secret_env) if ncfg.secret_env is not None else None
        action_secret = (
            _require_env_value(name, ncfg.action_secret_env)
            if ncfg.action_secret_env is not None
            else None
        )
        if action_secret is not None and any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in action_secret
        ):
            raise ConfigurationError(
                f"Notifier {name!r} action secret must not contain control characters"
            )
        review_url = (
            validate_review_url(
                _require_env_value(name, ncfg.review_url_env).strip(),
                context=f"Notifier {name!r} review_url",
            )
            if (require_review_url and ncfg.review_url_env is not None)
            else None
        )
        resolved[name] = {
            "url": url,
            "token": token,
            "secret": secret,
            "action_secret": action_secret,
            "review_url": review_url,
        }
    return resolved


def _prepare_notifications(
    args: argparse.Namespace,
) -> tuple[
    list[tuple[str, NotifierConfig]],
    Path | None,
    NotifyStateStore | None,
    dict[str, dict[str, str | None]],
    bool,
]:
    dry_run = bool(getattr(args, "dry_run_notify", False))
    notify_arg = getattr(args, "notify", None)
    if dry_run and notify_arg is None:
        raise ConfigurationError("--dry-run-notify requires --notify")
    if dry_run and (getattr(args, "write", False) or getattr(args, "html", None) is not None):
        raise ConfigurationError("--dry-run-notify cannot be combined with --write or --html")
    if notify_arg is None:
        return [], None, None, {}, False
    cfg, state_path = _resolve_scan_config(args)
    selected = _select_notifiers(args, cfg)
    notify_state_path = _resolve_notify_state_path(args, state_path)
    html_arg = getattr(args, "html", None)
    if html_arg is not None:
        html_path = _sanitize_cli_path(html_arg)
        if html_path.resolve(strict=False) == notify_state_path.resolve(strict=False):
            raise ConfigurationError("--html must not point to the same file as --notify-state")
    notify_store = NotifyStateStore.load(notify_state_path)
    env_map = {} if dry_run else _resolve_notifier_env(selected)
    return selected, notify_state_path, notify_store, env_map, cfg.allow_local_targets


def _build_notifier(
    ncfg: NotifierConfig,
    creds: Mapping[str, str | None],
    *,
    seen_keys: set[str],
    allow_local_targets: bool,
    notifier_name: str,
    pending_actions_out: list[PendingActionRecord] | None = None,
) -> WebhookNotifier | HomeAssistantNotifier:
    url = creds["url"] or ""
    if ncfg.kind == "webhook":
        return WebhookNotifier(
            url,
            secret=creds["secret"],
            allow_local_targets=allow_local_targets,
            min_severity=ncfg.min_severity,
            seen_fingerprints=seen_keys,
            timeout=ncfg.timeout,
        )
    return HomeAssistantNotifier(
        url,
        creds["token"] or "",
        service=ncfg.service,
        account_routing=ncfg.account_routing,
        allow_local_targets=allow_local_targets,
        min_severity=ncfg.min_severity,
        seen_fingerprints=seen_keys,
        timeout=ncfg.timeout,
        notifier_name=notifier_name,
        action_secret=creds.get("action_secret"),
        inbox_entity=ncfg.inbox_entity,
        review_url=creds.get("review_url"),
        pending_actions_out=pending_actions_out,
    )


def _write_dry_run_preview(
    name: str,
    batch: Sequence[tuple[str, Finding]],
    *,
    ncfg: NotifierConfig | None = None,
) -> None:
    if not batch:
        sys.stderr.write(f"Dry run [{name}]: would send 0 new alert(s).\n")
        return
    sys.stderr.write(f"Dry run [{name}]: would send {len(batch)} new alert(s):\n")
    resolve_fn = None
    verdicts_fn = None
    action_labels: Mapping[ActionVerdict, str] = {}
    actions_enabled = False
    if ncfg is not None and ncfg.kind == "home_assistant":
        from spendcomb.notifiers.home_assistant import (
            ACTION_LABELS,
            button_verdicts_for_finding,
            resolve_ha_service,
        )

        resolve_fn = resolve_ha_service
        verdicts_fn = button_verdicts_for_finding
        action_labels = ACTION_LABELS
        actions_enabled = bool(ncfg.action_secret_env and ncfg.inbox_entity)
    for key, finding in batch:
        svc_suffix = ""
        if resolve_fn is not None and verdicts_fn is not None and ncfg is not None:
            target = resolve_fn(
                finding,
                account_routing=ncfg.account_routing,
                default_service=ncfg.service,
            )
            svc_suffix = f" service={terminal_safe_text(target)}"
            verdicts = verdicts_fn(finding, target_service=target, actions_enabled=actions_enabled)
            if verdicts:
                labels = ",".join(action_labels[v] for v in verdicts)
                svc_suffix += f" actions=[{labels}]"
        sys.stderr.write(
            f"  - [{finding.severity.upper()}] {terminal_safe_text(finding.rule_id)} "
            f"{finding.amount} {terminal_safe_text(finding.currency)} "
            f"{finding.event_date.isoformat()} key={terminal_safe_text(key)}{svc_suffix}\n"
        )


def _persist_notify_state_safe(
    name: str,
    delivered_keys: Sequence[str],
    *,
    active_keys: set[str],
    as_of_date: datetime.date,
    notify_state_path: Path,
    quiet_only: bool = False,
    pending_actions: Sequence[PendingActionRecord] = (),
    utc_now: datetime.datetime | None = None,
) -> bool:
    try:
        with state_file_lock(notify_state_path):
            latest = NotifyStateStore.load(notify_state_path)
            before = dict(latest.notifiers.get(name, {}))
            pending_before = list(latest.pending_actions)
            if (
                quiet_only
                and not before
                and not pending_actions
                and (utc_now is None or not pending_before)
            ):
                return True
            if not quiet_only or name in latest.notifiers or delivered_keys:
                latest.record_delivered_and_prune(
                    name,
                    delivered_keys,
                    active_keys=active_keys,
                    as_of_date=as_of_date,
                )
            if pending_actions:
                latest.add_pending_actions(pending_actions, now=utc_now)
            elif utc_now is not None:
                latest.prune_pending(now=utc_now)
            pending_changed = latest.pending_actions != pending_before
            if not quiet_only or pending_changed or latest.notifiers.get(name, {}) != before:
                latest.save(notify_state_path)
    except (SpendCombError, OSError, ValueError):
        sys.stderr.write(f"Failed to record notify state for notifier {name!r}.\n")
        return False
    return True


def _deliver_single_notifier(
    name: str,
    ncfg: NotifierConfig,
    creds: Mapping[str, str | None],
    *,
    findings: Sequence[Finding],
    active_keys: set[str],
    as_of_date: datetime.date,
    notify_state_path: Path,
    notify_store: NotifyStateStore,
    allow_local_targets: bool,
) -> bool:
    seen = notify_store.seen_keys(name)
    batch = filter_new_findings(findings, min_severity=ncfg.min_severity, seen_fingerprints=seen)
    if not batch:
        has_ha_pending = ncfg.kind == "home_assistant" and bool(notify_store.pending_actions)
        if notify_store.notifiers.get(name) or has_ha_pending:
            return _persist_notify_state_safe(
                name,
                (),
                active_keys=active_keys,
                as_of_date=as_of_date,
                notify_state_path=notify_state_path,
                quiet_only=True,
                utc_now=datetime.datetime.now(datetime.UTC) if has_ha_pending else None,
            )
        return True
    pending_out: list[PendingActionRecord] = []
    try:
        notifier = _build_notifier(
            ncfg,
            creds,
            seen_keys=seen,
            allow_local_targets=allow_local_targets,
            notifier_name=name,
            pending_actions_out=pending_out,
        )
        delivered_keys, ok = notifier.deliver(findings)
    except (SpendCombError, OSError, ValueError):
        sys.stderr.write(f"Notification delivery failed for notifier {name!r}.\n")
        return False
    saved = True
    if delivered_keys or pending_out:
        need_prune = bool(
            pending_out or (ncfg.kind == "home_assistant" and notify_store.pending_actions)
        )
        saved = _persist_notify_state_safe(
            name,
            delivered_keys,
            active_keys=active_keys,
            as_of_date=as_of_date,
            notify_state_path=notify_state_path,
            pending_actions=pending_out,
            utc_now=datetime.datetime.now(datetime.UTC) if need_prune else None,
        )
    if not ok:
        sys.stderr.write(f"Notification delivery failed for notifier {name!r}.\n")
        return False
    if not saved:
        return False
    sys.stderr.write(f"Sent {len(delivered_keys)} alert(s) via notifier {name!r}.\n")
    return True


def _dispatch_notifications(
    args: argparse.Namespace,
    result: ScanResult,
    filtered_findings: Sequence[Finding],
    prepared: tuple[
        list[tuple[str, NotifierConfig]],
        Path | None,
        NotifyStateStore | None,
        dict[str, dict[str, str | None]],
        bool,
    ],
) -> bool:
    selected, notify_state_path, notify_store, env_map, allow_local_targets = prepared
    if not selected or notify_state_path is None or notify_store is None:
        return True
    if getattr(args, "dry_run_notify", False):
        for name, ncfg in selected:
            batch = filter_new_findings(
                filtered_findings,
                min_severity=ncfg.min_severity,
                seen_fingerprints=notify_store.seen_keys(name),
            )
            _write_dry_run_preview(name, batch, ncfg=ncfg)
        return True
    active_keys = {f.alert_key for f in result.findings if f.alert_key}
    all_ok = True
    for name, ncfg in selected:
        ok = _deliver_single_notifier(
            name,
            ncfg,
            env_map[name],
            findings=filtered_findings,
            active_keys=active_keys,
            as_of_date=result.as_of_date,
            notify_state_path=notify_state_path,
            notify_store=notify_store,
            allow_local_targets=allow_local_targets,
        )
        if not ok:
            all_ok = False
    return all_ok


def _emit_scan_command(
    args: argparse.Namespace,
    result: ScanResult,
    *,
    html_target_path: Path | None = None,
    beancount_target_ambiguous: bool = False,
    notify_prepared: tuple[
        list[tuple[str, NotifierConfig]],
        Path | None,
        NotifyStateStore | None,
        dict[str, dict[str, str | None]],
        bool,
    ]
    | None = None,
) -> int:
    state_path = _sanitize_cli_path(args.state) if args.state is not None else None
    findings = _filter_findings(args, result)
    filtered_result = replace(result, findings=tuple(findings))
    if args.html is not None:
        write_html_report(
            filtered_result,
            _sanitize_cli_path(args.html),
            state_path=state_path,
            target_path=html_target_path,
            beancount_target_ambiguous=beancount_target_ambiguous,
        )
    if args.as_json:
        payload = scan_result_to_dict(filtered_result, state_path=state_path)
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        _write_text_output(args, filtered_result, findings)
    if notify_prepared is not None and not _dispatch_notifications(
        args, result, findings, notify_prepared
    ):
        return 1
    if args.fail_on_high and any(f.severity == "high" for f in findings):
        return 2
    return 0


def _parse_positive_finite_decimal(raw: object, flag: str) -> Decimal:
    try:
        dec = Decimal(str(raw))
    except InvalidOperation as exc:
        raise ConfigurationError(f"{flag} must be a valid decimal, got {raw!r}") from exc
    if not dec.is_finite() or dec <= Decimal("0"):
        raise ConfigurationError(f"{flag} must be a finite positive decimal, got {raw!r}")
    return dec


def _ensure_canceled_rule(
    store: StateStore,
    args: argparse.Namespace,
    *,
    slug: str,
    canceled_at: datetime.date,
    safe_target: Path | None,
    cfg: SpendCombConfig,
) -> None:
    expected: Decimal | None = None
    if args.expected_amount is not None:
        expected = _parse_positive_finite_decimal(args.expected_amount, "--expected-amount")
    if slug in store.subscriptions:
        validate_rule_owner(store.subscriptions[slug], account=args.account, currency=args.currency)
        return
    matched_tx = None
    if safe_target is not None:
        csv_preset = getattr(args, "csv_preset", None)
        raw_rules = getattr(args, "csv_rules", None)
        csv_rules = _sanitize_cli_path(raw_rules) if raw_rules is not None else None
        eff_preset = csv_preset if csv_preset is not None else cfg.csv_preset
        eff_rules = csv_rules if csv_rules is not None else cfg.csv_rules
        if eff_preset is not None and eff_rules is not None:
            raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
        cfg = replace(cfg, csv_preset=eff_preset, csv_rules=eff_rules)
        _, txs = load_transactions_auto(safe_target, fmt=args.fmt, config=cfg)
        fp_match = None
        for tx in txs:
            acct = normalize_account(tx.account, cfg.account_aliases)
            if tx.tx_id == args.tx_id:
                # The transaction named by --tx-id is the annotated subject; it wins.
                matched_tx = replace(tx, account=acct)
                break
            if args.fingerprint and fp_match is None:
                mkey = normalize_merchant(tx.payee, tx.narration, cfg.merchant_aliases)
                fp = tx_fingerprint(acct, tx.currency, tx.posted_date, tx.amount, mkey)
                if fp == args.fingerprint:
                    fp_match = replace(tx, account=acct)
        if matched_tx is None:
            matched_tx = fp_match
    if expected is None and matched_tx is not None and abs(matched_tx.amount) > Decimal("0"):
        expected = abs(matched_tx.amount)
    if expected is None:
        raise ConfigurationError(
            f"Subscription rule {slug!r} does not exist in state.yaml; pass "
            "--expected-amount or a matching --target transaction to create it."
        )
    account = args.account or (
        matched_tx.account if matched_tx is not None else "Liabilities:Default"
    )
    currency = (args.currency or (matched_tx.currency if matched_tx is not None else "USD")).upper()
    if args.merchant_key:
        try:
            re.compile(args.merchant_key, re.IGNORECASE)
        except re.error as exc:
            raise ConfigurationError(
                f"--merchant-key is not a valid regex: {args.merchant_key!r}"
            ) from exc
        merchant_match = args.merchant_key
    else:
        derived_key = (
            normalize_merchant(matched_tx.payee, matched_tx.narration, cfg.merchant_aliases)
            if matched_tx is not None
            else slug
        )
        merchant_match = re.escape(derived_key)
    ensure_canceled_subscription_rule(
        store,
        slug=slug,
        canceled_at=canceled_at,
        expected_amount=expected,
        account=account,
        currency=currency,
        merchant_match=merchant_match,
        cadence=cast(CadenceType, args.cadence),
        owner_account=args.account,
        owner_currency=args.currency,
    )


def _format_ledger_summary_part(res: PatchImportResult) -> str | None:
    bean_parts: list[str] = []
    if res.bean_annotated:
        verb = "annotated" if res.written else "would annotate"
        bean_parts.append(f"{verb} {res.bean_annotated} transaction(s)")
    if res.subs_bean_edits:
        verb = "edited" if res.written else "would edit"
        bean_parts.append(f"{verb} {res.subs_bean_edits} subscriptions.bean rule(s)")
    if res.subs_bean_appends:
        verb = "appended" if res.written else "would append"
        bean_parts.append(f"{verb} {res.subs_bean_appends} subscriptions.bean rule(s)")
    if res.bean_skipped_multiline:
        bean_parts.append(f"{res.bean_skipped_multiline} skipped (multiline header)")
    if res.remapped_verdict_ids:
        bean_parts.append(f"{res.remapped_verdict_ids} verdict ID(s) remapped")
    return ("  ledger: " + ", ".join(bean_parts)) if bean_parts else None


def _format_verdict_import_summary(res: PatchImportResult) -> str:
    header = (
        f"Applied verdict patch ({len(res.verdict_summaries)} verdict(s), "
        f"{len(res.refund_summaries)} refund(s))."
        if res.written
        else f"Dry run: {len(res.verdict_summaries)} verdict(s), "
        f"{len(res.refund_summaries)} refund(s) (pass --write to apply)."
    )
    lines = [header]
    verdict_counts: dict[str, dict[str, int]] = {}
    for item in res.verdict_summaries:
        bucket = verdict_counts.setdefault(item.detail, {"new": 0, "changed": 0, "unchanged": 0})
        bucket[item.status] += 1
    for vtype in sorted(verdict_counts):
        c = verdict_counts[vtype]
        lines.append(
            f"  verdict {vtype}: {c['new']} new, {c['changed']} changed, {c['unchanged']} unchanged"
        )
    for item in res.verdict_summaries:
        stale_tag = " [stale]" if item.stale else ""
        lines.append(
            f"  - verdict {terminal_safe_text(item.identifier)} -> {item.detail} "
            f"({item.status}){stale_tag}"
        )
    refund_counts = {"new": 0, "changed": 0, "unchanged": 0}
    for item in res.refund_summaries:
        refund_counts[item.status] += 1
    if res.refund_summaries:
        lines.append(
            f"  refunds: {refund_counts['new']} new, {refund_counts['changed']} changed, "
            f"{refund_counts['unchanged']} unchanged"
        )
    for item in res.refund_summaries:
        stale_tag = " [stale]" if item.stale else ""
        lines.append(
            f"  - refund {terminal_safe_text(item.identifier)} -> "
            f"{terminal_safe_text(item.detail)} ({item.status}){stale_tag}"
        )
    ledger_line = _format_ledger_summary_part(res)
    if ledger_line is not None:
        lines.append(ledger_line)
    return "\n".join(lines) + "\n"


def _coerce_source_item(raw: str) -> Path | str:
    stripped = raw.strip()
    return stripped if "://" in stripped else _sanitize_cli_path(raw)


def _resolve_import_sources(
    args: argparse.Namespace,
) -> tuple[list[tuple[Path | str, str]], Path | None]:
    raw_target = getattr(args, "target", None)
    extra_sources = [str(s) for s in getattr(args, "sources", ())]
    extra_formats = [str(f).lower() for f in getattr(args, "source_formats", ())]
    if extra_formats and len(extra_formats) != len(extra_sources):
        raise ConfigurationError(
            f"--source-format count ({len(extra_formats)}) must match --source count "
            f"({len(extra_sources)})"
        )
    for fmt_name in extra_formats:
        if fmt_name not in _VALID_FORMATS:
            raise ConfigurationError(f"Unsupported --source-format: {fmt_name!r}")

    source_specs: list[tuple[Path | str, str]] = []
    bean_target: Path | None = None
    if raw_target is not None:
        target_item = _coerce_source_item(str(raw_target))
        source_specs.append((target_item, args.fmt))
        if isinstance(target_item, Path) and is_beancount_target(target_item, args.fmt):
            bean_target = target_item

    for idx, raw in enumerate(extra_sources):
        item = _coerce_source_item(raw)
        # Default extra --source format to "auto" so --format (which applies to --target)
        # does not misparse secondary sources.
        fmt_val = extra_formats[idx] if extra_formats else "auto"
        if fmt_val == "beancount" or (
            isinstance(item, Path) and is_beancount_target(item, fmt_val)
        ):
            raise ConfigurationError(
                "Beancount files are not allowed via --source; pass the ledger via --target"
            )
        source_specs.append((item, fmt_val))
    return source_specs, bean_target


def _build_import_config(
    args: argparse.Namespace,
    *,
    has_sources: bool,
) -> SpendCombConfig:
    cfg = load_config(_sanitize_cli_path(args.config) if args.config is not None else None)
    raw_preset = getattr(args, "csv_preset", None)
    raw_rules = getattr(args, "csv_rules", None)
    safe_rules = _sanitize_cli_path(raw_rules) if raw_rules is not None else None
    if not has_sources and (raw_preset is not None or safe_rules is not None):
        raise ConfigurationError("--csv-preset/--csv-rules require --target or --source")
    eff_preset = raw_preset if raw_preset is not None else cfg.csv_preset
    eff_rules = safe_rules if safe_rules is not None else cfg.csv_rules
    if eff_preset is not None and eff_rules is not None:
        raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
    sign_arg = getattr(args, "csv_amount_sign", None)
    return replace(
        cfg,
        csv_preset=eff_preset,
        csv_rules=eff_rules,
        csv_amount_sign=sign_arg if sign_arg is not None else cfg.csv_amount_sign,
        csv_amount_sign_overridden=(
            True if sign_arg is not None else cfg.csv_amount_sign_overridden
        ),
    )


def _load_import_transactions(
    source_specs: Sequence[tuple[Path | str, str]],
    bean_target: Path | None,
    state_path: Path,
    cfg: SpendCombConfig,
) -> tuple[list[Transaction], dict[str, SubscriptionRule]]:
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

    if not source_specs:
        return [], {}
    csv_warnings: list[str] = []
    txs, removed_ids, _ = load_sources(source_specs, config=cfg, csv_warnings_out=csv_warnings)
    for warning in dict.fromkeys(csv_warnings):
        sys.stderr.write(warning + "\n")
    reconciled = reconcile_transactions(
        txs,
        removed_ids=removed_ids,
        pending_window_days=cfg.pending_match_window_days,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    bean_rules: dict[str, SubscriptionRule] = {}
    if bean_target is not None:
        ledger_root = bean_target.resolve().parent
        bean_directives = load_user_subscription_directives(ledger_root)
        bean_rules = {d.rule.slug: d.rule for d in bean_directives}
        # Fail fast on state/subscriptions.bean conflicts before planning.
        if state_path.exists():
            merge_subscription_rules(
                StateStore.load(state_path),
                bean_directives,
                state_label=relative_state_label(state_path, ledger_root),
            )
    return list(reconciled.transactions), bean_rules


def _load_extra_source_batches(
    source_specs: Sequence[tuple[Path | str, str]],
    cfg: SpendCombConfig,
    *,
    validate_csv_when_beancount: bool = False,
) -> tuple[list[tuple[str, Sequence[Transaction]]], frozenset[str]]:
    from spendcomb.adapters import (
        _load_source_batches,
        _resolve_source_specs,
        _validate_csv_options,
    )

    if not source_specs:
        if validate_csv_when_beancount:
            _validate_csv_options("beancount", cfg)
        return [], frozenset()
    resolved = _resolve_source_specs(source_specs)
    if validate_csv_when_beancount and not any(fmt == "csv" for _, fmt, _ in resolved):
        _validate_csv_options(resolved[0][1], cfg)
    csv_warnings: list[str] = []
    batches, removed = _load_source_batches(resolved, cfg, csv_warnings)
    for warning in dict.fromkeys(csv_warnings):
        sys.stderr.write(warning + "\n")
    return batches, removed


def _handle_verdict_import(args: argparse.Namespace) -> int:
    patch_path = _sanitize_cli_path(args.patch)
    state_path = _sanitize_cli_path(args.state)
    source_specs, bean_target = _resolve_import_sources(args)
    cfg = _build_import_config(args, has_sources=bool(source_specs))
    if not source_specs and not args.allow_stale:
        raise ConfigurationError(
            "Provide --target or --source to verify patch fingerprints, "
            "or pass --allow-stale to accept rows without transaction verification"
        )
    patch = parse_verdict_patch(patch_path)
    if bean_target is not None:
        extra_specs = source_specs[1:]
        extra_batches, extra_removed = _load_extra_source_batches(
            extra_specs, cfg, validate_csv_when_beancount=True
        )
        res = apply_beancount_verdict_patch(
            patch,
            target_path=bean_target,
            state_path=state_path,
            cfg=cfg,
            extra_batches=extra_batches,
            extra_removed=extra_removed,
            allow_stale=bool(args.allow_stale),
            write=bool(args.write),
        )
        sys.stdout.write(_format_verdict_import_summary(res))
        return 0

    reconciled_txs, bean_rules = _load_import_transactions(source_specs, None, state_path, cfg)

    def _match_fn(raw_store: StateStore) -> MatchedPatch:
        if not source_specs:
            return MatchedPatch(
                verdict_matches=(None,) * len(patch.verdicts),
                refund_matches=(None,) * len(patch.refunds),
                stale=(),
                ambiguous=(),
            )
        subs = list(raw_store.subscriptions.values()) + [
            r for slug, r in bean_rules.items() if slug not in raw_store.subscriptions
        ]
        # Pass account_aliases=None: reconciled_txs already applied account_aliases once.
        return match_patch_rows(
            patch,
            reconciled_txs,
            account_aliases=None,
            merchant_aliases=cfg.merchant_aliases,
            subscriptions=subs,
        )

    res = plan_and_apply_verdict_patch(
        patch,
        state_path=state_path,
        cfg=cfg,
        match_fn=_match_fn,
        bean_rules=bean_rules,
        allow_stale=bool(args.allow_stale),
        write=bool(args.write),
    )
    sys.stdout.write(_format_verdict_import_summary(res))
    return 0


def _handle_verdict(args: argparse.Namespace) -> int:
    if args.verdict_cmd == "import":
        return _handle_verdict_import(args)
    if not args.write:
        sys.stderr.write(
            f"Refusing to mutate state without --write "
            f"(would set {args.tx_id} -> {args.verdict}).\n"
        )
        return 1
    state_path = _sanitize_cli_path(args.state)
    safe_target = _sanitize_cli_path(args.target) if args.target is not None else None
    cfg = load_config(_sanitize_cli_path(args.config) if args.config is not None else None)
    raw_preset = getattr(args, "csv_preset", None)
    raw_rules = getattr(args, "csv_rules", None)
    safe_rules = _sanitize_cli_path(raw_rules) if raw_rules is not None else None
    eff_preset = raw_preset if raw_preset is not None else cfg.csv_preset
    eff_rules = safe_rules if safe_rules is not None else cfg.csv_rules
    if eff_preset is not None and eff_rules is not None:
        raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
    if (raw_preset is not None or safe_rules is not None) and safe_target is None:
        raise ConfigurationError("--csv-preset/--csv-rules on verdict set require --target")
    if safe_target is not None and (raw_preset is not None or safe_rules is not None):
        target_fmt = detect_format(safe_target) if args.fmt == "auto" else args.fmt.lower()
        if target_fmt != "csv":
            raise ConfigurationError(
                f"--csv-preset/--csv-rules are only valid for CSV targets, got {target_fmt!r}"
            )
    reviewed_at = _parse_iso_or_today(args.reviewed_at)
    canceled_at = _parse_optional_iso(args.canceled_at) or reviewed_at
    fp = args.fingerprint or tx_fingerprint("unknown", "USD", reviewed_at, Decimal("0"), args.tx_id)
    slug = args.subscription_slug

    def _ensure_cb(target_store: StateStore, s: str, eff_canceled: datetime.date) -> None:
        _ensure_canceled_rule(
            target_store,
            args,
            slug=s,
            canceled_at=eff_canceled,
            safe_target=safe_target,
            cfg=cfg,
        )

    res = persist_verdict_mutation(
        tx_id=args.tx_id,
        verdict=cast(VerdictType, args.verdict),
        reviewed_at=reviewed_at,
        canceled_at=canceled_at if args.verdict == "cancel" else None,
        fingerprint=fp,
        merchant_key=args.merchant_key,
        subscription_slug=slug,
        note=args.note,
        state_path=state_path,
        cfg=cfg,
        target_path=safe_target,
        fmt=args.fmt,
        write_beancount=safe_target is not None,
        resolve_from_ledger=False,
        ensure_new_rule=_ensure_cb if (args.verdict == "cancel" and slug is not None) else None,
    )
    bean_note = ""
    if is_beancount_target(safe_target, args.fmt):
        if res.beancount_updated or res.subs_bean_updated:
            bean_note = " (beancount updated)"
        else:
            bean_note = " (beancount unchanged; stored in state.yaml only)"
    sys.stdout.write(
        f"Recorded verdict {args.verdict} for {res.tx_id} in {args.state}{bean_note}.\n"
    )
    return 0


def _handle_refund(args: argparse.Namespace) -> int:
    if not args.write:
        sys.stderr.write(
            f"Refusing to mutate state without --write (refund {args.refund_cmd} {args.slug}).\n"
        )
        return 1
    state_path = _sanitize_cli_path(args.state)
    safe_target = (
        _sanitize_cli_path(args.target) if getattr(args, "target", None) is not None else None
    )
    if safe_target is not None and not is_beancount_target(safe_target, "auto"):
        raise ConfigurationError(
            f"--target on refund {args.refund_cmd} must be a Beancount file, got {safe_target.name}"
        )
    cfg_arg = getattr(args, "config", None)
    cfg = load_config(_sanitize_cli_path(cfg_arg) if cfg_arg is not None else None)
    if args.refund_cmd == "set":
        expected = _parse_positive_finite_decimal(args.expected_amount, "--expected-amount")
        due_by = datetime.date.fromisoformat(validate_iso_date(args.due_by))
        res = persist_refund_mutation(
            action="set",
            slug=args.slug,
            state_path=state_path,
            cfg=cfg,
            target_path=safe_target,
            write_beancount=safe_target is not None,
            expected_refund=expected,
            refund_due_by=due_by,
            requested_at=_parse_optional_iso(args.requested_at),
            account=args.account or "Liabilities:Default",
            currency=args.currency or "USD",
            cadence=cast(CadenceType, args.cadence),
            merchant_match=args.merchant_match,
            merchant_match_explicit=args.merchant_match is not None,
            owner_account=args.account,
            owner_currency=args.currency,
        )
        sys.stdout.write(
            f"Set expected refund {expected} due {due_by} for {args.slug} ({res.destination}).\n"
        )
        return 0

    cleared_at = _parse_iso_or_today(args.cleared_at)
    res = persist_refund_mutation(
        action="clear",
        slug=args.slug,
        state_path=state_path,
        cfg=cfg,
        target_path=safe_target,
        write_beancount=safe_target is not None,
        cleared_at=cleared_at,
    )
    sys.stdout.write(
        f"Cleared expected refund for {args.slug} as of {cleared_at} ({res.destination}).\n"
    )
    return 0


def _handle_ha_sync(args: argparse.Namespace) -> int:
    from spendcomb.ha_sync import (
        HomeAssistantTodoClient,
        SyncScanSnapshot,
        select_inbox_notifier,
        sync_home_assistant_inbox,
    )

    cfg, state_path = _resolve_scan_config(args)
    cfg = replace(cfg, lookback_days=None, active_only=False)
    if state_path is None:
        state_path = _sanitize_cli_path(Path("state.yaml"))
    notify_state_path = _resolve_notify_state_path(args, state_path)
    notifier_name, ncfg = select_inbox_notifier(cfg, getattr(args, "notifier", None))
    assert ncfg.inbox_entity is not None
    creds = _resolve_notifier_env([(notifier_name, ncfg)], require_review_url=False)[notifier_name]
    url = creds["url"] or ""
    token = creds["token"] or ""
    action_secret = creds["action_secret"] or ""

    if args.sandbox:
        if getattr(args, "targets", ()) or getattr(args, "sources", ()):
            raise ConfigurationError("--sandbox cannot be combined with targets or --source")
        if getattr(args, "source_formats", ()):
            raise ConfigurationError("--source-format cannot be used with --sandbox")
        if cfg.csv_preset is not None:
            raise ConfigurationError("--csv-preset cannot be used with --sandbox")
        if cfg.csv_rules is not None:
            raise ConfigurationError("--csv-rules cannot be used with --sandbox")
        bean_target: Path | None = None
        source_specs: list[tuple[Path | str, str]] = []
    else:
        source_specs = _collect_cli_sources(args)
        if not source_specs:
            raise SpendCombError("Provide a target path/URL, --source, or pass --sandbox")
        bean_targets = _unique_beancount_targets(source_specs)
        if (
            len(bean_targets) > 1
            or len(
                {
                    item.resolve()
                    for item, raw_fmt in source_specs
                    if isinstance(item, Path) and is_beancount_target(item, raw_fmt)
                }
            )
            > 1
        ):
            raise ConfigurationError("Pass at most one Beancount main file to ha-sync")
        bean_target = bean_targets[0] if bean_targets else None

    def _load_snapshot() -> SyncScanSnapshot:
        if args.sandbox:
            if getattr(args, "targets", ()) or getattr(args, "sources", ()):
                raise ConfigurationError("--sandbox cannot be combined with targets or --source")
            txs_sb, store_sb, default_as_of = sandbox_dataset()
            if state_path.exists():
                store_sb = StateStore.load(state_path)
            res_sb = run_scan(txs_sb, config=cfg, state=store_sb, as_of_date=default_as_of)
            reconciled_sb = reconcile_transactions(
                txs_sb,
                pending_window_days=cfg.pending_match_window_days,
                account_aliases=cfg.account_aliases,
                merchant_aliases=cfg.merchant_aliases,
            )
            return SyncScanSnapshot(
                transactions=reconciled_sb.transactions,
                findings=res_sb.findings,
                rules=tuple(store_sb.subscriptions.values()),
            )
        csv_warnings: list[str] = []
        txs, removed_ids, _ = load_sources(source_specs, config=cfg, csv_warnings_out=csv_warnings)
        store = StateStore.load(state_path)
        for bt in _unique_beancount_targets(source_specs):
            store = _merge_beancount_store(store, bt, state_path)
        res = run_scan(txs, config=cfg, state=store, removed_ids=removed_ids)
        reconciled = reconcile_transactions(
            txs,
            removed_ids=removed_ids,
            pending_window_days=cfg.pending_match_window_days,
            account_aliases=cfg.account_aliases,
            merchant_aliases=cfg.merchant_aliases,
        )
        return SyncScanSnapshot(
            transactions=reconciled.transactions,
            findings=res.findings,
            rules=tuple(store.subscriptions.values()),
        )

    client = HomeAssistantTodoClient(
        url,
        token,
        allow_local_targets=cfg.allow_local_targets,
        timeout=ncfg.timeout,
    )
    report = sync_home_assistant_inbox(
        notifier_name=notifier_name,
        inbox_entity=ncfg.inbox_entity,
        action_secret=action_secret,
        client=client,
        load_snapshot=_load_snapshot,
        state_path=state_path,
        notify_state_path=notify_state_path,
        cfg=cfg,
        bean_target=bean_target,
        write=bool(args.write),
        emit_stdout=lambda msg: sys.stdout.write(msg),
        emit_stderr=lambda msg: sys.stderr.write(msg),
    )
    mode = "Dry run" if report.dry_run else "Applied"
    sys.stderr.write(
        f"ha-sync ({mode}): recorded={report.recorded} expired={report.expired} "
        f"already_used={report.already_used} unknown={report.unknown} "
        f"deferred={report.deferred} failed={report.failed}.\n"
    )
    return 1 if report.failed > 0 else 0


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
        if args.command == "ha-sync":
            return _handle_ha_sync(args)
        html_target: Path | None = None
        target_ambiguous = False
        if args.command == "scan" and getattr(args, "annotate_ledger", False):
            notify_prepared = _prepare_notifications(args)
            result, ann_target = _run_scan_and_annotate(args)
            if is_beancount_target(ann_target, "auto"):
                html_target = ann_target
            else:
                target_ambiguous = True
        elif args.command == "scan" and getattr(args, "write", False):
            raise ConfigurationError("--write on scan requires --annotate-ledger")
        else:
            notify_prepared = _prepare_notifications(args)
            result, html_target, target_ambiguous = _load_scan_result_with_targets(args)
        return _emit_scan_command(
            args,
            result,
            html_target_path=html_target,
            beancount_target_ambiguous=target_ambiguous,
            notify_prepared=notify_prepared,
        )
    except (
        SpendCombError,
        OSError,
        ValueError,
        InvalidOperation,
        json.JSONDecodeError,
        yaml.YAMLError,
    ) as exc:
        sys.stderr.write(f"Error: {terminal_safe_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
