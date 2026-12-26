"""Optional Model Context Protocol server for SpendComb (requires spendcomb[mcp])."""

from __future__ import annotations

import argparse
import datetime
import fcntl
import importlib
import logging
import os
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from spendcomb import __version__
from spendcomb._safe_io import PinnedDir
from spendcomb.adapters import load_transactions_bundle
from spendcomb.beancount_mutations import (
    is_beancount_target,
    persist_verdict_mutation,
    state_file_lock,
)
from spendcomb.cli import _sanitize_cli_path
from spendcomb.config import SpendCombConfig, load_config
from spendcomb.detectors.creep import _merchant_matches
from spendcomb.engine import run_scan
from spendcomb.exceptions import (
    AmbiguousTransactionError,
    BeanWriteDisabledError,
    ConfigurationError,
    LedgerRollbackError,
    SpendCombError,
    SubscriptionConflictError,
    TransactionNotFoundError,
)
from spendcomb.models import ScanResult, Transaction, VerdictType
from spendcomb.sandbox import sandbox_dataset
from spendcomb.sanitizers import validate_iso_date
from spendcomb.state import (
    StateStore,
    merge_subscription_rules,
    relative_state_label,
    resolve_target_transaction,
)
from spendcomb.ui.html_report import DISCLAIMER, scan_result_to_dict

logger = logging.getLogger(__name__)
_VALID_VERDICTS = frozenset({"legit", "cancel", "fraud", "ignore"})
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
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _env_read_only() -> bool:
    return os.environ.get("SPENDCOMB_READ_ONLY", "").strip().lower() in ("1", "true", "yes")


def _env_sandbox() -> bool:
    return os.environ.get("SPENDCOMB_SANDBOX", "").strip().lower() in ("1", "true", "yes")


@contextmanager
def _state_lock(state_path: Path) -> Iterator[None]:
    lock_name = f".{state_path.name}.lock"
    with PinnedDir(state_path.parent, create=True) as pdir:
        if pdir.fd is not None:
            fd = os.open(
                lock_name,
                os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC,
                0o600,
                dir_fd=pdir.fd,
            )
        else:
            fd = os.open(
                str(state_path.parent / lock_name),
                os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC,
                0o600,
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _import_mcp_server_class() -> Any:
    try:
        from mcp.server.mcpserver import MCPServer

        return MCPServer
    except ImportError:
        pass
    try:
        mod = importlib.import_module("mcp.server.fastmcp")
        return mod.FastMCP
    except (ImportError, AttributeError) as exc:
        raise ConfigurationError(
            "MCP extra not installed. Install with: pip install 'spendcomb[mcp]'"
        ) from exc


def _match_sub_slug(
    store: StateStore,
    tx: Transaction | None,
    mkey: str | None,
    account_aliases: dict[str, str],
) -> str | None:
    if tx is None or not mkey:
        return None
    canonical_acct = account_aliases.get(tx.account, tx.account)
    for sub in store.subscriptions.values():
        if (
            sub.account == canonical_acct
            and sub.currency == tx.currency
            and _merchant_matches(sub.merchant_match, mkey)
        ):
            return sub.slug
    return None


def _load_runtime_data(
    *,
    sandbox: bool,
    target_path: Path | None,
    fmt: str,
    config_path: Path | None,
    state_path: Path | None,
    as_of: str | None,
    merge_bean_rules: bool = True,
) -> tuple[list[Transaction], StateStore, SpendCombConfig, datetime.date, frozenset[str]]:
    cfg = load_config(config_path)
    if sandbox:
        txs, default_store, default_as_of = sandbox_dataset()
        store = StateStore.load(state_path) if state_path and state_path.exists() else default_store
        effective_date = (
            datetime.date.fromisoformat(validate_iso_date(as_of)) if as_of else default_as_of
        )
        return txs, store, cfg, effective_date, frozenset()
    if target_path is None:
        raise ConfigurationError("Provide --target or pass --sandbox")
    resolved_fmt, txs, removed_ids = load_transactions_bundle(target_path, fmt=fmt, config=cfg)
    store = StateStore.load(state_path) if state_path is not None else StateStore()
    if merge_bean_rules and resolved_fmt == "beancount":
        from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

        ledger_root = target_path.resolve().parent
        bean_directives = load_user_subscription_directives(ledger_root)
        store = merge_subscription_rules(
            store,
            bean_directives,
            state_label=relative_state_label(state_path, ledger_root),
        )
    effective_date = (
        datetime.date.fromisoformat(validate_iso_date(as_of)) if as_of else datetime.date.today()
    )
    return txs, store, cfg, effective_date, removed_ids


def _safe_scan(
    *,
    sandbox: bool,
    target_path: Path | None,
    fmt: str,
    config_path: Path | None,
    state_path: Path | None,
    as_of: str | None,
    lookback_days: int | None = None,
    active_only: bool = False,
) -> ScanResult:
    txs, store, cfg, effective_date, removed_ids = _load_runtime_data(
        sandbox=sandbox,
        target_path=target_path,
        fmt=fmt,
        config_path=config_path,
        state_path=state_path,
        as_of=as_of,
    )
    if lookback_days is not None and lookback_days < 0:
        raise ConfigurationError("lookback_days must be >= 0")
    if lookback_days is not None or active_only:
        cfg = replace(
            cfg,
            lookback_days=lookback_days if lookback_days is not None else cfg.lookback_days,
            active_only=True if active_only else cfg.active_only,
        )
    return run_scan(
        txs, config=cfg, state=store, as_of_date=effective_date, removed_ids=removed_ids
    )


def _restore_mcp_state(state_path: Path, prior_state_bytes: bytes | None) -> None:
    if prior_state_bytes is None:
        if state_path.exists():
            with PinnedDir(state_path.parent) as pdir:
                if pdir.fd is not None:
                    os.unlink(state_path.name, dir_fd=pdir.fd)
                else:
                    state_path.unlink(missing_ok=True)
        return
    with PinnedDir(state_path.parent) as pdir:
        pdir.write_atomic(
            state_path.name,
            lambda h: h.write(prior_state_bytes.decode("utf-8")),
            mode=0o600,
        )


def _persist_verdict(
    *,
    tx_id: str,
    verdict: str,
    note: str,
    fingerprint: str,
    subscription_slug: str | None,
    merchant_key: str | None,
    reviewed_at_raw: str | None,
    sandbox: bool,
    target_path: Path | None,
    fmt: str,
    config_path: Path | None,
    state_path: Path,
) -> dict[str, Any]:
    reviewed_at = (
        datetime.date.fromisoformat(validate_iso_date(reviewed_at_raw))
        if reviewed_at_raw
        else datetime.date.today()
    )
    fmt_lower = fmt.lower()
    will_write_bean = (
        not sandbox
        and target_path is not None
        and (
            fmt_lower == "beancount"
            or (fmt_lower == "auto" and target_path.suffix.lower() in (".bean", ".beancount"))
        )
    )
    cfg = load_config(config_path)
    effective_target = None if sandbox else target_path
    if not sandbox and is_beancount_target(effective_target, fmt):
        res = persist_verdict_mutation(
            tx_id=tx_id,
            verdict=cast(VerdictType, verdict),
            reviewed_at=reviewed_at,
            fingerprint=fingerprint.strip(),
            merchant_key=merchant_key,
            subscription_slug=subscription_slug,
            note=note,
            state_path=state_path,
            cfg=cfg,
            target_path=effective_target,
            fmt=fmt,
            write_beancount=will_write_bean,
            resolve_from_ledger=True,
        )
        return {
            "ok": True,
            "tx_id": res.tx_id,
            "verdict": verdict,
            "beancount_updated": res.beancount_updated,
            "disclaimer": DISCLAIMER,
        }
    with state_file_lock(state_path):
        txs, store, cfg, _, removed_ids = _load_runtime_data(
            sandbox=sandbox,
            target_path=target_path,
            fmt=fmt,
            config_path=config_path,
            state_path=state_path,
            as_of=None,
            merge_bean_rules=False,
        )
        live_txs = [tx for tx in txs if tx.tx_id not in removed_ids]
        fp, canonical_mkey, matched_tx = resolve_target_transaction(
            live_txs,
            tx_id=tx_id,
            supplied_fp=fingerprint.strip(),
            account_aliases=cfg.account_aliases,
            merchant_aliases=cfg.merchant_aliases,
            subscriptions=tuple(store.subscriptions.values()),
        )
        slug = subscription_slug
        if verdict == "cancel" and not slug:
            slug = _match_sub_slug(store, matched_tx, canonical_mkey, cfg.account_aliases)
        store.record_verdict(
            tx_id=matched_tx.tx_id,
            fingerprint=fp,
            verdict=cast(VerdictType, verdict),
            reviewed_at=reviewed_at,
            merchant_key=canonical_mkey,
            subscription_slug=slug,
            note=note,
        )
        store.save(state_path)
    return {
        "ok": True,
        "tx_id": matched_tx.tx_id,
        "verdict": verdict,
        "beancount_updated": False,
        "disclaimer": DISCLAIMER,
    }


def _verdict_error_message(exc: ConfigurationError) -> str:
    if isinstance(exc, BeanWriteDisabledError):
        return exc.public_message()
    if isinstance(exc, SubscriptionConflictError):
        return exc.public_message()
    if isinstance(exc, AmbiguousTransactionError):
        return "Ambiguous transaction fingerprint"
    if isinstance(exc, TransactionNotFoundError):
        return "Transaction not found in target dataset"
    return "Invalid verdict request"


def _validate_record_args(
    tx_id: str,
    verdict: str,
    *,
    allow_write: bool,
    pinned_state: Path | None,
) -> tuple[str, str] | dict[str, Any]:
    if not allow_write or _env_read_only():
        return {
            "ok": False,
            "error": "MCP server is read-only; restart with --allow-write",
            "disclaimer": DISCLAIMER,
        }
    clean_id = tx_id.strip()
    clean_verdict = verdict.strip().lower()
    if not clean_id or clean_verdict not in _VALID_VERDICTS:
        return {"ok": False, "error": "Invalid tx_id or verdict", "disclaimer": DISCLAIMER}
    if pinned_state is None:
        return {
            "ok": False,
            "error": "No --state path configured at server startup",
            "disclaimer": DISCLAIMER,
        }
    return clean_id, clean_verdict


def _run_scan_payload(
    *,
    tool_name: str,
    sandbox: bool,
    target_path: Path | None,
    fmt: str,
    config_path: Path | None,
    state_path: Path | None,
    as_of: str | None,
    lookback_days: int | None = None,
    active_only: bool = False,
) -> tuple[dict[str, Any] | None, str]:
    try:
        result = _safe_scan(
            sandbox=sandbox,
            target_path=target_path,
            fmt=fmt,
            config_path=config_path,
            state_path=state_path,
            as_of=as_of,
            lookback_days=lookback_days,
            active_only=active_only,
        )
    except SubscriptionConflictError as exc:
        logger.warning("SpendComb MCP %s subscription conflict", tool_name)
        return None, exc.public_message()
    except (SpendCombError, ValueError) as exc:
        logger.warning("SpendComb MCP %s error: %s", tool_name, type(exc).__name__)
        return None, "Invalid scan request"
    return scan_result_to_dict(result, state_path=state_path), ""


def create_mcp_server(
    *,
    sandbox: bool = False,
    target_path: Path | None = None,
    fmt: str = "auto",
    config_path: Path | None = None,
    state_path: Path | None = None,
    allow_write: bool = False,
) -> Any:
    """Create a SpendComb MCP server pinned to startup-validated filesystem paths."""
    if fmt.lower() not in _VALID_FORMATS:
        raise ConfigurationError(f"Unsupported adapter format: {fmt!r}")
    effective_sandbox = sandbox or _env_sandbox()
    server_cls = _import_mcp_server_class()
    server = server_cls(
        name="spendcomb",
        instructions=(
            "Offline-first subscription and anomaly watchdog. "
            f"Do not perform mental arithmetic. {DISCLAIMER}."
        ),
    )
    pinned_target = _sanitize_cli_path(target_path) if target_path is not None else None
    pinned_config = _sanitize_cli_path(config_path) if config_path is not None else None
    pinned_state = _sanitize_cli_path(state_path) if state_path is not None else None

    def scan_summary(
        as_of: str | None = None,
        lookback_days: int | None = None,
        active_only: bool = False,
    ) -> dict[str, Any]:
        """Run a read-only SpendComb scan and return summary metrics and counts."""
        data, err_msg = _run_scan_payload(
            tool_name="scan_summary",
            sandbox=effective_sandbox,
            target_path=pinned_target,
            fmt=fmt,
            config_path=pinned_config,
            state_path=pinned_state,
            as_of=as_of,
            lookback_days=lookback_days,
            active_only=active_only,
        )
        if data is None:
            return {"ok": False, "error": err_msg, "disclaimer": DISCLAIMER}
        return {
            "ok": True,
            "as_of_date": data["as_of_date"],
            "transactions_scanned": data["transactions_scanned"],
            "subscription_count": len(data["subscriptions"]),
            "finding_count": len(data["findings"]),
            "high_severity_count": sum(1 for f in data["findings"] if f["severity"] == "high"),
            "annualized_burn_by_currency": data["annualized_burn_by_currency"],
            "disclaimer": DISCLAIMER,
        }

    def list_subscriptions(
        as_of: str | None = None,
        lookback_days: int | None = None,
        active_only: bool = False,
    ) -> dict[str, Any]:
        """Return detected recurring subscriptions and annualized run-rates."""
        data, err_msg = _run_scan_payload(
            tool_name="list_subscriptions",
            sandbox=effective_sandbox,
            target_path=pinned_target,
            fmt=fmt,
            config_path=pinned_config,
            state_path=pinned_state,
            as_of=as_of,
            lookback_days=lookback_days,
            active_only=active_only,
        )
        if data is None:
            return {"ok": False, "error": err_msg, "disclaimer": DISCLAIMER}
        return {"ok": True, "subscriptions": data["subscriptions"], "disclaimer": DISCLAIMER}

    def list_anomalies(
        severity: str = "low",
        as_of: str | None = None,
        lookback_days: int | None = None,
        active_only: bool = False,
    ) -> dict[str, Any]:
        """Return unreviewed anomalies filtered by minimum severity (low/medium/high)."""
        floor = _SEVERITY_RANK.get(severity.strip().lower())
        if floor is None:
            return {"ok": False, "error": "Invalid severity level", "disclaimer": DISCLAIMER}
        data, err_msg = _run_scan_payload(
            tool_name="list_anomalies",
            sandbox=effective_sandbox,
            target_path=pinned_target,
            fmt=fmt,
            config_path=pinned_config,
            state_path=pinned_state,
            as_of=as_of,
            lookback_days=lookback_days,
            active_only=active_only,
        )
        if data is None:
            return {"ok": False, "error": err_msg, "disclaimer": DISCLAIMER}
        filtered = [f for f in data["findings"] if _SEVERITY_RANK.get(f["severity"], 0) >= floor]
        return {"ok": True, "findings": filtered, "disclaimer": DISCLAIMER}

    def verify_refunds(as_of: str | None = None) -> dict[str, Any]:
        """Return overdue refund expectations from tracked canceled subscriptions."""
        data, err_msg = _run_scan_payload(
            tool_name="verify_refunds",
            sandbox=effective_sandbox,
            target_path=pinned_target,
            fmt=fmt,
            config_path=pinned_config,
            state_path=pinned_state,
            as_of=as_of,
        )
        if data is None:
            return {"ok": False, "error": err_msg, "disclaimer": DISCLAIMER}
        overdue = [f for f in data["findings"] if f["rule_id"] == "refund_overdue"]
        return {"ok": True, "overdue_refunds": overdue, "disclaimer": DISCLAIMER}

    def record_verdict(
        tx_id: str,
        verdict: str,
        note: str = "",
        fingerprint: str = "",
        subscription_slug: str | None = None,
        merchant_key: str | None = None,
        reviewed_at: str | None = None,
    ) -> dict[str, Any]:
        """Record a triage verdict when started with --allow-write (read-only by default)."""
        checked = _validate_record_args(
            tx_id, verdict, allow_write=allow_write, pinned_state=pinned_state
        )
        if isinstance(checked, dict):
            return checked
        clean_id, clean_verdict = checked
        assert pinned_state is not None
        try:
            return _persist_verdict(
                tx_id=clean_id,
                verdict=clean_verdict,
                note=note,
                fingerprint=fingerprint,
                subscription_slug=subscription_slug,
                merchant_key=merchant_key,
                reviewed_at_raw=reviewed_at,
                sandbox=effective_sandbox,
                target_path=pinned_target,
                fmt=fmt,
                config_path=pinned_config,
                state_path=pinned_state,
            )
        except LedgerRollbackError:
            logger.warning("SpendComb MCP record_verdict rolled back")
            return {"ok": False, "error": "Ledger annotation rolled back", "disclaimer": DISCLAIMER}
        except ConfigurationError as exc:
            logger.warning("SpendComb MCP record_verdict error: %s", type(exc).__name__)
            return {"ok": False, "error": _verdict_error_message(exc), "disclaimer": DISCLAIMER}
        except (SpendCombError, ValueError) as exc:
            logger.warning("SpendComb MCP record_verdict error: %s", type(exc).__name__)
            return {"ok": False, "error": "Invalid verdict request", "disclaimer": DISCLAIMER}

    for fn in (scan_summary, list_subscriptions, list_anomalies, verify_refunds, record_verdict):
        server.add_tool(fn)

    return server


def build_parser() -> argparse.ArgumentParser:
    """Construct the MCP server CLI parser."""
    parser = argparse.ArgumentParser(
        prog="spendcomb-mcp",
        description=f"Optional Model Context Protocol server for SpendComb. {DISCLAIMER}.",
    )
    parser.add_argument("--version", action="version", version=f"spendcomb-mcp {__version__}")
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="Serve deterministic synthetic data without reading local ledgers.",
    )
    parser.add_argument("--target", type=Path, default=None, help="Startup-pinned ledger/export.")
    parser.add_argument(
        "--format",
        dest="fmt",
        default="auto",
        choices=_VALID_FORMATS,
        help="Input adapter format.",
    )
    parser.add_argument("--config", type=Path, default=None, help="Startup-pinned YAML config.")
    parser.add_argument("--state", type=Path, default=None, help="Startup-pinned state.yaml.")
    parser.add_argument(
        "--allow-write",
        action="store_true",
        help="Enable record_verdict writes (disabled by default and by SPENDCOMB_READ_ONLY).",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Construct and validate the MCP server without starting stdio transport.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the SpendComb MCP server entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        server = create_mcp_server(
            sandbox=bool(args.sandbox),
            target_path=args.target,
            fmt=str(args.fmt),
            config_path=args.config,
            state_path=args.state,
            allow_write=bool(args.allow_write),
        )
    except SpendCombError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    if args.check_only or type(sys.stdin).__name__ == "DontReadFromInput":
        return 0
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
