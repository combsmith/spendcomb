"""Ledger adapter exports and format auto-detection for SpendComb."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from spendcomb._safe_io import read_bounded_text, redact_url
from spendcomb.adapters.actual_adapter import ActualAdapter, load_actual_transactions
from spendcomb.adapters.beancount_adapter import BeancountAdapter, load_beancount_transactions
from spendcomb.adapters.constants import ISO_CURRENCY_RE
from spendcomb.adapters.csv_adapter import CsvAdapter, load_csv_transactions
from spendcomb.adapters.firefly_adapter import FireflyAdapter, load_firefly_transactions
from spendcomb.adapters.hledger_adapter import HledgerAdapter, load_hledger_transactions
from spendcomb.adapters.hledger_rules import load_hledger_rules_profile
from spendcomb.adapters.ofx_adapter import OfxAdapter, load_ofx_transactions
from spendcomb.adapters.plaid_adapter import (
    PlaidAdapter,
    load_plaid_raw,
    load_plaid_transactions,
)
from spendcomb.adapters.simplefin import SimpleFinAdapter, load_simplefin_transactions
from spendcomb.config import SpendCombConfig
from spendcomb.csv_profiles import resolve_csv_profile
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction
from spendcomb.normalize import (
    CollapsedRow,
    OverlapReport,
    collapse_cross_source_overlaps,
)


def _sniff_json_format(payload: Any) -> str:
    if isinstance(payload, list):
        if len(payload) == 0 or (isinstance(payload[0], dict) and "tpostings" in payload[0]):
            return "hledger"
        raise ConfigurationError("Unrecognized JSON array format")
    if not isinstance(payload, dict):
        raise ConfigurationError("Cannot detect JSON adapter format")
    if "data" in payload and isinstance(payload["data"], list):
        return "firefly"
    if any(k in payload for k in ("added", "modified", "removed")):
        return "plaid"
    if "accounts" in payload and "transactions" in payload:
        return "plaid"
    if "accounts" in payload and isinstance(payload["accounts"], list):
        return "simplefin"
    raise ConfigurationError("Unrecognized JSON transaction export format")


def detect_format(target: Path | str) -> str:
    """Infer ledger/export adapter format from URL scheme, extension, or JSON keys."""
    raw = str(target).strip()
    if raw.lower().startswith(("https://", "http://")):
        return "simplefin"
    if "://" in raw:
        raise ConfigurationError(
            f"URL targets are only supported for --format simplefin: {redact_url(raw)}"
        )
    path = Path(raw)
    if path.is_dir():
        if (path / "db.sqlite").is_file():
            return "actual"
        raise ConfigurationError(f"Cannot infer format for directory: {path}")
    suffix = path.suffix.lower()
    mapping = {
        ".csv": "csv",
        ".ofx": "ofx",
        ".qfx": "ofx",
        ".sqlite": "actual",
        ".db": "actual",
        ".zip": "actual",
        ".bean": "beancount",
        ".beancount": "beancount",
        ".journal": "hledger",
        ".hledger": "hledger",
    }
    if suffix in mapping:
        return mapping[suffix]
    if suffix == ".json":
        return _sniff_json_format(json.loads(read_bounded_text(path)))
    raise ConfigurationError(f"Unsupported input format for {path}")


def _validate_csv_options(resolved_fmt: str, cfg: SpendCombConfig) -> None:
    if cfg.csv_preset is not None and cfg.csv_rules is not None:
        raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
    if cfg.csv_preset is not None and resolved_fmt != "csv":
        raise ConfigurationError(
            f"--csv-preset is only valid for CSV inputs, got format {resolved_fmt!r}"
        )
    if cfg.csv_rules is not None and resolved_fmt != "csv":
        raise ConfigurationError(
            f"--csv-rules is only valid for CSV inputs, got format {resolved_fmt!r}"
        )


def load_transactions_bundle(
    target: Path | str,
    *,
    fmt: str = "auto",
    config: SpendCombConfig | None = None,
) -> tuple[str, list[Transaction], frozenset[str]]:
    """Load transactions plus optional removed_ids for single-pass reconciliation."""
    cfg = config or SpendCombConfig()
    resolved_fmt = detect_format(target) if fmt == "auto" else fmt.lower()
    _validate_csv_options(resolved_fmt, cfg)
    if resolved_fmt == "simplefin":
        return (
            resolved_fmt,
            load_simplefin_transactions(target, allow_local_targets=cfg.allow_local_targets),
            frozenset(),
        )
    path = Path(target)
    if resolved_fmt == "csv":
        sign_override = cfg.csv_amount_sign if cfg.csv_amount_sign_overridden else None
        if cfg.csv_rules is not None:
            profile = load_hledger_rules_profile(cfg.csv_rules)
            return (
                resolved_fmt,
                load_csv_transactions(
                    path,
                    profile=profile,
                    preset_name=cfg.csv_rules.name,
                    amount_sign=sign_override,
                ),
                frozenset(),
            )
        if cfg.csv_preset == "auto":
            return (
                resolved_fmt,
                load_csv_transactions(path, preset_name="auto", amount_sign=sign_override),
                frozenset(),
            )
        if cfg.csv_preset is not None:
            profile = resolve_csv_profile(cfg.csv_preset, cfg.csv_profiles)
            return (
                resolved_fmt,
                load_csv_transactions(
                    path,
                    profile=profile,
                    preset_name=cfg.csv_preset,
                    amount_sign=sign_override,
                ),
                frozenset(),
            )
        return (
            resolved_fmt,
            load_csv_transactions(path, amount_sign=cfg.csv_amount_sign),
            frozenset(),
        )
    if resolved_fmt == "ofx":
        return resolved_fmt, load_ofx_transactions(path), frozenset()
    if resolved_fmt == "plaid":
        txs, removed = load_plaid_raw(path)
        return resolved_fmt, txs, removed
    if resolved_fmt == "hledger":
        return resolved_fmt, load_hledger_transactions(path), frozenset()
    if resolved_fmt == "firefly":
        return resolved_fmt, load_firefly_transactions(path), frozenset()
    if resolved_fmt == "actual":
        return resolved_fmt, load_actual_transactions(path), frozenset()
    if resolved_fmt == "beancount":
        return resolved_fmt, load_beancount_transactions(path), frozenset()
    raise ConfigurationError(f"Unsupported adapter format: {resolved_fmt!r}")


def load_transactions_auto(
    target: Path | str,
    *,
    fmt: str = "auto",
    config: SpendCombConfig | None = None,
) -> tuple[str, list[Transaction]]:
    """Load normalized transactions using explicit or auto-detected adapter format."""
    cfg = config or SpendCombConfig()
    resolved_fmt = detect_format(target) if fmt == "auto" else fmt.lower()
    _validate_csv_options(resolved_fmt, cfg)
    if resolved_fmt == "plaid":
        return resolved_fmt, load_plaid_transactions(
            Path(target),
            pending_window_days=cfg.pending_match_window_days,
            account_aliases=cfg.account_aliases or None,
            merchant_aliases=cfg.merchant_aliases or None,
        )
    resolved_fmt, txs, _ = load_transactions_bundle(target, fmt=resolved_fmt, config=cfg)
    return resolved_fmt, txs


def _source_label(target: Path | str) -> str:
    raw = str(target).strip()
    if raw.lower().startswith(("https://", "http://")) or "://" in raw:
        return redact_url(raw)
    return raw


def _is_url_source(target: Path | str) -> bool:
    return str(target).strip().lower().startswith(("https://", "http://"))


def _resolve_source_specs(
    sources: Sequence[tuple[Path | str, str]],
) -> list[tuple[Path | str, str, str]]:
    resolved: list[tuple[Path | str, str, str]] = []
    for target, raw_fmt in sources:
        stripped = str(target).strip()
        is_http = _is_url_source(target)
        if "://" in stripped and not is_http:
            raise ConfigurationError(
                f"URL targets are only supported for --format simplefin: {redact_url(stripped)}"
            )
        norm_target: Path | str = stripped if is_http else target
        fmt_lower = raw_fmt.lower()
        if is_http and fmt_lower not in ("auto", "simplefin"):
            raise ConfigurationError("URL targets are only supported for --format simplefin")
        resolved_fmt = detect_format(norm_target) if fmt_lower == "auto" else fmt_lower
        if is_http and resolved_fmt != "simplefin":
            raise ConfigurationError("URL targets are only supported for --format simplefin")
        resolved.append((norm_target, resolved_fmt, _source_label(norm_target)))
    return resolved


def _load_source_batches(
    resolved_specs: Sequence[tuple[Path | str, str, str]],
    cfg: SpendCombConfig,
    csv_warnings_out: list[str] | None,
) -> tuple[list[tuple[str, Sequence[Transaction]]], frozenset[str]]:
    from spendcomb.csv_profiles import check_csv_sign_inversion

    non_csv_cfg = (
        replace(cfg, csv_preset=None, csv_rules=None)
        if (cfg.csv_preset is not None or cfg.csv_rules is not None)
        else cfg
    )
    batches: list[tuple[str, Sequence[Transaction]]] = []
    pending_warnings: list[str] = []
    all_removed: set[str] = set()
    for target, resolved_fmt, label in resolved_specs:
        src_cfg = cfg if resolved_fmt == "csv" else non_csv_cfg
        _, txs, removed = load_transactions_bundle(target, fmt=resolved_fmt, config=src_cfg)
        if resolved_fmt == "csv" and csv_warnings_out is not None:
            warning = check_csv_sign_inversion(txs)
            if warning:
                pending_warnings.append(warning)
        batches.append((label, txs))
        all_removed.update(removed)
    if csv_warnings_out is not None:
        csv_warnings_out.extend(pending_warnings)
    return batches, frozenset(all_removed)


def load_sources(
    sources: Sequence[tuple[Path | str, str]],
    *,
    config: SpendCombConfig | None = None,
    csv_warnings_out: list[str] | None = None,
) -> tuple[list[Transaction], frozenset[str], OverlapReport]:
    """Load one or more sources, union removed_ids, and collapse cross-source overlaps."""
    if not sources:
        raise ConfigurationError("Provide at least one input source")
    cfg = config or SpendCombConfig()
    if cfg.csv_preset is not None and cfg.csv_rules is not None:
        raise ConfigurationError("--csv-preset and --csv-rules cannot be used together")
    resolved_specs = _resolve_source_specs(sources)
    csv_count = sum(1 for _, resolved_fmt, _ in resolved_specs if resolved_fmt == "csv")
    if csv_count == 0 and (cfg.csv_preset is not None or cfg.csv_rules is not None):
        _validate_csv_options(resolved_specs[0][1], cfg)
    batches, merged_removed = _load_source_batches(resolved_specs, cfg, csv_warnings_out)
    merged_txs, overlap_report = collapse_cross_source_overlaps(
        batches,
        removed_ids=merged_removed,
        account_aliases=cfg.account_aliases or None,
        merchant_aliases=cfg.merchant_aliases or None,
    )
    return merged_txs, merged_removed, overlap_report


__all__ = [
    "ActualAdapter",
    "BeancountAdapter",
    "CollapsedRow",
    "CsvAdapter",
    "FireflyAdapter",
    "HledgerAdapter",
    "ISO_CURRENCY_RE",
    "OfxAdapter",
    "OverlapReport",
    "PlaidAdapter",
    "SimpleFinAdapter",
    "collapse_cross_source_overlaps",
    "detect_format",
    "load_actual_transactions",
    "load_beancount_transactions",
    "load_csv_transactions",
    "load_firefly_transactions",
    "load_hledger_rules_profile",
    "load_hledger_transactions",
    "load_ofx_transactions",
    "load_plaid_raw",
    "load_plaid_transactions",
    "load_simplefin_transactions",
    "load_sources",
    "load_transactions_auto",
    "load_transactions_bundle",
]
