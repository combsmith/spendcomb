"""Byte-capped YAML configuration model and loader for SpendComb."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import load_bounded_yaml
from spendcomb.exceptions import ConfigurationError


@dataclass(frozen=True)
class SpendCombConfig:
    """Typed runtime configuration with safe defaults."""

    price_hike_min_amount: Decimal = Decimal("1.00")
    price_hike_min_pct: Decimal = Decimal("5.0")
    mad_z_threshold: Decimal = Decimal("3.5")
    mad_epsilon: Decimal = Decimal("0.15")
    mad_min_history: int = 5
    duplicate_window_days: int = 7
    pending_match_window_days: int = 4
    first_time_high_amount: Decimal = Decimal("250.00")
    dormant_days: int = 90
    trial_max_amount: Decimal = Decimal("5.00")
    trial_convert_min_days: int = 3
    trial_convert_max_days: int = 35
    flag_transactions: bool = False
    account_aliases: dict[str, str] = field(default_factory=dict)
    merchant_aliases: dict[str, str] = field(default_factory=dict)
    dormant_accounts: tuple[str, ...] = ()
    allow_local_targets: bool = False
    lookback_days: int | None = None
    active_only: bool = False
    enable_ml: bool = False
    ml_min_samples: int = 12


def _dec(raw: dict[str, Any], key: str, default: Decimal) -> Decimal:
    if key not in raw:
        return default
    val = raw[key]
    if isinstance(val, bool):
        raise ConfigurationError(f"{key} must be numeric, got bool")
    return Decimal(str(val))


def _bool(raw: dict[str, Any], key: str, default: bool) -> bool:
    if key not in raw:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ConfigurationError(f"{key} must be a boolean, got {type(val).__name__}")
    return val


def load_config(path: Path | None) -> SpendCombConfig:
    """Load SpendCombConfig from a YAML file, or return defaults when path is None."""
    if path is None:
        return SpendCombConfig()
    data = load_bounded_yaml(path)
    if data is None:
        return SpendCombConfig()
    if not isinstance(data, dict):
        raise ConfigurationError(f"Expected mapping in config {path}, got {type(data).__name__}")
    return SpendCombConfig(
        price_hike_min_amount=_dec(data, "price_hike_min_amount", Decimal("1.00")),
        price_hike_min_pct=_dec(data, "price_hike_min_pct", Decimal("5.0")),
        mad_z_threshold=_dec(data, "mad_z_threshold", Decimal("3.5")),
        mad_epsilon=_dec(data, "mad_epsilon", Decimal("0.15")),
        mad_min_history=int(data.get("mad_min_history", 5)),
        duplicate_window_days=int(data.get("duplicate_window_days", 7)),
        pending_match_window_days=int(data.get("pending_match_window_days", 4)),
        first_time_high_amount=_dec(data, "first_time_high_amount", Decimal("250.00")),
        dormant_days=int(data.get("dormant_days", 90)),
        trial_max_amount=_dec(data, "trial_max_amount", Decimal("5.00")),
        trial_convert_min_days=int(data.get("trial_convert_min_days", 3)),
        trial_convert_max_days=int(data.get("trial_convert_max_days", 35)),
        flag_transactions=bool(data.get("flag_transactions", False)),
        account_aliases={str(k): str(v) for k, v in data.get("account_aliases", {}).items()},
        merchant_aliases={str(k): str(v) for k, v in data.get("merchant_aliases", {}).items()},
        dormant_accounts=tuple(str(a) for a in data.get("dormant_accounts", [])),
        allow_local_targets=bool(data.get("allow_local_targets", False)),
        lookback_days=(
            int(data["lookback_days"]) if data.get("lookback_days") is not None else None
        ),
        active_only=_bool(data, "active_only", False),
        enable_ml=_bool(data, "enable_ml", False),
        ml_min_samples=int(data.get("ml_min_samples", 12)),
    )
