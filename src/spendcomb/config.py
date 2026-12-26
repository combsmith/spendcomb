"""Byte-capped YAML configuration model and loader for SpendComb."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from spendcomb._safe_io import load_bounded_yaml, reject_symlink_ancestors
from spendcomb.csv_profiles import CsvProfile, parse_csv_profile
from spendcomb.exceptions import ConfigurationError

CsvAmountSign = Literal["outflow_positive", "outflow_negative"]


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
    csv_amount_sign: CsvAmountSign = "outflow_positive"
    csv_amount_sign_overridden: bool = False
    csv_profiles: dict[str, CsvProfile] = field(default_factory=dict)
    csv_preset: str | None = None
    csv_rules: Path | None = None


def _dec(
    raw: dict[str, Any],
    key: str,
    default: Decimal,
    *,
    minimum: Decimal = Decimal("0"),
    exclusive_min: bool = False,
) -> Decimal:
    if key not in raw or raw[key] is None:
        return default
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, (int, float, str, Decimal)):
        raise ConfigurationError(f"{key} must be numeric, got {type(val).__name__}")
    try:
        dec = Decimal(str(val))
    except InvalidOperation as exc:
        raise ConfigurationError(f"{key} must be a valid decimal, got {val!r}") from exc
    if not dec.is_finite():
        raise ConfigurationError(f"{key} must be finite, got {val!r}")
    if exclusive_min and dec <= minimum:
        raise ConfigurationError(f"{key} must be > {minimum}, got {dec}")
    if not exclusive_min and dec < minimum:
        raise ConfigurationError(f"{key} must be >= {minimum}, got {dec}")
    return dec


def _int(raw: dict[str, Any], key: str, default: int, *, minimum: int = 0) -> int:
    if key not in raw or raw[key] is None:
        return default
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigurationError(f"{key} must be an integer, got {type(val).__name__}")
    if val < minimum:
        raise ConfigurationError(f"{key} must be >= {minimum}, got {val}")
    return val


def _bool(raw: dict[str, Any], key: str, default: bool) -> bool:
    if key not in raw or raw[key] is None:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ConfigurationError(f"{key} must be a boolean, got {type(val).__name__}")
    return val


def _str_dict(raw: dict[str, Any], key: str) -> dict[str, str]:
    val = raw.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ConfigurationError(f"{key} must be a mapping, got {type(val).__name__}")
    out: dict[str, str] = {}
    for k, v in val.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ConfigurationError(f"{key} entries must be string-to-string mappings")
        out[k] = v
    return out


def _str_tuple(raw: dict[str, Any], key: str) -> tuple[str, ...]:
    val = raw.get(key)
    if val is None:
        return ()
    if not isinstance(val, list):
        raise ConfigurationError(f"{key} must be a list, got {type(val).__name__}")
    for item in val:
        if not isinstance(item, str):
            raise ConfigurationError(f"{key} entries must be strings, got {type(item).__name__}")
    return tuple(val)


def load_config(path: Path | None) -> SpendCombConfig:
    """Load SpendCombConfig from a YAML file, or return defaults when path is None."""
    if path is None:
        return SpendCombConfig()
    data = load_bounded_yaml(path)
    if data is None:
        return SpendCombConfig()
    if not isinstance(data, dict):
        raise ConfigurationError(f"Expected mapping in config {path}, got {type(data).__name__}")
    raw_lookback = data.get("lookback_days")
    lookback = None if raw_lookback is None else _int(data, "lookback_days", 1, minimum=1)
    trial_min = _int(data, "trial_convert_min_days", 3, minimum=0)
    trial_max = _int(data, "trial_convert_max_days", 35, minimum=1)
    if trial_min > trial_max:
        raise ConfigurationError(
            f"trial_convert_min_days ({trial_min}) must be <= trial_convert_max_days ({trial_max})"
        )
    csv_preset = _optional_nonempty_str(data, "csv_preset")
    raw_rules = _optional_nonempty_str(data, "csv_rules")
    csv_rules = reject_symlink_ancestors(raw_rules) if raw_rules is not None else None
    if csv_preset is not None and csv_rules is not None:
        raise ConfigurationError("csv_preset and csv_rules cannot be used together")
    return SpendCombConfig(
        price_hike_min_amount=_dec(data, "price_hike_min_amount", Decimal("1.00")),
        price_hike_min_pct=_dec(data, "price_hike_min_pct", Decimal("5.0")),
        mad_z_threshold=_dec(data, "mad_z_threshold", Decimal("3.5"), exclusive_min=True),
        mad_epsilon=_dec(data, "mad_epsilon", Decimal("0.15"), exclusive_min=True),
        mad_min_history=_int(data, "mad_min_history", 5, minimum=1),
        duplicate_window_days=_int(data, "duplicate_window_days", 7, minimum=0),
        pending_match_window_days=_int(data, "pending_match_window_days", 4, minimum=0),
        first_time_high_amount=_dec(data, "first_time_high_amount", Decimal("250.00")),
        dormant_days=_int(data, "dormant_days", 90, minimum=1),
        trial_max_amount=_dec(data, "trial_max_amount", Decimal("5.00")),
        trial_convert_min_days=trial_min,
        trial_convert_max_days=trial_max,
        flag_transactions=_bool(data, "flag_transactions", False),
        account_aliases=_str_dict(data, "account_aliases"),
        merchant_aliases=_str_dict(data, "merchant_aliases"),
        dormant_accounts=_str_tuple(data, "dormant_accounts"),
        allow_local_targets=_bool(data, "allow_local_targets", False),
        lookback_days=lookback,
        active_only=_bool(data, "active_only", False),
        enable_ml=_bool(data, "enable_ml", False),
        ml_min_samples=_int(data, "ml_min_samples", 12, minimum=1),
        csv_amount_sign=_csv_amount_sign(data),
        csv_amount_sign_overridden=data.get("csv_amount_sign") is not None,
        csv_profiles=_csv_profiles(data),
        csv_preset=csv_preset,
        csv_rules=csv_rules,
    )


def _optional_nonempty_str(raw: dict[str, Any], key: str) -> str | None:
    if key not in raw or raw[key] is None:
        return None
    val = raw[key]
    if not isinstance(val, str) or not val.strip():
        raise ConfigurationError(f"{key} must be a non-empty string")
    return val.strip()


def _csv_profiles(raw: dict[str, Any]) -> dict[str, CsvProfile]:
    val = raw.get("csv_profiles")
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ConfigurationError(f"csv_profiles must be a mapping, got {type(val).__name__}")
    out: dict[str, CsvProfile] = {}
    for key, profile_raw in val.items():
        if not isinstance(key, str):
            raise ConfigurationError("csv_profiles keys must be strings")
        clean_key = key.strip()
        if clean_key in out:
            raise ConfigurationError(
                f"Duplicate csv_profiles key after trimming whitespace: {clean_key!r}"
            )
        out[clean_key] = parse_csv_profile(key, profile_raw)
    return out


def _csv_amount_sign(raw: dict[str, Any]) -> CsvAmountSign:
    val = raw.get("csv_amount_sign")
    if val is None:
        return "outflow_positive"
    if val == "outflow_positive":
        return "outflow_positive"
    if val == "outflow_negative":
        return "outflow_negative"
    raise ConfigurationError(
        f"csv_amount_sign must be 'outflow_positive' or 'outflow_negative', got {val!r}"
    )
