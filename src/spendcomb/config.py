"""Byte-capped YAML configuration model and loader for SpendComb."""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from spendcomb._safe_io import load_bounded_yaml, reject_symlink_ancestors
from spendcomb.csv_profiles import CsvProfile, parse_csv_profile
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import SeverityType

CsvAmountSign = Literal["outflow_positive", "outflow_negative"]
NotifierKind = Literal["webhook", "home_assistant"]

HA_SERVICE_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
HA_TODO_ENTITY_RE = re.compile(r"^todo\.[a-z0-9_]{1,64}\Z")
_SAFE_PATTERN_LABEL_RE = re.compile(r"^[A-Za-z0-9_:*?.-]{1,64}$")
_NOTIFIER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_KEY_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_REVIEW_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_MAX_NOTIFIER_TIMEOUT_S = 300.0
_FORBIDDEN_LITERAL_KEYS: dict[str, str] = {
    "url": "url_env",
    "base_url": "url_env",
    "token": "token_env",
    "secret": "secret_env",
    "action_secret": "action_secret_env",
    "review_url": "review_url_env",
}
_VALID_SEVERITIES = ("low", "medium", "high")
_WEBHOOK_ALLOWED_KEYS = frozenset({"kind", "url_env", "secret_env", "min_severity", "timeout"})
_HA_ALLOWED_KEYS = frozenset(
    {
        "kind",
        "url_env",
        "token_env",
        "service",
        "default_service",
        "account_routing",
        "action_secret_env",
        "inbox_entity",
        "review_url_env",
        "min_severity",
        "timeout",
    }
)


def _is_valid_review_host(hostname: str) -> bool:
    if ":" in hostname:
        if "%" in hostname:
            return False
        try:
            ipaddress.IPv6Address(hostname)
        except ValueError:
            return False
        return True
    trimmed = hostname[:-1] if hostname.endswith(".") else hostname
    if not (1 <= len(trimmed) <= 253):
        return False
    return all(_REVIEW_LABEL_RE.fullmatch(label) is not None for label in trimmed.split("."))


def validate_review_url(url: str, *, context: str = "review_url") -> str:
    """Validate an optional notification click-through URL without echoing its value."""
    if (
        not isinstance(url, str)
        or not url
        or "\\" in url
        or any(
            ch.isspace()
            or ord(ch) < 0x20
            or 0x7F <= ord(ch) <= 0x9F
            or unicodedata.category(ch) == "Cf"
            for ch in url
        )
    ):
        raise ConfigurationError(f"{context} must not be empty or contain invalid characters")
    if url.startswith("/"):
        if url.startswith("//"):
            raise ConfigurationError(f"{context} must not be a protocol-relative URL")
        return url
    try:
        parsed = urllib.parse.urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigurationError(f"{context} must be a valid http(s) URL") from None
    # review_url is never fetched by SpendComb; LAN http:// URLs are valid client-side links.
    if parsed.scheme not in ("http", "https") or not hostname:
        raise ConfigurationError(f"{context} must be an http(s) URL or a '/...' relative path")
    if not _is_valid_review_host(hostname):
        raise ConfigurationError(f"{context} must contain a valid hostname")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError(f"{context} must specify a valid port")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError(f"{context} must not contain embedded credentials")
    return url


@dataclass(frozen=True)
class NotifierConfig:
    """Env-var-only notifier configuration (A1: no literal URLs, tokens, or secrets)."""

    kind: NotifierKind
    url_env: str
    token_env: str | None = None
    secret_env: str | None = None
    service: str = "persistent_notification"
    account_routing: tuple[tuple[str, str], ...] = ()
    action_secret_env: str | None = None
    inbox_entity: str | None = None
    review_url_env: str | None = None
    min_severity: SeverityType = "medium"
    timeout: float = 10.0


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
    notifiers: dict[str, NotifierConfig] = field(default_factory=dict)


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
    try:
        data = load_bounded_yaml(path)
    except yaml.YAMLError:
        raise ConfigurationError(f"Malformed YAML in config {path}") from None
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
        notifiers=_notifiers(data),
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


def _require_env_name(entry: dict[str, Any], name: str, key: str) -> str:
    val = entry.get(key)
    if val is None:
        raise ConfigurationError(f"notifiers.{name}.{key} is required")
    if not isinstance(val, str) or not _ENV_NAME_RE.fullmatch(val):
        raise ConfigurationError(
            f"notifiers.{name}.{key} must be a valid environment variable name"
        )
    return val


def _optional_env_name(entry: dict[str, Any], name: str, key: str) -> str | None:
    if key not in entry or entry[key] is None:
        return None
    val = entry[key]
    if not isinstance(val, str) or not _ENV_NAME_RE.fullmatch(val):
        raise ConfigurationError(
            f"notifiers.{name}.{key} must be a valid environment variable name"
        )
    return val


def _parse_notifier_timeout(entry: dict[str, Any], name: str) -> float:
    if "timeout" not in entry or entry["timeout"] is None:
        return 10.0
    raw_timeout = entry["timeout"]
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float, Decimal)):
        raise ConfigurationError(
            f"notifiers.{name}.timeout must be a finite number in (0, {_MAX_NOTIFIER_TIMEOUT_S}]"
        )
    try:
        timeout = float(raw_timeout)
    except (OverflowError, ValueError):
        raise ConfigurationError(
            f"notifiers.{name}.timeout must be a finite number in (0, {_MAX_NOTIFIER_TIMEOUT_S}]"
        ) from None
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > _MAX_NOTIFIER_TIMEOUT_S:
        raise ConfigurationError(
            f"notifiers.{name}.timeout must be a finite number in (0, {_MAX_NOTIFIER_TIMEOUT_S}]"
        )
    return timeout


def _parse_notifier_severity(
    entry: dict[str, Any], name: str, default: SeverityType
) -> SeverityType:
    raw_sev = entry.get("min_severity")
    if raw_sev is None:
        return default
    if isinstance(raw_sev, str) and raw_sev in _VALID_SEVERITIES:
        return cast(SeverityType, raw_sev)
    raise ConfigurationError(
        f"notifiers.{name}.min_severity must be one of 'low', 'medium', or 'high'"
    )


def _check_notifier_keys(entry: dict[str, Any], name: str, allowed: frozenset[str]) -> None:
    for key in entry:
        if not isinstance(key, str):
            raise ConfigurationError(f"notifiers.{name} keys must be strings")
        if key in _FORBIDDEN_LITERAL_KEYS:
            replacement = _FORBIDDEN_LITERAL_KEYS[key]
            raise ConfigurationError(
                f"notifiers.{name}.{key} is forbidden; configure {replacement} instead"
            )
        if key not in allowed:
            if _SAFE_KEY_LABEL_RE.fullmatch(key):
                raise ConfigurationError(f"Unknown key {key!r} in notifiers.{name}")
            raise ConfigurationError(f"Unknown key in notifiers.{name}")


def _validate_ha_service_cfg(val: Any, notifier_name: str, key_label: str) -> str:
    if not isinstance(val, str) or not HA_SERVICE_NAME_RE.fullmatch(val):
        hint = (
            " (omit the 'notify.' prefix)"
            if isinstance(val, str) and val.startswith("notify.")
            else ""
        )
        raise ConfigurationError(
            f"notifiers.{notifier_name}.{key_label} must match ^[a-z0-9_]{{1,64}}${hint}"
        )
    return val


def _parse_ha_account_routing(entry: dict[str, Any], name: str) -> tuple[tuple[str, str], ...]:
    if "account_routing" not in entry:
        return ()
    raw_routing = entry["account_routing"]
    if not isinstance(raw_routing, dict):
        raise ConfigurationError(f"notifiers.{name}.account_routing must be a mapping")
    routes: list[tuple[str, str]] = []
    for idx, (pattern, target) in enumerate(raw_routing.items(), start=1):
        if not isinstance(pattern, str) or not pattern.strip():
            raise ConfigurationError(
                f"notifiers.{name}.account_routing pattern keys must be non-empty strings"
            )
        label = (
            f"account_routing[{pattern!r}]"
            if _SAFE_PATTERN_LABEL_RE.fullmatch(pattern)
            else f"account_routing[entry #{idx}]"
        )
        clean_target = _validate_ha_service_cfg(target, name, label)
        routes.append((pattern, clean_target))
    return tuple(routes)


def _parse_single_notifier(name: str, raw_entry: Any) -> NotifierConfig:
    if not isinstance(raw_entry, dict):
        raise ConfigurationError(f"notifiers.{name} must be a mapping")
    for key in raw_entry:
        if isinstance(key, str) and key in _FORBIDDEN_LITERAL_KEYS:
            replacement = _FORBIDDEN_LITERAL_KEYS[key]
            raise ConfigurationError(
                f"notifiers.{name}.{key} is forbidden; configure {replacement} instead"
            )
    kind = raw_entry.get("kind")
    if kind == "webhook":
        _check_notifier_keys(raw_entry, name, _WEBHOOK_ALLOWED_KEYS)
        return NotifierConfig(
            kind="webhook",
            url_env=_require_env_name(raw_entry, name, "url_env"),
            secret_env=_optional_env_name(raw_entry, name, "secret_env"),
            min_severity=_parse_notifier_severity(raw_entry, name, "medium"),
            timeout=_parse_notifier_timeout(raw_entry, name),
        )
    if kind == "home_assistant":
        _check_notifier_keys(raw_entry, name, _HA_ALLOWED_KEYS)
        url_env = _require_env_name(raw_entry, name, "url_env")
        token_env = _require_env_name(raw_entry, name, "token_env")
        if "service" in raw_entry and "default_service" in raw_entry:
            raise ConfigurationError(
                f"notifiers.{name} must not set both 'service' and 'default_service'"
            )
        if "default_service" in raw_entry and raw_entry["default_service"] is not None:
            service = _validate_ha_service_cfg(
                raw_entry["default_service"], name, "default_service"
            )
        elif raw_entry.get("service") is not None:
            service = _validate_ha_service_cfg(raw_entry["service"], name, "service")
        else:
            service = "persistent_notification"
        has_action_secret = "action_secret_env" in raw_entry
        has_inbox_entity = "inbox_entity" in raw_entry
        if has_action_secret != has_inbox_entity:
            raise ConfigurationError(
                f"notifiers.{name} must set both 'action_secret_env' and 'inbox_entity' together"
            )
        action_secret_env: str | None = None
        inbox_entity: str | None = None
        if has_action_secret and has_inbox_entity:
            action_secret_env = _require_env_name(raw_entry, name, "action_secret_env")
            raw_inbox = raw_entry["inbox_entity"]
            if not isinstance(raw_inbox, str) or not HA_TODO_ENTITY_RE.fullmatch(raw_inbox):
                raise ConfigurationError(
                    f"notifiers.{name}.inbox_entity must match ^todo\\.[a-z0-9_]{{1,64}}$"
                )
            inbox_entity = raw_inbox
        review_url_env = _optional_env_name(raw_entry, name, "review_url_env")
        return NotifierConfig(
            kind="home_assistant",
            url_env=url_env,
            token_env=token_env,
            service=service,
            account_routing=_parse_ha_account_routing(raw_entry, name),
            action_secret_env=action_secret_env,
            inbox_entity=inbox_entity,
            review_url_env=review_url_env,
            min_severity=_parse_notifier_severity(raw_entry, name, "high"),
            timeout=_parse_notifier_timeout(raw_entry, name),
        )
    raise ConfigurationError(f"notifiers.{name}.kind must be 'webhook' or 'home_assistant'")


def _notifiers(raw: dict[str, Any]) -> dict[str, NotifierConfig]:
    val = raw.get("notifiers")
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ConfigurationError(f"notifiers must be a mapping, got {type(val).__name__}")
    out: dict[str, NotifierConfig] = {}
    for key, entry in val.items():
        if not isinstance(key, str) or not _NOTIFIER_NAME_RE.fullmatch(key) or key == "all":
            raise ConfigurationError(
                "notifiers names must match ^[A-Za-z0-9_-]{1,64}$ and cannot be 'all'"
            )
        out[key] = _parse_single_notifier(key, entry)
    return out
