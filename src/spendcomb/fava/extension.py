"""Native Fava extension for SpendComb with strict CSRF, origin, and confinement checks."""

from __future__ import annotations

import datetime
import fcntl
import logging
import os
import re
import secrets
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, cast

from spendcomb._safe_io import PinnedDir
from spendcomb.adapters.beancount_adapter import (
    _confine_path,
    _entry_to_transactions,
    _import_beancount,
)
from spendcomb.beancount_mutations import persist_refund_mutation, persist_verdict_mutation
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
    UnsafeEndpointError,
)
from spendcomb.models import CadenceType, ScanResult, SubscriptionRule, Transaction, VerdictType
from spendcomb.sanitizers import validate_currency, validate_iso_date
from spendcomb.state import (
    StateStore,
    merge_subscription_rules,
    relative_state_label,
)
from spendcomb.ui.html_report import DISCLAIMER, scan_result_to_dict

logger = logging.getLogger(__name__)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

try:
    from fava.ext import FavaExtensionBase, extension_endpoint
    from flask import current_app, has_app_context, jsonify, request
except ImportError as exc:  # pragma: no cover - exercised only without [fava]
    raise ConfigurationError(
        "Fava extra not installed. Install with: pip install 'spendcomb[fava]'"
    ) from exc

_VALID_VERDICTS = frozenset({"legit", "cancel", "fraud", "ignore"})
_VALID_CADENCES = frozenset({"weekly", "biweekly", "monthly", "quarterly", "semiannual", "annual"})


def _ext_endpoint(
    name: str,
    methods: list[str],
) -> Callable[[Callable[[Any], Any]], Callable[[Any], Any]]:
    return cast(
        Callable[[Callable[[Any], Any]], Callable[[Any], Any]],
        extension_endpoint(name, methods),
    )


def _parse_extension_options(raw_config: Any) -> dict[str, Any]:
    if raw_config is None:
        return {}
    if not isinstance(raw_config, dict):
        raise ConfigurationError(
            "Expected dict config for fava-extension spendcomb.fava, "
            f"got {type(raw_config).__name__}"
        )
    return dict(raw_config)


def _resolve_confined_option(ledger_root: Path, raw_path: Any, default_name: str) -> Path:
    if raw_path is None or str(raw_path).strip() == "":
        candidate = ledger_root / default_name
    else:
        text = str(raw_path).strip()
        if "\x00" in text:
            raise UnsafeEndpointError(f"Unsafe extension path option: {raw_path!r}")
        raw_p = Path(text)
        if ".." in raw_p.parts:
            raise UnsafeEndpointError(f"Path traversal forbidden in extension option: {raw_path!r}")
        candidate = raw_p if raw_p.is_absolute() else ledger_root / raw_p
    return _confine_path(candidate, ledger_root)


def _extract_source_netloc(header_val: str) -> str:
    parsed = urllib.parse.urlsplit(header_val.strip())
    return parsed.netloc.lower()


def _parse_positive_int(raw: str | None) -> int | None:
    if raw is None or raw.strip() == "":
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value >= 0 else None


def _parse_decimal(raw: Any, field_name: str) -> Decimal:
    if isinstance(raw, bool) or raw is None or str(raw).strip() == "":
        raise ConfigurationError(f"{field_name} must be a positive decimal")
    try:
        amount = Decimal(str(raw))
    except InvalidOperation as exc:
        raise ConfigurationError(f"Invalid decimal for {field_name}: {raw!r}") from exc
    if amount.is_nan() or amount.is_infinite() or amount <= Decimal("0"):
        raise ConfigurationError(f"{field_name} must be a finite positive decimal")
    return amount


def _parse_iso_or_today(raw: Any) -> datetime.date:
    if raw is None or str(raw).strip() == "":
        return datetime.date.today()
    try:
        return datetime.date.fromisoformat(validate_iso_date(str(raw).strip()))
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


@contextmanager
def _state_lock(state_path: Path) -> Iterator[None]:
    """Serialize read-modify-write updates on state.yaml across threads and workers."""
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
            lock_path = state_path.parent / lock_name
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _load_or_create_csrf_token(state_path: Path) -> str:
    """Share a mode-0600 CSRF secret across workers sharing state_path."""
    csrf_name = f".{state_path.name}.csrf"
    # Fail fast if the secret cannot be persisted: per-worker ephemeral tokens
    # would make workers sharing state_path reject each other's CSRF tokens.
    with _state_lock(state_path), PinnedDir(state_path.parent, create=True) as pdir:
        candidate = state_path.parent / csrf_name
        if candidate.is_file():
            tok = pdir.open_bytes(csrf_name, limit=256).decode("utf-8", errors="ignore").strip()
            if tok and tok.isascii():
                return tok
        tok = secrets.token_urlsafe(32)
        pdir.write_atomic(csrf_name, lambda h: h.write(tok), mode=0o600)
        return tok


def _env_read_only() -> bool:
    return os.environ.get("SPENDCOMB_READ_ONLY", "").strip().lower() in ("1", "true", "yes")


def _validate_post_request(
    *,
    csrf_token: str,
    read_only: bool,
) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
    if read_only:
        return None, (jsonify({"ok": False, "error": "Extension is in read-only mode"}), 403)
    if not request.is_json:
        return None, (jsonify({"ok": False, "error": "Content-Type must be application/json"}), 415)
    fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
    if fetch_site == "cross-site":
        return None, (jsonify({"ok": False, "error": "Cross-site POST rejected"}), 403)
    host = request.host.lower()
    origin = request.headers.get("Origin", "").strip()
    referer = request.headers.get("Referer", "").strip()
    source_header = origin or referer
    if source_header and _extract_source_netloc(source_header) != host:
        return None, (jsonify({"ok": False, "error": "Origin mismatch"}), 403)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (jsonify({"ok": False, "error": "Expected JSON object body"}), 400)
    header_tok = request.headers.get("X-SpendComb-CSRF", "")
    body_tok = payload.get("csrf_token", "")
    supplied = header_tok if isinstance(header_tok, str) and header_tok else str(body_tok or "")
    if not supplied or not supplied.isascii() or not secrets.compare_digest(supplied, csrf_token):
        return None, (jsonify({"ok": False, "error": "Invalid or missing CSRF token"}), 403)
    return payload, None


def _build_scan_config(
    base_cfg: SpendCombConfig,
    *,
    lookback_days: int | None,
    active_only: bool | None,
) -> SpendCombConfig:
    if lookback_days is None and active_only is None:
        return base_cfg
    return replace(
        base_cfg,
        lookback_days=lookback_days if lookback_days is not None else base_cfg.lookback_days,
        active_only=active_only if active_only is not None else base_cfg.active_only,
    )


def _match_subscription_slug(
    store: StateStore,
    matched_tx: Transaction | None,
    merchant_key: str | None,
    account_aliases: dict[str, str] | None = None,
) -> str | None:
    if matched_tx is None or not merchant_key:
        return None
    canonical_acct = (account_aliases or {}).get(matched_tx.account, matched_tx.account)
    for sub in store.subscriptions.values():
        if (
            sub.account == canonical_acct
            and sub.currency == matched_tx.currency
            and _merchant_matches(sub.merchant_match, merchant_key)
        ):
            return sub.slug
    return None


def _build_new_refund_rule(
    slug: str,
    payload: dict[str, Any],
    expected: Decimal,
    account_aliases: dict[str, str] | None,
) -> SubscriptionRule:
    account_raw = str(payload.get("account") or "").strip()
    if not account_raw:
        raise ConfigurationError("account is required for new refund rules")
    currency_raw = str(payload.get("currency") or "").strip()
    try:
        currency = validate_currency(currency_raw)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    cadence_raw = str(payload.get("cadence", "monthly")).strip().lower()
    cadence = cadence_raw if cadence_raw in _VALID_CADENCES else "monthly"
    raw_match = str(payload.get("merchant_match") or "").strip()
    if raw_match:
        try:
            re.compile(raw_match, re.IGNORECASE)
        except re.error as exc:
            raise ConfigurationError("Invalid merchant_match regex") from exc
        merchant_match = raw_match
    else:
        merchant_match = re.escape(slug)
    canonical_acct = (account_aliases or {}).get(account_raw, account_raw)
    return SubscriptionRule(
        slug=slug,
        merchant_match=merchant_match,
        account=canonical_acct,
        currency=currency,
        cadence=cast(CadenceType, cadence),
        expected_amount=expected,
        status="cancel_pending",
    )


def _apply_refund_action(
    store: StateStore,
    payload: dict[str, Any],
    account_aliases: dict[str, str] | None = None,
) -> tuple[str, str]:
    action = str(payload.get("action", "")).strip().lower()
    slug = str(payload.get("slug", "")).strip()
    if not slug:
        raise ConfigurationError("slug is required")
    if action == "set":
        expected = _parse_decimal(payload.get("expected_amount"), "expected_amount")
        due_raw = payload.get("due_by")
        if due_raw is None or str(due_raw).strip() == "":
            raise ConfigurationError("due_by (YYYY-MM-DD) is required")
        due_by = _parse_iso_or_today(due_raw)
        req_raw = payload.get("requested_at")
        requested_at = (
            _parse_iso_or_today(req_raw)
            if req_raw is not None and str(req_raw).strip() != ""
            else None
        )
        if slug not in store.subscriptions:
            store.subscriptions[slug] = _build_new_refund_rule(
                slug, payload, expected, account_aliases
            )
        store.set_refund(
            slug,
            expected_refund=expected,
            refund_due_by=due_by,
            requested_at=requested_at,
        )
        return action, slug
    if action == "clear":
        cleared_at = _parse_iso_or_today(payload.get("cleared_at"))
        store.clear_refund(slug, cleared_at=cleared_at)
        return action, slug
    raise ConfigurationError("action must be 'set' or 'clear'")


class SpendCombExtension(FavaExtensionBase):
    """SpendComb subscription and anomaly dashboard inside Fava."""

    report_title = "SpendComb"
    has_js_module = True

    def __init__(self, ledger: Any, config: str | None = None) -> None:
        super().__init__(ledger, config)
        opts = _parse_extension_options(self.config)
        self.main_bean = Path(ledger.beancount_file_path).resolve()
        self.ledger_root = self.main_bean.parent
        self.state_path = _resolve_confined_option(
            self.ledger_root, opts.get("state_path"), "spendcomb-state.yaml"
        )
        raw_cfg = opts.get("config_path")
        self.config_path: Path | None = (
            _resolve_confined_option(self.ledger_root, raw_cfg, "spendcomb.yaml")
            if raw_cfg is not None and str(raw_cfg).strip() != ""
            else None
        )
        self._config_read_only = bool(opts.get("read_only", False))
        self.write_beancount = bool(opts.get("write_beancount", True))
        self.default_lookback_days = _parse_positive_int(
            str(opts["lookback_days"]) if opts.get("lookback_days") is not None else None
        )
        self.default_active_only: bool | None = (
            bool(opts["active_only"]) if "active_only" in opts else None
        )
        raw_tok = str(opts.get("csrf_token") or "").strip()
        self._explicit_csrf_token: str | None = raw_tok if raw_tok and raw_tok.isascii() else None
        self._cached_csrf_token: str | None = None

    @property
    def csrf_token(self) -> str:
        """Lazily load or persist the CSRF token only when the extension is writable."""
        if self.is_read_only():
            return ""
        if self._explicit_csrf_token is not None:
            return self._explicit_csrf_token
        if self._cached_csrf_token is None:
            self._cached_csrf_token = _load_or_create_csrf_token(self.state_path)
        return self._cached_csrf_token

    def is_read_only(self) -> bool:
        """Return True if env var, extension config, or Fava app enforces read-only mode."""
        if self._config_read_only or _env_read_only():
            return True
        if has_app_context():
            return bool(current_app.config.get("READ_ONLY", False))
        return False

    def _run_scan(
        self,
        *,
        lookback_days: int | None = None,
        active_only: bool | None = None,
        as_of: datetime.date | None = None,
    ) -> tuple[ScanResult, StateStore, SpendCombConfig]:
        from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

        _, bc_data = _import_beancount()
        cfg = _build_scan_config(
            load_config(self.config_path),
            lookback_days=self.default_lookback_days if lookback_days is None else lookback_days,
            active_only=self.default_active_only if active_only is None else active_only,
        )
        store = StateStore.load(self.state_path)
        bean_directives = load_user_subscription_directives(self.ledger_root)
        scan_store = merge_subscription_rules(
            store,
            bean_directives,
            state_label=relative_state_label(self.state_path, self.ledger_root),
        )
        txs = []
        for entry in self.ledger.all_entries:
            txs.extend(_entry_to_transactions(entry, ledger_root=self.ledger_root, bc_data=bc_data))
        result = run_scan(txs, config=cfg, state=scan_store, as_of_date=as_of)
        return result, scan_store, cfg

    def _safe_as_of_arg(self) -> datetime.date | None:
        raw = request.args.get("as_of")
        if not raw:
            return None
        try:
            return _parse_iso_or_today(raw)
        except SpendCombError:
            return None

    def report_context(self) -> dict[str, Any]:
        """Build auto-escape-safe context dictionary for SpendCombExtension.html."""
        lookback = _parse_positive_int(request.args.get("lookback_days"))
        active_param = request.args.get("active_only")
        active_only = None if active_param is None else active_param.lower() in ("1", "true", "yes")
        as_of = self._safe_as_of_arg()
        conflict_error = ""
        try:
            result, store, _ = self._run_scan(
                lookback_days=lookback,
                active_only=active_only,
                as_of=as_of,
            )
            pending_refunds = [
                sub
                for sub in store.subscriptions.values()
                if sub.expected_refund is not None and sub.refund_cleared_at is None
            ]
            state_refund_slugs = frozenset(StateStore.load(self.state_path).subscriptions)
        except SubscriptionConflictError as exc:
            conflict_error = exc.public_message()
            result = ScanResult(as_of_date=as_of or datetime.date.today(), transactions_scanned=0)
            pending_refunds = []
            state_refund_slugs = frozenset()
        high_count = sum(1 for f in result.findings if f.severity == "high")
        read_only = self.is_read_only()
        return {
            "result": result,
            "pending_refunds": pending_refunds,
            "state_refund_slugs": state_refund_slugs,
            "write_beancount": self.write_beancount,
            "high_count": high_count,
            "conflict_error": conflict_error,
            "disclaimer": DISCLAIMER,
            "read_only": read_only,
            "csrf_token": "" if read_only else self.csrf_token,
            "state_name": self.state_path.name,
        }

    @_ext_endpoint("scan", ["GET"])
    def scan_endpoint(self) -> Any:
        """Return JSON scan output without exposing CSRF token."""
        lookback = _parse_positive_int(request.args.get("lookback_days"))
        active_param = request.args.get("active_only")
        active_only = None if active_param is None else active_param.lower() in ("1", "true", "yes")
        as_of_raw = request.args.get("as_of")
        try:
            as_of = _parse_iso_or_today(as_of_raw) if as_of_raw else None
            result, _, _ = self._run_scan(
                lookback_days=lookback,
                active_only=active_only,
                as_of=as_of,
            )
        except SubscriptionConflictError as exc:
            logger.warning("SpendComb Fava subscription conflict")
            return jsonify({"ok": False, "error": exc.public_message()}), 400
        except SpendCombError as exc:
            logger.warning("SpendComb Fava scan error: %s", type(exc).__name__)
            return jsonify({"ok": False, "error": "Invalid scan parameters or configuration"}), 400
        payload = scan_result_to_dict(result)
        payload.pop("state_path", None)
        payload["state_name"] = self.state_path.name
        return jsonify(payload)

    @_ext_endpoint("verdict", ["POST"])
    def verdict_endpoint(self) -> Any:
        """Record a triage verdict in state.yaml and optionally annotate Beancount."""
        read_only = self.is_read_only()
        payload, err = _validate_post_request(
            csrf_token="" if read_only else self.csrf_token,
            read_only=read_only,
        )
        if err is not None or payload is None:
            return err
        raw_tx_id = payload.get("tx_id")
        tx_id = raw_tx_id.strip() if isinstance(raw_tx_id, str) else ""
        verdict_raw = str(payload.get("verdict", "")).strip().lower()
        if not tx_id or verdict_raw not in _VALID_VERDICTS:
            return jsonify({"ok": False, "error": "Invalid tx_id or verdict"}), 400
        try:
            reviewed_at = _parse_iso_or_today(payload.get("reviewed_at"))
            cfg = load_config(self.config_path)
            supplied_fp = str(payload.get("fingerprint") or "").strip()
            slug_raw = payload.get("subscription_slug")
            res = persist_verdict_mutation(
                tx_id=tx_id,
                verdict=cast(VerdictType, verdict_raw),
                reviewed_at=reviewed_at,
                fingerprint=supplied_fp,
                subscription_slug=str(slug_raw) if slug_raw else None,
                note=str(payload.get("note", "")),
                state_path=self.state_path,
                cfg=cfg,
                target_path=self.main_bean,
                fmt="beancount",
                write_beancount=self.write_beancount,
                resolve_from_ledger=True,
            )
            if res.beancount_updated or res.subs_bean_updated:
                self.ledger.load_file()
            effective_tx_id = res.tx_id
            bean_updated = res.beancount_updated
            beancount_status = res.beancount_status
        except BeanWriteDisabledError as exc:
            return jsonify({"ok": False, "error": exc.public_message()}), 400
        except SubscriptionConflictError as exc:
            return jsonify({"ok": False, "error": exc.public_message()}), 400
        except TransactionNotFoundError:
            return jsonify({"ok": False, "error": "Transaction not found"}), 404
        except AmbiguousTransactionError:
            return jsonify({"ok": False, "error": "Ambiguous transaction fingerprint"}), 409
        except LedgerRollbackError:
            logger.warning("SpendComb Beancount rollback during verdict update")
            return jsonify({"ok": False, "error": "Ledger annotation rolled back"}), 500
        except SpendCombError as exc:
            logger.warning("SpendComb Fava verdict error: %s", type(exc).__name__)
            return jsonify({"ok": False, "error": "Invalid verdict request"}), 400
        return jsonify(
            {
                "ok": True,
                "tx_id": effective_tx_id,
                "verdict": verdict_raw,
                "beancount_updated": bean_updated,
                "beancount_status": beancount_status,
            }
        )

    @staticmethod
    def _parse_fava_refund_set_args(
        payload: Mapping[str, Any], cfg: SpendCombConfig
    ) -> dict[str, Any]:
        expected = _parse_decimal(payload.get("expected_amount"), "expected_amount")
        due_raw = payload.get("due_by")
        if due_raw is None or str(due_raw).strip() == "":
            raise ConfigurationError("due_by (YYYY-MM-DD) is required")
        due_by = _parse_iso_or_today(due_raw)
        req_raw = payload.get("requested_at")
        requested_at = (
            _parse_iso_or_today(req_raw)
            if req_raw is not None and str(req_raw).strip() != ""
            else None
        )
        # account/currency are only required when a new rule is created; that
        # is enforced in persist_refund_mutation once the slug is known.
        acct_raw = str(payload.get("account") or "").strip()
        currency_raw = str(payload.get("currency") or "").strip()
        currency = validate_currency(currency_raw) if currency_raw else ""
        cadence_raw = str(payload.get("cadence", "monthly")).strip().lower()
        cadence = cadence_raw if cadence_raw in _VALID_CADENCES else "monthly"
        raw_match = str(payload.get("merchant_match") or "").strip()
        if raw_match:
            try:
                re.compile(raw_match, re.IGNORECASE)
            except re.error as exc:
                raise ConfigurationError("Invalid merchant_match regex") from exc
        return {
            "expected_refund": expected,
            "refund_due_by": due_by,
            "requested_at": requested_at,
            "account": cfg.account_aliases.get(acct_raw, acct_raw) if acct_raw else "",
            "currency": currency,
            "cadence": cast(CadenceType, cadence),
            "merchant_match": raw_match or None,
            "merchant_match_explicit": bool(raw_match),
        }

    @_ext_endpoint("refund", ["POST"])
    def refund_endpoint(self) -> Any:
        """Set or clear an expected refund entry in state.yaml or subscriptions.bean."""
        read_only = self.is_read_only()
        payload, err = _validate_post_request(
            csrf_token="" if read_only else self.csrf_token,
            read_only=read_only,
        )
        if err is not None or payload is None:
            return err
        try:
            cfg = load_config(self.config_path)
            action = str(payload.get("action", "")).strip().lower()
            slug = str(payload.get("slug", "")).strip()
            if not slug:
                raise ConfigurationError("slug is required")
            if action == "set":
                set_kwargs = self._parse_fava_refund_set_args(payload, cfg)
                if set_kwargs["merchant_match"] is None:
                    set_kwargs["merchant_match"] = re.escape(slug)
                res = persist_refund_mutation(
                    action="set",
                    slug=slug,
                    state_path=self.state_path,
                    cfg=cfg,
                    target_path=self.main_bean,
                    fmt="beancount",
                    write_beancount=self.write_beancount,
                    **set_kwargs,
                )
            elif action == "clear":
                res = persist_refund_mutation(
                    action="clear",
                    slug=slug,
                    state_path=self.state_path,
                    cfg=cfg,
                    target_path=self.main_bean,
                    fmt="beancount",
                    write_beancount=self.write_beancount,
                    cleared_at=_parse_iso_or_today(payload.get("cleared_at")),
                )
            else:
                raise ConfigurationError("action must be 'set' or 'clear'")
            if res.subs_bean_updated:
                self.ledger.load_file()
        except BeanWriteDisabledError as exc:
            return jsonify({"ok": False, "error": exc.public_message()}), 400
        except SubscriptionConflictError as exc:
            return jsonify({"ok": False, "error": exc.public_message()}), 400
        except LedgerRollbackError:
            logger.warning("SpendComb Beancount rollback during refund update")
            return jsonify({"ok": False, "error": "Ledger refund update rolled back"}), 500
        except (SpendCombError, ValueError) as exc:
            logger.warning("SpendComb Fava refund error: %s", type(exc).__name__)
            return jsonify({"ok": False, "error": "Invalid refund request"}), 400
        return jsonify({"ok": True, "action": res.action, "slug": res.slug})
