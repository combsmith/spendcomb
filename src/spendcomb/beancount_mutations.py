"""Shared lock-ordered, rollback-safe mutation coordinator for CLI, Fava, and MCP."""

from __future__ import annotations

import datetime
import fcntl
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import PinnedDir, reject_symlink_ancestors
from spendcomb.config import SpendCombConfig
from spendcomb.exceptions import BeanWriteDisabledError, ConfigurationError
from spendcomb.models import CadenceType, SubscriptionRule, Transaction, VerdictType
from spendcomb.normalize import merchant_pattern_matches, normalize_account
from spendcomb.sanitizers import validate_currency
from spendcomb.state import (
    StateStore,
    merge_subscription_rules,
    relative_state_label,
    resolve_target_transaction,
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_BEAN_SUFFIXES = (".bean", ".beancount")


@dataclass(frozen=True)
class VerdictMutationResult:
    """Outcome of a coordinated verdict write across state.yaml and Beancount."""

    tx_id: str
    beancount_updated: bool
    beancount_status: str
    subs_bean_updated: bool
    subscription_slug: str | None


@dataclass(frozen=True)
class RefundMutationResult:
    """Outcome of a coordinated refund set/clear write across state.yaml and subscriptions.bean."""

    action: str
    slug: str
    destination: str
    subs_bean_updated: bool


@contextmanager
def state_file_lock(state_path: Path) -> Iterator[None]:
    """Acquire exclusive flock on .<state_path.name>.lock via PinnedDir (outer lock)."""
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


def restore_state_bytes(state_path: Path, prior_state_bytes: bytes | None) -> None:
    """Restore exact prior state.yaml bytes or unlink a newly created state file."""
    if prior_state_bytes is None:
        if state_path.parent.exists():
            with PinnedDir(state_path.parent) as pdir:
                pdir.unlink_if_exists(state_path.name)
        return
    with PinnedDir(state_path.parent) as pdir:
        pdir.write_atomic(
            state_path.name,
            lambda h: h.write(prior_state_bytes.decode("utf-8")),
            mode=0o600,
        )


def is_beancount_target(target_path: Path | None, fmt: str = "auto") -> bool:
    """Return True when target_path points to a Beancount ledger."""
    if target_path is None:
        return False
    fmt_lower = fmt.lower()
    if fmt_lower == "beancount":
        return True
    return fmt_lower == "auto" and target_path.suffix.lower() in _BEAN_SUFFIXES


def _match_subscription_slug(
    store: StateStore,
    matched_tx: Transaction,
    merchant_key: str,
    account_aliases: Mapping[str, str] | None,
) -> str | None:
    if not merchant_key:
        return None
    canonical_acct = normalize_account(matched_tx.account, dict(account_aliases or {}))
    for sub in store.subscriptions.values():
        if (
            sub.account == canonical_acct
            and sub.currency == matched_tx.currency
            and merchant_pattern_matches(sub.merchant_match, merchant_key)
        ):
            return sub.slug
    return None


def _compose_bean_edits(
    tx_edit: tuple[Path, str, str] | None,
    subs_edit: tuple[Path, str, str] | None,
    *,
    apply_subs_onto: Callable[[str], str] | None = None,
) -> tuple[list[tuple[Path, str]], bool, bool]:
    edits: list[tuple[Path, str]] = []
    tx_changed = False
    subs_changed = False
    if (
        tx_edit is not None
        and subs_edit is not None
        and tx_edit[0].resolve() == subs_edit[0].resolve()
    ):
        tx_target, tx_orig, tx_updated = tx_edit
        combined = apply_subs_onto(tx_updated) if apply_subs_onto is not None else tx_updated
        tx_changed = tx_updated != tx_orig
        subs_changed = combined != tx_updated
        if combined != tx_orig:
            edits.append((tx_target, combined))
        return edits, tx_changed, subs_changed
    if tx_edit is not None:
        tx_target, tx_orig, tx_updated = tx_edit
        tx_changed = tx_updated != tx_orig
        if tx_changed:
            edits.append((tx_target, tx_updated))
    if subs_edit is not None:
        subs_target, subs_orig, subs_updated = subs_edit
        subs_changed = subs_updated != subs_orig
        if subs_changed:
            edits.append((subs_target, subs_updated))
    return edits, tx_changed, subs_changed


def _validate_explicit_merchant_match(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not raw.strip() or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"Invalid merchant_match regex: {raw!r}")
    try:
        re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise ConfigurationError(f"Invalid merchant_match regex {raw!r}: {exc}") from exc
    return raw


def _commit_bean_then_state(
    adapter: Any,
    edits: Sequence[tuple[Path, str]],
    commit_state: Callable[[], object],
    *,
    pre_entries: Sequence[Any],
    pre_errors: Sequence[Any],
    pre_options: Mapping[str, Any],
) -> None:
    """Commit bean edits, then state.yaml; restore the bean files if the state commit fails."""
    snapshots = (
        [snap for snap, _ in adapter._collect_snapshots(edits, pre_options)] if edits else []
    )
    if edits:
        adapter._commit_bean_edits(
            edits,
            pre_entries=pre_entries,
            pre_errors=pre_errors,
            pre_options=pre_options,
            expected_entry_count=len(pre_entries),
        )
    try:
        commit_state()
    except BaseException:
        if snapshots:
            adapter._restore_snapshots(snapshots)
        raise


def _commit_verdict_bean(
    adapter: Any,
    rec: Any,
    *,
    state_path: Path,
    raw_store: StateStore,
    pre_entries: Sequence[Any],
    pre_errors: Sequence[Any],
    pre_options: Mapping[str, Any],
    bc_data: Any,
    write_tx: bool,
    subs_slug_to_cancel: str | None,
    eff_canceled_at: datetime.date,
) -> tuple[bool, bool, str]:
    from spendcomb.adapters.beancount_subscriptions import (
        USER_SUBSCRIPTIONS_FILENAME,
        apply_subscription_directive_edit,
    )

    tx_edit = (
        adapter.prepare_verdict_edit(rec, pre_entries=pre_entries, bc_data=bc_data)
        if write_tx
        else None
    )
    subs_edit: tuple[Path, str, str] | None = None
    apply_onto: Callable[[str], str] | None = None
    if subs_slug_to_cancel is not None:
        set_fields = {"status": "canceled", "canceled_at": eff_canceled_at}
        subs_edit = adapter.prepare_subscriptions_edit(subs_slug_to_cancel, set_fields=set_fields)
        apply_onto = lambda text: apply_subscription_directive_edit(  # noqa: E731
            text,
            rel_file=USER_SUBSCRIPTIONS_FILENAME,
            slug=subs_slug_to_cancel,
            set_fields=set_fields,
        )
    edits, tx_changed, subs_changed = _compose_bean_edits(
        tx_edit, subs_edit, apply_subs_onto=apply_onto
    )
    with raw_store.staged_save(state_path) as commit_state:
        _commit_bean_then_state(
            adapter,
            edits,
            commit_state,
            pre_entries=pre_entries,
            pre_errors=pre_errors,
            pre_options=pre_options,
        )
    if not write_tx:
        return False, subs_changed, ("updated" if subs_changed else "disabled")
    if tx_edit is None:
        return False, subs_changed, "skipped"
    return True, subs_changed, "updated"


def _resolve_ledger_verdict_subject(
    pre_entries: Sequence[Any],
    *,
    ledger_root: Path,
    bc_data: Any,
    tx_id: str,
    verdict: VerdictType,
    fingerprint: str,
    subscription_slug: str | None,
    cfg: SpendCombConfig,
    scan_store: StateStore,
) -> tuple[str, str, str, str | None]:
    from spendcomb.adapters.beancount_adapter import _entry_to_transactions

    fresh_txs: list[Transaction] = []
    for entry in pre_entries:
        fresh_txs.extend(_entry_to_transactions(entry, ledger_root=ledger_root, bc_data=bc_data))
    eff_fp, canonical_mkey, matched_tx = resolve_target_transaction(
        fresh_txs,
        tx_id=tx_id,
        supplied_fp=fingerprint.strip(),
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
        subscriptions=tuple(scan_store.subscriptions.values()),
    )
    eff_slug = subscription_slug
    if verdict == "cancel" and eff_slug is None:
        eff_slug = _match_subscription_slug(
            scan_store, matched_tx, canonical_mkey, cfg.account_aliases
        )
    return matched_tx.tx_id, eff_fp, canonical_mkey, eff_slug


def _try_match_slug_soft(
    pre_entries: Sequence[Any],
    *,
    ledger_root: Path,
    bc_data: Any,
    tx_id: str,
    fingerprint: str,
    cfg: SpendCombConfig,
    scan_store: StateStore,
) -> str | None:
    from spendcomb.adapters.beancount_adapter import _entry_to_transactions
    from spendcomb.exceptions import AmbiguousTransactionError, TransactionNotFoundError

    fresh_txs: list[Transaction] = []
    for entry in pre_entries:
        fresh_txs.extend(_entry_to_transactions(entry, ledger_root=ledger_root, bc_data=bc_data))
    try:
        _, canonical_mkey, matched_tx = resolve_target_transaction(
            fresh_txs,
            tx_id=tx_id,
            supplied_fp=fingerprint.strip(),
            account_aliases=cfg.account_aliases,
            merchant_aliases=cfg.merchant_aliases,
            subscriptions=tuple(scan_store.subscriptions.values()),
        )
    except (TransactionNotFoundError, AmbiguousTransactionError):
        return None
    return _match_subscription_slug(scan_store, matched_tx, canonical_mkey, cfg.account_aliases)


def _persist_verdict_beancount(
    *,
    tx_id: str,
    verdict: VerdictType,
    reviewed_at: datetime.date,
    canceled_at: datetime.date | None,
    fingerprint: str,
    merchant_key: str | None,
    subscription_slug: str | None,
    note: str,
    state_path: Path,
    cfg: SpendCombConfig,
    target_path: Path,
    ledger_root: Path,
    write_beancount: bool,
    resolve_from_ledger: bool,
    ensure_new_rule: Callable[[StateStore, str, datetime.date], None] | None,
) -> VerdictMutationResult:
    from spendcomb.adapters.beancount_adapter import (
        BeancountAdapter,
        _import_beancount,
        _ledger_lock,
        _load_beancount_uncached,
    )
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives

    raw_store = StateStore.load(state_path)
    adapter = BeancountAdapter(
        target_path,
        ledger_root=ledger_root,
        flag_transactions=cfg.flag_transactions,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    eff_canceled_at = canceled_at or reviewed_at
    with _ledger_lock(adapter.ledger_root):
        bean_directives = load_user_subscription_directives(ledger_root)
        bean_by_slug = {d.rule.slug: d for d in bean_directives}
        scan_store = merge_subscription_rules(
            raw_store,
            bean_directives,
            state_label=relative_state_label(state_path, ledger_root),
        )
        _, bc_data = _import_beancount()
        pre_entries, pre_errors, pre_options = _load_beancount_uncached(adapter.main_bean)
        eff_mkey: str | None
        eff_slug: str | None
        if resolve_from_ledger:
            eff_tx_id, eff_fp, eff_mkey, eff_slug = _resolve_ledger_verdict_subject(
                pre_entries,
                ledger_root=adapter.ledger_root,
                bc_data=bc_data,
                tx_id=tx_id,
                verdict=verdict,
                fingerprint=fingerprint,
                subscription_slug=subscription_slug,
                cfg=cfg,
                scan_store=scan_store,
            )
        else:
            eff_tx_id, eff_fp, eff_mkey, eff_slug = (
                tx_id,
                fingerprint,
                merchant_key,
                subscription_slug,
            )
            if verdict == "cancel" and eff_slug is None:
                eff_slug = _try_match_slug_soft(
                    pre_entries,
                    ledger_root=adapter.ledger_root,
                    bc_data=bc_data,
                    tx_id=tx_id,
                    fingerprint=fingerprint,
                    cfg=cfg,
                    scan_store=scan_store,
                )
        subs_slug_to_cancel: str | None = None
        state_slug_arg: str | None = eff_slug
        if verdict == "cancel" and eff_slug is not None:
            if eff_slug in bean_by_slug:
                if not write_beancount:
                    raise BeanWriteDisabledError(
                        "Cannot update rule in subscriptions.bean while write_beancount is disabled"
                    )
                subs_slug_to_cancel = eff_slug
                # Update state.yaml only if already defined there; never copy bean-only rules.
                state_slug_arg = eff_slug if eff_slug in raw_store.subscriptions else None
            elif ensure_new_rule is not None and eff_slug not in raw_store.subscriptions:
                ensure_new_rule(raw_store, eff_slug, eff_canceled_at)
        rec = raw_store.record_verdict(
            tx_id=eff_tx_id,
            fingerprint=eff_fp,
            verdict=verdict,
            reviewed_at=reviewed_at,
            merchant_key=eff_mkey,
            subscription_slug=state_slug_arg,
            canceled_at=eff_canceled_at if verdict == "cancel" else None,
            note=note,
        )
        bean_updated, subs_changed, status = _commit_verdict_bean(
            adapter,
            rec,
            state_path=state_path,
            raw_store=raw_store,
            pre_entries=pre_entries,
            pre_errors=pre_errors,
            pre_options=pre_options,
            bc_data=bc_data,
            write_tx=write_beancount,
            subs_slug_to_cancel=subs_slug_to_cancel,
            eff_canceled_at=eff_canceled_at,
        )
    return VerdictMutationResult(
        tx_id=eff_tx_id,
        beancount_updated=bean_updated,
        beancount_status=status,
        subs_bean_updated=subs_changed,
        subscription_slug=eff_slug,
    )


def persist_verdict_mutation(
    *,
    tx_id: str,
    verdict: VerdictType,
    reviewed_at: datetime.date,
    canceled_at: datetime.date | None = None,
    fingerprint: str = "",
    merchant_key: str | None = None,
    subscription_slug: str | None = None,
    note: str = "",
    state_path: Path,
    cfg: SpendCombConfig,
    target_path: Path | None = None,
    fmt: str = "auto",
    write_beancount: bool = True,
    resolve_from_ledger: bool = False,
    ensure_new_rule: Callable[[StateStore, str, datetime.date], None] | None = None,
) -> VerdictMutationResult:
    """Persist a verdict atomically across state.yaml and Beancount using strict lock order."""
    with state_file_lock(state_path):
        if is_beancount_target(target_path, fmt):
            assert target_path is not None
            safe_target = reject_symlink_ancestors(target_path)
            resolved_target = safe_target.resolve()
            return _persist_verdict_beancount(
                tx_id=tx_id,
                verdict=verdict,
                reviewed_at=reviewed_at,
                canceled_at=canceled_at,
                fingerprint=fingerprint,
                merchant_key=merchant_key,
                subscription_slug=subscription_slug,
                note=note,
                state_path=state_path,
                cfg=cfg,
                target_path=resolved_target,
                ledger_root=resolved_target.parent,
                write_beancount=write_beancount,
                resolve_from_ledger=resolve_from_ledger,
                ensure_new_rule=ensure_new_rule,
            )
        raw_store = StateStore.load(state_path)
        eff_canceled = canceled_at or reviewed_at
        if verdict == "cancel" and subscription_slug is not None and ensure_new_rule is not None:
            ensure_new_rule(raw_store, subscription_slug, eff_canceled)
        raw_store.record_verdict(
            tx_id=tx_id,
            fingerprint=fingerprint,
            verdict=verdict,
            reviewed_at=reviewed_at,
            merchant_key=merchant_key,
            subscription_slug=subscription_slug,
            canceled_at=eff_canceled if verdict == "cancel" else None,
            note=note,
        )
        raw_store.save(state_path)
    return VerdictMutationResult(
        tx_id=tx_id,
        beancount_updated=False,
        beancount_status="disabled",
        subs_bean_updated=False,
        subscription_slug=subscription_slug,
    )


def _require_new_rule_fields(account: str | None, currency: str | None) -> tuple[str, str]:
    if not account or not account.strip():
        raise ConfigurationError("account is required for new refund rules")
    try:
        norm_cur = validate_currency(currency or "")
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    return account.strip(), norm_cur


def validate_rule_owner(
    rule: SubscriptionRule,
    *,
    account: str | None,
    currency: str | None,
) -> None:
    """Reject mutations when supplied account/currency conflict with an existing rule."""
    if account is not None and account.strip() and rule.account != account.strip():
        raise ConfigurationError(
            f"Subscription {rule.slug!r} belongs to account {rule.account!r}, "
            f"not {account.strip()!r}"
        )
    if currency is not None and currency.strip() and rule.currency != currency.strip().upper():
        raise ConfigurationError(
            f"Subscription {rule.slug!r} uses currency {rule.currency!r}, "
            f"not {currency.strip().upper()!r}"
        )


def _apply_state_refund(
    raw_store: StateStore,
    *,
    action: str,
    slug: str,
    expected_refund: Decimal | None,
    refund_due_by: datetime.date | None,
    requested_at: datetime.date | None,
    cleared_at: datetime.date | None,
    account: str | None,
    currency: str | None,
    cadence: CadenceType,
    merchant_match: str,
    merchant_match_explicit: bool,
    owner_account: str | None = None,
    owner_currency: str | None = None,
) -> None:
    if action == "set":
        assert expected_refund is not None and refund_due_by is not None
        if slug in raw_store.subscriptions:
            validate_rule_owner(
                raw_store.subscriptions[slug], account=owner_account, currency=owner_currency
            )
        else:
            norm_acct, norm_cur = _require_new_rule_fields(account, currency)
            raw_store.subscriptions[slug] = SubscriptionRule(
                slug=slug,
                merchant_match=merchant_match,
                account=norm_acct,
                currency=norm_cur,
                cadence=cadence,
                expected_amount=expected_refund,
                status="cancel_pending",
            )
        updated = raw_store.set_refund(
            slug,
            expected_refund=expected_refund,
            refund_due_by=refund_due_by,
            requested_at=requested_at,
        )
        if merchant_match_explicit:
            raw_store.subscriptions[slug] = replace(updated, merchant_match=merchant_match)
        return
    if action == "clear":
        assert cleared_at is not None
        raw_store.clear_refund(slug, cleared_at=cleared_at)
        return
    raise ConfigurationError("action must be 'set' or 'clear'")


def _build_refund_bean_fields(
    *,
    action: str,
    merged_rule: SubscriptionRule,
    expected_refund: Decimal | None,
    refund_due_by: datetime.date | None,
    requested_at: datetime.date | None,
    cleared_at: datetime.date | None,
    merchant_match: str,
    merchant_match_explicit: bool,
) -> tuple[dict[str, Any], tuple[str, ...], datetime.date | None]:
    if action == "set":
        assert expected_refund is not None and refund_due_by is not None
        eff_req = requested_at or merged_rule.refund_requested_at or merged_rule.canceled_at
        set_fields: dict[str, Any] = {
            "expected_refund": expected_refund,
            "refund_due_by": refund_due_by,
        }
        if eff_req is not None:
            set_fields["refund_requested_at"] = eff_req
        if merchant_match_explicit:
            set_fields["merchant_match"] = merchant_match
        return set_fields, ("refund_cleared_at",), eff_req
    if action == "clear":
        assert cleared_at is not None
        return {"refund_cleared_at": cleared_at}, (), None
    raise ConfigurationError("action must be 'set' or 'clear'")


def _commit_refund_edit_bean(
    *,
    action: str,
    slug: str,
    merged_rule: SubscriptionRule,
    raw_store: StateStore,
    state_path: Path,
    adapter: Any,
    expected_refund: Decimal | None,
    refund_due_by: datetime.date | None,
    requested_at: datetime.date | None,
    cleared_at: datetime.date | None,
    merchant_match: str,
    merchant_match_explicit: bool,
) -> RefundMutationResult:
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached

    set_fields, clear_fields, eff_req = _build_refund_bean_fields(
        action=action,
        merged_rule=merged_rule,
        expected_refund=expected_refund,
        refund_due_by=refund_due_by,
        requested_at=requested_at,
        cleared_at=cleared_at,
        merchant_match=merchant_match,
        merchant_match_explicit=merchant_match_explicit,
    )
    in_state = slug in raw_store.subscriptions
    # Caller already holds _ledger_lock(adapter.ledger_root).
    target, original, updated = adapter.prepare_subscriptions_edit(
        slug, set_fields=set_fields, clear_fields=clear_fields
    )
    pre_entries, pre_errors, pre_options = _load_beancount_uncached(adapter.main_bean)
    subs_changed = updated != original
    if in_state:
        _apply_state_refund(
            raw_store,
            action=action,
            slug=slug,
            expected_refund=expected_refund,
            refund_due_by=refund_due_by,
            requested_at=eff_req,
            cleared_at=cleared_at,
            account=merged_rule.account,
            currency=merged_rule.currency,
            cadence=merged_rule.cadence,
            merchant_match=merchant_match,
            merchant_match_explicit=merchant_match_explicit,
        )
        with raw_store.staged_save(state_path) as commit_state:
            _commit_bean_then_state(
                adapter,
                [(target, updated)] if subs_changed else [],
                commit_state,
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
            )
    elif subs_changed:
        adapter._commit_bean_edits(
            [(target, updated)],
            pre_entries=pre_entries,
            pre_errors=pre_errors,
            pre_options=pre_options,
            expected_entry_count=len(pre_entries),
        )
    dest = "both" if in_state else "subscriptions.bean"
    return RefundMutationResult(
        action=action, slug=slug, destination=dest, subs_bean_updated=subs_changed
    )


def _append_new_refund_bean(
    adapter: Any,
    *,
    action: str,
    slug: str,
    expected_refund: Decimal,
    refund_due_by: datetime.date,
    requested_at: datetime.date | None,
    account: str | None,
    currency: str | None,
    cadence: CadenceType,
    merchant_match: str,
) -> RefundMutationResult:
    from spendcomb.adapters.beancount_adapter import _included_paths, _load_beancount_uncached

    norm_acct, norm_cur = _require_new_rule_fields(account, currency)
    new_rule = SubscriptionRule(
        slug=slug,
        merchant_match=merchant_match,
        account=norm_acct,
        currency=norm_cur,
        cadence=cadence,
        expected_amount=expected_refund,
        status="cancel_pending",
        expected_refund=expected_refund,
        refund_due_by=refund_due_by,
        refund_requested_at=requested_at,
    )
    # Caller already holds _ledger_lock(adapter.ledger_root).
    target, orig_text, updated = adapter.prepare_subscriptions_append(
        new_rule, directive_date=requested_at or datetime.date.today()
    )
    pre_entries, pre_errors, pre_options = _load_beancount_uncached(
        adapter.main_bean, allow_missing_includes=(target,)
    )
    exp_count = (
        len(pre_entries) + 1
        if (
            orig_text is not None
            and target.resolve() in _included_paths(adapter.main_bean, pre_options)
        )
        else (len(pre_entries) if orig_text is not None else None)
    )
    adapter._commit_bean_edits(
        [(target, updated)],
        pre_entries=pre_entries,
        pre_errors=pre_errors,
        pre_options=pre_options,
        expected_entry_count=exp_count,
    )
    return RefundMutationResult(
        action=action,
        slug=slug,
        destination="subscriptions.bean",
        subs_bean_updated=True,
    )


def persist_refund_mutation(
    *,
    action: str,
    slug: str,
    state_path: Path,
    cfg: SpendCombConfig,
    target_path: Path | None = None,
    fmt: str = "auto",
    write_beancount: bool = True,
    expected_refund: Decimal | None = None,
    refund_due_by: datetime.date | None = None,
    requested_at: datetime.date | None = None,
    cleared_at: datetime.date | None = None,
    account: str | None = "Liabilities:Default",
    currency: str | None = "USD",
    cadence: CadenceType = "monthly",
    merchant_match: str | None = None,
    merchant_match_explicit: bool = False,
    owner_account: str | None = None,
    owner_currency: str | None = None,
) -> RefundMutationResult:
    """Persist refund set/clear across state.yaml and/or subscriptions.bean safely."""
    validated_match = _validate_explicit_merchant_match(
        merchant_match if merchant_match_explicit else None
    )
    eff_match = validated_match if validated_match is not None else re.escape(slug)
    with state_file_lock(state_path):
        raw_store = StateStore.load(state_path)
        if not is_beancount_target(target_path, fmt):
            _apply_state_refund(
                raw_store,
                action=action,
                slug=slug,
                expected_refund=expected_refund,
                refund_due_by=refund_due_by,
                requested_at=requested_at,
                cleared_at=cleared_at,
                account=account,
                currency=currency,
                cadence=cadence,
                merchant_match=eff_match,
                merchant_match_explicit=merchant_match_explicit,
                owner_account=owner_account,
                owner_currency=owner_currency,
            )
            raw_store.save(state_path)
            return RefundMutationResult(
                action=action, slug=slug, destination="state.yaml", subs_bean_updated=False
            )
        from spendcomb.adapters.beancount_adapter import BeancountAdapter, _ledger_lock
        from spendcomb.adapters.beancount_subscriptions import (
            USER_SUBSCRIPTIONS_FILENAME,
            load_user_subscription_directives,
        )

        assert target_path is not None
        safe_target = reject_symlink_ancestors(target_path)
        resolved_target = safe_target.resolve()
        ledger_root = resolved_target.parent
        adapter = BeancountAdapter(
            resolved_target,
            ledger_root=ledger_root,
            flag_transactions=cfg.flag_transactions,
            account_aliases=cfg.account_aliases,
            merchant_aliases=cfg.merchant_aliases,
        )
        with _ledger_lock(adapter.ledger_root):
            bean_directives = load_user_subscription_directives(ledger_root)
            bean_by_slug = {d.rule.slug: d for d in bean_directives}
            merged_store = merge_subscription_rules(
                raw_store,
                bean_directives,
                state_label=relative_state_label(state_path, ledger_root),
            )
            if slug in bean_by_slug:
                if not write_beancount:
                    raise BeanWriteDisabledError(
                        "Cannot update rule in subscriptions.bean while write_beancount is disabled"
                    )
                if action == "set":
                    validate_rule_owner(
                        merged_store.subscriptions[slug],
                        account=owner_account,
                        currency=owner_currency,
                    )
                return _commit_refund_edit_bean(
                    action=action,
                    slug=slug,
                    merged_rule=merged_store.subscriptions[slug],
                    raw_store=raw_store,
                    state_path=state_path,
                    adapter=adapter,
                    expected_refund=expected_refund,
                    refund_due_by=refund_due_by,
                    requested_at=requested_at,
                    cleared_at=cleared_at,
                    merchant_match=eff_match,
                    merchant_match_explicit=merchant_match_explicit,
                )
            subs_path = ledger_root / USER_SUBSCRIPTIONS_FILENAME
            if (
                action == "set"
                and slug not in raw_store.subscriptions
                and os.path.lexists(subs_path)
                and write_beancount
            ):
                assert expected_refund is not None and refund_due_by is not None
                return _append_new_refund_bean(
                    adapter,
                    action=action,
                    slug=slug,
                    expected_refund=expected_refund,
                    refund_due_by=refund_due_by,
                    requested_at=requested_at,
                    account=account,
                    currency=currency,
                    cadence=cadence,
                    merchant_match=eff_match,
                )
            _apply_state_refund(
                raw_store,
                action=action,
                slug=slug,
                expected_refund=expected_refund,
                refund_due_by=refund_due_by,
                requested_at=requested_at,
                cleared_at=cleared_at,
                account=account,
                currency=currency,
                cadence=cadence,
                merchant_match=eff_match,
                merchant_match_explicit=merchant_match_explicit,
                owner_account=owner_account,
                owner_currency=owner_currency,
            )
            raw_store.save(state_path)
    return RefundMutationResult(
        action=action, slug=slug, destination="state.yaml", subs_bean_updated=False
    )
