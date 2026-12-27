"""Shared lock-ordered, rollback-safe mutation coordinator for CLI, Fava, and MCP."""

from __future__ import annotations

import datetime
import fcntl
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path
from typing import Any

from spendcomb._safe_io import PinnedDir, reject_symlink_ancestors
from spendcomb.config import SpendCombConfig
from spendcomb.exceptions import BeanWriteDisabledError, ConfigurationError, LedgerRollbackError
from spendcomb.models import CadenceType, SubscriptionRule, Transaction, VerdictRecord, VerdictType
from spendcomb.normalize import merchant_pattern_matches, normalize_account
from spendcomb.sanitizers import validate_currency
from spendcomb.state import (
    StateStore,
    merge_subscription_rules,
    relative_state_label,
    resolve_target_transaction,
    tx_fingerprint,
)
from spendcomb.triage import resolve_subscription_slug
from spendcomb.verdict_patch import (
    MatchedPatch,
    MatchedTransaction,
    ParsedPatch,
    RefundPatchRow,
    VerdictPatchRow,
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
    preserve_existing_canceled_at: bool = False,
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
                bean_rule = bean_by_slug[eff_slug].rule
                if (
                    preserve_existing_canceled_at
                    and bean_rule.status == "canceled"
                    and bean_rule.canceled_at is not None
                ):
                    eff_canceled_at = bean_rule.canceled_at
            elif eff_slug in raw_store.subscriptions:
                existing_state_rule = raw_store.subscriptions[eff_slug]
                if (
                    preserve_existing_canceled_at
                    and existing_state_rule.status == "canceled"
                    and existing_state_rule.canceled_at is not None
                ):
                    eff_canceled_at = existing_state_rule.canceled_at
                elif ensure_new_rule is not None:
                    ensure_new_rule(raw_store, eff_slug, eff_canceled_at)
            elif ensure_new_rule is not None:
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
    preserve_existing_canceled_at: bool = False,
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
                preserve_existing_canceled_at=preserve_existing_canceled_at,
            )
        raw_store = StateStore.load(state_path)
        eff_canceled = canceled_at or reviewed_at
        if verdict == "cancel" and subscription_slug is not None:
            existing_rule = raw_store.subscriptions.get(subscription_slug)
            if (
                preserve_existing_canceled_at
                and existing_rule is not None
                and existing_rule.status == "canceled"
                and existing_rule.canceled_at is not None
            ):
                eff_canceled = existing_rule.canceled_at
            elif ensure_new_rule is not None:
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


def ensure_canceled_subscription_rule(
    store: StateStore,
    *,
    slug: str,
    canceled_at: datetime.date,
    expected_amount: Decimal | None,
    account: str,
    currency: str,
    merchant_match: str,
    cadence: CadenceType = "monthly",
    owner_account: str | None = None,
    owner_currency: str | None = None,
) -> None:
    """Create a canceled subscription rule when absent, or validate owner when present."""
    if slug in store.subscriptions:
        validate_rule_owner(
            store.subscriptions[slug], account=owner_account, currency=owner_currency
        )
        return
    if expected_amount is None or not expected_amount.is_finite() or expected_amount <= Decimal(0):
        raise ConfigurationError(
            f"Subscription rule {slug!r} does not exist in state.yaml; pass "
            "--expected-amount or a matching --target transaction to create it."
        )
    store.subscriptions[slug] = SubscriptionRule(
        slug=slug,
        merchant_match=merchant_match,
        account=account,
        currency=currency.upper(),
        cadence=cadence,
        expected_amount=expected_amount,
        status="canceled",
        canceled_at=canceled_at,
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


def _group_txs_by_source_file(txs: Sequence[Transaction]) -> dict[str, list[Transaction]]:
    grouped: dict[str, list[Transaction]] = {}
    for tx in txs:
        rel_file = dict(tx.external_refs).get("source_file")
        if rel_file:
            grouped.setdefault(rel_file, []).append(tx)
    return grouped


def build_bc_id_remap(
    pre_txs: Sequence[Transaction],
    post_txs: Sequence[Transaction],
) -> dict[str, str]:
    """Map generated bc-<hash> IDs before and after line-shifting Beancount edits."""
    pre_by_file = _group_txs_by_source_file(pre_txs)
    post_by_file = _group_txs_by_source_file(post_txs)
    remap: dict[str, str] = {}
    for rel_file, old_list in pre_by_file.items():
        new_list = post_by_file.get(rel_file, ())
        if len(old_list) != len(new_list):
            raise LedgerRollbackError(
                f"Transaction count changed in {rel_file} during annotation "
                f"({len(old_list)}->{len(new_list)}); rolled back."
            )
        for old_tx, new_tx in zip(old_list, new_list, strict=True):
            old_sig = (
                old_tx.posted_date,
                old_tx.account,
                old_tx.currency,
                old_tx.amount,
                old_tx.payee,
            )
            new_sig = (
                new_tx.posted_date,
                new_tx.account,
                new_tx.currency,
                new_tx.amount,
                new_tx.payee,
            )
            if old_sig != new_sig:
                raise LedgerRollbackError(
                    f"Transaction identity mismatch in {rel_file} during annotation; rolled back."
                )
            if old_tx.tx_id.startswith("bc-") and old_tx.tx_id != new_tx.tx_id:
                remap[old_tx.tx_id] = new_tx.tx_id
    return remap


def _remap_single_verdict(
    key: str,
    rec: VerdictRecord,
    remap: Mapping[str, str],
) -> tuple[str, VerdictRecord, bool]:
    if key not in remap:
        return key, rec, False
    new_id = remap[key]
    old_placeholder = tx_fingerprint("unknown", "USD", rec.reviewed_at, Decimal("0"), key)
    eff_fp = (
        tx_fingerprint("unknown", "USD", rec.reviewed_at, Decimal("0"), new_id)
        if rec.fingerprint == old_placeholder
        else rec.fingerprint
    )
    return new_id, replace(rec, tx_id=new_id, fingerprint=eff_fp), True


def remap_saved_verdicts(raw_store: StateStore, remap: Mapping[str, str]) -> int:
    """Re-key saved verdicts whose generated bc-<hash> IDs shifted during annotation."""
    if not remap or not raw_store.verdicts:
        return 0
    new_verdicts: dict[str, VerdictRecord] = {}
    remapped = 0
    for key, rec in raw_store.verdicts.items():
        dst_id, updated_rec, changed = _remap_single_verdict(key, rec, remap)
        if dst_id in new_verdicts:
            raise ConfigurationError(f"Verdict ID collision while remapping {key} -> {dst_id}")
        new_verdicts[dst_id] = updated_rec
        remapped += int(changed)
    if remapped > 0:
        raw_store.verdicts = new_verdicts
    return remapped


@dataclass(frozen=True)
class _SubsBeanOp:
    kind: str  # "edit" or "append"
    slug: str
    set_fields: dict[str, Any]
    clear_fields: tuple[str, ...] = ()
    rule: SubscriptionRule | None = None
    directive_date: datetime.date | None = None


@dataclass(frozen=True)
class PatchRowSummary:
    """Dry-run/applied outcome for one row in a verdict import patch."""

    kind: str
    identifier: str
    detail: str
    status: str
    stale: bool = False


@dataclass(frozen=True)
class PatchImportResult:
    """Aggregate result of planning or applying a schema v1 verdict patch."""

    verdict_summaries: tuple[PatchRowSummary, ...]
    refund_summaries: tuple[PatchRowSummary, ...]
    written: bool
    state_saved: bool
    bean_annotated: int = 0
    bean_unchanged: int = 0
    bean_skipped_multiline: int = 0
    bean_skipped_no_tx: int = 0
    subs_bean_edits: int = 0
    subs_bean_appends: int = 0
    remapped_verdict_ids: int = 0
    files_written: tuple[Path, ...] = ()


def _clone_store(store: StateStore) -> StateStore:
    return StateStore(
        subscriptions=dict(store.subscriptions),
        verdicts=dict(store.verdicts),
        subscription_present_fields=dict(store.subscription_present_fields),
    )


def _rule_merchant_match(
    row_merchant_key: str | None,
    match: MatchedTransaction | None,
    slug: str,
) -> str:
    if row_merchant_key:
        return f"^{re.escape(row_merchant_key)}$"
    if match is not None:
        return f"^{re.escape(match.canonical_merchant_key)}$"
    return re.escape(slug)


def _norm_opt_account(
    raw_account: str | None, account_aliases: Mapping[str, str] | None
) -> str | None:
    if raw_account is None or not raw_account.strip():
        return None
    return normalize_account(raw_account.strip(), dict(account_aliases or {}))


def _check_slug_case_collision(
    slug: str,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
) -> None:
    if slug in working.subscriptions or slug in bean_rules:
        return
    slug_low = slug.lower()
    for existing in (*working.subscriptions, *bean_rules):
        if existing.lower() == slug_low:
            raise ConfigurationError(
                f"Subscription slug {slug!r} collides case-insensitively with {existing!r}"
            )


def _validate_owner_against_match_and_row(
    *,
    slug: str,
    expected_account: str,
    expected_currency: str,
    match: MatchedTransaction | None,
    row_account: str | None,
    row_currency: str | None,
    account_aliases: Mapping[str, str] | None,
) -> None:
    norm_row_acct = _norm_opt_account(row_account, account_aliases)
    norm_row_cur = row_currency.strip().upper() if row_currency and row_currency.strip() else None
    dummy = SubscriptionRule(
        slug=slug,
        merchant_match="",
        account=expected_account,
        currency=expected_currency,
        cadence="monthly",
        expected_amount=Decimal("1"),
        status="active",
    )
    if match is not None:
        validate_rule_owner(
            dummy, account=match.canonical_account, currency=match.tx.currency.upper()
        )
    if norm_row_acct is not None or norm_row_cur is not None:
        validate_rule_owner(dummy, account=norm_row_acct, currency=norm_row_cur)


def _resolve_cancel_slug(
    row: VerdictPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    reserved_slugs: set[str],
    account_aliases: Mapping[str, str] | None,
) -> str | None:
    if row.subscription_slug is not None:
        return row.subscription_slug
    if match is None:
        return None
    combined_rules = list(working.subscriptions.values()) + [
        r for slug, r in bean_rules.items() if slug not in working.subscriptions
    ]
    matched_slug = _match_subscription_slug(
        StateStore(subscriptions={r.slug: r for r in combined_rules}),
        match.tx,
        match.canonical_merchant_key,
        account_aliases,
    )
    if matched_slug is not None:
        return matched_slug
    slug, _, _ = resolve_subscription_slug(
        account=match.canonical_account,
        currency=match.tx.currency.upper(),
        merchant_label=match.canonical_merchant_key,
        rules=combined_rules,
        reserved_slugs=reserved_slugs,
    )
    reserved_slugs.add(slug.lower())
    return slug


def _apply_patch_cancel_rule(
    row: VerdictPatchRow,
    match: MatchedTransaction | None,
    *,
    slug: str,
    eff_canceled: datetime.date,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    reserved_slugs: set[str],
    account_aliases: Mapping[str, str] | None,
) -> tuple[str | None, bool]:
    """Ensure/validate a canceled rule; return (state_slug_arg, rule_changed).

    Note: ``expected_amount``, ``cadence``, and ``merchant_key`` are creation-only
    defaults for new rules (matching ``cli.py`` ``_ensure_canceled_rule``) so imports
    from HTML reports never overwrite hand-written regexes or expected amounts.
    """
    _check_slug_case_collision(slug, working, bean_rules)
    existing_state = working.subscriptions.get(slug)
    existing_bean = bean_rules.get(slug)
    if existing_state is not None or existing_bean is not None:
        target_rule = existing_state if existing_state is not None else existing_bean
        assert target_rule is not None
        _validate_owner_against_match_and_row(
            slug=slug,
            expected_account=target_rule.account,
            expected_currency=target_rule.currency,
            match=match,
            row_account=row.account,
            row_currency=row.currency,
            account_aliases=account_aliases,
        )
        changed = target_rule.status != "canceled" or target_rule.canceled_at != eff_canceled
        return (slug if existing_state is not None else None), changed

    norm_row_acct = _norm_opt_account(row.account, account_aliases)
    raw_acct = match.canonical_account if match is not None else norm_row_acct
    raw_cur = match.tx.currency.upper() if match is not None else row.currency
    norm_acct, norm_cur = _require_new_rule_fields(raw_acct, raw_cur)
    _validate_owner_against_match_and_row(
        slug=slug,
        expected_account=norm_acct,
        expected_currency=norm_cur,
        match=match,
        row_account=row.account,
        row_currency=row.currency,
        account_aliases=account_aliases,
    )
    if row.expected_amount is not None:
        expected = row.expected_amount
    elif match is not None and abs(match.tx.amount) > Decimal("0"):
        expected = abs(match.tx.amount)
    else:
        raise ConfigurationError(
            f"New canceled subscription rule {slug!r} requires expected_amount"
        )
    working.subscriptions[slug] = SubscriptionRule(
        slug=slug,
        merchant_match=_rule_merchant_match(row.merchant_key, match, slug),
        account=norm_acct,
        currency=norm_cur,
        cadence=row.cadence or "monthly",
        expected_amount=expected,
        status="canceled",
        canceled_at=eff_canceled,
    )
    reserved_slugs.add(slug.lower())
    return slug, True


def _apply_patch_verdict_row_with_slug(
    row: VerdictPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    reserved_slugs: set[str],
    seen_resolved_tx_ids: set[str],
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> tuple[PatchRowSummary, str | None]:
    eff_tx_id = match.tx.tx_id if match is not None else row.tx_id
    if eff_tx_id in seen_resolved_tx_ids:
        raise ConfigurationError(f"resolves to duplicate transaction tx_id {eff_tx_id!r}")
    seen_resolved_tx_ids.add(eff_tx_id)
    eff_fp = match.canonical_fingerprint if match is not None else row.fingerprint
    eff_mkey = row.merchant_key or (match.canonical_merchant_key if match is not None else None)
    eff_reviewed = row.reviewed_at or default_reviewed_at
    eff_canceled = row.canceled_at or eff_reviewed

    existing_verdict = working.verdicts.get(eff_tx_id)
    resolved_slug: str | None = None
    state_slug_arg: str | None = None
    rule_changed = False
    if row.verdict == "cancel":
        resolved_slug = _resolve_cancel_slug(
            row,
            match,
            working=working,
            bean_rules=bean_rules,
            reserved_slugs=reserved_slugs,
            account_aliases=account_aliases,
        )
        if resolved_slug is not None:
            state_slug_arg, rule_changed = _apply_patch_cancel_rule(
                row,
                match,
                slug=resolved_slug,
                eff_canceled=eff_canceled,
                working=working,
                bean_rules=bean_rules,
                reserved_slugs=reserved_slugs,
                account_aliases=account_aliases,
            )

    if existing_verdict is None:
        status = "new"
    elif (
        existing_verdict.verdict == row.verdict
        and existing_verdict.fingerprint == eff_fp
        and existing_verdict.reviewed_at == eff_reviewed
        and existing_verdict.merchant_key == eff_mkey
        and existing_verdict.note == row.note
        and not rule_changed
    ):
        status = "unchanged"
    else:
        status = "changed"

    working.record_verdict(
        tx_id=eff_tx_id,
        fingerprint=eff_fp,
        verdict=row.verdict,
        reviewed_at=eff_reviewed,
        merchant_key=eff_mkey,
        subscription_slug=state_slug_arg,
        canceled_at=eff_canceled if row.verdict == "cancel" else None,
        note=row.note,
    )
    display_id = (
        f"{row.tx_id} -> {eff_tx_id}"
        if (match is not None and eff_tx_id != row.tx_id)
        else eff_tx_id
    )
    return (
        PatchRowSummary(
            kind="verdict",
            identifier=display_id,
            detail=row.verdict,
            status=status,
            stale=match is None,
        ),
        resolved_slug,
    )


def _apply_patch_verdict_row(
    row: VerdictPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    reserved_slugs: set[str],
    seen_resolved_tx_ids: set[str],
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> PatchRowSummary:
    summary, _ = _apply_patch_verdict_row_with_slug(
        row,
        match,
        working=working,
        bean_rules=bean_rules,
        reserved_slugs=reserved_slugs,
        seen_resolved_tx_ids=seen_resolved_tx_ids,
        default_reviewed_at=default_reviewed_at,
        account_aliases=account_aliases,
    )
    return summary


def _classify_existing_refund(target_rule: SubscriptionRule, row: RefundPatchRow) -> str:
    if target_rule.expected_refund is None and target_rule.refund_due_by is None:
        return "new"
    eff_req = target_rule.refund_requested_at or target_rule.canceled_at
    if (
        target_rule.expected_refund == row.expected_refund
        and target_rule.refund_due_by == row.refund_due_by
        and target_rule.refund_cleared_at is None
        and target_rule.refund_requested_at == eff_req
    ):
        return "unchanged"
    return "changed"


def _create_new_patch_refund(
    row: RefundPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    reserved_slugs: set[str],
    account_aliases: Mapping[str, str] | None,
) -> None:
    norm_row_acct = _norm_opt_account(row.account, account_aliases)
    raw_acct = match.canonical_account if match is not None else norm_row_acct
    raw_cur = match.tx.currency.upper() if match is not None else row.currency
    norm_acct, norm_cur = _require_new_rule_fields(raw_acct, raw_cur)
    _validate_owner_against_match_and_row(
        slug=row.subscription_slug,
        expected_account=norm_acct,
        expected_currency=norm_cur,
        match=match,
        row_account=row.account,
        row_currency=row.currency,
        account_aliases=account_aliases,
    )
    eff_mkey = row.merchant_key or (match.canonical_merchant_key if match is not None else None)
    working.subscriptions[row.subscription_slug] = SubscriptionRule(
        slug=row.subscription_slug,
        merchant_match=_rule_merchant_match(eff_mkey, match, row.subscription_slug),
        account=norm_acct,
        currency=norm_cur,
        cadence=row.cadence or "monthly",
        expected_amount=row.expected_refund,
        status="cancel_pending",
    )
    working.set_refund(
        row.subscription_slug,
        expected_refund=row.expected_refund,
        refund_due_by=row.refund_due_by,
    )
    reserved_slugs.add(row.subscription_slug.lower())


def _apply_patch_refund_row(
    row: RefundPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    reserved_slugs: set[str],
    account_aliases: Mapping[str, str] | None,
) -> PatchRowSummary:
    """Apply one refund row; ``cadence``/``merchant_key`` are creation-only defaults."""
    _check_slug_case_collision(row.subscription_slug, working, bean_rules)
    existing_state = working.subscriptions.get(row.subscription_slug)
    existing_bean = bean_rules.get(row.subscription_slug)
    if existing_state is not None or existing_bean is not None:
        target_rule = existing_state if existing_state is not None else existing_bean
        assert target_rule is not None
        _validate_owner_against_match_and_row(
            slug=row.subscription_slug,
            expected_account=target_rule.account,
            expected_currency=target_rule.currency,
            match=match,
            row_account=row.account,
            row_currency=row.currency,
            account_aliases=account_aliases,
        )
        status = _classify_existing_refund(target_rule, row)
        if existing_state is not None:
            working.set_refund(
                row.subscription_slug,
                expected_refund=row.expected_refund,
                refund_due_by=row.refund_due_by,
            )
    else:
        _create_new_patch_refund(
            row,
            match,
            working=working,
            reserved_slugs=reserved_slugs,
            account_aliases=account_aliases,
        )
        status = "new"
    return PatchRowSummary(
        kind="refund",
        identifier=row.subscription_slug,
        detail=f"{row.expected_refund} due {row.refund_due_by.isoformat()}",
        status=status,
        stale=match is None,
    )


def _apply_patch_in_memory(
    patch: ParsedPatch,
    matched: MatchedPatch,
    *,
    raw_store: StateStore,
    bean_rules: Mapping[str, SubscriptionRule],
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> tuple[StateStore, tuple[PatchRowSummary, ...], tuple[PatchRowSummary, ...]]:
    working = _clone_store(raw_store)
    reserved_slugs = {s.lower() for s in working.subscriptions} | {s.lower() for s in bean_rules}
    seen_resolved_tx_ids: set[str] = set()
    errors: list[str] = []
    verdict_summaries: list[PatchRowSummary] = []
    refund_summaries: list[PatchRowSummary] = []

    # Apply all verdicts (including cancel) BEFORE refunds so new canceled rules
    # keep the charge's expected_amount and existing refund fields stay intact.
    for idx, (vrow, vmatch) in enumerate(zip(patch.verdicts, matched.verdict_matches, strict=True)):
        try:
            verdict_summaries.append(
                _apply_patch_verdict_row(
                    vrow,
                    vmatch,
                    working=working,
                    bean_rules=bean_rules,
                    reserved_slugs=reserved_slugs,
                    seen_resolved_tx_ids=seen_resolved_tx_ids,
                    default_reviewed_at=default_reviewed_at,
                    account_aliases=account_aliases,
                )
            )
        except ConfigurationError as exc:
            errors.append(f"verdicts[{idx}]: {exc}")

    for idx, (rrow, rmatch) in enumerate(zip(patch.refunds, matched.refund_matches, strict=True)):
        try:
            refund_summaries.append(
                _apply_patch_refund_row(
                    rrow,
                    rmatch,
                    working=working,
                    bean_rules=bean_rules,
                    reserved_slugs=reserved_slugs,
                    account_aliases=account_aliases,
                )
            )
        except ConfigurationError as exc:
            errors.append(f"refunds[{idx}]: {exc}")

    if errors:
        raise ConfigurationError("Verdict import rejected:\n- " + "\n- ".join(errors))
    return working, tuple(verdict_summaries), tuple(refund_summaries)


def plan_and_apply_verdict_patch(
    patch: ParsedPatch,
    *,
    state_path: Path,
    cfg: SpendCombConfig,
    match_fn: Callable[[StateStore], MatchedPatch],
    bean_rules: Mapping[str, SubscriptionRule] | None = None,
    allow_stale: bool = False,
    write: bool = False,
    default_reviewed_at: datetime.date | None = None,
) -> PatchImportResult:
    """Plan all patch rows on an in-memory StateStore; save once under lock when write=True."""
    eff_date = default_reviewed_at or datetime.date.today()
    eff_bean_rules: Mapping[str, SubscriptionRule] = dict(bean_rules) if bean_rules else {}

    def _check_matches(matched: MatchedPatch) -> None:
        problems: list[str] = []
        if matched.ambiguous:
            problems.extend(f"Ambiguous: {m}" for m in matched.ambiguous)
        if matched.stale and not allow_stale:
            problems.extend(f"Stale: {m}" for m in matched.stale)
        if problems:
            raise ConfigurationError(
                "Patch rows failed transaction verification:\n- " + "\n- ".join(problems)
            )

    if not write:
        raw_store = StateStore.load(state_path)
        matched = match_fn(raw_store)
        _check_matches(matched)
        _, v_sums, r_sums = _apply_patch_in_memory(
            patch,
            matched,
            raw_store=raw_store,
            bean_rules=eff_bean_rules,
            default_reviewed_at=eff_date,
            account_aliases=cfg.account_aliases,
        )
        return PatchImportResult(
            verdict_summaries=v_sums,
            refund_summaries=r_sums,
            written=False,
            state_saved=False,
        )

    with state_file_lock(state_path):
        raw_store = StateStore.load(state_path)
        matched = match_fn(raw_store)
        _check_matches(matched)
        working, v_sums, r_sums = _apply_patch_in_memory(
            patch,
            matched,
            raw_store=raw_store,
            bean_rules=eff_bean_rules,
            default_reviewed_at=eff_date,
            account_aliases=cfg.account_aliases,
        )
        has_changes = any(s.status != "unchanged" for s in (*v_sums, *r_sums))
        state_saved = False
        if has_changes or not state_path.exists():
            working.save(state_path)
            state_saved = True
    return PatchImportResult(
        verdict_summaries=v_sums,
        refund_summaries=r_sums,
        written=True,
        state_saved=state_saved,
    )


def _plan_bean_verdict_and_refund_ops(
    patch: ParsedPatch,
    matched: MatchedPatch,
    *,
    raw_store: StateStore,
    bean_rules: dict[str, SubscriptionRule],
    subs_exists: bool,
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> tuple[
    StateStore,
    list[VerdictRecord],
    dict[str, tuple[str, int]],
    int,
    list[_SubsBeanOp],
    tuple[PatchRowSummary, ...],
    tuple[PatchRowSummary, ...],
]:
    working = _clone_store(raw_store)
    bean_eff = dict(bean_rules)
    reserved_slugs = {s.lower() for s in working.subscriptions} | {s.lower() for s in bean_eff}
    seen_resolved_tx_ids: set[str] = set()
    errors: list[str] = []
    verdict_summaries: list[PatchRowSummary] = []
    refund_summaries: list[PatchRowSummary] = []
    matched_verdicts: list[VerdictRecord] = []
    targets_by_tx_id: dict[str, tuple[str, int]] = {}
    stale_skipped = 0
    subs_ops: list[_SubsBeanOp] = []

    for idx, (vrow, vmatch) in enumerate(zip(patch.verdicts, matched.verdict_matches, strict=True)):
        try:
            vsum, rec, op = _plan_single_bean_verdict(
                vrow,
                vmatch,
                working=working,
                bean_eff=bean_eff,
                reserved_slugs=reserved_slugs,
                seen_resolved_tx_ids=seen_resolved_tx_ids,
                default_reviewed_at=default_reviewed_at,
                account_aliases=account_aliases,
            )
            verdict_summaries.append(vsum)
            if vmatch is not None:
                matched_verdicts.append(rec)
                refs = dict(vmatch.tx.external_refs)
                rel_file = refs.get("source_file", "")
                lineno = int(refs.get("source_line", "0"))
                if rel_file and lineno > 0:
                    targets_by_tx_id[rec.tx_id] = (rel_file, lineno)
            else:
                stale_skipped += 1
            if op is not None:
                subs_ops.append(op)
        except ConfigurationError as exc:
            errors.append(f"verdicts[{idx}]: {exc}")

    for idx, (rrow, rmatch) in enumerate(zip(patch.refunds, matched.refund_matches, strict=True)):
        try:
            rsum, op = _plan_single_bean_refund(
                rrow,
                rmatch,
                working=working,
                bean_eff=bean_eff,
                subs_exists=subs_exists,
                reserved_slugs=reserved_slugs,
                default_reviewed_at=default_reviewed_at,
                account_aliases=account_aliases,
            )
            refund_summaries.append(rsum)
            if op is not None:
                subs_ops.append(op)
        except ConfigurationError as exc:
            errors.append(f"refunds[{idx}]: {exc}")

    if errors:
        raise ConfigurationError("Verdict import rejected:\n- " + "\n- ".join(errors))
    return (
        working,
        matched_verdicts,
        targets_by_tx_id,
        stale_skipped,
        subs_ops,
        tuple(verdict_summaries),
        tuple(refund_summaries),
    )


def _plan_single_bean_verdict(
    row: VerdictPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_eff: dict[str, SubscriptionRule],
    reserved_slugs: set[str],
    seen_resolved_tx_ids: set[str],
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> tuple[PatchRowSummary, VerdictRecord, _SubsBeanOp | None]:
    vsum, resolved_slug = _apply_patch_verdict_row_with_slug(
        row,
        match,
        working=working,
        bean_rules=bean_eff,
        reserved_slugs=reserved_slugs,
        seen_resolved_tx_ids=seen_resolved_tx_ids,
        default_reviewed_at=default_reviewed_at,
        account_aliases=account_aliases,
    )
    eff_tx_id = match.tx.tx_id if match is not None else row.tx_id
    rec = working.verdicts[eff_tx_id]
    op: _SubsBeanOp | None = None
    if row.verdict == "cancel" and resolved_slug is not None and resolved_slug in bean_eff:
        eff_canceled = row.canceled_at or row.reviewed_at or default_reviewed_at
        cur = bean_eff[resolved_slug]
        bean_eff[resolved_slug] = replace(cur, status="canceled", canceled_at=eff_canceled)
        if cur.status != "canceled" or cur.canceled_at != eff_canceled:
            op = _SubsBeanOp(
                kind="edit",
                slug=resolved_slug,
                set_fields={"status": "canceled", "canceled_at": eff_canceled},
            )
    return vsum, rec, op


def _merge_bean_and_state_rule(
    bean_rule: SubscriptionRule,
    state_rule: SubscriptionRule | None,
) -> SubscriptionRule:
    if state_rule is None:
        return bean_rule
    return replace(
        bean_rule,
        canceled_at=bean_rule.canceled_at or state_rule.canceled_at,
        expected_refund=bean_rule.expected_refund
        if bean_rule.expected_refund is not None
        else state_rule.expected_refund,
        refund_due_by=bean_rule.refund_due_by or state_rule.refund_due_by,
        refund_cleared_at=bean_rule.refund_cleared_at or state_rule.refund_cleared_at,
        refund_requested_at=bean_rule.refund_requested_at or state_rule.refund_requested_at,
    )


def _combine_refund_status(bean_status: str, state_status: str | None) -> str:
    if state_status is None:
        return bean_status
    if "changed" in (bean_status, state_status):
        return "changed"
    if "new" in (bean_status, state_status):
        return "new"
    return "unchanged"


def _plan_single_bean_refund(
    row: RefundPatchRow,
    match: MatchedTransaction | None,
    *,
    working: StateStore,
    bean_eff: dict[str, SubscriptionRule],
    subs_exists: bool,
    reserved_slugs: set[str],
    default_reviewed_at: datetime.date,
    account_aliases: Mapping[str, str] | None,
) -> tuple[PatchRowSummary, _SubsBeanOp | None]:
    _check_slug_case_collision(row.subscription_slug, working, bean_eff)
    existing_state = working.subscriptions.get(row.subscription_slug)
    existing_bean = bean_eff.get(row.subscription_slug)
    if existing_bean is not None:
        _validate_owner_against_match_and_row(
            slug=row.subscription_slug,
            expected_account=existing_bean.account,
            expected_currency=existing_bean.currency,
            match=match,
            row_account=row.account,
            row_currency=row.currency,
            account_aliases=account_aliases,
        )
        merged_rule = _merge_bean_and_state_rule(existing_bean, existing_state)
        bean_status = _classify_existing_refund(existing_bean, row)
        state_status = (
            _classify_existing_refund(existing_state, row) if existing_state is not None else None
        )
        set_fields, clear_fields, eff_req = _build_refund_bean_fields(
            action="set",
            merged_rule=merged_rule,
            expected_refund=row.expected_refund,
            refund_due_by=row.refund_due_by,
            requested_at=None,
            cleared_at=None,
            merchant_match="",
            merchant_match_explicit=False,
        )
        if existing_state is not None:
            working.set_refund(
                row.subscription_slug,
                expected_refund=row.expected_refund,
                refund_due_by=row.refund_due_by,
                requested_at=eff_req,
            )
        needs_bean_edit = bean_status != "unchanged" or (
            eff_req is not None and existing_bean.refund_requested_at != eff_req
        )
        status = _combine_refund_status(
            "changed" if (bean_status == "unchanged" and needs_bean_edit) else bean_status,
            state_status,
        )
        op: _SubsBeanOp | None = None
        if needs_bean_edit:
            op = _SubsBeanOp(
                kind="edit",
                slug=row.subscription_slug,
                set_fields=set_fields,
                clear_fields=clear_fields,
            )
            bean_eff[row.subscription_slug] = replace(
                existing_bean,
                expected_refund=row.expected_refund,
                refund_due_by=row.refund_due_by,
                refund_cleared_at=None,
                refund_requested_at=eff_req,
            )
        return (
            PatchRowSummary(
                kind="refund",
                identifier=row.subscription_slug,
                detail=f"{row.expected_refund} due {row.refund_due_by.isoformat()}",
                status=status,
                stale=match is None,
            ),
            op,
        )

    if existing_state is None and subs_exists:
        norm_row_acct = _norm_opt_account(row.account, account_aliases)
        raw_acct = match.canonical_account if match is not None else norm_row_acct
        raw_cur = match.tx.currency.upper() if match is not None else row.currency
        norm_acct, norm_cur = _require_new_rule_fields(raw_acct, raw_cur)
        _validate_owner_against_match_and_row(
            slug=row.subscription_slug,
            expected_account=norm_acct,
            expected_currency=norm_cur,
            match=match,
            row_account=row.account,
            row_currency=row.currency,
            account_aliases=account_aliases,
        )
        eff_mkey = row.merchant_key or (match.canonical_merchant_key if match is not None else None)
        new_rule = SubscriptionRule(
            slug=row.subscription_slug,
            merchant_match=_rule_merchant_match(eff_mkey, match, row.subscription_slug),
            account=norm_acct,
            currency=norm_cur,
            cadence=row.cadence or "monthly",
            expected_amount=row.expected_refund,
            status="cancel_pending",
            expected_refund=row.expected_refund,
            refund_due_by=row.refund_due_by,
        )
        reserved_slugs.add(row.subscription_slug.lower())
        bean_eff[row.subscription_slug] = new_rule
        return (
            PatchRowSummary(
                kind="refund",
                identifier=row.subscription_slug,
                detail=f"{row.expected_refund} due {row.refund_due_by.isoformat()}",
                status="new",
                stale=match is None,
            ),
            _SubsBeanOp(
                kind="append",
                slug=row.subscription_slug,
                set_fields={},
                rule=new_rule,
                directive_date=default_reviewed_at,
            ),
        )

    rsum = _apply_patch_refund_row(
        row,
        match,
        working=working,
        bean_rules=bean_eff,
        reserved_slugs=reserved_slugs,
        account_aliases=account_aliases,
    )
    return rsum, None


def _compose_batch_bean_edits(
    tx_edits_by_path: Mapping[Path, tuple[str, str]],
    subs_ops: Sequence[_SubsBeanOp],
    *,
    ledger_root: Path,
) -> tuple[list[tuple[Path, str]], int, int, int, Path | None, bool]:
    from spendcomb.adapters.beancount_adapter import _confine_path
    from spendcomb.adapters.beancount_subscriptions import (
        USER_SUBSCRIPTIONS_FILENAME,
        _read_subscriptions_bytes,
        append_subscription_directive_text,
        apply_subscription_directive_edit,
    )

    resolved_map: dict[Path, tuple[Path, str, str]] = {
        p.resolve(): (p, orig, upd) for p, (orig, upd) in tx_edits_by_path.items()
    }
    if not subs_ops:
        final = [(p, upd) for p, orig, upd in resolved_map.values() if upd != orig]
        return final, 0, 0, 0, None, False

    subs_target = _confine_path(ledger_root / USER_SUBSCRIPTIONS_FILENAME, ledger_root)
    subs_key = subs_target.resolve()
    if subs_key in resolved_map:
        subs_path, orig_text, buf = resolved_map[subs_key]
        rel_file = subs_path.relative_to(ledger_root.resolve()).as_posix()
        existed = True
    else:
        loaded = _read_subscriptions_bytes(ledger_root, USER_SUBSCRIPTIONS_FILENAME)
        if loaded is None:
            raise ConfigurationError(f"{USER_SUBSCRIPTIONS_FILENAME} is missing for batch edit")
        subs_path, rel_file, raw = loaded
        orig_text = raw.decode("utf-8")
        buf = orig_text
        existed = True

    edit_count = 0
    append_count = 0
    for op in subs_ops:
        if op.kind == "edit":
            updated = apply_subscription_directive_edit(
                buf,
                rel_file=rel_file,
                slug=op.slug,
                set_fields=op.set_fields,
                clear_fields=op.clear_fields,
            )
            if updated != buf:
                edit_count += 1
            buf = updated
        else:
            assert op.rule is not None and op.directive_date is not None
            buf = append_subscription_directive_text(
                buf,
                rel_file=rel_file,
                rule=op.rule,
                directive_date=op.directive_date,
            )
            append_count += 1

    resolved_map[subs_key] = (subs_path, orig_text, buf)
    final = [(p, upd) for p, orig, upd in resolved_map.values() if upd != orig]
    return final, edit_count, append_count, append_count, subs_path, existed


def _load_and_match_beancount_patch(
    patch: ParsedPatch,
    *,
    adapter: Any,
    resolved_target: Path,
    state_path: Path,
    cfg: SpendCombConfig,
    extra_batches: Sequence[tuple[str, Sequence[Transaction]]],
    extra_removed: frozenset[str],
    allow_stale: bool,
    bc_data: Any,
) -> tuple[
    StateStore,
    dict[str, SubscriptionRule],
    list[Any],
    list[Any],
    dict[str, Any],
    list[Transaction],
    MatchedPatch,
]:
    from spendcomb.adapters.beancount_adapter import (
        _entry_to_transactions,
        _load_beancount_uncached,
    )
    from spendcomb.adapters.beancount_subscriptions import load_user_subscription_directives
    from spendcomb.normalize import collapse_cross_source_overlaps, reconcile_transactions
    from spendcomb.verdict_patch import match_patch_rows

    ledger_root = resolved_target.parent
    raw_store = StateStore.load(state_path)
    bean_directives = load_user_subscription_directives(ledger_root)
    bean_rules = {d.rule.slug: d.rule for d in bean_directives}
    scan_store = merge_subscription_rules(
        raw_store,
        bean_directives,
        state_label=relative_state_label(state_path, ledger_root),
    )
    pre_entries, pre_errors, pre_options = _load_beancount_uncached(adapter.main_bean)
    if not pre_entries and pre_errors:
        raise ConfigurationError(
            f"Beancount file {resolved_target.name} contains parser errors and no entries"
        )
    bean_txs: list[Transaction] = []
    for entry in pre_entries:
        bean_txs.extend(_entry_to_transactions(entry, ledger_root=ledger_root, bc_data=bc_data))
    merged_txs, _ = collapse_cross_source_overlaps(
        [(str(resolved_target), bean_txs), *extra_batches],
        removed_ids=extra_removed,
        account_aliases=cfg.account_aliases or None,
        merchant_aliases=cfg.merchant_aliases or None,
    )
    reconciled = reconcile_transactions(
        merged_txs,
        removed_ids=extra_removed,
        pending_window_days=cfg.pending_match_window_days,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    # account_aliases=None: reconciled.transactions already applied account_aliases once.
    matched = match_patch_rows(
        patch,
        reconciled.transactions,
        account_aliases=None,
        merchant_aliases=cfg.merchant_aliases,
        subscriptions=tuple(scan_store.subscriptions.values()),
    )
    problems = [f"Ambiguous: {m}" for m in matched.ambiguous]
    if matched.stale and not allow_stale:
        problems.extend(f"Stale: {m}" for m in matched.stale)
    if problems:
        raise ConfigurationError(
            "Patch rows failed transaction verification:\n- " + "\n- ".join(problems)
        )
    return raw_store, bean_rules, pre_entries, pre_errors, pre_options, bean_txs, matched


def _commit_beancount_verdict_patch(
    *,
    adapter: Any,
    working: StateStore,
    state_path: Path,
    bean_txs: Sequence[Transaction],
    final_edits: Sequence[tuple[Path, str]],
    subs_path: Path | None,
    subs_existed: bool,
    append_delta: int,
    has_state_changes: bool,
    pre_entries: Sequence[Any],
    pre_errors: Sequence[Any],
    pre_options: Mapping[str, Any],
    bc_data: Any,
) -> tuple[bool, int, tuple[Path, ...]]:
    from spendcomb.adapters.beancount_adapter import _entry_to_transactions, _included_paths

    if not final_edits:
        if has_state_changes or not state_path.exists():
            working.save(state_path)
            return True, 0, ()
        return False, 0, ()

    included = _included_paths(adapter.main_bean, pre_options)
    subs_included = (
        subs_path is not None
        and subs_existed
        and (subs_path.resolve() == adapter.main_bean.resolve() or subs_path.resolve() in included)
    )
    expected_count = len(pre_entries) + (append_delta if subs_included else 0)
    remapped_count = 0
    state_saved = False

    def _after_bean_commit(post_entries: list[Any]) -> None:
        nonlocal remapped_count, state_saved
        post_txs: list[Transaction] = []
        for entry in post_entries:
            post_txs.extend(
                _entry_to_transactions(entry, ledger_root=adapter.ledger_root, bc_data=bc_data)
            )
        remap = build_bc_id_remap(bean_txs, post_txs)
        remapped_count = remap_saved_verdicts(working, remap)
        if has_state_changes or remapped_count > 0 or not state_path.exists():
            working.save(state_path)
            state_saved = True

    post_entries = adapter._commit_bean_edits(
        final_edits,
        pre_entries=pre_entries,
        pre_errors=pre_errors,
        pre_options=pre_options,
        expected_entry_count=expected_count,
        post_commit=_after_bean_commit,
    )
    files_written = tuple(p for p, _ in final_edits) if post_entries is not None else ()
    return state_saved, remapped_count, files_written


def apply_beancount_verdict_patch(
    patch: ParsedPatch,
    *,
    target_path: Path,
    state_path: Path,
    cfg: SpendCombConfig,
    extra_batches: Sequence[tuple[str, Sequence[Transaction]]] = (),
    extra_removed: frozenset[str] = frozenset(),
    allow_stale: bool = False,
    write: bool = False,
    default_reviewed_at: datetime.date | None = None,
) -> PatchImportResult:
    """Apply a verdict patch atomically to Beancount and state.yaml in 2 ledger loads."""
    from spendcomb.adapters.beancount_adapter import (
        BeancountAdapter,
        _import_beancount,
        _ledger_lock,
    )
    from spendcomb.adapters.beancount_subscriptions import USER_SUBSCRIPTIONS_FILENAME

    eff_date = default_reviewed_at or datetime.date.today()
    resolved_target = reject_symlink_ancestors(target_path).resolve()
    ledger_root = resolved_target.parent
    adapter = BeancountAdapter(
        resolved_target,
        ledger_root=ledger_root,
        flag_transactions=cfg.flag_transactions,
        account_aliases=cfg.account_aliases,
        merchant_aliases=cfg.merchant_aliases,
    )
    with ExitStack() as stack:
        if write:
            stack.enter_context(state_file_lock(state_path))
            stack.enter_context(_ledger_lock(adapter.ledger_root))
        _, bc_data = _import_beancount()
        raw_store, bean_rules, pre_entries, pre_errors, pre_options, bean_txs, matched = (
            _load_and_match_beancount_patch(
                patch,
                adapter=adapter,
                resolved_target=resolved_target,
                state_path=state_path,
                cfg=cfg,
                extra_batches=extra_batches,
                extra_removed=extra_removed,
                allow_stale=allow_stale,
                bc_data=bc_data,
            )
        )
        subs_exists = os.path.lexists(ledger_root / USER_SUBSCRIPTIONS_FILENAME)
        (
            working,
            matched_verdicts,
            targets_by_tx_id,
            stale_skipped,
            subs_ops,
            v_sums,
            r_sums,
        ) = _plan_bean_verdict_and_refund_ops(
            patch,
            matched,
            raw_store=raw_store,
            bean_rules=bean_rules,
            subs_exists=subs_exists,
            default_reviewed_at=eff_date,
            account_aliases=cfg.account_aliases,
        )
        tx_plan = adapter.prepare_verdict_batch_edits(
            matched_verdicts,
            pre_entries=pre_entries,
            bc_data=bc_data,
            targets_by_tx_id=targets_by_tx_id,
        )
        final_edits, subs_edits, subs_appends, append_delta, subs_path, subs_existed = (
            _compose_batch_bean_edits(tx_plan.edits_by_path, subs_ops, ledger_root=ledger_root)
        )
        has_state_changes = any(s.status != "unchanged" for s in (*v_sums, *r_sums))
        state_saved, remapped_count, files_written = (
            _commit_beancount_verdict_patch(
                adapter=adapter,
                working=working,
                state_path=state_path,
                bean_txs=bean_txs,
                final_edits=final_edits,
                subs_path=subs_path,
                subs_existed=subs_existed,
                append_delta=append_delta,
                has_state_changes=has_state_changes,
                pre_entries=pre_entries,
                pre_errors=pre_errors,
                pre_options=pre_options,
                bc_data=bc_data,
            )
            if write
            else (False, 0, ())
        )
    return PatchImportResult(
        verdict_summaries=v_sums,
        refund_summaries=r_sums,
        written=write,
        state_saved=state_saved,
        bean_annotated=tx_plan.annotated,
        bean_unchanged=tx_plan.unchanged,
        bean_skipped_multiline=tx_plan.skipped_multiline,
        bean_skipped_no_tx=tx_plan.skipped_no_tx + stale_skipped,
        subs_bean_edits=subs_edits,
        subs_bean_appends=subs_appends,
        remapped_verdict_ids=remapped_count,
        files_written=files_written,
    )
