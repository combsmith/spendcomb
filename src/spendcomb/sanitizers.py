"""Text sanitization and Beancount directive-injection guards."""

from __future__ import annotations

import datetime
import re
from typing import Any

_MULTI_SPACE_RE = re.compile(r" {2,}")
_TERMINAL_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[\]PX^_][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[ -/]*[0-~]?"
)
_TERMINAL_WHITESPACE_RE = re.compile(r"[\t\n\v\f\r\u2028\u2029]+")
_TERMINAL_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u200b-\u200f\u202a-\u202e\u2066-\u2069\u061c\ufeff]"
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CURRENCY_RE = re.compile(r"^[A-Z][A-Z0-9'._-]{0,23}$")
_BEAN_ACCOUNT_RE = re.compile(
    r"^(Assets|Liabilities|Equity|Income|Expenses)"
    r":[A-Z0-9][A-Za-z0-9\-]*(?::[A-Z0-9][A-Za-z0-9\-]*)*$"
)
_BEAN_TAG_OR_LINK_RE = re.compile(r"^[A-Za-z0-9\-_/.]+$")


def clean_text(val: Any) -> str:
    """Remove U+FFFD replacement characters and collapse irregular spaces."""
    if val is None:
        return ""
    text = str(val).replace("\ufffd", "")
    return _MULTI_SPACE_RE.sub(" ", text).strip()


def terminal_safe_text(val: Any) -> str:
    """Strip ANSI/ECMA-48 escapes (incl. OSC 52) and control characters."""
    if val is None:
        return ""
    text = str(val).replace("\ufffd", "")
    text = _TERMINAL_ESCAPE_RE.sub("", text)
    text = _TERMINAL_WHITESPACE_RE.sub(" ", text)
    text = _TERMINAL_CONTROL_RE.sub("", text)
    return _MULTI_SPACE_RE.sub(" ", text).strip()


def markdown_safe_text(val: Any) -> str:
    """Escape Markdown table pipes, HTML angle brackets, and line breaks."""
    text = terminal_safe_text(val)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")


def validate_iso_date(value: str) -> str:
    """Validate YYYY-MM-DD format and calendar validity."""
    if not _ISO_DATE_RE.match(value):
        raise ValueError(f"Invalid ISO date (expected YYYY-MM-DD): {value!r}")
    datetime.date.fromisoformat(value)
    return value


def validate_currency(value: str) -> str:
    """Validate a Beancount/ISO currency token."""
    normalized = value.strip().upper()
    if not _CURRENCY_RE.match(normalized):
        raise ValueError(f"Invalid currency code: {value!r}")
    return normalized


def validate_beancount_account(value: str) -> str:
    """Reject newlines or invalid characters in Beancount account names."""
    if not _BEAN_ACCOUNT_RE.match(value):
        raise ValueError(f"Invalid Beancount account name: {value!r}")
    return value


def validate_beancount_tag_or_link(value: str) -> str:
    """Validate bare Beancount tag or link identifier (without leading # or ^)."""
    if not _BEAN_TAG_OR_LINK_RE.match(value):
        raise ValueError(f"Invalid Beancount tag or link: {value!r}")
    return value


def quote_beancount_string(value: str) -> str:
    """Quote a single-line string literal safely for Beancount directives."""
    sanitized = value.replace("\r", " ").replace("\n", " ")
    escaped = sanitized.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
