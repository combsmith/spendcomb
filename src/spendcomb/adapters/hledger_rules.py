"""Safe, bounded parser for a minimal subset of hledger `.csv.rules` files.

MIT-clean implementation derived strictly from documented behavior (zero GPL code
copied, zero subprocess execution, zero external file opens). Supports only:
``skip``, ``fields``, ``date-format``, ``decimal-mark``, ``separator``, and
``currency``. All unsupported lines are collected and reported together.
"""

from __future__ import annotations

import re
from pathlib import Path

from spendcomb._safe_io import max_line_bytes, read_bounded_bytes, reject_symlink_ancestors
from spendcomb.adapters.constants import ISO_CURRENCY_RE
from spendcomb.csv_profiles import CsvProfile, DecimalSeparator
from spendcomb.exceptions import ConfigurationError, InputLimitError

_ISO_CURRENCY_RE = ISO_CURRENCY_RE
_NUMBERED_POSTING_RE = re.compile(r"^(?:amount(?:-in|-out)?|currency)\d+$")
_DIRECTIVE_RE = re.compile(r"^(\S+)(.*)$")

_FIELD_MAP: dict[str, str] = {
    "date": "date",
    "description": "payee",
    "comment": "narration",
    "account1": "account",
    "amount": "amount",
    "amount-in": "credit",
    "amount-out": "debit",
    "currency": "currency",
}

_DATE_TOKENS: dict[str, str] = {
    "%%": "%%",
    "%Y": "%Y",
    "%y": "%y",
    "%m": "%m",
    "%-m": "%m",
    "%_m": "%m",
    "%d": "%d",
    "%-d": "%d",
    "%_d": "%d",
    "%e": "%d",
    "%b": "%b",
    "%h": "%b",
    "%B": "%B",
    "%F": "%Y-%m-%d",
    "%D": "%m/%d/%y",
    "%H": "%H",
    "%-H": "%H",
    "%I": "%I",
    "%-I": "%I",
    "%M": "%M",
    "%-M": "%M",
    "%S": "%S",
    "%-S": "%S",
    "%p": "%p",
    "%z": "%z",
    "%Z": "%Z",
}

_SUPPORTED_DIRECTIVES = frozenset(
    {"skip", "fields", "date-format", "decimal-mark", "separator", "currency"}
)
_INVALID_DELIMITERS = frozenset({"\n", "\r", '"', "\x00"})


def _translate_date_format(pattern: str) -> tuple[str | None, str | None]:
    """Translate an hledger date-format pattern using an explicit token allowlist."""
    if not pattern:
        return None, "date-format requires a pattern"
    out: list[str] = []
    idx = 0
    length = len(pattern)
    while idx < length:
        ch = pattern[idx]
        if ch != "%":
            out.append(ch)
            idx += 1
            continue
        if idx + 1 >= length:
            return None, "date-format has trailing '%'"
        # Try 3-character padded/unpadded flags (e.g. %-d, %_m) before 2-character codes.
        if idx + 2 < length and pattern[idx : idx + 3] in _DATE_TOKENS:
            out.append(_DATE_TOKENS[pattern[idx : idx + 3]])
            idx += 3
            continue
        two = pattern[idx : idx + 2]
        if two in _DATE_TOKENS:
            out.append(_DATE_TOKENS[two])
            idx += 2
            continue
        bad = pattern[idx : idx + 3] if pattern[idx + 1] in ("-", "_") else two
        return None, f"unsupported date-format specifier {bad!r}"
    return "".join(out), None


def _parse_fields(
    arg: str, line_no: int, errors: list[str]
) -> tuple[tuple[str, str | int], ...] | None:
    if not arg.strip():
        errors.append(f"line {line_no} (fields): expected comma-separated field names")
        return None
    raw_items = [item.strip() for item in arg.split(",")]
    if not any(raw_items):
        errors.append(f"line {line_no} (fields): expected at least one non-empty field name")
        return None
    cols: list[tuple[str, str | int]] = []
    seen: set[str] = set()
    line_had_error = False
    for idx, item in enumerate(raw_items):
        low = item.lower()
        if not low:
            continue
        if _NUMBERED_POSTING_RE.fullmatch(low):
            errors.append(
                f"line {line_no} (fields): numbered posting field {item!r} is not supported"
            )
            line_had_error = True
            continue
        logical = _FIELD_MAP.get(low)
        if logical is None:
            continue
        if logical in seen:
            errors.append(
                f"line {line_no} (fields): duplicate mapped field {item!r} (maps to {logical!r})"
            )
            line_had_error = True
            continue
        seen.add(logical)
        cols.append((logical, idx))
    if "date" not in seen:
        errors.append(f"line {line_no} (fields): must include 'date'")
        line_had_error = True
    if "amount" in seen and ("debit" in seen or "credit" in seen):
        errors.append(
            f"line {line_no} (fields): cannot combine 'amount' with 'amount-in'/'amount-out'"
        )
        line_had_error = True
    if "amount" not in seen and "debit" not in seen and "credit" not in seen:
        errors.append(f"line {line_no} (fields): must include 'amount' or 'amount-in'/'amount-out'")
        line_had_error = True
    return None if line_had_error else tuple(cols)


def _parse_separator(arg_raw: str) -> tuple[str | None, str | None]:
    stripped = arg_raw.strip()
    low = stripped.lower()
    if low == "tab":
        return "\t", None
    if low == "space":
        return " ", None
    if arg_raw == " ":
        return " ", None
    if len(stripped) == 1 and stripped not in _INVALID_DELIMITERS:
        return stripped, None
    return None, (f"invalid separator {arg_raw!r}; use a single valid character or 'tab'/'space'")


def load_hledger_rules_profile(path: Path) -> CsvProfile:
    """Read a safe subset of an hledger ``.csv.rules`` file into a ``CsvProfile``."""
    safe_path = reject_symlink_ancestors(path)
    raw_bytes = read_bounded_bytes(safe_path)
    cap = max_line_bytes()
    for line_no, raw_line_bytes in enumerate(raw_bytes.splitlines(keepends=True), start=1):
        if len(raw_line_bytes) > cap:
            raise InputLimitError(
                f"CSV rules line {line_no} exceeds {cap} bytes (SPENDCOMB_MAX_LINE_BYTES)"
            )
    try:
        text = raw_bytes.decode("utf-8").lstrip("\ufeff")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Failed to decode CSV rules file as UTF-8: {exc}") from exc

    errors: list[str] = []
    skip_rows = 0
    columns: tuple[tuple[str, str | int], ...] | None = None
    date_format: str | None = None
    decimal_separator: DecimalSeparator | None = None
    delimiter = ","
    default_currency = "USD"

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip():
            continue
        if raw_line[0] in (" ", "\t"):
            errors.append(
                f"line {line_no} (indented): indented blocks and conditional rules are not "
                "supported"
            )
            continue
        if raw_line.startswith(("#", ";")):
            continue
        match = _DIRECTIVE_RE.match(raw_line)
        if match is None:
            continue
        name = match.group(1)
        rest = match.group(2)
        if name not in _SUPPORTED_DIRECTIVES:
            errors.append(f"line {line_no} ({name}): unsupported directive or rule")
            continue
        arg_raw = rest[1:] if rest.startswith((" ", "\t")) else rest
        arg = arg_raw.strip()
        if name == "skip":
            if arg == "":
                skip_rows = 1
            elif arg.isascii() and arg.isdigit():
                skip_rows = int(arg)
            else:
                errors.append(
                    f"line {line_no} (skip): expected no argument or a non-negative integer, "
                    f"got {arg!r}"
                )
        elif name == "fields":
            parsed_cols = _parse_fields(arg_raw, line_no, errors)
            if parsed_cols is not None:
                columns = parsed_cols
        elif name == "date-format":
            translated, err = _translate_date_format(arg)
            if err is not None:
                errors.append(f"line {line_no} (date-format): {err}")
            else:
                date_format = translated
        elif name == "decimal-mark":
            if arg == ".":
                decimal_separator = "."
            elif arg == ",":
                decimal_separator = ","
            else:
                errors.append(f"line {line_no} (decimal-mark): expected '.' or ',', got {arg!r}")
        elif name == "separator":
            sep, err = _parse_separator(arg_raw)
            if err is not None:
                errors.append(f"line {line_no} (separator): {err}")
            elif sep is not None:
                delimiter = sep
        elif name == "currency":
            if not _ISO_CURRENCY_RE.fullmatch(arg):
                errors.append(
                    f"line {line_no} (currency): expected a 3-letter ISO currency code "
                    f"(e.g. USD, EUR), got {arg!r}"
                )
            else:
                default_currency = arg.upper()

    if errors:
        detail = "\n- ".join(errors)
        raise ConfigurationError(f"Unsupported hledger CSV rules in {safe_path}:\n- {detail}")
    if columns is None:
        raise ConfigurationError(
            f"hledger CSV rules file {safe_path} is missing a required 'fields' directive"
        )
    return CsvProfile(
        delimiter=delimiter,
        encoding="utf-8",
        skip_rows=skip_rows,
        columns=columns,
        date_format=date_format,
        decimal_separator=decimal_separator,
        thousands_separator=None,
        amount_sign="outflow_negative",
        default_account="CSV:Default",
        default_currency=default_currency,
        has_header=False,
        skip_non_empty_rows=True,
        allow_dotted_year_first=True,
        strict_iso_currency=True,
    )
