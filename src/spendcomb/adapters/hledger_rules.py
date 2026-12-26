"""Safe, bounded parser for a minimal subset of hledger `.csv.rules` files.

MIT-clean implementation derived strictly from documented behavior (zero GPL code
copied, zero subprocess execution, zero external file opens). Supports only:
``skip``, ``fields``, ``date-format``, ``decimal-mark``, ``separator``, and
``currency``. All unsupported lines are collected and reported together.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from spendcomb._safe_io import max_line_bytes, read_bounded_bytes, reject_symlink_ancestors
from spendcomb.adapters.constants import ISO_CURRENCY_RE
from spendcomb.csv_profiles import CsvProfile, DecimalSeparator
from spendcomb.exceptions import ConfigurationError, InputLimitError

_ISO_CURRENCY_RE = ISO_CURRENCY_RE
_NUMBERED_POSTING_RE = re.compile(
    r"^(?:amount\d+(?:-in|-out|-currency)?|amount(?:-in|-out)\d+|"
    r"currency\d+|balance\d+|account(?:0|[2-9]|\d{2,}))$"
)
_DIRECTIVE_RE = re.compile(r"^(\S+)(.*)$")
_PHYSICAL_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")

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

_SPACE_PAD_TOKENS = frozenset({"%_m", "%_d", "%e"})
_YEAR_TOKENS = frozenset({"%Y", "%y"})
_MONTH_TOKENS = frozenset({"%m", "%b", "%B"})
_DAY_TOKENS = frozenset({"%d"})
_SUPPORTED_DIRECTIVES = frozenset(
    {"skip", "fields", "date-format", "decimal-mark", "separator", "currency"}
)
_INVALID_DELIMITERS = frozenset({"\n", "\r", '"', "\x00"})
_BAD_FIELD_CHARS = frozenset({'"', "'", "#", ";"})


@dataclass
class _RulesState:
    skip_rows: int = 0
    columns: tuple[tuple[str, str | int], ...] | None = None
    date_format: str | None = None
    space_padded_date_format: str | None = None
    decimal_separator: DecimalSeparator | None = None
    delimiter: str = ","
    default_currency: str = "USD"


def _consume_date_token(pattern: str, idx: int) -> tuple[str | None, str | None, int, str | None]:
    if idx + 1 >= len(pattern):
        return None, None, idx, "date-format has trailing '%'"
    if idx + 2 < len(pattern) and pattern[idx : idx + 3] in _DATE_TOKENS:
        tok = pattern[idx : idx + 3]
        return tok, _DATE_TOKENS[tok], idx + 3, None
    two = pattern[idx : idx + 2]
    if two in _DATE_TOKENS:
        return two, _DATE_TOKENS[two], idx + 2, None
    bad = pattern[idx : idx + 3] if pattern[idx + 1] in ("-", "_") else two
    return None, None, idx, f"unsupported date-format specifier {bad!r}"


def _record_date_coverage(mapped: str, seen_codes: set[str]) -> None:
    if mapped == "%Y-%m-%d":
        seen_codes.update({"%Y", "%m", "%d"})
    elif mapped == "%m/%d/%y":
        seen_codes.update({"%y", "%m", "%d"})
    else:
        seen_codes.add(mapped)


def _translate_date_format(pattern: str) -> tuple[str | None, str | None, str | None]:
    """Translate an hledger date-format pattern using an explicit token allowlist."""
    if not pattern:
        return None, None, "date-format requires a pattern"
    out: list[str] = []
    seen_codes: set[str] = set()
    has_space_pad = False
    idx = 0
    while idx < len(pattern):
        if pattern[idx] != "%":
            out.append(pattern[idx])
            idx += 1
            continue
        raw_tok, mapped, idx, err = _consume_date_token(pattern, idx)
        if err is not None or raw_tok is None or mapped is None:
            return None, None, err
        if raw_tok in _SPACE_PAD_TOKENS:
            has_space_pad = True
        _record_date_coverage(mapped, seen_codes)
        out.append(mapped)
    if not (
        (seen_codes & _YEAR_TOKENS) and (seen_codes & _MONTH_TOKENS) and (seen_codes & _DAY_TOKENS)
    ):
        return (
            None,
            None,
            f"date-format {pattern!r} must include year, month, and day specifiers",
        )
    return "".join(out), (pattern if has_space_pad else None), None


def _validate_field_requirements(seen: set[str], line_no: int, errors: list[str]) -> bool:
    bad = False
    if "date" not in seen:
        errors.append(f"line {line_no} (fields): must include 'date'")
        bad = True
    if "amount" in seen and ("debit" in seen or "credit" in seen):
        errors.append(
            f"line {line_no} (fields): cannot combine 'amount' with 'amount-in'/'amount-out'"
        )
        bad = True
    if "amount" not in seen and "debit" not in seen and "credit" not in seen:
        errors.append(f"line {line_no} (fields): must include 'amount' or 'amount-in'/'amount-out'")
        bad = True
    return bad


def _classify_field_item(
    idx: int,
    item: str,
    seen: set[str],
    line_no: int,
    errors: list[str],
) -> tuple[str | None, bool]:
    if not item:
        return None, False
    if any(ch in _BAD_FIELD_CHARS for ch in item):
        errors.append(
            f"line {line_no} (fields): quotes and inline comments are not supported in {item!r}"
        )
        return None, True
    low = item.lower()
    if _NUMBERED_POSTING_RE.fullmatch(low):
        errors.append(f"line {line_no} (fields): numbered posting field {item!r} is not supported")
        return None, True
    logical = _FIELD_MAP.get(low)
    if logical is None:
        return None, False
    if logical in seen:
        errors.append(
            f"line {line_no} (fields): duplicate mapped field {item!r} (maps to {logical!r})"
        )
        return None, True
    seen.add(logical)
    return logical, False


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
        logical, err = _classify_field_item(idx, item, seen, line_no, errors)
        line_had_error = line_had_error or err
        if logical is not None:
            cols.append((logical, idx))
    line_had_error = _validate_field_requirements(seen, line_no, errors) or line_had_error
    return None if line_had_error else tuple(cols)


def _parse_separator(arg_raw: str) -> tuple[str | None, str | None]:
    stripped = arg_raw.strip()
    low = stripped.lower()
    if low == "tab" or arg_raw == "\t":
        return "\t", None
    if low == "space" or arg_raw == " ":
        return " ", None
    if len(stripped) == 1 and stripped not in _INVALID_DELIMITERS:
        return stripped, None
    return None, f"invalid separator {arg_raw!r}; use a single valid character or 'tab'/'space'"


def _apply_directive(
    state: _RulesState,
    name: str,
    arg_raw: str,
    line_no: int,
    errors: list[str],
) -> None:
    arg = arg_raw.strip()
    if name == "skip":
        if arg == "":
            state.skip_rows = 1
        elif arg.isascii() and arg.isdigit():
            state.skip_rows = int(arg)
        else:
            errors.append(
                f"line {line_no} (skip): expected no argument or a non-negative integer, "
                f"got {arg!r}"
            )
    elif name == "fields":
        parsed_cols = _parse_fields(arg_raw, line_no, errors)
        if parsed_cols is not None:
            state.columns = parsed_cols
    elif name == "date-format":
        translated, space_fmt, err = _translate_date_format(arg)
        if err is not None:
            errors.append(f"line {line_no} (date-format): {err}")
        else:
            state.date_format = translated
            state.space_padded_date_format = space_fmt
    elif name == "decimal-mark":
        if arg == ".":
            state.decimal_separator = "."
        elif arg == ",":
            state.decimal_separator = ","
        else:
            errors.append(f"line {line_no} (decimal-mark): expected '.' or ',', got {arg!r}")
    elif name == "separator":
        sep, err = _parse_separator(arg_raw)
        if err is not None:
            errors.append(f"line {line_no} (separator): {err}")
        elif sep is not None:
            state.delimiter = sep
    elif not _ISO_CURRENCY_RE.fullmatch(arg):
        errors.append(
            f"line {line_no} (currency): expected a 3-letter ISO currency code "
            f"(e.g. USD, EUR), got {arg!r}"
        )
    else:
        state.default_currency = arg.upper()


def _parse_rules_line(state: _RulesState, line_no: int, raw_line: str, errors: list[str]) -> None:
    if not raw_line.strip():
        return
    if raw_line[0].isspace():
        errors.append(
            f"line {line_no} (indented): indented blocks and conditional rules are not supported"
        )
        return
    if raw_line.startswith(("#", ";")):
        return
    match = _DIRECTIVE_RE.match(raw_line)
    if match is None:
        errors.append(f"line {line_no} (invalid): unrecognized rule line")
        return
    name, rest = match.group(1), match.group(2)
    if name not in _SUPPORTED_DIRECTIVES:
        errors.append(f"line {line_no} ({name}): unsupported directive or rule")
        return
    arg_raw = rest[1:] if rest.startswith((" ", "\t")) else rest
    _apply_directive(state, name, arg_raw, line_no, errors)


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
        text = raw_bytes.decode("utf-8").removeprefix("\ufeff")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Failed to decode CSV rules file as UTF-8: {exc}") from exc

    state = _RulesState()
    errors: list[str] = []
    for line_no, raw_line in enumerate(_PHYSICAL_LINE_SPLIT_RE.split(text), start=1):
        _parse_rules_line(state, line_no, raw_line, errors)

    if errors:
        detail = "\n- ".join(errors)
        raise ConfigurationError(f"Unsupported hledger CSV rules in {safe_path}:\n- {detail}")
    if state.columns is None:
        raise ConfigurationError(
            f"hledger CSV rules file {safe_path} is missing a required 'fields' directive"
        )
    return CsvProfile(
        delimiter=state.delimiter,
        encoding="utf-8",
        skip_rows=state.skip_rows,
        columns=state.columns,
        date_format=state.date_format,
        space_padded_date_format=state.space_padded_date_format,
        decimal_separator=state.decimal_separator,
        thousands_separator=None,
        amount_sign="outflow_negative",
        default_account="CSV:Default",
        default_currency=state.default_currency,
        has_header=False,
        skip_non_empty_rows=True,
        allow_dotted_year_first=True,
        strict_iso_currency=True,
        preserve_debit_credit_sign=True,
    )
