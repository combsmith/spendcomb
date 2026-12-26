"""Typed CSV profiles, built-in bank presets, header matching, and sign warnings."""

from __future__ import annotations

import codecs
import csv
import io
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction
from spendcomb.sanitizers import validate_currency

AmountSign = Literal["outflow_positive", "outflow_negative"]
DecimalSeparator = Literal[".", ","]

MAX_PREAMBLE_ROWS = 25
_INVALID_DELIMITERS = frozenset({"\n", "\r", '"', "\x00"})
_VALID_THOUSANDS_SEPS = frozenset({"", ".", ",", " ", "\u00a0"})

_ALLOWED_PROFILE_KEYS = frozenset(
    {
        "delimiter",
        "encoding",
        "skip_rows",
        "columns",
        "date_format",
        "decimal_separator",
        "thousands_separator",
        "amount_sign",
        "default_account",
        "default_currency",
        "has_header",
    }
)
_ALLOWED_COLUMN_KEYS = frozenset(
    {
        "date",
        "payee",
        "narration",
        "amount",
        "debit",
        "credit",
        "account",
        "card_suffix",
        "currency",
        "status",
        "tx_id",
    }
)


@dataclass(frozen=True)
class CsvProfile:
    """Immutable column/format definition for reading a bank or card CSV export."""

    delimiter: str = ","
    encoding: str = "utf-8"
    skip_rows: int = 0
    columns: tuple[tuple[str, str | int], ...] = ()
    date_format: str | None = None
    decimal_separator: DecimalSeparator | None = None
    thousands_separator: str | None = None
    amount_sign: AmountSign = "outflow_positive"
    default_account: str = "CSV:Default"
    default_currency: str = "USD"
    has_header: bool = True
    expected_headers: tuple[tuple[str, ...], ...] = ()
    search_preamble: bool = False
    skip_non_empty_rows: bool = False
    allow_dotted_year_first: bool = False
    strict_iso_currency: bool = False
    preserve_debit_credit_sign: bool = False
    space_padded_date_format: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.delimiter, str) or len(self.delimiter) != 1:
            raise ConfigurationError("CsvProfile.delimiter must be a single character")
        if self.delimiter in _INVALID_DELIMITERS:
            raise ConfigurationError(f"CsvProfile.delimiter cannot be {self.delimiter!r}")
        if isinstance(self.skip_rows, bool) or not isinstance(self.skip_rows, int):
            raise ConfigurationError("CsvProfile.skip_rows must be an integer >= 0")
        if self.skip_rows < 0:
            raise ConfigurationError("CsvProfile.skip_rows must be an integer >= 0")
        if self.decimal_separator not in (None, ".", ","):
            raise ConfigurationError("CsvProfile.decimal_separator must be '.', ',', or None")
        if self.thousands_separator is not None and (
            not isinstance(self.thousands_separator, str)
            or self.thousands_separator not in _VALID_THOUSANDS_SEPS
        ):
            raise ConfigurationError(
                "CsvProfile.thousands_separator must be '', '.', ',', space, or None"
            )
        if (
            self.decimal_separator is not None
            and self.thousands_separator == self.decimal_separator
        ):
            raise ConfigurationError(
                "CsvProfile.thousands_separator cannot equal decimal_separator"
            )
        _validate_encoding("CsvProfile", self.encoding)
        col_keys = [k for k, _ in self.columns]
        if "account" in col_keys and "card_suffix" in col_keys:
            raise ConfigurationError(
                "CsvProfile.columns cannot combine 'account' and 'card_suffix'"
            )
        if "amount" in col_keys and ("debit" in col_keys or "credit" in col_keys):
            raise ConfigurationError(
                "CsvProfile.columns cannot combine 'amount' with 'debit'/'credit'"
            )
        for key, spec in self.columns:
            if isinstance(spec, bool) or not isinstance(spec, (int, str)):
                raise ConfigurationError(
                    f"CsvProfile.columns.{key} must be a non-empty string or 0-based index"
                )
            if isinstance(spec, int) and spec < 0:
                raise ConfigurationError(f"CsvProfile.columns.{key} index must be >= 0, got {spec}")
            if isinstance(spec, str) and (not spec.strip() or not self.has_header):
                raise ConfigurationError(
                    f"CsvProfile.columns.{key} must be a 0-based index when has_header=False"
                    if not self.has_header
                    else f"CsvProfile.columns.{key} must be a non-empty string or index"
                )

    def column_map(self) -> dict[str, str | int]:
        """Return a mutable copy of the configured logical-field to column mapping."""
        return dict(self.columns)


def _validate_encoding(name: str, raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(f"csv_profiles.{name}.encoding must be a non-empty string")
    cleaned = raw.strip()
    try:
        info = codecs.lookup(cleaned)
        if not getattr(info, "_is_text_encoding", True):
            raise ConfigurationError(
                f"csv_profiles.{name}.encoding is not a text encoding: {cleaned!r}"
            )
        "a".encode(cleaned)
    except (LookupError, TypeError, ValueError) as exc:
        raise ConfigurationError(
            f"csv_profiles.{name}.encoding is unknown or not a text encoding: {cleaned!r}"
        ) from exc
    return cleaned


def _validate_columns(
    name: str,
    raw: Any,
    *,
    has_header: bool = True,
) -> tuple[tuple[str, str | int], ...]:
    if not isinstance(raw, dict) or not raw:
        raise ConfigurationError(f"csv_profiles.{name}.columns must be a non-empty mapping")
    unknown = sorted(set(raw) - _ALLOWED_COLUMN_KEYS)
    if unknown:
        raise ConfigurationError(
            f"csv_profiles.{name}.columns has unknown key(s): {', '.join(unknown)}"
        )
    if "account" in raw and "card_suffix" in raw:
        raise ConfigurationError(
            f"csv_profiles.{name}.columns cannot specify both 'account' and 'card_suffix'"
        )
    if "date" not in raw:
        raise ConfigurationError(f"csv_profiles.{name}.columns must define 'date'")
    if "amount" not in raw and "debit" not in raw and "credit" not in raw:
        raise ConfigurationError(
            f"csv_profiles.{name}.columns must define 'amount' or 'debit'/'credit'"
        )
    if "amount" in raw and ("debit" in raw or "credit" in raw):
        raise ConfigurationError(
            f"csv_profiles.{name}.columns cannot combine 'amount' with 'debit'/'credit'"
        )
    entries: list[tuple[str, str | int]] = []
    for key, val in raw.items():
        if isinstance(val, bool):
            raise ConfigurationError(
                f"csv_profiles.{name}.columns.{key} must be a header name or 0-based index"
            )
        if isinstance(val, int):
            if val < 0:
                raise ConfigurationError(
                    f"csv_profiles.{name}.columns.{key} index must be >= 0, got {val}"
                )
            entries.append((key, val))
        elif isinstance(val, str) and val.strip():
            if not has_header:
                raise ConfigurationError(
                    f"csv_profiles.{name}.columns.{key} must be a 0-based index "
                    "when has_header is false"
                )
            entries.append((key, val.strip()))
        else:
            raise ConfigurationError(
                f"csv_profiles.{name}.columns.{key} must be a non-empty string or index"
            )
    return tuple(entries)


def parse_csv_profile(name: str, raw: Any) -> CsvProfile:
    """Validate and construct a CsvProfile from parsed YAML data."""
    clean_name = name.strip()
    if not clean_name:
        raise ConfigurationError("csv_profiles key must be a non-empty string")
    if clean_name == "auto" or clean_name in BUILTIN_CSV_PRESETS:
        raise ConfigurationError(
            f"csv_profiles.{clean_name} cannot reuse reserved preset name {clean_name!r}"
        )
    if not isinstance(raw, dict):
        raise ConfigurationError(f"csv_profiles.{clean_name} must be a mapping")
    unknown = sorted(set(raw) - _ALLOWED_PROFILE_KEYS)
    if unknown:
        raise ConfigurationError(
            f"csv_profiles.{clean_name} has unknown key(s): {', '.join(unknown)}"
        )

    delimiter = raw.get("delimiter", ",")
    if not isinstance(delimiter, str) or len(delimiter) != 1 or delimiter in _INVALID_DELIMITERS:
        raise ConfigurationError(
            f"csv_profiles.{clean_name}.delimiter must be a single valid character"
        )
    encoding = _validate_encoding(clean_name, raw.get("encoding", "utf-8"))
    skip_rows = raw.get("skip_rows", 0)
    if isinstance(skip_rows, bool) or not isinstance(skip_rows, int) or skip_rows < 0:
        raise ConfigurationError(f"csv_profiles.{clean_name}.skip_rows must be an integer >= 0")
    has_header = raw.get("has_header", True)
    if not isinstance(has_header, bool):
        raise ConfigurationError(f"csv_profiles.{clean_name}.has_header must be a boolean")
    columns = _validate_columns(clean_name, raw.get("columns"), has_header=has_header)

    date_format_raw = raw.get("date_format")
    date_format: str | None = None
    if date_format_raw is not None:
        if not isinstance(date_format_raw, str) or not date_format_raw.strip():
            raise ConfigurationError(
                f"csv_profiles.{clean_name}.date_format must be a non-empty string"
            )
        date_format = date_format_raw.strip()

    dec_raw = raw.get("decimal_separator")
    dec_sep: DecimalSeparator | None = None
    if dec_raw is not None:
        if dec_raw == ".":
            dec_sep = "."
        elif dec_raw == ",":
            dec_sep = ","
        else:
            raise ConfigurationError(
                f"csv_profiles.{clean_name}.decimal_separator must be '.' or ','"
            )

    thou_raw = raw.get("thousands_separator")
    thou_sep: str | None = None
    if thou_raw is not None:
        if not isinstance(thou_raw, str) or thou_raw not in ("", ".", ",", " ", "\u00a0"):
            raise ConfigurationError(
                f"csv_profiles.{clean_name}.thousands_separator must be '', '.', ',', or space"
            )
        if dec_sep is not None and thou_raw == dec_sep:
            raise ConfigurationError(
                f"csv_profiles.{clean_name}.thousands_separator cannot equal decimal_separator"
            )
        thou_sep = thou_raw

    sign_raw = raw.get("amount_sign", "outflow_positive")
    amount_sign: AmountSign
    if sign_raw == "outflow_positive":
        amount_sign = "outflow_positive"
    elif sign_raw == "outflow_negative":
        amount_sign = "outflow_negative"
    else:
        raise ConfigurationError(
            f"csv_profiles.{clean_name}.amount_sign must be 'outflow_positive' or "
            "'outflow_negative'"
        )

    default_account = raw.get("default_account", "CSV:Default")
    if not isinstance(default_account, str) or not default_account.strip():
        raise ConfigurationError(
            f"csv_profiles.{clean_name}.default_account must be a non-empty string"
        )
    if "default_currency" in raw:
        cur_raw = raw["default_currency"]
        if not isinstance(cur_raw, str):
            raise ConfigurationError(
                f"csv_profiles.{clean_name}.default_currency must be a 3-letter ISO code string"
            )
    else:
        cur_raw = "USD"
    try:
        default_currency = validate_currency(cur_raw)
    except ValueError as exc:
        raise ConfigurationError(
            f"csv_profiles.{clean_name}.default_currency is invalid: {exc}"
        ) from exc

    return CsvProfile(
        delimiter=delimiter,
        encoding=encoding,
        skip_rows=skip_rows,
        columns=columns,
        date_format=date_format,
        decimal_separator=dec_sep,
        thousands_separator=thou_sep,
        amount_sign=amount_sign,
        default_account=default_account.strip(),
        default_currency=default_currency,
        has_header=has_header,
    )


# Built-in bank/card CSV presets (header rows sourced from public importers cited below).
BUILTIN_CSV_PRESETS: dict[str, CsvProfile] = {
    # Source: https://github.com/mschilli/go-ynabler (Chase checking/card exports)
    "chase": CsvProfile(
        delimiter=",",
        encoding="utf-8",
        columns=(
            ("date", "Post Date"),
            ("payee", "Description"),
            ("narration", "Memo"),
            ("amount", "Amount"),
            ("card_suffix", "Card"),
        ),
        date_format="%m/%d/%Y",
        decimal_separator=".",
        thousands_separator=",",
        amount_sign="outflow_negative",
        default_account="CSV:Chase",
        default_currency="USD",
        expected_headers=(
            ("Transaction Date", "Post Date", "Description", "Category", "Type", "Amount", "Memo"),
            (
                "Card",
                "Transaction Date",
                "Post Date",
                "Description",
                "Category",
                "Type",
                "Amount",
                "Memo",
            ),
        ),
    ),
    # Source: https://github.com/mschilli/go-ynabler and https://github.com/jmcameron/amex2qif
    "amex": CsvProfile(
        delimiter=",",
        encoding="utf-8",
        columns=(
            ("date", "Date"),
            ("payee", "Description"),
            ("amount", "Amount"),
            ("card_suffix", "Account #"),
        ),
        date_format="%m/%d/%Y",
        decimal_separator=".",
        thousands_separator=",",
        amount_sign="outflow_positive",
        default_account="CSV:Amex",
        default_currency="USD",
        expected_headers=(
            ("Date", "Description", "Card Member", "Account #", "Amount"),
            ("Date", "Description", "Amount"),
        ),
    ),
    # Source: https://tiller.com/export-capital-one-transactions/
    "capital-one": CsvProfile(
        delimiter=",",
        encoding="utf-8",
        columns=(
            ("date", "Posted Date"),
            ("card_suffix", "Card No."),
            ("payee", "Description"),
            ("debit", "Debit"),
            ("credit", "Credit"),
        ),
        date_format="%Y-%m-%d",
        decimal_separator=".",
        thousands_separator=",",
        amount_sign="outflow_positive",
        default_account="CSV:CapitalOne",
        default_currency="USD",
        expected_headers=(
            (
                "Transaction Date",
                "Posted Date",
                "Card No.",
                "Description",
                "Category",
                "Debit",
                "Credit",
            ),
        ),
    ),
    # Source: https://github.com/siddhantgoel/beancount-ing (MIT) — index 8 is amount currency
    "ing-de": CsvProfile(
        delimiter=";",
        encoding="iso-8859-1",
        columns=(
            ("date", 0),
            ("payee", 2),
            ("narration", 4),
            ("amount", 7),
            ("currency", 8),
        ),
        date_format="%d.%m.%Y",
        decimal_separator=",",
        thousands_separator=".",
        amount_sign="outflow_negative",
        default_account="CSV:ING-DE",
        default_currency="EUR",
        search_preamble=True,
        expected_headers=(
            (
                "Buchung",
                "Valuta",
                "Auftraggeber/Empfänger",
                "Buchungstext",
                "Verwendungszweck",
                "Saldo",
                "Währung",
                "Betrag",
                "Währung",
            ),
        ),
    ),
    # Source: https://github.com/barredterra/camt-to-erpnext and
    # https://github.com/LuisLuettgens/Bank-account-parser
    "sparkasse-camt": CsvProfile(
        delimiter=";",
        encoding="cp1252",
        columns=(
            ("account", 0),
            ("date", 1),
            ("narration", 4),
            ("payee", 11),
            ("amount", 14),
            ("currency", 15),
        ),
        date_format="%d.%m.%y",
        decimal_separator=",",
        thousands_separator=".",
        amount_sign="outflow_negative",
        default_account="CSV:Sparkasse",
        default_currency="EUR",
        expected_headers=(
            (
                "Auftragskonto",
                "Buchungstag",
                "Valutadatum",
                "Buchungstext",
                "Verwendungszweck",
                "Glaeubiger ID",
                "Mandatsreferenz",
                "Kundenreferenz (End-to-End)",
                "Sammlerreferenz",
                "Lastschrift Ursprungsbetrag",
                "Auslagenersatz Ruecklastschrift",
                "Beguenstigter/Zahlungspflichtiger",
                "Kontonummer/IBAN",
                "BIC (SWIFT-Code)",
                "Betrag",
                "Waehrung",
                "Info",
            ),
        ),
    ),
}


def available_csv_preset_names(user_profiles: Mapping[str, CsvProfile] | None = None) -> list[str]:
    """Return sorted list of built-in presets, custom profile names, and 'auto'."""
    names = set(BUILTIN_CSV_PRESETS)
    if user_profiles:
        names.update(user_profiles)
    return [*sorted(names), "auto"]


def resolve_csv_profile(
    preset_name: str,
    user_profiles: Mapping[str, CsvProfile] | None = None,
) -> CsvProfile:
    """Resolve a named built-in preset or configured user CSV profile."""
    if preset_name in BUILTIN_CSV_PRESETS:
        return BUILTIN_CSV_PRESETS[preset_name]
    if user_profiles and preset_name in user_profiles:
        return user_profiles[preset_name]
    opts = ", ".join(available_csv_preset_names(user_profiles))
    raise ConfigurationError(f"Unknown CSV preset {preset_name!r}; available: {opts}")


def _header_sym_diff(cleaned: tuple[str, ...], variant: tuple[str, ...]) -> int:
    c_got = Counter(cleaned)
    c_exp = Counter(variant)
    return sum((c_exp - c_got).values()) + sum((c_got - c_exp).values())


def match_preset_headers(
    header: Sequence[str],
    preset: CsvProfile,
    preset_name: str,
) -> tuple[str, ...]:
    """Require an exact header-row match (including column order) for preset profiles."""
    cleaned = tuple(cell.lstrip("\ufeff").strip() for cell in header)
    for variant in preset.expected_headers:
        if cleaned == variant:
            return variant
    reference = min(preset.expected_headers, key=lambda v: _header_sym_diff(cleaned, v))
    c_got = Counter(cleaned)
    c_exp = Counter(reference)
    missing = list((c_exp - c_got).elements())
    unexpected = list((c_got - c_exp).elements())
    if not missing and not unexpected:
        raise ConfigurationError(
            f"CSV header does not match preset {preset_name!r}: column order mismatch "
            f"(got {list(cleaned)}; expected {list(reference)}; "
            "missing: none; unexpected: none)."
        )
    raise ConfigurationError(
        f"CSV header does not match preset {preset_name!r} "
        f"(missing: {missing or 'none'}; unexpected: {unexpected or 'none'})."
    )


def find_header_row_index(
    rows: Sequence[Sequence[str]],
    preset: CsvProfile,
    *,
    max_scan: int = MAX_PREAMBLE_ROWS,
) -> int | None:
    """Return the index of the first matching expected header row within max_scan rows."""
    limit = min(len(rows), max_scan)
    for idx in range(limit):
        cleaned = tuple(cell.lstrip("\ufeff").strip() for cell in rows[idx])
        if cleaned in preset.expected_headers:
            return idx
    return None


_RAW_LINE_RE = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")


def _bounded_sample_bytes(raw_bytes: bytes, encoding: str, delimiter: str = ",") -> bytes:
    """Slice a bounded line prefix for ASCII-compatible encodings to avoid full-file decodes."""
    if encoding.lower().replace("_", "-").startswith(("utf-16", "utf-32")):
        return raw_bytes
    kept: list[bytes] = []
    non_empty = 0
    ignorable = delimiter.encode("ascii", "ignore") + b" \t\r\n\x0b\x0c"
    in_quote = False  # inside a quoted field: physical lines continue one CSV record
    record_has_content = False
    for match in _RAW_LINE_RE.finditer(raw_bytes):
        line = match.group(0)
        kept.append(line)
        if line.translate(None, ignorable):
            record_has_content = True
        if line.count(b'"') % 2:
            in_quote = not in_quote
        if in_quote:
            continue
        if record_has_content:
            non_empty += 1
            if non_empty >= MAX_PREAMBLE_ROWS:
                break
        record_has_content = False
    return b"".join(kept)


def detect_csv_preset(raw_bytes: bytes) -> tuple[str, CsvProfile, int]:
    """Auto-detect exactly one built-in CSV preset from bounded raw bytes."""
    matches: list[tuple[str, CsvProfile, int]] = []
    observed_headers: list[str] = []
    observed_multi: list[str] = []
    for name, preset in BUILTIN_CSV_PRESETS.items():
        sample_bytes = _bounded_sample_bytes(raw_bytes, preset.encoding, preset.delimiter)
        try:
            text = sample_bytes.decode(preset.encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        try:
            text = text.lstrip("\ufeff")
            reader = csv.reader(io.StringIO(text, newline=""), delimiter=preset.delimiter)
            sample_rows: list[list[str]] = []
            for row in reader:
                if not any(cell.strip() for cell in row):
                    continue
                sample_rows.append(row)
                if len(sample_rows) >= MAX_PREAMBLE_ROWS:
                    break
        except csv.Error:
            continue
        if sample_rows:
            first_hdr = [c.lstrip("\ufeff").strip() for c in sample_rows[0]]
            if not observed_headers:
                observed_headers = first_hdr
            if len(first_hdr) > 1 and not observed_multi:
                observed_multi = first_hdr
        scan_limit = MAX_PREAMBLE_ROWS if preset.search_preamble else 1
        idx = find_header_row_index(sample_rows, preset, max_scan=scan_limit)
        if idx is not None:
            matches.append((name, preset, idx))
    display_headers = observed_multi or observed_headers
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        cands = ", ".join(m[0] for m in matches)
        raise ConfigurationError(f"Multiple CSV presets matched headers {display_headers}: {cands}")
    cands = ", ".join(sorted(BUILTIN_CSV_PRESETS))
    raise ConfigurationError(
        f"No built-in CSV preset matched headers {display_headers}; tried: {cands}"
    )


def check_csv_sign_inversion(transactions: Sequence[Transaction]) -> str | None:
    """Return a single warning string if >=5 rows and >80% appear to be credits."""
    if len(transactions) < 5:
        return None
    credits = sum(1 for tx in transactions if tx.amount < 0)
    if credits * 5 > len(transactions) * 4:
        return (
            f"Warning: {credits}/{len(transactions)} CSV transactions came out negative (credits). "
            "If charges should be outflows, check --csv-preset or set amount_sign "
            "(outflow_positive vs outflow_negative)."
        )
    return None
