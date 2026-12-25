#!/usr/bin/env python3
# pii-scanner-definition
"""Fail-closed PII guard for public SpendComb commits and CI.

Ported from the combsmith/google-app-scripts and don-petry/don-petry no-PII
scanner model with additional financial-domain guards:

- BASE_RULES are generic and public (household surname outside public author /
  org / bot attribution, personal email addresses, US SSNs, RFC 1918 / CGNAT
  Tailscale IPs, private local filesystem paths, Plaid/SimpleFIN live
  credentials, and Luhn-valid payment card PANs including 4-6-4 / 4-6-5 formats).
- Household-specific rules (first names, addresses, schools, local businesses,
  account identifiers) are supplied OUT OF BAND and never committed:
    - ``PII_CUSTOM_RULES_JSON`` environment variable (CI: repository secret), or
    - ``SPENDCOMB_PII_RULES_FILE`` environment variable, or
    - ``.pii-rules.json`` in the repository root (gitignored).
  Format: JSON array of
  ``{"name", "pattern", "flags"?, "description"?, "whitelist"?, "skip_files"?}``.
- Scans all text files (including extensionless files, ``tests/test_no_pii.py``,
  UTF-16LE/BE BOM files, and Latin-1 fallback exports) and fails closed on
  UTF-32 BOMs, NUL/binary bytes, read errors, malformed custom rule JSON, or
  bad regexes.
- Inline escape hatch: lines containing ``pii-ignore`` are skipped.

Usage:
    python3 scripts/check_no_pii.py                      # tracked repo files
    python3 scripts/check_no_pii.py --staged             # staged git blobs
    python3 scripts/check_no_pii.py --commit-msg-file M  # commit message file
    python3 scripts/check_no_pii.py --commits A..B       # commit msgs + blobs
    python3 scripts/check_no_pii.py --stdin-commits      # commit SHAs via stdin
    python3 scripts/check_no_pii.py --tree REV           # all blobs in REV tree
    python3 scripts/check_no_pii.py --tag REF            # annotated tag message
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

PAN_CANDIDATE_RE = re.compile(
    r"(?<![0-9a-fA-F-])(?:(?:\d{4}[ -]?){3}\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5})(?![0-9a-fA-F-])"
)
HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")

EXCLUDED_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".heic",
        ".tif",
        ".tiff",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".7z",
        ".jar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".wasm",
    }
)
IGNORED_PATHS = frozenset({"scripts/check_no_pii.py", ".pii-rules.json", ".coverage"})
ALWAYS_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
    }
)
ROOT_IGNORED_DIRS = frozenset({"mutants", "build", "dist"})
IGNORED_DIRS = ALWAYS_IGNORED_DIRS | ROOT_IGNORED_DIRS


@dataclass(frozen=True)
class Rule:
    """Compiled regex rule with optional per-match whitelists and skipped paths."""

    name: str
    pattern: re.Pattern[str]
    description: str
    whitelist: tuple[re.Pattern[str], ...] = ()
    skip_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class Violation:
    """Single detected PII finding."""

    file: str
    line: int
    rule: str
    match: str
    description: str

    def format(self, *, redact: bool = False) -> str:
        """Render the finding for stderr, redacting the matched text when requested."""
        shown = f"[REDACTED len={len(self.match)}]" if redact else self.match
        return f"{self.file}:{self.line}: [{self.rule}] {shown} — {self.description}"


GLOBAL_SAFE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bdonpetry-bot\b", re.IGNORECASE),
    re.compile(r"\b(?:support|security|info|hello|oss|legal|privacy)@combsmith\.com\b", re.I),
    re.compile(
        r"\b(?:user|test|testuser|alice|bob|jane(?:\.doe)?|name|example|your-email|"
        r"household-member|primary|s3cr3t|admin|36422719\+don-petry|"
        r"github-actions(?:\[bot\])?|noreply)@"
        r"(?:(?:[a-zA-Z0-9-]+\.)*example(?:\.(?:com|org|net))?|"
        r"users\.noreply\.github\.com|noreply\.anthropic\.com)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b100\.64\.0\.0/10\b"),
)

BASE_RULES: tuple[Rule, ...] = (
    Rule(
        name="Household surname",
        pattern=re.compile(r"\bPetry\b", re.IGNORECASE),
        description="Household surname outside allowed public author/org/bot attribution.",
        whitelist=tuple(
            re.compile(pat, re.IGNORECASE)
            for pat in (
                r"don-petry",
                r"donpetry-bot",
                r"github\.com/don-petry",
                r"Don Petry",
                r"Copyright \(c\) \d{4} Don Petry",
                r"petry-projects",
                r"dependabot-automerge-petry",
            )
        ),
    ),
    Rule(
        name="Personal email address",
        pattern=re.compile(
            r"\b[a-zA-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|icloud|aol|protonmail)"
            r"\.(?:com|net|org)\b|\b[a-zA-Z0-9._%+-]+@(?:me\.com|proton\.me)\b",
            re.IGNORECASE,
        ),
        description="Personal email addresses must not be committed; use name@example.com.",
        whitelist=(
            re.compile(
                r"^(?:your-email|household-member|primary|testuser)@gmail\.com$",
                re.IGNORECASE,
            ),
        ),
    ),
    Rule(
        name="US Social Security number",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        description="Social Security numbers must never be committed.",
        whitelist=(re.compile(r"^(?:000-00-0000|123-45-6789)$"),),
    ),
    Rule(
        name="Private network / Tailscale IP",
        pattern=re.compile(
            r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|"
            r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}(?!\d|\.\d)"
        ),
        description="Use RFC 5737 documentation IPs (e.g. 192.0.2.1) instead of private/CGNAT IPs.",
    ),
    Rule(
        name="Private local path",
        pattern=re.compile(
            r"(?:/home/(?!runner(?![a-zA-Z0-9._-]))[a-zA-Z0-9._-]+|"
            r"/Users/(?!runner(?![a-zA-Z0-9._-]))[a-zA-Z0-9._-]+|"
            r"[A-Za-z]:(?:\\+|/)Users(?:\\+|/)(?!runneradmin(?![a-zA-Z0-9._-]))[a-zA-Z0-9._-]+|"
            r"\bself-private\b)",
            re.IGNORECASE,
        ),
        description="Replace local home directories or private repo references with generic paths.",
    ),
    Rule(
        name="Plaid / SimpleFIN live credential",
        pattern=re.compile(
            r"\baccess-(?:production|development)-[0-9a-f-]{20,}\b|"
            r"https?://[^/\s\"':@]+:[^/\s\"'@]+@(?:[a-z0-9-]+\.)*simplefin\.org(?:/[^\s\"']*)?",
            re.IGNORECASE,
        ),
        description="Remove live financial API tokens or SimpleFIN Bridge credential URLs.",
    ),
)

# 6 regex BASE_RULES + the Luhn PAN structural rule = 7 base rules.
BASE_RULE_COUNT = len(BASE_RULES) + 1


def luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check digit."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _compile_regex(pattern: str, flags: int, label: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex in custom PII rule {label!r}: {exc}") from exc


def load_custom_rules(
    env: Mapping[str, str] | None = None,
    root: Path | None = None,
) -> list[Rule]:
    """Load optional out-of-band household PII rules from env var or gitignored JSON file."""
    environ = os.environ if env is None else env
    repo_root = Path(__file__).resolve().parent.parent if root is None else root
    raw = environ.get("PII_CUSTOM_RULES_JSON", "")
    source = "PII_CUSTOM_RULES_JSON"
    if not raw.strip():
        rules_file_env = environ.get("SPENDCOMB_PII_RULES_FILE", "").strip()
        rules_path = Path(rules_file_env) if rules_file_env else repo_root / ".pii-rules.json"
        if rules_file_env and not rules_path.is_file():
            raise ValueError(f"SPENDCOMB_PII_RULES_FILE does not exist: {rules_path}")
        if rules_path.is_file():
            source = str(rules_path)
            raw = rules_path.read_text(encoding="utf-8")
    if not raw.strip():
        return []

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in custom PII rules ({source}): {exc}") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"Custom PII rules ({source}) must be a JSON array.")

    custom: list[Rule] = []
    for idx, entry in enumerate(parsed):
        if not isinstance(entry, dict) or not entry.get("name") or not entry.get("pattern"):
            raise ValueError(
                f"Custom PII rule at index {idx} in {source} must define 'name' and 'pattern'."
            )
        name = str(entry["name"])
        pattern_str = str(entry["pattern"])
        flag_str = str(entry.get("flags", "i"))
        flags = re.IGNORECASE if "i" in flag_str.lower() else 0
        raw_wl = entry.get("whitelist", [])
        raw_skip = entry.get("skip_files", [])
        if not isinstance(raw_wl, list) or not isinstance(raw_skip, list):
            raise ValueError(
                f"Custom PII rule {name!r} in {source} must use lists for whitelist/skip_files."
            )
        whitelist = tuple(
            _compile_regex(str(w), re.IGNORECASE, f"{name}:whitelist") for w in raw_wl
        )
        custom.append(
            Rule(
                name=name,
                pattern=_compile_regex(pattern_str, flags, name),
                description=str(
                    entry.get("description", "Prohibited custom PII pattern matched in repository.")
                ),
                whitelist=whitelist,
                skip_files=tuple(str(p) for p in raw_skip),
            )
        )
    return custom


def decode_bytes(data: bytes, rel_path: str) -> str:
    """Decode UTF-16LE/BE BOM, UTF-8, or Latin-1 text; fail closed on UTF-32/NUL/binary."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        raise ValueError(f"{rel_path} uses UTF-32 encoding; cannot scan safely for PII")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16-le" if data.startswith(b"\xff\xfe") else "utf-16-be"
        try:
            decoded = data[2:].decode(encoding)
        except UnicodeDecodeError as exc:
            raise ValueError(f"{rel_path} contains invalid {encoding} bytes: {exc}") from exc
        if "\x00" in decoded:
            raise ValueError(f"{rel_path} contains binary/NUL bytes; cannot scan for PII")
        return decoded
    if b"\x00" in data:
        raise ValueError(f"{rel_path} contains binary/NUL bytes; cannot scan for PII")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _is_span_allowed(line: str, match: re.Match[str], patterns: Sequence[re.Pattern[str]]) -> bool:
    matched_text = match.group(0)
    start, end = match.start(), match.end()
    for pat in patterns:
        if pat.search(matched_text):
            return True
        for allowed in pat.finditer(line):
            if allowed.start() <= start and end <= allowed.end():
                return True
    return False


def is_ignored_path(rel_path: str) -> bool:
    """Return True if a repository-relative POSIX path is excluded from scanning."""
    posix = (
        rel_path.replace("\\", "/").lstrip("./")
        if rel_path.startswith("./")
        else rel_path.replace("\\", "/")
    )
    parts = posix.split("/")
    if any(part in ALWAYS_IGNORED_DIRS for part in parts):
        return True
    if parts and parts[0] in ROOT_IGNORED_DIRS:
        return True
    if posix in IGNORED_PATHS or Path(posix).name.startswith(".coverage."):
        return True
    return Path(posix).suffix.lower() in EXCLUDED_SUFFIXES


def scan_text(
    text: str,
    rel_path: str,
    rules: Sequence[Rule] | None = None,
) -> list[Violation]:
    """Scan a single text blob for disallowed base, Luhn PAN, and custom PII patterns."""
    posix = rel_path.replace("\\", "/")
    if posix in IGNORED_PATHS:
        return []
    active_rules = BASE_RULES if rules is None else rules
    violations: list[Violation] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "pii-ignore" in raw_line:
            continue
        line = HASH_LINE_RE.sub("", raw_line)
        for match in PAN_CANDIDATE_RE.finditer(line):
            digits = re.sub(r"[ -]", "", match.group(0))
            if luhn_valid(digits):
                violations.append(
                    Violation(
                        file=posix,
                        line=lineno,
                        rule="Payment card PAN (Luhn)",
                        match=match.group(0),
                        description="Possible Luhn-valid payment card number.",
                    )
                )
        for rule in active_rules:
            if posix in rule.skip_files:
                continue
            for match in rule.pattern.finditer(line):
                if _is_span_allowed(line, match, GLOBAL_SAFE_PATTERNS):
                    continue
                if _is_span_allowed(line, match, rule.whitelist):
                    continue
                violations.append(
                    Violation(
                        file=posix,
                        line=lineno,
                        rule=rule.name,
                        match=match.group(0),
                        description=rule.description,
                    )
                )
    return violations


def _git_bytes(root: Path, *args: str) -> bytes:
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), *args],  # noqa: S607
        check=True,
        capture_output=True,
    )
    return proc.stdout


def list_tracked_files(root: Path) -> list[Path]:
    """Return git-tracked files under root, or walk non-ignored dirs if git is absent."""
    if shutil.which("git") is None or not (root / ".git").exists():
        found: list[Path] = []
        for path in sorted(root.rglob("*")):
            if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in path.parts):
                continue
            if path.is_file() and not path.is_symlink():
                found.append(path)
        return found
    items = _git_bytes(root, "ls-files", "-z").decode("utf-8", errors="replace").split("\0")
    return [root / item for item in items if item]


def _parse_raw_diff_entries(raw: bytes) -> list[tuple[str, str, str]]:
    """Parse ``git diff* -r -z`` raw output into ``(mode_dst, oid_dst, path)`` tuples."""
    tokens = raw.decode("utf-8", errors="replace").split("\0")
    entries: list[tuple[str, str, str]] = []
    idx = 0
    while idx < len(tokens):
        header = tokens[idx]
        idx += 1
        if not header:
            continue
        fields = header.lstrip(":").split()
        if len(fields) < 5 or idx >= len(tokens):
            continue
        mode_dst = fields[1]
        oid_dst = fields[3]
        status = fields[4]
        path_tok = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")) and idx < len(tokens):
            path_tok = tokens[idx]
            idx += 1
        entries.append((mode_dst, oid_dst, path_tok))
    return entries


def list_staged_files(root: Path) -> list[str]:
    """Return repository-relative POSIX paths of regular files staged for commit (ACMRT)."""
    raw = _git_bytes(root, "diff", "--cached", "--raw", "-z", "--diff-filter=ACMRT")
    return [
        path_tok
        for mode_dst, _oid_dst, path_tok in _parse_raw_diff_entries(raw)
        if mode_dst in ("100644", "100755") and path_tok
    ]


def _scan_commit_blobs(
    root: Path,
    sha: str,
    rules: Sequence[Rule],
    seen_blobs: set[tuple[str, str]],
) -> list[Violation]:
    """Scan all added/copied/modified/renamed/typechanged blobs introduced by commit ``sha``."""
    raw = _git_bytes(
        root,
        "diff-tree",
        "--no-commit-id",
        "--root",
        "-m",
        "--first-parent",
        "-r",
        "-z",
        "--diff-filter=ACMRT",
        sha,
    )
    violations: list[Violation] = []
    short = sha[:12]
    for mode_dst, oid_dst, path_tok in _parse_raw_diff_entries(raw):
        if mode_dst not in ("100644", "100755") or not path_tok or is_ignored_path(path_tok):
            continue
        if (oid_dst, path_tok) in seen_blobs:
            continue
        seen_blobs.add((oid_dst, path_tok))
        blob = _git_bytes(root, "cat-file", "blob", oid_dst)
        violations.extend(
            scan_text(decode_bytes(blob, path_tok), f"<commit:{short}:{path_tok}>", rules)
        )
    return violations


def scan_commits_list(root: Path, shas: Sequence[str], rules: Sequence[Rule]) -> list[Violation]:
    """Scan author/committer headers, messages, and blobs for explicit commit SHAs."""
    violations: list[Violation] = []
    seen_blobs: set[tuple[str, str]] = set()
    for raw_sha in shas:
        sha = raw_sha.strip()
        if not sha:
            continue
        short = sha[:12]
        meta_raw = _git_bytes(root, "show", "-s", "--format=%an <%ae>%n%cn <%ce>%n%B", sha)
        violations.extend(
            scan_text(decode_bytes(meta_raw, f"<commit:{short}>"), f"<commit:{short}>", rules)
        )
        violations.extend(_scan_commit_blobs(root, sha, rules, seen_blobs))
    return violations


def scan_commit_range(root: Path, rev_range: str, rules: Sequence[Rule]) -> list[Violation]:
    """Scan commit headers, messages, and added/modified blobs across a git revision range."""
    raw = _git_bytes(root, "rev-list", "--end-of-options", rev_range)
    shas = [
        line.strip() for line in raw.decode("utf-8", errors="replace").splitlines() if line.strip()
    ]
    return scan_commits_list(root, shas, rules)


def scan_tag(root: Path, tag_ref: str, rules: Sequence[Rule]) -> list[Violation]:
    """Walk annotated tag chains and scan every tag header/message plus blob/tree targets."""
    violations: list[Violation] = []
    current = tag_ref
    seen: set[str] = set()
    while current and current not in seen:
        seen.add(current)
        obj_type = (
            _git_bytes(root, "cat-file", "-t", current).decode("ascii", errors="replace").strip()
        )
        short = current[:12]
        if obj_type == "tag":
            raw = _git_bytes(root, "cat-file", "tag", current)
            text = decode_bytes(raw, f"<tag:{short}>")
            violations.extend(scan_text(text, f"<tag:{short}>", rules))
            next_oid = ""
            for line in text.splitlines():
                if line.startswith("object "):
                    next_oid = line.split(" ", 1)[1].strip()
                    break
                if not line:
                    break
            current = next_oid
            continue
        if obj_type == "blob":
            blob = _git_bytes(root, "cat-file", "blob", current)
            violations.extend(
                scan_text(decode_bytes(blob, f"<tag-blob:{short}>"), f"<tag-blob:{short}>", rules)
            )
        elif obj_type == "tree":
            violations.extend(scan_tree(root, current, rules))
        break
    return violations


def scan_tree(root: Path, rev: str, rules: Sequence[Rule]) -> list[Violation]:
    """Scan every blob in the git tree of a revision (what a push actually publishes)."""
    raw = _git_bytes(root, "ls-tree", "-r", "-z", rev).decode("utf-8", errors="replace")
    violations: list[Violation] = []
    for entry in raw.split("\0"):
        meta, _, rel = entry.partition("\t")
        if not rel or not meta.startswith(("100644", "100755")) or is_ignored_path(rel):
            continue
        data = _git_bytes(root, "show", f"{rev}:{rel}")
        violations.extend(scan_text(decode_bytes(data, rel), rel, rules))
    return violations


def _scan_commit_msg_file(msg_path: Path, rules: Sequence[Rule]) -> list[Violation]:
    data = msg_path.read_bytes()
    content = decode_bytes(data, str(msg_path))
    non_comment = "\n".join(
        line for line in content.splitlines() if not line.lstrip().startswith("#")
    )
    return scan_text(non_comment, "<commit-msg>", rules)


def _scan_repo_files(
    root: Path,
    rules: Sequence[Rule],
    *,
    staged: bool,
) -> tuple[int, list[Violation]]:
    violations: list[Violation] = []
    scanned = 0
    if staged:
        for rel in list_staged_files(root):
            if is_ignored_path(rel):
                continue
            data = _git_bytes(root, "show", f":{rel}")
            violations.extend(scan_text(decode_bytes(data, rel), rel, rules))
            scanned += 1
        return scanned, violations

    for path in list_tracked_files(root):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if is_ignored_path(rel):
            continue
        data = path.read_bytes()
        violations.extend(scan_text(decode_bytes(data, rel), rel, rules))
        scanned += 1
    return scanned, violations


def main(argv: Sequence[str] | None = None) -> int:
    """Run PII checks across repository files, staged blobs, commit ranges, or tags."""
    parser = argparse.ArgumentParser(description="Fail-closed Zero-PII repository scanner.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="Scan git staged index blobs only.")
    mode.add_argument(
        "--commit-msg-file",
        type=Path,
        default=None,
        help="Scan a commit message file (stripping '#' comment lines).",
    )
    mode.add_argument(
        "--commits",
        type=str,
        default=None,
        help="Scan commit messages and blobs across a git revision range (e.g. origin/main..HEAD).",
    )
    mode.add_argument(
        "--stdin-commits",
        action="store_true",
        help="Scan commit messages and blobs for newline-separated commit SHAs from stdin.",
    )
    mode.add_argument(
        "--tag",
        type=str,
        default=None,
        help="Scan an annotated git tag chain and any blob/tree targets.",
    )
    mode.add_argument(
        "--tree",
        type=str,
        default=None,
        help="Scan all file contents in the git tree of a revision (e.g. a pushed SHA).",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Redact matched text in error output (auto-enabled when GITHUB_ACTIONS=true).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    redact = args.redact or os.environ.get("GITHUB_ACTIONS") == "true"

    try:
        custom_rules = load_custom_rules(root=root)
        rules = [*BASE_RULES, *custom_rules]
        if args.commit_msg_file is not None:
            violations = _scan_commit_msg_file(args.commit_msg_file, rules)
            scanned_desc = "1 commit message"
        elif args.commits is not None:
            violations = scan_commit_range(root, args.commits, rules)
            scanned_desc = f"commit range {args.commits}"
        elif args.stdin_commits:
            shas = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
            violations = scan_commits_list(root, shas, rules)
            scanned_desc = f"{len(shas)} commit(s)"
        elif args.tag is not None:
            violations = scan_tag(root, args.tag, rules)
            scanned_desc = f"tag {args.tag}"
        elif args.tree is not None:
            violations = scan_tree(root, args.tree, rules)
            scanned_desc = f"tree {args.tree}"
        else:
            scanned, violations = _scan_repo_files(root, rules, staged=args.staged)
            scanned_desc = f"{scanned} file(s)"
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.stderr.write(f"PII CHECK ERROR: {exc}\n")
        return 2

    if violations:
        for item in violations:
            sys.stderr.write(f"PII CHECK FAILED: {item.format(redact=redact)}\n")
        return 1

    sys.stdout.write(
        f"OK: zero PII patterns detected ({scanned_desc}, "
        f"{BASE_RULE_COUNT} base + {len(custom_rules)} custom rule(s)).\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
