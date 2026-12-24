#!/usr/bin/env python3
"""Fail-closed PII guard for public SpendComb commits.

Checks tracked text files for:
- Real-looking Luhn-valid 13-19 digit payment card PANs (hex-bounded so SHA-256
  lockfile hashes and Git commit SHAs never trigger false positives).
- US SSN patterns (AAA-GG-SSSS with non-placeholder groups).
- Local private filesystem paths or private repo markers.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

PAN_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F-])(?:\d{4}[ -]?){3}\d{1,7}(?![0-9a-fA-F-])")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
PRIVATE_PATH_RE = re.compile(r"(?:/home/(?!runner\b)[a-zA-Z0-9._-]+/repos/|self-private)")
HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")

EXCLUDED_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff2", ".pdf"})
SELF_REL_PATH = "scripts/check_no_pii.py"
TEST_REL_PATH = "tests/test_no_pii.py"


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


def scan_text(text: str, rel_path: str) -> list[str]:
    """Scan a single text file for disallowed PII patterns."""
    if rel_path in (SELF_REL_PATH, TEST_REL_PATH):
        return []
    findings: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = HASH_LINE_RE.sub("", raw_line)
        for match in PAN_CANDIDATE_RE.finditer(line):
            digits = re.sub(r"[ -]", "", match.group(0))
            if luhn_valid(digits):
                findings.append(f"{rel_path}:{lineno}: possible Luhn-valid payment card number")
        if SSN_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: possible US SSN pattern")
        if PRIVATE_PATH_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: private local path or repo reference")
    return findings


IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        "mutants",
        "build",
        "dist",
    }
)


def list_tracked_files(root: Path) -> list[Path]:
    """Return all git-tracked files under root, or walk non-ignored dirs if git is absent."""
    if shutil.which("git") is None or not (root / ".git").exists():
        found: list[Path] = []
        for path in sorted(root.rglob("*")):
            if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in path.parts):
                continue
            if path.is_file():
                found.append(path)
        return found
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
    )
    items = proc.stdout.decode("utf-8", errors="replace").split("\0")
    return [root / item for item in items if item]


def main(argv: Sequence[str] | None = None) -> int:
    """Run PII checks across tracked repository files."""
    parser = argparse.ArgumentParser(description="Fail-closed Zero-PII repository scanner.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    violations: list[str] = []
    for path in list_tracked_files(root):
        if path.suffix.lower() in EXCLUDED_SUFFIXES or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        violations.extend(scan_text(content, rel))

    if violations:
        for item in violations:
            sys.stderr.write(f"PII CHECK FAILED: {item}\n")
        return 1
    sys.stdout.write("OK: zero PII patterns detected.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
