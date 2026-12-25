#!/usr/bin/env python3
"""Threshold checker for mutmut 3 mutation testing results."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

_KILLED_CODES = frozenset({1, 3, 37})
_SURVIVED_CODES = frozenset({0})
_TIMEOUT_CODES = frozenset({36, -24, 24, 152, 255})
_NO_TESTS_CODES = frozenset({5, 33})


def load_stats(mutants_dir: Path) -> tuple[int, int, int, int, int]:
    """Load (killed, survived, timeout, no_tests, other) counts from stats JSON or .meta files."""
    stats_file = mutants_dir / "mutmut-stats.json"
    if stats_file.is_file():
        data = json.loads(stats_file.read_text(encoding="utf-8"))
        if any(k in data for k in ("killed", "survived", "timeout", "no_tests", "other")):
            return (
                int(data.get("killed", 0)),
                int(data.get("survived", 0)),
                int(data.get("timeout", 0)),
                int(data.get("no_tests", 0)),
                int(data.get("other", 0)),
            )
    killed = 0
    survived = 0
    timeout = 0
    no_tests = 0
    other = 0
    for meta in sorted(mutants_dir.rglob("*.meta")):
        payload = json.loads(meta.read_text(encoding="utf-8"))
        exit_codes = payload.get("exit_code_by_key", {})
        for code in exit_codes.values():
            if not isinstance(code, int) or isinstance(code, bool):
                other += 1
            elif code in _KILLED_CODES:
                killed += 1
            elif code in _TIMEOUT_CODES:
                timeout += 1
            elif code in _SURVIVED_CODES:
                survived += 1
            elif code in _NO_TESTS_CODES:
                no_tests += 1
            else:
                other += 1
    return killed, survived, timeout, no_tests, other


def main(argv: Sequence[str] | None = None) -> int:
    """Validate mutation kill rate against the configured threshold."""
    parser = argparse.ArgumentParser(description="Check mutmut kill-rate thresholds.")
    parser.add_argument("--mutants-dir", type=Path, default=Path("mutants"))
    parser.add_argument("--min-kill-rate", type=float, default=80.0)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args(argv)

    if not args.mutants_dir.is_dir():
        msg = f"Mutants directory not found: {args.mutants_dir}\n"
        if args.report_only:
            sys.stdout.write(msg)
            return 0
        sys.stderr.write(msg)
        return 1

    killed, survived, timeout, no_tests, other = load_stats(args.mutants_dir)
    detected = killed + timeout
    decided = detected + survived + no_tests
    if decided <= 0:
        msg = f"No decided mutation results found in {args.mutants_dir} (other={other})\n"
        if args.report_only:
            sys.stdout.write(msg)
            return 0
        sys.stderr.write(msg)
        return 1

    rate = (detected / decided) * 100.0
    summary = (
        f"Mutation kill rate: {rate:.2f}% "
        f"(killed={killed}, timeout={timeout}, survived={survived}, "
        f"no_tests={no_tests}, other={other}, decided={decided}, "
        f"min={args.min_kill_rate:.2f}%)\n"
    )
    if not args.report_only and rate < args.min_kill_rate:
        sys.stderr.write(f"FAILED: {summary}")
        return 1
    sys.stdout.write(f"OK: {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
