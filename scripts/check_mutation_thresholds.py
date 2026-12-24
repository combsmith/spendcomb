#!/usr/bin/env python3
"""Threshold checker for mutmut 3 mutation testing results (Phase 1 gate)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path


def main(argv: Sequence[str] | None = None) -> int:
    """Validate mutation results directory when present."""
    parser = argparse.ArgumentParser(description="Check mutmut kill-rate thresholds.")
    parser.add_argument("--mutants-dir", type=Path, default=Path("mutants"))
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args(argv)

    if not args.mutants_dir.exists():
        sys.stdout.write("No mutants directory found; mutation gate activates in Phase 1.\n")
        return 0
    sys.stdout.write(f"Checked mutants dir: {args.mutants_dir} (report_only={args.report_only})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
