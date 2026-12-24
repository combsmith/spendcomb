"""Command-line interface for SpendComb (bootstrap scaffold)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from spendcomb import __version__


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="spendcomb",
        description=(
            "Offline-first, ledger-agnostic subscription-creep, price-hike, "
            "zombie-renewal, and anomaly watchdog. Software utility only — "
            "not tax, accounting, legal, or financial advice."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"spendcomb {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the SpendComb CLI entry point."""
    parser = build_parser()
    parser.parse_args(argv)
    sys.stdout.write(
        f"SpendComb {__version__} bootstrap scaffold. Core scanning commands arrive in v0.1.0.\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
