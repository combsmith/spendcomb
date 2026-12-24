"""Optional MCP server entry point for SpendComb (bootstrap scaffold)."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from spendcomb import __version__

logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    """Construct the MCP server CLI parser."""
    parser = argparse.ArgumentParser(
        prog="spendcomb-mcp",
        description="Optional Model Context Protocol server for SpendComb.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"spendcomb-mcp {__version__}",
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="Serve deterministic synthetic data without reading local ledgers.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the SpendComb MCP server bootstrap entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    logger.info(
        "spendcomb-mcp bootstrap scaffold initialized",
        extra={"version": __version__, "sandbox": bool(args.sandbox)},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
