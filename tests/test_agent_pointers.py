"""Guard org agent-pointer invariants (CLAUDE.md, GEMINI.md, copilot-instructions.md, AGENTS.md)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
POINTER = "@AGENTS.md\n"
AGENTS_MAX_BYTES = 16 * 1024
COPILOT_MAX_BYTES = 2 * 1024
DOC_LINK = re.compile(r"\]\((docs/[^)#\s]+\.md)\)")


def test_claude_md_is_exact_pointer() -> None:
    assert (REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8") == POINTER


def test_gemini_md_is_exact_pointer() -> None:
    assert (REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8") == POINTER


def test_copilot_instructions_is_short_agents_pointer() -> None:
    text = (REPO_ROOT / ".github" / "copilot-instructions.md").read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) < COPILOT_MAX_BYTES
    assert "(../AGENTS.md)" in text
    assert "Do not add rules to this file." in text


def test_agents_md_size_and_required_headings() -> None:
    agents = REPO_ROOT / "AGENTS.md"
    assert agents.stat().st_size < AGENTS_MAX_BYTES
    text = agents.read_text(encoding="utf-8")
    assert "## Local Development Commands" in text
    assert "## Required Environment Variables" in text


def test_agents_md_topic_doc_links_exist() -> None:
    text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    targets = set(DOC_LINK.findall(text))
    for required in (
        "docs/claude-code-settings.md",
        "docs/developer-quick-reference.md",
        "docs/mutation-triage.md",
    ):
        assert required in targets
    for target in sorted(targets):
        assert (REPO_ROOT / target).is_file(), target
