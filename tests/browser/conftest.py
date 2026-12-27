"""Shared 3-engine Playwright fixtures for standalone HTML report tests."""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from spendcomb.ui.html_report import DISCLAIMER

ENGINES = ("chromium", "firefox", "webkit")

_CSP_INIT_SCRIPT = """
window.__cspViolations = [];
document.addEventListener("securitypolicyviolation", function (evt) {
  window.__cspViolations.push({
    violatedDirective: evt.violatedDirective,
    effectiveDirective: evt.effectiveDirective,
    blockedURI: evt.blockedURI
  });
});
"""


def _norm_file_uri(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "file":
        return url
    return urllib.parse.urlunsplit(
        ("file", parsed.netloc, urllib.parse.unquote(parsed.path), "", "")
    )


@dataclass
class ReportSession:
    """Loaded file:// HTML report paired with request, CSP, and error logs."""

    engine_name: str
    page: Any
    report_path: Path
    uri: str
    requests: list[str]
    page_errors: list[str]

    def csp_violations(self) -> list[dict[str, str]]:
        return list(self.page.evaluate("window.__cspViolations || []"))

    def assert_clean(self) -> None:
        expected = _norm_file_uri(self.uri)
        unexpected = [u for u in self.requests if _norm_file_uri(u) != expected]
        assert unexpected == [], f"[{self.engine_name}] unexpected requests: {unexpected}"
        assert self.page_errors == [], f"[{self.engine_name}] page errors: {self.page_errors}"
        violations = self.csp_violations()
        assert violations == [], f"[{self.engine_name}] CSP violations: {violations}"
        footer = self.page.locator("#disclaimer-footer")
        assert footer.is_visible(), f"[{self.engine_name}] disclaimer footer hidden"
        assert DISCLAIMER in (footer.text_content() or "")


@pytest.fixture(scope="session")
def playwright_instance() -> Iterator[Any]:
    sync_api = pytest.importorskip("playwright.sync_api")
    sync_playwright = sync_api.sync_playwright

    with sync_playwright() as pw:
        yield pw


@pytest.fixture(scope="session", params=ENGINES)
def browser_pair(
    request: pytest.FixtureRequest, playwright_instance: Any
) -> Iterator[tuple[str, Any]]:
    engine_name: str = request.param
    launcher = getattr(playwright_instance, engine_name)
    browser = launcher.launch(headless=True)
    try:
        yield engine_name, browser
    finally:
        browser.close()


@pytest.fixture()
def open_report(
    browser_pair: tuple[str, Any],
) -> Iterator[Callable[[Path], ReportSession]]:
    engine_name, browser = browser_pair
    contexts: list[Any] = []

    def _open(report_path: Path) -> ReportSession:
        ctx = browser.new_context()
        contexts.append(ctx)
        page = ctx.new_page()
        requests: list[str] = []
        page_errors: list[str] = []
        page.on("request", lambda req: requests.append(req.url))
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.add_init_script(_CSP_INIT_SCRIPT)
        uri = report_path.resolve().as_uri()
        page.goto(uri, wait_until="load")
        return ReportSession(
            engine_name=engine_name,
            page=page,
            report_path=report_path,
            uri=uri,
            requests=requests,
            page_errors=page_errors,
        )

    try:
        yield _open
    finally:
        for ctx in contexts:
            ctx.close()
