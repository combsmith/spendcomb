"""Shared 3-engine Playwright fixtures for standalone HTML report tests."""

from __future__ import annotations

import os
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest

from spendcomb.ui.html_report import DISCLAIMER

ENGINES = ("chromium", "firefox", "webkit")

_CSP_INIT_SCRIPT = """
(function () {
  "use strict";
  const violations = [];
  document.addEventListener(
    "securitypolicyviolation",
    function (evt) {
      violations.push({
        violatedDirective: evt.violatedDirective,
        effectiveDirective: evt.effectiveDirective,
        blockedURI: evt.blockedURI
      });
    },
    true
  );
  Object.defineProperty(window, "__cspViolations", {
    get: function () {
      return violations.slice();
    },
    enumerable: false,
    configurable: false
  });
}());
"""


def _norm_file_uri(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "file":
        return url
    return urllib.parse.urlunsplit(
        ("file", parsed.netloc, urllib.parse.unquote(parsed.path), parsed.query, parsed.fragment)
    )


def _is_missing_browser_executable(exc: Exception) -> bool:
    msg = str(exc)
    return "Executable doesn't exist" in msg or "playwright install" in msg.lower()


@dataclass
class ReportSession:
    """Loaded file:// HTML report paired with request, CSP, popup, and error logs."""

    engine_name: str
    context: Any
    page: Any
    report_path: Path
    uri: str
    requests: list[str]
    page_errors: list[str]
    console_errors: list[str] = field(default_factory=list)
    popup_pages: list[Any] = field(default_factory=list)
    navigations: list[str] = field(default_factory=list)
    allow_blob_downloads: bool = False

    def csp_violations(self) -> list[dict[str, str]]:
        return list(self.page.evaluate("window.__cspViolations || []"))

    def assert_clean(self, *, expected_navigations: int | None = 1) -> None:
        expected = _norm_file_uri(self.uri)
        unexpected = [
            u
            for u in self.requests
            if _norm_file_uri(u) != expected
            and not (self.allow_blob_downloads and u.startswith("blob:"))
        ]
        assert unexpected == [], f"[{self.engine_name}] unexpected requests: {unexpected}"
        assert self.popup_pages == [], f"[{self.engine_name}] unexpected popups: {self.popup_pages}"
        assert self.page_errors == [], f"[{self.engine_name}] page errors: {self.page_errors}"
        assert self.console_errors == [], (
            f"[{self.engine_name}] console errors: {self.console_errors}"
        )
        if expected_navigations is not None:
            assert len(self.navigations) == expected_navigations, (
                f"[{self.engine_name}] expected {expected_navigations} navigation(s), "
                f"got {self.navigations}"
            )
        bad_navs = [u for u in self.navigations if _norm_file_uri(u) != expected]
        assert bad_navs == [], f"[{self.engine_name}] unexpected navigations: {bad_navs}"
        violations = self.csp_violations()
        assert violations == [], f"[{self.engine_name}] CSP violations: {violations}"
        footer = self.page.locator("#disclaimer-footer")
        assert footer.is_visible(), f"[{self.engine_name}] disclaimer footer hidden"
        assert DISCLAIMER in (footer.text_content() or "")


class OpenReportFn(Protocol):
    def __call__(
        self,
        report_path: Path,
        *,
        context: Any = None,
        allow_blob_downloads: bool = False,
    ) -> ReportSession: ...


@pytest.fixture(scope="session")
def playwright_instance() -> Iterator[Any]:
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as pw:
        yield pw


@pytest.fixture(scope="session", params=ENGINES)
def browser_pair(
    request: pytest.FixtureRequest, playwright_instance: Any
) -> Iterator[tuple[str, Any]]:
    engine_name: str = request.param
    launcher = getattr(playwright_instance, engine_name)
    try:
        browser = launcher.launch(headless=True)
    except Exception as exc:
        if not os.environ.get("CI") and _is_missing_browser_executable(exc):
            pytest.skip(f"Playwright {engine_name} executable not installed locally: {exc}")
        raise
    try:
        yield engine_name, browser
    finally:
        browser.close()


@pytest.fixture()
def open_report(browser_pair: tuple[str, Any]) -> Iterator[OpenReportFn]:
    engine_name, browser = browser_pair
    owned_contexts: list[Any] = []

    def _open(
        report_path: Path,
        *,
        context: Any = None,
        allow_blob_downloads: bool = False,
    ) -> ReportSession:
        if context is None:
            ctx = browser.new_context()
            owned_contexts.append(ctx)
        else:
            ctx = context
        requests: list[str] = []
        page_errors: list[str] = []
        console_errors: list[str] = []
        popup_pages: list[Any] = []
        navigations: list[str] = []

        def _attach_page_listeners(target_page: Any) -> None:
            target_page.on("pageerror", lambda err: page_errors.append(str(err)))
            target_page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

        ctx.on("request", lambda req: requests.append(req.url))
        page = ctx.new_page()
        _attach_page_listeners(page)
        page.on(
            "framenavigated",
            lambda frame: navigations.append(frame.url) if frame == page.main_frame else None,
        )
        ctx.on(
            "page",
            lambda popup: (popup_pages.append(popup.url), _attach_page_listeners(popup)),
        )
        page.add_init_script(_CSP_INIT_SCRIPT)
        uri = report_path.resolve().as_uri()
        page.goto(uri, wait_until="load")
        return ReportSession(
            engine_name=engine_name,
            context=ctx,
            page=page,
            report_path=report_path,
            uri=uri,
            requests=requests,
            page_errors=page_errors,
            console_errors=console_errors,
            popup_pages=popup_pages,
            navigations=navigations,
            allow_blob_downloads=allow_blob_downloads,
        )

    try:
        yield _open
    finally:
        for ctx in owned_contexts:
            ctx.close()
