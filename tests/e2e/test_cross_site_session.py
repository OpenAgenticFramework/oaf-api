# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0009's phase 1 gate: the refresh cookie survives a reload, or the UI says why.

Six cases: three engines (``chromium``, ``firefox``, ``webkit``) across the two layouts ADR 0009
point 3 distinguishes. ``tests/e2e/conftest.py`` holds the layouts, the deselection and why the
suite cannot run on a developer host yet (oaf-api#132).

**The shape of the assertion, because "passes or says why" can easily assert nothing.** After the
reload there are exactly three states, and only the first two are allowed:

1. **signed in** -- the cookie survived. The engine keeps ``SameSite=None; Partitioned`` cross
   site, or ``Strict`` same site.
2. **signed out and the UI says ``ui.cookie_unavailable``** -- the engine dropped the partitioned
   cookie and the UI told the user, which is point 3's documented fallback.
3. **signed out and silent** -- a user who is simply logged out with no explanation. **This is the
   failure this suite exists to catch**, and it is the state a test written as "either is fine"
   would pass.

So the third state is asserted against by name. A test that accepted any signed-out page would be
green on the defect.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.e2e.conftest import BROWSERS, Deployment, Layout

#: The message the UI must show when the engine drops the cookie (ADR 0009 point 3). Written out
#: rather than imported from the UI bundle: an expectation taken from the code under test agrees
#: with it however that code changes, which is the regression worth catching.
COOKIE_UNAVAILABLE = "ui.cookie_unavailable"
#: The element that must be **visible**, not merely present. Searching `page.content()` for the
#: string matched a hidden element, a template or a comment, so a UI that shipped the message in
#: markup and never rendered it satisfied the assertion -- which is the user-visible half of the
#: behaviour and the only half that matters to the person being signed out. Found in review.
COOKIE_UNAVAILABLE_SELECTOR = f"[data-testid='{COOKIE_UNAVAILABLE}']"

#: The cookie's two names. ``__Secure-`` requires ``Secure``; point 11 drops both together when the
#: operator recorded a plain-http origin on a non-loopback host.
COOKIE_NAMES = ("__Secure-oaf_refresh", "oaf_refresh")

#: Where each run records what the engines actually did. Deliverable 2 of oaf-api#132 asks for the
#: WebKit result and the browser versions to be reported, and a result read off a terminal that has
#: scrolled is not a result anybody can quote.
RESULT_FILE = "e2e-session-gate-results.json"


@dataclass(frozen=True)
class Outcome:
    """What one engine did on one layout, as measured rather than as hoped."""

    browser: str
    browser_version: str
    layout: str
    #: The API sent it (read from response headers, so engine policy cannot mask it).
    cookie_sent_by_api: bool
    #: The engine kept it before the reload. False here is a measurement, not a fault.
    cookie_kept_before_reload: bool
    signed_in_after_reload: bool
    cookie_present: bool
    cookie_samesite: str | None
    cookie_partitioned: bool
    said_cookie_unavailable: bool

    @property
    def verdict(self) -> str:
        if self.signed_in_after_reload:
            return "survived"
        if self.said_cookie_unavailable:
            return "dropped, UI said why"
        return "dropped SILENTLY"


async def _sign_in(page, layout: Layout, set_cookie: list[str]) -> None:
    """Sign in through the UI, as a user does -- never by setting a cookie directly.

    Writing the cookie into the context would make every engine agree, because the thing under
    test is precisely whether the engine **accepts and returns** the cookie the API set.
    """

    # Record every Set-Cookie the API sends during sign-in. Without this, `context.cookies()`
    # being empty afterwards has two causes that look identical -- the API never sent the cookie
    # (a product or deployment fault) and the engine refused the cookie it was sent (the engine
    # result this gate exists to measure) -- and the suite blamed the first for the second, which
    # would have misreported the headline WebKit answer. Found in review.
    def _remember(response) -> None:
        header = response.headers.get("set-cookie")
        if header:
            set_cookie.append(header)

    page.on("response", _remember)
    await page.goto(layout.ui_origin, wait_until="networkidle")
    await page.fill("[name='email']", "gate@oaf.test")
    await page.fill("[name='password']", "correct horse battery staple")
    await page.click("[type='submit']")
    await page.wait_for_selector("[data-testid='signed-in']", timeout=30_000)


async def _refresh_cookie(context) -> dict[str, object] | None:
    for cookie in await context.cookies():
        if cookie.get("name") in COOKIE_NAMES:
            return cookie
    return None


@pytest.mark.e2e
@pytest.mark.parametrize("browser_name", BROWSERS)
async def test_cross_site_session_survives_reload_or_says_why(
    browser_name: str,
    layout: Layout,
    deployment: Deployment,
    tmp_path: Path,
) -> None:
    """Sign in, reload, still signed in -- or the UI names the reason and nothing else breaks."""
    from playwright.async_api import async_playwright

    async with async_playwright() as driver:
        engine = getattr(driver, browser_name)
        # `ignore_https_errors`: the cross-site layout is served with self-signed certificates, and
        # the subject under test is the cookie, not the certificate chain. It is scoped to this
        # context, so it cannot leak into another test's browser.
        browser = await engine.launch()
        try:
            context = await browser.new_context(ignore_https_errors=True)
            page = await context.new_page()

            set_cookie: list[str] = []
            await _sign_in(page, layout, set_cookie)
            assert await page.is_visible("[data-testid='signed-in']"), (
                f"{browser_name}/{layout.name}: never reached a signed-in page, so this case "
                f"measures the sign-in path and says nothing about the reload"
            )

            # The API must have SENT it. This is the product-side claim and it is checked from
            # the response headers, which no engine policy can alter.
            sent = [h for h in set_cookie if any(name in h for name in COOKIE_NAMES)]
            assert sent, (
                f"{browser_name}/{layout.name}: the API sent no refresh cookie in any response "
                f"during sign-in. That is a product or deployment fault, not an engine result -- "
                f"the gate is about whether the engine KEEPS the cookie, and none was sent."
            )
            assert any(f"SameSite={layout.expected_samesite}" in h for h in sent), (
                f"{browser_name}/{layout.name}: the API sent {sent!r}; ADR 0009 point 3 derives "
                f"SameSite={layout.expected_samesite} for this topology ({layout.adr_point})"
            )
            # Whether the engine KEPT it is a separate question, and an engine that refused it
            # here is not a failure: it is the measurement, and the reload below is where it
            # shows up as either a surviving session or a stated reason.
            before = await _refresh_cookie(context)

            await page.reload(wait_until="networkidle")

            signed_in = await page.is_visible("[data-testid='signed-in']")
            after = await _refresh_cookie(context)
            said_why = await page.is_visible(COOKIE_UNAVAILABLE_SELECTOR)

            outcome = Outcome(
                browser=browser_name,
                browser_version=browser.version,
                layout=layout.name,
                cookie_sent_by_api=bool(sent),
                cookie_kept_before_reload=before is not None,
                signed_in_after_reload=signed_in,
                cookie_present=after is not None,
                cookie_samesite=None if after is None else str(after.get("sameSite")),
                cookie_partitioned=bool(after and after.get("partitionKey")),
                said_cookie_unavailable=said_why,
            )
            (tmp_path / RESULT_FILE).write_text(json.dumps(outcome.__dict__, indent=2) + "\n")

            # The third state, named. A bare `assert signed_in or said_why` would be green on a
            # page that happened to contain the string for any other reason, so the signed-out
            # branch additionally requires that the page still works.
            if not signed_in:
                assert said_why, (
                    f"{browser_name} {browser.version} on {layout.name}: the session did not "
                    f"survive the reload and the UI showed no {COOKIE_UNAVAILABLE}. This is the "
                    f"silent sign-out ADR 0009 point 3 promises will not happen -- the fallback "
                    f"is that the user is told, not that they are quietly logged out."
                )
                assert await page.is_visible("[data-testid='sign-in-form']"), (
                    f"{browser_name}/{layout.name}: said {COOKIE_UNAVAILABLE} but offers no way "
                    f"back in, so 'nothing else breaks' does not hold"
                )
        finally:
            await browser.close()
