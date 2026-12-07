# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What counts as a host in a usable origin (oaf-api#174).

``_usable_origin`` is not a trust decision: M17 records which origins are this installation's
(contracts C13) and ``_guard`` compares by **exact string equality**. So this predicate's whole job
is to make sure a value that is not one specific browser-sendable origin cannot be admitted — on
either side of that comparison. It is a parse, and what it was missing was a grammar.

The grammar is the URL Standard's, because the browser is what generates the ``Origin`` header and
the standard is the normative statement of what it can put there:

* a **forbidden domain code point** — a C0 control, space, ``#``, ``/``, ``:``, ``<``, ``>``, ``?``,
  ``@``, ``[``, ``\\``, ``]``, ``^``, ``|``, ``%`` or DEL — makes a domain invalid. ``%`` is on that
  list, which is the whole of this ticket: ``https://%`` was admitted because ``urlsplit`` reports a
  ``hostname`` whenever the authority is non-empty, and *present* is not *valid*.
* a host that **ends in a number** — a final label of decimal digits, or one written in hex — must
  parse as IPv4, so ``https://999.1.1.1`` and ``https://example.0x1`` are refused by a WHATWG
  parser outright, and ``https://0x7f000001`` and ``https://1.2.3.04`` are rewritten by one into a
  different origin than the text records.
* a bracketed authority must be an **IPv6 address**, and a zone id is not part of an origin.
* the authority must be exactly ``host`` or ``host:port``, which is checked by rebuilding it from
  the parse rather than by listing what may not appear in it.

**Non-ASCII is refused rather than converted** (the ticket's IDNA question). A browser serialises
``Origin`` from the parsed, ASCII host, so ``https://münchen.example`` can never equal a header
whatever we do here; the operator records ``https://xn--mnchen-3ya.example``. Converting instead
would mean normalising both sides of a comparison that is deliberately literal.

**Three of the ticket's four measured examples are refused and one is admitted on purpose.**
``https://%``, ``https://%zz`` and ``https://a b`` are not hosts. ``https://_`` **is** one: an
underscore is not a forbidden domain code point, browsers resolve such a name and will send it, and
refusing it would be the over-reach that the ``https://[::1]`` case in this file exists to catch.

**The limit of what a grammar can do here, stated rather than guessed at.** Some admitted values can
never match a header because the browser serialises the same origin differently: an uppercase host,
a default port, a non-minimal IPv6 literal, an IPv4 with a trailing dot. (An IPv4 in hex or with a
leading zero is refused outright, so it is not one of them.) Those are **dead doors, not open
ones**: the operator's UI cannot sign in and they find out at once. Closing that class means either
normalising before comparing or refusing at record time, and record time is M17's (its
``PublicOrigins.warnings`` has no code for a malformed origin
today, so that half needs a kernel contract change). Both are in the pull request's follow-ups,
deliberately not here.

**A domain's trailing dot is not in that class** and the table admits it: measured against a WHATWG
parser, ``https://ui.example.com.`` has origin ``https://ui.example.com.``, dot preserved, so a
browser can send exactly what was recorded. An IPv4's trailing dot *is* dropped, which is why
``https://127.0.0.1.`` is a dead door while ``https://ui.example.com.`` is a working origin.

**No database.** Every assertion below is decided before any query: the predicate is pure, and the
two route cases are ``_guard``'s 403 and the missing-cookie 401, both of which run before the
service touches an engine. That is asserted, not assumed — the engine handed to ``SessionService``
is ``None``, so a case that reached the database would raise instead of passing.
"""

from typing import cast

import httpx2 as httpx
import pytest
from oaf_kernel.contracts.m17_setup import PublicOrigins
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity.routes_auth import _usable_origin
from oaf_api.m01_identity.sessions import SessionService
from oaf_api.settings import Settings

UI_ORIGIN = "https://ui.example.com"

# The ticket's four measured examples, written out so that a reader can see which of them this
# change moves. ``https://_`` is the one that stays admitted, with the reason in the docstring.
TICKET_EXAMPLES = ["https://%", "https://%zz", "https://a b", "https://_"]

ADMITTED = [
    (UI_ORIGIN, "the ordinary case"),
    ("http://localhost:8080", "one label and a port: the development install"),
    ("https://[::1]", "an IPv6 literal is a real origin; the first hardening refused it"),
    ("https://[::1]:8443", "bracketed, with a port"),
    ("http://127.0.0.1:3000", "an IPv4 literal: its last label is a number and it parses"),
    ("https://xn--mnchen-3ya.example", "the ASCII form of an IDNA name, which is what is sent"),
    ("https://a-b.example", "a hyphen inside a label rather than at either end"),
    ("http://build_box:8080", "an underscore: not forbidden, and browsers send it"),
    ("https://ui.example.com.", "a trailing dot: a browser preserves it, so this can match"),
    ("https://" + "a" * 63 + ".example", "a label at the 63-character limit"),
    (
        "https://" + ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61]) + ".",
        "253 characters and a trailing dot: the dot comes off before the limit is read",
    ),
    ("HTTPS://UI.EXAMPLE.COM", "parses as an origin; lower-cased by a browser, so a dead door"),
]

REFUSED = [
    # Pre-existing refusals, kept here so a rewrite of the predicate cannot quietly drop one.
    ("", "the empty string names nothing"),
    ("*", "a wildcard, with credentials crossing this door"),
    ("null", "what a sandboxed iframe and a file:// document both serialise to"),
    ("ftp://ui.example.com", "not an http(s) origin"),
    ("https://ui.example.com/path", "a browser never sends a path in Origin"),
    ("https://ui.example.com?x", "nor a query"),
    ("https://ui.example.com#f", "nor a fragment"),
    ("https://bob:pw@ui.example.com", "userinfo"),
    ("https://@ui.example.com", "empty userinfo: username == '' is falsy, so it got in once"),
    ("https://:@ui.example.com", "empty user and empty password"),
    ("https://:443", "a non-empty authority with a valid port and no host"),
    ("https://", "no authority at all"),
    ("https://[oops", "urlsplit raises: Invalid IPv6 URL, and once answered 500 here"),
    ("https://[1:2:3:4:5:6:7:8:9]", "urlsplit raises on the address itself"),
    ("https://ui.example.com:99999", ".port raises: out of range"),
    ("https://ui.example.com:abc", ".port raises: not an integer"),
    # oaf-api#174: the host is not a host.
    ("https://%", "the ticket: % is a forbidden domain code point, reported as a host"),
    ("https://%41", "urlsplit does not percent-decode, so this is a domain holding %"),
    ("https://%zz", "not even well-formed percent-encoding"),
    ("https://a b", "a space is forbidden in a domain"),
    ("https://a<b", "as are < > ^ | and backslash, which survive urlsplit untouched"),
    ("https://a|b", "the same, pointed at the other end of the list"),
    ("https://münchen.example", "non-ASCII: a browser sends the xn-- form, so this cannot match"),
    ("https://999.1.1.1", "ends in a number, so it must be IPv4, and 999 is not an octet"),
    ("https://1.2.3.04", "a leading zero: a browser would send 1.2.3.4, not this text"),
    ("https://0x7f.1", "ends in a number and is not IPv4; a browser reads it as 127.0.0.1"),
    ("https://example.0x1", "a hex final label is a number too, and a WHATWG parser refuses it"),
    ("https://0x7f000001", "one hex number is a host a browser rewrites to 127.0.0.1"),
    ("https://2130706433", "and one decimal number likewise, which IPv4 parsing refuses"),
    ("https://ui..example.com", "an empty label"),
    ("https://.example.com", "an empty leading label"),
    ("https://[fe80::1%25eth0]", "a zone id is not part of an origin; IPv6Address takes one"),
    ("https://[v1.fe80::a]", "IPvFuture is not an IPv6 literal"),
    ("https://ui.example.com:", "a trailing colon is not host or host:port"),
    ("https://ui.example.com:0443", "a port with a leading zero is not the one sent"),
    ("https://ui.example\tcom", "urlsplit strips the tab, so the parse describes another string"),
    ("https://ui.example\ncom", "the same for a newline, which is what injection looks like"),
    ("https://ui.example.com ", "a trailing space: urlsplit keeps it, and no header carries it"),
    ("https://" + "a" * 64 + ".example", "a label over the 63-character limit: DNS cannot hold it"),
    ("https://" + ".".join(["abcdefgh"] * 32), "over the 253-character host limit"),
    ("https://ui.example.com..", "two trailing dots leave an empty label"),
]


@pytest.mark.parametrize(("value", "why"), ADMITTED, ids=[v for v, _ in ADMITTED])
def test_a_usable_origin_is_admitted(value: str, why: str) -> None:
    """The admit half. A guard that over-reaches is the same defect pointed the other way."""
    assert _usable_origin(value) is True, f"{value!r} must be admitted: {why}"


@pytest.mark.parametrize(("value", "why"), REFUSED, ids=[v for v, _ in REFUSED])
def test_a_value_that_is_not_one_origin_is_refused(value: str, why: str) -> None:
    """The refuse half, including every form that was refused before this change."""
    assert _usable_origin(value) is False, f"{value!r} must be refused: {why}"


def test_the_tickets_examples_are_each_decided_deliberately() -> None:
    """The four values oaf-api#174 measured, so each decision is in a test and not only in prose.

    Not a third copy of the two tables: it asserts the *split* the ticket wants decided. If a later
    narrowing refuses ``https://_`` to make the list tidier, this fails and says why it was there.
    """
    decided = {value: _usable_origin(value) for value in TICKET_EXAMPLES}
    assert decided == {
        "https://%": False,
        "https://%zz": False,
        "https://a b": False,
        "https://_": True,
    }, "the underscore is admitted on purpose; the other three are not hosts"


def test_where_this_is_stricter_than_a_browser_it_is_on_purpose() -> None:
    """The delta against a WHATWG parser, asserted so that it reads as a decision and not a bug.

    Measured against one: ``https://ui..example.com`` and a host with a 64-character label are both
    **accepted** by it, because it validates hostnames with the DNS length rules switched off. They
    are refused here, on the policy that a recorded UI origin should be a hostname DNS could hold.
    That is narrower than "cannot be served": a browser reaching the UI through a forward proxy
    never resolves the name. Reverting it is one line in ``_domain``.

    The third case is the open one, in the other direction: ``https://xn--a.example`` is not valid
    punycode, and the implementations disagree about it — Node 26 (ICU 78) accepts and preserves it,
    Node 20 is reported to throw, Python's ``idna`` codec refuses it. It is admitted here, because
    refusing it would break an install whose browser accepts the name while admitting it costs at
    most a dead door. If any of the three changes, that is a decision being made and this says so.
    """
    assert _usable_origin("https://ui..example.com") is False, "an empty label, refused on purpose"
    assert _usable_origin("https://" + "a" * 64 + ".example") is False, "63 is the label limit"
    assert _usable_origin("https://xn--a.example") is True, "invalid punycode: left open, not fixed"


def _app(recorded: list[str]) -> httpx.AsyncClient:
    """The auth app over a service with **no engine**: these two paths never reach one."""
    origins = PublicOrigins(api_public_origin=UI_ORIGIN, ui_origins=recorded, warnings=[])

    class Recorded:
        async def get_public_origins(self) -> PublicOrigins:
            return origins

    service = SessionService(cast(AsyncEngine, None), Recorded())
    app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=service)
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    )


async def test_a_recorded_malformed_host_does_not_open_a_guarded_route() -> None:
    """``https://%`` **recorded** and sent: the door, not the comparison.

    Recording it is the whole point. Sent to an installation that had recorded only the real origin
    it would answer 403 for being *unrecorded*, and reverting the host check would leave this green
    — the fault the equivalent test in ``tests/m01/test_sessions.py`` documents. That file belongs
    to another lane tonight (oaf-api#158), so this case lives here.
    """
    async with _app(["https://%", UI_ORIGIN]) as client:
        refused = await client.post(
            "/v1/auth/refresh", headers={"Origin": "https://%", "X-OAF-Auth": "1"}
        )

    assert refused.status_code == 403, refused.text
    assert refused.json()["error"]["code"] == "auth.origin_refused"


async def test_a_recorded_usable_host_still_gets_past_the_guard() -> None:
    """The negative control for the test above: the same app admits the real origin.

    Without this, a predicate that refused everything would pass that test. Past ``_guard`` this
    request has no refresh cookie, so the refusal it earns is a **different** one — which is also
    the proof that the 403 above came from the origin check rather than from the route refusing
    every caller.
    """
    async with _app(["https://%", UI_ORIGIN]) as client:
        admitted = await client.post(
            "/v1/auth/refresh", headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
        )

    assert admitted.status_code == 401, admitted.text
    assert admitted.json()["error"]["code"] == "auth.refresh_invalid"
