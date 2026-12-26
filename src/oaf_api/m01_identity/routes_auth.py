# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``/v1/auth/*`` routes ``oaf-auth`` serves (M01 section 3).

The gateway (oaf-api#7, ruling I3) applies CORS, the ``Origin`` / ``X-OAF-Auth`` check and the rate
limits in front of these, and forwards what is left. **M1 checks the † endpoints again itself**, in
``_guard`` below, because this process is reachable on the internal network and must not
depend on a door in front of it being closed.

oaf-api#127 owns ``refreshSession``, ``switchTenant``, ``logout`` and ``logoutEverywhere``;
oaf-api#128 owns ``getSignInOptions``, ``signUp``, ``confirmEmailVerification``,
``loginWithPassword``, ``completeLogin``, ``requestPasswordReset`` and ``confirmPasswordReset``.
oaf-ui#28 adds ``confirmInvitationCode``, the invitation code of an install with no email delivery.
oaf-api#210 owns ``createRestoreSession``. oaf-api#228 owns ``completeSecondFactor`` and
``stepUp``, and the second form of ``loginWithPassword`` and ``completeLogin``:
``{second_factor_required, attempt_id}`` for an enrolled user.

**A † route reads its body after the guard**, never as a typed parameter: FastAPI validates a
declared body before the handler runs, so a malformed one would answer 422 to a request from an
unrecorded origin instead of ``auth.origin_refused``.
"""

import ipaddress
import logging
import re
from collections.abc import Callable
from typing import Annotated, Literal
from urllib.parse import SplitResult, urlsplit

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, Request, Response
from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS
from oaf_kernel.errors import ApiError
from pydantic import BaseModel, Field, SecretStr, ValidationError, field_serializer

from oaf_api.m01_identity.accounts import AcceptedSignUp, AccountService, SecondFactorChallenge
from oaf_api.m01_identity.sessions import (
    IDLE_LIFETIME,
    PLAIN_COOKIE,
    SECURE_COOKIE,
    CookieAttributes,
    MintedSession,
    RefreshCookie,
    SessionService,
    cookie_attributes,
)
from oaf_api.m01_identity.two_factor import CODE_MAX, TwoFactorService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/auth", tags=["auth"])

ClientAddress = Callable[[Request], str | None]


class MembershipRef(BaseModel):
    membership_id: str = Field(max_length=64)


class AccessToken(BaseModel):
    """What every minting endpoint returns. The refresh token goes in the cookie, never here.

    The token stays a ``SecretStr`` in the model so that nothing which logs or reprs a response can
    spill it, and is unmasked **only** by the serialiser below. Without that the body carries
    pydantic's ``**********`` and the caller is handed a mask instead of a session — which is what
    ``test_refresh_sets_the_rotated_cookie_and_ignores_any_bearer_sent_with_it`` caught. A response
    body is the one place this value is supposed to appear.
    """

    access_token: SecretStr
    expires_at: str

    @field_serializer("access_token", when_used="always")
    def _unmask(self, value: SecretStr) -> str:
        return value.get_secret_value()


class SecondFactorRequiredView(BaseModel):
    """A login whose first step passed for an enrolled user: no session and no cookie yet.

    ``attempt_id`` is a bearer value for five minutes, so it stays a ``SecretStr`` everywhere but
    the serialiser, as ``AccessToken.access_token`` does.
    """

    second_factor_required: Literal[True] = True
    attempt_id: SecretStr

    @field_serializer("attempt_id", when_used="always")
    def _unmask(self, value: SecretStr) -> str:
        return value.get_secret_value()


# Bounds on what is read from a request at all. The contract's own limits (a password of 12 to 256
# code points, a 320-character address) are the service's to answer with its codes; these only stop
# an unbounded value reaching it.
_TEXT_MAX = 4096


class SignInOptionsView(BaseModel):
    methods: list[str]
    sign_up: str


class SignUpRequest(BaseModel):
    email: str = Field(max_length=_TEXT_MAX)
    password: SecretStr = Field(max_length=_TEXT_MAX)
    name: str = Field(max_length=_TEXT_MAX)
    language: str = Field(max_length=16)
    invitation_token: SecretStr | None = Field(default=None, max_length=_TEXT_MAX)


class SignUpResponse(BaseModel):
    verification: str


class TokenRequest(BaseModel):
    token: SecretStr = Field(max_length=_TEXT_MAX)


class WorkspaceView(BaseModel):
    membership_id: str
    state: str


class EmailVerificationResponse(BaseModel):
    workspace: WorkspaceView | None
    invitation_error: str | None = None


class InvitationCodeRequest(BaseModel):
    email: str = Field(max_length=_TEXT_MAX)
    password: SecretStr = Field(max_length=_TEXT_MAX)
    code: str = Field(max_length=_TEXT_MAX)


class PasswordLogin(BaseModel):
    email: str = Field(max_length=_TEXT_MAX)
    password: SecretStr = Field(max_length=_TEXT_MAX)


class CompleteLoginRequest(BaseModel):
    code: SecretStr = Field(max_length=_TEXT_MAX)
    verifier: SecretStr = Field(max_length=_TEXT_MAX)


class SecondFactorRequest(BaseModel):
    attempt_id: SecretStr = Field(max_length=_TEXT_MAX)
    code: str = Field(max_length=CODE_MAX)


class StepUpRequest(BaseModel):
    code: str = Field(max_length=CODE_MAX)


class PasswordResetRequest(BaseModel):
    email: str = Field(max_length=_TEXT_MAX)


class PasswordResetConfirmation(BaseModel):
    token: SecretStr = Field(max_length=_TEXT_MAX)
    password: SecretStr = Field(max_length=_TEXT_MAX)


def _accounts(request: Request) -> AccountService:
    """The account service, or 503 in a process built without one (a sessions-only test app)."""
    accounts: AccountService | None = getattr(request.app.state, "accounts", None)
    if accounts is None:
        raise ApiError("platform.unavailable", status=503)
    return accounts


Accounts = Annotated[AccountService, Depends(_accounts)]


def _two_factor(request: Request) -> TwoFactorService:
    """The two-factor service, or 503 in a process built without one (no route to M3)."""
    service: TwoFactorService | None = getattr(request.app.state, "two_factor", None)
    if service is None:
        raise ApiError("platform.unavailable", status=503)
    return service


def bearer(request: Request) -> SecretStr:
    """The one ``Authorization: Bearer <value>`` a session-authenticated request carries.

    Exactly one, as ``_single`` takes one ``Origin``: two would let the caller choose which session
    a check reads. Anything else is ``auth.unauthenticated``; the value is never parsed here, only
    hashed by the service.
    """
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        raise ApiError("auth.unauthenticated", status=401)
    scheme, _, value = headers[0].strip().partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value:
        raise ApiError("auth.unauthenticated", status=401)
    return SecretStr(value)


async def _body[M: BaseModel](request: Request, model: type[M]) -> M:
    """The JSON body as ``model``, read after the † guard. ``request.validation`` (400) otherwise,
    with no detail: a validation error can quote the value it refused, and that value may be a
    password."""
    try:
        return model.model_validate(await request.json())
    except (ValidationError, ValueError):
        raise ApiError("request.validation", status=400) from None


def _service(request: Request) -> SessionService:
    service: SessionService = request.app.state.sessions
    return service


Sessions = Annotated[SessionService, Depends(_service)]


def _single(request: Request, name: str) -> str | None:
    """A header's value only when it was sent exactly once.

    Two ``Origin`` headers are not a request any browser makes, and picking either one lets a
    caller choose which of them a check reads.
    """
    found = request.headers.getlist(name)
    return found[0] if len(found) == 1 else None


# The URL Standard's *forbidden domain code points*, minus the ones ``_usable_origin`` has already
# refused across the whole value (the C0 controls, space, DEL and anything above U+007F). What is
# left is the punctuation that ``urlsplit`` carries into a host without comment.
_FORBIDDEN_IN_DOMAIN = frozenset("#/:<>?@[\\]^|%")
# RFC 1123: 253 characters of host, 63 of label. A longer name resolves nowhere, and the limit
# bounds the work this does on an attacker-supplied header.
_HOST_MAX = 253
_LABEL_MAX = 63
# The URL Standard's *ends in a number*: a final label that is all decimal digits, **or** one
# written in hexadecimal. Both make the whole host a number, which must then parse as IPv4.
# Measured against a WHATWG parser: `https://0x7f000001` and `https://0x7f.1` are read as
# `https://127.0.0.1`, and `https://example.0x1` is refused outright. Of those three, a
# decimal-only check refused only `0x7f.1` — whose final label *is* decimal — and admitted the
# other two as if they were domains.
_ENDS_IN_NUMBER = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")


def _ipv4(host: str) -> bool:
    """Whether ``host`` is a dotted-quad IPv4 address, by the parser rather than by a pattern.

    ``ipaddress`` refuses a leading zero (``1.2.3.04``), which a pattern of digits and dots would
    admit, and a host that is one long number rather than four octets (``2130706433``, or
    ``0x7f000001`` in hex).

    **A browser does not refuse those two; it rewrites them.** Measured against a WHATWG parser,
    ``https://1.2.3.04`` has origin ``https://1.2.3.4`` and ``https://0x7f000001`` has origin
    ``https://127.0.0.1`` — the standard reads a leading zero as octal and ``0x`` as hex. So
    refusing the recorded spelling is right because it is not the text a header will carry, not
    because the standard rejects it. An earlier draft of this docstring claimed the latter.
    """
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def _ipv6_literal(host: str) -> bool:
    """Whether the text inside ``[`` and ``]`` is an IPv6 address and nothing more.

    ``%`` is refused before parsing because ``IPv6Address`` **accepts a zone id**
    (``fe80::1%eth0``), which is a property of a local interface rather than part of an origin: no
    browser puts one in ``Origin``, and admitting it would let two spellings name one address.
    """
    if "%" in host:
        return False
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def _domain(host: str) -> bool:
    """Whether ``host`` is a domain this installation's UI could be served from.

    Two rules from the URL Standard, which is what decides whether a browser can send the value at
    all: no **forbidden domain code point**, and a host that **ends in a number must parse as
    IPv4** — a final label of decimal digits or one written in hexadecimal. The second is the easy
    one to miss: ``999.1.1.1`` and ``example.0x1`` are refused by a WHATWG parser outright, and
    ``0x7f.1`` is rewritten to ``127.0.0.1``, so none of the three is a host as written.

    A single trailing dot is a legal spelling of the same name and is **admitted**, because a
    browser preserves it: measured, ``https://ui.example.com.`` has origin
    ``https://ui.example.com.``. It is removed before the length and label checks, so a 253-
    character name with a dot after it is still a name. A second dot leaves an empty label.

    **Two deliberate narrowings beyond the standard, because this is a server-side allowlist of our
    own UI rather than a browser's address bar.** A WHATWG parser accepts an empty label
    (``https://ui..example.com``) and a label longer than 63 characters, since it validates
    hostnames with the DNS length rules switched off; both are refused here, as is a 254-character
    name. **That is a policy choice, and the obvious justification for it is slightly too strong:**
    ordinary DNS cannot carry any of those spellings, but a browser reaching the UI through a
    forward proxy need never resolve the name at all. What is claimed is only that a recorded UI
    origin should be a hostname DNS could hold — the answer to *which host forms are legal* that
    oaf-api#174 asks for. Reverting it is one line here, and the test that names it says so.

    **One case left open, because the implementations disagree.** An ``xn--`` label that is not
    valid punycode (``https://xn--a.example``) is admitted. Measured: Node 26 (ICU 78) accepts it
    and preserves it as the origin, Node 20 is reported to throw on it, and Python's stdlib
    ``idna`` codec refuses it as ``Invalid character '\\x80'``. Refusing it would break any install
    whose browser accepts the name; admitting it costs at most a recorded value no browser sends,
    which is a dead door. Deciding it properly needs an IDNA validator and a choice between
    IDNA2003 and 2008, which is a ticket rather than a fourth guess inside this one.
    """
    if not host:
        return False
    if any(c in _FORBIDDEN_IN_DOMAIN for c in host):
        return False
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > _HOST_MAX:
        return False
    labels = name.split(".")
    if any(not label or len(label) > _LABEL_MAX for label in labels):
        return False
    if _ENDS_IN_NUMBER.fullmatch(labels[-1]):
        return _ipv4(name)
    return True


def _authority_is_host_and_port(parsed: SplitResult, host: str) -> bool:
    """Whether the authority is exactly a host, optionally followed by ``:`` and a port.

    Rebuilt from the parse and compared, rather than scanned for characters that may not appear in
    it. That is the difference this ticket is about: a list of refusals is only ever as long as the
    cases somebody thought of, while a reconstruction refuses everything it cannot account for —
    a trailing ``:``, a port written ``0443``, a stray character ``urlsplit`` kept in ``netloc``
    and dropped from ``hostname``.

    The comparison is on the lower-cased authority because ``hostname`` is lower-cased: a host is
    case-insensitive, so ``HTTPS://UI.EXAMPLE.COM`` is a valid origin. Whether it *matches* a
    header is the comparison's business, not this function's.
    """
    expected = f"[{host}]" if ":" in host else host
    if parsed.port is not None:
        expected = f"{expected}:{parsed.port}"
    return parsed.netloc.lower() == expected


def _usable_origin(value: str) -> bool:
    """Whether ``value`` names one origin specifically enough to admit a request.

    ``*`` is refused because credentials cross this door. **``null`` is refused on both sides** —
    it is what a sandboxed iframe, a ``file://`` document and a redirected cross-origin request all
    serialise to, so it identifies no one; admitting it because an operator once recorded the
    string would admit all of them at once. Anything that is not an absolute ``http(s)`` origin is
    refused rather than compared, so a malformed recorded value cannot match a malformed header.

    Everything below the scheme check is about a value an attacker chooses. ``urlsplit`` **raises**
    on some authorities — ``https://[oops`` is ``ValueError: Invalid IPv6 URL`` — and this runs on
    the header before anything is compared, so a crafted ``Origin`` answered **500** on every
    guarded endpoint where the whole purpose here is to answer 403. ``.port`` raises separately,
    after ``urlsplit`` returns, for ``:99999`` and ``:abc``. Both are caught.

    A query, a fragment or userinfo are refused too. A browser never sends them in ``Origin``, and
    the previous version accepted them, so an operator who recorded ``https://ui.example.com?x``
    got a door that opened on an equal-but-malformed header — which is exactly what the paragraph
    above says cannot happen.

    An IPv6 literal such as ``https://[::1]`` is a real origin and is **admitted**. The first
    attempt at this hardening refused it, by treating a colon in the authority with no port as
    malformed — a guard that over-reaches is the same defect pointed the other way, so there is a
    case for it among the tests.

    The test it needs beside it is ``https://:443``, which that same attempt **admitted**: a
    ``netloc`` of ``":443"`` is non-empty and its port is valid, so only ``hostname`` distinguishes
    an authority that names a host from one that does not. Checking ``netloc`` is what let a value
    naming no origin through every guarded route, and the paragraph above claimed it could not.

    Userinfo is refused by looking for ``"@"`` in the authority, not by testing ``username`` and
    ``password`` for truth. ``https://@ui.example.com`` parses with ``username == ""``, which is
    falsy, so the truthiness version admitted it — the third time this one function was fixed by
    enumerating cases it could think of. ``"@"`` is the whole of userinfo syntax, so that part is
    closed rather than a list, and ``https://[::1]:8443`` still has no ``"@"`` in it.

    **The host is checked by a grammar rather than by a list, which is oaf-api#174.** ``hostname``
    being *present* is not ``hostname`` being *valid*: ``urlsplit`` reports ``"%"``, ``"_"`` and
    ``"a b"`` as hostnames. Three narrowings in this one function had each added the case the last
    one missed, so a fourth was not written. What replaced them is the URL Standard's own
    definition, because the browser is what generates ``Origin`` and the standard is the normative
    statement of what it can put there: an authority that rebuilds to ``host`` or ``host:port``
    (``_authority_is_host_and_port``), and a host that is either a bracketed IPv6 address
    (``_ipv6_literal``) or a domain with no forbidden domain code point that, if it ends in a
    number, parses as IPv4 (``_domain``). ``%`` is a forbidden domain code point, which is the
    whole of the ticket's example.

    **``https://_`` stays admitted, deliberately.** An underscore is not forbidden in a host, a
    browser will resolve such a name and send it, and refusing it would be the over-reach the
    ``https://[::1]`` paragraph above exists to prevent. It was one of the ticket's four examples;
    the other three are refused.

    **Non-ASCII is refused rather than converted** (the ticket's IDNA question). A browser
    serialises this header from the parsed, ASCII host, so ``https://münchen.example`` could never
    equal one however it were stored; the operator records ``https://xn--mnchen-3ya.example``.
    Converting here would mean normalising both sides of a comparison that is deliberately literal.

    Whitespace and control characters are refused **across the whole value**, before parsing.
    ``urlsplit`` silently strips tab, newline and carriage return anywhere in the value and
    leading whitespace as well, so without this check the parse would describe one string while
    ``_guard`` compared another. A *trailing* space it keeps — measured, the hostname comes back as
    ``'ui.example.com '`` — and that is refused here too, since no header can carry it.

    **What a grammar here cannot do, so that nobody takes it for more than it is.** Some admitted
    values can never match a header because a browser serialises the same origin differently: an
    upper-case host (lower-cased), a default port (dropped), a non-minimal IPv6 literal
    (``[0:0:0:0:0:0:0:1]`` becomes ``[::1]``, ``[::ffff:192.0.2.1]`` becomes ``[::ffff:c000:201]``)
    and an IPv4 with a trailing dot (dropped — unlike a domain's, which is kept). An IPv4 in hex or
    with a leading zero is **refused** rather than admitted, so it is not in this list. Those are
    **dead doors rather than open ones**: the operator's UI cannot sign in and they learn at once.
    Closing
    that class means normalising before comparing, or refusing at record time, and record time
    belongs to M17, whose ``PublicOrigins.warnings`` has no code for a malformed origin today
    (contracts C13).
    """
    if not value or value in {"*", "null"}:
        return False
    if not value.isascii() or any(c <= "\x20" or c == "\x7f" for c in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.path or parsed.query or parsed.fragment:
        return False
    if "@" in parsed.netloc:
        return False
    try:
        _ = parsed.port  # raises for a non-numeric or out-of-range port; urlsplit does not
    except ValueError:
        return False
    host = parsed.hostname
    if not _authority_is_host_and_port(parsed, host):
        return False
    return _ipv6_literal(host) if ":" in host else _domain(host)


async def _guard(request: Request, service: SessionService, operation: str) -> CookieAttributes:
    """ADR 0009 point 4, re-checked here (the gateway checked it in front), returning the cookie
    attributes derived from the **same** read of the recorded origins.

    Both halves or nothing: an ``Origin`` equal to a recorded UI origin, and ``X-OAF-Auth: 1``. The
    custom header forces a CORS preflight, which the API answers only for recorded origins, so no
    synchroniser token is needed.

    It returns the attributes because the alternative — guard here, mutate, then read the origins
    again to build the cookie — puts a second fallible read **after** the rotation has committed.
    A failure there answers 500 with no ``Set-Cookie`` while the caller's old refresh token has
    already been superseded, which signs the user out and loses the successor. One read, before
    anything is written.
    """
    if operation not in COOKIE_GUARDED_OPERATIONS:  # pragma: no cover - every route here is one
        raise AssertionError(f"{operation} is not a cookie-guarded operation")
    origins = await service.origins()
    recorded = [o for o in origins.ui_origins if _usable_origin(o)]
    origin = _single(request, "origin")
    if origin is None or not _usable_origin(origin) or origin not in recorded:
        raise ApiError("auth.origin_refused", status=403)
    if _single(request, "x-oaf-auth") != "1":
        raise ApiError("auth.auth_header_required", status=403)
    return cookie_attributes(origins)


def _cookie_values(request: Request, name: str) -> list[str]:
    """Every value the raw ``Cookie`` header carries for ``name``, in order.

    ``request.cookies`` is a dict, so it silently keeps one of a duplicated name and the parser
    chooses which. Two cookies of one name is not something a browser does by accident — it is
    what cookie tossing looks like, where a value set on a sibling host or a wider path arrives
    beside the real one. The raw header is the only place both are visible.

    **Every ``Cookie`` header field**, not the first. A duplicated name can arrive as two pairs in
    one field or as two fields of one pair, and the two are the same ambiguity: an earlier version
    read ``headers.get("cookie")`` and so refused the first spelling while resolving the second by
    header order. ``_single`` above was already using ``getlist`` for ``Origin``, which is what
    made the inconsistency visible.
    """
    found: list[str] = []
    for header in request.headers.getlist("cookie"):
        for pair in header.split(";"):
            key, _, value = pair.partition("=")
            if key.strip() == name:
                found.append(value.strip())
    return found


def _presented_cookie(request: Request, attributes: CookieAttributes) -> SecretStr:
    """The refresh token this request **authenticates with**: the name this installation sets, only.

    Authentication and revocation are deliberately asymmetric, and getting that wrong twice is how
    this reached its current shape. Reading two names to decide *who you are* is an ambiguity on
    every request — a browser holding a dead ``__Secure-oaf_refresh`` and a live ``oaf_refresh``
    made the choice for the server. Reading two names to decide *what to revoke* is never wrong:
    amendment 5's "revoking is never an escalation" is exactly the licence for it.

    So: one name in, and ``_revocable_cookies`` below for everything that destroys. See it for the
    resurrection path that makes the asymmetry necessary rather than tidy.
    """
    values = _cookie_values(request, attributes.name)
    if len(values) != 1 or not values[0]:
        # Zero is no credential. More than one is an ambiguity, and resolving it by picking either
        # would let the caller decide which family and tenant it is refreshing — the same reason
        # ``_single`` refuses a duplicated ``Origin``.
        raise ApiError("auth.refresh_invalid", status=401)
    return SecretStr(values[0])


async def _refuse_before_enrolment(
    request: Request, service: SessionService, attributes: CookieAttributes
) -> None:
    """M01's first-admin gate on a cookie-authenticated operation (ruling on oaf-api#281).

    The gateway gates a request by its bearer, and a request carrying only the refresh cookie
    resolves to no caller there, so it is forwarded ungated. Here the family is asked instead:
    an installation operator who has not confirmed enrolment is refused
    ``auth.two_factor_enrolment_required`` on every cookie-authenticated operation except
    ``refreshSession``, ``logoutEverywhere`` and ``logout``, which never call this.

    Only an unambiguous cookie is asked about. A missing or duplicated one is left to the
    operation, which refuses it with the code it always has (``_presented_cookie``).
    """
    values = _cookie_values(request, attributes.name)
    if len(values) == 1 and values[0] and await service.enrolment_only(SecretStr(values[0])):
        raise ApiError("auth.two_factor_enrolment_required", status=403)


def _revocable_cookies(request: Request) -> list[SecretStr]:
    """Every refresh-cookie value this request carries, under **either** name, de-duplicated.

    Logout revokes all of them. Only one name is this installation's, so the other is inert —
    nothing authenticates with it. Inert is not gone: an operator who moves the API from
    ``http://`` to HTTPS and back makes the other name current again, and a family "logged out"
    while it was inert would come back live.

    The list goes to the service in **one** call so that the revocations share a transaction. An
    earlier version looped here and claimed in this docstring that revoking both "costs one
    statement", which was not true of a loop that opened a transaction per value.
    """
    seen: list[SecretStr] = []
    values: set[str] = set()
    for name in (SECURE_COOKIE, PLAIN_COOKIE):
        # Every value of each name, not one: a duplicate is refused for authentication above, and
        # revoking is the one place where more is never wrong.
        for value in _cookie_values(request, name):
            if value and value not in values:
                values.add(value)
                seen.append(SecretStr(value))
    return seen


def _set_cookie(response: Response, minted: MintedSession, attributes: CookieAttributes) -> None:
    """Set the rotated refresh cookie, or nothing at all when none was issued (a grace hit)."""
    if minted.refresh_token is None:
        return
    cookie = RefreshCookie(
        name=attributes.name,
        value=minted.refresh_token,
        secure=attributes.secure,
        same_site=attributes.same_site,
        partitioned=attributes.partitioned,
        # The idle window. It is the sooner of the two for most of a login's life, not all of it:
        # inside the last seven days of a 30-day login the absolute deadline is sooner, and this
        # still emits a seven-day Max-Age. That is deliberate and safe in the only direction that
        # matters — the browser keeps a cookie slightly longer than the server will honour, and the
        # server refuses it. An earlier comment claimed idle was always the sooner deadline.
        max_age=int(IDLE_LIFETIME.total_seconds()),
    )
    response.headers.append("set-cookie", cookie.header_value())


def _token(minted: MintedSession) -> AccessToken:
    return AccessToken(access_token=minted.access_token, expires_at=minted.expires_at.isoformat())


@router.get("/sign-in-options", operation_id="getSignInOptions", response_model=SignInOptionsView)
async def get_sign_in_options(accounts: Accounts) -> SignInOptionsView:
    """``password`` plus each configured provider, and the sign-up policy's mode."""
    options = await accounts.sign_in_options()
    return SignInOptionsView(methods=options.methods, sign_up=options.sign_up)


@router.post("/sign-up", operation_id="signUp", status_code=202, response_model=SignUpResponse)
async def sign_up(
    request: Request, background: BackgroundTasks, accounts: Accounts
) -> SignUpResponse:
    """202 always for an address, existing and verified included: no account oracle.

    Only the checks that do not read the account run before the response; the account read, the
    token, the hash and the mail run after it, so the time to the 202 is the same for every
    address (as ``requestPasswordReset``)."""
    body = await _body(request, SignUpRequest)
    accepted = await accounts.check_sign_up(
        body.email, body.password, body.name, body.language, body.invitation_token
    )
    background.add_task(_sign_up_quietly, accounts, accepted)
    return SignUpResponse(verification=accepted.verification)


async def _sign_up_quietly(accounts: AccountService, accepted: AcceptedSignUp) -> None:
    """The background half. A failure is logged by its type only: never the address."""
    try:
        await accounts.complete_sign_up(accepted)
    except Exception as exc:
        logger.error("sign-up not completed: %s", type(exc).__name__)


@router.post(
    "/email-verification",
    operation_id="confirmEmailVerification",
    response_model=EmailVerificationResponse,
    response_model_exclude_none=True,
)
async def confirm_email_verification(
    request: Request, accounts: Accounts
) -> EmailVerificationResponse:
    """``workspace`` is null for an invited sign-up, with ``invitation_error`` when A138 refused."""
    body = await _body(request, TokenRequest)
    verified = await accounts.confirm_email_verification(body.token)
    workspace = (
        None
        if verified.workspace is None
        else WorkspaceView(
            membership_id=verified.workspace.membership_id, state=verified.workspace.state
        )
    )
    return EmailVerificationResponse(
        workspace=workspace, invitation_error=verified.invitation_error
    )


@router.post(
    "/invitation-code",
    operation_id="confirmInvitationCode",
    response_model=EmailVerificationResponse,
    response_model_exclude_none=True,
)
async def confirm_invitation_code(
    request: Request, accounts: Accounts
) -> EmailVerificationResponse:
    """The invitation code an install with no email delivery hands out (oaf-ui#28): it verifies
    the email and accepts the invitation as the verification link would, and answers the same
    shape. One refusal, ``auth.invitation_code_invalid``, whatever was wrong."""
    body = await _body(request, InvitationCodeRequest)
    verified = await accounts.confirm_invitation_code(body.email, body.password, body.code)
    return EmailVerificationResponse(workspace=None, invitation_error=verified.invitation_error)


def _login_result(
    response: Response,
    result: MintedSession | SecondFactorChallenge,
    attributes: CookieAttributes,
) -> AccessToken | SecondFactorRequiredView:
    """A session and its cookie, or the second-factor challenge and **no** cookie."""
    if isinstance(result, SecondFactorChallenge):
        return SecondFactorRequiredView(attempt_id=result.attempt_id)
    _set_cookie(response, result, attributes)
    return _token(result)


@router.post(
    "/login/password",
    operation_id="loginWithPassword",
    response_model=AccessToken | SecondFactorRequiredView,
)
async def login_with_password(
    request: Request, response: Response, service: Sessions
) -> AccessToken | SecondFactorRequiredView:
    """† The password login. The guard first, then the body, then the service."""
    attributes = await _guard(request, service, "loginWithPassword")
    accounts = _accounts(request)  # after the guard: a process without one still refuses first
    body = await _body(request, PasswordLogin)
    result = await accounts.login_with_password(body.email, body.password)
    return _login_result(response, result, attributes)


@router.post(
    "/login/second-factor", operation_id="completeSecondFactor", response_model=AccessToken
)
async def complete_second_factor(
    request: Request, response: Response, service: Sessions
) -> AccessToken:
    """† The second step of a login that answered ``second_factor_required``."""
    attributes = await _guard(request, service, "completeSecondFactor")
    accounts = _accounts(request)  # after the guard: a process without one still refuses first
    body = await _body(request, SecondFactorRequest)
    minted = await accounts.complete_second_factor(body.attempt_id, body.code)
    _set_cookie(response, minted, attributes)
    return _token(minted)


@router.post(
    "/login/complete",
    operation_id="completeLogin",
    response_model=AccessToken | SecondFactorRequiredView,
)
async def complete_login(
    request: Request, response: Response, service: Sessions
) -> AccessToken | SecondFactorRequiredView:
    """† The redirect login's last step: the one-time handoff code and its verifier."""
    attributes = await _guard(request, service, "completeLogin")
    accounts = _accounts(request)  # after the guard: a process without one still refuses first
    body = await _body(request, CompleteLoginRequest)
    result = await accounts.complete_login(body.code, body.verifier)
    return _login_result(response, result, attributes)


@router.post("/password-reset", operation_id="requestPasswordReset", status_code=202)
async def request_password_reset(
    request: Request, background: BackgroundTasks, accounts: Accounts
) -> Response:
    """202 before anything is read: the write and the mail run after the response, so neither the
    body nor the time it takes says whether the address has an account."""
    body = await _body(request, PasswordResetRequest)
    background.add_task(_reset_quietly, accounts, body.email)
    return Response(status_code=202)


async def _reset_quietly(accounts: AccountService, email: str) -> None:
    """The background half. A failure is logged by its type only: never the address."""
    try:
        await accounts.request_password_reset(email)
    except Exception as exc:
        logger.error("password reset request not completed: %s", type(exc).__name__)


@router.post("/password-reset/confirm", operation_id="confirmPasswordReset", status_code=204)
async def confirm_password_reset(request: Request, accounts: Accounts) -> Response:
    """The new password; every session of the user is revoked in the same transaction."""
    body = await _body(request, PasswordResetConfirmation)
    await accounts.confirm_password_reset(body.token, body.password)
    return Response(status_code=204)


@router.post("/refresh", operation_id="refreshSession", response_model=AccessToken)
async def refresh_session(request: Request, response: Response, service: Sessions) -> AccessToken:
    """Rotate the refresh cookie and return a new access token (ADR 0009 point 2).

    Authenticated by the cookie alone: an ``Authorization`` header sent with this is ignored, not
    checked and not required (M01 *Amendments (2026-10-31)* point 3). Inside the 10-second grace it
    returns an access token and sets **no** cookie.

    Admitted for a family held to enrolment by the first-admin gate (ruling on oaf-api#281): the
    token it mints is gated in the same way wherever it is used.
    """
    attributes = await _guard(request, service, "refreshSession")
    presented = _presented_cookie(request, attributes)
    client_of: ClientAddress = request.app.state.client_address
    minted = await service.refresh(presented, client_address=client_of(request))
    _set_cookie(response, minted, attributes)
    return _token(minted)


@router.post("/switch", operation_id="switchTenant", response_model=AccessToken)
async def switch_tenant(request: Request, service: Sessions) -> AccessToken:
    """† Mint an access token for another membership (``session`` + cookie); the old one stays
    valid for its own tenant. No cookie is set: the family is unchanged, only its last tenant
    moves (``SessionService.switch``)."""
    # The body is read and validated HERE, after the guard, and is deliberately not a typed
    # parameter: FastAPI validates a declared body before the handler runs, so a malformed or
    # missing one answers 422 and the † check never executes. That is a cookie-guarded endpoint
    # answering something other than auth.origin_refused to a request from an unrecorded origin,
    # which is the one thing this re-check exists to prevent.
    attributes = await _guard(request, service, "switchTenant")
    await _refuse_before_enrolment(request, service, attributes)
    try:
        target = MembershipRef.model_validate(await request.json())
    except Exception:
        raise ApiError("request.validation", status=422) from None
    access = bearer(request)
    presented = _presented_cookie(request, attributes)
    return _token(await service.switch(access, presented, target.membership_id))


@router.post("/step-up", operation_id="stepUp", status_code=204)
async def step_up(request: Request, service: Sessions) -> Response:
    """† Record a second factor on this sign-in's refresh family (``session`` + cookie).

    The access token and the cookie must be of one family (M01 *Amendments (2026-10-31)* point 5),
    which the service checks before it reads the code.
    """
    attributes = await _guard(request, service, "stepUp")
    await _refuse_before_enrolment(request, service, attributes)
    two_factor = _two_factor(request)  # after the guard: a process without one still refuses first
    body = await _body(request, StepUpRequest)
    access = bearer(request)
    presented = _presented_cookie(request, attributes)
    await two_factor.step_up(access, presented, body.code)
    return Response(status_code=204)


@router.post("/restore-session", operation_id="createRestoreSession", response_model=AccessToken)
async def create_restore_session(request: Request, service: Sessions) -> AccessToken:
    """† A session admitted only to ``restoreCurrentTenant`` and reads, for an owner of a workspace
    deleted within its grace (ruling R16; ``oaf.mint_restore_session``).

    Authenticated by the cookie alone, as ``refreshSession``: deleting the workspace removed every
    ``oaf.credentials`` row it had, and the refresh family is not one of them. No cookie is set.
    The body is read after the guard, like every † route here.
    """
    attributes = await _guard(request, service, "createRestoreSession")
    await _refuse_before_enrolment(request, service, attributes)
    body = await _body(request, MembershipRef)
    presented = _presented_cookie(request, attributes)
    return _token(await service.restore(presented, body.membership_id))


@router.post("/logout", operation_id="logout", status_code=204)
async def logout(request: Request, service: Sessions) -> Response:
    """Revoke this sign-in.

    Past the † guard it **refuses nothing about the credentials it is given** (M01 *Amendments
    (2026-10-31)* point 5): an unknown or already-dead cookie is a 204, because a logout that
    refused would leave both halves live and revoking is never an escalation. The guard itself
    still refuses a wrong ``Origin`` or a missing header — that is a refusal about the request, not
    about the sign-in.
    """
    await _guard(request, service, "logout")
    # Every value in one call, so the revocations share a transaction. Looping over the service
    # instead opened one transaction each, so a failure on the second left the first committed and
    # answered 500 over a half-done logout.
    await service.logout(_revocable_cookies(request), access_tokens=_revocable_bearers(request))
    return Response(status_code=204)


def _revocable_bearers(request: Request) -> list[SecretStr]:
    """Every ``Authorization: Bearer <value>`` this request carries, for ``logout`` to revoke.

    M01 section 2, A128: ``logout`` hashes the presented bearer and revokes that one ``session``
    row; a missing or malformed header is a no-op, never a refusal. So a header that is not a
    bearer at all — another scheme, or ``Bearer`` with nothing after it — is skipped rather than
    refused, and the value's tenant part is neither parsed nor validated: A128 matches on the hash
    of the whole value and on ``kind = 'session'``, so a value that names nothing changes nothing.
    Every such header, not the first, for ``_revocable_cookies``' reason: revoking more is never
    wrong.
    """
    found: list[SecretStr] = []
    for header in request.headers.getlist("authorization"):
        scheme, _, value = header.strip().partition(" ")
        value = value.strip()
        if scheme.lower() == "bearer" and value:
            found.append(SecretStr(value))
    return found


@router.post("/logout-all", operation_id="logoutEverywhere", status_code=204)
async def logout_everywhere(request: Request, service: Sessions) -> Response:
    """Every session row and every refresh family of this user (ADR 0009 point 9). Admitted for a
    family held to enrolment (ruling on oaf-api#281): it only takes access away."""
    await _guard(request, service, "logoutEverywhere")
    await service.logout_everywhere(_revocable_cookies(request))
    return Response(status_code=204)


def install_auth_routes(
    app: FastAPI,
    *,
    sessions: SessionService,
    client_address: ClientAddress,
    accounts: AccountService | None = None,
    two_factor: TwoFactorService | None = None,
) -> None:
    """Wire the ``/v1/auth/*`` routes onto ``app``. Without ``accounts`` (or ``two_factor``) the
    routes needing it answer ``platform.unavailable``; the † guard still runs first on those that
    carry it. ``client_address`` answers who a request came from, or ``None`` when that is not
    known; it has no default, so a process cannot leave it out unnoticed."""
    app.state.sessions = sessions
    app.state.client_address = client_address
    app.state.accounts = accounts
    app.state.two_factor = two_factor
    app.include_router(router)
