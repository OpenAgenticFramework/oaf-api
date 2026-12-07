# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``createPasswordResetLink`` through the real service (oaf-api#232).

The contract suite (``tests/contract/test_m01_real.py``) drives the four names the contract
declares, and ``tests/db/test_m01_reset_token_definer.py`` drives the definer's own clauses one at
a time. What is here is the part neither of those reaches: the seam between the two.

The one that matters most is ``test_the_link_actually_resets_the_password``. The suite asserts a
link comes back; nothing in it asserts the link **works**. The definer stores a digest and
``confirmPasswordReset`` looks one up, and those are two pieces of code a long way apart -- a
service hashing the token one way and a burn looking for another would satisfy every other test in
this file and hand an operator a link that cannot be redeemed, which is the whole feature.
"""

import hashlib
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from oaf_kernel.contracts.m13_observability import SendResult
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal.idempotency import bound_idempotency_key
from pydantic import SecretStr

from oaf_api.m01_identity import service as service_module
from oaf_api.m01_identity.common import STATUS
from oaf_api.m01_identity.service import RESET_AUDIT_ACTION as AUDIT_ACTION
from oaf_api.m01_identity.service import RESET_REFUSED_AUDIT_ACTION as REFUSED_ACTION
from tests.m01.harness import UI_ORIGIN, RealM01Harness

NEW_PASSWORD = "planted-new-password-0001"


async def _code(step: Awaitable[Any]) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def _status(step: Awaitable[Any]) -> int | None:
    try:
        await step
    except ApiError as exc:
        return exc.status
    return None


def _token_of(link: str) -> str:
    return link.partition("#token=")[2]


def _shape(link: str) -> str:
    """A link with its token taken out: everything a user's mail client sees but the secret."""
    before, sep, token = link.partition("#token=")
    assert sep and token, link
    return before + sep


class KeyedEmail:
    """The harness's email, keeping the idempotency key bound at each tenanted send."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.keys: list[str | None] = []

    async def email_delivery_configured(self) -> bool:
        return bool(await self.inner.email_delivery_configured())

    async def send_email(self, *args: Any) -> SendResult:
        self.keys.append(bound_idempotency_key())
        result: SendResult = await self.inner.send_email(*args)
        return result

    async def send_untenanted_email(self, *args: Any) -> SendResult:
        result: SendResult = await self.inner.send_untenanted_email(*args)
        return result


def _rows(harness: RealM01Harness) -> list[tuple[Any, ...]]:
    return harness.su.execute(
        "SELECT hash, user_id, purpose, used_at FROM m01_identity.email_tokens ORDER BY hash"
    ).fetchall()


def _whole_table(harness: RealM01Harness) -> str:
    """Every column of every ``email_tokens`` row as one string, for an absence check.

    ``_rows`` names four columns, so searching it for the raw token could not fail whatever the
    code did -- the token is not one of those four under any implementation. The table has eight,
    and three of the other four (``invitation_token_hash``, ``pending_password_hash``,
    ``pending_name``) are exactly where a raw value would plausibly end up.
    """
    rows = harness.su.execute("SELECT CAST(t AS text) FROM m01_identity.email_tokens t").fetchall()
    return "\n".join(str(r[0]) for r in rows)


async def _owner_and_member(
    harness: RealM01Harness, *, role: str = "builder", tenant: str = "A"
) -> tuple[Any, str, str]:
    """An owner's context in ``tenant`` and a member of it at ``role``: ctx, membership,
    email."""
    await harness.member(f"owner-{tenant.lower()}@example.com", tenant, "owner")
    ctx = await harness.member_context(f"owner-{tenant.lower()}@example.com", tenant)
    email = f"{new_id('usr')}@example.com"
    membership = await harness.member(email, tenant, role)  # type: ignore[arg-type]
    return ctx, membership, email


# --- the seam between the definer and the rest of the reset path --------------------------------


async def test_the_link_actually_resets_the_password(harness: RealM01Harness) -> None:
    """The returned link redeems through the self-service ``confirmPasswordReset``.

    One end-to-end claim, because it is the one no other test in the tree makes: the digest the
    definer wrote is the digest the burn looks for, the purpose matches, and the expiry is in the
    future. It also proves the member can actually sign in afterwards, which is the point of
    handing out the link at all.
    """
    await harness.set_email_configured(False)
    ctx, membership, email = await _owner_and_member(harness)
    view = await harness.identity.create_password_reset_link(ctx, membership)

    assert view.link is not None and view.sent is False
    token = _token_of(view.link)
    # The stored row holds the digest of that token, and no column of it holds the token.
    assert [r[0] for r in _rows(harness)] == [hashlib.sha256(token.encode()).hexdigest()]
    assert token not in _whole_table(harness)

    await harness.accounts.confirm_password_reset(SecretStr(token), SecretStr(NEW_PASSWORD))

    minted = await harness.accounts.login_with_password(email, SecretStr(NEW_PASSWORD))
    assert minted.access_token.get_secret_value()
    assert _rows(harness)[0][3] is not None  # burned by the redemption


async def test_the_link_cannot_be_redeemed_twice(harness: RealM01Harness) -> None:
    await harness.set_email_configured(False)
    ctx, membership, _ = await _owner_and_member(harness)
    view = await harness.identity.create_password_reset_link(ctx, membership)
    assert view.link is not None
    token = SecretStr(_token_of(view.link))
    await harness.accounts.confirm_password_reset(token, SecretStr(NEW_PASSWORD))

    assert await _code(harness.accounts.confirm_password_reset(token, SecretStr(NEW_PASSWORD))) == (
        "auth.token_invalid"
    )


async def test_the_link_is_the_one_the_self_service_reset_sends(harness: RealM01Harness) -> None:
    """The URL actually handed out -- mailed with delivery on, returned with it off -- is the
    self-service reset's URL with a different token: the first recorded UI origin, the same page,
    the token in the fragment.

    Compared against the link ``requestPasswordReset`` really mailed, not against a template
    constant: two equal constants said nothing about the origin, and the link went out relative.
    """
    await harness.set_email_configured(True)
    bystander = f"{new_id('usr')}@example.com"
    await harness.user(bystander)
    await harness.accounts.request_password_reset(bystander)
    self_service = harness.observability.outbox[-1].params["link"]
    assert self_service.startswith(UI_ORIGIN + "/")  # the reference itself is absolute

    ctx, membership, _ = await _owner_and_member(harness)
    await harness.identity.create_password_reset_link(ctx, membership)
    mailed = harness.observability.outbox[-1]
    assert mailed.template == "password_reset"
    assert _shape(mailed.params["link"]) == _shape(self_service)

    await harness.set_email_configured(False)
    view = await harness.identity.create_password_reset_link(ctx, membership)
    assert view.link is not None
    assert _shape(view.link) == _shape(self_service)
    # The admin link's token carries its mark ahead of the random part (oaf-api#267); the random
    # part is the self-service token's length.
    assert len(_token_of(view.link).rpartition(".")[2]) == len(_token_of(self_service))


async def test_the_expiry_is_the_database_clock_and_twenty_four_hours(
    harness: RealM01Harness,
) -> None:
    """Not the API process's clock, and the same window the self-service path writes."""
    await harness.set_email_configured(False)
    ctx, membership, _ = await _owner_and_member(harness)
    await harness.identity.create_password_reset_link(ctx, membership)

    row = harness.su.execute("SELECT expires_at, now() FROM m01_identity.email_tokens").fetchone()
    assert row is not None
    assert abs((row[0] - row[1]) - timedelta(hours=24)) < timedelta(minutes=1)
    assert row[0] > datetime.now(UTC)


# --- delivery ------------------------------------------------------------------------------------


async def test_delivery_on_sends_through_the_tenanted_sender_in_the_members_language(
    harness: RealM01Harness,
) -> None:
    """The mail is M13's tenanted ``send_email``, carrying this tenant, and rendered in the
    recipient's own language -- the member's, not the admin's."""
    await harness.set_email_configured(True)
    ctx, membership, email = await _owner_and_member(harness)
    harness.su.execute(
        "UPDATE m01_identity.users SET language = 'es' WHERE lower(email) = lower(%s)", (email,)
    )

    view = await harness.identity.create_password_reset_link(ctx, membership)

    assert (view.link, view.sent) == (None, True)
    sent = harness.observability.outbox[-1]
    assert (sent.template, sent.to, sent.language) == ("password_reset", email, "es")
    assert (sent.sender, sent.tenant_id) == ("send_email", ctx.tenant_id)
    # The mailed link carries the token whose digest was stored: the mail is the only copy now.
    mailed = _token_of(sent.params["link"])
    assert [r[0] for r in _rows(harness)] == [hashlib.sha256(mailed.encode()).hexdigest()]


async def test_the_raw_token_is_never_logged(harness: RealM01Harness) -> None:
    await harness.set_email_configured(False)
    ctx, membership, _ = await _owner_and_member(harness)
    view = await harness.identity.create_password_reset_link(ctx, membership)
    assert view.link is not None

    assert _token_of(view.link) not in harness.logs()


async def test_a_refusal_sends_nothing_and_returns_no_link(harness: RealM01Harness) -> None:
    """With delivery **on** a missing check would send a mail, and with it **off** a missing check
    would return a link. The refusal has to survive both, so both are driven here."""
    ctx, _, _ = await _owner_and_member(harness)
    operator_email = f"{new_id('usr')}@example.com"
    await harness.user(operator_email, operator=True)
    membership = await harness.member(operator_email, "A", "viewer")

    for configured in (True, False):
        await harness.set_email_configured(configured)
        assert (
            await _code(harness.identity.create_password_reset_link(ctx, membership))
            == "auth.reset_link_not_allowed"
        ), configured
    assert harness.observability.outbox == []
    assert _rows(harness) == []


# --- what the service decides before the definer is called ---------------------------------------


async def test_a_malformed_membership_id_is_not_found(harness: RealM01Harness) -> None:
    """The same answer as an unknown one, and decided before any transaction opens: a boundary id
    that is not one of ours names nothing, and saying so differently would say which."""
    ctx, _, _ = await _owner_and_member(harness)
    for bad in ("not-an-id", "mbr_zz", new_id("team"), ""):
        assert await _code(harness.identity.create_password_reset_link(ctx, bad)) == (
            "auth.membership_not_found"
        ), bad
    assert await _status(harness.identity.create_password_reset_link(ctx, "not-an-id")) == 404


async def test_an_api_key_is_refused_however_senior(harness: RealM01Harness) -> None:
    """``createPasswordResetLink`` is session-only (M01's HTTP table): an API key is a credential
    nobody has to be present for, and this hands out a password."""
    ctx, membership, _ = await _owner_and_member(harness)
    key_ctx = await harness.context("A", "api_key", "owner")

    assert await _code(harness.identity.create_password_reset_link(key_ctx, membership)) == (
        "auth.credential_kind_not_accepted"
    )
    assert _rows(harness) == []


async def test_a_caller_below_admin_is_refused(harness: RealM01Harness) -> None:
    await harness.set_email_configured(False)
    _, membership, _ = await _owner_and_member(harness, role="viewer")
    await harness.member("bld@example.com", "A", "builder")
    builder = await harness.member_context("bld@example.com", "A")

    assert await _code(harness.identity.create_password_reset_link(builder, membership)) == (
        "auth.forbidden"
    )
    assert _rows(harness) == []


async def test_a_suspended_tenant_and_a_restore_session_are_refused(
    harness: RealM01Harness,
) -> None:
    """``_active``'s two refusals, which the database cannot make: the tenant's state is M2's, and
    a restore session is admitted to the restore and to reads only (ruling R16)."""
    await harness.set_email_configured(False)
    ctx, membership, _ = await _owner_and_member(harness)
    await harness.set_tenant("A", state="suspended")
    assert await _code(harness.identity.create_password_reset_link(ctx, membership)) == (
        "auth.forbidden"
    )
    await harness.set_tenant("A", state="active")

    # The same owner's session, marked as the restore sign-in M2's restore flow mints.
    harness.su.execute(
        "UPDATE oaf.credentials SET auth_method = 'restore' WHERE tenant_id = %s "
        "AND kind = 'session'",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    assert await _code(harness.identity.create_password_reset_link(ctx, membership)) == (
        "auth.forbidden"
    )
    assert _rows(harness) == []


# --- what it does not do -------------------------------------------------------------------------


def _reset_entries(harness: RealM01Harness, tenant: str) -> list[Any]:
    """This operation's entries in ``tenant``'s audit stream, oldest first."""
    return [e for e in harness.observability.entries(tenant) if e.action == AUDIT_ACTION]


class _BrokenAudit:
    """An audit log whose tenant write fails with something that is not an ``ApiError``: a dropped
    connection looks like this, and it must answer the same 503 as a refusal from M13."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    async def record_audit(self, *_: Any) -> None:
        raise RuntimeError("planted audit failure")

    async def record_installation_audit(self, *args: Any) -> None:
        await self.inner.record_installation_audit(*args)

    async def query_audit(self, *args: Any, **kwargs: Any) -> Any:
        return await self.inner.query_audit(*args, **kwargs)


@pytest.mark.parametrize("configured", [False, True], ids=["delivery_off", "delivery_on"])
async def test_a_link_writes_one_audit_entry_and_no_event(
    harness: RealM01Harness, configured: bool
) -> None:
    """One entry in the workspace's own stream (oaf-api#268): the caller as actor, the membership
    as target, and nothing in it that would redeem -- no token, no link, no hash. M01 section 4
    declares no event, so the outbox stays empty."""
    await harness.set_email_configured(configured)
    ctx, membership, email = await _owner_and_member(harness)
    before = len(harness.observability.entries(ctx.tenant_id))

    view = await harness.identity.create_password_reset_link(ctx, membership)

    entries = harness.observability.entries(ctx.tenant_id)
    assert len(entries) == before + 1
    [entry] = _reset_entries(harness, ctx.tenant_id)
    assert (entry.target_kind, entry.target_id) == ("membership", membership)
    assert (entry.tenant_id, entry.actor, entry.source) == (ctx.tenant_id, ctx.actor, ctx.source)
    assert entry.request_id == ctx.request_id
    [(owner_of,)] = harness.su.execute(
        "SELECT user_id FROM oaf.memberships WHERE id = %s", (to_uuid(membership, "mbr"),)
    ).fetchall()
    user = from_uuid(owner_of, "usr")
    assert entry.after == {"membership_id": membership, "user_id": user}
    link = view.link if view.link is not None else harness.observability.outbox[-1].params["link"]
    token = _token_of(link)
    [stored] = [r[0] for r in _rows(harness)]
    for secret in (token, link, stored, hashlib.sha256(token.encode()).hexdigest()):
        assert secret not in repr(entry)
    assert email not in repr(entry)
    events = harness.su.execute("SELECT type FROM m01_identity.outbox").fetchall()
    assert events == []


def _refused_entries(harness: RealM01Harness, tenant: str) -> list[Any]:
    """This operation's refusal entries in ``tenant``'s audit stream, oldest first."""
    return [e for e in harness.observability.entries(tenant) if e.action == REFUSED_ACTION]


PLANTED_TOKEN = "planted-reset-token-" + "q" * 24


async def _definer_refusal(harness: RealM01Harness, case: str) -> tuple[Any, str, str, str]:
    """A caller, the membership id it names, the definer's code, and the address behind the id
    (or ``""`` when the id names nobody the caller could see). The tenant's other rows are set up
    first, so nothing in setup lands in the stream between the count and the call."""
    ctx, _, _ = await _owner_and_member(harness)
    if case == "role_too_high":
        # An admin reaching up to an owner: the role gap, which only the definer decides.
        await harness.member("adm@example.com", "A", "admin")
        admin = await harness.member_context("adm@example.com", "A")
        owner = await harness.member("owner2@example.com", "A", "owner")
        return admin, owner, "auth.role_too_high", "owner2@example.com"
    if case == "reset_link_not_allowed":
        email = f"{new_id('usr')}@example.com"
        await harness.user(email, operator=True)
        return ctx, await harness.member(email, "A", "viewer"), "auth.reset_link_not_allowed", email
    if case == "unknown":
        return ctx, new_id("mbr"), "auth.membership_not_found", ""
    assert case == "foreign"
    _, theirs, email = await _owner_and_member(harness, tenant="B")
    return ctx, theirs, "auth.membership_not_found", email


DEFINER_CASES = ["role_too_high", "reset_link_not_allowed", "unknown", "foreign"]


@pytest.mark.parametrize("case", DEFINER_CASES)
async def test_a_definer_refusal_writes_one_refusal_entry(
    harness: RealM01Harness, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One entry in the caller's stream per definer refusal (oaf-api#268, M01 "every refusal of a
    tenant action", M13 "refusals that matter are audited"): the caller as actor, the membership
    id exactly as given as target, and the refusal code -- and nothing that would redeem.

    The token is pinned so the absence of it, its hash and its link is a claim about a value the
    service really generated, not about a string nobody produced. The foreign case also counts
    tenant B's stream: the entry is the caller's, never the target's tenant's.
    """
    await harness.set_email_configured(False)
    caller, membership, code, email = await _definer_refusal(harness, case)
    mine = len(harness.observability.entries(caller.tenant_id))
    theirs = len(harness.observability.entries(harness.tenant("B")))
    monkeypatch.setattr(
        service_module, "secrets", type("S", (), {"token_urlsafe": lambda _n: PLANTED_TOKEN})
    )

    assert await _code(harness.identity.create_password_reset_link(caller, membership)) == code

    assert len(harness.observability.entries(caller.tenant_id)) == mine + 1
    assert len(harness.observability.entries(harness.tenant("B"))) == theirs
    [entry] = _refused_entries(harness, caller.tenant_id)
    assert (entry.target_kind, entry.target_id) == ("membership", membership)
    assert (entry.tenant_id, entry.actor, entry.source) == (
        caller.tenant_id,
        caller.actor,
        caller.source,
    )
    assert entry.request_id == caller.request_id
    assert (entry.before, entry.after) == (None, {"code": code})
    assert _reset_entries(harness, caller.tenant_id) == []
    assert _rows(harness) == []  # the token's transaction rolled back
    digest = hashlib.sha256(PLANTED_TOKEN.encode()).hexdigest()
    for secret in (PLANTED_TOKEN, digest, "reset-password", *([email] if email else [])):
        assert secret not in repr(entry), secret


async def test_an_unknown_and_a_foreign_id_leave_the_same_entry(harness: RealM01Harness) -> None:
    """The definer gives one answer for an id nobody holds and for another tenant's, so the log
    must not tell them apart either: from one caller, the two entries differ in the id it typed
    and the time, and in nothing else."""
    await harness.set_email_configured(False)
    ctx, _, _ = await _owner_and_member(harness)
    _, theirs, _ = await _owner_and_member(harness, tenant="B")
    unknown = new_id("mbr")

    for target in (unknown, theirs):
        assert await _code(harness.identity.create_password_reset_link(ctx, target)) == (
            "auth.membership_not_found"
        )

    first, second = _refused_entries(harness, ctx.tenant_id)
    assert (first.target_id, second.target_id) == (unknown, theirs)
    ignore = {"target_id", "at"}
    assert first.model_dump(exclude=ignore) == second.model_dump(exclude=ignore)


async def test_the_services_own_refusals_write_no_entry(harness: RealM01Harness) -> None:
    """Refusals made before the definer is called leave the stream as it was: the credential kind,
    a malformed id, a caller below admin, a suspended tenant (``tenant.suspended`` at the resolver
    for a non-owner, ``auth.forbidden`` from ``_active`` for the owner it still admits) and a
    restore session. Those are the same refusals every M1 admin write makes unaudited.

    The last call is a definer refusal on the same stream, so an absence here is measured against
    a stream that demonstrably records this operation's refusals -- not one empty by default.
    """
    await harness.set_email_configured(False)
    ctx, viewer, _ = await _owner_and_member(harness, role="viewer")
    await harness.member("bld@example.com", "A", "builder")
    builder = await harness.member_context("bld@example.com", "A")
    await harness.member("adm@example.com", "A", "admin")
    admin_session = await harness.login("adm@example.com")
    key_ctx = await harness.context("A", "api_key", "owner")
    owner = await harness.member("owner2@example.com", "A", "owner")
    before = len(harness.observability.entries(ctx.tenant_id))

    for caller, target, expected in [
        (key_ctx, viewer, "auth.credential_kind_not_accepted"),
        (ctx, "not-an-id", "auth.membership_not_found"),
        (ctx, "", "auth.membership_not_found"),
        (builder, viewer, "auth.forbidden"),
    ]:
        assert await _code(harness.identity.create_password_reset_link(caller, target)) == (
            expected
        ), expected

    await harness.set_tenant("A", state="suspended")
    # A non-owner never gets a context to call with, and the owner the resolver still admits is
    # refused by the service before anything is written.
    assert await _code(harness.resolve(admin_session)) == "tenant.suspended"
    assert await _code(harness.identity.create_password_reset_link(ctx, viewer)) == (
        "auth.forbidden"
    )
    await harness.set_tenant("A", state="active")
    assert len(harness.observability.entries(ctx.tenant_id)) == before

    # The control: a definer refusal on the same stream is recorded.
    admin = await harness.resolve(admin_session)
    assert await _code(harness.identity.create_password_reset_link(admin, owner)) == (
        "auth.role_too_high"
    )
    assert len(harness.observability.entries(ctx.tenant_id)) == before + 1

    # Last, because it marks every session of the tenant: a restore session (ruling R16).
    harness.su.execute(
        "UPDATE oaf.credentials SET auth_method = 'restore' WHERE tenant_id = %s "
        "AND kind = 'session'",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    for caller, target in ((ctx, viewer), (admin, owner)):
        assert await _code(harness.identity.create_password_reset_link(caller, target)) == (
            "auth.forbidden"
        )
    assert len(harness.observability.entries(ctx.tenant_id)) == before + 1
    assert [e.after for e in _refused_entries(harness, ctx.tenant_id)] == [
        {"code": "auth.role_too_high"}
    ]
    assert _rows(harness) == []


@pytest.mark.parametrize("failure", ["m13_refusal", "unexpected"])
@pytest.mark.parametrize("case", ["role_too_high", "reset_link_not_allowed", "unknown"])
async def test_a_failed_refusal_audit_still_answers_the_refusal(
    harness: RealM01Harness, failure: str, case: str
) -> None:
    """Writing the refusal's entry cannot change the refusal: the same code and status reach the
    caller, nothing is stored, and the failure is logged by type -- never by its text."""
    await harness.set_email_configured(False)
    caller, membership, code, _ = await _definer_refusal(harness, case)
    if failure == "m13_refusal":
        harness.observability.fail_next("record_audit", "audit.context_mismatch")
        logged = "ApiError"
    else:
        harness.audit_log = _BrokenAudit(harness.observability)
        harness.rewire_identity()
        logged = "RuntimeError"
    try:
        await harness.identity.create_password_reset_link(caller, membership)
    except ApiError as exc:
        refused: ApiError | None = exc
    else:
        refused = None
    harness.audit_log = harness.observability
    harness.rewire_identity()

    assert refused is not None
    assert (refused.code, refused.status) == (code, STATUS[code])
    assert _refused_entries(harness, caller.tenant_id) == []
    assert _rows(harness) == []
    logs = harness.logs()
    assert f"reset-link refusal audit not written; the refusal stands: {logged}" in logs
    assert "planted audit failure" not in logs


@pytest.mark.parametrize("failure", ["m13_refusal", "unexpected"])
@pytest.mark.parametrize("configured", [False, True], ids=["delivery_off", "delivery_on"])
async def test_a_failed_audit_leaves_no_token_and_answers_503(
    harness: RealM01Harness, failure: str, configured: bool
) -> None:
    """No link exists without its entry (oaf-api#268; the login-audit rule of M01 section 3).

    The entry is written in the token's own transaction, so a failed write rolls the token back:
    no row in ``email_tokens``, no link returned, no mail sent -- and the member's older token,
    which a successful call would have retired, is still there and still redeems.
    """
    await harness.set_email_configured(True)
    ctx, membership, email = await _owner_and_member(harness)
    await harness.accounts.request_password_reset(email)
    earlier = harness.emailed_token(email, "reset_password")
    assert earlier is not None
    rows_before, mail_before = _rows(harness), len(harness.observability.outbox)
    assert len(rows_before) == 1

    await harness.set_email_configured(configured)
    if failure == "m13_refusal":
        harness.observability.fail_next("record_audit", "audit.context_mismatch")
    else:
        harness.audit_log = _BrokenAudit(harness.observability)
        harness.rewire_identity()
    try:
        await harness.identity.create_password_reset_link(ctx, membership)
    except ApiError as exc:
        refused: ApiError | None = exc
    else:
        refused = None
    harness.audit_log = harness.observability  # the recording log again, for the redemption
    harness.rewire_identity()
    assert refused is not None
    assert (refused.code, refused.status) == ("platform.unavailable", 503)

    assert _rows(harness) == rows_before
    assert len(harness.observability.outbox) == mail_before
    assert _reset_entries(harness, ctx.tenant_id) == []
    assert "planted audit failure" not in harness.logs()
    await harness.accounts.confirm_password_reset(earlier, SecretStr(NEW_PASSWORD))


async def test_a_second_link_retires_the_first(harness: RealM01Harness) -> None:
    """A new reset token deletes the member's older unused ones (M01 amendment 24): the member's
    own self-service token and an earlier admin link both stop working, and only the newest
    redeems."""
    await harness.set_email_configured(True)
    ctx, membership, email = await _owner_and_member(harness)
    await harness.accounts.request_password_reset(email)
    self_service = harness.emailed_token(email, "reset_password")
    assert self_service is not None

    await harness.set_email_configured(False)
    first = await harness.identity.create_password_reset_link(ctx, membership)
    second = await harness.identity.create_password_reset_link(ctx, membership)
    assert first.link is not None and second.link is not None

    assert len(_rows(harness)) == 1
    for retired in (self_service, SecretStr(_token_of(first.link))):
        assert (
            await _code(harness.accounts.confirm_password_reset(retired, SecretStr(NEW_PASSWORD)))
            == "auth.token_invalid"
        )
    await harness.accounts.confirm_password_reset(
        SecretStr(_token_of(second.link)), SecretStr(NEW_PASSWORD)
    )
    minted = await harness.accounts.login_with_password(email, SecretStr(NEW_PASSWORD))
    assert minted.access_token.get_secret_value()


async def test_the_mail_is_sent_under_the_new_tokens_id(harness: RealM01Harness) -> None:
    """``mail:<email_token_id>`` (M01 section 2): the key ``AccountService`` uses for the
    self-service reset, naming the row this call wrote -- so a retry of one send is one message,
    and a second link is a second message rather than a replay of the first."""
    keyed = KeyedEmail(harness.email)
    harness.email = keyed
    harness.rewire_identity()
    await harness.set_email_configured(True)
    ctx, membership, _ = await _owner_and_member(harness)

    for _ in range(2):
        await harness.identity.create_password_reset_link(ctx, membership)
        token = _token_of(harness.observability.outbox[-1].params["link"])
        row = harness.su.execute(
            "SELECT id FROM m01_identity.email_tokens WHERE hash = %s",
            (hashlib.sha256(token.encode()).hexdigest(),),
        ).fetchone()
        assert row is not None
        assert keyed.keys[-1] == f"mail:{row[0]}"
    assert len(set(keyed.keys)) == 2


# --- the three refusals, read again at redemption (oaf-api#267) -----------------------------------
#
# The definer checks "this account belongs to this tenant and to nothing else" when the link is
# minted, and the link lives 24 hours. Each test below lets one of the three conditions arise in
# that window and then redeems: the redemption must refuse as an unknown token does, set no
# password, and leave the token spent.


def _password_hash(harness: RealM01Harness, email: str) -> str:
    row = harness.su.execute(
        "SELECT password_hash FROM m01_identity.users WHERE lower(email) = lower(%s)", (email,)
    ).fetchone()
    assert row is not None
    return str(row[0])


async def _minted(harness: RealM01Harness) -> tuple[str, str, str]:
    """An admin-minted link's raw token for a fresh builder of A, with delivery off: token,
    membership, email."""
    await harness.set_email_configured(False)
    ctx, membership, email = await _owner_and_member(harness)
    view = await harness.identity.create_password_reset_link(ctx, membership)
    assert view.link is not None
    return _token_of(view.link), membership, email


async def _refused_at_redemption(harness: RealM01Harness, token: str, email: str) -> None:
    before = _password_hash(harness, email)
    refused = harness.accounts.confirm_password_reset(SecretStr(token), SecretStr(NEW_PASSWORD))
    assert await _code(refused) == "auth.token_invalid"
    assert _password_hash(harness, email) == before
    assert await _code(harness.accounts.login_with_password(email, SecretStr(NEW_PASSWORD))) == (
        "auth.invalid_credentials"
    )
    # Spent: the same link does not work later even if the condition goes away again.
    assert all(r[3] is not None for r in _rows(harness))


async def test_a_member_who_joins_another_tenant_after_the_mint_is_refused(
    harness: RealM01Harness,
) -> None:
    token, _, email = await _minted(harness)
    await harness.member(email, "B", "viewer")
    await _refused_at_redemption(harness, token, email)


async def test_a_member_who_becomes_the_operator_after_the_mint_is_refused(
    harness: RealM01Harness,
) -> None:
    token, _, email = await _minted(harness)
    harness.su.execute(
        "INSERT INTO m01_identity.operators (user_id) "
        "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
        (email,),
    )
    await _refused_at_redemption(harness, token, email)


async def test_a_member_who_enrols_two_factor_after_the_mint_is_refused(
    harness: RealM01Harness,
) -> None:
    token, _, email = await _minted(harness)
    harness.su.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version, "
        "enrolled_at) SELECT id, '\\x00'::bytea, 1, now() FROM m01_identity.users "
        "WHERE lower(email) = lower(%s)",
        (email,),
    )
    await _refused_at_redemption(harness, token, email)


async def test_an_enrolment_begun_and_never_confirmed_does_not_refuse(
    harness: RealM01Harness,
) -> None:
    """The control for the two-factor clause: a row with no ``enrolled_at`` protects nothing, as
    the definer and login both read it, so it must not turn the link down."""
    token, _, email = await _minted(harness)
    harness.su.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version) "
        "SELECT id, '\\x00'::bytea, 1 FROM m01_identity.users WHERE lower(email) = lower(%s)",
        (email,),
    )
    await harness.accounts.confirm_password_reset(SecretStr(token), SecretStr(NEW_PASSWORD))
    minted = await harness.accounts.login_with_password(email, SecretStr(NEW_PASSWORD))
    assert minted.access_token.get_secret_value()


async def test_a_member_removed_from_the_minting_tenant_is_refused(
    harness: RealM01Harness,
) -> None:
    """The minting tenant no longer holds the account at all, so its admin's link has no standing
    -- including when the account has moved to exactly one other tenant, which a count of
    memberships alone would pass."""
    token, membership, email = await _minted(harness)
    harness.su.execute("DELETE FROM oaf.memberships WHERE id = %s", (to_uuid(membership, "mbr"),))
    await harness.member(email, "B", "viewer")
    await _refused_at_redemption(harness, token, email)


async def test_a_member_removed_and_in_no_tenant_is_refused(harness: RealM01Harness) -> None:
    """Removed from the minting tenant and a member of nothing: no other tenant holds the account,
    and the minting one no longer does either, so the link still has no standing."""
    token, membership, email = await _minted(harness)
    harness.su.execute("DELETE FROM oaf.memberships WHERE id = %s", (to_uuid(membership, "mbr"),))
    await _refused_at_redemption(harness, token, email)


async def test_the_mark_cannot_be_stripped(harness: RealM01Harness) -> None:
    """The admin mark is part of the hashed value: the bare random part redeems nothing."""
    token, _, email = await _minted(harness)
    bare = token.rpartition(".")[2]
    assert bare and bare != token
    refused = harness.accounts.confirm_password_reset(SecretStr(bare), SecretStr(NEW_PASSWORD))
    assert await _code(refused) == "auth.token_invalid"
    await harness.accounts.confirm_password_reset(SecretStr(token), SecretStr(NEW_PASSWORD))


async def test_a_self_service_reset_is_not_rechecked(harness: RealM01Harness) -> None:
    """``requestPasswordReset`` is the user's own act: a member of two tenants who is the operator
    and has two-factor enrolled still resets their own password."""
    await harness.set_email_configured(True)
    email = f"{new_id('usr')}@example.com"
    await harness.user(email, operator=True, two_factor=True)
    await harness.member(email, "A", "builder")
    await harness.member(email, "B", "viewer")
    await harness.accounts.request_password_reset(email)
    token = harness.emailed_token(email, "reset_password")
    assert token is not None
    before = _password_hash(harness, email)
    await harness.accounts.confirm_password_reset(token, SecretStr(NEW_PASSWORD))
    assert _password_hash(harness, email) != before
