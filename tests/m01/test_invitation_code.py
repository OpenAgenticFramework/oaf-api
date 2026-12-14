# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The invitation code of an install with no email delivery (OpenAgenticFramework/oaf-ui#28).

Against the real ``AccountService`` and ``IdentityService`` on a real database, mostly through the
``oaf-auth`` route the UI calls. Without email an invited person signs up but never receives the
verification link; ``createInvitation`` then returns a one-time code beside the link, and
``POST /v1/auth/invitation-code`` with the email, the password chosen at sign-up and that code does
what the link would: verifies the email and accepts the invitation. The definer's own guarantees
are in ``tests/db/test_m01_signup_definers.py``.

The literals the feature fixes (five guesses, ``XXXX-XXXX``, the refusal code and its 400) are
written out rather than imported.
"""

import asyncio
import re
from dataclasses import dataclass
from typing import Any

import httpx2 as httpx
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity.accounts import AccountService
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.settings import Settings
from tests.m01.harness import PASSWORD, UI_ORIGIN, RealM01Harness
from tests.m01.test_accounts import CountingHasher

OWNER = "owner@example.com"
REFUSED = "auth.invitation_code_invalid"
CODE_SHAPE = re.compile(r"[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}")


@dataclass(frozen=True)
class Invited:
    email: str
    token: SecretStr
    code: str


async def invite(
    harness: RealM01Harness, email: str, role: str = "builder", tenant: str = "A"
) -> Invited:
    """An invitation made with email delivery off, and the invited person's sign-up with it."""
    owner = OWNER if tenant == "A" else f"owner-{tenant.lower()}@example.com"
    if harness._user_uuid(owner) is None:
        await harness.member(owner, tenant, "owner")
    by = await harness.member_context(owner, tenant)
    view = await harness.identity.create_invitation(by, email, role)  # type: ignore[arg-type]
    assert view.link is not None and view.code is not None
    token = SecretStr(view.link.partition("#token=")[2])
    assert await harness.sign_up(email, invitation_token=token) == "not_configured"
    return Invited(email, token, view.code)


def client(harness: RealM01Harness, accounts: AccountService | None = None) -> httpx.AsyncClient:
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]),
        sessions=harness.sessions,
        accounts=accounts or harness.accounts,
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    )


async def redeem(
    c: httpx.AsyncClient, email: str, code: str, password: str = PASSWORD
) -> httpx.Response:
    return await c.post(
        "/v1/auth/invitation-code", json={"email": email, "password": password, "code": code}
    )


def refused(reply: httpx.Response) -> bool:
    return reply.status_code == 400 and reply.json()["error"]["code"] == REFUSED


def wrong(code: str) -> str:
    """A well-formed code that is not ``code``."""
    first = "2" if code[0] != "2" else "3"
    return first + code[1:]


def verified(harness: RealM01Harness, email: str) -> bool:
    row = harness.su.execute(
        "SELECT email_verified_at IS NOT NULL FROM m01_identity.users WHERE lower(email) = %s",
        (email.lower(),),
    ).fetchone()
    assert row is not None
    return bool(row[0])


def memberships(harness: RealM01Harness, email: str) -> list[tuple[str, str]]:
    rows = harness.su.execute(
        "SELECT m.tenant_id, m.role FROM oaf.memberships m "
        "JOIN m01_identity.users u ON u.id = m.user_id WHERE lower(u.email) = %s",
        (email.lower(),),
    ).fetchall()
    return [(f"ten_{r[0].hex}", r[1]) for r in rows]


def guesses(harness: RealM01Harness, email: str) -> int:
    row = harness.su.execute(
        "SELECT code_guesses FROM m01_identity.invitations WHERE lower(email) = %s "
        "ORDER BY created_at DESC LIMIT 1",
        (email.lower(),),
    ).fetchone()
    assert row is not None
    return int(row[0])


async def login_code(harness: RealM01Harness, email: str) -> str | None:
    try:
        await harness.login_with_password(email, PASSWORD)
    except ApiError as exc:
        return exc.code
    return None


# --- the happy path ---------------------------------------------------------------------------


async def test_the_code_verifies_the_email_accepts_the_invitation_and_then_login_works(
    harness: RealM01Harness,
) -> None:
    bo = await invite(harness, "bo@example.com")
    assert CODE_SHAPE.fullmatch(bo.code), bo.code
    # Before the code: signed up, unverified, and login refuses -- the defect this fixes.
    assert await login_code(harness, bo.email) == "auth.email_not_verified"
    assert memberships(harness, bo.email) == []

    # Typed lower case and without the dash: accepted.
    typed = bo.code.replace("-", "").lower()
    async with client(harness) as c:
        reply = await redeem(c, " BO@example.com ", typed)
        again = await redeem(c, bo.email, bo.code)
    # The same answer confirmEmailVerification gives an invited sign-up: workspace null, which
    # that route's shape leaves out, and no invitation_error.
    assert (reply.status_code, reply.json()) == (200, {})
    assert verified(harness, bo.email)
    assert memberships(harness, bo.email) == [(harness.tenant("A"), "builder")]
    # Single use: the invitation is accepted and the token burned, so the code is spent.
    assert refused(again)
    # And then a normal sign-in.
    assert await login_code(harness, bo.email) is None


async def test_the_answer_carries_invitation_error_when_acceptance_is_refused_at_the_end(
    harness: RealM01Harness, monkeypatch: Any
) -> None:
    """A138 refusing after the code was checked (the invitation revoked in between) still verifies
    the email and answers ``invitation_error``, as the link does."""
    cy = await invite(harness, "cy@example.com")
    accounts = harness.accounts
    real = accounts._apply_verification

    async def revoke_first(conn: Any, row: Any) -> Any:
        harness.su.execute(
            "UPDATE m01_identity.invitations SET revoked_at = now() WHERE email = %s", (cy.email,)
        )
        return await real(conn, row)

    monkeypatch.setattr(accounts, "_apply_verification", revoke_first)
    async with client(harness, accounts) as c:
        reply = await redeem(c, cy.email, cy.code)
    assert (reply.status_code, reply.json()) == (
        200,
        {"invitation_error": "auth.invitation_invalid"},
    )
    assert verified(harness, cy.email)
    assert memberships(harness, cy.email) == []


# --- one refusal --------------------------------------------------------------------------------


async def test_wrong_code_wrong_password_and_unknown_email_get_the_same_refusal(
    harness: RealM01Harness,
) -> None:
    bo = await invite(harness, "bo@example.com")
    async with client(harness) as c:
        replies = {
            "wrong code": await redeem(c, bo.email, wrong(bo.code)),
            "wrong password": await redeem(c, bo.email, bo.code, "planted-wrong-pass"),
            "unknown email": await redeem(c, "nobody@example.com", bo.code),
            "malformed code": await redeem(c, bo.email, "not a code"),
        }
        for label, reply in replies.items():
            assert refused(reply), (label, reply.status_code, reply.text)
        # Nothing in the answer tells the four apart: status, code and message are one.
        answers = {
            (r.status_code, r.json()["error"]["code"], r.json()["error"]["message"])
            for r in replies.values()
        }
        assert len(answers) == 1, answers
        for reply in replies.values():
            assert "planted-wrong-pass" not in reply.text and bo.code not in reply.text
        assert not verified(harness, bo.email)
        # The control: the same person, the right password and code.
        good = await redeem(c, bo.email, bo.code)
    assert good.status_code == 200 and verified(harness, bo.email)


async def test_a_wrong_password_takes_no_guess_and_a_wrong_code_takes_one(
    harness: RealM01Harness,
) -> None:
    """Somebody who knows only the address cannot use up the invitee's code."""
    bo = await invite(harness, "bo@example.com")
    async with client(harness) as c:
        for _ in range(7):
            assert refused(await redeem(c, bo.email, wrong(bo.code), "planted-wrong-pass"))
        assert guesses(harness, bo.email) == 0
        assert refused(await redeem(c, bo.email, wrong(bo.code)))
        assert guesses(harness, bo.email) == 1
        assert (await redeem(c, bo.email, bo.code)).status_code == 200


async def test_every_refusal_path_runs_ten_argon2_verifications(harness: RealM01Harness) -> None:
    """The login's dummy-hash pattern: five for the password (the newest five invited verify
    tokens, the dummy for each one missing) and five for the code (each candidate invitation's
    code hash, the dummy for the rest), so an unknown address costs what a wrong code does."""
    bo = await invite(harness, "bo@example.com")
    hasher = CountingHasher()
    accounts = AccountService(
        harness.auth_engine,
        harness.sessions,
        PostgresTenancy(harness.auth_engine),
        None,
        harness.ordered_audit,
        harness.email,
        harness.origins,
        hasher=hasher,
    )
    cases = {
        "unknown email": ("nobody@example.com", PASSWORD, bo.code),
        "wrong password": (bo.email, "planted-wrong-pass", bo.code),
        "wrong code": (bo.email, PASSWORD, wrong(bo.code)),
        "malformed code": (bo.email, PASSWORD, "??"),
    }
    for label, (email, password, code) in cases.items():
        hasher.verified.clear()
        try:
            await accounts.confirm_invitation_code(email, SecretStr(password), code)
        except ApiError as exc:
            assert exc.code == REFUSED, label
        else:
            raise AssertionError(f"{label}: admitted")
        assert len(hasher.verified) == 10, (label, len(hasher.verified))


async def test_a_refusal_is_audited_as_a_failed_login_naming_nothing_secret(
    harness: RealM01Harness,
) -> None:
    bo = await invite(harness, "bo@example.com")
    async with client(harness) as c:
        assert refused(await redeem(c, bo.email, wrong(bo.code)))
    [entry] = [e for e in harness.observability.entries(None) if e.action == "login_failed"]
    assert entry.after == {"method": "invitation_code", "reason": REFUSED}
    for secret in (bo.email, bo.code, wrong(bo.code), PASSWORD):
        assert secret not in repr(entry)


async def test_a_later_sign_up_by_someone_else_does_not_lock_the_invitee_out(
    harness: RealM01Harness,
) -> None:
    """With open sign-up, anybody who knows the address can sign up again after the invitee with
    a password of their own and no invitation. That newer token must neither hide the invitee's
    nor make the code work with the other password."""
    bo = await invite(harness, "bo@example.com")
    await harness.set_sign_up_policy("open")
    for _ in range(3):  # repeated, as somebody trying to lock the invitee out would
        status = await harness.accounts.sign_up(
            bo.email, SecretStr("planted-other-pass-9"), "Eve", "en"
        )
        assert status == "not_configured"
    async with client(harness) as c:
        # The other password with the right code: refused, and no guess taken.
        assert refused(await redeem(c, bo.email, bo.code, "planted-other-pass-9"))
        assert guesses(harness, bo.email) == 0
        assert not verified(harness, bo.email)
        # The invitee's own password and code still work.
        reply = await redeem(c, bo.email, bo.code)
    assert (reply.status_code, reply.json()) == (200, {})
    assert memberships(harness, bo.email) == [(harness.tenant("A"), "builder")]
    # The invitee's sign-up was applied, not the later one: their password signs in, and the
    # later sign-ups' links are burned with the verification.
    assert await login_code(harness, bo.email) is None
    live = harness.su.execute(
        "SELECT count(*) FROM m01_identity.email_tokens t JOIN m01_identity.users u "
        "ON u.id = t.user_id WHERE lower(u.email) = %s AND t.used_at IS NULL",
        (bo.email,),
    ).fetchone()
    assert live == (0,)


def guesses_in(harness: RealM01Harness, email: str, tenant: str) -> int:
    row = harness.su.execute(
        "SELECT code_guesses FROM m01_identity.invitations WHERE lower(email) = %s "
        "AND tenant_id = %s",
        (email.lower(), harness.tenant(tenant).partition("_")[2]),
    ).fetchone()
    assert row is not None
    return int(row[0])


async def test_invited_twice_with_one_password_either_code_works_and_a_wrong_one_counts_on_both(
    harness: RealM01Harness,
) -> None:
    """Two invitations to one address, from two workspaces, both signed up with one password.
    The older invitation's code must work although a newer token matches the password too, and a
    wrong code must count a guess on both invitations and accept neither."""
    older = await invite(harness, "bo@example.com", "viewer", tenant="A")
    newer = await invite(harness, "bo@example.com", "builder", tenant="B")
    async with client(harness) as c:
        assert refused(await redeem(c, older.email, wrong(older.code)))
        assert (guesses_in(harness, older.email, "A"), guesses_in(harness, older.email, "B")) == (
            1,
            1,
        )
        assert memberships(harness, older.email) == [] and not verified(harness, older.email)
        reply = await redeem(c, older.email, older.code)
    assert (reply.status_code, reply.json()) == (200, {})
    # The older invitation is the one accepted: A's workspace with A's role, not B's.
    assert memberships(harness, older.email) == [(harness.tenant("A"), "viewer")]
    assert await login_code(harness, older.email) is None
    assert newer.code != older.code


# --- the guess cap ------------------------------------------------------------------------------


async def test_five_wrong_codes_and_the_right_one_no_longer_works(harness: RealM01Harness) -> None:
    bo = await invite(harness, "bo@example.com")
    async with client(harness) as c:
        for _ in range(5):
            assert refused(await redeem(c, bo.email, wrong(bo.code)))
        assert guesses(harness, bo.email) == 5
        assert refused(await redeem(c, bo.email, bo.code))
    assert guesses(harness, bo.email) == 5
    assert not verified(harness, bo.email) and memberships(harness, bo.email) == []


async def test_four_wrong_codes_still_leave_the_fifth_try(harness: RealM01Harness) -> None:
    """The cap is five, not fewer: the twin of the test above, so a lower cap fails here."""
    cy = await invite(harness, "cy@example.com")
    async with client(harness) as c:
        for _ in range(4):
            assert refused(await redeem(c, cy.email, wrong(cy.code)))
        reply = await redeem(c, cy.email, cy.code)
    assert reply.status_code == 200 and verified(harness, cy.email)


async def test_concurrent_guesses_cannot_exceed_five(harness: RealM01Harness) -> None:
    """A guess is counted before it is checked, so a burst cannot outrun the count."""
    bo = await invite(harness, "bo@example.com")
    async with client(harness) as c:
        replies = await asyncio.gather(*(redeem(c, bo.email, wrong(bo.code)) for _ in range(8)))
        assert all(refused(r) for r in replies)
        assert guesses(harness, bo.email) == 5
        assert refused(await redeem(c, bo.email, bo.code))


# --- the invitation must still be usable --------------------------------------------------------


async def test_an_expired_invitation_s_code_does_not_work(harness: RealM01Harness) -> None:
    bo = await invite(harness, "bo@example.com")
    harness.su.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE email = %s",
        (bo.email,),
    )
    async with client(harness) as c:
        assert refused(await redeem(c, bo.email, bo.code))
    assert not verified(harness, bo.email) and memberships(harness, bo.email) == []
    assert guesses(harness, bo.email) == 0


async def test_a_revoked_invitation_s_code_does_not_work(harness: RealM01Harness) -> None:
    bo = await invite(harness, "bo@example.com")
    by = await harness.member_context(OWNER, "A")
    [pending] = [
        i
        for i in (await harness.identity.list_invitations(by, PageParams())).items
        if i.email == bo.email
    ]
    await harness.identity.revoke_invitation(by, pending.invitation_id)
    async with client(harness) as c:
        assert refused(await redeem(c, bo.email, bo.code))
    assert not verified(harness, bo.email) and memberships(harness, bo.email) == []


async def test_another_invitation_s_code_does_not_work(harness: RealM01Harness) -> None:
    """The code is bound to the invitation the account signed up with."""
    bo = await invite(harness, "bo@example.com")
    cy = await invite(harness, "cy@example.com")
    async with client(harness) as c:
        assert refused(await redeem(c, bo.email, cy.code))
        assert (await redeem(c, bo.email, bo.code)).status_code == 200


# --- email configured ---------------------------------------------------------------------------


async def test_with_email_configured_an_admin_who_is_not_the_operator_gets_no_link_and_no_code(
    harness: RealM01Harness,
) -> None:
    await harness.member(OWNER, "A", "owner")
    await harness.set_email_configured(True)
    by = await harness.member_context(OWNER, "A")
    view = await harness.identity.create_invitation(by, "cy@example.com", "viewer")
    assert (view.link, view.code, view.sent) == (None, None, True)
    row = harness.su.execute(
        "SELECT code_hash FROM m01_identity.invitations WHERE email = 'cy@example.com'"
    ).fetchone()
    assert row == (None,)

    # The invited person signs up, and no code at all works for an invitation made without one.
    [mail] = [m for m in harness.observability.outbox if m.template == "invitation"]
    token = SecretStr(mail.params["link"].partition("#token=")[2])
    assert await harness.sign_up("cy@example.com", invitation_token=token) == "sent"
    async with client(harness) as c:
        assert refused(await redeem(c, "cy@example.com", "0000-0000"))
    assert guesses(harness, "cy@example.com") == 0
    assert not verified(harness, "cy@example.com")


async def test_with_email_configured_the_operator_gets_the_mailed_link_and_a_code_that_works(
    harness: RealM01Harness,
) -> None:
    await harness.user("op@example.com", operator=True, two_factor=True)
    await harness.member("op@example.com", "A", "owner")
    await harness.set_email_configured(True)
    by = await harness.member_context("op@example.com", "A")
    view = await harness.identity.create_invitation(by, "cy@example.com", "viewer")
    assert view.sent is True
    assert view.code is not None and CODE_SHAPE.fullmatch(view.code)
    # The same link that was mailed: passing it on does not make a second invitation.
    [mail] = [m for m in harness.observability.outbox if m.template == "invitation"]
    assert view.link == mail.params["link"]
    assert view.code not in str(mail.params)

    token = SecretStr(view.link.partition("#token=")[2])
    assert await harness.sign_up("cy@example.com", invitation_token=token) == "sent"
    async with client(harness) as c:
        assert refused(await redeem(c, "cy@example.com", "0000-0000"))
        assert not verified(harness, "cy@example.com")
        assert (await redeem(c, "cy@example.com", view.code)).status_code == 200
    assert verified(harness, "cy@example.com")


async def test_a_code_made_without_email_still_works_once_email_is_configured(
    harness: RealM01Harness,
) -> None:
    bo = await invite(harness, "bo@example.com")
    await harness.set_email_configured(True)
    async with client(harness) as c:
        assert (await redeem(c, bo.email, bo.code)).status_code == 200


# --- the code is shown once ---------------------------------------------------------------------


async def test_list_invitations_never_carries_the_code_and_only_its_argon2_hash_is_stored(
    harness: RealM01Harness,
) -> None:
    bo = await invite(harness, "bo@example.com")
    by = await harness.member_context(OWNER, "A")
    page = await harness.identity.list_invitations(by, PageParams())
    [listed] = [i for i in page.items if i.email == bo.email]
    assert (listed.code, listed.link) == (None, None)
    assert bo.code not in listed.model_dump_json()
    row = harness.su.execute(
        "SELECT code_hash FROM m01_identity.invitations WHERE email = %s", (bo.email,)
    ).fetchone()
    assert row is not None and row[0].startswith("$argon2id$")
    for form in (bo.code, bo.code.replace("-", "")):
        assert form not in row[0]
